"""Verification orchestration: ids in, an evidence-based report out.

``VerificationService.verify(sample_id, case_id, candidate_id)``:

1. looks the three ids up in the allowlist and case catalog (unknown ids
   raise, so the API answers 404 before anything runs);
2. resolves the original sample, the candidate and the checks file with the
   same safety checks as scans (inside ``samples/``, no symlinks, size caps);
3. **static analysis**: scans original and candidate and compares findings;
4. **baseline**: runs the case's exploit checks and all legitimate-use checks
   against the ORIGINAL code in a child process; exploits must reproduce;
5. **candidate**: runs the same checks against the candidate patch;
6. **evidence**: validates both reports into stages;
7. **verdict**: applies the rules in ``verdict.py``;
8. removes the temporary workspace and records whether that succeeded.

Steps 3 to 5 run even when an earlier one fails, so a report shows as much
evidence as exists. Only one verification runs at a time; a second request
gets ``VerificationBusyError``.
"""

import logging
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from sentinel_api.samples import (
    SampleUnavailableError,
    check_file,
    check_tree,
    get_sample,
    resolve_sample_dir,
)
from sentinel_api.scanning.bandit import ScannerError
from sentinel_api.scanning.service import Scanner, sample_summary
from sentinel_api.verification import catalog
from sentinel_api.verification.catalog import APP_CHECKS, CandidatePatch, SecurityCase
from sentinel_api.verification.evidence import (
    MalformedEvidenceError,
    RequiredCheck,
    build_stage,
    collect,
)
from sentinel_api.verification.models import (
    CandidateDetail,
    CandidateSummary,
    CaseDetail,
    CaseSummary,
    CheckResult,
    ExecutionEnvironment,
    FindingReference,
    StaticAnalysis,
    VerificationReport,
)
from sentinel_api.verification.runner import (
    CheckRunner,
    HarnessReport,
    RunnerCrashedError,
    RunnerError,
    RunnerOutputError,
)
from sentinel_api.verification.static import analyze
from sentinel_api.verification.verdict import Evidence, evaluate

logger = logging.getLogger(__name__)

LIMITATIONS: tuple[str, ...] = (
    "Checks run in a separate Python process with resource limits, a timeout, a "
    "minimal environment and an audit-hook policy. This is not a security sandbox: "
    "it is only used for trusted code bundled with Sentinel.",
    "Verification covers the specific exploit payloads in the checks module. Blocking "
    "them is strong evidence for this case, not proof that no other input could "
    "exploit the code.",
    "Regression checks cover the sample's documented legitimate behaviour, not every possible use.",
    "Static analysis uses Bandit rule B608 only, which matches string-built SQL "
    "patterns. It can miss injections and flag safe code; it is never sufficient for "
    "a VERIFIED verdict on its own.",
    "Candidate patches are hand-written bundled fixtures, not model output.",
)


class VerificationBusyError(RuntimeError):
    pass


@dataclass
class _RunOutcome:
    report: HarnessReport | None = None
    missing_reason: str = ""
    # A timeout or resource limit: reported as an error, but not infrastructure.
    problem: str | None = None
    infrastructure_errors: list[str] = field(default_factory=list)


def case_summary(case: SecurityCase) -> CaseSummary:
    return CaseSummary(
        id=case.id,
        app=case.app,
        title=case.title,
        summary=case.summary,
        cwe_id=case.cwe_id,
        cwe_url=f"https://cwe.mitre.org/data/definitions/{case.cwe_id}.html",
        rule_id=case.rule_id,
        file=case.file.as_posix(),
        function=case.function,
    )


def candidate_summary(candidate: CandidatePatch) -> CandidateSummary:
    return CandidateSummary(id=candidate.id, name=candidate.name, description=candidate.description)


class VerificationService:
    def __init__(
        self,
        *,
        samples_dir: Path,
        scanner: Scanner,
        runner: CheckRunner,
        cases: tuple[SecurityCase, ...] = catalog.CASES,
    ) -> None:
        self._samples_dir = samples_dir
        self._scanner = scanner
        self._runner = runner
        self._cases = cases
        self._lock = threading.Lock()

    # --- Catalog ---------------------------------------------------------------

    def list_cases(self, sample_id: str | None = None) -> list[CaseDetail]:
        details: list[CaseDetail] = []
        for case in self._cases:
            if sample_id is not None and case.original_sample_id != sample_id:
                continue
            try:
                original = resolve_sample_dir(
                    self._samples_dir, get_sample(case.original_sample_id)
                )
            except SampleUnavailableError:
                logger.warning("case %s: original sample unavailable", case.id)
                continue
            candidates: list[CandidateDetail] = []
            for candidate in case.candidates:
                try:
                    candidate_dir = check_tree(
                        self._samples_dir, candidate.source_dir, candidate.id
                    )
                except SampleUnavailableError:
                    logger.warning("candidate %s unavailable", candidate.id)
                    continue
                candidates.append(
                    CandidateDetail(
                        **candidate_summary(candidate).model_dump(),
                        diff=catalog.unified_diff(original, candidate_dir),
                    )
                )
            details.append(
                CaseDetail(
                    **case_summary(case).model_dump(),
                    sample_id=case.original_sample_id,
                    candidates=candidates,
                )
            )
        return details

    def _lookup(
        self, sample_id: str, case_id: str, candidate_id: str
    ) -> tuple[SecurityCase, CandidatePatch]:
        get_sample(sample_id)  # UnknownSampleError
        case = next(
            (c for c in self._cases if c.id == case_id and c.original_sample_id == sample_id),
            None,
        )
        if case is None:
            raise catalog.UnknownCaseError(case_id)
        return case, catalog.get_candidate(case, candidate_id)

    # --- Verification ------------------------------------------------------------

    def verify(self, sample_id: str, case_id: str, candidate_id: str) -> VerificationReport:
        case, candidate = self._lookup(sample_id, case_id, candidate_id)
        if not self._lock.acquire(blocking=False):
            raise VerificationBusyError("Another verification is already running")
        try:
            return self._verify(sample_id, case, candidate)
        finally:
            self._lock.release()

    def _verify(
        self, sample_id: str, case: SecurityCase, candidate: CandidatePatch
    ) -> VerificationReport:
        verification_id = uuid4()
        started_at = datetime.now(UTC)
        clock = time.perf_counter()
        logger.info(
            "verification %s started case=%s candidate=%s", verification_id, case.id, candidate.id
        )
        sample = get_sample(sample_id)
        app_checks = APP_CHECKS.get(case.app)
        infrastructure_errors: list[str] = []

        exploit_ids = app_checks.exploit_checks.get(case.id, ()) if app_checks else ()
        functional_ids = app_checks.functional_checks if app_checks else ()
        baseline_required = [RequiredCheck(cid, "exploit", "violated") for cid in exploit_ids] + [
            RequiredCheck(cid, "functional", "held") for cid in functional_ids
        ]
        security_required = [RequiredCheck(cid, "exploit", "held") for cid in exploit_ids]
        regression_required = [RequiredCheck(cid, "functional", "held") for cid in functional_ids]
        if not exploit_ids or not functional_ids:
            infrastructure_errors.append(f"No verification checks are registered for {case.id}.")

        # Resolve every path before running anything.
        original_dir = candidate_dir = checks_file = None
        try:
            original_dir = resolve_sample_dir(self._samples_dir, sample)
            candidate_dir = check_tree(self._samples_dir, candidate.source_dir, candidate.id)
            if app_checks is not None:
                checks_file = check_file(
                    self._samples_dir, app_checks.checks_file, f"{case.app} checks"
                )
        except SampleUnavailableError as exc:
            logger.error("verification %s: fixture unavailable: %s", verification_id, exc)
            infrastructure_errors.append(
                "A bundled fixture (sample, candidate or checks) is missing or failed "
                "safety checks."
            )

        static = StaticAnalysis(
            status="not_run",
            summary="Static analysis did not run.",
            scanner=None,
            original_findings=[],
            remaining_findings=[],
            introduced_findings=[],
            unrelated_findings=0,
        )
        baseline_run = _RunOutcome(missing_reason="The baseline run did not take place.")
        candidate_run = _RunOutcome(missing_reason="The candidate run did not take place.")
        workspace_removed = True
        errors: list[str] = []

        if original_dir and candidate_dir and checks_file and not infrastructure_errors:
            try:
                static = analyze(self._scanner, original_dir, candidate_dir, case)
            except ScannerError as exc:
                infrastructure_errors.append(f"Static analysis failed: {exc}")
            except Exception:
                logger.exception("verification %s: static analysis crashed", verification_id)
                infrastructure_errors.append("Static analysis failed unexpectedly.")

            workspace = Path(tempfile.mkdtemp(prefix="sentinel-verify-"))
            try:
                module_file = case.file
                baseline_run = self._run(
                    workspace,
                    "original",
                    original_dir,
                    module_file.as_posix(),
                    checks_file,
                    [c.check_id for c in baseline_required],
                )
                candidate_run = self._run(
                    workspace,
                    "candidate",
                    candidate_dir,
                    module_file.as_posix(),
                    checks_file,
                    [c.check_id for c in security_required + regression_required],
                )
            finally:
                shutil.rmtree(workspace, ignore_errors=True)
                workspace_removed = not workspace.exists()
                if not workspace_removed:
                    errors.append("The temporary workspace could not be removed.")
            infrastructure_errors += baseline_run.infrastructure_errors
            infrastructure_errors += candidate_run.infrastructure_errors

        try:
            baseline_checks = collect(
                baseline_run.report, baseline_required, "original", baseline_run.missing_reason
            )
            candidate_checks = collect(
                candidate_run.report,
                security_required + regression_required,
                "candidate",
                candidate_run.missing_reason,
            )
        except MalformedEvidenceError as exc:
            infrastructure_errors.append(
                f"The verification process returned malformed results: {exc}."
            )
            baseline_checks = collect(
                None, baseline_required, "original", "Results were discarded."
            )
            candidate_checks = collect(
                None,
                security_required + regression_required,
                "candidate",
                "Results were discarded.",
            )

        baseline = build_stage(baseline_checks, "baseline checks")
        security = build_stage(
            [c for c in candidate_checks if c.kind == "exploit"], "exploit checks"
        )
        regression = build_stage(
            [c for c in candidate_checks if c.kind == "functional"], "legitimate-use checks"
        )
        violations = [
            *(baseline_run.report.policy_violations if baseline_run.report else []),
            *(candidate_run.report.policy_violations if candidate_run.report else []),
        ]
        decision = evaluate(
            Evidence(
                baseline=baseline,
                security=security,
                regression=regression,
                static=static,
                infrastructure_errors=infrastructure_errors,
                policy_violations=violations,
            )
        )

        errors = (
            infrastructure_errors
            + [r.problem for r in (baseline_run, candidate_run) if r.problem]
            + [r.report.fatal for r in (baseline_run, candidate_run) if r.report and r.report.fatal]
            + _check_errors(baseline_checks + candidate_checks)
            + errors
        )
        environment = self._environment(baseline_run, candidate_run, workspace_removed)
        duration_ms = round((time.perf_counter() - clock) * 1000)
        logger.info(
            "verification %s verdict=%s duration_ms=%d",
            verification_id,
            decision.verdict,
            duration_ms,
        )
        return VerificationReport(
            verification_id=verification_id,
            status="completed",
            sample=sample_summary(sample),
            case=case_summary(case),
            candidate=candidate_summary(candidate),
            finding=_finding_reference(static),
            started_at=started_at,
            completed_at=datetime.now(UTC),
            duration_ms=duration_ms,
            verdict=decision.verdict,
            verdict_summary=decision.summary,
            reasons=decision.reasons,
            baseline=baseline,
            security=security,
            regression=regression,
            static_analysis=static,
            errors=_dedupe(errors),
            limitations=list(LIMITATIONS),
            environment=environment,
        )

    def _run(
        self,
        workspace: Path,
        name: str,
        source_dir: Path,
        module_file: str,
        checks_file: Path,
        check_ids: list[str],
    ) -> _RunOutcome:
        try:
            report = self._runner.run(
                workspace=workspace,
                name=name,
                source_dir=source_dir,
                module_file=Path(module_file),
                checks_file=checks_file,
                check_ids=check_ids,
            )
            return _RunOutcome(report=report)
        except (RunnerCrashedError, RunnerOutputError) as exc:
            return _RunOutcome(missing_reason=str(exc), infrastructure_errors=[str(exc)])
        except RunnerError as exc:
            # Timeouts and resource limits: the run produced no result, which is
            # missing evidence (INCONCLUSIVE), not an infrastructure failure.
            return _RunOutcome(missing_reason=str(exc), problem=str(exc))
        except Exception:
            logger.exception("verification run %s failed unexpectedly", name)
            message = f"The {name} run failed unexpectedly."
            return _RunOutcome(missing_reason=message, infrastructure_errors=[message])

    def _environment(
        self, baseline: _RunOutcome, candidate: _RunOutcome, workspace_removed: bool
    ) -> ExecutionEnvironment:
        report = candidate.report or baseline.report
        return ExecutionEnvironment(
            python_version=report.python_version if report else None,
            run_timeout_seconds=self._runner.run_timeout_seconds,
            check_timeout_seconds=self._runner.check_timeout_seconds,
            resource_limits=report.limits_applied if report else [],
            unavailable_limits=report.limits_unavailable if report else [],
            guards=[
                "Separate Python process in isolated mode (-I) with a minimal environment",
                "Code and SQLite databases copied into a temporary workspace, removed afterwards",
                "Audit-hook policy: no network, subprocesses or ctypes; no writes outside the "
                "workspace (a tripwire for trusted fixtures, not a security boundary)",
                "Per-check timer and a wall-clock timeout for each run",
            ],
            workspace_removed=workspace_removed,
        )


def _check_errors(checks: list[CheckResult]) -> list[str]:
    return [
        f"{c.check_id} ({c.target}): {c.error}"
        for c in checks
        if c.error and c.outcome in ("error", "timeout")
    ]


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _finding_reference(static: StaticAnalysis) -> FindingReference | None:
    if not static.original_findings:
        return None
    first = static.original_findings[0]
    return FindingReference(
        finding_id=first.finding_id,
        rule_id=first.rule_id,
        file=first.file,
        start_line=first.start_line,
        end_line=first.end_line,
        function=first.function,
    )
