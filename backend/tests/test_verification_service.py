"""End-to-end verification with the real scanner, real harness and real fixtures,
plus injected failures for the outcomes real fixtures cannot produce."""

import sys
import tempfile
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from sentinel_api.scanning.bandit import BanditScanner, ScannerTimeoutError, ScanReport
from sentinel_api.scanning.guidance import SUPPORTED_RULES
from sentinel_api.verification import catalog
from sentinel_api.verification.models import Verdict, VerificationReport
from sentinel_api.verification.runner import CheckRunner
from sentinel_api.verification.service import VerificationBusyError, VerificationService
from tests.conftest import SAMPLES_DIR
from tests.test_check_runner import FAKE_HARNESS


def _scanner() -> BanditScanner:
    return BanditScanner(rule_ids=SUPPORTED_RULES, timeout_seconds=60, max_report_bytes=5_000_000)


def _runner(**kwargs: float) -> CheckRunner:
    return CheckRunner(
        run_timeout_seconds=kwargs.get("run", 30), check_timeout_seconds=kwargs.get("check", 5)
    )


def _service(
    *,
    runner: CheckRunner | None = None,
    scanner: object | None = None,
    cases: tuple[catalog.SecurityCase, ...] = catalog.CASES,
    samples_dir: Path = SAMPLES_DIR,
) -> VerificationService:
    return VerificationService(
        samples_dir=samples_dir,
        scanner=scanner or _scanner(),  # type: ignore[arg-type]
        runner=runner or _runner(),
        cases=cases,
    )


@pytest.fixture(scope="module")
def real_reports() -> dict[str, VerificationReport]:
    """Run every bundled candidate once; the reports are shared by the tests below."""
    service = _service()
    return {
        candidate.id: service.verify("notes-app-vulnerable", case.id, candidate.id)
        for case in catalog.CASES
        for candidate in case.candidates
    }


EXPECTED: dict[str, Verdict] = {
    "sqli-001-parameterized": "VERIFIED",
    "sqli-001-template-replace": "REJECTED",
    "sqli-001-exact-match": "REGRESSION",
    "sqli-002-int-parameterized": "VERIFIED",
    "sqli-002-quoted-id": "REJECTED",
    "sqli-002-swapped-params": "REGRESSION",
}


@pytest.mark.parametrize(("candidate_id", "verdict"), EXPECTED.items())
def test_bundled_candidates_get_the_verdict_their_behaviour_earns(
    candidate_id: str, verdict: Verdict, real_reports: dict[str, VerificationReport]
) -> None:
    report = real_reports[candidate_id]
    assert report.verdict == verdict, report.reasons
    # Every real run establishes the baseline: the exploit reproduces on the original.
    assert report.baseline.status == "passed"
    assert all(c.outcome == "violated" for c in report.baseline.checks if c.kind == "exploit")
    assert report.finding is not None and report.finding.rule_id == "B608"
    assert report.environment.workspace_removed
    assert report.errors == []


def test_verified_report_carries_complete_evidence(
    real_reports: dict[str, VerificationReport],
) -> None:
    report = real_reports["sqli-001-parameterized"]
    assert report.security.status == "passed" and report.security.total == 2
    assert report.regression.status == "passed" and report.regression.total == 9
    assert report.static_analysis.status == "passed"
    assert report.static_analysis.remaining_findings == []
    # The other seeded bug (sqli-002) is untouched by this candidate and is
    # reported as unrelated, not as a new finding.
    assert report.static_analysis.unrelated_findings == 1
    assert report.finding is not None and report.finding.function == "search_notes"
    assert {c.payload for c in report.security.checks} == {
        "' OR 1=1 --",
        "' UNION SELECT id, owner, title, body FROM notes WHERE owner = 'bob' --",
    }
    assert report.limitations and report.environment.guards
    assert report.environment.python_version is not None


def test_scanner_clean_patch_is_still_rejected(
    real_reports: dict[str, VerificationReport],
) -> None:
    """The headline guarantee: zero scanner findings never means VERIFIED."""
    report = real_reports["sqli-001-template-replace"]
    assert report.static_analysis.status == "passed"
    assert report.static_analysis.remaining_findings == []
    assert report.verdict == "REJECTED"
    assert report.security.status == "failed"
    leak = next(c for c in report.security.checks if c.check_id == "sqli-001-exploit-tautology")
    assert "bob" in leak.observation


def test_partial_fix_is_rejected_by_the_second_payload(
    real_reports: dict[str, VerificationReport],
) -> None:
    report = real_reports["sqli-002-quoted-id"]
    outcomes = {c.check_id: c.outcome for c in report.security.checks}
    assert outcomes == {"sqli-002-exploit-tautology": "held", "sqli-002-exploit-quoted": "violated"}
    assert report.static_analysis.status == "failed"


def test_regression_names_the_broken_behaviour(
    real_reports: dict[str, VerificationReport],
) -> None:
    report = real_reports["sqli-002-swapped-params"]
    assert report.security.status == "passed"
    failed = {c.check_id for c in report.regression.checks if not c.as_expected}
    assert "sqli-002-functional-delete" in failed
    assert any("sqli-002-functional-delete" in reason for reason in report.reasons)


def test_unknown_ids_raise_before_anything_runs() -> None:
    service = _service()
    with pytest.raises(catalog.UnknownCaseError):
        service.verify("notes-app-vulnerable", "sqli-999", "x")
    with pytest.raises(catalog.UnknownCaseError):
        # The case exists but belongs to another sample.
        service.verify("notes-app-secure", "sqli-001", "sqli-001-parameterized")
    with pytest.raises(catalog.UnknownCandidateError):
        service.verify("notes-app-vulnerable", "sqli-001", "sqli-002-int-parameterized")


def test_second_concurrent_verification_is_refused() -> None:
    service = _service()
    assert service._lock.acquire()
    try:
        with pytest.raises(VerificationBusyError):
            service.verify("notes-app-vulnerable", "sqli-001", "sqli-001-parameterized")
    finally:
        service._lock.release()


def _fake_runner(mode: str) -> CheckRunner:
    return CheckRunner(
        run_timeout_seconds=10,
        check_timeout_seconds=1,
        command=[sys.executable, str(FAKE_HARNESS), mode],
    )


@pytest.mark.parametrize("mode", ["crash", "garbage", "wrong-shape", "duplicate"])
def test_runner_infrastructure_failures_are_error(mode: str) -> None:
    report = _service(runner=_fake_runner(mode)).verify(
        "notes-app-vulnerable", "sqli-001", "sqli-001-parameterized"
    )
    assert report.verdict == "ERROR"
    assert report.errors
    assert report.environment.workspace_removed
    # Error messages never expose host paths.
    assert "/secret/host/path" not in report.model_dump_json()
    assert str(SAMPLES_DIR) not in report.model_dump_json()


@pytest.fixture
def fast_sleep_runner() -> CheckRunner:
    return CheckRunner(
        run_timeout_seconds=0.5,
        check_timeout_seconds=1,
        command=[sys.executable, str(FAKE_HARNESS), "sleep"],
    )


def test_timeouts_are_reported_with_the_limit(fast_sleep_runner: CheckRunner) -> None:
    report = _service(runner=fast_sleep_runner).verify(
        "notes-app-vulnerable", "sqli-002", "sqli-002-int-parameterized"
    )
    # A timeout is missing evidence, not an infrastructure failure, and never a pass.
    assert report.verdict == "INCONCLUSIVE"
    assert "The original run exceeded 0.5 s and was stopped" in report.errors
    assert report.baseline.status == "not_run"
    assert report.security.status == "not_run"
    assert report.environment.workspace_removed


def test_well_formed_but_failing_baseline_is_inconclusive() -> None:
    """If the 'original' code is already secure, the exploit cannot reproduce,
    so a blocked exploit proves nothing about the candidate."""
    case = replace(
        catalog.CASES[0],
        original_sample_id="notes-app-secure",
    )
    report = _service(cases=(case,)).verify("notes-app-secure", case.id, "sqli-001-parameterized")
    assert report.verdict == "INCONCLUSIVE"
    assert report.baseline.status == "failed"
    assert "baseline was not established" in report.reasons[0]


class FailingScanner:
    name = "bandit"
    rule_ids = SUPPORTED_RULES

    def version(self) -> str:
        return "0.0-test"

    def scan(self, target: Path) -> ScanReport:
        raise ScannerTimeoutError("Bandit did not finish within 1 seconds")


class CrashingScanner(FailingScanner):
    def scan(self, target: Path) -> ScanReport:
        raise RuntimeError("bug in /secret/host/path")


@pytest.mark.parametrize("scanner", [FailingScanner(), CrashingScanner()])
def test_scanner_failure_is_error(scanner: object) -> None:
    report = _service(scanner=scanner).verify(
        "notes-app-vulnerable", "sqli-001", "sqli-001-parameterized"
    )
    assert report.verdict == "ERROR"
    assert any("Static analysis failed" in e for e in report.errors)
    assert "/secret/host/path" not in report.model_dump_json()
    # The checks still ran, so the report shows all the evidence that exists.
    assert report.security.status == "passed"


def test_missing_candidate_fixture_is_error() -> None:
    case = catalog.CASES[0]
    broken = replace(
        case,
        candidates=(
            replace(case.candidates[0], source_dir=PurePosixPath("notes-app/candidates/nope")),
        ),
    )
    report = _service(cases=(broken,)).verify(
        "notes-app-vulnerable", case.id, case.candidates[0].id
    )
    assert report.verdict == "ERROR"
    assert report.static_analysis.status == "not_run"
    assert report.security.status == "not_run"


def test_workspace_is_removed_after_each_run() -> None:
    before = set(Path(tempfile.gettempdir()).glob("sentinel-verify-*"))
    _service().verify("notes-app-vulnerable", "sqli-002", "sqli-002-quoted-id")
    after = set(Path(tempfile.gettempdir()).glob("sentinel-verify-*"))
    assert after <= before


def test_list_cases_includes_candidates_and_diffs() -> None:
    cases = _service().list_cases("notes-app-vulnerable")
    assert [c.id for c in cases] == ["sqli-001", "sqli-002"]
    first = cases[0].candidates[0]
    assert first.id == "sqli-001-parameterized"
    assert first.diff.startswith("--- a/notes_app/store.py\n+++ b/notes_app/store.py\n")
    assert '+            (owner, f"%{escaped}%"),' in first.diff
    assert _service().list_cases("notes-app-secure") == []
