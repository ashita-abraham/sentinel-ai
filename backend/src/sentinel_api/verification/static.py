"""Static-analysis comparison: original code versus candidate patch.

Reuses the scanner from the scan pipeline (Bandit B608) and compares findings
by their stable fingerprint (rule, file, flagged code):

* **original findings**: findings in the case's target function of the
  original code. If there are none, the case's static detection was not
  reproduced and the verdict cannot be tied to a finding.
* **remaining findings**: any finding in the target function of the candidate.
* **introduced findings**: candidate findings outside the target function
  whose fingerprint did not exist in the original.
* **unrelated findings**: pre-existing findings elsewhere, unchanged by the
  patch (a candidate fixes one case, so the other seeded bug is still there).

``passed`` here only means "the enabled rules no longer match". It is one of
several required conditions, never sufficient on its own.
"""

from pathlib import Path

from sentinel_api.scanning.bandit import ScanReport
from sentinel_api.scanning.models import ScannerInfo
from sentinel_api.scanning.service import Scanner, fingerprint, flagged_text, read_evidence
from sentinel_api.verification.catalog import SecurityCase, function_at
from sentinel_api.verification.models import StaticAnalysis, StaticFinding, StaticStatus


def _findings(target: Path, report: ScanReport) -> list[StaticFinding]:
    sources: dict[str, str | None] = {}
    results: list[StaticFinding] = []
    for raw in report.findings:
        file = raw.file.as_posix()
        if file not in sources:
            try:
                sources[file] = (target / raw.file).read_text(encoding="utf-8")
            except OSError:
                sources[file] = None
        source = sources[file]
        try:
            function = function_at(source, raw.start_line) if source is not None else None
        except SyntaxError:
            function = None
        code = flagged_text(read_evidence(target, raw))
        results.append(
            StaticFinding(
                finding_id=fingerprint(raw, code),
                rule_id=raw.rule_id,
                file=file,
                start_line=raw.start_line,
                end_line=raw.end_line,
                function=function,
                code=code,
            )
        )
    return results


def _in_target(finding: StaticFinding, case: SecurityCase) -> bool:
    return finding.file == case.file.as_posix() and finding.function == case.function


def analyze(
    scanner: Scanner, original_dir: Path, candidate_dir: Path, case: SecurityCase
) -> StaticAnalysis:
    """Scan both trees and compare. Scanner errors propagate to the caller."""
    original_report = scanner.scan(original_dir)
    candidate_report = scanner.scan(candidate_dir)
    info = ScannerInfo(name="bandit", version=scanner.version(), rules=list(scanner.rule_ids))

    original = _findings(original_dir, original_report)
    candidate = _findings(candidate_dir, candidate_report)
    original_target = [f for f in original if _in_target(f, case) and f.rule_id == case.rule_id]
    remaining = [f for f in candidate if _in_target(f, case)]
    known = {f.finding_id for f in original}
    introduced = [f for f in candidate if not _in_target(f, case) and f.finding_id not in known]
    unrelated = len(candidate) - len(remaining) - len(introduced)

    warnings = original_report.warnings + candidate_report.warnings
    if warnings:
        return StaticAnalysis(
            status="error",
            summary="The scan was incomplete: " + "; ".join(warnings[:3]),
            scanner=info,
            original_findings=original_target,
            remaining_findings=remaining,
            introduced_findings=introduced,
            unrelated_findings=unrelated,
        )

    problems: list[str] = []
    if remaining:
        problems.append(
            f"{len(remaining)} finding(s) remain in {case.function} "
            f"({', '.join(sorted({f.rule_id for f in remaining}))})"
        )
    if introduced:
        problems.append(f"{len(introduced)} new finding(s) introduced elsewhere")
    status: StaticStatus
    if problems:
        status = "failed"
        summary = "Static analysis: " + "; ".join(problems) + "."
    else:
        status = "passed"
        summary = (
            f"No {', '.join(scanner.rule_ids)} findings remain in {case.function} and no new "
            "findings were introduced. A clean scan alone does not prove the fix."
        )
    return StaticAnalysis(
        status=status,
        summary=summary,
        scanner=info,
        original_findings=original_target,
        remaining_findings=remaining,
        introduced_findings=introduced,
        unrelated_findings=unrelated,
    )
