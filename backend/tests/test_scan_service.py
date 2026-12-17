from pathlib import Path, PurePosixPath

from sentinel_api.scanning.bandit import RawFinding, ScanReport
from sentinel_api.scanning.service import (
    MAX_EVIDENCE_LINE_CHARS,
    ScanService,
    fingerprint,
    read_evidence,
)


def _raw(line: int, rule_id: str = "B608", end: int | None = None) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        rule_name="rule",
        severity="UNDEFINED",
        confidence="UNDEFINED",
        message="scanner says so",
        file=PurePosixPath("app.py"),
        start_line=line,
        end_line=end or line,
        column=1,
        cwe_id=None,
        docs_url=None,
    )


def test_evidence_includes_context_and_flags_only_reported_lines(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("\n".join(f"line {n}" for n in range(1, 11)))
    evidence = read_evidence(tmp_path, _raw(5, end=6))
    assert [line.number for line in evidence] == [3, 4, 5, 6, 7, 8]
    assert [line.number for line in evidence if line.flagged] == [5, 6]


def test_evidence_is_clamped_to_file_bounds_and_truncated(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x" * 1000 + "\nshort\n")
    evidence = read_evidence(tmp_path, _raw(1))
    assert [line.number for line in evidence] == [1, 2]
    assert len(evidence[0].text) == MAX_EVIDENCE_LINE_CHARS


def test_missing_file_gives_empty_evidence(tmp_path: Path) -> None:
    assert read_evidence(tmp_path, _raw(1)) == []


def test_fingerprint_ignores_line_numbers_and_whitespace() -> None:
    a = fingerprint(_raw(10), "query = f'SELECT {x}'")
    b = fingerprint(_raw(42), "  query =   f'SELECT {x}'  ")
    assert a == b
    assert fingerprint(_raw(10, rule_id="B999"), "query = f'SELECT {x}'") != a


class _OneFinding:
    name = "bandit"
    rule_ids = ("B999",)

    def version(self) -> str:
        return "test"

    def scan(self, target: Path) -> ScanReport:
        return ScanReport(findings=[_raw(1, rule_id="B999")], files_scanned=1, warnings=[])


def test_rule_without_guidance_is_reported_honestly(tmp_path: Path) -> None:
    from tests.conftest import SAMPLES_DIR

    service = ScanService(samples_dir=SAMPLES_DIR, scanner=_OneFinding())
    finding = service.scan("notes-app-secure").findings[0]
    assert finding.category.id == "other"
    assert finding.explanation == "scanner says so"
    assert finding.remediation.steps == []
    # Bandit's UNDEFINED ratings are not upgraded into made-up values.
    assert finding.severity == "low"
    assert finding.confidence is None
