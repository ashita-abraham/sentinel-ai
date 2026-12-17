"""Bandit adapter: real scans of the bundled samples, plus failure handling.

The first group runs the real Bandit CLI, so it proves findings come from the
scanner and not from fixtures. The second group swaps in a stand-in script to
simulate crashes, hangs and bad output through the same subprocess path.
"""

import json
import shutil
import sys
from pathlib import Path, PurePosixPath

import pytest

from sentinel_api.scanning.bandit import (
    BanditScanner,
    ScannerFailedError,
    ScannerOutputError,
    ScannerTimeoutError,
    parse_report,
)
from sentinel_api.scanning.guidance import SUPPORTED_RULES
from tests.conftest import FAKE_BANDIT, SAMPLES_DIR, line_of

VULNERABLE = SAMPLES_DIR / "notes-app" / "vulnerable"
SECURE = SAMPLES_DIR / "notes-app" / "secure"


def real_scanner() -> BanditScanner:
    return BanditScanner(rule_ids=SUPPORTED_RULES, timeout_seconds=60, max_report_bytes=5_000_000)


def fake_scanner(mode: str, *, timeout: float = 10, max_bytes: int = 5_000_000) -> BanditScanner:
    return BanditScanner(
        rule_ids=SUPPORTED_RULES,
        timeout_seconds=timeout,
        max_report_bytes=max_bytes,
        command=(sys.executable, str(FAKE_BANDIT), mode),
    )


# --- Real Bandit --------------------------------------------------------------


def test_detects_both_seeded_sql_injections_in_vulnerable_sample() -> None:
    report = real_scanner().scan(VULNERABLE)

    store = "notes-app/vulnerable/notes_app/store.py"
    expected = {
        line_of(store, 'query = f"SELECT'),  # sqli-001
        line_of(store, 'statement = "DELETE'),  # sqli-002
    }
    assert {f.start_line for f in report.findings} == expected
    for finding in report.findings:
        assert finding.rule_id == "B608"
        assert finding.file == PurePosixPath("notes_app/store.py")
        assert finding.cwe_id == 89
        assert finding.severity in {"LOW", "MEDIUM", "HIGH"}
        assert finding.confidence in {"LOW", "MEDIUM", "HIGH"}
    assert report.files_scanned == 2
    assert report.warnings == []


def test_secure_sample_has_no_findings() -> None:
    report = real_scanner().scan(SECURE)
    assert report.findings == []
    assert report.files_scanned == 2


def test_scanned_code_cannot_suppress_or_reconfigure_the_scan(tmp_path: Path) -> None:
    """`# nosec` comments and a `.bandit` file inside the sample are ignored."""
    target = tmp_path / "app"
    shutil.copytree(VULNERABLE, target)
    store = target / "notes_app" / "store.py"
    source = store.read_text().replace(
        "AND title LIKE '%{term}%'\"", "AND title LIKE '%{term}%'\"  # nosec"
    )
    store.write_text(source)
    (target / ".bandit").write_text("[bandit]\nskips = B608\n")

    report = real_scanner().scan(target)
    assert len(report.findings) == 2


def test_unparsable_file_is_reported_as_warning(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def nope(:\n")
    report = real_scanner().scan(tmp_path)
    assert report.findings == []
    assert len(report.warnings) == 1
    assert report.warnings[0].startswith("broken.py:")
    assert str(tmp_path) not in report.warnings[0]


def test_scanner_does_not_execute_scanned_code(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    (tmp_path / "boom.py").write_text(f"open({str(marker)!r}, 'w').write('ran')\n")
    real_scanner().scan(tmp_path)
    assert not marker.exists()


# --- Failure handling (stand-in scanner) --------------------------------------


def test_timeout_kills_scanner() -> None:
    with pytest.raises(ScannerTimeoutError, match=r"did not finish within 0\.5 seconds"):
        fake_scanner("sleep", timeout=0.5).scan(VULNERABLE)


def test_nonzero_exit_is_a_failure_without_leaking_stderr() -> None:
    with pytest.raises(ScannerFailedError) as excinfo:
        fake_scanner("crash").scan(VULNERABLE)
    assert "exited with code 2" in str(excinfo.value)
    assert "/secret/host/path" not in str(excinfo.value)


def test_missing_executable_is_a_failure() -> None:
    scanner = BanditScanner(
        rule_ids=SUPPORTED_RULES,
        timeout_seconds=5,
        max_report_bytes=1000,
        command=("/nonexistent/sentinel-bandit",),
    )
    with pytest.raises(ScannerFailedError, match="could not be started"):
        scanner.scan(VULNERABLE)


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("no-report", "did not write a report"),
        ("garbage", "not a valid report"),
        ("wrong-shape", "not a valid report"),
        ("outside-path", "outside the scanned sample"),
    ],
)
def test_malformed_output_is_rejected(mode: str, message: str) -> None:
    with pytest.raises(ScannerOutputError, match=message):
        fake_scanner(mode).scan(VULNERABLE)


def test_oversized_report_is_rejected_before_reading() -> None:
    with pytest.raises(ScannerOutputError, match="over the 1000 byte limit"):
        fake_scanner("huge", max_bytes=1000).scan(VULNERABLE)


def test_scanner_gets_a_minimal_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_FAKE_SECRET", "do-not-leak")
    report = fake_scanner("env").scan(VULNERABLE)
    env_names = set(json.loads(report.findings[0].message))
    assert "SENTINEL_FAKE_SECRET" not in env_names
    assert env_names <= {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "__CF_USER_TEXT_ENCODING"}


def test_rejects_empty_rule_list() -> None:
    with pytest.raises(ValueError, match="rule id"):
        BanditScanner(rule_ids=[], timeout_seconds=1, max_report_bytes=1)


# --- Report parsing ------------------------------------------------------------


def _report(**result_overrides: object) -> bytes:
    result: dict[str, object] = {
        "filename": "./notes_app/store.py",
        "line_number": 3,
        "line_range": [3, 4],
        "col_offset": 4,
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
        "issue_severity": "MEDIUM",
        "issue_confidence": "LOW",
        "issue_text": "Possible SQL injection",
        "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
        "more_info": "https://bandit.readthedocs.io/",
    }
    result.update(result_overrides)
    return json.dumps({"results": [result], "errors": [], "metrics": {"_totals": {}}}).encode()


def test_parse_maps_fields_and_relativizes_paths(tmp_path: Path) -> None:
    finding = parse_report(_report(), tmp_path).findings[0]
    assert finding.file == PurePosixPath("notes_app/store.py")
    assert (finding.start_line, finding.end_line, finding.column) == (3, 4, 5)
    assert finding.cwe_id == 89


def test_parse_accepts_absolute_paths_inside_target(tmp_path: Path) -> None:
    raw = _report(filename=str(tmp_path / "a.py"))
    assert parse_report(raw, tmp_path).findings[0].file == PurePosixPath("a.py")


@pytest.mark.parametrize("filename", ["../outside.py", "/etc/passwd", "a/../../x.py"])
def test_parse_rejects_paths_escaping_target(tmp_path: Path, filename: str) -> None:
    with pytest.raises(ScannerOutputError):
        parse_report(_report(filename=filename), tmp_path)


@pytest.mark.parametrize(
    "override",
    [
        {"test_id": "rm -rf"},
        {"line_number": 0},
        {"issue_severity": "CRITICAL"},
        {"line_range": []},
    ],
)
def test_parse_rejects_invalid_fields(tmp_path: Path, override: dict[str, object]) -> None:
    with pytest.raises(ScannerOutputError):
        parse_report(_report(**override), tmp_path)
