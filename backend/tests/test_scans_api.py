"""HTTP contract for /api/samples and /api/scans.

Happy-path tests use the real Bandit scanner end to end. Failure tests swap
the app's scan service for one wired to a stand-in scanner.
"""

import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sentinel_api.config import Settings
from sentinel_api.main import create_app
from sentinel_api.scanning.bandit import BanditScanner, ScanReport
from sentinel_api.scanning.guidance import SUPPORTED_RULES
from sentinel_api.scanning.models import ScanResult
from sentinel_api.scanning.service import ScanService
from tests.conftest import FAKE_BANDIT, SAMPLES_DIR, line_of


def _scan(client: TestClient, sample_id: str) -> Any:
    return client.post("/api/scans", json={"sample_id": sample_id})


def _client_with_scanner(settings: Settings, scanner: Any) -> TestClient:
    app = create_app(settings)
    app.state.scan_service = ScanService(samples_dir=SAMPLES_DIR, scanner=scanner)
    return TestClient(app)


class RecordingScanner:
    """Fails the test if a scan reaches the scanner when it should not."""

    name = "bandit"
    rule_ids = SUPPORTED_RULES

    def __init__(self) -> None:
        self.calls: list[Path] = []

    def version(self) -> str:
        return "0.0-test"

    def scan(self, target: Path) -> ScanReport:
        self.calls.append(target)
        return ScanReport(findings=[], files_scanned=0, warnings=[])


@pytest.fixture
def recording(settings: Settings) -> Iterator[tuple[TestClient, RecordingScanner]]:
    scanner = RecordingScanner()
    with _client_with_scanner(settings, scanner) as client:
        yield client, scanner


# --- Samples ---------------------------------------------------------------------


def test_lists_allowlisted_samples_without_paths(client: TestClient) -> None:
    response = client.get("/api/samples")
    assert response.status_code == 200
    samples = response.json()["samples"]
    assert {s["id"] for s in samples} == {"notes-app-vulnerable", "notes-app-secure"}
    assert "source_dir" not in samples[0]
    assert str(SAMPLES_DIR) not in response.text


# --- Real scans ------------------------------------------------------------------


def test_scan_of_vulnerable_sample_returns_real_findings(client: TestClient) -> None:
    response = _scan(client, "notes-app-vulnerable")
    assert response.status_code == 200
    result = ScanResult.model_validate(response.json())

    assert result.status == "completed"
    assert result.sample.id == "notes-app-vulnerable"
    assert result.scanner.name == "bandit"
    assert result.scanner.version  # real installed version, e.g. "1.9.4"
    assert result.scanner.rules == ["B608"]
    assert result.total_findings == len(result.findings) == 2
    assert result.severity_counts == {
        "high": sum(f.severity == "high" for f in result.findings),
        "medium": sum(f.severity == "medium" for f in result.findings),
        "low": sum(f.severity == "low" for f in result.findings),
    }
    assert result.completed_at >= result.started_at

    store = "notes-app/vulnerable/notes_app/store.py"
    lines = [f.location.start_line for f in result.findings]
    assert lines == [line_of(store, 'query = f"SELECT'), line_of(store, 'statement = "DELETE')]
    # Each seeded finding is linked to the security case that can verify a fix for it.
    assert [f.verification_case_id for f in result.findings] == ["sqli-001", "sqli-002"]

    for finding in result.findings:
        assert finding.category.id == "sql-injection"
        assert finding.category.cwe_id == 89
        assert finding.rule.rule_id == "B608"
        assert finding.location.file == "notes_app/store.py"
        assert finding.exploitability == "not_assessed"
        assert finding.remediation.steps
        assert finding.id.startswith("F-")
        flagged = [line for line in finding.evidence if line.flagged]
        assert [line.number for line in flagged] == [finding.location.start_line]
    first_flagged = next(line for line in result.findings[0].evidence if line.flagged)
    assert 'f"SELECT' in first_flagged.text

    assert str(SAMPLES_DIR) not in response.text


def test_scan_of_secure_sample_has_no_findings(client: TestClient) -> None:
    response = _scan(client, "notes-app-secure")
    assert response.status_code == 200
    body = response.json()
    assert body["total_findings"] == 0
    assert body["findings"] == []
    assert body["files_scanned"] == 2


def test_finding_ids_are_stable_across_scans(client: TestClient) -> None:
    first = [f["id"] for f in _scan(client, "notes-app-vulnerable").json()["findings"]]
    second = [f["id"] for f in _scan(client, "notes-app-vulnerable").json()["findings"]]
    assert first == second
    assert len(set(first)) == 2


def test_each_scan_gets_a_new_scan_id(client: TestClient) -> None:
    a = _scan(client, "notes-app-secure").json()["scan_id"]
    b = _scan(client, "notes-app-secure").json()["scan_id"]
    assert a != b


# --- Input validation: nothing below may reach the scanner -------------------------


def test_unknown_sample_is_404(recording: tuple[TestClient, RecordingScanner]) -> None:
    client, scanner = recording
    response = _scan(client, "not-a-sample")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "unknown_sample"
    assert response.json()["error"]["status"] == "failed"
    assert scanner.calls == []


@pytest.mark.parametrize(
    "sample_id",
    [
        "../../etc/passwd",
        "notes-app/vulnerable",
        "/etc",
        "..",
        "notes-app-vulnerable/../../",
        "%2e%2e%2f",
        "https://github.com/someone/repo",
        "git@github.com:someone/repo.git",
        "file:///etc/passwd",
        "notes-app-vulnerable; rm -rf /",
        "$(id)",
        "",
        "a" * 65,
        "Notes-App-Vulnerable",
    ],
)
def test_paths_urls_and_shell_syntax_are_rejected(
    recording: tuple[TestClient, RecordingScanner], sample_id: str
) -> None:
    client, scanner = recording
    response = _scan(client, sample_id)
    assert response.status_code in {404, 422}
    assert scanner.calls == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"sample_id": 123},
        {"sample_id": None},
        {"sample_id": "notes-app-vulnerable", "path": "/etc"},
        {"sample_id": "notes-app-vulnerable", "repo_url": "https://github.com/x/y"},
        ["notes-app-vulnerable"],
    ],
)
def test_malformed_requests_are_422(
    recording: tuple[TestClient, RecordingScanner], body: object
) -> None:
    client, scanner = recording
    assert client.post("/api/scans", json=body).status_code == 422
    assert scanner.calls == []


def test_scans_only_accept_post(client: TestClient) -> None:
    assert client.get("/api/scans").status_code == 405


def test_scan_rejects_foreign_host_header(client: TestClient) -> None:
    response = client.post(
        "/api/scans",
        json={"sample_id": "notes-app-secure"},
        headers={"Host": "attacker.example"},
    )
    assert response.status_code == 400


# --- Scanner failures --------------------------------------------------------------


def _fake(mode: str, timeout: float = 10) -> BanditScanner:
    return BanditScanner(
        rule_ids=SUPPORTED_RULES,
        timeout_seconds=timeout,
        max_report_bytes=1_000_000,
        command=(sys.executable, str(FAKE_BANDIT), mode),
    )


@pytest.mark.parametrize(
    ("mode", "status", "code"),
    [
        ("sleep", 504, "scanner_timeout"),
        ("crash", 502, "scanner_failed"),
        ("garbage", 502, "scanner_output_invalid"),
        ("outside-path", 502, "scanner_output_invalid"),
    ],
)
def test_scanner_failures_map_to_structured_errors(
    settings: Settings, mode: str, status: int, code: str
) -> None:
    with _client_with_scanner(settings, _fake(mode, timeout=0.5)) as client:
        response = _scan(client, "notes-app-vulnerable")
    assert response.status_code == status
    error = response.json()["error"]
    assert error["code"] == code
    assert error["status"] == "failed"
    assert error["scan_id"]
    assert "/secret/host/path" not in response.text
    assert str(SAMPLES_DIR) not in response.text


def test_unexpected_scanner_exception_gets_generic_message(settings: Settings) -> None:
    class Exploding(RecordingScanner):
        def scan(self, target: Path) -> ScanReport:
            raise KeyError(str(target))

    with _client_with_scanner(settings, Exploding()) as client:
        response = _scan(client, "notes-app-vulnerable")
    assert response.status_code == 502
    assert response.json()["error"]["message"] == "The scanner failed."
    assert str(SAMPLES_DIR) not in response.text


def test_missing_sample_directory_is_reported_without_paths(tmp_path: Path) -> None:
    settings = Settings(environment="test", allowed_hosts=["testserver"], samples_dir=tmp_path)
    with TestClient(create_app(settings)) as client:
        response = _scan(client, "notes-app-vulnerable")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "sample_unavailable"
    assert str(tmp_path) not in response.text


def test_second_concurrent_scan_is_rejected(settings: Settings) -> None:
    started = threading.Event()
    release = threading.Event()

    class Blocking(RecordingScanner):
        def scan(self, target: Path) -> ScanReport:
            started.set()
            release.wait(timeout=5)
            return super().scan(target)

    with _client_with_scanner(settings, Blocking()) as client:
        results: list[int] = []
        worker = threading.Thread(
            target=lambda: results.append(_scan(client, "notes-app-secure").status_code)
        )
        worker.start()
        assert started.wait(timeout=5)
        busy = _scan(client, "notes-app-secure")
        release.set()
        worker.join(timeout=5)

    assert busy.status_code == 429
    assert busy.json()["error"]["code"] == "scanner_busy"
    assert results == [200]
