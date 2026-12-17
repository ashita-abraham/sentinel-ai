"""HTTP contract for /api/security-cases and /api/verifications."""

import tempfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sentinel_api.verification.models import CaseList, VerificationReport
from tests.conftest import SAMPLES_DIR


def _verify(client: TestClient, **body: Any) -> Any:
    payload = {
        "sample_id": "notes-app-vulnerable",
        "case_id": "sqli-001",
        "candidate_id": "sqli-001-parameterized",
    }
    payload.update(body)
    return client.post("/api/verifications", json=payload)


def test_lists_security_cases_with_candidates(client: TestClient) -> None:
    response = client.get("/api/security-cases", params={"sample_id": "notes-app-vulnerable"})
    assert response.status_code == 200
    cases = CaseList.model_validate(response.json()).cases
    assert [c.id for c in cases] == ["sqli-001", "sqli-002"]
    assert all(len(c.candidates) == 3 for c in cases)
    assert cases[0].cwe_url == "https://cwe.mitre.org/data/definitions/89.html"
    assert str(SAMPLES_DIR) not in response.text
    assert "source_dir" not in response.text


def test_security_cases_reject_malformed_sample_filter(client: TestClient) -> None:
    response = client.get("/api/security-cases", params={"sample_id": "../etc"})
    assert response.status_code == 422


def test_verification_returns_a_validated_report(client: TestClient) -> None:
    response = _verify(client)
    assert response.status_code == 200
    report = VerificationReport.model_validate(response.json())
    assert report.verdict == "VERIFIED"
    assert report.case.id == "sqli-001"
    assert report.candidate.id == "sqli-001-parameterized"
    assert report.candidate.origin == "bundled_reference"
    assert str(SAMPLES_DIR) not in response.text
    assert tempfile.gettempdir() not in response.text


def test_failing_patch_still_returns_200_with_the_evidence(client: TestClient) -> None:
    response = _verify(client, candidate_id="sqli-001-template-replace")
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "REJECTED"
    assert body["static_analysis"]["status"] == "passed"


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"sample_id": "unknown-sample"}, "unknown_sample"),
        ({"case_id": "sqli-999"}, "unknown_case"),
        ({"sample_id": "notes-app-secure"}, "unknown_case"),
        ({"candidate_id": "sqli-002-int-parameterized"}, "unknown_candidate"),
        ({"candidate_id": "does-not-exist"}, "unknown_candidate"),
    ],
)
def test_unknown_ids_are_404(client: TestClient, body: dict[str, str], code: str) -> None:
    response = _verify(client, **body)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == code


@pytest.mark.parametrize(
    "body",
    [
        {"case_id": "../../etc/passwd"},
        {"candidate_id": "/var/evil"},
        {"sample_id": "https://github.com/x/y"},
        {"candidate_id": "UPPER"},
        {"payload": "' OR 1=1 --"},
        {"code": "import os"},
    ],
)
def test_invalid_requests_are_422(client: TestClient, body: dict[str, str]) -> None:
    assert _verify(client, **body).status_code == 422


def test_missing_fields_are_422(client: TestClient) -> None:
    response = client.post("/api/verifications", json={"sample_id": "notes-app-vulnerable"})
    assert response.status_code == 422


def test_busy_verifier_returns_429(client: TestClient) -> None:
    service = client.app.state.verification_service  # type: ignore[attr-defined]
    assert service._lock.acquire()
    try:
        response = _verify(client)
    finally:
        service._lock.release()
    assert response.status_code == 429
    assert response.json()["error"]["code"] == "verification_busy"


def test_openapi_documents_the_verification_endpoints(client: TestClient) -> None:
    paths = client.get("/api/openapi.json").json()["paths"]
    assert "/api/verifications" in paths
    assert "/api/security-cases" in paths
