"""Evidence collection: completeness and malformed-report detection."""

from typing import Any

import pytest

from sentinel_api.verification.evidence import (
    MalformedEvidenceError,
    RequiredCheck,
    build_stage,
    collect,
)
from sentinel_api.verification.runner import HarnessReport

REQUIRED = [
    RequiredCheck("exploit-a", "exploit", "held"),
    RequiredCheck("functional-a", "functional", "held"),
]


def _result(check_id: str, status: str = "held", kind: str | None = None) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "name": f"name of {check_id}",
        "description": "",
        "kind": kind or check_id.split("-")[0],
        "payload": None,
        "status": status,
        "observation": "observed",
        "error": None,
        "duration_ms": 3,
    }


def _report(*results: dict[str, Any]) -> HarnessReport:
    return HarnessReport.model_validate(
        {
            "protocol": 1,
            "python_version": "3.13.0",
            "limits_applied": [],
            "limits_unavailable": [],
            "fatal": None,
            "results": list(results),
            "policy_violations": [],
        }
    )


def test_collects_results_in_required_order() -> None:
    report = _report(_result("functional-a"), _result("exploit-a", "violated"))
    checks = collect(report, REQUIRED, "candidate", "")
    assert [c.check_id for c in checks] == ["exploit-a", "functional-a"]
    assert checks[0].outcome == "violated" and not checks[0].as_expected
    assert checks[1].as_expected and checks[1].name == "name of functional-a"


def test_missing_results_become_not_run() -> None:
    checks = collect(_report(_result("exploit-a")), REQUIRED, "candidate", "")
    assert checks[1].outcome == "not_run"
    assert checks[1].error == "No result was reported."
    assert build_stage(checks, "checks").status == "incomplete"


def test_no_report_marks_every_check_not_run_with_the_reason() -> None:
    checks = collect(None, REQUIRED, "original", "The run timed out")
    assert {c.outcome for c in checks} == {"not_run"}
    assert {c.error for c in checks} == {"The run timed out"}
    assert build_stage(checks, "checks").status == "not_run"


@pytest.mark.parametrize(
    ("results", "match"),
    [
        ([_result("exploit-a"), _result("exploit-a")], "duplicate"),
        ([_result("exploit-a"), _result("surprise-check", kind="exploit")], "unexpected"),
        ([_result("exploit-a", kind="functional")], "kind"),
    ],
)
def test_malformed_reports_are_rejected(results: list[dict[str, Any]], match: str) -> None:
    with pytest.raises(MalformedEvidenceError, match=match):
        collect(_report(*results), REQUIRED, "candidate", "")


def test_stage_status_precedence() -> None:
    def stage(*statuses: str) -> str:
        report = _report(*(_result(f"exploit-{i}", s) for i, s in enumerate(statuses)))
        required = [RequiredCheck(f"exploit-{i}", "exploit", "held") for i in range(len(statuses))]
        return build_stage(collect(report, required, "candidate", ""), "checks").status

    assert stage("held", "held") == "passed"
    assert stage("held", "violated") == "failed"
    assert stage("violated", "timeout") == "failed"  # a definitive failure wins
    assert stage("held", "error") == "incomplete"
    assert build_stage([], "checks").status == "not_run"
