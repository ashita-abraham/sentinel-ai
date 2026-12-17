"""Builders for verification evidence used by unit tests."""

from typing import Literal

from sentinel_api.verification.evidence import build_stage
from sentinel_api.verification.models import (
    CheckKind,
    CheckOutcome,
    CheckResult,
    CheckTarget,
    Stage,
    StaticAnalysis,
    StaticFinding,
    StaticStatus,
)

ORIGINAL_FINDING = StaticFinding(
    finding_id="F-000000000001",
    rule_id="B608",
    file="notes_app/store.py",
    start_line=47,
    end_line=47,
    function="search_notes",
    code="query = f'...'",
)


def check(
    check_id: str,
    kind: CheckKind,
    outcome: CheckOutcome,
    *,
    target: CheckTarget = "candidate",
    expected: Literal["held", "violated"] = "held",
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        name=check_id,
        description="",
        kind=kind,
        target=target,
        payload=None,
        expected=expected,
        outcome=outcome,
        as_expected=outcome == expected,
        observation="",
        error="boom" if outcome in ("error", "timeout") else None,
        duration_ms=1,
    )


def baseline(exploit: CheckOutcome, *functional: CheckOutcome) -> Stage:
    """Baseline stage: one exploit check (expected violated) and functional checks."""
    checks = [check("exploit", "exploit", exploit, target="original", expected="violated")]
    checks += [
        check(f"functional-{i}", "functional", o, target="original")
        for i, o in enumerate(functional)
    ]
    return build_stage(checks, "baseline checks")


def security(*outcomes: CheckOutcome) -> Stage:
    return build_stage(
        [check(f"exploit-{i}", "exploit", o) for i, o in enumerate(outcomes)], "exploit checks"
    )


def regression(*outcomes: CheckOutcome) -> Stage:
    return build_stage(
        [check(f"functional-{i}", "functional", o) for i, o in enumerate(outcomes)],
        "legitimate-use checks",
    )


def static(
    status: StaticStatus = "passed",
    *,
    original: bool = True,
    remaining: int = 0,
    introduced: int = 0,
) -> StaticAnalysis:
    return StaticAnalysis(
        status=status,
        summary=f"static {status}",
        scanner=None,
        original_findings=[ORIGINAL_FINDING] if original else [],
        remaining_findings=[ORIGINAL_FINDING] * remaining,
        introduced_findings=[ORIGINAL_FINDING] * introduced,
        unrelated_findings=0,
    )
