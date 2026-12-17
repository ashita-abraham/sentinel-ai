"""The verdict rules, one test per rule plus the precedence between them."""

import pytest

from sentinel_api.verification.models import Stage, StaticAnalysis, Verdict
from sentinel_api.verification.verdict import Evidence, evaluate
from tests.verification_helpers import baseline, regression, security, static


def _evidence(
    *,
    base: Stage | None = None,
    sec: Stage | None = None,
    reg: Stage | None = None,
    stat: StaticAnalysis | None = None,
    infra: list[str] | None = None,
    violations: list[str] | None = None,
) -> Evidence:
    return Evidence(
        baseline=base or baseline("violated", "held"),
        security=sec or security("held", "held"),
        regression=reg or regression("held", "held"),
        static=stat or static("passed"),
        infrastructure_errors=infra or [],
        policy_violations=violations or [],
    )


def test_all_required_checks_passing_is_verified() -> None:
    decision = evaluate(_evidence())
    assert decision.verdict == "VERIFIED"
    assert decision.summary == "Security and regression tests passed."
    assert len(decision.reasons) == 4


def test_infrastructure_failure_is_error_even_if_everything_else_passed() -> None:
    decision = evaluate(_evidence(infra=["runner crashed"]))
    assert decision.verdict == "ERROR"
    assert "runner crashed" in decision.reasons[0]


@pytest.mark.parametrize(
    "base",
    [
        baseline("held", "held"),  # exploit did not reproduce on the original
        baseline("violated", "violated"),  # legitimate use broken on the original
        baseline("timeout", "held"),
        baseline("not_run", "not_run"),
    ],
    ids=["exploit-not-reproduced", "functional-broken", "timeout", "not-run"],
)
def test_unestablished_baseline_is_inconclusive(base: Stage) -> None:
    assert evaluate(_evidence(base=base)).verdict == "INCONCLUSIVE"


def test_missing_original_finding_is_inconclusive() -> None:
    decision = evaluate(_evidence(stat=static("passed", original=False)))
    assert decision.verdict == "INCONCLUSIVE"
    assert "original finding" in decision.reasons[0]


def test_incomplete_static_analysis_is_inconclusive() -> None:
    assert evaluate(_evidence(stat=static("error"))).verdict == "INCONCLUSIVE"
    assert evaluate(_evidence(stat=static("not_run"))).verdict == "INCONCLUSIVE"


def test_exploit_still_working_is_rejected() -> None:
    decision = evaluate(_evidence(sec=security("held", "violated")))
    assert decision.verdict == "REJECTED"
    assert "exploit-1" in decision.reasons[0]


def test_clean_static_scan_never_rescues_a_working_exploit() -> None:
    decision = evaluate(_evidence(sec=security("violated"), stat=static("passed")))
    assert decision.verdict == "REJECTED"
    assert "scanner alone would have accepted" in decision.reasons[1]


@pytest.mark.parametrize(
    "stat",
    [static("failed", remaining=1), static("failed", introduced=1)],
    ids=["finding-remains", "finding-introduced"],
)
def test_remaining_or_new_static_findings_are_rejected(stat: StaticAnalysis) -> None:
    assert evaluate(_evidence(stat=stat)).verdict == "REJECTED"


def test_rejected_beats_regression() -> None:
    evidence = _evidence(sec=security("violated"), reg=regression("violated"))
    assert evaluate(evidence).verdict == "REJECTED"


def test_rejected_beats_an_incomplete_check() -> None:
    evidence = _evidence(sec=security("violated", "timeout"))
    assert evaluate(evidence).verdict == "REJECTED"


def test_broken_legitimate_behaviour_is_regression() -> None:
    decision = evaluate(_evidence(reg=regression("held", "violated")))
    assert decision.verdict == "REGRESSION"
    assert decision.summary == "The exploit is blocked, but legitimate functionality fails."
    assert "functional-1" in decision.reasons[0]


@pytest.mark.parametrize(
    ("sec", "reg"),
    [
        (security("held", "timeout"), regression("held")),
        (security("held", "error"), regression("held")),
        (security("held"), regression("held", "error")),
        (security("held"), regression("not_run")),
        (security("not_run"), regression("held")),
    ],
    ids=[
        "exploit-timeout",
        "exploit-error",
        "functional-error",
        "regression-not-run",
        "sec-not-run",
    ],
)
def test_incomplete_candidate_checks_are_inconclusive(sec: Stage, reg: Stage) -> None:
    assert evaluate(_evidence(sec=sec, reg=reg)).verdict == "INCONCLUSIVE"


def test_incomplete_security_beats_regression() -> None:
    """A regression is only reported once the exploit is known to be blocked."""
    evidence = _evidence(sec=security("timeout"), reg=regression("violated"))
    assert evaluate(evidence).verdict == "INCONCLUSIVE"


def test_policy_violation_is_inconclusive() -> None:
    decision = evaluate(_evidence(violations=["socket.connect"]))
    assert decision.verdict == "INCONCLUSIVE"
    assert "socket.connect" in decision.reasons[0]


def test_empty_stages_can_never_be_verified() -> None:
    decision = evaluate(_evidence(sec=security(), reg=regression()))
    assert decision.verdict == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "evidence",
    [
        _evidence(stat=static("passed"), sec=security("violated")),
        _evidence(stat=static("passed"), sec=security()),
        _evidence(stat=static("passed"), sec=security("error")),
        _evidence(stat=static("passed"), base=baseline("held", "held")),
    ],
)
def test_static_scan_alone_never_yields_verified(evidence: Evidence) -> None:
    verdict: Verdict = evaluate(evidence).verdict
    assert verdict != "VERIFIED"
