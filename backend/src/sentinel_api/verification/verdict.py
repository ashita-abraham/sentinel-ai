"""Verdict rules: turn collected evidence into one verdict, with reasons.

A pure function with no I/O, so every rule is unit-tested directly
(``tests/test_verdict.py``). Rules are evaluated in order; the first that
matches decides the verdict:

1. ERROR         an infrastructure step failed: the runner could not start,
                 crashed or returned a malformed report; the scanner failed;
                 fixture files were missing or unsafe.
2. INCONCLUSIVE  the baseline is not established: an exploit check did not
                 reproduce against the ORIGINAL code, a legitimate-use check
                 failed on the original, the baseline run was incomplete, the
                 static scan was incomplete, or the scanner did not report the
                 original finding. Without a working exploit, "the exploit is
                 blocked" proves nothing.
3. REJECTED      an exploit check still succeeds against the candidate.
4. REJECTED      static analysis still reports the finding in the target
                 function, or reports a finding the original did not have.
5. INCONCLUSIVE  a candidate check errored, timed out or did not run, or the
                 run tripped the execution policy.
6. REGRESSION    the exploits are blocked but a legitimate-use check fails.
7. VERIFIED      every exploit check is blocked, every legitimate-use check
                 holds, static analysis passed, and each stage ran at least
                 one check.
8. INCONCLUSIVE  fallback; unreachable with well-formed evidence, kept so
                 that a gap in these rules can never produce VERIFIED.

A clean static scan alone can never produce VERIFIED: rule 7 requires the
security and regression stages to have passed with at least one check each.
"""

from dataclasses import dataclass

from sentinel_api.verification.models import Stage, StaticAnalysis, Verdict


@dataclass(frozen=True)
class Evidence:
    baseline: Stage
    security: Stage
    regression: Stage
    static: StaticAnalysis
    infrastructure_errors: list[str]
    policy_violations: list[str]


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    summary: str
    reasons: list[str]


SUMMARIES: dict[Verdict, str] = {
    "VERIFIED": "Security and regression tests passed.",
    "REJECTED": "The vulnerability is still present in the candidate patch.",
    "REGRESSION": "The exploit is blocked, but legitimate functionality fails.",
    "INCONCLUSIVE": "Verification could not establish a reliable result.",
    "ERROR": "A verification infrastructure failure occurred.",
}


def _decision(verdict: Verdict, reasons: list[str]) -> Decision:
    return Decision(verdict=verdict, summary=SUMMARIES[verdict], reasons=reasons)


def _unexpected(stage: Stage) -> list[str]:
    return [check.check_id for check in stage.checks if not check.as_expected]


def evaluate(evidence: Evidence) -> Decision:
    baseline, security, regression, static = (
        evidence.baseline,
        evidence.security,
        evidence.regression,
        evidence.static,
    )

    # 1. Infrastructure failures.
    if evidence.infrastructure_errors:
        return _decision(
            "ERROR",
            [f"Infrastructure failure: {error}" for error in evidence.infrastructure_errors],
        )

    # 2. The baseline must show the vulnerability is real before a fix can be judged.
    if baseline.status != "passed":
        return _decision(
            "INCONCLUSIVE",
            [
                "The baseline was not established on the original code "
                f"({baseline.summary}). Checks with unexpected or missing results: "
                + ", ".join(_unexpected(baseline) or ["none ran"])
                + "."
            ],
        )
    if static.status in ("error", "not_run"):
        return _decision("INCONCLUSIVE", [f"Static analysis is incomplete: {static.summary}"])
    if not static.original_findings:
        return _decision(
            "INCONCLUSIVE",
            [
                "Static analysis did not report the original finding in the target "
                "function, so the patch cannot be tied to the finding."
            ],
        )

    # 3. A reproduced exploit against the candidate is decisive.
    if security.status == "failed":
        still_working = [c.check_id for c in security.checks if c.outcome == "violated"]
        reasons = [
            f"Exploit checks still succeed against the candidate: {', '.join(still_working)}."
        ]
        if static.status == "passed":
            reasons.append(
                "Static analysis reports no remaining finding: the scanner alone would have "
                "accepted this patch."
            )
        elif static.status == "failed":
            reasons.append(static.summary)
        return _decision("REJECTED", reasons)

    # 4. Remaining or newly introduced scanner findings.
    if static.status == "failed":
        return _decision("REJECTED", [static.summary])

    # 5. Anything incomplete on the candidate side.
    incomplete: list[str] = []
    if security.status != "passed":
        incomplete.append(f"Security stage is {security.status} ({security.summary}).")
    if regression.status in ("incomplete", "not_run"):
        incomplete.append(f"Regression stage is {regression.status} ({regression.summary}).")
    if evidence.policy_violations:
        incomplete.append(
            "The run attempted actions blocked by the execution policy: "
            + "; ".join(evidence.policy_violations)
            + "."
        )
    if incomplete:
        return _decision("INCONCLUSIVE", incomplete)

    # 6. Exploits blocked, but legitimate behaviour broke.
    if regression.status == "failed":
        return _decision(
            "REGRESSION",
            [
                "All exploit checks are blocked, but legitimate-use checks fail: "
                + ", ".join(_unexpected(regression))
                + "."
            ],
        )

    # 7. Everything required passed.
    if (
        security.status == "passed"
        and regression.status == "passed"
        and static.status == "passed"
        and security.total > 0
        and regression.total > 0
    ):
        return _decision(
            "VERIFIED",
            [
                f"All {baseline.total} baseline checks behaved as expected on the original "
                "code: the exploits reproduced and legitimate use worked.",
                f"All {security.total} exploit checks are blocked by the candidate.",
                f"All {regression.total} legitimate-use checks still pass.",
                "Static analysis no longer reports the finding and reports no new findings.",
            ],
        )

    # 8. Defensive fallback.
    return _decision("INCONCLUSIVE", ["The evidence did not satisfy any verdict rule."])
