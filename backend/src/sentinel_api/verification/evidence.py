"""Evidence collection: turn raw harness reports into checked, labelled stages.

The harness reports what happened; this module decides what that *means* for
each stage, and is strict about completeness:

* every requested check must appear exactly once; a missing check becomes
  ``not_run`` (incomplete evidence, never a silent pass);
* a result for a check that was not requested, a duplicate, or a check whose
  kind does not match the catalog is treated as a malformed report
  (``MalformedEvidenceError``), which the service turns into ERROR.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from sentinel_api.verification.models import CheckKind, CheckResult, CheckTarget, Stage
from sentinel_api.verification.runner import HarnessCheckResult, HarnessReport


class MalformedEvidenceError(ValueError):
    """The harness report does not match the job it was given."""


@dataclass(frozen=True)
class RequiredCheck:
    check_id: str
    kind: CheckKind
    expected: Literal["held", "violated"]


def collect(
    report: HarnessReport | None,
    required: Sequence[RequiredCheck],
    target: CheckTarget,
    missing_reason: str,
) -> list[CheckResult]:
    """Match a harness report against the checks that were required of it.

    ``report`` is None when the run produced no usable report (for example it
    timed out); every required check is then ``not_run`` with ``missing_reason``.
    """
    by_id: dict[str, HarnessCheckResult] = {}
    if report is not None:
        requested = {check.check_id for check in required}
        for result in report.results:
            if result.check_id not in requested:
                raise MalformedEvidenceError(f"unexpected result for check {result.check_id}")
            if result.check_id in by_id:
                raise MalformedEvidenceError(f"duplicate result for check {result.check_id}")
            by_id[result.check_id] = result

    checks: list[CheckResult] = []
    for needed in required:
        found = by_id.get(needed.check_id)
        if found is None:
            checks.append(
                CheckResult(
                    check_id=needed.check_id,
                    name=needed.check_id,
                    description="",
                    kind=needed.kind,
                    target=target,
                    payload=None,
                    expected=needed.expected,
                    outcome="not_run",
                    as_expected=False,
                    observation="",
                    error=missing_reason if report is None else "No result was reported.",
                    duration_ms=None,
                )
            )
            continue
        result = found
        if result.kind is not None and result.kind != needed.kind:
            raise MalformedEvidenceError(
                f"check {needed.check_id} reported kind {result.kind}, expected {needed.kind}"
            )
        checks.append(
            CheckResult(
                check_id=needed.check_id,
                name=result.name or needed.check_id,
                description=result.description or "",
                kind=needed.kind,
                target=target,
                payload=result.payload,
                expected=needed.expected,
                outcome=result.status,
                as_expected=result.status == needed.expected,
                observation=result.observation,
                error=result.error,
                duration_ms=result.duration_ms,
            )
        )
    return checks


_DEFINITIVE = ("held", "violated")


def build_stage(checks: list[CheckResult], noun: str) -> Stage:
    """Summarise a stage. ``failed`` beats ``incomplete``: a definitive wrong
    outcome is stronger evidence than a check that did not finish."""
    unexpected = [c for c in checks if c.outcome in _DEFINITIVE and not c.as_expected]
    incomplete = [c for c in checks if c.outcome not in _DEFINITIVE]
    good = len(checks) - len(unexpected) - len(incomplete)
    if not checks:
        status: Literal["passed", "failed", "incomplete", "not_run"] = "not_run"
        summary = f"No {noun} were run"
    elif unexpected:
        status = "failed"
        summary = f"{len(unexpected)} of {len(checks)} {noun} did not behave as required"
    elif incomplete:
        nothing_ran = good == 0 and all(c.outcome == "not_run" for c in incomplete)
        status = "not_run" if nothing_ran else "incomplete"
        summary = f"{len(incomplete)} of {len(checks)} {noun} did not complete"
    else:
        status = "passed"
        summary = f"All {len(checks)} {noun} behaved as required"
    return Stage(
        status=status,
        summary=summary,
        total=len(checks),
        as_expected=good,
        unexpected=len(unexpected),
        incomplete=len(incomplete),
        checks=checks,
    )
