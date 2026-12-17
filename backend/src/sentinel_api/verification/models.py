"""Public shapes for security cases and verification reports.

Vocabulary used throughout (see docs/verification.md):

* **Static detection**: a scanner rule matched a code pattern.
* **Reproduced exploitability**: an exploit check was run against the original
  code and the malicious input changed the SQL operation.
* **Patch validation**: the same exploit checks were run against the candidate
  patch and the input no longer changed the operation.
* **Regression testing**: legitimate-use checks still pass on the candidate.
* **Verified remediation**: all of the above, plus no remaining or new scanner
  findings. Only then is the verdict ``VERIFIED``.
"""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from sentinel_api.scanning.models import SampleSummary, ScannerInfo

_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{0,63}$"

Verdict = Literal["VERIFIED", "REJECTED", "REGRESSION", "INCONCLUSIVE", "ERROR"]
CheckKind = Literal["exploit", "functional"]
CheckTarget = Literal["original", "candidate"]
# held: the property the check states was true. violated: it was false.
# error/timeout: the check did not finish normally. not_run: no result exists.
CheckOutcome = Literal["held", "violated", "error", "timeout", "not_run"]
StageStatus = Literal["passed", "failed", "incomplete", "not_run"]
StaticStatus = Literal["passed", "failed", "error", "not_run"]


class CandidateSummary(BaseModel):
    id: str
    name: str
    description: str
    origin: Literal["bundled_reference"] = Field(
        default="bundled_reference",
        description="Where the patch came from. Only hand-written bundled fixtures exist so far.",
    )


class CandidateDetail(CandidateSummary):
    diff: str = Field(description="Unified diff from the original sample to this candidate")


class CaseSummary(BaseModel):
    id: str
    app: str
    title: str
    summary: str
    cwe_id: int
    cwe_url: str
    rule_id: str
    file: str
    function: str


class CaseDetail(CaseSummary):
    sample_id: str
    candidates: list[CandidateDetail]


class CaseList(BaseModel):
    cases: list[CaseDetail]


class VerificationRequest(BaseModel):
    model_config = {"extra": "forbid"}

    sample_id: str = Field(pattern=_ID_PATTERN)
    case_id: str = Field(pattern=_ID_PATTERN)
    candidate_id: str = Field(pattern=_ID_PATTERN)


class CheckResult(BaseModel):
    check_id: str
    name: str
    description: str
    kind: CheckKind
    target: CheckTarget
    payload: str | None = Field(description="The fixed malicious input, for exploit checks")
    expected: Literal["held", "violated"] = Field(
        description="Outcome this stage requires. Exploits must be 'violated' on the original "
        "(they reproduce) and 'held' on the candidate (they are blocked)."
    )
    outcome: CheckOutcome
    as_expected: bool
    observation: str
    error: str | None
    duration_ms: int | None = Field(ge=0)


class Stage(BaseModel):
    status: StageStatus
    summary: str
    total: int = Field(ge=0)
    as_expected: int = Field(ge=0)
    unexpected: int = Field(ge=0, description="Checks that finished with the wrong outcome")
    incomplete: int = Field(ge=0, description="Checks that errored, timed out or did not run")
    checks: list[CheckResult]


class StaticFinding(BaseModel):
    finding_id: str
    rule_id: str
    file: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    function: str | None
    code: str


class StaticAnalysis(BaseModel):
    status: StaticStatus
    summary: str
    scanner: ScannerInfo | None
    original_findings: list[StaticFinding] = Field(
        description="Findings in the target function of the original code"
    )
    remaining_findings: list[StaticFinding] = Field(
        description="Findings still in the target function of the candidate"
    )
    introduced_findings: list[StaticFinding] = Field(
        description="Candidate findings with no matching finding in the original"
    )
    unrelated_findings: int = Field(
        ge=0, description="Pre-existing findings outside the target function, unchanged"
    )


class FindingReference(BaseModel):
    finding_id: str
    rule_id: str
    file: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    function: str | None


class ExecutionEnvironment(BaseModel):
    isolation: Literal["child_process"] = Field(
        default="child_process",
        description="A separate Python process with guards. Not a security sandbox.",
    )
    python_version: str | None
    run_timeout_seconds: float
    check_timeout_seconds: float
    resource_limits: list[str]
    unavailable_limits: list[str]
    guards: list[str]
    workspace_removed: bool


class VerificationReport(BaseModel):
    verification_id: UUID
    status: Literal["completed"]
    sample: SampleSummary
    case: CaseSummary
    candidate: CandidateSummary
    finding: FindingReference | None = Field(
        description="The scanner finding in the original code this case corresponds to"
    )
    started_at: datetime
    completed_at: datetime
    duration_ms: int = Field(ge=0)
    verdict: Verdict
    verdict_summary: str
    reasons: list[str] = Field(description="Why the verdict rules produced this verdict")
    baseline: Stage = Field(description="Checks against the ORIGINAL code: exploits must reproduce")
    security: Stage = Field(description="Exploit checks against the candidate: must be blocked")
    regression: Stage = Field(description="Legitimate-use checks against the candidate")
    static_analysis: StaticAnalysis
    errors: list[str]
    limitations: list[str]
    environment: ExecutionEnvironment


VerificationErrorCode = Literal[
    "unknown_sample",
    "unknown_case",
    "unknown_candidate",
    "verification_busy",
]


class VerificationError(BaseModel):
    code: VerificationErrorCode
    message: str


class VerificationErrorResponse(BaseModel):
    error: VerificationError
