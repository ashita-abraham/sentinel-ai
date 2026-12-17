"""Security cases and candidate-patch verification.

Only ids are accepted. The exploit payloads, the code under test and the
checks are all bundled with Sentinel; a caller cannot submit code, payloads,
paths or URLs. A completed verification always returns HTTP 200 with a
report, including when the verdict is ERROR or INCONCLUSIVE: the report is the
evidence. Non-2xx responses are reserved for requests that could not start.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse

from sentinel_api.samples import UnknownSampleError
from sentinel_api.verification.catalog import UnknownCandidateError, UnknownCaseError
from sentinel_api.verification.models import (
    CaseList,
    VerificationError,
    VerificationErrorCode,
    VerificationErrorResponse,
    VerificationReport,
    VerificationRequest,
)
from sentinel_api.verification.service import VerificationBusyError, VerificationService

router = APIRouter(tags=["verification"])


def get_verification_service(request: Request) -> VerificationService:
    service: VerificationService = request.app.state.verification_service
    return service


_ERRORS: dict[int | str, dict[str, Any]] = {
    404: {"model": VerificationErrorResponse, "description": "Unknown sample, case or candidate"},
    429: {"model": VerificationErrorResponse, "description": "A verification is already running"},
}


def _error(status: int, code: VerificationErrorCode, message: str) -> JSONResponse:
    body = VerificationErrorResponse(error=VerificationError(code=code, message=message))
    return JSONResponse(status_code=status, content=body.model_dump(mode="json"))


@router.get("/security-cases", response_model=CaseList)
def list_security_cases(
    service: Annotated[VerificationService, Depends(get_verification_service)],
    sample_id: Annotated[str | None, Query(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")] = None,
) -> CaseList:
    """Seeded security cases with their bundled candidate patches and diffs."""
    return CaseList(cases=service.list_cases(sample_id))


@router.post("/verifications", response_model=VerificationReport, responses=_ERRORS)
def create_verification(
    body: VerificationRequest,
    service: Annotated[VerificationService, Depends(get_verification_service)],
) -> VerificationReport | JSONResponse:
    """Verify a bundled candidate patch against a security case.

    Runs static analysis, then the case's exploit checks and the app's
    legitimate-use checks against the original code and the candidate, each in
    a guarded child process, and returns the evidence with a verdict.
    """
    try:
        return service.verify(body.sample_id, body.case_id, body.candidate_id)
    except UnknownSampleError:
        return _error(404, "unknown_sample", "No sample app with that id.")
    except UnknownCaseError:
        return _error(
            404,
            "unknown_case",
            "No security case with that id for this sample. "
            "GET /api/security-cases lists valid ids.",
        )
    except UnknownCandidateError:
        return _error(404, "unknown_candidate", "No candidate patch with that id for this case.")
    except VerificationBusyError:
        return _error(
            429,
            "verification_busy",
            "Another verification is already running. Try again when it finishes.",
        )
