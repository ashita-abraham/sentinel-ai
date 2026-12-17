"""Starts a static security scan of one allowlisted sample app."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from sentinel_api.samples import SampleUnavailableError, UnknownSampleError
from sentinel_api.scanning.bandit import ScannerError, ScannerOutputError, ScannerTimeoutError
from sentinel_api.scanning.models import (
    ScanError,
    ScanErrorCode,
    ScanErrorResponse,
    ScanRequest,
    ScanResult,
)
from sentinel_api.scanning.service import ScanBusyError, ScanFailedError, ScanService

router = APIRouter(tags=["scans"])


def get_scan_service(request: Request) -> ScanService:
    service: ScanService = request.app.state.scan_service
    return service


_ERRORS: dict[int | str, dict[str, Any]] = {
    status: {"model": ScanErrorResponse, "description": description}
    for status, description in (
        (404, "Unknown sample id"),
        (429, "Another scan is already running"),
        (500, "Sample directory missing or failed safety checks"),
        (502, "Scanner failed or produced invalid output"),
        (504, "Scanner timed out"),
    )
}


def _error(status: int, error: ScanError) -> JSONResponse:
    body = ScanErrorResponse(error=error).model_dump(mode="json")
    return JSONResponse(status_code=status, content=body)


@router.post("/scans", response_model=ScanResult, responses=_ERRORS)
def create_scan(
    body: ScanRequest,
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanResult | JSONResponse:
    """Scan a bundled sample app with Bandit and return the findings.

    Runs synchronously and returns the completed result. The sample's code is
    parsed, never executed. Error messages never include host filesystem paths.
    """
    try:
        return service.scan(body.sample_id)
    except UnknownSampleError:
        return _error(
            404,
            ScanError(
                scan_id=None,
                status="failed",
                code="unknown_sample",
                message="No sample app with that id. GET /api/samples lists valid ids.",
            ),
        )
    except SampleUnavailableError:
        return _error(
            500,
            ScanError(
                scan_id=None,
                status="failed",
                code="sample_unavailable",
                message="The sample app's files are missing or failed safety checks.",
            ),
        )
    except ScanBusyError:
        return _error(
            429,
            ScanError(
                scan_id=None,
                status="failed",
                code="scanner_busy",
                message="Another scan is already running. Try again when it finishes.",
            ),
        )
    except ScanFailedError as failure:
        cause = failure.cause
        code: ScanErrorCode
        if isinstance(cause, ScannerTimeoutError):
            status, code = 504, "scanner_timeout"
        elif isinstance(cause, ScannerOutputError):
            status, code = 502, "scanner_output_invalid"
        else:
            status, code = 502, "scanner_failed"
        # Scanner errors carry curated, path-free messages; anything else
        # (an unexpected bug) gets a generic one.
        message = str(cause) if isinstance(cause, ScannerError) else "The scanner failed."
        return _error(
            status,
            ScanError(scan_id=failure.scan_id, status="failed", code=code, message=message),
        )
