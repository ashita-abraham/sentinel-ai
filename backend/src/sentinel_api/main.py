"""FastAPI application factory.

Run locally with::

    uv run uvicorn sentinel_api.main:app --reload --host 127.0.0.1 --port 8000
"""

import logging

from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from sentinel_api import __version__
from sentinel_api.api import health, samples, scans, verifications
from sentinel_api.config import Settings, get_settings
from sentinel_api.scanning.bandit import BanditScanner
from sentinel_api.scanning.guidance import SUPPORTED_RULES
from sentinel_api.scanning.service import ScanService
from sentinel_api.verification import catalog
from sentinel_api.verification.runner import CheckRunner
from sentinel_api.verification.service import VerificationService

API_PREFIX = "/api"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Tests pass their own ``Settings``; production uses env."""
    settings = settings or get_settings()
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    app = FastAPI(
        title="Sentinel AI API",
        version=__version__,
        docs_url=f"{API_PREFIX}/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json" if settings.enable_docs else None,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.scan_service = build_scan_service(settings)
    app.state.verification_service = build_verification_service(settings)
    for module in (health, samples, scans, verifications):
        app.include_router(module.router, prefix=API_PREFIX)
    return app


def _bandit(settings: Settings) -> BanditScanner:
    return BanditScanner(
        rule_ids=SUPPORTED_RULES,
        timeout_seconds=settings.scan_timeout_seconds,
        max_report_bytes=settings.scan_max_report_bytes,
    )


def build_scan_service(settings: Settings) -> ScanService:
    return ScanService(
        samples_dir=settings.samples_dir,
        scanner=_bandit(settings),
        case_resolver=catalog.case_for_location,
    )


def build_verification_service(settings: Settings) -> VerificationService:
    runner = CheckRunner(
        run_timeout_seconds=settings.verify_run_timeout_seconds,
        check_timeout_seconds=settings.verify_check_timeout_seconds,
        max_output_bytes=settings.verify_max_report_bytes,
    )
    return VerificationService(
        samples_dir=settings.samples_dir, scanner=_bandit(settings), runner=runner
    )


app = create_app()
