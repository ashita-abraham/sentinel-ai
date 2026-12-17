"""FastAPI application factory.

Run locally with::

    uv run uvicorn sentinel_api.main:app --reload --host 127.0.0.1 --port 8000
"""

import logging

from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from sentinel_api import __version__
from sentinel_api.api import health
from sentinel_api.config import Settings, get_settings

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
    app.include_router(health.router, prefix=API_PREFIX)
    return app


app = create_app()
