"""Liveness endpoint used by the frontend status indicator and by tooling."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from sentinel_api import __version__
from sentinel_api.config import Settings, get_settings

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: Literal["sentinel-api"]
    version: str
    environment: str


@router.get("/health", response_model=HealthResponse)
def health(settings: Annotated[Settings, Depends(get_settings)]) -> HealthResponse:
    """Report that the API process is up. Deliberately does no I/O."""
    return HealthResponse(
        status="ok",
        service="sentinel-api",
        version=__version__,
        environment=settings.environment,
    )
