"""Authenticated backend readiness endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from jarvis_backend import __version__
from jarvis_backend.api.models import HealthResponse
from jarvis_backend.security.session import require_session

router = APIRouter(prefix="/api/v1", tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    dependencies=[Depends(require_session)],
)
async def get_health() -> HealthResponse:
    return HealthResponse(version=__version__)

