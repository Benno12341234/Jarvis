"""FastAPI endpoints for Memory candidate detection, confirmation, rejection, and context."""

from __future__ import annotations

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, StrictStr

from jarvis_backend.memory.models import DurableMemory, MemoryCandidate
from jarvis_backend.memory.service import AutomatedMemoryService
from jarvis_backend.security.session import require_session

_LOGGER = logging.getLogger("jarvis_backend.memory_api")

router = APIRouter(
    prefix="/api/v1/memory",
    tags=["memory"],
    dependencies=[Depends(require_session)],
)


def _get_automated_memory_service(request: Request) -> AutomatedMemoryService:
    service: AutomatedMemoryService | None = getattr(
        request.app.state, "automated_memory_service", None
    )
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Automated Memory service unavailable.",
        )
    return service


class DetectMemoryApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    text: StrictStr
    owner_id: StrictStr
    project_id: str | None = None


class DetectMemoryApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    candidates: list[MemoryCandidate]


class MemoryActionApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner_id: StrictStr
    project_id: str | None = None


class ConfirmMemoryApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    durable_memory: DurableMemory


@router.post("/detect", response_model=DetectMemoryApiResponse, status_code=status.HTTP_201_CREATED)
async def detect_memory_candidates(
    body: DetectMemoryApiRequest,
    request: Request,
) -> DetectMemoryApiResponse:
    """Detect and stage reviewable memory candidates from user or agent text."""
    service = _get_automated_memory_service(request)
    candidates = await service.detect_and_stage_candidates(
        body.text,
        owner_id=body.owner_id,
        project_id=body.project_id,
    )
    return DetectMemoryApiResponse(candidates=candidates)


@router.post("/candidates/{candidate_id}/confirm", response_model=ConfirmMemoryApiResponse)
async def confirm_memory_candidate(
    candidate_id: UUID,
    body: MemoryActionApiRequest,
    request: Request,
) -> ConfirmMemoryApiResponse:
    """Promote a reviewable memory candidate to durable memory upon explicit user confirmation."""
    service = _get_automated_memory_service(request)
    try:
        durable = await service.confirm_candidate(
            candidate_id,
            owner_id=body.owner_id,
            project_id=body.project_id,
        )
        return ConfirmMemoryApiResponse(durable_memory=durable)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.post("/candidates/{candidate_id}/reject", status_code=status.HTTP_204_NO_CONTENT)
async def reject_memory_candidate(
    candidate_id: UUID,
    body: MemoryActionApiRequest,
    request: Request,
) -> None:
    """Discard a reviewable candidate from staging."""
    service = _get_automated_memory_service(request)
    try:
        await service.reject_candidate(
            candidate_id,
            owner_id=body.owner_id,
            project_id=body.project_id,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.get("/query", response_model=list[DurableMemory])
async def query_relevant_memory(
    request: Request,
    query: str,
    owner_id: str,
    project_id: str | None = None,
    limit: int = 10,
) -> list[DurableMemory]:
    """Retrieve confirmed durable memories matching query text within permission scope."""
    service = _get_automated_memory_service(request)
    return await service.query_relevant_memory(
        query,
        owner_id=owner_id,
        project_id=project_id,
        limit=limit,
    )
