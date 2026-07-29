"""FastAPI endpoints for Quest lifecycle execution, transitions, and recovery scanning."""

from __future__ import annotations

import logging
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, StrictStr

from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext
from jarvis_backend.quest.contracts import QuestRecord, QuestState
from jarvis_backend.quest.recovery import RecoveryDecision
from jarvis_backend.quest.service import QuestService, QuestServiceError
from jarvis_backend.security.session import require_session

_LOGGER = logging.getLogger("jarvis_backend.quest_api")

router = APIRouter(
    prefix="/api/v1/quests",
    tags=["quests"],
    dependencies=[Depends(require_session)],
)


class CreateQuestApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner_identity: StrictStr
    quest_type: StrictStr
    objective: StrictStr
    project_id: UUID | None = None


class TransitionQuestApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    requested_state: QuestState
    operation_hash: str | None = None


class QuestApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    record: QuestRecord


class QuestRecoveryScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    decisions: tuple[RecoveryDecision, ...]


@router.post("", response_model=QuestApiResponse, status_code=status.HTTP_201_CREATED)
async def create_quest(
    body: CreateQuestApiRequest,
    request: Request,
) -> QuestApiResponse:
    """Create a new local Quest under policy authorization."""

    policy_gateway: PolicyGateway = request.app.state.policy_gateway
    quest_service: QuestService | None = getattr(request.app.state, "quest_service", None)
    if quest_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Quest service is not configured on runtime state.",
        )

    correlation_id: UUID = request.state.correlation_id
    policy_gateway.authorize(
        PolicyContext(
            actor_id="windows-current-user",
            correlation_id=correlation_id,
            capability=Capability.QUEST_EXECUTE_LOCAL,
            resource_id=body.objective,
        )
    )

    try:
        record = quest_service.create_quest(
            owner_identity=body.owner_identity,
            quest_type=body.quest_type,
            objective=body.objective,
            project_id=body.project_id or uuid4(),
        )
        return QuestApiResponse(record=record)
    except QuestServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.get("/{quest_id}", response_model=QuestApiResponse)
async def get_quest(
    quest_id: UUID,
    request: Request,
) -> QuestApiResponse:
    """Fetch active or historical Quest record by ID."""

    quest_service: QuestService | None = getattr(request.app.state, "quest_service", None)
    if quest_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Quest service is not configured on runtime state.",
        )

    record = quest_service.get_quest(quest_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Quest {quest_id} not found.",
        )

    return QuestApiResponse(record=record)


@router.post("/{quest_id}/transition", response_model=QuestApiResponse)
async def transition_quest(
    quest_id: UUID,
    body: TransitionQuestApiRequest,
    request: Request,
) -> QuestApiResponse:
    """Execute state transition on an active Quest."""

    quest_service: QuestService | None = getattr(request.app.state, "quest_service", None)
    if quest_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Quest service is not configured on runtime state.",
        )

    try:
        record = quest_service.transition_quest(
            quest_id,
            body.requested_state,
            operation_hash=body.operation_hash,
        )
        return QuestApiResponse(record=record)
    except QuestServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/recovery/scan", response_model=QuestRecoveryScanResponse)
async def scan_recovery(request: Request) -> QuestRecoveryScanResponse:
    """Execute startup/crash recovery scan across interrupted Quests."""

    policy_gateway: PolicyGateway = request.app.state.policy_gateway
    quest_service: QuestService | None = getattr(request.app.state, "quest_service", None)
    if quest_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Quest service is not configured on runtime state.",
        )

    correlation_id: UUID = request.state.correlation_id
    policy_gateway.authorize(
        PolicyContext(
            actor_id="windows-current-user",
            correlation_id=correlation_id,
            capability=Capability.QUEST_RECOVER_LOCAL,
            resource_id="interrupted-quests-scan",
        )
    )

    decisions = quest_service.recover_interrupted_quests()
    return QuestRecoveryScanResponse(decisions=tuple(decisions))
