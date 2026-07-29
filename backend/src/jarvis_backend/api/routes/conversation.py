"""Policy-gated conversation endpoints."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from jarvis_backend.api.dependencies import get_conversation_service
from jarvis_backend.api.models import ConversationTurnRequest, ConversationTurnResponse
from jarvis_backend.conversation.service import ConversationService
from jarvis_backend.security.session import require_session

router = APIRouter(
    prefix="/api/v1/conversation",
    tags=["conversation"],
    dependencies=[Depends(require_session)],
)


@router.post(
    "/turn",
    response_model=ConversationTurnResponse,
    status_code=status.HTTP_200_OK,
)
async def create_turn(
    turn: ConversationTurnRequest,
    request: Request,
    service: Annotated[ConversationService, Depends(get_conversation_service)],
) -> ConversationTurnResponse:
    correlation_id: UUID = request.state.correlation_id
    return await service.execute(turn, correlation_id=correlation_id)

