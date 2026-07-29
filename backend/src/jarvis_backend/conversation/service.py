"""Policy-gated orchestration for one conversation turn."""

from __future__ import annotations

import logging
from uuid import NAMESPACE_URL, UUID, uuid5

from jarvis_backend.ai.contracts import ChatAdapter, ChatGenerationRequest
from jarvis_backend.api.models import (
    ConversationTurnRequest,
    ConversationTurnResponse,
    ExecutionMode,
    PolicyTrace,
)
from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext

_LOGGER = logging.getLogger("jarvis_backend.conversation")


class ConversationService:
    def __init__(self, adapter: ChatAdapter, policy_gateway: PolicyGateway) -> None:
        self._adapter = adapter
        self._policy_gateway = policy_gateway

    async def execute(
        self,
        request: ConversationTurnRequest,
        *,
        correlation_id: UUID,
    ) -> ConversationTurnResponse:
        capability = self._capability_for(request.execution_mode)
        decision = self._policy_gateway.authorize(
            PolicyContext(
                actor_id="windows-current-user",
                correlation_id=correlation_id,
                capability=capability,
                resource_id=str(request.conversation_id),
            )
        )

        generation = await self._adapter.generate(
            ChatGenerationRequest(
                conversation_id=request.conversation_id,
                message_id=request.message_id,
                content=request.content,
            )
        )
        turn_id = uuid5(
            NAMESPACE_URL,
            f"jarvis:turn:{request.conversation_id}:{request.message_id}",
        )
        assistant_message_id = uuid5(
            NAMESPACE_URL,
            f"jarvis:assistant:{request.conversation_id}:{request.message_id}",
        )

        _LOGGER.info(
            "conversation.turn.completed",
            extra={
                "category": "AI",
                "event_id": "JARVIS-2100",
                "event_data": {
                    "conversation_id": str(request.conversation_id),
                    "message_id": str(request.message_id),
                    "input_mode": request.input_mode.value,
                    "execution_mode": request.execution_mode.value,
                    "model_id": generation.model_id,
                    "policy_id": decision.policy_id,
                    "policy_version": decision.policy_version,
                },
            },
        )
        return ConversationTurnResponse(
            conversation_id=request.conversation_id,
            turn_id=turn_id,
            assistant_message_id=assistant_message_id,
            correlation_id=correlation_id,
            output_text=generation.text,
            model_id=generation.model_id,
            provider_id=generation.provider_id,
            execution_mode=ExecutionMode.LOCAL_DETERMINISTIC,
            policy=PolicyTrace(
                policy_id=decision.policy_id,
                policy_version=decision.policy_version,
                capability=decision.capability.value,
            ),
        )

    @staticmethod
    def _capability_for(execution_mode: ExecutionMode) -> Capability:
        if execution_mode is ExecutionMode.LOCAL_DETERMINISTIC:
            return Capability.AI_CHAT_LOCAL
        return Capability.AI_CHAT_CLOUD

