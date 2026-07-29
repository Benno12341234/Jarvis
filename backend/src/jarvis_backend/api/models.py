"""Strict public API contracts."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator


class ApiModel(BaseModel):
    """Base contract that rejects undocumented fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class InputMode(StrEnum):
    TEXT = "text"
    VOICE = "voice"


class ExecutionMode(StrEnum):
    LOCAL_DETERMINISTIC = "local_deterministic"
    CLOUD = "cloud"


MessageContent = Annotated[StrictStr, Field(min_length=1, max_length=16_000)]


class ConversationTurnRequest(ApiModel):
    conversation_id: UUID
    message_id: UUID
    content: MessageContent
    input_mode: InputMode
    execution_mode: ExecutionMode = ExecutionMode.LOCAL_DETERMINISTIC

    @field_validator("content")
    @classmethod
    def reject_blank_content(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("content must contain a visible character")
        return value


class PolicyTrace(ApiModel):
    policy_id: StrictStr
    policy_version: StrictStr
    decision: Literal["allow"] = "allow"
    capability: StrictStr


class PolicyEvidence(ApiModel):
    policy_id: StrictStr
    policy_version: StrictStr
    decision: Literal["allow"] = "allow"
    capability: StrictStr
    matched_rule_ids: tuple[StrictStr, ...]
    reason_code: StrictStr


class TranscriptionModelMetadata(ApiModel):
    provider_id: StrictStr
    model_id: StrictStr
    model_version: StrictStr
    quantization: StrictStr


class VoiceTranscriptionResponse(ApiModel):
    id: UUID
    text: StrictStr
    language: StrictStr
    language_probability: Annotated[float, Field(ge=0.0, le=1.0)]
    quality_score: Annotated[float, Field(ge=0.0, le=1.0)]
    requires_manual_confirmation: bool
    duration_ms: Annotated[int, Field(ge=250, le=60_000)]
    model: TranscriptionModelMetadata
    policy_evidence: PolicyEvidence


class ConversationTurnResponse(ApiModel):
    conversation_id: UUID
    turn_id: UUID
    assistant_message_id: UUID
    correlation_id: UUID
    output_text: StrictStr
    model_id: StrictStr
    provider_id: StrictStr
    execution_mode: Literal[ExecutionMode.LOCAL_DETERMINISTIC]
    policy: PolicyTrace


class HealthResponse(ApiModel):
    status: Literal["healthy"] = "healthy"
    service: Literal["jarvis-backend"] = "jarvis-backend"
    version: StrictStr
    ai_mode: Literal["local-deterministic"] = "local-deterministic"


class ErrorResponse(ApiModel):
    code: StrictStr
    message: StrictStr
    correlation_id: UUID
    fields: tuple[StrictStr, ...] = ()
