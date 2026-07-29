"""Versioned policy schema and decision models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StrictStr


class Capability(StrEnum):
    AI_CHAT_LOCAL = "ai.chat.local"
    AI_CHAT_CLOUD = "ai.chat.cloud"
    VOICE_TRANSCRIBE_LOCAL = "voice.transcribe.local"
    RUNTIME_SHUTDOWN_LOCAL = "runtime.shutdown.local"
    QUEST_EXECUTE_LOCAL = "quest.execute.local"
    QUEST_RECOVER_LOCAL = "quest.recover.local"


class PolicyEffect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: StrictStr
    capability: Capability
    effect: PolicyEffect


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: StrictStr
    version: StrictStr
    default_effect: PolicyEffect
    rules: tuple[PolicyRule, ...]


@dataclass(frozen=True, slots=True)
class PolicyContext:
    actor_id: str
    correlation_id: UUID
    capability: Capability
    resource_id: str


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    policy_id: str
    policy_version: str
    capability: Capability
    matched_rule_ids: tuple[str, ...]
    reason_code: str
