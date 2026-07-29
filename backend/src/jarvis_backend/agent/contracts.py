"""Strict, framework-neutral contracts for bounded agent communication.

These models are evidence containers, not authorization objects.  Callers must
still authenticate the sender and pass every protected operation through the
JARVIS Policy Gateway.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    StringConstraints,
    field_validator,
    model_validator,
)


def _require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must use UTC")
    return value


UtcDateTime = Annotated[AwareDatetime, AfterValidator(_require_utc)]
Identifier = Annotated[
    StrictStr,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=160),
]
ShortText = Annotated[
    StrictStr,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=512),
]
Sha256Digest = Annotated[
    StrictStr,
    StringConstraints(pattern=r"^[0-9a-f]{64}$"),
]
OpaqueSignature = Annotated[
    StrictStr,
    StringConstraints(min_length=1, max_length=32768),
]
NonNegativeInt = Annotated[StrictInt, Field(ge=0)]


class StrictFrozenModel(BaseModel):
    """Base model that rejects schema drift and cannot be mutated."""

    model_config = ConfigDict(extra="forbid", frozen=True, validate_default=True)


class AgentKind(StrEnum):
    ORCHESTRATOR = "orchestrator"
    LOCAL_SUBAGENT = "local_subagent"
    REMOTE_AGENT = "remote_agent"
    PROVIDER_AGENT = "provider_agent"
    SYSTEM = "system"


class TrustClassification(StrEnum):
    LOCAL_SYSTEM = "local_system"
    LOCAL_RESTRICTED = "local_restricted"
    REMOTE_VERIFIED = "remote_verified"
    THIRD_PARTY_UNTRUSTED = "third_party_untrusted"


class AgentPayloadType(StrEnum):
    LIFECYCLE = "lifecycle"
    HANDOFF_REQUEST = "handoff_request"
    HANDOFF_ACCEPTANCE = "handoff_acceptance"
    TOOL_INTENT = "tool_intent"
    TOOL_RESULT = "tool_result"
    CHECKPOINT_REFERENCE = "checkpoint_reference"
    PROVIDER_HANDOFF = "provider_handoff"


class LifecycleEventType(StrEnum):
    STARTED = "started"
    SUSPENDED = "suspended"
    RESUMED = "resumed"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ToolEffectKind(StrEnum):
    READ_ONLY = "read_only"
    IDEMPOTENT = "idempotent"
    NON_IDEMPOTENT = "non_idempotent"


class ToolOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


class ProviderId(StrEnum):
    LOCAL_DETERMINISTIC = "local_deterministic"
    GEMINI = "gemini"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class ProviderReplayMode(StrEnum):
    NEW_CALL = "new_call"
    VERIFIED_REPLAY = "verified_replay"


class ProviderSignatureKind(StrEnum):
    GEMINI_THOUGHT_SIGNATURE = "gemini_thought_signature"


class AgentIdentity(StrictFrozenModel):
    agent_id: UUID
    installation_id: UUID
    kind: AgentKind
    identity_version: Literal[1]


class ProviderSignature(StrictFrozenModel):
    kind: ProviderSignatureKind
    value: OpaqueSignature
    signed_function_call_id: Identifier


class ProviderReplayMetadata(StrictFrozenModel):
    """Opaque provider evidence that can be replayed only by its origin provider."""

    schema_version: Literal["1.0"]
    provider_id: ProviderId
    model_id: Identifier
    interaction_id: Identifier | None
    response_id: Identifier | None
    function_call_id: Identifier | None
    bound_tool_call_id: UUID | None
    replay_mode: ProviderReplayMode
    provider_signature: ProviderSignature | None

    @model_validator(mode="after")
    def validate_provider_evidence(self) -> Self:
        replay_anchors = (
            self.interaction_id,
            self.response_id,
            self.function_call_id,
            self.bound_tool_call_id,
        )
        if any(anchor is not None for anchor in replay_anchors) and not all(
            anchor is not None for anchor in replay_anchors
        ):
            raise ValueError("provider replay anchors must be supplied together")
        if self.replay_mode is ProviderReplayMode.VERIFIED_REPLAY and not all(
            anchor is not None for anchor in replay_anchors
        ):
            raise ValueError("verified replay requires complete provider anchors")
        if self.provider_signature is not None and self.function_call_id is None:
            raise ValueError("provider signature requires a function call")
        if (
            self.provider_signature is not None
            and self.provider_signature.signed_function_call_id != self.function_call_id
        ):
            raise ValueError("provider signature is bound to another function call")
        if (
            self.provider_id is ProviderId.GEMINI
            and self.replay_mode is ProviderReplayMode.VERIFIED_REPLAY
            and self.function_call_id is not None
        ):
            if self.provider_signature is None:
                raise ValueError("Gemini function-call replay requires a thought signature")
            if self.provider_signature.kind is not ProviderSignatureKind.GEMINI_THOUGHT_SIGNATURE:
                raise ValueError("unsupported Gemini signature kind")
        if self.provider_id is not ProviderId.GEMINI and self.provider_signature is not None:
            raise ValueError("provider-specific signature does not match provider")
        return self


class IntegrityMetadata(StrictFrozenModel):
    algorithm: Literal["sha256"]
    canonicalization: Literal["jarvis-json-v1"]
    content_digest: Sha256Digest
    signing_key_id: Identifier | None
    signature_algorithm: Literal["ed25519"] | None
    signature: OpaqueSignature | None

    @model_validator(mode="after")
    def validate_signature_fields(self) -> Self:
        signature_fields = (
            self.signing_key_id,
            self.signature_algorithm,
            self.signature,
        )
        if any(value is not None for value in signature_fields) and not all(
            value is not None for value in signature_fields
        ):
            raise ValueError("integrity signature fields must be supplied together")
        return self


class OneUseGrantBinding(StrictFrozenModel):
    """Non-secret reference to an exact, one-use grant.

    It is never a bearer credential and cannot be transferred during a handoff.
    """

    grant_id: UUID
    approval_id: UUID
    subject_agent_id: UUID
    quest_id: UUID
    workflow_version: Identifier
    effect_intent_id: UUID
    tool_call_id: UUID
    tool_id: Identifier
    effect_kind: ToolEffectKind
    capability: Identifier
    resource_id: Identifier
    parameter_hash: Sha256Digest
    expires_at: UtcDateTime
    authorization_epoch: NonNegativeInt
    transferable: Literal[False]


class PermissionContext(StrictFrozenModel):
    subject_agent_id: UUID
    requested_capabilities: tuple[Identifier, ...]
    resource_scope: tuple[Identifier, ...]
    policy_decision_id: UUID
    policy_version: Identifier
    authorization_epoch: NonNegativeInt
    grant_binding: OneUseGrantBinding | None

    @field_validator("requested_capabilities", "resource_scope")
    @classmethod
    def require_unique_values(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if not values:
            raise ValueError("permission scope cannot be empty")
        if len(values) != len(set(values)):
            raise ValueError("permission scope contains duplicates")
        return values

    @model_validator(mode="after")
    def validate_grant_binding(self) -> Self:
        grant = self.grant_binding
        if grant is None:
            return self
        if grant.subject_agent_id != self.subject_agent_id:
            raise ValueError("grant subject does not match permission subject")
        if grant.authorization_epoch != self.authorization_epoch:
            raise ValueError("grant authorization epoch does not match message")
        if grant.capability not in self.requested_capabilities:
            raise ValueError("grant capability lies outside requested scope")
        if grant.resource_id not in self.resource_scope:
            raise ValueError("grant resource lies outside requested scope")
        return self


class AgentLifecyclePayload(StrictFrozenModel):
    kind: Literal["lifecycle"]
    event: LifecycleEventType
    reason_code: Identifier | None
    state_digest: Sha256Digest


class HandoffRequestPayload(StrictFrozenModel):
    kind: Literal["handoff_request"]
    handoff_id: UUID
    requested_agent_id: UUID
    reason_code: Identifier
    requested_capabilities: tuple[Identifier, ...]
    requested_resources: tuple[Identifier, ...]
    context_references: tuple[UUID, ...]

    @field_validator(
        "requested_capabilities",
        "requested_resources",
        "context_references",
    )
    @classmethod
    def reject_duplicates(cls, values: tuple[object, ...]) -> tuple[object, ...]:
        if len(values) != len(set(values)):
            raise ValueError("handoff values must be unique")
        return values


class HandoffAcceptancePayload(StrictFrozenModel):
    kind: Literal["handoff_acceptance"]
    handoff_id: UUID
    accepting_agent_id: UUID
    accepted: StrictBool
    accepted_capabilities: tuple[Identifier, ...]
    accepted_resources: tuple[Identifier, ...]
    rejection_reason: Identifier | None

    @model_validator(mode="after")
    def validate_acceptance(self) -> Self:
        if self.accepted:
            if self.rejection_reason is not None:
                raise ValueError("accepted handoff cannot include rejection reason")
        elif self.rejection_reason is None or self.accepted_capabilities or self.accepted_resources:
            raise ValueError("rejected handoff requires a reason and no accepted scope")
        if len(self.accepted_capabilities) != len(set(self.accepted_capabilities)):
            raise ValueError("accepted capabilities contain duplicates")
        if len(self.accepted_resources) != len(set(self.accepted_resources)):
            raise ValueError("accepted resources contain duplicates")
        return self


class ToolIntentPayload(StrictFrozenModel):
    kind: Literal["tool_intent"]
    effect_intent_id: UUID
    tool_call_id: UUID
    tool_id: Identifier
    workflow_version: Identifier
    capability: Identifier
    resource_id: Identifier
    parameter_hash: Sha256Digest
    effect_kind: ToolEffectKind
    approval_required: StrictBool


class ToolResultPayload(StrictFrozenModel):
    kind: Literal["tool_result"]
    effect_intent_id: UUID
    receipt_id: UUID
    outcome: ToolOutcome
    result_digest: Sha256Digest
    provider_operation_id: Identifier | None
    idempotency_confirmed: StrictBool


class CheckpointReferencePayload(StrictFrozenModel):
    kind: Literal["checkpoint_reference"]
    checkpoint_id: UUID
    checkpoint_version: Annotated[StrictInt, Field(ge=1)]
    event_sequence: NonNegativeInt
    checkpoint_digest: Sha256Digest


class ProviderHandoffPayload(StrictFrozenModel):
    kind: Literal["provider_handoff"]
    source_provider: ProviderId
    target_provider: ProviderId
    reason_code: Identifier
    preserved_replay_metadata: ProviderReplayMetadata | None

    @model_validator(mode="after")
    def reject_cross_provider_metadata(self) -> Self:
        metadata = self.preserved_replay_metadata
        if metadata is not None and metadata.provider_id is not self.target_provider:
            raise ValueError("provider handoff contains incompatible replay metadata")
        return self


AgentPayload = Annotated[
    AgentLifecyclePayload
    | HandoffRequestPayload
    | HandoffAcceptancePayload
    | ToolIntentPayload
    | ToolResultPayload
    | CheckpointReferencePayload
    | ProviderHandoffPayload,
    Field(discriminator="kind"),
]


class AgentMessage(StrictFrozenModel):
    """Immutable, versioned envelope for every cross-agent message."""

    message_id: UUID
    source_agent: AgentIdentity
    target_agent: AgentIdentity
    quest_id: UUID
    parent_step_id: UUID | None
    timestamp: UtcDateTime
    schema_version: Literal["1.0"]
    payload_type: AgentPayloadType
    payload: AgentPayload
    integrity: IntegrityMetadata
    permission_context: PermissionContext
    trust_classification: TrustClassification
    correlation_id: UUID
    causation_id: UUID | None
    expires_at: UtcDateTime | None
    idempotency_key: UUID
    provider_replay_metadata: ProviderReplayMetadata | None

    @model_validator(mode="after")
    def validate_envelope_semantics(self) -> Self:
        if self.permission_context.subject_agent_id != self.source_agent.agent_id:
            raise ValueError("permission subject does not match source agent")
        if self.expires_at is not None and self.expires_at <= self.timestamp:
            raise ValueError("message expiry must be later than its timestamp")
        if self.payload.kind != self.payload_type.value:
            raise ValueError("payload type does not match payload kind")

        grant = self.permission_context.grant_binding
        if (
            isinstance(
                self.payload,
                (HandoffRequestPayload, HandoffAcceptancePayload, ProviderHandoffPayload),
            )
            and grant is not None
        ):
            raise ValueError("a one-use grant cannot cross a handoff")

        if isinstance(self.payload, HandoffRequestPayload):
            if self.payload.requested_agent_id != self.target_agent.agent_id:
                raise ValueError("handoff target does not match message target")
            if not set(self.payload.requested_capabilities).issubset(
                self.permission_context.requested_capabilities
            ):
                raise ValueError("handoff requests capability escalation")
            if not set(self.payload.requested_resources).issubset(
                self.permission_context.resource_scope
            ):
                raise ValueError("handoff requests resource-scope escalation")

        if isinstance(self.payload, HandoffAcceptancePayload):
            if self.payload.accepting_agent_id != self.source_agent.agent_id:
                raise ValueError("handoff acceptance identity does not match sender")
            if not set(self.payload.accepted_capabilities).issubset(
                self.permission_context.requested_capabilities
            ):
                raise ValueError("handoff acceptance claims capability escalation")
            if not set(self.payload.accepted_resources).issubset(
                self.permission_context.resource_scope
            ):
                raise ValueError("handoff acceptance claims resource escalation")

        replay = self.provider_replay_metadata
        if replay is not None and replay.bound_tool_call_id is not None:
            if not isinstance(self.payload, ToolIntentPayload):
                raise ValueError("provider tool-call evidence requires a tool-intent payload")
            if replay.bound_tool_call_id != self.payload.tool_call_id:
                raise ValueError("provider replay evidence is bound to another tool call")

        if isinstance(self.payload, ToolIntentPayload):
            if self.payload.capability not in self.permission_context.requested_capabilities:
                raise ValueError("tool capability lies outside permission context")
            if self.payload.resource_id not in self.permission_context.resource_scope:
                raise ValueError("tool resource lies outside permission context")
            if self.payload.approval_required and grant is None:
                raise ValueError("approval-required tool intent requires a one-use grant")
            if grant is not None and (
                grant.quest_id != self.quest_id
                or grant.workflow_version != self.payload.workflow_version
                or grant.effect_intent_id != self.payload.effect_intent_id
                or grant.tool_call_id != self.payload.tool_call_id
                or grant.tool_id != self.payload.tool_id
                or grant.effect_kind is not self.payload.effect_kind
                or grant.parameter_hash != self.payload.parameter_hash
                or grant.capability != self.payload.capability
                or grant.resource_id != self.payload.resource_id
            ):
                raise ValueError("tool intent does not match its one-use grant")
            if (
                replay is not None
                and replay.replay_mode is ProviderReplayMode.VERIFIED_REPLAY
                and replay.function_call_id is None
            ):
                raise ValueError("verified tool replay requires provider function-call evidence")
        return self


class AuthenticatedAgentContext(StrictFrozenModel):
    """Trusted transport context used to detect spoofing and self-elevation."""

    identity: AgentIdentity
    trust_classification: TrustClassification
    allowed_capabilities: frozenset[Identifier]
    allowed_resources: frozenset[Identifier]
    authorization_epoch: NonNegativeInt


class AgentMessageRejectedError(ValueError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


TrustedPublicKeyResolver = Callable[[str], Ed25519PublicKey | None]


def _canonical_message_document(message: AgentMessage) -> dict[str, object]:
    document = message.model_dump(mode="json")
    integrity = document["integrity"]
    if not isinstance(integrity, dict):  # pragma: no cover - Pydantic invariant
        raise AgentMessageRejectedError("invalid_integrity_shape")
    integrity.pop("content_digest", None)
    integrity.pop("signature", None)
    return document


def compute_agent_message_digest(message: AgentMessage) -> str:
    encoded = json.dumps(
        _canonical_message_document(message),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def seal_agent_message(message: AgentMessage) -> AgentMessage:
    """Populate the canonical digest; this does not authenticate the message."""

    digest = compute_agent_message_digest(message)
    integrity = message.integrity.model_copy(update={"content_digest": digest})
    return message.model_copy(update={"integrity": integrity})


def verify_agent_message_integrity(
    message: AgentMessage,
    *,
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedPublicKeyResolver | None = None,
) -> None:
    """Verify digest integrity and, for signed envelopes, Ed25519 authenticity.

    Unsigned SHA-256 envelopes are accepted only for local-origin messages. Their
    digest detects accidental/tampered content but is not proof of identity, so
    callers must also verify the authenticated transport authority.
    """

    expected = compute_agent_message_digest(message)
    if not hmac.compare_digest(expected, message.integrity.content_digest):
        raise AgentMessageRejectedError("integrity_digest_mismatch")

    signing_key_id = message.integrity.signing_key_id
    signature_algorithm = message.integrity.signature_algorithm
    signature = message.integrity.signature
    if signature is None:
        if signing_key_id is not None or signature_algorithm is not None:
            raise AgentMessageRejectedError("incomplete_signature_metadata")
        local_kinds = {
            AgentKind.ORCHESTRATOR,
            AgentKind.LOCAL_SUBAGENT,
            AgentKind.SYSTEM,
        }
        local_trust = {
            TrustClassification.LOCAL_SYSTEM,
            TrustClassification.LOCAL_RESTRICTED,
        }
        if (
            message.source_agent.kind not in local_kinds
            or message.trust_classification not in local_trust
        ):
            raise AgentMessageRejectedError("unsigned_message_outside_local_trust_boundary")
        return

    if trusted_public_key is not None and trusted_public_key_resolver is not None:
        raise AgentMessageRejectedError("ambiguous_trusted_signing_key")

    if signing_key_id is None or signature_algorithm != "ed25519":
        raise AgentMessageRejectedError("incomplete_signature_metadata")

    public_key = trusted_public_key
    if trusted_public_key_resolver is not None:
        try:
            public_key = trusted_public_key_resolver(signing_key_id)
        except Exception as error:
            raise AgentMessageRejectedError("trusted_signing_key_resolution_failed") from error
    if public_key is None:
        raise AgentMessageRejectedError("trusted_signing_key_required")
    if not isinstance(public_key, Ed25519PublicKey):
        raise AgentMessageRejectedError("invalid_trusted_signing_key")

    try:
        signature_bytes = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as error:
        raise AgentMessageRejectedError("invalid_signature_encoding") from error
    if len(signature_bytes) != 64:
        raise AgentMessageRejectedError("invalid_signature_encoding")

    try:
        public_key.verify(signature_bytes, bytes.fromhex(expected))
    except InvalidSignature as error:
        raise AgentMessageRejectedError("signature_verification_failed") from error


def verify_agent_message_authority(
    message: AgentMessage,
    authenticated: AuthenticatedAgentContext,
    *,
    evaluated_at: datetime,
) -> None:
    """Validate transport identity and upper permission bounds.

    This validation complements, and never replaces, a Policy Gateway decision.
    """

    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() != timedelta(0):
        raise AgentMessageRejectedError("evaluation_time_must_use_utc")
    if message.source_agent != authenticated.identity:
        raise AgentMessageRejectedError("source_identity_spoofed")
    if message.trust_classification is not authenticated.trust_classification:
        raise AgentMessageRejectedError("trust_classification_spoofed")
    if message.permission_context.authorization_epoch != authenticated.authorization_epoch:
        raise AgentMessageRejectedError("stale_authorization_epoch")
    if not set(message.permission_context.requested_capabilities).issubset(
        authenticated.allowed_capabilities
    ):
        raise AgentMessageRejectedError("capability_scope_escalation")
    if not set(message.permission_context.resource_scope).issubset(authenticated.allowed_resources):
        raise AgentMessageRejectedError("resource_scope_escalation")
    if message.expires_at is not None and message.expires_at <= evaluated_at:
        raise AgentMessageRejectedError("message_expired")
    grant = message.permission_context.grant_binding
    if grant is not None and grant.expires_at <= evaluated_at:
        raise AgentMessageRejectedError("grant_expired")


def validate_agent_message_batch(
    messages: tuple[AgentMessage, ...],
    *,
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedPublicKeyResolver | None = None,
) -> tuple[AgentMessage, ...]:
    """Reject duplicate transport or semantic replay keys in a delivery batch."""

    message_ids: set[UUID] = set()
    idempotency_keys: set[UUID] = set()
    tool_call_ids: set[UUID] = set()
    effect_intent_ids: set[UUID] = set()
    grant_ids: set[UUID] = set()
    provider_replay_ids: set[tuple[ProviderId, str, str, str, UUID]] = set()
    receipt_ids: set[UUID] = set()
    receipt_intent_ids: set[UUID] = set()
    for message in messages:
        verify_agent_message_integrity(
            message,
            trusted_public_key=trusted_public_key,
            trusted_public_key_resolver=trusted_public_key_resolver,
        )
        if message.message_id in message_ids:
            raise AgentMessageRejectedError("duplicate_message_id")
        if message.idempotency_key in idempotency_keys:
            raise AgentMessageRejectedError("duplicate_idempotency_key")
        message_ids.add(message.message_id)
        idempotency_keys.add(message.idempotency_key)

        grant = message.permission_context.grant_binding
        if grant is not None:
            if grant.grant_id in grant_ids:
                raise AgentMessageRejectedError("duplicate_one_use_grant")
            grant_ids.add(grant.grant_id)

        replay = message.provider_replay_metadata
        if replay is not None and replay.interaction_id is not None:
            if (
                replay.response_id is None
                or replay.function_call_id is None
                or replay.bound_tool_call_id is None
            ):  # pragma: no cover - enforced by ProviderReplayMetadata
                raise AgentMessageRejectedError("incomplete_provider_replay_identity")
            replay_id = (
                replay.provider_id,
                replay.interaction_id,
                replay.response_id,
                replay.function_call_id,
                replay.bound_tool_call_id,
            )
            if replay_id in provider_replay_ids:
                raise AgentMessageRejectedError("duplicate_provider_replay")
            provider_replay_ids.add(replay_id)

        if isinstance(message.payload, ToolIntentPayload):
            if message.payload.tool_call_id in tool_call_ids:
                raise AgentMessageRejectedError("duplicate_tool_call")
            if message.payload.effect_intent_id in effect_intent_ids:
                raise AgentMessageRejectedError("duplicate_effect_intent")
            tool_call_ids.add(message.payload.tool_call_id)
            effect_intent_ids.add(message.payload.effect_intent_id)
        if isinstance(message.payload, ToolResultPayload):
            if message.payload.receipt_id in receipt_ids:
                raise AgentMessageRejectedError("duplicate_effect_receipt")
            if message.payload.effect_intent_id in receipt_intent_ids:
                raise AgentMessageRejectedError("conflicting_effect_receipt")
            receipt_ids.add(message.payload.receipt_id)
            receipt_intent_ids.add(message.payload.effect_intent_id)
    return messages


def preserve_provider_replay_metadata(
    metadata: ProviderReplayMetadata | None,
    *,
    target_provider: ProviderId,
    supported_signature_kinds: frozenset[ProviderSignatureKind],
) -> ProviderReplayMetadata | None:
    """Preserve replay evidence only for the same compatible provider."""

    if metadata is None or metadata.provider_id is not target_provider:
        return None
    signature = metadata.provider_signature
    if signature is not None and signature.kind not in supported_signature_kinds:
        return None
    return metadata
