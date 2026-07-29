"""Strict schemas for durable Quest state and side-effect evidence."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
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

from jarvis_backend.agent.contracts import ProviderReplayMetadata


def _require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must use UTC")
    return value


UtcDateTime = Annotated[AwareDatetime, AfterValidator(_require_utc)]
Identifier = Annotated[
    StrictStr,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=256),
]
SafeMessage = Annotated[
    StrictStr,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=1024),
]
Sha256Digest = Annotated[
    StrictStr,
    StringConstraints(pattern=r"^[0-9a-f]{64}$"),
]
NonNegativeInt = Annotated[StrictInt, Field(ge=0)]
PositiveInt = Annotated[StrictInt, Field(ge=1)]
RetryCount = Annotated[StrictInt, Field(ge=0, le=20)]
OpaqueSignature = Annotated[
    StrictStr,
    StringConstraints(min_length=1, max_length=32768),
]


class StrictFrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, validate_default=True)


class QuestProofIntegrity(StrictFrozenModel):
    algorithm: Literal["sha256"]
    canonicalization: Literal["jarvis-json-v1"]
    content_digest: Sha256Digest
    signing_key_id: Identifier
    signature_algorithm: Literal["ed25519"]
    signature: OpaqueSignature


class QuestState(StrEnum):
    DRAFT = "draft"
    AWAITING_APPROVAL = "awaiting_approval"
    READY = "ready"
    RUNNING = "running"
    SUSPENDED = "suspended"
    RECOVERY_REQUIRED = "recovery_required"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class QuestVisibleStatus(StrEnum):
    RUNNING = "running"
    PAUSED = "paused"
    INTERRUPTED = "interrupted"
    RECOVERABLE = "recoverable"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    STALE = "stale"
    BLOCKED = "blocked"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class ApprovalStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"
    RENEWAL_REQUIRED = "renewal_required"


class ExpirationStatus(StrEnum):
    NO_EXPIRATION = "no_expiration"
    ACTIVE = "active"
    EXPIRED = "expired"


class ResourceType(StrEnum):
    PROJECT = "project"
    REPOSITORY = "repository"
    WORKTREE = "worktree"
    FILE = "file"
    TOOL = "tool"
    CONNECTOR = "connector"
    EXTERNAL_SERVICE = "external_service"
    DEVICE = "device"


class ResourceAccess(StrEnum):
    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"
    CONTROL = "control"


class RollbackStatus(StrEnum):
    AVAILABLE = "available"
    EXECUTED = "executed"
    FAILED = "failed"


class EffectKind(StrEnum):
    READ_ONLY = "read_only"
    IDEMPOTENT = "idempotent"
    NON_IDEMPOTENT = "non_idempotent"


class EffectDispatchState(StrEnum):
    NOT_DISPATCHED = "not_dispatched"
    DISPATCHED = "dispatched"


class EffectReceiptOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


class QuestScope(StrictFrozenModel):
    """Stable session scope: quest + project + repository + worktree."""

    quest_id: UUID
    project_id: UUID
    repository_id: UUID | None
    worktree_id: UUID | None

    @model_validator(mode="after")
    def validate_scope_hierarchy(self) -> Self:
        if self.worktree_id is not None and self.repository_id is None:
            raise ValueError("worktree scope requires repository scope")
        return self


class RequiredResource(StrictFrozenModel):
    resource_id: Identifier
    resource_type: ResourceType
    access: ResourceAccess
    canonical_state_hash: Sha256Digest | None


class QuestApprovalState(StrictFrozenModel):
    """Persisted approval evidence; never a grant or bearer credential."""

    status: ApprovalStatus
    approval_evidence_id: UUID | None
    approved_by: Identifier | None
    approved_at: UtcDateTime | None
    expires_at: UtcDateTime | None
    parameter_hash: Sha256Digest | None
    authorization_runtime_id: UUID | None

    @model_validator(mode="after")
    def validate_approval_evidence(self) -> Self:
        evidence = (
            self.approval_evidence_id,
            self.approved_by,
            self.approved_at,
            self.expires_at,
            self.parameter_hash,
            self.authorization_runtime_id,
        )
        if self.status is ApprovalStatus.NOT_REQUIRED and any(
            value is not None for value in evidence
        ):
            raise ValueError("not-required approval cannot include evidence")
        if self.status is ApprovalStatus.APPROVED and not all(
            value is not None for value in evidence
        ):
            raise ValueError("approved state requires complete bound evidence")
        if (
            self.approved_at is not None
            and self.expires_at is not None
            and self.expires_at <= self.approved_at
        ):
            raise ValueError("approval expiry must be later than approval time")
        return self


class QuestExpirationState(StrictFrozenModel):
    status: ExpirationStatus
    expires_at: UtcDateTime | None

    @model_validator(mode="after")
    def validate_expiration(self) -> Self:
        if self.status is ExpirationStatus.NO_EXPIRATION and self.expires_at is not None:
            raise ValueError("non-expiring Quest cannot include expiry")
        if self.status is not ExpirationStatus.NO_EXPIRATION and self.expires_at is None:
            raise ValueError("active or expired Quest requires expiry timestamp")
        return self


class FailureReason(StrictFrozenModel):
    code: Identifier
    safe_message: SafeMessage


class RollbackReference(StrictFrozenModel):
    rollback_id: UUID
    checkpoint_id: UUID
    status: RollbackStatus
    recorded_at: UtcDateTime
    result_hash: Sha256Digest | None

    @model_validator(mode="after")
    def validate_result(self) -> Self:
        if self.status is RollbackStatus.EXECUTED and self.result_hash is None:
            raise ValueError("executed rollback requires result hash")
        return self


class QuestRecord(StrictFrozenModel):
    schema_version: Literal["1.0"]
    quest_id: UUID
    scope: QuestScope
    owner_identity: Identifier
    quest_type: Identifier
    objective_hash: Sha256Digest
    parent_quest_id: UUID | None
    created_at: UtcDateTime
    last_transition_at: UtcDateTime
    event_sequence: NonNegativeInt
    last_event_hash: Sha256Digest | None
    projection_version: NonNegativeInt
    state_hash: Sha256Digest
    state: QuestState
    current_step_id: UUID | None
    current_operation_hash: Sha256Digest | None
    previous_completed_step_id: UUID | None
    next_intended_step_id: UUID | None
    checkpoint_version: NonNegativeInt
    expected_output_hashes: tuple[Sha256Digest, ...]
    required_resources: tuple[RequiredResource, ...]
    approval_state: QuestApprovalState
    expiration_state: QuestExpirationState
    retry_count: RetryCount
    failure_reason: FailureReason | None
    recovery_classification: Identifier | None
    rollback_reference: RollbackReference | None
    audit_correlation_id: UUID

    @field_validator("required_resources")
    @classmethod
    def unique_resources(
        cls, resources: tuple[RequiredResource, ...]
    ) -> tuple[RequiredResource, ...]:
        keys = [(item.resource_id, item.access) for item in resources]
        if len(keys) != len(set(keys)):
            raise ValueError("required resources contain duplicates")
        return resources

    @field_validator("expected_output_hashes")
    @classmethod
    def unique_expected_outputs(cls, hashes: tuple[str, ...]) -> tuple[str, ...]:
        if len(hashes) != len(set(hashes)):
            raise ValueError("expected output hashes contain duplicates")
        return hashes

    @model_validator(mode="after")
    def validate_record(self) -> Self:
        if self.scope.quest_id != self.quest_id:
            raise ValueError("Quest scope does not match Quest ID")
        if self.parent_quest_id == self.quest_id:
            raise ValueError("Quest cannot parent itself")
        if self.last_transition_at < self.created_at:
            raise ValueError("last transition predates Quest creation")
        if (self.event_sequence == 0) != (self.last_event_hash is None):
            raise ValueError("Quest event head sequence and hash must be present together")
        if self.state in {QuestState.READY, QuestState.RUNNING}:
            if self.current_operation_hash is None:
                raise ValueError("ready or running Quest requires exact operation hash")
            if self.approval_state.status not in {
                ApprovalStatus.NOT_REQUIRED,
                ApprovalStatus.APPROVED,
            }:
                raise ValueError(
                    "ready or running Quest requires approved or not-required approval"
                )
            if (
                self.approval_state.status is ApprovalStatus.APPROVED
                and self.approval_state.expires_at is not None
                and self.approval_state.expires_at <= self.last_transition_at
            ):
                raise ValueError("ready or running Quest approval has expired")
            if (
                self.approval_state.status is ApprovalStatus.APPROVED
                and self.approval_state.parameter_hash != self.current_operation_hash
            ):
                raise ValueError("Quest approval is bound to another operation")
            if self.expiration_state.status is ExpirationStatus.EXPIRED:
                raise ValueError("expired Quest cannot be ready or running")
            if (
                self.expiration_state.status is ExpirationStatus.ACTIVE
                and self.expiration_state.expires_at is not None
                and self.expiration_state.expires_at <= self.last_transition_at
            ):
                raise ValueError("ready or running Quest is past its expiry")
        if self.state is QuestState.RUNNING and self.current_step_id is None:
            raise ValueError("running Quest requires current step")
        if self.state is QuestState.COMPLETED and (
            self.current_step_id is not None or self.next_intended_step_id is not None
        ):
            raise ValueError("completed Quest cannot retain active or next step")
        if self.state is QuestState.FAILED and self.failure_reason is None:
            raise ValueError("failed Quest requires failure reason")
        if self.state is QuestState.RECOVERY_REQUIRED:
            if self.recovery_classification is None:
                raise ValueError("recovery-required Quest needs classification")
        elif self.recovery_classification is not None:
            raise ValueError("recovery classification requires recovery-required state")
        return self


class RepositoryCheckpoint(StrictFrozenModel):
    repository_id: UUID
    worktree_id: UUID | None
    head_commit: Sha256Digest
    index_tree_hash: Sha256Digest
    working_tree_hash: Sha256Digest


class CheckpointVerification(StrictFrozenModel):
    verified: Literal[True]
    event_chain_verified: Literal[True]
    verifier_version: Identifier
    verifier_runtime_id: UUID
    verified_at: UtcDateTime
    state_hash: Sha256Digest
    integrity: QuestProofIntegrity


class QuestCheckpoint(StrictFrozenModel):
    schema_version: Literal["1.0"]
    checkpoint_id: UUID
    scope: QuestScope
    checkpoint_version: PositiveInt
    event_sequence: NonNegativeInt
    last_event_hash: Sha256Digest
    state_hash: Sha256Digest
    captured_at: UtcDateTime
    captured_runtime_id: UUID
    current_step_id: UUID | None
    current_operation_hash: Sha256Digest | None
    previous_completed_step_id: UUID | None
    next_intended_step_id: UUID | None
    approval_status: ApprovalStatus
    required_resources: tuple[RequiredResource, ...]
    repository: RepositoryCheckpoint | None
    encrypted_payload_reference: Identifier | None
    safe_boundary: Literal[True]
    verification: CheckpointVerification

    @model_validator(mode="after")
    def validate_checkpoint(self) -> Self:
        if self.verification.state_hash != self.state_hash:
            raise ValueError("checkpoint verification is bound to another state")
        if self.verification.verified_at < self.captured_at:
            raise ValueError("checkpoint cannot be verified before it is captured")
        if self.repository is not None and (
            self.repository.repository_id != self.scope.repository_id
            or self.repository.worktree_id != self.scope.worktree_id
        ):
            raise ValueError("repository evidence does not match Quest scope")
        return self


class PolicyEvidence(StrictFrozenModel):
    policy_decision_id: UUID
    policy_id: Identifier
    policy_version: Identifier
    capability: Identifier
    resource_id: Identifier
    parameter_hash: Sha256Digest
    evaluated_at: UtcDateTime
    authorization_runtime_id: UUID
    approval_evidence_id: UUID | None


class ToolEffectIntent(StrictFrozenModel):
    schema_version: Literal["1.0"]
    intent_id: UUID
    quest_id: UUID
    step_id: UUID
    tool_call_id: UUID
    tool_id: Identifier
    provider_id: Identifier | None
    effect_kind: EffectKind
    parameter_hash: Sha256Digest
    policy_evidence: PolicyEvidence
    idempotency_key: UUID
    created_at: UtcDateTime
    dispatch_state: EffectDispatchState

    @model_validator(mode="after")
    def bind_policy_evidence(self) -> Self:
        if self.policy_evidence.parameter_hash != self.parameter_hash:
            raise ValueError("effect parameters do not match policy evidence")
        return self


class ToolEffectReceipt(StrictFrozenModel):
    schema_version: Literal["1.0"]
    receipt_id: UUID
    intent_id: UUID
    quest_id: UUID
    outcome: EffectReceiptOutcome
    result_hash: Sha256Digest
    provider_operation_id: Identifier | None
    received_at: UtcDateTime
    idempotency_confirmed: StrictBool
    provider_replay_metadata: ProviderReplayMetadata | None


class QuestCompletionEffectEvidence(StrictFrozenModel):
    """Digest bindings to an exact persisted effect intent and receipt pair."""

    intent_id: UUID
    intent_digest: Sha256Digest
    receipt_id: UUID
    receipt_digest: Sha256Digest


class QuestCompletionEvidence(StrictFrozenModel):
    """Signed verifier proof for one exact RUNNING -> COMPLETED transition."""

    schema_version: Literal["1.0"]
    quest_id: UUID
    previous_state: Literal[QuestState.RUNNING]
    requested_state: Literal[QuestState.COMPLETED]
    prior_projection_version: NonNegativeInt
    prior_event_sequence: NonNegativeInt
    prior_event_hash: Sha256Digest
    prior_state_hash: Sha256Digest
    prior_operation_hash: Sha256Digest
    checkpoint_version: NonNegativeInt
    completion_event_id: UUID
    completion_event_sequence: PositiveInt
    completion_event_hash: Sha256Digest
    expected_output_hashes: tuple[Sha256Digest, ...]
    effect_evidence: tuple[QuestCompletionEffectEvidence, ...]
    verifier_version: Identifier
    verifier_runtime_id: UUID
    verified_at: UtcDateTime
    integrity: QuestProofIntegrity

    @field_validator("expected_output_hashes")
    @classmethod
    def unique_completion_outputs(cls, hashes: tuple[str, ...]) -> tuple[str, ...]:
        if len(hashes) != len(set(hashes)):
            raise ValueError("completion evidence contains duplicate outputs")
        return hashes

    @field_validator("effect_evidence")
    @classmethod
    def unique_effect_evidence(
        cls,
        evidence: tuple[QuestCompletionEffectEvidence, ...],
    ) -> tuple[QuestCompletionEffectEvidence, ...]:
        intent_ids = [item.intent_id for item in evidence]
        receipt_ids = [item.receipt_id for item in evidence]
        if len(intent_ids) != len(set(intent_ids)):
            raise ValueError("completion evidence contains duplicate effect intents")
        if len(receipt_ids) != len(set(receipt_ids)):
            raise ValueError("completion evidence contains duplicate effect receipts")
        return evidence

    @model_validator(mode="after")
    def validate_completion_sequence(self) -> Self:
        if self.completion_event_sequence != self.prior_event_sequence + 1:
            raise ValueError("completion event must immediately follow the persisted event")
        return self


class QuestEvidenceRejectedError(ValueError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class QuestExecutionRejectedError(ValueError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


TrustedQuestPublicKeyResolver = Callable[[str], Ed25519PublicKey | None]


def _canonical_digest(document: dict[str, object]) -> str:
    encoded = json.dumps(
        document,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _canonical_checkpoint_document(checkpoint: QuestCheckpoint) -> dict[str, object]:
    document = checkpoint.model_dump(mode="json")
    verification = document.get("verification")
    if not isinstance(verification, dict):  # pragma: no cover - Pydantic invariant
        raise QuestEvidenceRejectedError("invalid_checkpoint_verification_shape")
    integrity = verification.get("integrity")
    if not isinstance(integrity, dict):  # pragma: no cover - Pydantic invariant
        raise QuestEvidenceRejectedError("invalid_checkpoint_integrity_shape")
    integrity.pop("content_digest", None)
    integrity.pop("signature", None)
    return document


def compute_quest_checkpoint_digest(checkpoint: QuestCheckpoint) -> str:
    return _canonical_digest(_canonical_checkpoint_document(checkpoint))


def seal_quest_checkpoint(checkpoint: QuestCheckpoint) -> QuestCheckpoint:
    """Populate the canonical digest; a trusted verifier must still sign it."""

    digest = compute_quest_checkpoint_digest(checkpoint)
    integrity = checkpoint.verification.integrity.model_copy(update={"content_digest": digest})
    verification = checkpoint.verification.model_copy(update={"integrity": integrity})
    return checkpoint.model_copy(update={"verification": verification})


def _canonical_completion_document(
    evidence: QuestCompletionEvidence,
) -> dict[str, object]:
    document = evidence.model_dump(mode="json")
    integrity = document.get("integrity")
    if not isinstance(integrity, dict):  # pragma: no cover - Pydantic invariant
        raise QuestEvidenceRejectedError("invalid_completion_integrity_shape")
    integrity.pop("content_digest", None)
    integrity.pop("signature", None)
    return document


def compute_quest_completion_digest(evidence: QuestCompletionEvidence) -> str:
    return _canonical_digest(_canonical_completion_document(evidence))


def seal_quest_completion_evidence(
    evidence: QuestCompletionEvidence,
) -> QuestCompletionEvidence:
    """Populate the canonical digest; a trusted verifier must still sign it."""

    digest = compute_quest_completion_digest(evidence)
    integrity = evidence.integrity.model_copy(update={"content_digest": digest})
    return evidence.model_copy(update={"integrity": integrity})


def compute_tool_effect_intent_digest(intent: ToolEffectIntent) -> str:
    return _canonical_digest(intent.model_dump(mode="json"))


def compute_tool_effect_receipt_digest(receipt: ToolEffectReceipt) -> str:
    return _canonical_digest(receipt.model_dump(mode="json"))


def _verify_signed_digest(
    expected_digest: str,
    integrity: QuestProofIntegrity,
    *,
    trusted_public_key: Ed25519PublicKey | None,
    trusted_public_key_resolver: TrustedQuestPublicKeyResolver | None,
) -> None:
    if not hmac.compare_digest(expected_digest, integrity.content_digest):
        raise QuestEvidenceRejectedError("proof_digest_mismatch")
    if trusted_public_key is not None and trusted_public_key_resolver is not None:
        raise QuestEvidenceRejectedError("ambiguous_trusted_signing_key")

    public_key = trusted_public_key
    if trusted_public_key_resolver is not None:
        try:
            public_key = trusted_public_key_resolver(integrity.signing_key_id)
        except Exception as error:
            raise QuestEvidenceRejectedError("trusted_signing_key_resolution_failed") from error
    if public_key is None:
        raise QuestEvidenceRejectedError("trusted_signing_key_required")
    if not isinstance(public_key, Ed25519PublicKey):
        raise QuestEvidenceRejectedError("invalid_trusted_signing_key")

    try:
        signature = base64.b64decode(integrity.signature, validate=True)
    except (binascii.Error, ValueError) as error:
        raise QuestEvidenceRejectedError("invalid_signature_encoding") from error
    if len(signature) != 64:
        raise QuestEvidenceRejectedError("invalid_signature_encoding")

    try:
        public_key.verify(signature, bytes.fromhex(expected_digest))
    except InvalidSignature as error:
        raise QuestEvidenceRejectedError("signature_verification_failed") from error


def verify_quest_checkpoint(
    checkpoint: QuestCheckpoint,
    *,
    current_record: QuestRecord,
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedQuestPublicKeyResolver | None = None,
    expected_verifier_runtime_id: UUID | None = None,
) -> None:
    """Authenticate and bind a checkpoint to the exact persisted Quest projection."""

    _verify_signed_digest(
        compute_quest_checkpoint_digest(checkpoint),
        checkpoint.verification.integrity,
        trusted_public_key=trusted_public_key,
        trusted_public_key_resolver=trusted_public_key_resolver,
    )
    if checkpoint.scope != current_record.scope:
        raise QuestEvidenceRejectedError("checkpoint_quest_scope_mismatch")
    if checkpoint.checkpoint_version != current_record.checkpoint_version:
        raise QuestEvidenceRejectedError("checkpoint_version_mismatch")
    if checkpoint.event_sequence != current_record.event_sequence:
        raise QuestEvidenceRejectedError("checkpoint_event_sequence_mismatch")
    if current_record.last_event_hash is None or not hmac.compare_digest(
        checkpoint.last_event_hash,
        current_record.last_event_hash,
    ):
        raise QuestEvidenceRejectedError("checkpoint_event_hash_mismatch")
    if not hmac.compare_digest(checkpoint.state_hash, current_record.state_hash):
        raise QuestEvidenceRejectedError("checkpoint_state_hash_mismatch")
    if checkpoint.approval_status is not current_record.approval_state.status:
        raise QuestEvidenceRejectedError("checkpoint_approval_status_mismatch")
    if checkpoint.required_resources != current_record.required_resources:
        raise QuestEvidenceRejectedError("checkpoint_resource_scope_mismatch")
    if checkpoint.current_operation_hash != current_record.current_operation_hash:
        raise QuestEvidenceRejectedError("checkpoint_operation_hash_mismatch")
    if (
        expected_verifier_runtime_id is not None
        and checkpoint.verification.verifier_runtime_id != expected_verifier_runtime_id
    ):
        raise QuestEvidenceRejectedError("checkpoint_verifier_runtime_mismatch")


def verify_quest_completion_evidence(
    evidence: QuestCompletionEvidence,
    *,
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedQuestPublicKeyResolver | None = None,
) -> None:
    """Authenticate a canonical completion proof with external trust material."""

    _verify_signed_digest(
        compute_quest_completion_digest(evidence),
        evidence.integrity,
        trusted_public_key=trusted_public_key,
        trusted_public_key_resolver=trusted_public_key_resolver,
    )


class QuestTransitionError(ValueError):
    def __init__(self, previous: QuestState, requested: QuestState, reason: str) -> None:
        self.previous = previous
        self.requested = requested
        self.reason_code = reason
        super().__init__(reason)


_ALLOWED_TRANSITIONS: dict[QuestState, frozenset[QuestState]] = {
    QuestState.DRAFT: frozenset({QuestState.AWAITING_APPROVAL, QuestState.CANCELLED}),
    QuestState.AWAITING_APPROVAL: frozenset({QuestState.READY, QuestState.CANCELLED}),
    QuestState.READY: frozenset({QuestState.RUNNING, QuestState.CANCELLED}),
    QuestState.RUNNING: frozenset(
        {
            QuestState.SUSPENDED,
            QuestState.RECOVERY_REQUIRED,
            QuestState.COMPLETED,
            QuestState.FAILED,
            QuestState.CANCELLED,
        }
    ),
    QuestState.SUSPENDED: frozenset({QuestState.RECOVERY_REQUIRED, QuestState.CANCELLED}),
    QuestState.RECOVERY_REQUIRED: frozenset(
        {
            QuestState.AWAITING_APPROVAL,
            QuestState.READY,
            QuestState.FAILED,
            QuestState.CANCELLED,
        }
    ),
    QuestState.COMPLETED: frozenset(),
    QuestState.FAILED: frozenset(),
    QuestState.CANCELLED: frozenset(),
}


def validate_quest_transition(
    previous: QuestState,
    requested: QuestState,
    *,
    current_record: QuestRecord | None = None,
    completion_evidence: QuestCompletionEvidence | None = None,
    completion_event_id: UUID | None = None,
    completion_event_hash: str | None = None,
    verifier_runtime_id: UUID | None = None,
    persisted_effect_intents: tuple[ToolEffectIntent, ...] = (),
    persisted_effect_receipts: tuple[ToolEffectReceipt, ...] = (),
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedQuestPublicKeyResolver | None = None,
) -> None:
    if requested not in _ALLOWED_TRANSITIONS[previous]:
        reason = (
            "terminal_state_cannot_transition"
            if previous in {QuestState.COMPLETED, QuestState.FAILED, QuestState.CANCELLED}
            else "illegal_state_transition"
        )
        raise QuestTransitionError(previous, requested, reason)
    if requested is not QuestState.COMPLETED:
        if completion_evidence is not None:
            raise QuestTransitionError(
                previous,
                requested,
                "completion_evidence_only_valid_for_completion",
            )
        return
    if (
        current_record is None
        or completion_evidence is None
        or completion_event_id is None
        or completion_event_hash is None
        or verifier_runtime_id is None
    ):
        raise QuestTransitionError(
            previous,
            requested,
            "completion_requires_verified_outputs_and_receipts",
        )

    try:
        verify_quest_completion_evidence(
            completion_evidence,
            trusted_public_key=trusted_public_key,
            trusted_public_key_resolver=trusted_public_key_resolver,
        )
        _validate_completion_binding(
            current_record,
            completion_evidence,
            previous=previous,
            requested=requested,
            completion_event_id=completion_event_id,
            completion_event_hash=completion_event_hash,
            verifier_runtime_id=verifier_runtime_id,
            persisted_effect_intents=persisted_effect_intents,
            persisted_effect_receipts=persisted_effect_receipts,
        )
    except QuestEvidenceRejectedError as error:
        raise QuestTransitionError(previous, requested, error.reason_code) from error


def _validate_completion_binding(
    record: QuestRecord,
    evidence: QuestCompletionEvidence,
    *,
    previous: QuestState,
    requested: QuestState,
    completion_event_id: UUID,
    completion_event_hash: str,
    verifier_runtime_id: UUID,
    persisted_effect_intents: tuple[ToolEffectIntent, ...],
    persisted_effect_receipts: tuple[ToolEffectReceipt, ...],
) -> None:
    if record.state is not previous:
        raise QuestEvidenceRejectedError("completion_record_state_mismatch")
    if evidence.quest_id != record.quest_id:
        raise QuestEvidenceRejectedError("completion_quest_mismatch")
    if evidence.previous_state is not previous or evidence.requested_state is not requested:
        raise QuestEvidenceRejectedError("completion_transition_mismatch")
    if evidence.prior_projection_version != record.projection_version:
        raise QuestEvidenceRejectedError("completion_projection_version_mismatch")
    if evidence.prior_event_sequence != record.event_sequence:
        raise QuestEvidenceRejectedError("completion_event_sequence_replay")
    if record.last_event_hash is None or not hmac.compare_digest(
        evidence.prior_event_hash,
        record.last_event_hash,
    ):
        raise QuestEvidenceRejectedError("completion_prior_event_hash_mismatch")
    if not hmac.compare_digest(evidence.prior_state_hash, record.state_hash):
        raise QuestEvidenceRejectedError("completion_prior_state_hash_mismatch")
    if record.current_operation_hash is None or not hmac.compare_digest(
        evidence.prior_operation_hash,
        record.current_operation_hash,
    ):
        raise QuestEvidenceRejectedError("completion_prior_operation_hash_mismatch")
    if evidence.checkpoint_version != record.checkpoint_version:
        raise QuestEvidenceRejectedError("completion_checkpoint_version_mismatch")
    if evidence.completion_event_id != completion_event_id:
        raise QuestEvidenceRejectedError("completion_event_id_mismatch")
    if not _is_sha256_digest(completion_event_hash) or not hmac.compare_digest(
        evidence.completion_event_hash,
        completion_event_hash,
    ):
        raise QuestEvidenceRejectedError("completion_event_hash_mismatch")
    if evidence.verifier_runtime_id != verifier_runtime_id:
        raise QuestEvidenceRejectedError("completion_verifier_runtime_mismatch")
    if evidence.verified_at < record.last_transition_at:
        raise QuestEvidenceRejectedError("completion_verification_predates_current_state")
    if evidence.expected_output_hashes != record.expected_output_hashes:
        raise QuestEvidenceRejectedError("completion_output_manifest_mismatch")

    expected_effect_evidence = _completion_effect_evidence(
        record.quest_id,
        persisted_effect_intents,
        persisted_effect_receipts,
    )
    if evidence.effect_evidence != expected_effect_evidence:
        raise QuestEvidenceRejectedError("completion_effect_evidence_mismatch")


def _completion_effect_evidence(
    quest_id: UUID,
    intents: tuple[ToolEffectIntent, ...],
    receipts: tuple[ToolEffectReceipt, ...],
) -> tuple[QuestCompletionEffectEvidence, ...]:
    intents_by_id: dict[UUID, ToolEffectIntent] = {}
    for intent in intents:
        if intent.quest_id != quest_id:
            raise QuestEvidenceRejectedError("completion_effect_quest_mismatch")
        if intent.intent_id in intents_by_id:
            raise QuestEvidenceRejectedError("duplicate_completion_effect_intent")
        if intent.dispatch_state is not EffectDispatchState.DISPATCHED:
            raise QuestEvidenceRejectedError("completion_effect_not_dispatched")
        intents_by_id[intent.intent_id] = intent

    receipts_by_intent: dict[UUID, ToolEffectReceipt] = {}
    receipt_ids: set[UUID] = set()
    for receipt in receipts:
        if receipt.quest_id != quest_id:
            raise QuestEvidenceRejectedError("completion_receipt_quest_mismatch")
        if receipt.receipt_id in receipt_ids or receipt.intent_id in receipts_by_intent:
            raise QuestEvidenceRejectedError("duplicate_completion_effect_receipt")
        if receipt.intent_id not in intents_by_id:
            raise QuestEvidenceRejectedError("completion_receipt_without_effect_intent")
        if receipt.outcome is not EffectReceiptOutcome.SUCCEEDED:
            raise QuestEvidenceRejectedError("completion_effect_not_succeeded")
        receipt_ids.add(receipt.receipt_id)
        receipts_by_intent[receipt.intent_id] = receipt

    if set(receipts_by_intent) != set(intents_by_id):
        raise QuestEvidenceRejectedError("completion_effect_receipt_missing")

    return tuple(
        QuestCompletionEffectEvidence(
            intent_id=intent_id,
            intent_digest=compute_tool_effect_intent_digest(intents_by_id[intent_id]),
            receipt_id=receipts_by_intent[intent_id].receipt_id,
            receipt_digest=compute_tool_effect_receipt_digest(receipts_by_intent[intent_id]),
        )
        for intent_id in sorted(intents_by_id, key=str)
    )


def _is_sha256_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_quest_for_execution(
    record: QuestRecord,
    *,
    evaluated_at: datetime,
    runtime_id: UUID,
    exact_operation_hash: str,
) -> None:
    """Re-evaluate persisted Quest authority immediately before execution."""

    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() != timedelta(0):
        raise QuestExecutionRejectedError("evaluation_time_must_use_utc")
    if not isinstance(runtime_id, UUID):
        raise QuestExecutionRejectedError("invalid_runtime_id")
    if not _is_sha256_digest(exact_operation_hash):
        raise QuestExecutionRejectedError("invalid_operation_hash")
    if record.state not in {QuestState.READY, QuestState.RUNNING}:
        raise QuestExecutionRejectedError("quest_not_executable")
    if record.current_operation_hash is None or not hmac.compare_digest(
        record.current_operation_hash,
        exact_operation_hash,
    ):
        raise QuestExecutionRejectedError("quest_operation_mismatch")

    expiration = record.expiration_state
    if expiration.status is ExpirationStatus.EXPIRED or (
        expiration.status is ExpirationStatus.ACTIVE
        and expiration.expires_at is not None
        and expiration.expires_at <= evaluated_at
    ):
        raise QuestExecutionRejectedError("quest_expired")

    approval = record.approval_state
    if approval.status is ApprovalStatus.NOT_REQUIRED:
        return
    if approval.status is not ApprovalStatus.APPROVED:
        raise QuestExecutionRejectedError("approval_not_authorizing")
    if approval.expires_at is None or approval.expires_at <= evaluated_at:
        raise QuestExecutionRejectedError("approval_expired")
    if approval.authorization_runtime_id != runtime_id:
        raise QuestExecutionRejectedError("approval_runtime_mismatch")
    if approval.parameter_hash is None or not hmac.compare_digest(
        approval.parameter_hash,
        exact_operation_hash,
    ):
        raise QuestExecutionRejectedError("approval_operation_mismatch")
