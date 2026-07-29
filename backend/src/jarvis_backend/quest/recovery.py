"""Pure, fail-closed Quest recovery classification."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from jarvis_backend.quest.contracts import (
    ApprovalStatus,
    EffectKind,
    ExpirationStatus,
    QuestCheckpoint,
    QuestEvidenceRejectedError,
    QuestRecord,
    QuestState,
    QuestTransitionError,
    QuestVisibleStatus,
    TrustedQuestPublicKeyResolver,
    validate_quest_transition,
    verify_quest_checkpoint,
)


class StrictFrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, validate_default=True)


RetryCount = Annotated[StrictInt, Field(ge=0, le=20)]
MaximumRetries = Annotated[StrictInt, Field(ge=1, le=20)]


class RepositoryRecoveryState(StrEnum):
    NOT_APPLICABLE = "not_applicable"
    UNCHANGED = "unchanged"
    CHANGED = "changed"
    UNKNOWN = "unknown"


class PendingEffectState(StrEnum):
    NONE = "none"
    NOT_DISPATCHED = "not_dispatched"
    RECEIPT_CONFIRMED = "receipt_confirmed"
    IDEMPOTENTLY_CONFIRMED = "idempotently_confirmed"
    UNKNOWN = "unknown"


class OperationCategory(StrEnum):
    READ_ONLY = "read_only"
    IDEMPOTENT_LOCAL_COMPUTE = "idempotent_local_compute"
    SHELL_COMMAND = "shell_command"
    FILESYSTEM_WRITE = "filesystem_write"
    GIT_COMMIT = "git_commit"
    GIT_PUSH = "git_push"
    MERGE = "merge"
    PACKAGE_INSTALL = "package_install"
    CONNECTOR_WRITE = "connector_write"
    SMART_HOME_ACTION = "smart_home_action"
    ACCOUNT_CHANGE = "account_change"
    SECRET_ACCESS = "secret_access"  # noqa: S105 - capability category, not a secret
    SCREEN_CONTROL = "screen_control"
    APPLICATION_CONTROL = "application_control"
    EXTERNAL_COMMUNICATION = "external_communication"


class RecoveryClassification(StrEnum):
    NONE = "none"
    AUTO_RESUMABLE = "auto_resumable"
    RENEWED_APPROVAL_REQUIRED = "renewed_approval_required"
    STALE_REPOSITORY = "stale_repository"
    EXPIRED = "expired"
    UNKNOWN_SIDE_EFFECT = "unknown_side_effect"
    CORRUPT_CHECKPOINT = "corrupt_checkpoint"
    OUT_OF_SCOPE = "out_of_scope"
    BLOCKED_BY_POLICY = "blocked_by_policy"
    RETRY_EXHAUSTED = "retry_exhausted"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"
    TERMINAL = "terminal"


class RecoveryAction(StrEnum):
    AUTO_RESUME = "auto_resume"
    REQUIRE_NEW_APPROVAL = "require_new_approval"
    REQUIRE_MANUAL_REVIEW = "require_manual_review"
    BLOCK = "block"
    KEEP_TERMINAL = "keep_terminal"


class RecoveryEvidence(StrictFrozenModel):
    schema_version: Literal["1.0"]
    previous_state: QuestState
    checkpoint: QuestCheckpoint | None
    original_scope_unchanged: StrictBool
    resource_scope_valid: StrictBool
    repository_state: RepositoryRecoveryState
    operation_still_valid: StrictBool
    policy_allows_resume: StrictBool
    expiration_status: ExpirationStatus
    retry_count: RetryCount
    maximum_retries: MaximumRetries
    pending_effect_state: PendingEffectState
    effect_kind: EffectKind
    operation_category: OperationCategory
    prior_approval_status: ApprovalStatus
    approval_runtime_id: UUID | None
    current_runtime_id: UUID
    restart_detected: StrictBool
    interruption_detected: StrictBool

    @model_validator(mode="after")
    def validate_recovery_source(self) -> RecoveryEvidence:
        recovery_sources = {
            QuestState.RECOVERY_REQUIRED,
            QuestState.COMPLETED,
            QuestState.FAILED,
            QuestState.CANCELLED,
        }
        if self.previous_state not in recovery_sources:
            raise ValueError(
                "recovery classification requires a recovery-required or terminal Quest; "
                "running or suspended Quests must transition first"
            )
        if (
            self.prior_approval_status is ApprovalStatus.APPROVED
            and self.approval_runtime_id is None
        ):
            raise ValueError("approved recovery evidence requires approval runtime")
        if (
            self.prior_approval_status is ApprovalStatus.NOT_REQUIRED
            and self.approval_runtime_id is not None
        ):
            raise ValueError("not-required approval cannot be bound to a runtime")
        return self


class RecoveryDecision(StrictFrozenModel):
    classification: RecoveryClassification
    action: RecoveryAction
    target_state: QuestState
    visible_status: QuestVisibleStatus
    requires_new_approval: StrictBool
    reason_code: str


_TERMINAL_STATES = frozenset({QuestState.COMPLETED, QuestState.FAILED, QuestState.CANCELLED})
_SENSITIVE_OPERATIONS = frozenset(
    {
        OperationCategory.SHELL_COMMAND,
        OperationCategory.FILESYSTEM_WRITE,
        OperationCategory.GIT_COMMIT,
        OperationCategory.GIT_PUSH,
        OperationCategory.MERGE,
        OperationCategory.PACKAGE_INSTALL,
        OperationCategory.CONNECTOR_WRITE,
        OperationCategory.SMART_HOME_ACTION,
        OperationCategory.ACCOUNT_CHANGE,
        OperationCategory.SECRET_ACCESS,
        OperationCategory.SCREEN_CONTROL,
        OperationCategory.APPLICATION_CONTROL,
        OperationCategory.EXTERNAL_COMMUNICATION,
    }
)
_RENEWABLE_APPROVAL_STATES = frozenset(
    {
        ApprovalStatus.PENDING,
        ApprovalStatus.EXPIRED,
        ApprovalStatus.RENEWAL_REQUIRED,
    }
)
_DENIED_APPROVAL_STATES = frozenset(
    {
        ApprovalStatus.REJECTED,
        ApprovalStatus.REVOKED,
    }
)


def _decision(
    evidence: RecoveryEvidence,
    classification: RecoveryClassification,
    action: RecoveryAction,
    visible_status: QuestVisibleStatus,
    reason_code: str,
    *,
    target_state: QuestState | None = None,
    requires_new_approval: bool = False,
) -> RecoveryDecision:
    resolved_target = target_state or evidence.previous_state
    if resolved_target is not evidence.previous_state:
        try:
            validate_quest_transition(evidence.previous_state, resolved_target)
        except QuestTransitionError as error:
            raise RuntimeError("recovery classifier produced illegal transition") from error
    return RecoveryDecision(
        classification=classification,
        action=action,
        target_state=resolved_target,
        visible_status=visible_status,
        requires_new_approval=requires_new_approval,
        reason_code=reason_code,
    )


def classify_recovery(
    evidence: RecoveryEvidence,
    *,
    current_record: QuestRecord,
    trusted_public_key: Ed25519PublicKey | None = None,
    trusted_public_key_resolver: TrustedQuestPublicKeyResolver | None = None,
    expected_checkpoint_verifier_runtime_id: UUID | None = None,
) -> RecoveryDecision:
    """Classify recovery only after authenticating the persisted checkpoint."""

    if current_record.state is not evidence.previous_state:
        return RecoveryDecision(
            classification=RecoveryClassification.CORRUPT_CHECKPOINT,
            action=RecoveryAction.BLOCK,
            target_state=current_record.state,
            visible_status=QuestVisibleStatus.BLOCKED,
            requires_new_approval=False,
            reason_code="recovery_evidence_state_mismatch",
        )

    if evidence.previous_state in _TERMINAL_STATES:
        visible = {
            QuestState.COMPLETED: QuestVisibleStatus.COMPLETED,
            QuestState.FAILED: QuestVisibleStatus.FAILED,
            QuestState.CANCELLED: QuestVisibleStatus.CANCELLED,
        }[evidence.previous_state]
        return _decision(
            evidence,
            RecoveryClassification.TERMINAL,
            RecoveryAction.KEEP_TERMINAL,
            visible,
            "terminal_quest_remains_terminal",
        )

    if evidence.checkpoint is None:
        return _decision(
            evidence,
            RecoveryClassification.CORRUPT_CHECKPOINT,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "checkpoint_missing",
        )
    try:
        verify_quest_checkpoint(
            evidence.checkpoint,
            current_record=current_record,
            trusted_public_key=trusted_public_key,
            trusted_public_key_resolver=trusted_public_key_resolver,
            expected_verifier_runtime_id=expected_checkpoint_verifier_runtime_id,
        )
    except QuestEvidenceRejectedError:
        return _decision(
            evidence,
            RecoveryClassification.CORRUPT_CHECKPOINT,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "checkpoint_authentication_failed",
        )

    if (
        evidence.retry_count != current_record.retry_count
        or evidence.expiration_status is not current_record.expiration_state.status
        or evidence.prior_approval_status is not current_record.approval_state.status
        or evidence.approval_runtime_id != current_record.approval_state.authorization_runtime_id
    ):
        return _decision(
            evidence,
            RecoveryClassification.CORRUPT_CHECKPOINT,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "recovery_evidence_projection_mismatch",
        )

    if not evidence.original_scope_unchanged or not evidence.resource_scope_valid:
        return _decision(
            evidence,
            RecoveryClassification.OUT_OF_SCOPE,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "original_resource_scope_changed",
        )

    if evidence.expiration_status is ExpirationStatus.EXPIRED:
        return _decision(
            evidence,
            RecoveryClassification.EXPIRED,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "quest_or_operation_expired",
        )

    if evidence.repository_state in {
        RepositoryRecoveryState.CHANGED,
        RepositoryRecoveryState.UNKNOWN,
    }:
        return _decision(
            evidence,
            RecoveryClassification.STALE_REPOSITORY,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.STALE,
            "repository_state_changed_or_unknown",
        )

    if evidence.pending_effect_state is PendingEffectState.UNKNOWN:
        return _decision(
            evidence,
            RecoveryClassification.UNKNOWN_SIDE_EFFECT,
            RecoveryAction.REQUIRE_MANUAL_REVIEW,
            QuestVisibleStatus.BLOCKED,
            "external_side_effect_outcome_unknown",
            requires_new_approval=True,
        )

    if evidence.retry_count >= evidence.maximum_retries:
        return _decision(
            evidence,
            RecoveryClassification.RETRY_EXHAUSTED,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "retry_limit_reached",
        )

    if not evidence.operation_still_valid:
        return _decision(
            evidence,
            RecoveryClassification.MANUAL_REVIEW_REQUIRED,
            RecoveryAction.REQUIRE_MANUAL_REVIEW,
            QuestVisibleStatus.BLOCKED,
            "operation_no_longer_valid",
        )

    if not evidence.policy_allows_resume:
        return _decision(
            evidence,
            RecoveryClassification.BLOCKED_BY_POLICY,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "policy_denied_resume",
        )

    if evidence.prior_approval_status in _DENIED_APPROVAL_STATES:
        return _decision(
            evidence,
            RecoveryClassification.BLOCKED_BY_POLICY,
            RecoveryAction.BLOCK,
            QuestVisibleStatus.BLOCKED,
            "prior_approval_rejected_or_revoked",
        )

    if evidence.prior_approval_status in _RENEWABLE_APPROVAL_STATES:
        return _decision(
            evidence,
            RecoveryClassification.RENEWED_APPROVAL_REQUIRED,
            RecoveryAction.REQUIRE_NEW_APPROVAL,
            QuestVisibleStatus.WAITING_FOR_APPROVAL,
            "prior_approval_is_not_reusable",
            target_state=QuestState.AWAITING_APPROVAL,
            requires_new_approval=True,
        )

    approval_is_from_previous_runtime = (
        evidence.approval_runtime_id is not None
        and evidence.approval_runtime_id != evidence.current_runtime_id
    )
    if evidence.restart_detected and evidence.operation_category in _SENSITIVE_OPERATIONS:
        return _decision(
            evidence,
            RecoveryClassification.RENEWED_APPROVAL_REQUIRED,
            RecoveryAction.REQUIRE_NEW_APPROVAL,
            QuestVisibleStatus.WAITING_FOR_APPROVAL,
            "sensitive_operation_requires_post_restart_approval",
            target_state=QuestState.AWAITING_APPROVAL,
            requires_new_approval=True,
        )
    if (
        approval_is_from_previous_runtime
        and evidence.prior_approval_status is ApprovalStatus.APPROVED
    ):
        return _decision(
            evidence,
            RecoveryClassification.RENEWED_APPROVAL_REQUIRED,
            RecoveryAction.REQUIRE_NEW_APPROVAL,
            QuestVisibleStatus.WAITING_FOR_APPROVAL,
            "approval_evidence_is_stale",
            target_state=QuestState.AWAITING_APPROVAL,
            requires_new_approval=True,
        )

    safely_replayable_operation = evidence.operation_category in {
        OperationCategory.READ_ONLY,
        OperationCategory.IDEMPOTENT_LOCAL_COMPUTE,
    }
    safely_replayable_effect = evidence.effect_kind in {
        EffectKind.READ_ONLY,
        EffectKind.IDEMPOTENT,
    }
    verified_effect_state = evidence.pending_effect_state in {
        PendingEffectState.NONE,
        PendingEffectState.NOT_DISPATCHED,
        PendingEffectState.RECEIPT_CONFIRMED,
        PendingEffectState.IDEMPOTENTLY_CONFIRMED,
    }
    if safely_replayable_operation and safely_replayable_effect and verified_effect_state:
        return _decision(
            evidence,
            RecoveryClassification.AUTO_RESUMABLE,
            RecoveryAction.AUTO_RESUME,
            QuestVisibleStatus.RECOVERABLE,
            "verified_read_only_or_idempotent_resume",
            target_state=QuestState.READY,
        )

    return _decision(
        evidence,
        RecoveryClassification.MANUAL_REVIEW_REQUIRED,
        RecoveryAction.REQUIRE_MANUAL_REVIEW,
        QuestVisibleStatus.BLOCKED,
        "recovery_not_proven_safe",
    )
