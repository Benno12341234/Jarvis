"""State, restart, signature, and replay rules for durable Quest contracts."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError

from jarvis_backend.quest.contracts import (
    ApprovalStatus,
    EffectDispatchState,
    EffectKind,
    EffectReceiptOutcome,
    ExpirationStatus,
    QuestCheckpoint,
    QuestCompletionEvidence,
    QuestEvidenceRejectedError,
    QuestExecutionRejectedError,
    QuestRecord,
    QuestState,
    QuestTransitionError,
    QuestVisibleStatus,
    ToolEffectIntent,
    ToolEffectReceipt,
    compute_quest_checkpoint_digest,
    compute_quest_completion_digest,
    compute_tool_effect_intent_digest,
    compute_tool_effect_receipt_digest,
    seal_quest_checkpoint,
    seal_quest_completion_evidence,
    validate_quest_for_execution,
    validate_quest_transition,
    verify_quest_checkpoint,
)
from jarvis_backend.quest.recovery import (
    OperationCategory,
    PendingEffectState,
    RecoveryAction,
    RecoveryClassification,
    RecoveryDecision,
    RecoveryEvidence,
    RepositoryRecoveryState,
    classify_recovery,
)

_NOW = datetime(2026, 7, 29, 12, tzinfo=UTC)
_EVENT_HASH = "a" * 64
_OUTPUT_HASH = "b" * 64
_COMPLETION_EVENT_HASH = "c" * 64
_STATE_HASH = "d" * 64
_OPERATION_HASH = "e" * 64
_RESULT_HASH = "f" * 64
_SIGNING_KEY_ID = "quest-verifier-key-1"
_VERIFIER_RUNTIME_ID = uuid4()
_PRIVATE_KEY = Ed25519PrivateKey.generate()


def _proof_integrity() -> dict[str, object]:
    return {
        "algorithm": "sha256",
        "canonicalization": "jarvis-json-v1",
        "content_digest": "0" * 64,
        "signing_key_id": _SIGNING_KEY_ID,
        "signature_algorithm": "ed25519",
        "signature": base64.b64encode(b"\0" * 64).decode("ascii"),
    }


def _quest_record_data(**updates: object) -> dict[str, object]:
    quest_id = uuid4()
    values: dict[str, object] = {
        "schema_version": "1.0",
        "quest_id": quest_id,
        "scope": {
            "quest_id": quest_id,
            "project_id": uuid4(),
            "repository_id": uuid4(),
            "worktree_id": uuid4(),
        },
        "owner_identity": "windows:S-1-5-21-test",
        "quest_type": "coding",
        "objective_hash": _OPERATION_HASH,
        "parent_quest_id": None,
        "created_at": _NOW,
        "last_transition_at": _NOW,
        "event_sequence": 4,
        "last_event_hash": _EVENT_HASH,
        "projection_version": 4,
        "state_hash": _STATE_HASH,
        "state": "running",
        "current_step_id": uuid4(),
        "current_operation_hash": _OPERATION_HASH,
        "previous_completed_step_id": uuid4(),
        "next_intended_step_id": uuid4(),
        "checkpoint_version": 2,
        "expected_output_hashes": [_OUTPUT_HASH],
        "required_resources": [
            {
                "resource_id": "repository:approved",
                "resource_type": "repository",
                "access": "read",
                "canonical_state_hash": _EVENT_HASH,
            }
        ],
        "approval_state": {
            "status": "not_required",
            "approval_evidence_id": None,
            "approved_by": None,
            "approved_at": None,
            "expires_at": None,
            "parameter_hash": None,
            "authorization_runtime_id": None,
        },
        "expiration_state": {
            "status": "no_expiration",
            "expires_at": None,
        },
        "retry_count": 0,
        "failure_reason": None,
        "recovery_classification": None,
        "rollback_reference": None,
        "audit_correlation_id": uuid4(),
    }
    values.update(updates)
    return values


def _approved_state(
    runtime_id: UUID,
    *,
    expires_at: datetime = _NOW + timedelta(hours=2),
    parameter_hash: str = _OPERATION_HASH,
) -> dict[str, object]:
    return {
        "status": ApprovalStatus.APPROVED,
        "approval_evidence_id": uuid4(),
        "approved_by": "windows:S-1-5-21-approver",
        "approved_at": _NOW - timedelta(hours=1),
        "expires_at": expires_at,
        "parameter_hash": parameter_hash,
        "authorization_runtime_id": runtime_id,
    }


def _terminal_record_data(state: QuestState) -> dict[str, object]:
    updates: dict[str, object] = {
        "state": state,
        "current_step_id": None,
        "next_intended_step_id": None,
    }
    if state is QuestState.FAILED:
        updates["failure_reason"] = {
            "code": "terminal_failure",
            "safe_message": "Quest failed safely.",
        }
    return _quest_record_data(**updates)


def _checkpoint_data(record: QuestRecord, **updates: object) -> dict[str, object]:
    repository = None
    if record.scope.repository_id is not None:
        repository = {
            "repository_id": record.scope.repository_id,
            "worktree_id": record.scope.worktree_id,
            "head_commit": _EVENT_HASH,
            "index_tree_hash": _EVENT_HASH,
            "working_tree_hash": _EVENT_HASH,
        }
    values: dict[str, object] = {
        "schema_version": "1.0",
        "checkpoint_id": uuid4(),
        "scope": record.scope.model_dump(mode="json"),
        "checkpoint_version": record.checkpoint_version,
        "event_sequence": record.event_sequence,
        "last_event_hash": record.last_event_hash,
        "state_hash": record.state_hash,
        "captured_at": record.last_transition_at,
        "captured_runtime_id": uuid4(),
        "current_step_id": record.current_step_id,
        "current_operation_hash": record.current_operation_hash,
        "previous_completed_step_id": record.previous_completed_step_id,
        "next_intended_step_id": record.next_intended_step_id,
        "approval_status": record.approval_state.status,
        "required_resources": [
            resource.model_dump(mode="json") for resource in record.required_resources
        ],
        "repository": repository,
        "encrypted_payload_reference": "checkpoint-payload",
        "safe_boundary": True,
        "verification": {
            "verified": True,
            "event_chain_verified": True,
            "verifier_version": "checkpoint-verifier/1",
            "verifier_runtime_id": _VERIFIER_RUNTIME_ID,
            "verified_at": record.last_transition_at + timedelta(microseconds=1),
            "state_hash": record.state_hash,
            "integrity": _proof_integrity(),
        },
    }
    values.update(updates)
    return values


def _sign_checkpoint(
    record: QuestRecord,
    *,
    private_key: Ed25519PrivateKey = _PRIVATE_KEY,
    updates: dict[str, object] | None = None,
) -> QuestCheckpoint:
    checkpoint = QuestCheckpoint.model_validate(_checkpoint_data(record, **(updates or {})))
    sealed = seal_quest_checkpoint(checkpoint)
    signature = private_key.sign(bytes.fromhex(sealed.verification.integrity.content_digest))
    integrity = sealed.verification.integrity.model_copy(
        update={"signature": base64.b64encode(signature).decode("ascii")}
    )
    verification = sealed.verification.model_copy(update={"integrity": integrity})
    return sealed.model_copy(update={"verification": verification})


def _tool_effect_pair(
    record: QuestRecord,
    *,
    outcome: EffectReceiptOutcome = EffectReceiptOutcome.SUCCEEDED,
) -> tuple[ToolEffectIntent, ToolEffectReceipt]:
    intent = ToolEffectIntent.model_validate(
        {
            "schema_version": "1.0",
            "intent_id": uuid4(),
            "quest_id": record.quest_id,
            "step_id": record.current_step_id,
            "tool_call_id": uuid4(),
            "tool_id": "tool:writer",
            "provider_id": None,
            "effect_kind": EffectKind.IDEMPOTENT,
            "parameter_hash": _OPERATION_HASH,
            "policy_evidence": {
                "policy_decision_id": uuid4(),
                "policy_id": "quest-policy",
                "policy_version": "1",
                "capability": "filesystem.write",
                "resource_id": "repository:approved",
                "parameter_hash": _OPERATION_HASH,
                "evaluated_at": _NOW,
                "authorization_runtime_id": uuid4(),
                "approval_evidence_id": None,
            },
            "idempotency_key": uuid4(),
            "created_at": _NOW,
            "dispatch_state": EffectDispatchState.DISPATCHED,
        }
    )
    receipt = ToolEffectReceipt.model_validate(
        {
            "schema_version": "1.0",
            "receipt_id": uuid4(),
            "intent_id": intent.intent_id,
            "quest_id": record.quest_id,
            "outcome": outcome,
            "result_hash": _RESULT_HASH,
            "provider_operation_id": "provider-operation-1",
            "received_at": _NOW + timedelta(microseconds=1),
            "idempotency_confirmed": True,
            "provider_replay_metadata": None,
        }
    )
    return intent, receipt


def _completion_evidence_data(
    record: QuestRecord,
    *,
    completion_event_id: UUID,
    intent: ToolEffectIntent,
    receipt: ToolEffectReceipt,
    **updates: object,
) -> dict[str, object]:
    values: dict[str, object] = {
        "schema_version": "1.0",
        "quest_id": record.quest_id,
        "previous_state": QuestState.RUNNING,
        "requested_state": QuestState.COMPLETED,
        "prior_projection_version": record.projection_version,
        "prior_event_sequence": record.event_sequence,
        "prior_event_hash": record.last_event_hash,
        "prior_state_hash": record.state_hash,
        "prior_operation_hash": record.current_operation_hash,
        "checkpoint_version": record.checkpoint_version,
        "completion_event_id": completion_event_id,
        "completion_event_sequence": record.event_sequence + 1,
        "completion_event_hash": _COMPLETION_EVENT_HASH,
        "expected_output_hashes": list(record.expected_output_hashes),
        "effect_evidence": [
            {
                "intent_id": intent.intent_id,
                "intent_digest": compute_tool_effect_intent_digest(intent),
                "receipt_id": receipt.receipt_id,
                "receipt_digest": compute_tool_effect_receipt_digest(receipt),
            }
        ],
        "verifier_version": "quest-completion-verifier/1",
        "verifier_runtime_id": _VERIFIER_RUNTIME_ID,
        "verified_at": _NOW + timedelta(microseconds=2),
        "integrity": _proof_integrity(),
    }
    values.update(updates)
    return values


def _sign_completion_evidence(
    record: QuestRecord,
    *,
    completion_event_id: UUID,
    intent: ToolEffectIntent,
    receipt: ToolEffectReceipt,
    private_key: Ed25519PrivateKey = _PRIVATE_KEY,
    updates: dict[str, object] | None = None,
) -> QuestCompletionEvidence:
    evidence = QuestCompletionEvidence.model_validate(
        _completion_evidence_data(
            record,
            completion_event_id=completion_event_id,
            intent=intent,
            receipt=receipt,
            **(updates or {}),
        )
    )
    sealed = seal_quest_completion_evidence(evidence)
    signature = private_key.sign(bytes.fromhex(sealed.integrity.content_digest))
    integrity = sealed.integrity.model_copy(
        update={"signature": base64.b64encode(signature).decode("ascii")}
    )
    return sealed.model_copy(update={"integrity": integrity})


def _recovery_case(
    **evidence_updates: object,
) -> tuple[QuestRecord, RecoveryEvidence]:
    previous_state = cast(
        QuestState, evidence_updates.get("previous_state", QuestState.RECOVERY_REQUIRED)
    )
    approval_status = cast(
        ApprovalStatus, evidence_updates.get("prior_approval_status", ApprovalStatus.NOT_REQUIRED)
    )
    approval_runtime_id = evidence_updates.get("approval_runtime_id")
    if approval_status is ApprovalStatus.APPROVED:
        if approval_runtime_id is None:
            approval_runtime_id = uuid4()
            evidence_updates["approval_runtime_id"] = approval_runtime_id
        assert isinstance(approval_runtime_id, UUID)
        approval_state = _approved_state(approval_runtime_id)
    else:
        approval_state = {
            "status": approval_status,
            "approval_evidence_id": None,
            "approved_by": None,
            "approved_at": None,
            "expires_at": None,
            "parameter_hash": None,
            "authorization_runtime_id": approval_runtime_id,
        }

    expiration_status = cast(
        ExpirationStatus, evidence_updates.get("expiration_status", ExpirationStatus.NO_EXPIRATION)
    )
    expiration_state: dict[str, object] = {
        "status": expiration_status,
        "expires_at": None,
    }
    if expiration_status is ExpirationStatus.ACTIVE:
        expiration_state["expires_at"] = _NOW + timedelta(hours=2)
    elif expiration_status is ExpirationStatus.EXPIRED:
        expiration_state["expires_at"] = _NOW - timedelta(seconds=1)

    record_updates: dict[str, object] = {
        "state": previous_state,
        "approval_state": approval_state,
        "expiration_state": expiration_state,
        "retry_count": evidence_updates.get("retry_count", 0),
    }
    if previous_state is QuestState.RECOVERY_REQUIRED:
        record_updates["recovery_classification"] = "restart_interruption"
    elif previous_state in {
        QuestState.COMPLETED,
        QuestState.FAILED,
        QuestState.CANCELLED,
    }:
        record_updates.update(_terminal_record_data(previous_state))
        record_updates["state"] = previous_state
        record_updates["approval_state"] = approval_state
        record_updates["expiration_state"] = expiration_state
        record_updates["retry_count"] = evidence_updates.get("retry_count", 0)

    record = QuestRecord.model_validate(_quest_record_data(**record_updates))
    checkpoint = (
        None
        if previous_state
        in {
            QuestState.COMPLETED,
            QuestState.FAILED,
            QuestState.CANCELLED,
        }
        else _sign_checkpoint(record)
    )
    values: dict[str, object] = {
        "schema_version": "1.0",
        "previous_state": previous_state,
        "checkpoint": checkpoint,
        "original_scope_unchanged": True,
        "resource_scope_valid": True,
        "repository_state": "unchanged",
        "operation_still_valid": True,
        "policy_allows_resume": True,
        "expiration_status": expiration_status,
        "retry_count": record.retry_count,
        "maximum_retries": 3,
        "pending_effect_state": "none",
        "effect_kind": "read_only",
        "operation_category": "read_only",
        "prior_approval_status": approval_status,
        "approval_runtime_id": approval_runtime_id,
        "current_runtime_id": uuid4(),
        "restart_detected": True,
        "interruption_detected": True,
    }
    values.update(evidence_updates)
    return record, RecoveryEvidence.model_validate(values)


def _classify(**updates: object) -> RecoveryDecision:
    record, evidence = _recovery_case(**updates)
    return classify_recovery(
        evidence,
        current_record=record,
        trusted_public_key=_PRIVATE_KEY.public_key(),
    )


def test_quest_schema_is_frozen_and_rejects_unknown_or_excessive_retry() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    with pytest.raises(ValidationError):
        record.retry_count = 2  # type: ignore[misc]

    data = _quest_record_data(schema_version="2.0", state="magically_resumed")
    data["unknown"] = "field"
    with pytest.raises(ValidationError):
        QuestRecord.model_validate(data)

    with pytest.raises(ValidationError):
        QuestRecord.model_validate(_quest_record_data(retry_count=21))

    genesis = QuestRecord.model_validate(_quest_record_data(event_sequence=0, last_event_hash=None))
    assert genesis.last_event_hash is None
    with pytest.raises(ValidationError, match="sequence and hash"):
        QuestRecord.model_validate(
            _quest_record_data(event_sequence=0, last_event_hash=_EVENT_HASH)
        )


def test_quest_scope_must_match_record_and_remain_hierarchical() -> None:
    data = _quest_record_data()
    scope = data["scope"]
    assert isinstance(scope, dict)
    scope["quest_id"] = uuid4()
    with pytest.raises(ValidationError, match="scope does not match"):
        QuestRecord.model_validate(data)

    data = _quest_record_data()
    scope = data["scope"]
    assert isinstance(scope, dict)
    scope["repository_id"] = None
    with pytest.raises(ValidationError, match="worktree scope requires"):
        QuestRecord.model_validate(data)


@pytest.mark.parametrize("state", [QuestState.READY, QuestState.RUNNING])
@pytest.mark.parametrize(
    "approval_status",
    [
        ApprovalStatus.PENDING,
        ApprovalStatus.REJECTED,
        ApprovalStatus.EXPIRED,
        ApprovalStatus.REVOKED,
        ApprovalStatus.RENEWAL_REQUIRED,
    ],
)
def test_active_quests_reject_non_authorizing_approval_states(
    state: QuestState,
    approval_status: ApprovalStatus,
) -> None:
    data = _quest_record_data(state=state)
    approval = data["approval_state"]
    assert isinstance(approval, dict)
    approval["status"] = approval_status
    with pytest.raises(ValidationError, match="requires approved or not-required"):
        QuestRecord.model_validate(data)


def test_active_quest_rejects_expired_approval_or_quest_projection() -> None:
    with pytest.raises(ValidationError, match="exact operation hash"):
        QuestRecord.model_validate(_quest_record_data(current_operation_hash=None))

    with pytest.raises(ValidationError, match="approval has expired"):
        QuestRecord.model_validate(
            _quest_record_data(
                approval_state=_approved_state(
                    uuid4(),
                    expires_at=_NOW - timedelta(microseconds=1),
                )
            )
        )

    with pytest.raises(ValidationError, match="expired Quest"):
        QuestRecord.model_validate(
            _quest_record_data(
                expiration_state={
                    "status": ExpirationStatus.EXPIRED,
                    "expires_at": _NOW - timedelta(seconds=1),
                }
            )
        )


def test_checkpoint_requires_signed_positive_verifier_assertions() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    data = _checkpoint_data(record)
    verification = data["verification"]
    assert isinstance(verification, dict)
    verification["verified"] = False
    with pytest.raises(ValidationError):
        QuestCheckpoint.model_validate(data)

    data = _checkpoint_data(record)
    verification = data["verification"]
    assert isinstance(verification, dict)
    verification["event_chain_verified"] = False
    with pytest.raises(ValidationError):
        QuestCheckpoint.model_validate(data)


def test_checkpoint_verification_cannot_predate_capture() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    data = _checkpoint_data(record)
    verification = data["verification"]
    assert isinstance(verification, dict)
    verification["verified_at"] = _NOW - timedelta(microseconds=1)
    with pytest.raises(ValidationError, match="before it is captured"):
        QuestCheckpoint.model_validate(data)


def test_checkpoint_signature_verifies_with_trusted_key_resolver() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    checkpoint = _sign_checkpoint(record)
    resolved: list[str] = []

    def resolve_key(key_id: str) -> Ed25519PublicKey:
        resolved.append(key_id)
        return _PRIVATE_KEY.public_key()

    verify_quest_checkpoint(
        checkpoint,
        current_record=record,
        trusted_public_key_resolver=resolve_key,
        expected_verifier_runtime_id=_VERIFIER_RUNTIME_ID,
    )
    assert resolved == [_SIGNING_KEY_ID]
    assert checkpoint.verification.integrity.content_digest == (
        compute_quest_checkpoint_digest(checkpoint)
    )
    with pytest.raises(
        QuestEvidenceRejectedError,
        match="checkpoint_verifier_runtime_mismatch",
    ):
        verify_quest_checkpoint(
            checkpoint,
            current_record=record,
            trusted_public_key=_PRIVATE_KEY.public_key(),
            expected_verifier_runtime_id=uuid4(),
        )


def test_checkpoint_tampering_or_cross_quest_replay_is_rejected() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    checkpoint = _sign_checkpoint(record)
    tampered = checkpoint.model_copy(update={"event_sequence": checkpoint.event_sequence + 1})
    with pytest.raises(QuestEvidenceRejectedError, match="proof_digest_mismatch"):
        verify_quest_checkpoint(
            tampered,
            current_record=record,
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )

    other_record = QuestRecord.model_validate(_quest_record_data())
    with pytest.raises(QuestEvidenceRejectedError, match="scope_mismatch"):
        verify_quest_checkpoint(
            checkpoint,
            current_record=other_record,
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )


def test_checkpoint_from_untrusted_key_is_rejected() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    checkpoint = _sign_checkpoint(record)
    with pytest.raises(QuestEvidenceRejectedError, match="signature_verification_failed"):
        verify_quest_checkpoint(
            checkpoint,
            current_record=record,
            trusted_public_key=Ed25519PrivateKey.generate().public_key(),
        )


def test_terminal_quest_never_transitions_back_to_active() -> None:
    for terminal in (
        QuestState.COMPLETED,
        QuestState.FAILED,
        QuestState.CANCELLED,
    ):
        with pytest.raises(QuestTransitionError) as raised:
            validate_quest_transition(terminal, QuestState.RUNNING)
        assert raised.value.reason_code == "terminal_state_cannot_transition"


def test_completion_requires_authenticated_exact_evidence() -> None:
    with pytest.raises(QuestTransitionError) as raised:
        validate_quest_transition(QuestState.RUNNING, QuestState.COMPLETED)
    assert raised.value.reason_code == "completion_requires_verified_outputs_and_receipts"

    record = QuestRecord.model_validate(_quest_record_data())
    intent, receipt = _tool_effect_pair(record)
    completion_event_id = uuid4()
    evidence = _sign_completion_evidence(
        record,
        completion_event_id=completion_event_id,
        intent=intent,
        receipt=receipt,
    )
    resolved: list[str] = []

    def resolve_key(key_id: str) -> Ed25519PublicKey:
        resolved.append(key_id)
        return _PRIVATE_KEY.public_key()

    validate_quest_transition(
        QuestState.RUNNING,
        QuestState.COMPLETED,
        current_record=record,
        completion_evidence=evidence,
        completion_event_id=completion_event_id,
        completion_event_hash=_COMPLETION_EVENT_HASH,
        verifier_runtime_id=_VERIFIER_RUNTIME_ID,
        persisted_effect_intents=(intent,),
        persisted_effect_receipts=(receipt,),
        trusted_public_key_resolver=resolve_key,
    )
    assert resolved == [_SIGNING_KEY_ID]
    assert evidence.integrity.content_digest == compute_quest_completion_digest(evidence)


def test_completion_forgery_and_untrusted_signature_fail() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    intent, receipt = _tool_effect_pair(record)
    completion_event_id = uuid4()
    evidence = _sign_completion_evidence(
        record,
        completion_event_id=completion_event_id,
        intent=intent,
        receipt=receipt,
    )
    forged = evidence.model_copy(update={"completion_event_hash": "9" * 64})

    for candidate, key in (
        (forged, _PRIVATE_KEY.public_key()),
        (evidence, Ed25519PrivateKey.generate().public_key()),
    ):
        with pytest.raises(QuestTransitionError) as raised:
            validate_quest_transition(
                QuestState.RUNNING,
                QuestState.COMPLETED,
                current_record=record,
                completion_evidence=candidate,
                completion_event_id=completion_event_id,
                completion_event_hash=_COMPLETION_EVENT_HASH,
                verifier_runtime_id=_VERIFIER_RUNTIME_ID,
                persisted_effect_intents=(intent,),
                persisted_effect_receipts=(receipt,),
                trusted_public_key=key,
            )
        assert raised.value.reason_code in {
            "proof_digest_mismatch",
            "signature_verification_failed",
        }


def test_completion_cross_quest_and_projection_replay_fail() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    intent, receipt = _tool_effect_pair(record)
    completion_event_id = uuid4()
    evidence = _sign_completion_evidence(
        record,
        completion_event_id=completion_event_id,
        intent=intent,
        receipt=receipt,
    )

    other_record = QuestRecord.model_validate(_quest_record_data())
    with pytest.raises(QuestTransitionError) as cross_quest:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=other_record,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=_COMPLETION_EVENT_HASH,
            verifier_runtime_id=_VERIFIER_RUNTIME_ID,
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert cross_quest.value.reason_code == "completion_quest_mismatch"

    replayed_record = record.model_copy(
        update={
            "projection_version": record.projection_version + 1,
            "event_sequence": record.event_sequence + 1,
            "last_event_hash": _COMPLETION_EVENT_HASH,
        }
    )
    with pytest.raises(QuestTransitionError) as replay:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=replayed_record,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=_COMPLETION_EVENT_HASH,
            verifier_runtime_id=_VERIFIER_RUNTIME_ID,
            persisted_effect_intents=(intent,),
            persisted_effect_receipts=(receipt,),
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert replay.value.reason_code == "completion_projection_version_mismatch"

    changed_operation = record.model_copy(update={"current_operation_hash": "1" * 64})
    with pytest.raises(QuestTransitionError) as operation_replay:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=changed_operation,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=_COMPLETION_EVENT_HASH,
            verifier_runtime_id=_VERIFIER_RUNTIME_ID,
            persisted_effect_intents=(intent,),
            persisted_effect_receipts=(receipt,),
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert operation_replay.value.reason_code == "completion_prior_operation_hash_mismatch"


def test_completion_receipt_effect_or_runtime_mismatch_fails() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    intent, receipt = _tool_effect_pair(record)
    completion_event_id = uuid4()
    evidence = _sign_completion_evidence(
        record,
        completion_event_id=completion_event_id,
        intent=intent,
        receipt=receipt,
    )
    altered_receipt = receipt.model_copy(update={"result_hash": "1" * 64})

    with pytest.raises(QuestTransitionError) as effect_mismatch:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=record,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=_COMPLETION_EVENT_HASH,
            verifier_runtime_id=_VERIFIER_RUNTIME_ID,
            persisted_effect_intents=(intent,),
            persisted_effect_receipts=(altered_receipt,),
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert effect_mismatch.value.reason_code == "completion_effect_evidence_mismatch"

    with pytest.raises(QuestTransitionError) as runtime_mismatch:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=record,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=_COMPLETION_EVENT_HASH,
            verifier_runtime_id=uuid4(),
            persisted_effect_intents=(intent,),
            persisted_effect_receipts=(receipt,),
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert runtime_mismatch.value.reason_code == "completion_verifier_runtime_mismatch"

    with pytest.raises(QuestTransitionError) as event_mismatch:
        validate_quest_transition(
            QuestState.RUNNING,
            QuestState.COMPLETED,
            current_record=record,
            completion_evidence=evidence,
            completion_event_id=completion_event_id,
            completion_event_hash="2" * 64,
            verifier_runtime_id=_VERIFIER_RUNTIME_ID,
            persisted_effect_intents=(intent,),
            persisted_effect_receipts=(receipt,),
            trusted_public_key=_PRIVATE_KEY.public_key(),
        )
    assert event_mismatch.value.reason_code == "completion_event_hash_mismatch"


def test_completion_rejects_missing_or_unsuccessful_effect_receipt() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    intent, receipt = _tool_effect_pair(record)
    completion_event_id = uuid4()
    evidence = _sign_completion_evidence(
        record,
        completion_event_id=completion_event_id,
        intent=intent,
        receipt=receipt,
    )
    failed_receipt = receipt.model_copy(update={"outcome": EffectReceiptOutcome.FAILED})

    for receipts, reason in (
        ((), "completion_effect_receipt_missing"),
        ((failed_receipt,), "completion_effect_not_succeeded"),
    ):
        with pytest.raises(QuestTransitionError) as raised:
            validate_quest_transition(
                QuestState.RUNNING,
                QuestState.COMPLETED,
                current_record=record,
                completion_evidence=evidence,
                completion_event_id=completion_event_id,
                completion_event_hash=_COMPLETION_EVENT_HASH,
                verifier_runtime_id=_VERIFIER_RUNTIME_ID,
                persisted_effect_intents=(intent,),
                persisted_effect_receipts=receipts,
                trusted_public_key=_PRIVATE_KEY.public_key(),
            )
        assert raised.value.reason_code == reason


def test_execution_gate_rechecks_exact_approval_at_execution_time() -> None:
    runtime_id = uuid4()
    record = QuestRecord.model_validate(
        _quest_record_data(approval_state=_approved_state(runtime_id))
    )
    validate_quest_for_execution(
        record,
        evaluated_at=_NOW,
        runtime_id=runtime_id,
        exact_operation_hash=_OPERATION_HASH,
    )

    cases = [
        (
            {
                "evaluated_at": _NOW + timedelta(hours=3),
                "runtime_id": runtime_id,
                "exact_operation_hash": _OPERATION_HASH,
            },
            "approval_expired",
        ),
        (
            {"evaluated_at": _NOW, "runtime_id": uuid4(), "exact_operation_hash": _OPERATION_HASH},
            "approval_runtime_mismatch",
        ),
        (
            {"evaluated_at": _NOW, "runtime_id": runtime_id, "exact_operation_hash": "1" * 64},
            "quest_operation_mismatch",
        ),
    ]
    for arguments, reason in cases:
        with pytest.raises(QuestExecutionRejectedError) as raised:
            validate_quest_for_execution(record, **arguments)  # type: ignore[arg-type]
        assert raised.value.reason_code == reason

    mismatched_approval = record.approval_state.model_copy(update={"parameter_hash": "1" * 64})
    tampered_projection = record.model_copy(update={"approval_state": mismatched_approval})
    with pytest.raises(QuestExecutionRejectedError) as approval_mismatch:
        validate_quest_for_execution(
            tampered_projection,
            evaluated_at=_NOW,
            runtime_id=runtime_id,
            exact_operation_hash=_OPERATION_HASH,
        )
    assert approval_mismatch.value.reason_code == "approval_operation_mismatch"


def test_execution_gate_rechecks_quest_expiry_and_status() -> None:
    record = QuestRecord.model_validate(
        _quest_record_data(
            expiration_state={
                "status": ExpirationStatus.ACTIVE,
                "expires_at": _NOW + timedelta(minutes=1),
            }
        )
    )
    with pytest.raises(QuestExecutionRejectedError) as expired:
        validate_quest_for_execution(
            record,
            evaluated_at=_NOW + timedelta(minutes=2),
            runtime_id=uuid4(),
            exact_operation_hash=_OPERATION_HASH,
        )
    assert expired.value.reason_code == "quest_expired"

    stale_approval = record.approval_state.model_copy(update={"status": ApprovalStatus.REVOKED})
    tampered_projection = record.model_copy(update={"approval_state": stale_approval})
    with pytest.raises(QuestExecutionRejectedError) as revoked:
        validate_quest_for_execution(
            tampered_projection,
            evaluated_at=_NOW,
            runtime_id=uuid4(),
            exact_operation_hash=_OPERATION_HASH,
        )
    assert revoked.value.reason_code == "approval_not_authorizing"


def test_execution_gate_rejects_invalid_time_hash_or_inactive_state() -> None:
    record = QuestRecord.model_validate(_quest_record_data())
    with pytest.raises(QuestExecutionRejectedError) as non_utc:
        validate_quest_for_execution(
            record,
            evaluated_at=datetime(2026, 7, 29, 12),
            runtime_id=uuid4(),
            exact_operation_hash=_OPERATION_HASH,
        )
    assert non_utc.value.reason_code == "evaluation_time_must_use_utc"

    with pytest.raises(QuestExecutionRejectedError) as invalid_hash:
        validate_quest_for_execution(
            record,
            evaluated_at=_NOW,
            runtime_id=uuid4(),
            exact_operation_hash="not-a-digest",
        )
    assert invalid_hash.value.reason_code == "invalid_operation_hash"

    suspended = record.model_copy(update={"state": QuestState.SUSPENDED})
    with pytest.raises(QuestExecutionRejectedError) as inactive:
        validate_quest_for_execution(
            suspended,
            evaluated_at=_NOW,
            runtime_id=uuid4(),
            exact_operation_hash=_OPERATION_HASH,
        )
    assert inactive.value.reason_code == "quest_not_executable"


def test_changed_repository_state_is_stale_and_never_auto_resumed() -> None:
    decision = _classify(repository_state=RepositoryRecoveryState.CHANGED)
    assert decision.classification is RecoveryClassification.STALE_REPOSITORY
    assert decision.action is RecoveryAction.BLOCK


@pytest.mark.parametrize(
    "operation",
    [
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
    ],
)
def test_sensitive_operations_require_renewed_approval_after_restart(
    operation: OperationCategory,
) -> None:
    decision = _classify(
        operation_category=operation,
        effect_kind=EffectKind.NON_IDEMPOTENT,
        prior_approval_status=ApprovalStatus.APPROVED,
        approval_runtime_id=uuid4(),
    )
    assert decision.classification is RecoveryClassification.RENEWED_APPROVAL_REQUIRED
    assert decision.action is RecoveryAction.REQUIRE_NEW_APPROVAL
    assert decision.requires_new_approval is True
    assert decision.target_state is QuestState.AWAITING_APPROVAL


@pytest.mark.parametrize(
    ("approval_status", "expected_action"),
    [
        (ApprovalStatus.PENDING, RecoveryAction.REQUIRE_NEW_APPROVAL),
        (ApprovalStatus.EXPIRED, RecoveryAction.REQUIRE_NEW_APPROVAL),
        (ApprovalStatus.RENEWAL_REQUIRED, RecoveryAction.REQUIRE_NEW_APPROVAL),
        (ApprovalStatus.REJECTED, RecoveryAction.BLOCK),
        (ApprovalStatus.REVOKED, RecoveryAction.BLOCK),
    ],
)
def test_non_authorizing_prior_approval_never_auto_resumes(
    approval_status: ApprovalStatus,
    expected_action: RecoveryAction,
) -> None:
    decision = _classify(prior_approval_status=approval_status)
    assert decision.action is expected_action
    assert decision.action is not RecoveryAction.AUTO_RESUME


def test_recovery_requires_authentic_current_checkpoint() -> None:
    record, evidence = _recovery_case()
    assert evidence.checkpoint is not None
    forged = evidence.checkpoint.model_copy(update={"last_event_hash": "9" * 64})
    evidence = evidence.model_copy(update={"checkpoint": forged})
    decision = classify_recovery(
        evidence,
        current_record=record,
        trusted_public_key=_PRIVATE_KEY.public_key(),
    )
    assert decision.classification is RecoveryClassification.CORRUPT_CHECKPOINT
    assert decision.reason_code == "checkpoint_authentication_failed"

    missing = evidence.model_copy(update={"checkpoint": None})
    decision = classify_recovery(
        missing,
        current_record=record,
        trusted_public_key=_PRIVATE_KEY.public_key(),
    )
    assert decision.classification is RecoveryClassification.CORRUPT_CHECKPOINT
    assert decision.reason_code == "checkpoint_missing"


def test_verified_read_only_work_can_recover_to_ready() -> None:
    decision = _classify()
    assert decision.classification is RecoveryClassification.AUTO_RESUMABLE
    assert decision.action is RecoveryAction.AUTO_RESUME
    assert decision.target_state is QuestState.READY
    validate_quest_transition(QuestState.RECOVERY_REQUIRED, decision.target_state)


def test_unknown_external_effect_never_replays_automatically() -> None:
    decision = _classify(
        pending_effect_state=PendingEffectState.UNKNOWN,
        effect_kind=EffectKind.NON_IDEMPOTENT,
        operation_category=OperationCategory.EXTERNAL_COMMUNICATION,
    )
    assert decision.classification is RecoveryClassification.UNKNOWN_SIDE_EFFECT
    assert decision.action is RecoveryAction.REQUIRE_MANUAL_REVIEW
    assert decision.requires_new_approval is True


def test_expired_quest_cannot_resume() -> None:
    decision = _classify(expiration_status=ExpirationStatus.EXPIRED)
    assert decision.classification is RecoveryClassification.EXPIRED
    assert decision.action is RecoveryAction.BLOCK


def test_terminal_recovery_preserves_honest_visible_state_without_checkpoint() -> None:
    completed = _classify(previous_state=QuestState.COMPLETED)
    assert completed.action is RecoveryAction.KEEP_TERMINAL
    assert completed.visible_status is QuestVisibleStatus.COMPLETED

    cancelled = _classify(previous_state=QuestState.CANCELLED)
    assert cancelled.action is RecoveryAction.KEEP_TERMINAL
    assert cancelled.visible_status is QuestVisibleStatus.CANCELLED


def test_active_quest_must_enter_recovery_required_before_classification() -> None:
    values = {
        "schema_version": "1.0",
        "previous_state": QuestState.RUNNING,
        "checkpoint": None,
        "original_scope_unchanged": True,
        "resource_scope_valid": True,
        "repository_state": "unchanged",
        "operation_still_valid": True,
        "policy_allows_resume": True,
        "expiration_status": "no_expiration",
        "retry_count": 0,
        "maximum_retries": 3,
        "pending_effect_state": "none",
        "effect_kind": "read_only",
        "operation_category": "read_only",
        "prior_approval_status": "not_required",
        "approval_runtime_id": None,
        "current_runtime_id": uuid4(),
        "restart_detected": True,
        "interruption_detected": True,
    }
    with pytest.raises(ValidationError, match="recovery classification requires"):
        RecoveryEvidence.model_validate(values)


def test_recovery_retry_count_is_bounded_to_twenty() -> None:
    _, evidence = _recovery_case()
    values = evidence.model_dump(mode="python")
    values["retry_count"] = 21
    with pytest.raises(ValidationError):
        RecoveryEvidence.model_validate(values)


def test_checkpoint_or_quest_never_accepts_embedded_grant_or_secret_fields() -> None:
    data = _quest_record_data()
    data["active_grant"] = "bearer-secret"
    with pytest.raises(ValidationError):
        QuestRecord.model_validate(data)
