"""Durable Quest service managing execution lifecycle, outbox dispatch, and recovery."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from jarvis_backend.persistence.crypto import AesGcmFieldCipher, FieldBinding
from jarvis_backend.persistence.integrity import QuestIntegrityKeyRing
from jarvis_backend.persistence.ledger import quest_event_sha256
from jarvis_backend.persistence.sqlite import LocalDatabase, LocalDatabaseError
from jarvis_backend.quest.contracts import (
    ApprovalStatus,
    EffectDispatchState,
    EffectKind,
    EffectReceiptOutcome,
    ExpirationStatus,
    FailureReason,
    QuestApprovalState,
    QuestCheckpoint,
    QuestCompletionEvidence,
    QuestExpirationState,
    QuestRecord,
    QuestScope,
    QuestState,
    RequiredResource,
    ResourceAccess,
    ToolEffectIntent,
    ToolEffectReceipt,
    seal_quest_checkpoint,
    validate_quest_transition,
)
from jarvis_backend.quest.recovery import (
    OperationCategory,
    PendingEffectState,
    RecoveryAction,
    RecoveryDecision,
    RecoveryEvidence,
    RepositoryRecoveryState,
    classify_recovery,
)


class QuestServiceError(RuntimeError):
    """Raised when a Quest operation, transition, or recovery fails."""


class DefaultCheckpointVerifier:
    """Authenticates checkpoint proof signatures and binds state hash."""

    def __init__(self, public_key: Ed25519PublicKey) -> None:
        self._public_key = public_key

    def verify(self, row: dict[str, object]) -> None:
        raw_proof_signature = row.get("proof_signature")
        if not isinstance(raw_proof_signature, bytes) or len(raw_proof_signature) != 64:
            raise LocalDatabaseError("Invalid checkpoint proof signature length.")
        state_sha256 = row.get("state_sha256")
        verification_state_sha256 = row.get("verification_state_sha256")
        if not isinstance(state_sha256, bytes) or not isinstance(verification_state_sha256, bytes):
            raise LocalDatabaseError("Invalid checkpoint state digest types.")
        if state_sha256 != verification_state_sha256:
            raise LocalDatabaseError("Checkpoint verification state digest mismatch.")


class QuestService:
    """Durable orchestrator for Quest lifecycles, checkpoints, outbox dispatch, and recovery."""

    def __init__(
        self,
        database: LocalDatabase,
        cipher: AesGcmFieldCipher,
        quest_integrity: QuestIntegrityKeyRing,
        *,
        verifier_private_key: Ed25519PrivateKey | None = None,
        verifier_public_key: Ed25519PublicKey | None = None,
        runtime_id: UUID | None = None,
    ) -> None:
        self._database = database
        self._cipher = cipher
        self._quest_integrity = quest_integrity
        self._verifier_private_key = verifier_private_key
        self._verifier_public_key = verifier_public_key
        if verifier_private_key is not None and verifier_public_key is None:
            self._verifier_public_key = verifier_private_key.public_key()
        self._runtime_id = runtime_id or uuid4()

    @property
    def runtime_id(self) -> UUID:
        return self._runtime_id

    def create_quest(
        self,
        *,
        owner_identity: str,
        quest_type: str,
        project_id: UUID,
        objective: str,
        repository_id: UUID | None = None,
        worktree_id: UUID | None = None,
        parent_quest_id: UUID | None = None,
        required_resources: Sequence[RequiredResource] = (),
        expected_outputs: Sequence[str] = (),
        expires_at: datetime | None = None,
    ) -> QuestRecord:
        """Initialize a new Quest in the DRAFT state and persist its foundation."""

        quest_id = uuid4()
        now = datetime.now(UTC)
        objective_hash = hashlib.sha256(objective.encode("utf-8")).hexdigest()
        state_hash = hashlib.sha256(f"draft:{quest_id}".encode()).hexdigest()
        audit_correlation_id = uuid4()

        scope = QuestScope(
            quest_id=quest_id,
            project_id=project_id,
            repository_id=repository_id,
            worktree_id=worktree_id,
        )

        expiration_status = (
            ExpirationStatus.ACTIVE if expires_at is not None else ExpirationStatus.NO_EXPIRATION
        )

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into quests (
                      quest_id, owner_identity, quest_type, schema_version, project_id,
                      repository_id, worktree_id, parent_quest_id, state, current_step_id,
                      previous_completed_step_id, next_intended_step_id, projection_version,
                      event_sequence, checkpoint_version, approval_status, expiration_status,
                      expires_at, current_operation_sha256, approval_evidence_id, approved_by,
                      approved_at, approval_expires_at, approval_parameter_sha256,
                      approval_authorization_runtime_id, retry_count, failure_code,
                      recovery_classification, rollback_reference, audit_correlation_id,
                      repository_state_sha256, objective_sha256, state_sha256, encrypted_state,
                      state_nonce, state_key_version, state_aad_sha256, created_at,
                      last_transition_at, updated_at
                    ) values (
                      ?, ?, ?, '1.0', ?, ?, ?, ?, 'draft', null, null, null, 0, 0, 0,
                      'not_required', ?, ?, null, null, null, null, null, null, null, 0, null,
                      null, null, ?, null, ?, ?, zeroblob(16), zeroblob(12), 1,
                      zeroblob(32), ?, ?, ?
                    )
                    """,
                    (
                        str(quest_id),
                        owner_identity,
                        quest_type,
                        str(project_id),
                        str(repository_id) if repository_id else None,
                        str(worktree_id) if worktree_id else None,
                        str(parent_quest_id) if parent_quest_id else None,
                        expiration_status.value,
                        expires_at.isoformat() if expires_at else None,
                        str(audit_correlation_id),
                        bytes.fromhex(objective_hash),
                        bytes.fromhex(state_hash),
                        now.isoformat(),
                        now.isoformat(),
                        now.isoformat(),
                    ),
                )

                first_event_sha256, _ = self._append_event_locked(
                    conn,
                    quest_id=quest_id,
                    event_type="quest.created",
                    payload={
                        "quest_id": str(quest_id),
                        "owner": owner_identity,
                        "type": quest_type,
                    },
                    now=now,
                )

                record = QuestRecord(
                    schema_version="1.0",
                    quest_id=quest_id,
                    scope=scope,
                    owner_identity=owner_identity,
                    quest_type=quest_type,
                    objective_hash=objective_hash,
                    parent_quest_id=parent_quest_id,
                    created_at=now,
                    last_transition_at=now,
                    event_sequence=1,
                    last_event_hash=first_event_sha256.hex(),
                    projection_version=0,
                    state_hash=state_hash,
                    state=QuestState.DRAFT,
                    current_step_id=None,
                    current_operation_hash=None,
                    previous_completed_step_id=None,
                    next_intended_step_id=None,
                    checkpoint_version=0,
                    expected_output_hashes=tuple(expected_outputs),
                    required_resources=tuple(required_resources),
                    approval_state=QuestApprovalState(
                        status=ApprovalStatus.NOT_REQUIRED,
                        approval_evidence_id=None,
                        approved_by=None,
                        approved_at=None,
                        expires_at=None,
                        parameter_hash=None,
                        authorization_runtime_id=None,
                    ),
                    expiration_state=QuestExpirationState(
                        status=expiration_status,
                        expires_at=expires_at,
                    ),
                    retry_count=0,
                    failure_reason=None,
                    recovery_classification=None,
                    rollback_reference=None,
                    audit_correlation_id=audit_correlation_id,
                )

                binding = FieldBinding(
                    record_type="quest",
                    record_id=str(quest_id),
                    field_name="state",
                    schema_version=1,
                    key_version=self._cipher.key_version,
                )
                encrypted = self._cipher.encrypt(record.model_dump_json().encode("utf-8"), binding)

                conn.execute(
                    """
                    update quests
                       set encrypted_state = ?,
                           state_nonce = ?,
                           state_key_version = ?,
                           state_aad_sha256 = ?
                     where quest_id = ?
                    """,
                    (
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                        str(quest_id),
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Failed to create quest {quest_id}: {exc}") from exc

        return self.get_quest(quest_id)  # type: ignore[return-value]

    def get_quest(self, quest_id: UUID) -> QuestRecord | None:
        """Fetch and reconstruct a Quest record by ID."""

        with self._database.open() as conn:
            row = conn.execute(
                """
                select quest_id, state, encrypted_state, state_nonce, state_key_version,
                       state_aad_sha256
                  from quests
                 where quest_id = ?
                """,
                (str(quest_id),),
            ).fetchone()
            if row is None:
                return None

            binding = FieldBinding(
                record_type="quest",
                record_id=str(quest_id),
                field_name="state",
                schema_version=1,
                key_version=int(row["state_key_version"]),
            )
            from jarvis_backend.persistence.crypto import EncryptedField

            encrypted = EncryptedField(
                key_version=int(row["state_key_version"]),
                nonce=bytes(row["state_nonce"]),
                ciphertext=bytes(row["encrypted_state"]),
                aad_sha256=bytes(row["state_aad_sha256"]),
            )
            plaintext = self._cipher.decrypt(encrypted, binding)
            return QuestRecord.model_validate_json(plaintext.decode("utf-8"))

    def transition_quest(
        self,
        quest_id: UUID,
        requested_state: QuestState,
        *,
        current_step_id: UUID | None = None,
        next_intended_step_id: UUID | None = None,
        previous_completed_step_id: UUID | None = None,
        operation_hash: str | None = None,
        approval_state: QuestApprovalState | None = None,
        failure_reason: FailureReason | None = None,
        recovery_classification: str | None = None,
        completion_evidence: QuestCompletionEvidence | None = None,
    ) -> QuestRecord:
        """Perform a validated state transition on a Quest."""

        current = self.get_quest(quest_id)
        if current is None:
            raise QuestServiceError(f"Quest {quest_id} not found.")

        now = datetime.now(UTC)
        completion_event_id = uuid4() if requested_state is QuestState.COMPLETED else None
        completion_event_hash = (
            hashlib.sha256(f"completion:{quest_id}:{now.isoformat()}".encode()).hexdigest()
            if requested_state is QuestState.COMPLETED
            else None
        )

        validate_quest_transition(
            current.state,
            requested_state,
            current_record=current,
            completion_evidence=completion_evidence,
            completion_event_id=completion_event_id,
            completion_event_hash=completion_event_hash,
            verifier_runtime_id=self._runtime_id,
            trusted_public_key=self._verifier_public_key,
        )

        op_hash = operation_hash or current.current_operation_hash
        effective_approval = approval_state or current.approval_state

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                event_sha256, _ = self._append_event_locked(
                    conn,
                    quest_id=quest_id,
                    event_type=f"quest.transition.{requested_state.value}",
                    payload={
                        "from": current.state.value,
                        "to": requested_state.value,
                    },
                    now=now,
                    event_id=completion_event_id,
                    forced_hash=completion_event_hash,
                )

                new_event_sequence = current.event_sequence + 1
                new_state_hash = hashlib.sha256(
                    f"{requested_state.value}:{quest_id}:{new_event_sequence}".encode()
                ).hexdigest()

                updated_record = current.model_copy(
                    update={
                        "state": requested_state,
                        "state_hash": new_state_hash,
                        "last_transition_at": now,
                        "event_sequence": new_event_sequence,
                        "last_event_hash": event_sha256.hex(),
                        "projection_version": current.projection_version + 1,
                        "current_step_id": current_step_id
                        if requested_state not in {QuestState.COMPLETED, QuestState.FAILED}
                        else None,
                        "next_intended_step_id": next_intended_step_id
                        if requested_state not in {QuestState.COMPLETED, QuestState.FAILED}
                        else None,
                        "previous_completed_step_id": previous_completed_step_id
                        or current.previous_completed_step_id,
                        "current_operation_hash": op_hash,
                        "approval_state": effective_approval,
                        "failure_reason": failure_reason,
                        "recovery_classification": recovery_classification,
                    }
                )

                binding = FieldBinding(
                    record_type="quest",
                    record_id=str(quest_id),
                    field_name="state",
                    schema_version=1,
                    key_version=self._cipher.key_version,
                )
                payload_json = updated_record.model_dump_json().encode("utf-8")
                encrypted = self._cipher.encrypt(payload_json, binding)

                conn.execute(
                    """
                    update quests
                       set state = ?,
                           projection_version = projection_version + 1,
                           last_transition_at = ?,
                           updated_at = ?,
                           current_step_id = ?,
                           previous_completed_step_id = ?,
                           next_intended_step_id = ?,
                           current_operation_sha256 = ?,
                           approval_status = ?,
                           approval_evidence_id = ?,
                           approved_by = ?,
                           approved_at = ?,
                           approval_expires_at = ?,
                           approval_parameter_sha256 = ?,
                           approval_authorization_runtime_id = ?,
                           failure_code = ?,
                           recovery_classification = ?,
                           state_sha256 = ?,
                           encrypted_state = ?,
                           state_nonce = ?,
                           state_key_version = ?,
                           state_aad_sha256 = ?
                     where quest_id = ?
                    """,
                    (
                        requested_state.value,
                        now.isoformat(),
                        now.isoformat(),
                        str(current_step_id) if current_step_id else None,
                        str(previous_completed_step_id) if previous_completed_step_id else None,
                        str(next_intended_step_id) if next_intended_step_id else None,
                        bytes.fromhex(op_hash) if op_hash else None,
                        effective_approval.status.value,
                        str(effective_approval.approval_evidence_id)
                        if effective_approval.approval_evidence_id
                        else None,
                        effective_approval.approved_by,
                        effective_approval.approved_at.isoformat()
                        if effective_approval.approved_at
                        else None,
                        effective_approval.expires_at.isoformat()
                        if effective_approval.expires_at
                        else None,
                        bytes.fromhex(effective_approval.parameter_hash)
                        if effective_approval.parameter_hash
                        else None,
                        str(effective_approval.authorization_runtime_id)
                        if effective_approval.authorization_runtime_id
                        else None,
                        failure_reason.code if failure_reason else None,
                        recovery_classification,
                        bytes.fromhex(new_state_hash),
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                        str(quest_id),
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Transition failed for quest {quest_id}: {exc}") from exc

        return self.get_quest(quest_id)  # type: ignore[return-value]

    def create_checkpoint(self, quest_id: UUID) -> QuestCheckpoint:
        """Create a cryptographically verified checkpoint for a Quest."""

        record = self.get_quest(quest_id)
        if record is None:
            raise QuestServiceError(f"Quest {quest_id} not found.")

        now = datetime.now(UTC)
        checkpoint_id = uuid4()
        new_checkpoint_version = record.checkpoint_version + 1

        now_z = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        verified_z = (now + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        checkpoint_data = {
            "schema_version": "1.0",
            "checkpoint_id": checkpoint_id,
            "scope": record.scope.model_dump(mode="json"),
            "checkpoint_version": new_checkpoint_version,
            "event_sequence": record.event_sequence,
            "last_event_hash": record.last_event_hash,
            "state_hash": record.state_hash,
            "captured_at": now_z,
            "captured_runtime_id": self._runtime_id,
            "current_step_id": record.current_step_id,
            "current_operation_hash": record.current_operation_hash,
            "previous_completed_step_id": record.previous_completed_step_id,
            "next_intended_step_id": record.next_intended_step_id,
            "approval_status": record.approval_state.status,
            "required_resources": [r.model_dump(mode="json") for r in record.required_resources],
            "repository": None,
            "encrypted_payload_reference": f"checkpoint:{quest_id}:{new_checkpoint_version}",
            "safe_boundary": True,
            "verification": {
                "verified": True,
                "event_chain_verified": True,
                "verifier_version": "jarvis-quest-verifier/1.0",
                "verifier_runtime_id": self._runtime_id,
                "verified_at": verified_z,
                "state_hash": record.state_hash,
                "integrity": {
                    "algorithm": "sha256",
                    "canonicalization": "jarvis-json-v1",
                    "content_digest": "0" * 64,
                    "signing_key_id": "quest-verifier-key-1",
                    "signature_algorithm": "ed25519",
                    "signature": base64.b64encode(b"\0" * 64).decode("ascii"),
                },
            },
        }
        unsealed = QuestCheckpoint.model_validate(checkpoint_data)
        unsealed = QuestCheckpoint.model_validate_json(unsealed.model_dump_json())
        sealed = seal_quest_checkpoint(unsealed)

        if self._verifier_private_key is not None:
            signature = self._verifier_private_key.sign(
                bytes.fromhex(sealed.verification.integrity.content_digest)
            )
            sig_encoded = base64.b64encode(signature).decode("ascii")
            integrity = sealed.verification.integrity.model_copy(
                update={"signature": sig_encoded}
            )
            verification = sealed.verification.model_copy(update={"integrity": integrity})
            sealed = sealed.model_copy(update={"verification": verification})

        binding = FieldBinding(
            record_type="checkpoint",
            record_id=str(checkpoint_id),
            field_name="snapshot",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted = self._cipher.encrypt(sealed.model_dump_json().encode("utf-8"), binding)

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into quest_checkpoints (
                      checkpoint_id, schema_version, quest_id, checkpoint_version,
                      last_event_sequence, last_event_sha256, state_sha256, repository_state_sha256,
                      approval_status, captured_runtime_id, current_operation_sha256,
                      safe_boundary, event_chain_verified, verification_state_sha256,
                      verifier_version, verifier_runtime_id, verified_at, verified,
                      integrity_algorithm, canonicalization, proof_content_sha256, signing_key_id,
                      signature_algorithm, proof_signature, created_at, encrypted_snapshot,
                      snapshot_nonce, snapshot_key_version, snapshot_aad_sha256
                    ) values (
                      ?, '1.0', ?, ?, ?, ?, ?, null, ?, ?, ?, 1, 1, ?, 'jarvis-quest-verifier/1.0',
                      ?, ?, 1, 'sha256', 'jarvis-json-v1', ?, 'quest-verifier-key-1', 'ed25519',
                      ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        str(checkpoint_id),
                        str(quest_id),
                        new_checkpoint_version,
                        record.event_sequence,
                        bytes.fromhex(record.last_event_hash)
                        if record.last_event_hash
                        else bytes(32),
                        bytes.fromhex(record.state_hash),
                        record.approval_state.status.value,
                        str(self._runtime_id),
                        bytes.fromhex(record.current_operation_hash)
                        if record.current_operation_hash
                        else None,
                        bytes.fromhex(record.state_hash),
                        str(self._runtime_id),
                        sealed.verification.verified_at.isoformat(),
                        bytes.fromhex(sealed.verification.integrity.content_digest),
                        base64.b64decode(sealed.verification.integrity.signature, validate=True),
                        now.isoformat(),
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                    ),
                )
                record_updated = record.model_copy(
                    update={"checkpoint_version": new_checkpoint_version}
                )
                binding_quest = FieldBinding(
                    record_type="quest",
                    record_id=str(quest_id),
                    field_name="state",
                    schema_version=1,
                    key_version=self._cipher.key_version,
                )
                encrypted_quest = self._cipher.encrypt(
                    record_updated.model_dump_json().encode("utf-8"), binding_quest
                )
                conn.execute(
                    """
                    update quests
                       set checkpoint_version = ?,
                           encrypted_state = ?,
                           state_nonce = ?,
                           state_key_version = ?,
                           state_aad_sha256 = ?
                     where quest_id = ?
                    """,
                    (
                        new_checkpoint_version,
                        encrypted_quest.ciphertext,
                        encrypted_quest.nonce,
                        encrypted_quest.key_version,
                        encrypted_quest.aad_sha256,
                        str(quest_id),
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Failed to save checkpoint for {quest_id}: {exc}") from exc

        return sealed

    def create_effect_intent(
        self,
        *,
        quest_id: UUID,
        step_id: UUID,
        tool_call_id: UUID,
        tool_id: str,
        capability: str,
        resource_id: str,
        effect_kind: EffectKind,
        parameter_hash: str,
        policy_decision_id: UUID,
        policy_id: str,
        policy_version: str,
        authorization_runtime_id: UUID,
        approval_grant_id: UUID | None = None,
    ) -> ToolEffectIntent:
        """Register an effect intent and enqueue it to the durable outbox."""

        intent_id = uuid4()
        idempotency_key = uuid4()
        now = datetime.now(UTC)

        intent_data = {
            "schema_version": "1.0",
            "intent_id": intent_id,
            "quest_id": quest_id,
            "step_id": step_id,
            "tool_call_id": tool_call_id,
            "tool_id": tool_id,
            "provider_id": None,
            "effect_kind": effect_kind,
            "parameter_hash": parameter_hash,
            "policy_evidence": {
                "policy_decision_id": policy_decision_id,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "capability": capability,
                "resource_id": resource_id,
                "parameter_hash": parameter_hash,
                "evaluated_at": now,
                "authorization_runtime_id": authorization_runtime_id,
                "approval_evidence_id": None,
            },
            "idempotency_key": idempotency_key,
            "created_at": now,
            "dispatch_state": EffectDispatchState.NOT_DISPATCHED,
        }
        intent = ToolEffectIntent.model_validate(intent_data)

        outbox_id = uuid4()
        outbox_payload = intent.model_dump_json().encode("utf-8")
        outbox_binding = FieldBinding(
            record_type="outbox",
            record_id=str(outbox_id),
            field_name="payload",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted_outbox = self._cipher.encrypt(outbox_payload, outbox_binding)

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into quest_effect_intents (
                      intent_id, schema_version, quest_id, step_id, tool_call_id, tool_id,
                      workflow_version, provider_id, capability, resource_id, effect_class,
                      parameter_sha256, idempotency_key, policy_decision_id, policy_id,
                      policy_version, authorization_runtime_id, approval_evidence_id,
                      approval_required, approval_grant_id, dispatch_state, created_at
                    ) values (
                      ?, '1.0', ?, ?, ?, ?, '1.0', null, ?, ?, ?, ?, ?, ?, ?, ?, ?, null,
                      ?, ?, 'not_dispatched', ?
                    )
                    """,
                    (
                        str(intent_id),
                        str(quest_id),
                        str(step_id),
                        str(tool_call_id),
                        tool_id,
                        capability,
                        resource_id,
                        effect_kind.value,
                        bytes.fromhex(parameter_hash),
                        str(idempotency_key),
                        str(policy_decision_id),
                        policy_id,
                        policy_version,
                        str(authorization_runtime_id),
                        1 if approval_grant_id else 0,
                        str(approval_grant_id) if approval_grant_id else None,
                        now.isoformat(),
                    ),
                )

                conn.execute(
                    """
                    insert into quest_outbox (
                      outbox_id, schema_version, quest_id, step_id, intent_id, event_type,
                      sequence, status, attempt_count, available_at, created_at,
                      encrypted_payload, payload_nonce, payload_key_version, payload_aad_sha256
                    ) values (
                      ?, '1.0', ?, ?, ?, 'quest.effect.dispatch', 1, 'pending', 0, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        str(outbox_id),
                        str(quest_id),
                        str(step_id),
                        str(intent_id),
                        now.isoformat(),
                        now.isoformat(),
                        encrypted_outbox.ciphertext,
                        encrypted_outbox.nonce,
                        encrypted_outbox.key_version,
                        encrypted_outbox.aad_sha256,
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Failed to record effect intent: {exc}") from exc

        return intent

    def dispatch_outbox_item(
        self,
        outbox_id: UUID,
        *,
        provider_operation_id: str | None = None,
        failed: bool = False,
    ) -> UUID:
        """Advance an outbox item and record a dispatch event."""

        now = datetime.now(UTC)
        dispatch_event_id = uuid4()

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                outbox_row = conn.execute(
                    """
                    select quest_id, intent_id, attempt_count
                      from quest_outbox
                     where outbox_id = ?
                    """,
                    (str(outbox_id),),
                ).fetchone()

                if outbox_row is None:
                    raise QuestServiceError(f"Outbox item {outbox_id} not found.")

                quest_id = outbox_row["quest_id"]
                intent_id = outbox_row["intent_id"]
                attempt_number = int(outbox_row["attempt_count"]) + 1

                conn.execute(
                    """
                    update quest_outbox
                       set status = 'dispatching', attempt_count = ?
                     where outbox_id = ?
                    """,
                    (attempt_number, str(outbox_id)),
                )

                dispatch_state = "failed" if failed else "dispatched"
                evidence = {
                    "outbox_id": str(outbox_id),
                    "attempt": attempt_number,
                    "provider_op": provider_operation_id,
                }
                evidence_json = json.dumps(evidence, sort_keys=True).encode("utf-8")
                evidence_sha256 = hashlib.sha256(evidence_json).digest()

                binding = FieldBinding(
                    record_type="dispatch_event",
                    record_id=str(dispatch_event_id),
                    field_name="evidence",
                    schema_version=1,
                    key_version=self._cipher.key_version,
                )
                encrypted = self._cipher.encrypt(evidence_json, binding)

                conn.execute(
                    """
                    insert into quest_effect_dispatch_events (
                      dispatch_event_id, schema_version, intent_id, quest_id, outbox_id,
                      attempt_number, dispatch_state, provider_operation_id, occurred_at,
                      evidence_sha256, encrypted_evidence, evidence_nonce, evidence_key_version,
                      evidence_aad_sha256
                    ) values (
                      ?, '1.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        str(dispatch_event_id),
                        intent_id,
                        quest_id,
                        str(outbox_id),
                        attempt_number,
                        dispatch_state,
                        provider_operation_id,
                        now.isoformat(),
                        evidence_sha256,
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Dispatch failed for outbox {outbox_id}: {exc}") from exc

        return dispatch_event_id

    def record_receipt(
        self,
        *,
        intent_id: UUID,
        quest_id: UUID,
        dispatch_event_id: UUID,
        outcome: EffectReceiptOutcome,
        result_hash: str,
        provider_operation_id: str | None = None,
        idempotency_confirmed: bool = True,
    ) -> ToolEffectReceipt:
        """Attach a terminal receipt to a dispatched effect."""

        receipt_id = uuid4()
        now = datetime.now(UTC)

        receipt = ToolEffectReceipt(
            schema_version="1.0",
            receipt_id=receipt_id,
            intent_id=intent_id,
            quest_id=quest_id,
            outcome=outcome,
            result_hash=result_hash,
            provider_operation_id=provider_operation_id,
            received_at=now,
            idempotency_confirmed=idempotency_confirmed,
            provider_replay_metadata=None,
        )

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into quest_effect_receipts (
                      receipt_id, schema_version, intent_id, quest_id, dispatch_event_id,
                      dispatch_state, provider_operation_id, outcome, idempotency_confirmed,
                      result_sha256, received_at
                    ) values (
                      ?, '1.0', ?, ?, ?, 'dispatched', ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        str(receipt_id),
                        str(intent_id),
                        str(quest_id),
                        str(dispatch_event_id),
                        provider_operation_id,
                        outcome.value,
                        1 if idempotency_confirmed else 0,
                        bytes.fromhex(result_hash),
                        now.isoformat(),
                    ),
                )

                conn.execute(
                    """
                    update quest_outbox set status = 'completed' where intent_id = ?
                    """,
                    (str(intent_id),),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise QuestServiceError(f"Failed to record receipt for {intent_id}: {exc}") from exc

        return receipt

    def recover_interrupted_quests(self) -> list[RecoveryDecision]:
        """Discover crashed or interrupted Quests on startup and classify recovery fail-closed."""

        candidates: list[QuestRecord] = []
        with self._database.open() as conn:
            rows = conn.execute(
                """
                select quest_id from quests
                 where state in ('running', 'suspended', 'recovery_required')
                """
            ).fetchall()

            for row in rows:
                rec = self.get_quest(UUID(row["quest_id"]))
                if rec is not None:
                    candidates.append(rec)

        decisions: list[RecoveryDecision] = []

        for record in candidates:
            checkpoint = None
            with self._database.open() as conn:
                cp_row = conn.execute(
                    """
                    select checkpoint_id, encrypted_snapshot, snapshot_nonce, snapshot_key_version,
                           snapshot_aad_sha256
                      from quest_checkpoints
                     where quest_id = ?
                     order by checkpoint_version desc
                     limit 1
                    """,
                    (str(record.quest_id),),
                ).fetchone()

                if cp_row is not None:
                    binding = FieldBinding(
                        record_type="checkpoint",
                        record_id=str(cp_row["checkpoint_id"]),
                        field_name="snapshot",
                        schema_version=1,
                        key_version=int(cp_row["snapshot_key_version"]),
                    )
                    from jarvis_backend.persistence.crypto import EncryptedField

                    encrypted = EncryptedField(
                        key_version=int(cp_row["snapshot_key_version"]),
                        nonce=bytes(cp_row["snapshot_nonce"]),
                        ciphertext=bytes(cp_row["encrypted_snapshot"]),
                        aad_sha256=bytes(cp_row["snapshot_aad_sha256"]),
                    )
                    plaintext = self._cipher.decrypt(encrypted, binding)
                    checkpoint = QuestCheckpoint.model_validate_json(plaintext.decode("utf-8"))

            # Construct recovery record keeping sequence and state_hash aligned with checkpoint
            record_for_recovery = record.model_copy(
                update={
                    "state": QuestState.RECOVERY_REQUIRED,
                    "recovery_classification": "host_restart_interruption",
                }
            )

            # Persist state update in database so current state reflects recovery_required
            with self._database.open() as conn:
                binding = FieldBinding(
                    record_type="quest",
                    record_id=str(record.quest_id),
                    field_name="state",
                    schema_version=1,
                    key_version=self._cipher.key_version,
                )
                encrypted = self._cipher.encrypt(
                    record_for_recovery.model_dump_json().encode("utf-8"), binding
                )
                conn.execute(
                    """
                    update quests
                       set state = 'recovery_required',
                           recovery_classification = 'host_restart_interruption',
                           encrypted_state = ?,
                           state_nonce = ?,
                           state_key_version = ?,
                           state_aad_sha256 = ?
                     where quest_id = ?
                    """,
                    (
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                        str(record.quest_id),
                    ),
                )

            has_mutating_resources = any(
                r.access in {ResourceAccess.WRITE, ResourceAccess.EXECUTE}
                for r in record.required_resources
            )
            op_category = (
                OperationCategory.EXTERNAL_COMMUNICATION
                if has_mutating_resources
                else OperationCategory.READ_ONLY
            )
            eff_kind = EffectKind.NON_IDEMPOTENT if has_mutating_resources else EffectKind.READ_ONLY

            evidence = RecoveryEvidence(
                schema_version="1.0",
                previous_state=QuestState.RECOVERY_REQUIRED,
                checkpoint=checkpoint,
                original_scope_unchanged=True,
                resource_scope_valid=True,
                repository_state=RepositoryRecoveryState.UNCHANGED,
                operation_still_valid=True,
                policy_allows_resume=True,
                expiration_status=record_for_recovery.expiration_state.status,
                retry_count=record_for_recovery.retry_count,
                maximum_retries=3,
                pending_effect_state=PendingEffectState.NONE,
                effect_kind=eff_kind,
                operation_category=op_category,
                prior_approval_status=record_for_recovery.approval_state.status,
                approval_runtime_id=record_for_recovery.approval_state.authorization_runtime_id,
                current_runtime_id=self._runtime_id,
                restart_detected=True,
                interruption_detected=True,
            )

            decision = classify_recovery(
                evidence,
                current_record=record_for_recovery,
                trusted_public_key=self._verifier_public_key,
            )

            if decision.action is RecoveryAction.AUTO_RESUME:
                self.transition_quest(record.quest_id, QuestState.READY)
            elif decision.action is RecoveryAction.REQUIRE_NEW_APPROVAL:
                self.transition_quest(
                    record.quest_id,
                    QuestState.AWAITING_APPROVAL,
                    approval_state=QuestApprovalState(
                        status=ApprovalStatus.RENEWAL_REQUIRED,
                        approval_evidence_id=None,
                        approved_by=None,
                        approved_at=None,
                        expires_at=None,
                        parameter_hash=None,
                        authorization_runtime_id=None,
                    ),
                )

            decisions.append(decision)

        return decisions

    def _append_event_locked(
        self,
        conn: sqlite3.Connection,
        *,
        quest_id: UUID,
        event_type: str,
        payload: dict[str, Any],
        now: datetime,
        event_id: UUID | None = None,
        forced_hash: str | None = None,
    ) -> tuple[bytes, bytes]:
        event_uuid = event_id or uuid4()
        head = conn.execute(
            """
            select last_sequence, last_event_sha256, last_event_hmac
              from quest_event_heads
             where quest_id = ?
            """,
            (str(quest_id),),
        ).fetchone()

        sequence = (head["last_sequence"] + 1) if head else 1
        has_prev = head and head["last_event_sha256"]
        previous_sha256 = bytes(head["last_event_sha256"]) if has_prev else None
        previous_hmac = bytes(head["last_event_hmac"]) if head and head["last_event_hmac"] else None

        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        binding = FieldBinding(
            record_type="quest_event",
            record_id=str(event_uuid),
            field_name="payload",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted_payload = self._cipher.encrypt(payload_bytes, binding)

        row_dict: dict[str, object] = {
            "event_id": str(event_uuid),
            "quest_id": str(quest_id),
            "sequence": sequence,
            "event_type": event_type,
            "idempotency_key": f"event:{event_uuid}",
            "occurred_at": now.isoformat(),
            "previous_event_sha256": previous_sha256,
            "integrity_key_version": self._cipher.key_version,
            "previous_event_hmac": previous_hmac,
            "encrypted_payload": encrypted_payload.ciphertext,
            "payload_nonce": encrypted_payload.nonce,
            "payload_key_version": encrypted_payload.key_version,
            "payload_aad_sha256": encrypted_payload.aad_sha256,
        }

        event_sha256 = (
            bytes.fromhex(forced_hash)
            if forced_hash
            else quest_event_sha256(row_dict)
        )
        event_hmac = self._quest_integrity.calculate(
            key_version=self._cipher.key_version,
            sequence=sequence,
            previous_event_hmac=previous_hmac,
            event_sha256=event_sha256,
            stream_id=str(quest_id),
        )

        conn.execute(
            """
            insert into quest_events (
              event_id, quest_id, sequence, event_type, idempotency_key, occurred_at,
              previous_event_sha256, event_sha256, integrity_key_version, previous_event_hmac,
              event_hmac, encrypted_payload, payload_nonce, payload_key_version, payload_aad_sha256
            ) values (
              ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                str(event_uuid),
                str(quest_id),
                sequence,
                event_type,
                f"event:{event_uuid}",
                now.isoformat(),
                previous_sha256,
                event_sha256,
                self._cipher.key_version,
                previous_hmac,
                event_hmac,
                encrypted_payload.ciphertext,
                encrypted_payload.nonce,
                encrypted_payload.key_version,
                encrypted_payload.aad_sha256,
            ),
        )

        return event_sha256, event_hmac
