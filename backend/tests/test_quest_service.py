"""Comprehensive unit tests for QuestService lifecycle, outbox dispatch, and durable recovery."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_backend.persistence.crypto import AesGcmFieldCipher, InMemoryNonceRegistry
from jarvis_backend.persistence.integrity import QuestIntegrityKeyRing
from jarvis_backend.persistence.sqlite import LocalDatabase
from jarvis_backend.quest.contracts import (
    ApprovalStatus,
    EffectDispatchState,
    EffectKind,
    EffectReceiptOutcome,
    ExpirationStatus,
    QuestApprovalState,
    QuestState,
    RequiredResource,
    ResourceAccess,
    ResourceType,
)
from jarvis_backend.quest.recovery import RecoveryAction, RecoveryClassification
from jarvis_backend.quest.service import DefaultCheckpointVerifier, QuestService, QuestServiceError


@pytest.fixture
def key_material() -> bytes:
    return bytes(range(32))


@pytest.fixture
def cipher(key_material: bytes) -> AesGcmFieldCipher:
    return AesGcmFieldCipher(key_material, key_version=1, nonce_registry=InMemoryNonceRegistry())


@pytest.fixture
def integrity() -> QuestIntegrityKeyRing:
    return QuestIntegrityKeyRing({1: bytes([8]) * 32})


@pytest.fixture
def verifier_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def quest_service(
    tmp_path: Path,
    cipher: AesGcmFieldCipher,
    integrity: QuestIntegrityKeyRing,
    verifier_key: Ed25519PrivateKey,
) -> QuestService:
    root = (tmp_path / "data").resolve()
    db = LocalDatabase(
        root=root,
        quest_integrity=integrity,
        checkpoint_verifier=DefaultCheckpointVerifier(verifier_key.public_key()),
    )
    return QuestService(
        database=db,
        cipher=cipher,
        quest_integrity=integrity,
        verifier_private_key=verifier_key,
    )


def test_quest_lifecycle_draft_to_ready(quest_service: QuestService) -> None:
    project_id = uuid4()
    quest = quest_service.create_quest(
        owner_identity="windows:S-1-5-21-test",
        quest_type="coding",
        project_id=project_id,
        objective="Build feature X",
    )

    assert quest.state is QuestState.DRAFT
    assert quest.scope.project_id == project_id

    awaiting = quest_service.transition_quest(quest.quest_id, QuestState.AWAITING_APPROVAL)
    assert awaiting.state is QuestState.AWAITING_APPROVAL

    ready = quest_service.transition_quest(
        quest.quest_id,
        QuestState.READY,
        operation_hash="e" * 64,
    )
    assert ready.state is QuestState.READY
    assert ready.current_operation_hash == "e" * 64


def test_checkpoint_creation_and_database_verification(
    quest_service: QuestService,
    tmp_path: Path,
    integrity: QuestIntegrityKeyRing,
    verifier_key: Ed25519PrivateKey,
    cipher: AesGcmFieldCipher,
) -> None:
    quest = quest_service.create_quest(
        owner_identity="windows:S-1-5-21-test",
        quest_type="refactoring",
        project_id=uuid4(),
        objective="Refactor module Y",
    )

    checkpoint = quest_service.create_checkpoint(quest.quest_id)
    assert checkpoint.checkpoint_version == 1
    assert checkpoint.verification.verified is True

    db = LocalDatabase(
        root=(tmp_path / "data").resolve(),
        quest_integrity=integrity,
        checkpoint_verifier=DefaultCheckpointVerifier(verifier_key.public_key()),
    )
    with db.open() as conn:
        db.verify(conn)


def test_effect_intent_outbox_dispatch_and_receipt_flow(
    quest_service: QuestService,
) -> None:
    quest = quest_service.create_quest(
        owner_identity="windows:S-1-5-21-test",
        quest_type="automation",
        project_id=uuid4(),
        objective="Run automated task",
    )
    quest_service.transition_quest(quest.quest_id, QuestState.AWAITING_APPROVAL)
    running = quest_service.transition_quest(
        quest.quest_id,
        QuestState.READY,
        operation_hash="a" * 64,
    )
    step_id = uuid4()
    quest_service.transition_quest(
        quest.quest_id,
        QuestState.RUNNING,
        current_step_id=step_id,
    )

    intent = quest_service.create_effect_intent(
        quest_id=quest.quest_id,
        step_id=step_id,
        tool_call_id=uuid4(),
        tool_id="tool:filesystem",
        capability="file.write",
        resource_id="file:config.json",
        effect_kind=EffectKind.IDEMPOTENT,
        parameter_hash="a" * 64,
        policy_decision_id=uuid4(),
        policy_id="policy:write",
        policy_version="1.0",
        authorization_runtime_id=quest_service.runtime_id,
    )

    assert intent.dispatch_state is EffectDispatchState.NOT_DISPATCHED

    with quest_service._database.open() as conn:
        outbox_row = conn.execute(
            "select outbox_id, status from quest_outbox where intent_id = ?",
            (str(intent.intent_id),),
        ).fetchone()
        assert outbox_row is not None
        assert outbox_row["status"] == "pending"
        outbox_id = UUID(outbox_row["outbox_id"])

    dispatch_event_id = quest_service.dispatch_outbox_item(
        outbox_id, provider_operation_id="prov-123"
    )
    assert isinstance(dispatch_event_id, UUID)

    receipt = quest_service.record_receipt(
        intent_id=intent.intent_id,
        quest_id=quest.quest_id,
        dispatch_event_id=dispatch_event_id,
        outcome=EffectReceiptOutcome.SUCCEEDED,
        result_hash="f" * 64,
        provider_operation_id="prov-123",
    )
    assert receipt.outcome is EffectReceiptOutcome.SUCCEEDED

    with quest_service._database.open() as conn:
        outbox_status = conn.execute(
            "select status from quest_outbox where intent_id = ?",
            (str(intent.intent_id),),
        ).fetchone()[0]
        assert outbox_status == "completed"


def test_crash_recovery_auto_resume_for_read_only_quest(
    tmp_path: Path,
    cipher: AesGcmFieldCipher,
    integrity: QuestIntegrityKeyRing,
    verifier_key: Ed25519PrivateKey,
) -> None:
    root = (tmp_path / "data").resolve()
    db = LocalDatabase(
        root=root,
        quest_integrity=integrity,
        checkpoint_verifier=DefaultCheckpointVerifier(verifier_key.public_key()),
    )
    svc1 = QuestService(
        database=db,
        cipher=cipher,
        quest_integrity=integrity,
        verifier_private_key=verifier_key,
    )

    quest = svc1.create_quest(
        owner_identity="windows:S-1-5-21-test",
        quest_type="read_only_analysis",
        project_id=uuid4(),
        objective="Analyze codebase",
    )
    svc1.transition_quest(quest.quest_id, QuestState.AWAITING_APPROVAL)
    svc1.transition_quest(quest.quest_id, QuestState.READY, operation_hash="e" * 64)
    svc1.transition_quest(quest.quest_id, QuestState.RUNNING, current_step_id=uuid4())
    svc1.create_checkpoint(quest.quest_id)

    svc2 = QuestService(
        database=db,
        cipher=cipher,
        quest_integrity=integrity,
        verifier_private_key=verifier_key,
    )

    decisions = svc2.recover_interrupted_quests()
    assert len(decisions) == 1
    assert decisions[0].action is RecoveryAction.AUTO_RESUME

    recovered = svc2.get_quest(quest.quest_id)
    assert recovered is not None
    assert recovered.state is QuestState.READY


def test_crash_recovery_requires_renewed_approval_for_post_restart_sensitive_quest(
    tmp_path: Path,
    cipher: AesGcmFieldCipher,
    integrity: QuestIntegrityKeyRing,
    verifier_key: Ed25519PrivateKey,
) -> None:
    root = (tmp_path / "data").resolve()
    db = LocalDatabase(
        root=root,
        quest_integrity=integrity,
        checkpoint_verifier=DefaultCheckpointVerifier(verifier_key.public_key()),
    )
    svc1 = QuestService(
        database=db,
        cipher=cipher,
        quest_integrity=integrity,
        verifier_private_key=verifier_key,
    )

    quest = svc1.create_quest(
        owner_identity="windows:S-1-5-21-test",
        quest_type="sensitive_deploy",
        project_id=uuid4(),
        objective="Deploy system update",
        required_resources=[
            RequiredResource(
                resource_id="service:deploy",
                resource_type=ResourceType.EXTERNAL_SERVICE,
                access=ResourceAccess.WRITE,
                canonical_state_hash=None,
            )
        ],
    )

    approval = QuestApprovalState(
        status=ApprovalStatus.APPROVED,
        approval_evidence_id=uuid4(),
        approved_by="windows:S-1-5-21-approver",
        approved_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        parameter_hash="a" * 64,
        authorization_runtime_id=svc1.runtime_id,
    )
    svc1.transition_quest(quest.quest_id, QuestState.AWAITING_APPROVAL)
    svc1.transition_quest(
        quest.quest_id,
        QuestState.READY,
        operation_hash="a" * 64,
        approval_state=approval,
    )
    svc1.transition_quest(quest.quest_id, QuestState.RUNNING, current_step_id=uuid4())
    svc1.create_checkpoint(quest.quest_id)

    svc2 = QuestService(
        database=db,
        cipher=cipher,
        quest_integrity=integrity,
        verifier_private_key=verifier_key,
    )

    decisions = svc2.recover_interrupted_quests()
    assert len(decisions) == 1
    assert decisions[0].action is RecoveryAction.REQUIRE_NEW_APPROVAL

    recovered = svc2.get_quest(quest.quest_id)
    assert recovered is not None
    assert recovered.state is QuestState.AWAITING_APPROVAL
    assert recovered.approval_state.status is ApprovalStatus.RENEWAL_REQUIRED
