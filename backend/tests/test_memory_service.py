"""Unit and integration tests for LocalMemoryService."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from jarvis_backend.memory.models import (
    ConfirmedMemoryPromotion,
    DurableMemory,
    ExpirationMode,
    MemoryAccessScope,
    MemoryCandidate,
    MemoryCandidateRequest,
    MemoryDeleteRequest,
    MemoryDeletionState,
    MemoryExpirationPolicy,
    MemoryImportRequest,
    MemoryLookupRequest,
    MemoryPromotionRequest,
    MemoryProvenance,
    MemoryRetentionPolicy,
    MemoryRetrievalRequest,
    MemoryScopeKind,
    MemorySource,
    MemorySourceKind,
    MemoryStoreRequest,
    MemoryTrustLevel,
    MemoryType,
    RetentionMode,
    SensitivityClassification,
)
from jarvis_backend.memory.service import LocalMemoryService
from jarvis_backend.persistence.crypto import AesGcmFieldCipher, InMemoryNonceRegistry
from jarvis_backend.persistence.integrity import QuestIntegrityKeyRing
from jarvis_backend.persistence.sqlite import LocalDatabase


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
def database(tmp_path: Path, integrity: QuestIntegrityKeyRing) -> LocalDatabase:
    root = (tmp_path / "data").resolve()
    return LocalDatabase(root=root, quest_integrity=integrity)


@pytest.fixture
def service(
    database: LocalDatabase, cipher: AesGcmFieldCipher, tmp_path: Path
) -> LocalMemoryService:
    import_root = tmp_path / "imports"
    import_root.mkdir(parents=True, exist_ok=True)
    return LocalMemoryService(
        database=database,
        cipher=cipher,
        trusted_import_root=import_root,
    )


@pytest.mark.anyio
async def test_stage_and_retrieve_candidate(service: LocalMemoryService) -> None:
    workspace_id = uuid4()
    project_id = uuid4()
    scope = MemoryAccessScope(
        kind=MemoryScopeKind.PROJECT,
        owner_id="user:alice",
        workspace_id=str(workspace_id),
        project_id=str(project_id),
    )
    candidate_id = uuid4()
    content_str = "Prefers dark mode UI theme and cyan primary accent color."
    source = MemorySource(kind=MemorySourceKind.USER, source_id="user:input")
    ret_policy = MemoryRetentionPolicy(
        policy_id="retention:until_manual_deletion",
        mode=RetentionMode.UNTIL_MANUAL_DELETION,
    )
    exp_policy = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)
    prov = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=datetime.now(UTC),
        evidence_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
        statement="user stated theme preference",
    )

    candidate = MemoryCandidate(
        schema_version="1.0",
        candidate_id=candidate_id,
        owner_id="user:alice",
        memory_type=MemoryType.USER_PREFERENCE,
        content=content_str,
        content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
        source=source,
        proposed_at=datetime.now(UTC),
        confidence_score=9,
        sensitivity=SensitivityClassification.PERSONAL,
        trust_level=MemoryTrustLevel.USER_ASSERTED,
        provenance=(prov,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        related_project_id=str(project_id),
        access_scope=scope,
    )

    staged = await service.stage(candidate)
    assert staged.candidate_id == candidate_id

    req = MemoryCandidateRequest(
        correlation_id=uuid4(),
        owner_id="user:alice",
        access_scope=scope,
        candidate_id=candidate_id,
    )
    retrieved = await service.get_candidate(req)
    assert retrieved is not None
    assert retrieved.candidate_id == candidate_id
    assert retrieved.content == content_str


@pytest.mark.anyio
async def test_consume_confirmed_candidate_promotion(service: LocalMemoryService) -> None:
    scope = MemoryAccessScope(
        kind=MemoryScopeKind.OWNER,
        owner_id="user:bob",
    )
    candidate_id = uuid4()
    content_str = "User Python 3.14 venv configuration preference."
    source = MemorySource(kind=MemorySourceKind.USER, source_id="user:settings")
    ret_policy = MemoryRetentionPolicy(
        policy_id="retention:until_manual_deletion",
        mode=RetentionMode.UNTIL_MANUAL_DELETION,
    )
    exp_policy = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)
    prov = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=datetime.now(UTC),
        evidence_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
    )

    candidate = MemoryCandidate(
        schema_version="1.0",
        candidate_id=candidate_id,
        owner_id="user:bob",
        memory_type=MemoryType.DURABLE_FACT,
        content=content_str,
        content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
        source=source,
        proposed_at=datetime.now(UTC),
        confidence_score=8,
        sensitivity=SensitivityClassification.INTERNAL,
        trust_level=MemoryTrustLevel.USER_ASSERTED,
        provenance=(prov,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        access_scope=scope,
    )
    await service.stage(candidate)

    now = datetime.now(UTC)
    memory_id = uuid4()
    approval_id = uuid4()
    correlation_id = uuid4()

    durable = DurableMemory(
        schema_version="1.0",
        memory_id=memory_id,
        version=1,
        owner_id=candidate.owner_id,
        memory_type=candidate.memory_type,
        content=candidate.content,
        content_sha256=candidate.content_sha256,
        source=candidate.source,
        created_at=now,
        updated_at=now,
        last_verified_at=now,
        confidence_score=candidate.confidence_score,
        sensitivity=candidate.sensitivity,
        trust_level=candidate.trust_level,
        provenance=candidate.provenance,
        retention_policy=candidate.retention_policy,
        expiration_policy=candidate.expiration_policy,
        access_scope=candidate.access_scope,
        deletion_state=MemoryDeletionState.ACTIVE,
    )

    prom_req = MemoryPromotionRequest(
        operation_id=uuid4(),
        correlation_id=correlation_id,
        owner_id="user:bob",
        access_scope=scope,
        candidate_id=candidate_id,
        expected_content_sha256=candidate.content_sha256,
        approval_id=approval_id,
        approved_by="user:bob",
        approved_at=now,
    )

    promotion = ConfirmedMemoryPromotion(
        request=prom_req,
        candidate=candidate,
        canonical_memory=durable,
    )

    durable = await service.consume_confirmed(promotion)
    assert durable.version == 1
    assert durable.content == content_str

    lookup = await service.get(
        MemoryLookupRequest(
            correlation_id=correlation_id,
            owner_id="user:bob",
            access_scope=scope,
            memory_id=durable.memory_id,
        )
    )
    assert lookup.item is not None
    assert lookup.item.memory_id == durable.memory_id


@pytest.mark.anyio
async def test_discard_candidate(service: LocalMemoryService) -> None:
    scope = MemoryAccessScope(kind=MemoryScopeKind.OWNER, owner_id="user:charlie")
    candidate_id = uuid4()
    content_str = "Temporary draft note content"
    source = MemorySource(kind=MemorySourceKind.USER, source_id="user:draft")
    ret_policy = MemoryRetentionPolicy(
        policy_id="retention:until_manual_deletion",
        mode=RetentionMode.UNTIL_MANUAL_DELETION,
    )
    exp_policy = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)
    prov = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=datetime.now(UTC),
        evidence_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
    )

    candidate = MemoryCandidate(
        schema_version="1.0",
        candidate_id=candidate_id,
        owner_id="user:charlie",
        memory_type=MemoryType.EPISODIC,
        content=content_str,
        content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
        source=source,
        proposed_at=datetime.now(UTC),
        confidence_score=5,
        sensitivity=SensitivityClassification.PUBLIC,
        trust_level=MemoryTrustLevel.DERIVED,
        provenance=(prov,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        access_scope=scope,
    )
    await service.stage(candidate)

    req = MemoryCandidateRequest(
        correlation_id=uuid4(),
        owner_id="user:charlie",
        access_scope=scope,
        candidate_id=candidate_id,
    )
    await service.discard(req)

    retrieved = await service.get_candidate(req)
    assert retrieved is None


@pytest.mark.anyio
async def test_store_get_and_search_durable_memories(service: LocalMemoryService) -> None:
    scope = MemoryAccessScope(kind=MemoryScopeKind.OWNER, owner_id="user:dave")
    now = datetime.now(UTC)
    source = MemorySource(kind=MemorySourceKind.USER, source_id="user:input")
    ret_policy = MemoryRetentionPolicy(
        policy_id="retention:until_manual_deletion",
        mode=RetentionMode.UNTIL_MANUAL_DELETION,
    )
    exp_policy = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)

    content1 = "JARVIS fast search database indexing architecture using SQLite WAL mode."
    prov1 = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=now,
        evidence_sha256=sha256(content1.encode("utf-8")).hexdigest(),
    )

    mem1 = DurableMemory(
        schema_version="1.0",
        memory_id=uuid4(),
        version=1,
        owner_id="user:dave",
        memory_type=MemoryType.DURABLE_FACT,
        content=content1,
        content_sha256=sha256(content1.encode("utf-8")).hexdigest(),
        source=source,
        created_at=now,
        updated_at=now,
        last_verified_at=now,
        confidence_score=10,
        sensitivity=SensitivityClassification.INTERNAL,
        trust_level=MemoryTrustLevel.VERIFIED,
        provenance=(prov1,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        access_scope=scope,
        deletion_state=MemoryDeletionState.ACTIVE,
    )

    content2 = "Preferred coffee roast is dark roast Ethiopian arabica beans."
    prov2 = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=now,
        evidence_sha256=sha256(content2.encode("utf-8")).hexdigest(),
    )

    mem2 = DurableMemory(
        schema_version="1.0",
        memory_id=uuid4(),
        version=1,
        owner_id="user:dave",
        memory_type=MemoryType.USER_PREFERENCE,
        content=content2,
        content_sha256=sha256(content2.encode("utf-8")).hexdigest(),
        source=source,
        created_at=now,
        updated_at=now,
        last_verified_at=now,
        confidence_score=9,
        sensitivity=SensitivityClassification.PERSONAL,
        trust_level=MemoryTrustLevel.USER_ASSERTED,
        provenance=(prov2,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        access_scope=scope,
        deletion_state=MemoryDeletionState.ACTIVE,
    )

    op_id1 = uuid4()
    corr_id = uuid4()
    await service.store_confirmed(
        MemoryStoreRequest(
            operation_id=op_id1,
            correlation_id=corr_id,
            owner_id="user:dave",
            access_scope=scope,
            canonical_memory=mem1,
        )
    )
    await service.store_confirmed(
        MemoryStoreRequest(
            operation_id=uuid4(),
            correlation_id=corr_id,
            owner_id="user:dave",
            access_scope=scope,
            canonical_memory=mem2,
        )
    )

    # Search for database architecture
    search_res = await service.search(
        MemoryRetrievalRequest(
            correlation_id=corr_id,
            owner_id="user:dave",
            access_scope=scope,
            query="database sqlite vector indexing",
            limit=10,
        )
    )
    assert len(search_res.items) == 1
    assert search_res.items[0].memory_id == mem1.memory_id


@pytest.mark.anyio
async def test_memory_soft_delete(service: LocalMemoryService) -> None:
    scope = MemoryAccessScope(kind=MemoryScopeKind.OWNER, owner_id="user:eve")
    now = datetime.now(UTC)
    source = MemorySource(kind=MemorySourceKind.SYSTEM, source_id="sys:log")
    ret_policy = MemoryRetentionPolicy(
        policy_id="retention:until_manual_deletion",
        mode=RetentionMode.UNTIL_MANUAL_DELETION,
    )
    exp_policy = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)
    content_str = "Transient log context entry"
    prov = MemoryProvenance(
        provenance_id=uuid4(),
        source=source,
        recorded_at=now,
        evidence_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
    )

    mem = DurableMemory(
        schema_version="1.0",
        memory_id=uuid4(),
        version=1,
        owner_id="user:eve",
        memory_type=MemoryType.SHORT_TERM_CONTEXT,
        content=content_str,
        content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
        source=source,
        created_at=now,
        updated_at=now,
        last_verified_at=now,
        confidence_score=7,
        sensitivity=SensitivityClassification.PUBLIC,
        trust_level=MemoryTrustLevel.DERIVED,
        provenance=(prov,),
        retention_policy=ret_policy,
        expiration_policy=exp_policy,
        access_scope=scope,
        deletion_state=MemoryDeletionState.ACTIVE,
    )

    corr_id = uuid4()
    await service.store_confirmed(
        MemoryStoreRequest(
            operation_id=uuid4(),
            correlation_id=corr_id,
            owner_id="user:eve",
            access_scope=scope,
            canonical_memory=mem,
        )
    )

    del_res = await service.delete(
        MemoryDeleteRequest(
            operation_id=uuid4(),
            correlation_id=corr_id,
            owner_id="user:eve",
            access_scope=scope,
            memory_id=mem.memory_id,
            expected_version=1,
            deleted_at=now,
            reason_code="user_manual_delete",
        )
    )
    assert del_res.item is not None
    assert del_res.item.version == 2
    assert del_res.item.deletion_state == MemoryDeletionState.DELETED

    lookup = await service.get(
        MemoryLookupRequest(
            correlation_id=corr_id,
            owner_id="user:eve",
            access_scope=scope,
            memory_id=mem.memory_id,
        )
    )
    assert lookup.item is None


@pytest.mark.anyio
async def test_health_and_import_validation(service: LocalMemoryService, tmp_path: Path) -> None:
    healthy = await service.health(correlation_id=uuid4())
    assert healthy

    imports_dir = tmp_path / "imports"
    import_file = imports_dir / "sample.json"
    content_bytes = b'{"key": "value"}'
    import_file.write_bytes(content_bytes)

    scope = MemoryAccessScope(kind=MemoryScopeKind.OWNER, owner_id="user:alice")
    now = datetime.now(UTC)

    validated = service.validate_import_file(
        MemoryImportRequest(
            operation_id=uuid4(),
            correlation_id=uuid4(),
            owner_id="user:alice",
            access_scope=scope,
            requested_by="user:alice",
            requested_path=str(import_file),
            content_type="application/json",
            declared_file_size_bytes=len(content_bytes),
            declared_content_sha256=sha256(content_bytes).hexdigest(),
            requested_at=now,
        )
    )
    assert validated.file_size_bytes == len(content_bytes)
    assert validated.content == content_bytes


@pytest.mark.anyio
async def test_automated_memory_service_detection_and_confirm(service: LocalMemoryService) -> None:
    from jarvis_backend.memory.service import AutomatedMemoryService

    auto_service = AutomatedMemoryService(memory_service=service)

    staged = await auto_service.detect_and_stage_candidates(
        "I prefer dark mode in all UI components.",
        owner_id="user:alice",
    )
    assert len(staged) == 1
    candidate_id = staged[0].candidate_id

    durable = await auto_service.confirm_candidate(candidate_id, owner_id="user:alice")
    assert durable.content == staged[0].content

    results = await auto_service.query_relevant_memory(
        "dark mode", owner_id="user:alice"
    )
    assert len(results) == 1
    assert results[0].memory_id == durable.memory_id


@pytest.mark.anyio
async def test_automated_memory_service_reject(service: LocalMemoryService) -> None:
    from jarvis_backend.memory.service import AutomatedMemoryService

    auto_service = AutomatedMemoryService(memory_service=service)

    staged = await auto_service.detect_and_stage_candidates(
        "Our convention is to use pytest for tests.",
        owner_id="user:alice",
    )
    assert len(staged) == 1
    candidate_id = staged[0].candidate_id

    await auto_service.reject_candidate(candidate_id, owner_id="user:alice")

    c = await auto_service.get_candidate(candidate_id, owner_id="user:alice")
    assert c is None
