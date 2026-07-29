"""Memory safety-schema, import-validator, and provider-port tests."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from jarvis_backend.memory import (
    ConfirmedMemoryPromotion,
    DurableMemory,
    ExpirationMode,
    LocalFileMemoryImportValidator,
    MemoryAccessHistory,
    MemoryAccessRecord,
    MemoryAccessScope,
    MemoryCandidate,
    MemoryCandidateRequest,
    MemoryCandidateStore,
    MemoryDeleteRequest,
    MemoryDeletionState,
    MemoryExpirationPolicy,
    MemoryExpireRequest,
    MemoryExportBundle,
    MemoryExportRequest,
    MemoryHistoryRequest,
    MemoryImportRequest,
    MemoryImportValidator,
    MemoryListRequest,
    MemoryListResult,
    MemoryLookupRequest,
    MemoryPromotionRequest,
    MemoryProvenance,
    MemoryProvider,
    MemoryRecordResult,
    MemoryRetentionPolicy,
    MemoryRetrievalRequest,
    MemoryRetrievalResult,
    MemoryScopeKind,
    MemorySource,
    MemorySourceKind,
    MemoryStoreRequest,
    MemorySupersedeRequest,
    MemoryTrustChangeRequest,
    MemoryTrustLevel,
    MemoryType,
    MemoryUpdateRequest,
    QuarantinedMemoryImport,
    RetentionMode,
    SensitivityClassification,
    calculate_memory_export_bundle_sha256,
)

OWNER_ID = "windows-current-user"
WORKSPACE_ID = "workspace-alpha"
PROJECT_ID = "project-jarvis"
QUEST_ID = UUID("7ed49c2f-15c4-4d7c-b24e-39cff4e2ef44")
SESSION_ID = UUID("5534b49d-40ae-41b8-8ef8-19b24e7f9357")


def _now() -> datetime:
    return datetime.now(UTC)


def _digest(value: str | bytes) -> str:
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return sha256(payload, usedforsecurity=True).hexdigest()


def _source(kind: MemorySourceKind = MemorySourceKind.USER) -> MemorySource:
    return MemorySource(kind=kind, source_id="local:test-source")


def _provenance(
    source: MemorySource | None = None,
    *,
    at: datetime | None = None,
    statement: str | None = None,
) -> MemoryProvenance:
    return MemoryProvenance(
        provenance_id=uuid4(),
        source=source or _source(),
        recorded_at=at or _now(),
        evidence_sha256=_digest("synthetic evidence"),
        statement=statement,
    )


def _scope(
    kind: MemoryScopeKind = MemoryScopeKind.OWNER,
    *,
    owner_id: str = OWNER_ID,
) -> MemoryAccessScope:
    depth = {
        MemoryScopeKind.OWNER: 0,
        MemoryScopeKind.WORKSPACE: 1,
        MemoryScopeKind.PROJECT: 2,
        MemoryScopeKind.QUEST: 3,
        MemoryScopeKind.SESSION: 4,
    }[kind]
    return MemoryAccessScope(
        kind=kind,
        owner_id=owner_id,
        workspace_id=WORKSPACE_ID if depth >= 1 else None,
        project_id=PROJECT_ID if depth >= 2 else None,
        quest_id=QUEST_ID if depth >= 3 else None,
        session_id=SESSION_ID if depth >= 4 else None,
    )


def _candidate(
    *,
    content: str = "The user prefers German responses.",
    source: MemorySource | None = None,
    memory_type: MemoryType = MemoryType.USER_PREFERENCE,
    trust_level: MemoryTrustLevel = MemoryTrustLevel.USER_ASSERTED,
    scope: MemoryAccessScope | None = None,
    owner_id: str = OWNER_ID,
    retention_policy: MemoryRetentionPolicy | None = None,
    expiration_policy: MemoryExpirationPolicy | None = None,
) -> MemoryCandidate:
    actual_source = source or _source()
    actual_scope = scope or _scope(owner_id=owner_id)
    return MemoryCandidate(
        candidate_id=uuid4(),
        owner_id=owner_id,
        memory_type=memory_type,
        content=content,
        content_sha256=_digest(content),
        source=actual_source,
        proposed_at=_now(),
        confidence_score=8,
        sensitivity=SensitivityClassification.PERSONAL,
        trust_level=trust_level,
        provenance=(_provenance(actual_source),),
        retention_policy=retention_policy
        or MemoryRetentionPolicy(
            policy_id="manual-delete",
            mode=RetentionMode.UNTIL_MANUAL_DELETION,
        ),
        expiration_policy=expiration_policy or MemoryExpirationPolicy(mode=ExpirationMode.NEVER),
        related_project_id=actual_scope.project_id,
        related_quest_id=actual_scope.quest_id,
        access_scope=actual_scope,
    )


def _durable(candidate: MemoryCandidate | None = None) -> DurableMemory:
    value = candidate or _candidate()
    created_at = _now()
    return DurableMemory(
        memory_id=uuid4(),
        version=1,
        owner_id=value.owner_id,
        memory_type=value.memory_type,
        content=value.content,
        content_sha256=value.content_sha256,
        source=value.source,
        created_at=created_at,
        updated_at=created_at,
        last_verified_at=created_at,
        confidence_score=value.confidence_score,
        sensitivity=value.sensitivity,
        trust_level=value.trust_level,
        provenance=value.provenance,
        retention_policy=value.retention_policy,
        expiration_policy=value.expiration_policy,
        related_project_id=value.related_project_id,
        related_quest_id=value.related_quest_id,
        access_scope=value.access_scope,
        deletion_state=MemoryDeletionState.ACTIVE,
    )


def _import_request(
    path: str,
    content: bytes,
    *,
    scope: MemoryAccessScope | None = None,
) -> MemoryImportRequest:
    actual_scope = scope or _scope(MemoryScopeKind.SESSION)
    return MemoryImportRequest(
        operation_id=uuid4(),
        correlation_id=uuid4(),
        owner_id=actual_scope.owner_id,
        access_scope=actual_scope,
        requested_by=actual_scope.owner_id,
        requested_path=path,
        content_type="application/json",
        declared_file_size_bytes=len(content),
        declared_content_sha256=_digest(content),
        requested_at=_now(),
    )


def test_confidence_is_a_strict_integer_scale_and_records_are_non_authoritative() -> None:
    candidate = _candidate()

    assert candidate.confidence_score == 8
    assert candidate.authority.value == "context_only"

    for invalid_score in (8.5, "8", -1, 11):
        payload = candidate.model_dump()
        payload["confidence_score"] = invalid_score
        with pytest.raises(ValidationError):
            MemoryCandidate.model_validate(payload)


@pytest.mark.parametrize(
    "content",
    [
        "api_key = sk-abcdefghijklmnopqrstuvwxyz123456",
        "password: definitely-a-real-password",
        "-----BEGIN PRIVATE KEY-----\nprivate-material",
        "postgresql://operator:private-password@example.invalid/data",
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "client_secret: c2VjcmV0LXZhbHVlLTEyMzQ1",
        "Authorization: Bearer eyJraWQiOiJ0ZXN0In0.payload.signature",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.abcdefghijklmnopqrstuvwxyz123456789",
    ],
)
def test_raw_secrets_are_rejected_before_memory_creation(content: str) -> None:
    with pytest.raises(ValidationError, match="raw secrets"):
        _candidate(content=content)


def test_secret_detection_covers_every_persisted_free_text_not_identifiers() -> None:
    prohibited_text = "client_secret=synthetic-but-secret-value"
    candidate = _candidate()
    mutation_base = {
        "operation_id": uuid4(),
        "correlation_id": uuid4(),
        "owner_id": OWNER_ID,
        "access_scope": _scope(),
        "memory_id": uuid4(),
        "expected_version": 1,
    }

    with pytest.raises(ValidationError, match="raw secrets"):
        _provenance(statement=prohibited_text)
    with pytest.raises(ValidationError, match="raw secrets"):
        MemoryRetrievalRequest(
            correlation_id=uuid4(),
            owner_id=OWNER_ID,
            access_scope=_scope(),
            query=prohibited_text,
        )
    with pytest.raises(ValidationError, match="raw secrets"):
        MemoryUpdateRequest(
            **mutation_base,
            content=prohibited_text,
            content_sha256=_digest(prohibited_text),
            confidence_score=5,
            verified_at=_now(),
            provenance=(_provenance(),),
        )
    with pytest.raises(ValidationError, match="raw secrets"):
        MemorySupersedeRequest(
            **mutation_base,
            replacement=candidate,
            reason=prohibited_text,
        )
    with pytest.raises(ValidationError, match="raw secrets"):
        MemoryExpireRequest(
            **mutation_base,
            expired_at=_now(),
            reason=prohibited_text,
        )
    with pytest.raises(ValidationError, match="raw secrets"):
        MemoryTrustChangeRequest(
            **mutation_base,
            target_trust=MemoryTrustLevel.UNTRUSTED,
            changed_at=_now(),
            reason=prohibited_text,
        )

    # Opaque identifiers/codes are not free text and do not trigger content heuristics.
    source = MemorySource(
        kind=MemorySourceKind.SYSTEM,
        source_id="client_secret",
        provider_id="authorization-bearer",
    )
    assert source.source_id == "client_secret"


@pytest.mark.parametrize("field_name", ["permissions", "grants", "capability"])
def test_memory_records_cannot_carry_authorization_fields(field_name: str) -> None:
    payload = _candidate().model_dump()
    payload[field_name] = ["memory.write"]

    with pytest.raises(ValidationError):
        MemoryCandidate.model_validate(payload)


def test_scope_hierarchy_is_exact_through_session_depth() -> None:
    assert _scope(MemoryScopeKind.SESSION).session_id == SESSION_ID

    invalid_scopes = [
        {"kind": MemoryScopeKind.WORKSPACE, "owner_id": OWNER_ID},
        {
            "kind": MemoryScopeKind.PROJECT,
            "owner_id": OWNER_ID,
            "project_id": PROJECT_ID,
        },
        {
            "kind": MemoryScopeKind.QUEST,
            "owner_id": OWNER_ID,
            "workspace_id": WORKSPACE_ID,
            "project_id": PROJECT_ID,
        },
        {
            "kind": MemoryScopeKind.SESSION,
            "owner_id": OWNER_ID,
            "workspace_id": WORKSPACE_ID,
            "project_id": PROJECT_ID,
            "quest_id": QUEST_ID,
        },
        {
            "kind": MemoryScopeKind.OWNER,
            "owner_id": OWNER_ID,
            "workspace_id": WORKSPACE_ID,
        },
    ]
    for invalid in invalid_scopes:
        with pytest.raises(ValidationError, match="exact"):
            MemoryAccessScope(**invalid)


def test_retrieval_results_fail_closed_on_scope_or_filter_leaks() -> None:
    request = MemoryRetrievalRequest(
        correlation_id=uuid4(),
        owner_id=OWNER_ID,
        access_scope=_scope(MemoryScopeKind.SESSION),
        query="language preference",
        memory_types=(MemoryType.USER_PREFERENCE,),
        limit=1,
    )
    record = _durable(_candidate(scope=request.access_scope))
    result = MemoryRetrievalResult(
        provider_id="fake",
        correlation_id=request.correlation_id,
        owner_id=request.owner_id,
        access_scope=request.access_scope,
        items=(record,),
        duration_ms=1,
    )
    assert result.validate_for_request(request) is result

    other_scope = _scope(MemoryScopeKind.SESSION, owner_id="other-owner")
    other_record = _durable(_candidate(scope=other_scope, owner_id="other-owner"))
    with pytest.raises(ValidationError, match="outside"):
        MemoryRetrievalResult(
            provider_id="malicious-provider",
            correlation_id=request.correlation_id,
            owner_id=request.owner_id,
            access_scope=request.access_scope,
            items=(other_record,),
            duration_ms=1,
        )

    untrusted = _durable(
        _candidate(scope=request.access_scope, trust_level=MemoryTrustLevel.UNTRUSTED)
    )
    untrusted_result = MemoryRetrievalResult(
        provider_id="malicious-provider",
        correlation_id=request.correlation_id,
        owner_id=request.owner_id,
        access_scope=request.access_scope,
        items=(untrusted,),
        duration_ms=1,
    )
    with pytest.raises(ValueError, match="untrusted"):
        untrusted_result.validate_for_request(request)


def test_mutation_and_history_contracts_bind_owner_and_exact_scope() -> None:
    scope = _scope(MemoryScopeKind.PROJECT)
    base = {
        "operation_id": uuid4(),
        "correlation_id": uuid4(),
        "owner_id": "other-owner",
        "access_scope": scope,
        "memory_id": uuid4(),
        "expected_version": 1,
    }
    with pytest.raises(ValidationError, match="owner"):
        MemoryDeleteRequest(**base, deleted_at=_now(), reason_code="user-request")

    with pytest.raises(ValidationError, match="owner"):
        MemoryHistoryRequest(
            correlation_id=uuid4(),
            owner_id="other-owner",
            access_scope=scope,
            memory_id=uuid4(),
        )

    replacement = _candidate()
    base["owner_id"] = OWNER_ID
    with pytest.raises(ValidationError, match="replacement"):
        MemorySupersedeRequest(
            **base,
            replacement=replacement,
            reason="The project-scoped value changed.",
        )

    access_entry = MemoryAccessRecord(
        access_id=uuid4(),
        memory_id=base["memory_id"],
        owner_id=OWNER_ID,
        access_scope=scope,
        actor_id="local-agent",
        accessed_at=_now(),
        purpose_code="retrieval",
        correlation_id=base["correlation_id"],
    )
    with pytest.raises(ValidationError, match="outside"):
        MemoryAccessHistory(
            correlation_id=uuid4(),
            memory_id=uuid4(),
            owner_id=OWNER_ID,
            access_scope=scope,
            entries=(access_entry,),
        )


def test_retention_and_expiration_are_jointly_consistent() -> None:
    now = _now()
    valid_pairs = [
        (
            MemoryRetentionPolicy(policy_id="session", mode=RetentionMode.SESSION),
            MemoryExpirationPolicy(mode=ExpirationMode.SESSION_END),
        ),
        (
            MemoryRetentionPolicy(
                policy_id="timed",
                mode=RetentionMode.UNTIL_EXPIRATION,
                minimum_retention_until=now + timedelta(hours=1),
            ),
            MemoryExpirationPolicy(
                mode=ExpirationMode.AT_TIME,
                expires_at=now + timedelta(hours=2),
            ),
        ),
        (
            MemoryRetentionPolicy(
                policy_id="manual",
                mode=RetentionMode.UNTIL_MANUAL_DELETION,
            ),
            MemoryExpirationPolicy(mode=ExpirationMode.NEVER),
        ),
    ]
    for retention, expiration in valid_pairs:
        scope = (
            _scope(MemoryScopeKind.SESSION) if retention.mode is RetentionMode.SESSION else _scope()
        )
        assert _candidate(
            retention_policy=retention,
            expiration_policy=expiration,
            scope=scope,
        )

    invalid_pairs = [
        (
            MemoryRetentionPolicy(policy_id="session", mode=RetentionMode.SESSION),
            MemoryExpirationPolicy(mode=ExpirationMode.NEVER),
        ),
        (
            MemoryRetentionPolicy(
                policy_id="timed",
                mode=RetentionMode.UNTIL_EXPIRATION,
            ),
            MemoryExpirationPolicy(mode=ExpirationMode.NEVER),
        ),
        (
            MemoryRetentionPolicy(
                policy_id="manual",
                mode=RetentionMode.UNTIL_MANUAL_DELETION,
            ),
            MemoryExpirationPolicy(
                mode=ExpirationMode.AT_TIME,
                expires_at=now + timedelta(hours=2),
            ),
        ),
        (
            MemoryRetentionPolicy(
                policy_id="timed",
                mode=RetentionMode.UNTIL_EXPIRATION,
                minimum_retention_until=now + timedelta(hours=3),
            ),
            MemoryExpirationPolicy(
                mode=ExpirationMode.AT_TIME,
                expires_at=now + timedelta(hours=2),
            ),
        ),
    ]
    for retention, expiration in invalid_pairs:
        with pytest.raises(ValidationError):
            _candidate(retention_policy=retention, expiration_policy=expiration)


def test_export_bundle_verifies_membership_and_canonical_digest() -> None:
    scope = _scope(MemoryScopeKind.PROJECT)
    record = _durable(_candidate(scope=scope))
    export_id = uuid4()
    correlation_id = uuid4()
    created_at = _now()
    digest = calculate_memory_export_bundle_sha256(
        export_id=export_id,
        created_at=created_at,
        correlation_id=correlation_id,
        owner_id=OWNER_ID,
        access_scope=scope,
        records=(record,),
    )
    bundle = MemoryExportBundle(
        export_id=export_id,
        created_at=created_at,
        correlation_id=correlation_id,
        owner_id=OWNER_ID,
        access_scope=scope,
        records=(record,),
        bundle_sha256=digest,
    )
    request = MemoryExportRequest(
        operation_id=uuid4(),
        correlation_id=correlation_id,
        owner_id=OWNER_ID,
        access_scope=scope,
    )
    assert bundle.validate_for_request(request) is bundle

    payload = bundle.model_dump()
    payload["bundle_sha256"] = "0" * 64
    with pytest.raises(ValidationError, match="canonical export"):
        MemoryExportBundle.model_validate(payload)

    payload = bundle.model_dump()
    payload["records"] = (record, record)
    payload["bundle_sha256"] = calculate_memory_export_bundle_sha256(
        export_id=export_id,
        created_at=created_at,
        correlation_id=correlation_id,
        owner_id=OWNER_ID,
        access_scope=scope,
        records=(record, record),
    )
    with pytest.raises(ValidationError, match="duplicate"):
        MemoryExportBundle.model_validate(payload)


def test_import_request_is_metadata_and_trusted_validator_rejects_lexical_escape(
    tmp_path: Path,
) -> None:
    root = tmp_path / "imports"
    root.mkdir()
    content = b'{"memories":[]}'
    safe_file = root / "memory.json"
    safe_file.write_bytes(content)
    validator = LocalFileMemoryImportValidator(root)
    assert isinstance(validator, MemoryImportValidator)

    request = _import_request("memory.json", content)
    validated = validator.validate_and_read(request)
    assert validated.canonical_path == os.fspath(safe_file.resolve())
    assert validated.content == content
    assert "content" not in validated.model_dump()

    outside = tmp_path / "outside.json"
    outside.write_bytes(content)
    escaped_request = _import_request(os.path.join("..", "outside.json"), content)
    with pytest.raises(ValueError, match=r"outside|escapes"):
        validator.validate_and_read(escaped_request)

    caller_claims = request.model_dump()
    caller_claims["fixed_import_root"] = os.fspath(root)
    caller_claims["symlink_or_reparse_point_detected"] = False
    with pytest.raises(ValidationError):
        MemoryImportRequest.model_validate(caller_claims)


def test_import_validator_rejects_actual_symlink_or_reparse_component(tmp_path: Path) -> None:
    root = tmp_path / "imports"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    content = b'{"memories":[]}'
    (outside / "memory.json").write_bytes(content)
    link = root / "redirect"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"filesystem does not permit symlink creation: {error}")

    validator = LocalFileMemoryImportValidator(root)
    request = _import_request(os.path.join("redirect", "memory.json"), content)
    with pytest.raises(ValueError, match=r"symlink|junction|reparse"):
        validator.validate_and_read(request)


def test_imported_candidates_remain_scoped_untrusted_and_quarantined(
    tmp_path: Path,
) -> None:
    root = tmp_path / "imports"
    root.mkdir()
    content = b'{"memories":[]}'
    (root / "memory.json").write_bytes(content)
    request = _import_request("memory.json", content)
    validation = LocalFileMemoryImportValidator(root).validate_and_read(request)
    source = _source(MemorySourceKind.IMPORT)
    untrusted = _candidate(
        source=source,
        memory_type=MemoryType.UNTRUSTED_IMPORT,
        trust_level=MemoryTrustLevel.UNTRUSTED,
        scope=request.access_scope,
    )
    quarantined = QuarantinedMemoryImport(
        import_id=uuid4(),
        validation=validation,
        candidates=(untrusted,),
        imported_at=_now(),
    )
    assert quarantined.trust_level is MemoryTrustLevel.UNTRUSTED

    with pytest.raises(ValidationError, match="must remain untrusted"):
        _candidate(
            source=source,
            memory_type=MemoryType.UNTRUSTED_IMPORT,
            trust_level=MemoryTrustLevel.VERIFIED,
            scope=request.access_scope,
        )

    wrong_scope = _scope(MemoryScopeKind.SESSION, owner_id="other-owner")
    wrong_candidate = _candidate(
        source=source,
        memory_type=MemoryType.UNTRUSTED_IMPORT,
        trust_level=MemoryTrustLevel.UNTRUSTED,
        scope=wrong_scope,
        owner_id="other-owner",
    )
    with pytest.raises(ValidationError, match="outside"):
        QuarantinedMemoryImport(
            import_id=uuid4(),
            validation=validation,
            candidates=(wrong_candidate,),
            imported_at=_now(),
        )


def test_promotion_is_local_and_binds_candidate_hash_and_approval() -> None:
    candidate = _candidate(scope=_scope(MemoryScopeKind.PROJECT))
    record = _durable(candidate)
    request = MemoryPromotionRequest(
        operation_id=uuid4(),
        correlation_id=uuid4(),
        owner_id=candidate.owner_id,
        access_scope=candidate.access_scope,
        candidate_id=candidate.candidate_id,
        expected_content_sha256=candidate.content_sha256,
        approval_id=uuid4(),
        approved_by=OWNER_ID,
        approved_at=_now(),
    )
    promotion = ConfirmedMemoryPromotion(
        request=request,
        candidate=candidate,
        canonical_memory=record,
    )
    assert promotion.request.approval_id

    mismatched = request.model_copy(update={"candidate_id": uuid4()})
    with pytest.raises(ValidationError, match="exact candidate"):
        ConfirmedMemoryPromotion(
            request=mismatched,
            candidate=candidate,
            canonical_memory=record,
        )


def test_external_provider_port_never_accepts_candidates() -> None:
    candidate = _candidate(scope=_scope(MemoryScopeKind.PROJECT))
    record = _durable(candidate)
    promotion_request = MemoryPromotionRequest(
        operation_id=uuid4(),
        correlation_id=uuid4(),
        owner_id=candidate.owner_id,
        access_scope=candidate.access_scope,
        candidate_id=candidate.candidate_id,
        expected_content_sha256=candidate.content_sha256,
        approval_id=uuid4(),
        approved_by=OWNER_ID,
        approved_at=_now(),
    )
    promotion = ConfirmedMemoryPromotion(
        request=promotion_request,
        candidate=candidate,
        canonical_memory=record,
    )

    class FakeCandidateStore:
        @property
        def store_id(self) -> str:
            return "local-candidates"

        async def stage(self, value: MemoryCandidate) -> MemoryCandidate:
            return value

        async def get(self, request: MemoryCandidateRequest) -> MemoryCandidate | None:
            assert request.candidate_id == candidate.candidate_id
            return candidate

        async def consume_confirmed(
            self,
            value: ConfirmedMemoryPromotion,
        ) -> DurableMemory:
            assert value.request.approval_id
            return value.canonical_memory

        async def discard(self, request: MemoryCandidateRequest) -> None:
            del request

    class FakeExternalProvider:
        @property
        def provider_id(self) -> str:
            return "external-safe"

        async def store_confirmed(self, request: MemoryStoreRequest) -> MemoryRecordResult:
            return MemoryRecordResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                item=request.canonical_memory,
            )

        async def get(self, request: MemoryLookupRequest) -> MemoryRecordResult:
            return MemoryRecordResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                item=record,
            )

        async def search(
            self,
            request: MemoryRetrievalRequest,
        ) -> MemoryRetrievalResult:
            return MemoryRetrievalResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                items=(record,),
                duration_ms=1,
            )

        async def list_page(self, request: MemoryListRequest) -> MemoryListResult:
            return MemoryListResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                items=(record,),
            )

        async def delete(self, request: MemoryDeleteRequest) -> MemoryRecordResult:
            return MemoryRecordResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                item=None,
            )

        async def health(self, *, correlation_id: UUID) -> bool:
            del correlation_id
            return True

    candidate_store = FakeCandidateStore()
    provider = FakeExternalProvider()
    assert isinstance(candidate_store, MemoryCandidateStore)
    assert isinstance(provider, MemoryProvider)
    assert not hasattr(MemoryProvider, "create_candidate")
    assert not hasattr(MemoryProvider, "promote")
    assert not hasattr(MemoryProvider, "import_through_quarantine")

    async def scenario() -> None:
        staged = await candidate_store.stage(candidate)
        canonical = await candidate_store.consume_confirmed(promotion)
        stored = await provider.store_confirmed(
            MemoryStoreRequest(
                operation_id=promotion_request.operation_id,
                correlation_id=promotion_request.correlation_id,
                owner_id=canonical.owner_id,
                access_scope=canonical.access_scope,
                canonical_memory=canonical,
            )
        )
        assert staged == candidate
        assert stored.item == record
        assert await provider.health(correlation_id=uuid4()) is True

    asyncio.run(scenario())

    untrusted = _durable(
        _candidate(
            trust_level=MemoryTrustLevel.UNTRUSTED,
            scope=candidate.access_scope,
        )
    )
    with pytest.raises(ValidationError, match="external provider"):
        MemoryStoreRequest(
            operation_id=uuid4(),
            correlation_id=uuid4(),
            owner_id=untrusted.owner_id,
            access_scope=untrusted.access_scope,
            canonical_memory=untrusted,
        )


def test_trust_promotion_requires_an_external_approval_reference() -> None:
    now = _now()
    mutation = {
        "operation_id": uuid4(),
        "correlation_id": uuid4(),
        "owner_id": OWNER_ID,
        "access_scope": _scope(),
        "memory_id": uuid4(),
        "expected_version": 1,
    }
    with pytest.raises(ValidationError, match="approval"):
        MemoryTrustChangeRequest(
            **mutation,
            target_trust=MemoryTrustLevel.VERIFIED,
            changed_at=now,
            reason="User verified this imported fact.",
        )

    demotion = MemoryTrustChangeRequest(
        **mutation,
        target_trust=MemoryTrustLevel.UNTRUSTED,
        changed_at=now + timedelta(milliseconds=1),
        reason="Provider provenance became stale.",
    )
    assert demotion.approval_id is None
