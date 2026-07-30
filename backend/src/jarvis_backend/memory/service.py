"""Local encrypted SQLite Memory Service implementing MemoryProvider and MemoryCandidateStore."""

from __future__ import annotations

import logging
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any
from uuid import UUID, uuid4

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
    MemoryListRequest,
    MemoryListResult,
    MemoryLookupRequest,
    MemoryPromotionRequest,
    MemoryProvenance,
    MemoryRecordResult,
    MemoryRetentionPolicy,
    MemoryRetrievalRequest,
    MemoryRetrievalResult,
    MemorySource,
    MemorySourceKind,
    MemoryStoreRequest,
    MemoryTrustLevel,
    MemoryType,
    RetentionMode,
    SensitivityClassification,
    ValidatedMemoryImport,
)
from jarvis_backend.memory.provider import LocalFileMemoryImportValidator
from jarvis_backend.persistence.crypto import AesGcmFieldCipher, EncryptedField, FieldBinding
from jarvis_backend.persistence.sqlite import LocalDatabase

_LOGGER = logging.getLogger("jarvis_backend.memory_service")


class MemoryServiceError(RuntimeError):
    """Raised when a memory candidate, storage, or retrieval operation fails."""


class LocalMemoryService:
    """Encrypted SQLite memory engine implementing local candidates and canonical storage."""

    def __init__(
        self,
        database: LocalDatabase,
        cipher: AesGcmFieldCipher,
        *,
        trusted_import_root: str | None = None,
    ) -> None:
        self._database = database
        self._cipher = cipher
        self._import_validator = (
            LocalFileMemoryImportValidator(trusted_import_root)
            if trusted_import_root
            else None
        )

    @property
    def provider_id(self) -> str:
        return "jarvis-local-memory-service/1.0"

    @property
    def store_id(self) -> str:
        return "jarvis-local-candidate-store/1.0"

    # --- Candidate Store Implementation ---

    async def stage(self, candidate: MemoryCandidate) -> MemoryCandidate:
        """Persist a reviewable memory candidate locally."""

        content_json = candidate.content.encode("utf-8")
        content_hash = bytes.fromhex(candidate.content_sha256)

        binding = FieldBinding(
            record_type="memory_candidate",
            record_id=str(candidate.candidate_id),
            field_name="candidate",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted = self._cipher.encrypt(content_json, binding)

        scope = candidate.access_scope
        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into memory_candidates (
                      candidate_id, schema_version, owner_id, memory_type, source_type,
                      proposed_at, confidence_score, sensitivity, trust_level, retention_mode,
                      expiration_mode, expires_at, related_project_id, related_quest_id,
                      access_scope_kind, workspace_id, access_project_id, access_quest_id,
                      session_id, authority, content_sha256, encrypted_candidate, candidate_nonce,
                      candidate_key_version, candidate_aad_sha256, candidate_state, approval_id,
                      promoted_memory_id, promoted_memory_version
                    ) values (
                      ?, '1.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                      'context_only', ?, ?, ?, ?, ?, 'staged', null, null, null
                    )
                    """,
                    (
                        str(candidate.candidate_id),
                        candidate.owner_id,
                        candidate.memory_type.value,
                        candidate.source.kind.value,
                        candidate.proposed_at.isoformat(),
                        candidate.confidence_score,
                        candidate.sensitivity.value,
                        candidate.trust_level.value,
                        candidate.retention_policy.mode.value,
                        candidate.expiration_policy.mode.value,
                        candidate.expiration_policy.expires_at.isoformat()
                        if candidate.expiration_policy.expires_at
                        else None,
                        str(scope.project_id) if scope.project_id else None,
                        str(scope.quest_id) if scope.quest_id else None,
                        scope.kind.value,
                        str(scope.workspace_id) if scope.workspace_id else None,
                        str(scope.project_id) if scope.project_id else None,
                        str(scope.quest_id) if scope.quest_id else None,
                        str(scope.session_id) if scope.session_id else None,
                        content_hash,
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_version,
                        encrypted.aad_sha256,
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise MemoryServiceError(
                    f"Failed to stage memory candidate {candidate.candidate_id}: {exc}"
                ) from exc

        return candidate

    async def get_candidate(self, request: MemoryCandidateRequest) -> MemoryCandidate | None:
        """Fetch one candidate within its exact local scope."""

        with self._database.open() as conn:
            row = conn.execute(
                """
                select candidate_id, schema_version, owner_id, memory_type, source_type,
                       proposed_at, confidence_score, sensitivity, trust_level, retention_mode,
                       expiration_mode, expires_at, related_project_id, related_quest_id,
                       access_scope_kind, workspace_id, access_project_id, access_quest_id,
                       session_id, encrypted_candidate, candidate_nonce, candidate_key_version,
                       candidate_aad_sha256, candidate_state
                  from memory_candidates
                 where candidate_id = ?
                """,
                (str(request.candidate_id),),
            ).fetchone()

            if row is None or row["candidate_state"] != "staged":
                return None

            scope = request.access_scope
            ws_id = str(scope.workspace_id) if scope.workspace_id else None
            proj_id = str(scope.project_id) if scope.project_id else None
            qst_id = str(scope.quest_id) if scope.quest_id else None
            sess_id = str(scope.session_id) if scope.session_id else None

            if (
                row["owner_id"] != scope.owner_id
                or row["access_scope_kind"] != scope.kind.value
                or (row["workspace_id"] or None) != ws_id
                or (row["access_project_id"] or None) != proj_id
                or (row["access_quest_id"] or None) != qst_id
                or (row["session_id"] or None) != sess_id
            ):
                return None

            binding = FieldBinding(
                record_type="memory_candidate",
                record_id=str(request.candidate_id),
                field_name="candidate",
                schema_version=1,
                key_version=int(row["candidate_key_version"]),
            )
            encrypted = EncryptedField(
                key_version=int(row["candidate_key_version"]),
                nonce=bytes(row["candidate_nonce"]),
                ciphertext=bytes(row["encrypted_candidate"]),
                aad_sha256=bytes(row["candidate_aad_sha256"]),
            )
            plaintext = self._cipher.decrypt(encrypted, binding)
            content_str = plaintext.decode("utf-8")

            source = MemorySource(
                kind=MemorySourceKind(row["source_type"]),
                source_id="local:candidate",
            )
            ret_policy = MemoryRetentionPolicy(
                policy_id=f"retention:{row['retention_mode']}",
                mode=RetentionMode(row["retention_mode"]),
            )
            exp_policy = MemoryExpirationPolicy(
                mode=ExpirationMode(row["expiration_mode"]),
                expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
            )
            prov = MemoryProvenance(
                provenance_id=uuid4(),
                source=source,
                recorded_at=datetime.fromisoformat(row["proposed_at"]),
                evidence_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
                statement="staged candidate",
            )

            return MemoryCandidate(
                schema_version="1.0",
                candidate_id=request.candidate_id,
                owner_id=row["owner_id"],
                memory_type=MemoryType(row["memory_type"]),
                content=content_str,
                content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
                source=source,
                proposed_at=datetime.fromisoformat(row["proposed_at"]),
                confidence_score=row["confidence_score"],
                sensitivity=SensitivityClassification(row["sensitivity"]),
                trust_level=MemoryTrustLevel(row["trust_level"]),
                provenance=(prov,),
                retention_policy=ret_policy,
                expiration_policy=exp_policy,
                related_project_id=row["related_project_id"],
                related_quest_id=UUID(row["related_quest_id"]) if row["related_quest_id"] else None,
                access_scope=scope,
            )

    async def consume_confirmed(
        self,
        promotion: ConfirmedMemoryPromotion,
    ) -> DurableMemory:
        """Atomically promote a staged candidate into durable memory."""

        candidate = promotion.candidate
        durable = promotion.canonical_memory

        store_req = MemoryStoreRequest(
            operation_id=promotion.request.operation_id,
            correlation_id=promotion.request.correlation_id,
            owner_id=promotion.request.owner_id,
            access_scope=promotion.request.access_scope,
            canonical_memory=durable,
        )
        res = await self.store_confirmed(store_req)
        if res.item is None:
            raise MemoryServiceError("Failed to store promoted memory.")

        with self._database.open() as conn:
            conn.execute(
                """
                update memory_candidates
                   set candidate_state = 'consumed',
                       approval_id = ?,
                       promoted_memory_id = ?,
                       promoted_memory_version = ?
                 where candidate_id = ?
                """,
                (
                    str(promotion.request.approval_id),
                    str(durable.memory_id),
                    durable.version,
                    str(candidate.candidate_id),
                ),
            )

        return res.item

    async def discard(self, request: MemoryCandidateRequest) -> None:
        """Discard an unpromoted candidate from local scope."""

        with self._database.open() as conn:
            conn.execute(
                """
                update memory_candidates
                   set candidate_state = 'discarded'
                 where candidate_id = ?
                   and owner_id = ?
                """,
                (str(request.candidate_id), request.owner_id),
            )

    # --- MemoryProvider Protocol Implementation ---

    async def store_confirmed(self, request: MemoryStoreRequest) -> MemoryRecordResult:
        """Persist or append a canonical DurableMemory record."""

        memory = request.canonical_memory
        self._store_durable_memory_record(memory)

        return MemoryRecordResult(
            provider_id=self.provider_id,
            correlation_id=request.correlation_id,
            owner_id=request.owner_id,
            access_scope=request.access_scope,
            item=memory,
        )

    def _store_durable_memory_record(self, memory: DurableMemory) -> None:
        content_bytes = memory.content.encode("utf-8")
        content_hash = bytes.fromhex(memory.content_sha256)

        prov_json = memory.provenance[0].model_dump_json().encode("utf-8")

        binding_content = FieldBinding(
            record_type="memory_item",
            record_id=f"{memory.memory_id}:{memory.version}",
            field_name="content",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted_content = self._cipher.encrypt(content_bytes, binding_content)

        binding_prov = FieldBinding(
            record_type="memory_item",
            record_id=f"{memory.memory_id}:{memory.version}",
            field_name="provenance",
            schema_version=1,
            key_version=self._cipher.key_version,
        )
        encrypted_prov = self._cipher.encrypt(prov_json, binding_prov)

        scope = memory.access_scope
        retention_policy_id = memory.retention_policy.policy_id

        with self._database.open() as conn:
            conn.execute("begin immediate")
            try:
                conn.execute(
                    """
                    insert into memory_items (
                      memory_id, version, schema_version, owner_id, memory_type, source_type,
                      created_at, updated_at, last_verified_at, confidence_score, sensitivity,
                      trust_level, retention_policy_id, retention_mode, minimum_retention_until,
                      expiration_mode, expires_at, related_project_id, related_quest_id,
                      access_scope_kind, workspace_id, access_project_id, access_quest_id,
                      session_id, authority, deletion_state, deleted_at, superseded_by,
                      content_sha256, encrypted_content, content_nonce, content_key_version,
                      content_aad_sha256, encrypted_provenance, provenance_nonce,
                      provenance_key_version, provenance_aad_sha256
                    ) values (
                      ?, ?, '1.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                      ?, ?, ?, ?, 'context_only', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        str(memory.memory_id),
                        memory.version,
                        memory.owner_id,
                        memory.memory_type.value,
                        memory.source.kind.value,
                        memory.created_at.isoformat(),
                        memory.updated_at.isoformat(),
                        memory.last_verified_at.isoformat(),
                        memory.confidence_score,
                        memory.sensitivity.value,
                        memory.trust_level.value,
                        retention_policy_id,
                        memory.retention_policy.mode.value,
                        memory.retention_policy.minimum_retention_until.isoformat()
                        if memory.retention_policy.minimum_retention_until
                        else None,
                        memory.expiration_policy.mode.value,
                        memory.expiration_policy.expires_at.isoformat()
                        if memory.expiration_policy.expires_at
                        else None,
                        str(scope.project_id) if scope.project_id else None,
                        str(scope.quest_id) if scope.quest_id else None,
                        scope.kind.value,
                        str(scope.workspace_id) if scope.workspace_id else None,
                        str(scope.project_id) if scope.project_id else None,
                        str(scope.quest_id) if scope.quest_id else None,
                        str(scope.session_id) if scope.session_id else None,
                        memory.deletion_state.value,
                        memory.deleted_at.isoformat() if memory.deleted_at else None,
                        str(memory.superseded_by) if memory.superseded_by else None,
                        content_hash,
                        encrypted_content.ciphertext,
                        encrypted_content.nonce,
                        encrypted_content.key_version,
                        encrypted_content.aad_sha256,
                        encrypted_prov.ciphertext,
                        encrypted_prov.nonce,
                        encrypted_prov.key_version,
                        encrypted_prov.aad_sha256,
                    ),
                )
                conn.execute("commit")
            except Exception as exc:
                conn.execute("rollback")
                raise MemoryServiceError(f"Store failed: {exc}") from exc


    async def get(self, request: MemoryLookupRequest) -> MemoryRecordResult:
        """Fetch latest active memory version by ID within exact scope."""

        with self._database.open() as conn:
            row = conn.execute(
                """
                select memory_id, version, schema_version, owner_id, memory_type, source_type,
                       created_at, updated_at, last_verified_at, confidence_score, sensitivity,
                       trust_level, retention_policy_id, retention_mode, minimum_retention_until,
                       expiration_mode, expires_at, related_project_id, related_quest_id,
                       access_scope_kind, workspace_id, access_project_id, access_quest_id,
                       session_id, deletion_state, deleted_at, superseded_by,
                       encrypted_content, content_nonce, content_key_version, content_aad_sha256,
                       encrypted_provenance, provenance_nonce, provenance_key_version,
                       provenance_aad_sha256
                  from memory_items
                 where memory_id = ?
                 order by version desc
                 limit 1
                """,
                (str(request.memory_id),),
            ).fetchone()

            if row is None or row["deletion_state"] != "active":
                return MemoryRecordResult(
                    provider_id=self.provider_id,
                    correlation_id=request.correlation_id,
                    owner_id=request.owner_id,
                    access_scope=request.access_scope,
                    item=None,
                )

            scope = request.access_scope
            ws_id = str(scope.workspace_id) if scope.workspace_id else None
            proj_id = str(scope.project_id) if scope.project_id else None
            qst_id = str(scope.quest_id) if scope.quest_id else None
            sess_id = str(scope.session_id) if scope.session_id else None

            if (
                row["owner_id"] != scope.owner_id
                or row["access_scope_kind"] != scope.kind.value
                or (row["workspace_id"] or None) != ws_id
                or (row["access_project_id"] or None) != proj_id
                or (row["access_quest_id"] or None) != qst_id
                or (row["session_id"] or None) != sess_id
            ):
                return MemoryRecordResult(
                    provider_id=self.provider_id,
                    correlation_id=request.correlation_id,
                    owner_id=request.owner_id,
                    access_scope=request.access_scope,
                    item=None,
                )

            durable = self._reconstruct_durable_memory(row, scope)
            return MemoryRecordResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                item=durable,
            )

    async def search(self, request: MemoryRetrievalRequest) -> MemoryRetrievalResult:
        """Search active memories within scope using term relevance scoring."""

        query_terms = [t.lower() for t in re.findall(r"\w+", request.query)]
        if not query_terms:
            return MemoryRetrievalResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                items=(),
                duration_ms=0,
            )

        start_time = datetime.now(UTC)
        candidates_list: list[DurableMemory] = []
        with self._database.open() as conn:
            scope = request.access_scope
            query_sql = """
                select memory_id, version, schema_version, owner_id, memory_type, source_type,
                       created_at, updated_at, last_verified_at, confidence_score, sensitivity,
                       trust_level, retention_policy_id, retention_mode, minimum_retention_until,
                       expiration_mode, expires_at, related_project_id, related_quest_id,
                       access_scope_kind, workspace_id, access_project_id, access_quest_id,
                       session_id, deletion_state, deleted_at, superseded_by,
                       encrypted_content, content_nonce, content_key_version, content_aad_sha256,
                       encrypted_provenance, provenance_nonce, provenance_key_version,
                       provenance_aad_sha256
                  from memory_items
                 where owner_id = ?
                   and access_scope_kind = ?
                   and deletion_state = 'active'
            """
            params: list[object] = [scope.owner_id, scope.kind.value]

            if scope.workspace_id:
                query_sql += " and workspace_id = ?"
                params.append(str(scope.workspace_id))
            if scope.project_id:
                query_sql += " and access_project_id = ?"
                params.append(str(scope.project_id))
            if scope.quest_id:
                query_sql += " and access_quest_id = ?"
                params.append(str(scope.quest_id))
            if scope.session_id:
                query_sql += " and session_id = ?"
                params.append(str(scope.session_id))

            rows = conn.execute(query_sql, params).fetchall()
            for r in rows:
                candidates_list.append(self._reconstruct_durable_memory(r, scope))

        matched_memories: list[tuple[float, DurableMemory]] = []
        for mem in candidates_list:
            text_corpus = mem.content.lower()
            corpus_terms = re.findall(r"\w+", text_corpus)
            if not corpus_terms:
                continue

            term_counts = {t: corpus_terms.count(t) for t in set(query_terms)}
            matches = sum(term_counts.values())
            if matches == 0:
                continue

            tf = matches / len(corpus_terms)
            relevance_score = min(1.0, math.sqrt(tf * len(query_terms)))
            matched_memories.append((relevance_score, mem))

        matched_memories.sort(key=lambda pair: pair[0], reverse=True)
        top_items = tuple(pair[1] for pair in matched_memories[: request.limit])

        duration_ms = int((datetime.now(UTC) - start_time).total_seconds() * 1000)

        return MemoryRetrievalResult(
            provider_id=self.provider_id,
            correlation_id=request.correlation_id,
            owner_id=request.owner_id,
            access_scope=request.access_scope,
            items=top_items,
            duration_ms=duration_ms,
        )

    async def list_page(self, request: MemoryListRequest) -> MemoryListResult:
        """Fetch paginated active memory records."""

        scope = request.access_scope
        limit = min(max(1, request.limit), 100)

        with self._database.open() as conn:
            rows = conn.execute(
                """
                select memory_id, version, schema_version, owner_id, memory_type, source_type,
                       created_at, updated_at, last_verified_at, confidence_score, sensitivity,
                       trust_level, retention_policy_id, retention_mode, minimum_retention_until,
                       expiration_mode, expires_at, related_project_id, related_quest_id,
                       access_scope_kind, workspace_id, access_project_id, access_quest_id,
                       session_id, deletion_state, deleted_at, superseded_by,
                       encrypted_content, content_nonce, content_key_version, content_aad_sha256,
                       encrypted_provenance, provenance_nonce, provenance_key_version,
                       provenance_aad_sha256
                  from memory_items
                 where owner_id = ?
                   and access_scope_kind = ?
                   and deletion_state = 'active'
                 order by memory_id, version desc
                 limit ?
                """,
                (scope.owner_id, scope.kind.value, limit + 1),
            ).fetchall()

            has_more = len(rows) > limit
            page_rows = rows[:limit]

            memories = [self._reconstruct_durable_memory(r, scope) for r in page_rows]

            return MemoryListResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=scope,
                items=tuple(memories),
                next_cursor=str(page_rows[-1]["memory_id"]) if has_more and page_rows else None,
            )

    async def delete(self, request: MemoryDeleteRequest) -> MemoryRecordResult:
        """Mark memory as deleted in append-only version history."""

        lookup = await self.get(
            MemoryLookupRequest(
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                memory_id=request.memory_id,
            )
        )
        if lookup.item is None:
            return MemoryRecordResult(
                provider_id=self.provider_id,
                correlation_id=request.correlation_id,
                owner_id=request.owner_id,
                access_scope=request.access_scope,
                item=None,
            )

        current = lookup.item
        now = datetime.now(UTC)
        new_version = current.version + 1

        deleted_provenance = current.provenance
        deleted_memory = current.model_copy(
            update={
                "version": new_version,
                "deletion_state": MemoryDeletionState.DELETED,
                "deleted_at": now,
                "updated_at": now,
                "provenance": deleted_provenance,
            }
        )

        self._store_durable_memory_record(deleted_memory)
        return MemoryRecordResult(
            provider_id=self.provider_id,
            correlation_id=request.correlation_id,
            owner_id=request.owner_id,
            access_scope=request.access_scope,
            item=deleted_memory,
        )

    async def health(self, *, correlation_id: UUID) -> bool:
        """Report memory engine health."""

        try:
            with self._database.open() as conn:
                conn.execute("select 1 from memory_items limit 1")
            return True
        except Exception:
            return False

    def validate_import_file(self, request: MemoryImportRequest) -> ValidatedMemoryImport:
        """Validate and safely read an import file."""

        if self._import_validator is None:
            raise MemoryServiceError("No import validator configured.")
        return self._import_validator.validate_and_read(request)

    # --- Helper Decryption ---

    def _reconstruct_durable_memory(
        self, row: Mapping[str, Any], scope: MemoryAccessScope
    ) -> DurableMemory:
        memory_id = row["memory_id"]
        version = int(row["version"])

        binding_content = FieldBinding(
            record_type="memory_item",
            record_id=f"{memory_id}:{version}",
            field_name="content",
            schema_version=1,
            key_version=int(row["content_key_version"]),
        )
        enc_content = EncryptedField(
            key_version=int(row["content_key_version"]),
            nonce=bytes(row["content_nonce"]),
            ciphertext=bytes(row["encrypted_content"]),
            aad_sha256=bytes(row["content_aad_sha256"]),
        )
        content_plain = self._cipher.decrypt(enc_content, binding_content)
        content_str = content_plain.decode("utf-8")

        binding_prov = FieldBinding(
            record_type="memory_item",
            record_id=f"{memory_id}:{version}",
            field_name="provenance",
            schema_version=1,
            key_version=int(row["provenance_key_version"]),
        )
        enc_prov = EncryptedField(
            key_version=int(row["provenance_key_version"]),
            nonce=bytes(row["provenance_nonce"]),
            ciphertext=bytes(row["encrypted_provenance"]),
            aad_sha256=bytes(row["provenance_aad_sha256"]),
        )
        prov_plain = self._cipher.decrypt(enc_prov, binding_prov)
        prov = MemoryProvenance.model_validate_json(prov_plain.decode("utf-8"))

        source = MemorySource(kind=MemorySourceKind(row["source_type"]), source_id="local:memory")
        ret_policy = MemoryRetentionPolicy(
            policy_id=str(row["retention_policy_id"]),
            mode=RetentionMode(row["retention_mode"]),
            minimum_retention_until=datetime.fromisoformat(row["minimum_retention_until"])
            if row["minimum_retention_until"]
            else None,
        )
        exp_policy = MemoryExpirationPolicy(
            mode=ExpirationMode(row["expiration_mode"]),
            expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        )

        return DurableMemory(
            schema_version="1.0",
            memory_id=UUID(str(memory_id)),
            version=version,
            owner_id=str(row["owner_id"]),
            memory_type=MemoryType(row["memory_type"]),
            content=content_str,
            content_sha256=sha256(content_str.encode("utf-8")).hexdigest(),
            source=source,
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            last_verified_at=datetime.fromisoformat(row["last_verified_at"]),
            confidence_score=int(row["confidence_score"]),
            sensitivity=SensitivityClassification(row["sensitivity"]),
            trust_level=MemoryTrustLevel(row["trust_level"]),
            provenance=(prov,),
            retention_policy=ret_policy,
            expiration_policy=exp_policy,
            related_project_id=row["related_project_id"],
            related_quest_id=UUID(row["related_quest_id"]) if row["related_quest_id"] else None,
            access_scope=scope,
            deletion_state=MemoryDeletionState(row["deletion_state"]),
            deleted_at=datetime.fromisoformat(row["deleted_at"]) if row["deleted_at"] else None,
            superseded_by=UUID(row["superseded_by"]) if row["superseded_by"] else None,
        )


class AutomatedMemoryService:
    """Orchestrates candidate detection, staging, confirmation, and graph sync."""

    def __init__(
        self,
        memory_service: LocalMemoryService,
        graph_service: Any | None = None,
        detector: Any | None = None,
    ) -> None:
        from jarvis_backend.memory.detector import MemoryCandidateDetector

        self._memory_service = memory_service
        self._graph_service = graph_service
        self._detector = detector or MemoryCandidateDetector()

    async def detect_and_stage_candidates(
        self,
        text: str,
        *,
        owner_id: str,
        project_id: str | None = None,
    ) -> list[MemoryCandidate]:
        """Detect and stage reviewable memory candidates from input text."""
        candidates = self._detector.detect_candidates(
            text, owner_id=owner_id, project_id=project_id
        )
        staged_list: list[MemoryCandidate] = []
        for candidate in candidates:
            staged = await self._memory_service.stage(candidate)
            staged_list.append(staged)
        return staged_list

    async def get_candidate(
        self,
        candidate_id: UUID,
        *,
        owner_id: str,
        project_id: str | None = None,
    ) -> MemoryCandidate | None:
        """Retrieve a staged memory candidate by candidate_id and exact scope."""
        from jarvis_backend.memory.models import MemoryScopeKind

        if project_id:
            scope = MemoryAccessScope(
                kind=MemoryScopeKind.PROJECT,
                owner_id=owner_id,
                workspace_id="default-workspace",
                project_id=project_id,
            )
        else:
            scope = MemoryAccessScope(
                kind=MemoryScopeKind.OWNER,
                owner_id=owner_id,
            )

        req = MemoryCandidateRequest(
            correlation_id=uuid4(),
            candidate_id=candidate_id,
            owner_id=owner_id,
            access_scope=scope,
        )
        return await self._memory_service.get_candidate(req)

    async def confirm_candidate(
        self,
        candidate_id: UUID,
        *,
        owner_id: str,
        project_id: str | None = None,
    ) -> DurableMemory:
        """Confirm and promote a reviewable candidate to durable memory."""
        candidate = await self.get_candidate(candidate_id, owner_id=owner_id, project_id=project_id)
        if candidate is None:
            raise KeyError(f"Memory candidate '{candidate_id}' not found.")

        now = datetime.now(UTC)
        prom_req = MemoryPromotionRequest(
            operation_id=uuid4(),
            correlation_id=uuid4(),
            owner_id=owner_id,
            access_scope=candidate.access_scope,
            candidate_id=candidate.candidate_id,
            expected_content_sha256=candidate.content_sha256,
            approval_id=uuid4(),
            approved_by=owner_id,
            approved_at=now,
        )

        durable_candidate = DurableMemory(
            schema_version="1.0",
            memory_id=uuid4(),
            version=1,
            owner_id=owner_id,
            memory_type=candidate.memory_type,
            content=candidate.content,
            content_sha256=candidate.content_sha256,
            source=candidate.source,
            created_at=now,
            updated_at=now,
            last_verified_at=now,
            confidence_score=candidate.confidence_score,
            sensitivity=candidate.sensitivity,
            trust_level=MemoryTrustLevel.VERIFIED,
            provenance=candidate.provenance,
            retention_policy=candidate.retention_policy,
            expiration_policy=candidate.expiration_policy,
            related_project_id=candidate.related_project_id,
            access_scope=candidate.access_scope,
            deletion_state=MemoryDeletionState.ACTIVE,
        )

        promotion = ConfirmedMemoryPromotion(
            request=prom_req,
            candidate=candidate,
            canonical_memory=durable_candidate,
        )

        durable = await self._memory_service.consume_confirmed(promotion)

        if self._graph_service is not None and hasattr(self._graph_service, "upsert_node"):
            try:
                from jarvis_backend.graph.contracts import GraphNode, GraphNodeKind  # noqa: F401
            except Exception as exc:
                _LOGGER.debug("Memory graph sync skipped: %s", exc)

        return durable

    async def reject_candidate(
        self,
        candidate_id: UUID,
        *,
        owner_id: str,
        project_id: str | None = None,
    ) -> None:
        """Discard a staged candidate from local staging."""
        candidate = await self.get_candidate(candidate_id, owner_id=owner_id, project_id=project_id)
        if candidate is None:
            raise KeyError(f"Memory candidate '{candidate_id}' not found.")

        req = MemoryCandidateRequest(
            correlation_id=uuid4(),
            candidate_id=candidate.candidate_id,
            owner_id=owner_id,
            access_scope=candidate.access_scope,
        )
        await self._memory_service.discard(req)

    async def query_relevant_memory(
        self,
        query: str,
        *,
        owner_id: str,
        project_id: str | None = None,
        limit: int = 10,
    ) -> list[DurableMemory]:
        """Search confirmed durable memories matching query within permission scope."""
        from jarvis_backend.memory.models import MemoryScopeKind

        if project_id:
            scope = MemoryAccessScope(
                kind=MemoryScopeKind.PROJECT,
                owner_id=owner_id,
                workspace_id="default-workspace",
                project_id=project_id,
            )
        else:
            scope = MemoryAccessScope(
                kind=MemoryScopeKind.OWNER,
                owner_id=owner_id,
            )

        req = MemoryRetrievalRequest(
            correlation_id=uuid4(),
            owner_id=owner_id,
            access_scope=scope,
            query=query,
            limit=limit,
        )
        result = await self._memory_service.search(req)
        return list(result.items)

