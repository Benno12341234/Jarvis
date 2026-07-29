"""Strict, provider-neutral memory domain contracts.

Memory is contextual evidence and never authority. Candidate review, approval,
and import quarantine are local concerns; an external provider receives only
already-confirmed canonical durable records.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from enum import StrEnum
from hashlib import sha256
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    ValidationInfo,
    field_validator,
    model_validator,
)

MEMORY_SCHEMA_VERSION: Final[Literal["1.0"]] = "1.0"
MAX_MEMORY_CONTENT_CHARACTERS = 32_000
MAX_IMPORT_BYTES = 10 * 1024 * 1024
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_RAW_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    re.compile(
        r"(?i)\bauthorization\b\s*[:=]\s*(?:bearer|basic)\s+"
        r"[A-Za-z0-9._~+/=-]{8,}"
    ),
    re.compile(
        r"(?i)\b(?:aws[_ -]?secret[_ -]?access[_ -]?key|client[_ -]?secret|"
        r"account[_ -]?key)\b\s*(?:is|=|:)\s*[\"']?[A-Za-z0-9/+=._-]{8,}"
    ),
    re.compile(
        r"(?i)\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|"
        r"password|passwd|secret|private[_ -]?key|one[_ -]?time[_ -]?"
        r"(?:password|code)|otp)\b\s*(?:is|=|:)\s*[\"']?[^\s\"']{4,}"
    ),
)


class MemoryContract(BaseModel):
    """Immutable schema that rejects undocumented or authority-bearing fields."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        revalidate_instances="always",
        strict=True,
    )


class MemoryType(StrEnum):
    SHORT_TERM_CONTEXT = "short_term_context"
    QUEST_WORKING = "quest_working"
    USER_PREFERENCE = "user_preference"
    PROJECT = "project"
    SKILL_CAPABILITY = "skill_capability"
    EPISODIC = "episodic"
    DURABLE_FACT = "durable_fact"
    OBSIDIAN_REFERENCE = "obsidian_reference"
    SECURITY_AUDIT = "security_audit"
    UNTRUSTED_IMPORT = "untrusted_import"


class MemorySourceKind(StrEnum):
    USER = "user"
    QUEST = "quest"
    PROJECT = "project"
    DOCUMENT = "document"
    OBSIDIAN = "obsidian"
    SYSTEM = "system"
    PROVIDER = "provider"
    IMPORT = "import"


class SensitivityClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    PERSONAL = "personal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class MemoryTrustLevel(StrEnum):
    UNTRUSTED = "untrusted"
    USER_ASSERTED = "user_asserted"
    DERIVED = "derived"
    VERIFIED = "verified"


class MemoryAuthority(StrEnum):
    CONTEXT_ONLY = "context_only"


class RetentionMode(StrEnum):
    SESSION = "session"
    UNTIL_EXPIRATION = "until_expiration"
    UNTIL_MANUAL_DELETION = "until_manual_deletion"


class ExpirationMode(StrEnum):
    SESSION_END = "session_end"
    AT_TIME = "at_time"
    NEVER = "never"


class MemoryDeletionState(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"
    DELETED = "deleted"


class MemoryScopeKind(StrEnum):
    OWNER = "owner"
    WORKSPACE = "workspace"
    PROJECT = "project"
    QUEST = "quest"
    SESSION = "session"


class QuarantineState(StrEnum):
    QUARANTINED = "quarantined"
    REJECTED = "rejected"
    VALIDATED = "validated"


def _require_aware(value: datetime, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value


def _validate_digest(value: str) -> str:
    if not _SHA256_PATTERN.fullmatch(value):
        raise ValueError("digest must be a lowercase SHA-256 hexadecimal value")
    return value


def _validate_identifier(value: str | None, field_name: str) -> str | None:
    if value is not None and (not value.strip() or "\x00" in value):
        raise ValueError(f"{field_name} must contain a visible character and no NUL")
    return value


def contains_raw_secret(value: str) -> bool:
    """Return whether text contains a deterministic high-confidence secret form."""

    return any(pattern.search(value) is not None for pattern in _RAW_SECRET_PATTERNS)


def reject_raw_secret(value: str) -> str:
    """Reject raw credentials before any durable-store or provider boundary."""

    if contains_raw_secret(value):
        raise ValueError("raw secrets are prohibited in memory")
    return value


def _validate_free_text(value: str, field_name: str) -> str:
    if not value.strip():
        raise ValueError(f"{field_name} must contain a visible character")
    if "\x00" in value:
        raise ValueError(f"{field_name} cannot contain NUL characters")
    return reject_raw_secret(value)


class MemorySource(MemoryContract):
    kind: MemorySourceKind
    source_id: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @field_validator("source_id", "provider_id")
    @classmethod
    def validate_identifiers(
        cls,
        value: str | None,
        info: ValidationInfo,
    ) -> str | None:
        return _validate_identifier(value, info.field_name or "source identifier")


class MemoryProvenance(MemoryContract):
    provenance_id: UUID
    source: MemorySource
    recorded_at: datetime
    evidence_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    statement: Annotated[StrictStr, Field(min_length=1, max_length=2_000)] | None = None

    @field_validator("recorded_at")
    @classmethod
    def validate_recorded_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "recorded_at")

    @field_validator("evidence_sha256")
    @classmethod
    def validate_evidence_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("statement")
    @classmethod
    def validate_statement(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_free_text(value, "statement")


class MemoryRetentionPolicy(MemoryContract):
    policy_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    mode: RetentionMode
    minimum_retention_until: datetime | None = None

    @field_validator("policy_id")
    @classmethod
    def validate_policy_id(cls, value: str) -> str:
        validated = _validate_identifier(value, "policy_id")
        if validated is None:
            raise ValueError("policy_id is required")
        return validated

    @field_validator("minimum_retention_until")
    @classmethod
    def validate_minimum_retention_until(
        cls,
        value: datetime | None,
    ) -> datetime | None:
        if value is None:
            return None
        return _require_aware(value, "minimum_retention_until")


class MemoryExpirationPolicy(MemoryContract):
    mode: ExpirationMode
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expires_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_aware(value, "expires_at")

    @model_validator(mode="after")
    def validate_expiration_mode(self) -> Self:
        if self.mode is ExpirationMode.AT_TIME and self.expires_at is None:
            raise ValueError("expires_at is required for at_time expiration")
        if self.mode is not ExpirationMode.AT_TIME and self.expires_at is not None:
            raise ValueError("expires_at is allowed only for at_time expiration")
        return self


def _validate_lifecycle_pair(
    retention: MemoryRetentionPolicy,
    expiration: MemoryExpirationPolicy,
) -> None:
    required_expiration = {
        RetentionMode.SESSION: ExpirationMode.SESSION_END,
        RetentionMode.UNTIL_EXPIRATION: ExpirationMode.AT_TIME,
        RetentionMode.UNTIL_MANUAL_DELETION: ExpirationMode.NEVER,
    }[retention.mode]
    if expiration.mode is not required_expiration:
        raise ValueError(
            f"{retention.mode.value} retention requires {required_expiration.value} expiration"
        )
    if retention.mode is RetentionMode.SESSION and retention.minimum_retention_until is not None:
        raise ValueError("session retention cannot set minimum_retention_until")
    if (
        retention.minimum_retention_until is not None
        and expiration.expires_at is not None
        and retention.minimum_retention_until > expiration.expires_at
    ):
        raise ValueError("minimum retention cannot extend beyond expiration")


class MemoryAccessScope(MemoryContract):
    """Exact retrieval visibility; it never represents execution permission."""

    kind: MemoryScopeKind
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    workspace_id: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None = None
    project_id: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None = None
    quest_id: UUID | None = None
    session_id: UUID | None = None

    @field_validator("owner_id", "workspace_id", "project_id")
    @classmethod
    def validate_identifiers(
        cls,
        value: str | None,
        info: ValidationInfo,
    ) -> str | None:
        return _validate_identifier(value, info.field_name or "scope identifier")

    @model_validator(mode="after")
    def validate_exact_scope(self) -> Self:
        required_and_forbidden = {
            MemoryScopeKind.OWNER: ((False, False, False, False)),
            MemoryScopeKind.WORKSPACE: ((True, False, False, False)),
            MemoryScopeKind.PROJECT: ((True, True, False, False)),
            MemoryScopeKind.QUEST: ((True, True, True, False)),
            MemoryScopeKind.SESSION: ((True, True, True, True)),
        }
        actual = (
            self.workspace_id is not None,
            self.project_id is not None,
            self.quest_id is not None,
            self.session_id is not None,
        )
        if actual != required_and_forbidden[self.kind]:
            raise ValueError(
                f"{self.kind.value} scope requires its exact owner/workspace/"
                "project/quest/session hierarchy"
            )
        return self


def _validate_scope_owner(
    owner_id: str,
    access_scope: MemoryAccessScope,
    subject: str,
) -> None:
    if owner_id != access_scope.owner_id:
        raise ValueError(f"{subject} owner must match access scope owner")


def _validate_record_scope(
    record: DurableMemory,
    owner_id: str,
    access_scope: MemoryAccessScope,
    subject: str,
) -> None:
    if record.owner_id != owner_id or record.access_scope != access_scope:
        raise ValueError(f"{subject} is outside the exact requested memory scope")


class MemoryCandidate(MemoryContract):
    """Reviewable local proposal; it is not durable memory until promoted."""

    schema_version: Literal["1.0"] = MEMORY_SCHEMA_VERSION
    candidate_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    memory_type: MemoryType
    content: Annotated[
        StrictStr,
        Field(min_length=1, max_length=MAX_MEMORY_CONTENT_CHARACTERS),
    ]
    content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    source: MemorySource
    proposed_at: datetime
    confidence_score: Annotated[int, Field(ge=0, le=10)]
    sensitivity: SensitivityClassification
    trust_level: MemoryTrustLevel
    provenance: Annotated[tuple[MemoryProvenance, ...], Field(min_length=1)]
    retention_policy: MemoryRetentionPolicy
    expiration_policy: MemoryExpirationPolicy
    related_project_id: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None = None
    related_quest_id: UUID | None = None
    access_scope: MemoryAccessScope
    authority: Literal[MemoryAuthority.CONTEXT_ONLY] = MemoryAuthority.CONTEXT_ONLY

    @field_validator("owner_id", "related_project_id")
    @classmethod
    def validate_identifiers(
        cls,
        value: str | None,
        info: ValidationInfo,
    ) -> str | None:
        return _validate_identifier(value, info.field_name or "candidate identifier")

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        return _validate_free_text(value, "content")

    @field_validator("content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("proposed_at")
    @classmethod
    def validate_proposed_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "proposed_at")

    @model_validator(mode="after")
    def validate_candidate_invariants(self) -> Self:
        actual_digest = sha256(
            self.content.encode("utf-8"),
            usedforsecurity=True,
        ).hexdigest()
        if self.content_sha256 != actual_digest:
            raise ValueError("content_sha256 does not match content")
        if (
            self.source.kind is MemorySourceKind.IMPORT
            or self.memory_type is MemoryType.UNTRUSTED_IMPORT
        ) and self.trust_level is not MemoryTrustLevel.UNTRUSTED:
            raise ValueError("imported memory candidates must remain untrusted")
        _validate_scope_owner(self.owner_id, self.access_scope, "candidate")
        if self.related_project_id != self.access_scope.project_id:
            raise ValueError("related project must exactly match the access scope")
        if self.related_quest_id != self.access_scope.quest_id:
            raise ValueError("related Quest must exactly match the access scope")
        _validate_lifecycle_pair(self.retention_policy, self.expiration_policy)
        if (
            self.retention_policy.mode is RetentionMode.SESSION
            and self.access_scope.kind is not MemoryScopeKind.SESSION
        ):
            raise ValueError("session retention requires an exact session scope")
        if (
            self.expiration_policy.expires_at is not None
            and self.expiration_policy.expires_at <= self.proposed_at
        ):
            raise ValueError("candidate expiration must follow proposed_at")
        return self


class DurableMemory(MemoryContract):
    """Canonical durable memory record with every mandatory safety attribute."""

    schema_version: Literal["1.0"] = MEMORY_SCHEMA_VERSION
    memory_id: UUID
    version: Annotated[int, Field(ge=1)]
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    memory_type: MemoryType
    content: Annotated[
        StrictStr,
        Field(min_length=1, max_length=MAX_MEMORY_CONTENT_CHARACTERS),
    ]
    content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    source: MemorySource
    created_at: datetime
    updated_at: datetime
    last_verified_at: datetime
    confidence_score: Annotated[int, Field(ge=0, le=10)]
    sensitivity: SensitivityClassification
    trust_level: MemoryTrustLevel
    provenance: Annotated[tuple[MemoryProvenance, ...], Field(min_length=1)]
    retention_policy: MemoryRetentionPolicy
    expiration_policy: MemoryExpirationPolicy
    related_project_id: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None = None
    related_quest_id: UUID | None = None
    access_scope: MemoryAccessScope
    deletion_state: MemoryDeletionState
    deleted_at: datetime | None = None
    superseded_by: UUID | None = None
    authority: Literal[MemoryAuthority.CONTEXT_ONLY] = MemoryAuthority.CONTEXT_ONLY

    @field_validator("owner_id", "related_project_id")
    @classmethod
    def validate_identifiers(
        cls,
        value: str | None,
        info: ValidationInfo,
    ) -> str | None:
        return _validate_identifier(value, info.field_name or "memory identifier")

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        return _validate_free_text(value, "content")

    @field_validator("content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("created_at", "updated_at", "last_verified_at", "deleted_at")
    @classmethod
    def validate_timestamps(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _require_aware(value, "memory timestamp")

    @model_validator(mode="after")
    def validate_memory_invariants(self) -> Self:
        actual_digest = sha256(
            self.content.encode("utf-8"),
            usedforsecurity=True,
        ).hexdigest()
        if self.content_sha256 != actual_digest:
            raise ValueError("content_sha256 does not match content")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot precede created_at")
        if self.last_verified_at < self.created_at:
            raise ValueError("last_verified_at cannot precede created_at")
        if self.deleted_at is not None and self.deleted_at < self.created_at:
            raise ValueError("deleted_at cannot precede created_at")
        _validate_scope_owner(self.owner_id, self.access_scope, "memory")
        if self.related_project_id != self.access_scope.project_id:
            raise ValueError("related project must exactly match the access scope")
        if self.related_quest_id != self.access_scope.quest_id:
            raise ValueError("related Quest must exactly match the access scope")
        _validate_lifecycle_pair(self.retention_policy, self.expiration_policy)
        if (
            self.retention_policy.mode is RetentionMode.SESSION
            and self.access_scope.kind is not MemoryScopeKind.SESSION
        ):
            raise ValueError("session retention requires an exact session scope")
        if (
            self.expiration_policy.expires_at is not None
            and self.expiration_policy.expires_at <= self.created_at
        ):
            raise ValueError("memory expiration must follow created_at")
        if self.source.kind is MemorySourceKind.IMPORT and (
            self.trust_level is not MemoryTrustLevel.UNTRUSTED
            and self.last_verified_at == self.created_at
        ):
            raise ValueError("imported memory requires later verification before trust")
        if self.deletion_state is MemoryDeletionState.ACTIVE:
            if self.deleted_at is not None or self.superseded_by is not None:
                raise ValueError("active memory cannot be deleted or superseded")
        elif self.deletion_state is MemoryDeletionState.SUPERSEDED:
            if self.superseded_by is None or self.deleted_at is None:
                raise ValueError("superseded memory requires superseded_by and deleted_at")
        elif self.deleted_at is None or self.superseded_by is not None:
            raise ValueError("expired/deleted memory requires deleted_at and no successor")
        if (
            self.deletion_state is MemoryDeletionState.EXPIRED
            and self.expiration_policy.mode is ExpirationMode.NEVER
        ):
            raise ValueError("never-expiring memory cannot have expired state")
        return self


class MemoryRetrievalRequest(MemoryContract):
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    query: Annotated[StrictStr, Field(min_length=1, max_length=4_000)]
    memory_types: tuple[MemoryType, ...] = ()
    include_untrusted: bool = False
    include_deleted: bool = False
    limit: Annotated[int, Field(ge=1, le=100)] = 20

    @field_validator("query")
    @classmethod
    def validate_query(cls, value: str) -> str:
        return _validate_free_text(value, "query")

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "request")
        return self


class MemoryRetrievalResult(MemoryContract):
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    items: tuple[DurableMemory, ...]
    duration_ms: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def validate_result_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "result")
        for item in self.items:
            _validate_record_scope(item, self.owner_id, self.access_scope, "retrieval item")
        return self

    def validate_for_request(self, request: MemoryRetrievalRequest) -> Self:
        """Fail closed when an untrusted provider answers a different request."""

        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
        ):
            raise ValueError("retrieval result is not bound to the exact request scope")
        if not request.include_deleted and any(
            item.deletion_state is not MemoryDeletionState.ACTIVE for item in self.items
        ):
            raise ValueError("retrieval result contains deleted memory not requested")
        if not request.include_untrusted and any(
            item.trust_level is MemoryTrustLevel.UNTRUSTED for item in self.items
        ):
            raise ValueError("retrieval result contains untrusted memory not requested")
        if request.memory_types and any(
            item.memory_type not in request.memory_types for item in self.items
        ):
            raise ValueError("retrieval result contains a memory type not requested")
        if len(self.items) > request.limit:
            raise ValueError("retrieval result exceeds the requested limit")
        return self


class MemoryLookupRequest(MemoryContract):
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    memory_id: UUID

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "lookup")
        return self


class MemoryListRequest(MemoryContract):
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    cursor: Annotated[StrictStr, Field(min_length=1, max_length=2_048)] | None = None
    limit: Annotated[int, Field(ge=1, le=100)] = 20

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "list")
        return self


class MemoryRecordResult(MemoryContract):
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    item: DurableMemory | None

    @model_validator(mode="after")
    def validate_result_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "record result")
        if self.item is not None:
            _validate_record_scope(
                self.item,
                self.owner_id,
                self.access_scope,
                "record result item",
            )
        return self

    def validate_for_lookup(self, request: MemoryLookupRequest) -> Self:
        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
            or (self.item is not None and self.item.memory_id != request.memory_id)
        ):
            raise ValueError("record result is not bound to the exact lookup")
        return self

    def validate_for_store(self, request: MemoryStoreRequest) -> Self:
        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
            or self.item != request.canonical_memory
        ):
            raise ValueError("record result is not bound to the exact canonical store")
        return self

    def validate_for_delete(self, request: MemoryDeleteRequest) -> Self:
        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
            or (self.item is not None and self.item.memory_id != request.memory_id)
        ):
            raise ValueError("record result is not bound to the exact deletion")
        return self


class MemoryListResult(MemoryContract):
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    items: tuple[DurableMemory, ...]
    next_cursor: Annotated[StrictStr, Field(min_length=1, max_length=2_048)] | None = None

    @model_validator(mode="after")
    def validate_result_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "list result")
        for item in self.items:
            _validate_record_scope(item, self.owner_id, self.access_scope, "list item")
        return self

    def validate_for_request(self, request: MemoryListRequest) -> Self:
        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
            or len(self.items) > request.limit
        ):
            raise ValueError("list result is not bound to the exact request")
        return self


class _ScopedMemoryMutation(MemoryContract):
    operation_id: UUID
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    memory_id: UUID
    expected_version: Annotated[int, Field(ge=1)]

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "mutation")
        return self


class MemoryUpdateRequest(_ScopedMemoryMutation):
    content: Annotated[
        StrictStr,
        Field(min_length=1, max_length=MAX_MEMORY_CONTENT_CHARACTERS),
    ]
    content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    confidence_score: Annotated[int, Field(ge=0, le=10)]
    verified_at: datetime
    provenance: Annotated[tuple[MemoryProvenance, ...], Field(min_length=1)]

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        return _validate_free_text(value, "content")

    @field_validator("content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("verified_at")
    @classmethod
    def validate_verified_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "verified_at")

    @model_validator(mode="after")
    def validate_matching_digest(self) -> Self:
        digest = sha256(self.content.encode("utf-8"), usedforsecurity=True).hexdigest()
        if self.content_sha256 != digest:
            raise ValueError("content_sha256 does not match content")
        return self


class MemorySupersedeRequest(_ScopedMemoryMutation):
    replacement: MemoryCandidate
    reason: Annotated[StrictStr, Field(min_length=1, max_length=1_000)]

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return _validate_free_text(value, "reason")

    @model_validator(mode="after")
    def validate_replacement_scope(self) -> Self:
        if (
            self.replacement.owner_id != self.owner_id
            or self.replacement.access_scope != self.access_scope
        ):
            raise ValueError("replacement candidate is outside the mutation scope")
        return self


class MemoryExpireRequest(_ScopedMemoryMutation):
    expired_at: datetime
    reason: Annotated[StrictStr, Field(min_length=1, max_length=1_000)]

    @field_validator("expired_at")
    @classmethod
    def validate_expired_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "expired_at")

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return _validate_free_text(value, "reason")


class MemoryDeleteRequest(_ScopedMemoryMutation):
    deleted_at: datetime
    reason_code: Annotated[StrictStr, Field(min_length=1, max_length=128)]

    @field_validator("deleted_at")
    @classmethod
    def validate_deleted_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "deleted_at")


class MemoryTrustChangeRequest(_ScopedMemoryMutation):
    target_trust: Literal[
        MemoryTrustLevel.UNTRUSTED,
        MemoryTrustLevel.USER_ASSERTED,
        MemoryTrustLevel.VERIFIED,
    ]
    changed_at: datetime
    reason: Annotated[StrictStr, Field(min_length=1, max_length=1_000)]
    approval_id: UUID | None = None

    @field_validator("changed_at")
    @classmethod
    def validate_changed_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "changed_at")

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return _validate_free_text(value, "reason")

    @model_validator(mode="after")
    def require_approval_for_promotion(self) -> Self:
        if self.target_trust is not MemoryTrustLevel.UNTRUSTED and self.approval_id is None:
            raise ValueError("trust promotion requires a bound approval reference")
        return self


class MemoryPromotionRequest(MemoryContract):
    operation_id: UUID
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    candidate_id: UUID
    expected_content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    approval_id: UUID
    approved_by: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    approved_at: datetime

    @field_validator("expected_content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("approved_at")
    @classmethod
    def validate_approved_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "approved_at")

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "promotion")
        return self

    def validate_candidate(self, candidate: MemoryCandidate) -> MemoryCandidate:
        """Bind approval to exactly one local candidate and content digest."""

        if (
            candidate.candidate_id != self.candidate_id
            or candidate.content_sha256 != self.expected_content_sha256
            or candidate.owner_id != self.owner_id
            or candidate.access_scope != self.access_scope
        ):
            raise ValueError("promotion approval does not bind the exact candidate")
        return candidate


class ConfirmedMemoryPromotion(MemoryContract):
    """Atomic local handoff binding candidate, approval, and canonical record."""

    request: MemoryPromotionRequest
    candidate: MemoryCandidate
    canonical_memory: DurableMemory

    @model_validator(mode="after")
    def validate_bound_promotion(self) -> Self:
        self.request.validate_candidate(self.candidate)
        canonical = self.canonical_memory
        if (
            canonical.owner_id != self.candidate.owner_id
            or canonical.access_scope != self.candidate.access_scope
            or canonical.content != self.candidate.content
            or canonical.content_sha256 != self.request.expected_content_sha256
            or canonical.memory_type is not self.candidate.memory_type
            or canonical.sensitivity is not self.candidate.sensitivity
            or canonical.deletion_state is not MemoryDeletionState.ACTIVE
        ):
            raise ValueError("canonical memory does not match the approved candidate")
        return self


class MemoryCandidateRequest(MemoryContract):
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    candidate_id: UUID

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "candidate request")
        return self


class MemoryStoreRequest(MemoryContract):
    """Canonical record envelope accepted by an external memory provider."""

    operation_id: UUID
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    canonical_memory: DurableMemory

    @model_validator(mode="after")
    def validate_confirmed_canonical_record(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "store")
        _validate_record_scope(
            self.canonical_memory,
            self.owner_id,
            self.access_scope,
            "canonical record",
        )
        if self.canonical_memory.trust_level is MemoryTrustLevel.UNTRUSTED:
            raise ValueError("untrusted memory cannot cross the external provider boundary")
        if self.canonical_memory.deletion_state is not MemoryDeletionState.ACTIVE:
            raise ValueError("only active canonical versions can be stored")
        return self


class MemoryAccessRecord(MemoryContract):
    access_id: UUID
    memory_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    actor_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    accessed_at: datetime
    purpose_code: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    correlation_id: UUID

    @field_validator("accessed_at")
    @classmethod
    def validate_accessed_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "accessed_at")

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "access record")
        return self


class MemoryHistoryRequest(MemoryContract):
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    memory_id: UUID
    limit: Annotated[int, Field(ge=1, le=500)] = 100

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "history")
        return self


class MemoryProvenanceHistory(MemoryContract):
    correlation_id: UUID
    memory_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    entries: tuple[MemoryProvenance, ...]

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "provenance history")
        return self


class MemoryAccessHistory(MemoryContract):
    correlation_id: UUID
    memory_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    entries: tuple[MemoryAccessRecord, ...]

    @model_validator(mode="after")
    def validate_history_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "access history")
        for entry in self.entries:
            if (
                entry.memory_id != self.memory_id
                or entry.owner_id != self.owner_id
                or entry.access_scope != self.access_scope
            ):
                raise ValueError("access history contains an entry outside its exact scope")
        return self


class MemoryExportRequest(MemoryContract):
    operation_id: UUID
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    include_deleted: bool = False

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "export")
        return self


def calculate_memory_export_bundle_sha256(
    *,
    export_id: UUID,
    created_at: datetime,
    correlation_id: UUID,
    owner_id: str,
    access_scope: MemoryAccessScope,
    records: tuple[DurableMemory, ...],
    schema_version: str = MEMORY_SCHEMA_VERSION,
) -> str:
    """Hash the canonical portable representation, excluding the digest itself."""

    payload = {
        "access_scope": access_scope.model_dump(mode="json"),
        "correlation_id": str(correlation_id),
        "created_at": created_at.isoformat(),
        "export_id": str(export_id),
        "owner_id": owner_id,
        "records": [record.model_dump(mode="json") for record in records],
        "schema_version": schema_version,
    }
    encoded = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return sha256(encoded, usedforsecurity=True).hexdigest()


class MemoryExportBundle(MemoryContract):
    schema_version: Literal["1.0"] = MEMORY_SCHEMA_VERSION
    export_id: UUID
    created_at: datetime
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    records: tuple[DurableMemory, ...]
    bundle_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]

    @field_validator("created_at")
    @classmethod
    def validate_created_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "created_at")

    @field_validator("bundle_sha256")
    @classmethod
    def validate_bundle_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @model_validator(mode="after")
    def validate_bundle(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "export bundle")
        identities: set[tuple[UUID, int]] = set()
        for record in self.records:
            _validate_record_scope(
                record,
                self.owner_id,
                self.access_scope,
                "export record",
            )
            identity = (record.memory_id, record.version)
            if identity in identities:
                raise ValueError("export bundle contains a duplicate memory version")
            identities.add(identity)
        expected = calculate_memory_export_bundle_sha256(
            schema_version=self.schema_version,
            export_id=self.export_id,
            created_at=self.created_at,
            correlation_id=self.correlation_id,
            owner_id=self.owner_id,
            access_scope=self.access_scope,
            records=self.records,
        )
        if self.bundle_sha256 != expected:
            raise ValueError("bundle_sha256 does not match the canonical export bundle")
        return self

    def validate_for_request(self, request: MemoryExportRequest) -> Self:
        if (
            self.correlation_id != request.correlation_id
            or self.owner_id != request.owner_id
            or self.access_scope != request.access_scope
        ):
            raise ValueError("export bundle is not bound to the exact request scope")
        if not request.include_deleted and any(
            record.deletion_state is not MemoryDeletionState.ACTIVE for record in self.records
        ):
            raise ValueError("export bundle contains deleted memory not requested")
        return self


class MemoryImportRequest(MemoryContract):
    """Caller metadata; path trust comes only from ``MemoryImportValidator``."""

    operation_id: UUID
    correlation_id: UUID
    owner_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    access_scope: MemoryAccessScope
    requested_by: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requested_path: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    content_type: Literal["application/json"]
    declared_file_size_bytes: Annotated[int, Field(ge=1, le=MAX_IMPORT_BYTES)]
    declared_content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    requested_at: datetime

    @field_validator("requested_path")
    @classmethod
    def validate_requested_path(cls, value: str) -> str:
        if not value.strip() or "\x00" in value:
            raise ValueError("requested_path must be visible and contain no NUL")
        return value

    @field_validator("declared_content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("requested_at")
    @classmethod
    def validate_requested_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "requested_at")

    @model_validator(mode="after")
    def validate_owner_scope(self) -> Self:
        _validate_scope_owner(self.owner_id, self.access_scope, "import")
        return self


class ValidatedMemoryImport(MemoryContract):
    """Trusted, single-read import payload produced by a filesystem validator."""

    request: MemoryImportRequest
    trusted_import_root: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    canonical_path: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    file_size_bytes: Annotated[int, Field(ge=1, le=MAX_IMPORT_BYTES)]
    content_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    content: Annotated[
        bytes,
        Field(
            min_length=1,
            max_length=MAX_IMPORT_BYTES,
            repr=False,
            exclude=True,
        ),
    ]
    validated_at: datetime

    @field_validator("content_sha256")
    @classmethod
    def validate_content_digest(cls, value: str) -> str:
        return _validate_digest(value)

    @field_validator("validated_at")
    @classmethod
    def validate_validated_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "validated_at")

    @model_validator(mode="after")
    def validate_actual_payload(self) -> Self:
        if self.file_size_bytes != len(self.content):
            raise ValueError("validated file size does not match content")
        actual_digest = sha256(self.content, usedforsecurity=True).hexdigest()
        if self.content_sha256 != actual_digest:
            raise ValueError("validated content digest does not match content")
        if self.file_size_bytes != self.request.declared_file_size_bytes:
            raise ValueError("actual file size does not match caller metadata")
        if self.content_sha256 != self.request.declared_content_sha256:
            raise ValueError("actual content digest does not match caller metadata")
        try:
            common = os.path.commonpath((self.trusted_import_root, self.canonical_path))
        except ValueError as error:
            raise ValueError("canonical path is outside the trusted import root") from error
        if os.path.normcase(common) != os.path.normcase(
            self.trusted_import_root
        ) or os.path.normcase(self.canonical_path) == os.path.normcase(self.trusted_import_root):
            raise ValueError("canonical path is outside the trusted import root")
        return self


class QuarantinedMemoryImport(MemoryContract):
    import_id: UUID
    validation: ValidatedMemoryImport
    state: Literal[QuarantineState.QUARANTINED] = QuarantineState.QUARANTINED
    trust_level: Literal[MemoryTrustLevel.UNTRUSTED] = MemoryTrustLevel.UNTRUSTED
    candidates: tuple[MemoryCandidate, ...]
    imported_at: datetime

    @field_validator("imported_at")
    @classmethod
    def validate_imported_at(cls, value: datetime) -> datetime:
        return _require_aware(value, "imported_at")

    @model_validator(mode="after")
    def validate_quarantined_candidates(self) -> Self:
        request = self.validation.request
        for candidate in self.candidates:
            if (
                candidate.trust_level is not MemoryTrustLevel.UNTRUSTED
                or candidate.source.kind is not MemorySourceKind.IMPORT
                or candidate.memory_type is not MemoryType.UNTRUSTED_IMPORT
            ):
                raise ValueError("all quarantined candidates must be untrusted imports")
            if (
                candidate.owner_id != request.owner_id
                or candidate.access_scope != request.access_scope
            ):
                raise ValueError("quarantined candidate is outside the import scope")
        return self
