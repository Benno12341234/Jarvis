"""Frozen contracts for normalized security findings and review evidence."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

SECURITY_FINDING_SCHEMA_VERSION = 1

Sha256Digest = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{64}$", strict=True),
]
ScannerIdentifier = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True),
]
VersionIdentifier = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$", strict=True),
]
RuleIdentifier = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$", strict=True),
]
RelativePath = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
]

_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")
_RAW_HTML = re.compile(r"<[^>]+>")
_ADVISORY_KEY = re.compile(
    r"^(?:cve:CVE-\d{4}-\d{4,}|ghsa:GHSA-[23456789cfghjmpqrvwx]{4}"
    r"-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
    r"|vendor:[a-z0-9._-]+:[A-Za-z0-9._-]+)$"
)


class FindingSeverity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingKind(StrEnum):
    VULNERABILITY = "vulnerability"
    SECRET_EXPOSURE = "secret_exposure"  # noqa: S105 - a finding category, not a secret
    MISCONFIGURATION = "misconfiguration"
    SUPPLY_CHAIN = "supply_chain"
    POLICY_GAP = "policy_gap"
    AGENT_ATTACK_PATTERN = "agent_attack_pattern"
    CODE_QUALITY = "code_quality"


class VerificationState(StrEnum):
    UNVERIFIED = "unverified"
    PRIMARY_VERIFIED = "primary_verified"
    CONFLICTING = "conflicting"
    RETRACTED = "retracted"
    REJECTED = "rejected"


class ApplicabilityState(StrEnum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    POSSIBLY_APPLICABLE = "possibly_applicable"
    PATTERN_RELEVANT = "pattern_relevant"
    UNKNOWN = "unknown"


class ExploitationState(StrEnum):
    UNKNOWN = "unknown"
    NOT_KNOWN = "not_known"
    PROOF_OF_CONCEPT = "proof_of_concept"
    KNOWN_EXPLOITED = "known_exploited"


class FindingStatus(StrEnum):
    OPEN = "open"
    PROPOSED = "proposed"
    ACCEPTED_RISK = "accepted_risk"
    REMEDIATED = "remediated"
    CLOSED = "closed"


class TrustBoundary(StrEnum):
    USER_INPUT = "user_input"
    MODEL_OUTPUT = "model_output"
    LOCAL_PROCESS = "local_process"
    LOOPBACK_API = "loopback_api"
    FILESYSTEM = "filesystem"
    DATABASE = "database"
    CLOUD_PROVIDER = "cloud_provider"
    SUPABASE_SYNC = "supabase_sync"
    PLUGIN = "plugin"
    CONNECTOR = "connector"
    CI_PIPELINE = "ci_pipeline"


class Ecosystem(StrEnum):
    PYPI = "pypi"
    NUGET = "nuget"
    NPM = "npm"
    GITHUB_ACTIONS = "github_actions"
    CONTAINER = "container"
    OPERATING_SYSTEM = "operating_system"
    SOURCE = "source"
    ARCHITECTURE = "architecture"
    UNKNOWN = "unknown"


class FalsePositiveState(StrEnum):
    NOT_REVIEWED = "not_reviewed"
    CONFIRMED_FINDING = "confirmed_finding"
    FALSE_POSITIVE = "false_positive"


class ApprovalState(StrEnum):
    NOT_REQUESTED = "not_requested"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class FixKind(StrEnum):
    CODE = "code"
    CONFIGURATION = "configuration"
    DEPENDENCY = "dependency"
    POLICY = "policy"
    DOCUMENTATION = "documentation"
    TEST = "test"
    NONE = "none"


class ReproductionKind(StrEnum):
    INERT_FIXTURE = "inert_fixture"
    SAFE_TEST = "safe_test"
    MANUAL_REVIEW = "manual_review"
    NOT_AVAILABLE = "not_available"


class ConflictState(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    REJECTED = "rejected"


class _FrozenFindingModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _validate_safe_text(value: str) -> str:
    if _CONTROL_CHARACTER.search(value):
        raise ValueError("text contains a control character")
    if _RAW_HTML.search(value):
        raise ValueError("raw HTML is not accepted")
    return value


def validate_relative_repository_path(value: str) -> str:
    """Reject absolute, URI, traversal, and platform-ambiguous SARIF paths."""

    if _CONTROL_CHARACTER.search(value):
        raise ValueError("path contains a control character")
    if "\\" in value:
        raise ValueError("repository paths must use forward slashes")
    split = urlsplit(value)
    if split.scheme or split.netloc or split.query or split.fragment:
        raise ValueError("repository path must not be a URI")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise ValueError("repository path must be relative")
    segments = value.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise ValueError("repository path contains an unsafe segment")
    return "/".join(segments)


def validate_https_uri(value: str) -> str:
    if _CONTROL_CHARACTER.search(value):
        raise ValueError("URI contains a control character")
    split = urlsplit(value)
    if split.scheme != "https" or not split.hostname or split.username or split.password:
        raise ValueError("evidence URI must be an authenticated HTTPS origin")
    if split.fragment:
        raise ValueError("evidence URI fragments are not canonical evidence")
    return value


class SourceScanner(_FrozenFindingModel):
    scanner_id: ScannerIdentifier
    scanner_version: VersionIdentifier
    rule_id: RuleIdentifier
    invocation_sha256: Sha256Digest


class ComponentIdentity(_FrozenFindingModel):
    component_id: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ]
    display_name: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=160, strict=True),
    ]
    ecosystem: Ecosystem
    installed_version: VersionIdentifier | None = None
    affected_version_expression: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ] = None
    fixed_version: VersionIdentifier | None = None
    repository_path: RelativePath | None = None
    sbom_evidence_sha256: Sha256Digest | None = None

    @field_validator("component_id", "display_name", "affected_version_expression")
    @classmethod
    def validate_text(cls, value: str | None) -> str | None:
        return None if value is None else _validate_safe_text(value)

    @field_validator("repository_path")
    @classmethod
    def validate_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_relative_repository_path(value)


class EvidenceReference(_FrozenFindingModel):
    evidence_id: UUID
    source_snapshot_id: UUID | None = None
    evidence_uri: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=2_048, strict=True),
    ]
    immutable_revision: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ] = None
    content_sha256: Sha256Digest
    retrieved_at: AwareDatetime
    primary_source: bool
    sanitized_excerpt: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=1_000, strict=True),
    ] = None

    @field_validator("evidence_uri")
    @classmethod
    def validate_uri(cls, value: str) -> str:
        return validate_https_uri(value)

    @field_validator("sanitized_excerpt")
    @classmethod
    def validate_excerpt(cls, value: str | None) -> str | None:
        return None if value is None else _validate_safe_text(value)


class OriginalSeverity(_FrozenFindingModel):
    system: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=64, strict=True),
    ]
    value: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=64, strict=True),
    ]
    source: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ]


class ReproductionReference(_FrozenFindingModel):
    kind: ReproductionKind
    summary: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=1_000, strict=True),
    ]
    fixture_path: RelativePath | None = None
    fixture_sha256: Sha256Digest | None = None
    executable: Literal[False] = False

    @field_validator("summary")
    @classmethod
    def validate_summary(cls, value: str) -> str:
        return _validate_safe_text(value)

    @field_validator("fixture_path")
    @classmethod
    def validate_fixture_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_relative_repository_path(value)

    @model_validator(mode="after")
    def validate_fixture_pair(self) -> Self:
        if (self.fixture_path is None) != (self.fixture_sha256 is None):
            raise ValueError("fixture path and digest must be provided together")
        return self


class FixRecommendation(_FrozenFindingModel):
    kind: FixKind
    summary: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=2_000, strict=True),
    ]
    target_paths: tuple[RelativePath, ...] = Field(default=(), max_length=32)
    proposed_diff_sha256: Sha256Digest | None = None
    auto_apply: Literal[False] = False
    approval_required: Literal[True] = True

    @field_validator("summary")
    @classmethod
    def validate_summary(cls, value: str) -> str:
        return _validate_safe_text(value)

    @field_validator("target_paths")
    @classmethod
    def validate_target_paths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(validate_relative_repository_path(value) for value in values)
        if len(set(normalized)) != len(normalized):
            raise ValueError("fix target paths must be unique")
        return normalized


class FalsePositiveReview(_FrozenFindingModel):
    state: FalsePositiveState
    rationale: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=1_000, strict=True),
    ] = None
    reviewer_reference: Annotated[
        str | None,
        StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,128}$", strict=True),
    ] = None
    reviewed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_review_evidence(self) -> Self:
        reviewed = self.state is not FalsePositiveState.NOT_REVIEWED
        if reviewed and (
            self.rationale is None or self.reviewer_reference is None or self.reviewed_at is None
        ):
            raise ValueError("a completed false-positive review requires review evidence")
        if not reviewed and any(
            value is not None
            for value in (self.rationale, self.reviewer_reference, self.reviewed_at)
        ):
            raise ValueError("unreviewed false-positive state must not contain review evidence")
        return self


class FindingApproval(_FrozenFindingModel):
    state: ApprovalState
    approval_id: UUID | None = None
    reviewer_reference: Annotated[
        str | None,
        StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,128}$", strict=True),
    ] = None
    decision_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_decision_evidence(self) -> Self:
        decided = self.state in {
            ApprovalState.APPROVED,
            ApprovalState.REJECTED,
            ApprovalState.EXPIRED,
        }
        if decided and (
            self.approval_id is None or self.reviewer_reference is None or self.decision_at is None
        ):
            raise ValueError("an approval decision requires attributable evidence")
        if (
            self.expires_at is not None
            and self.decision_at is not None
            and self.expires_at <= self.decision_at
        ):
            raise ValueError("approval expiry must be later than its decision")
        return self


class ConflictValue(_FrozenFindingModel):
    source: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ]
    value_sha256: Sha256Digest
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=16)


class ConflictRecord(_FrozenFindingModel):
    schema_version: Literal[1]
    conflict_id: UUID
    finding_id: UUID
    field_name: Annotated[
        str,
        StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", strict=True),
    ]
    values: tuple[ConflictValue, ...] = Field(min_length=2, max_length=16)
    state: ConflictState
    detected_at: AwareDatetime
    reviewer_reference: Annotated[
        str | None,
        StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,128}$", strict=True),
    ] = None
    resolved_at: AwareDatetime | None = None
    resolution_sha256: Sha256Digest | None = None

    @model_validator(mode="after")
    def validate_conflict_resolution(self) -> Self:
        if len({value.value_sha256 for value in self.values}) < 2:
            raise ValueError("a conflict requires at least two distinct values")
        resolved = self.state is not ConflictState.OPEN
        if resolved and (
            self.reviewer_reference is None
            or self.resolved_at is None
            or self.resolution_sha256 is None
        ):
            raise ValueError("resolved conflicts require reviewer and resolution evidence")
        if not resolved and any(
            value is not None
            for value in (
                self.reviewer_reference,
                self.resolved_at,
                self.resolution_sha256,
            )
        ):
            raise ValueError("open conflicts must not contain resolution evidence")
        return self


class SecurityFinding(_FrozenFindingModel):
    """Unified local finding; it is evidence and never an execution grant."""

    schema_version: Literal[1]
    finding_id: UUID
    fingerprint_algorithm: Literal["jarvis-security-finding-v1"]
    normalized_fingerprint: Sha256Digest
    canonical_advisory_key: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ] = None
    alias_keys: tuple[
        Annotated[
            str,
            StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
        ],
        ...,
    ] = Field(default=(), max_length=64)
    source_scanner: SourceScanner
    title: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=200, strict=True),
    ]
    kind: FindingKind
    weakness_ids: tuple[
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9._:-]{0,63}$")],
        ...,
    ] = Field(default=(), max_length=32)
    sanitized_summary: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=4_000, strict=True),
    ]
    component: ComponentIdentity
    severity: FindingSeverity
    original_severity: OriginalSeverity
    confidence: int = Field(ge=0, le=10)
    evidence: tuple[EvidenceReference, ...] = Field(min_length=1, max_length=64)
    reproduction: tuple[ReproductionReference, ...] = Field(min_length=1, max_length=16)
    trust_boundaries: tuple[TrustBoundary, ...] = Field(min_length=1, max_length=16)
    verification_state: VerificationState
    applicability_state: ApplicabilityState
    exploitation_state: ExploitationState
    fix: FixRecommendation
    false_positive: FalsePositiveReview
    approval: FindingApproval
    status: FindingStatus
    conflicts: tuple[ConflictRecord, ...] = Field(default=(), max_length=32)
    published_at: AwareDatetime | None = None
    modified_at: AwareDatetime | None = None
    first_seen_at: AwareDatetime
    last_checked_at: AwareDatetime
    expires_at: AwareDatetime | None = None
    suppressed: bool = False

    @field_validator("canonical_advisory_key")
    @classmethod
    def validate_advisory_key(cls, value: str | None) -> str | None:
        if value is not None and not _ADVISORY_KEY.fullmatch(value):
            raise ValueError("canonical advisory key is not a supported namespaced identifier")
        return value

    @field_validator("alias_keys")
    @classmethod
    def validate_aliases(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("advisory aliases must be unique")
        if any(not _ADVISORY_KEY.fullmatch(value) for value in values):
            raise ValueError("all aliases must be supported namespaced identifiers")
        return values

    @field_validator("title", "sanitized_summary")
    @classmethod
    def validate_display_text(cls, value: str) -> str:
        return _validate_safe_text(value)

    @model_validator(mode="after")
    def validate_finding_evidence(self) -> Self:
        if self.last_checked_at < self.first_seen_at:
            raise ValueError("last_checked_at must not precede first_seen_at")
        if (
            self.modified_at is not None
            and self.published_at is not None
            and self.modified_at < self.published_at
        ):
            raise ValueError("modified_at must not precede published_at")
        if any(conflict.finding_id != self.finding_id for conflict in self.conflicts):
            raise ValueError("all conflicts must belong to this finding")
        if self.verification_state is VerificationState.PRIMARY_VERIFIED and not any(
            evidence.primary_source for evidence in self.evidence
        ):
            raise ValueError("primary verification requires primary-source evidence")
        if self.verification_state is VerificationState.CONFLICTING and not self.conflicts:
            raise ValueError("conflicting findings require an explicit conflict record")
        if self.applicability_state is ApplicabilityState.APPLICABLE and (
            self.verification_state
            in {
                VerificationState.UNVERIFIED,
                VerificationState.CONFLICTING,
                VerificationState.RETRACTED,
                VerificationState.REJECTED,
            }
        ):
            raise ValueError("unverified or conflicting evidence cannot become applicable")
        return self
