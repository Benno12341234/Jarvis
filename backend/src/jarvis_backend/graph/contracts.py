"""Frozen, versioned contracts for the local Project Context Graph."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Literal, Protocol, Self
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

GRAPH_SCHEMA_VERSION = 1
MAX_GRAPH_LABEL_LENGTH = 160
MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES = 1_000
MAX_GRAPH_HOPS = 6

GraphLabel = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_GRAPH_LABEL_LENGTH,
        strict=True,
    ),
]
GraphSummary = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=1_000, strict=True),
]
OpaqueCursor = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,512}$", strict=True),
]
Sha256Digest = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{64}$", strict=True),
]
Identifier = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$", strict=True),
]

_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")
_RAW_HTML = re.compile(r"<[^>]+>")
_SECRET_LIKE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(
        r"\b(?:api[_-]?key|password|passwd|secret|access[_-]?token|refresh[_-]?token)"
        r"\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
)


class GraphNodeKind(StrEnum):
    """Closed v1 node taxonomy covering JARVIS production relationships."""

    PROJECT = "project"
    REPOSITORY = "repository"
    BRANCH = "branch"
    WORKTREE = "worktree"
    DIRECTORY = "directory"
    FILE = "file"
    SYMBOL = "symbol"
    MODULE = "module"
    SERVICE = "service"
    AGENT = "agent"
    TOOL = "tool"
    MCP_SERVER = "mcp_server"
    CONNECTOR = "connector"
    SKILL = "skill"
    QUEST = "quest"
    DECISION = "decision"
    DOCUMENTATION = "documentation"
    MEMORY = "memory"
    TASK = "task"
    SECURITY_FINDING = "security_finding"
    VULNERABILITY = "vulnerability"
    DEPENDENCY = "dependency"
    DEVICE = "device"
    MODEL_PROVIDER = "model_provider"
    PERMISSION = "permission"
    APPROVAL = "approval"
    AUDIT_EVENT = "audit_event"


class GraphEdgeKind(StrEnum):
    """Closed directed relationship taxonomy."""

    CONTAINS = "contains"
    DECLARES = "declares"
    DEPENDS_ON = "depends_on"
    REFERENCES = "references"
    IMPLEMENTS = "implements"
    DOCUMENTS = "documents"
    TRACKS = "tracks"
    AFFECTS = "affects"
    MITIGATES = "mitigates"
    SUPERSEDES = "supersedes"
    RELATES_TO = "relates_to"
    HAS_WORKTREE = "has_worktree"
    IMPORTS = "imports"
    USES = "uses"
    REQUIRES_PERMISSION = "requires_permission"
    MODIFIES = "modifies"
    CREATED = "created"
    AUTHORIZES = "authorizes"
    EXECUTED = "executed"
    HANDLED = "handled"


class FactMode(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"


class GraphReviewState(StrEnum):
    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    CONFLICTING = "conflicting"


class FreshnessState(StrEnum):
    CURRENT = "current"
    STALE = "stale"
    TOMBSTONED = "tombstoned"


class GraphTrustClass(StrEnum):
    TRUSTED_LOCAL = "trusted_local"
    PRIMARY_VERIFIED = "primary_verified"
    REVIEWED = "reviewed"
    UNTRUSTED = "untrusted"


class GraphSensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class GraphSourceType(StrEnum):
    REGISTERED_PROJECT = "registered_project"
    SELECTED_FILE = "selected_file"
    LOCAL_DOCUMENT = "local_document"
    USER_ENTRY = "user_entry"
    SECURITY_SCANNER = "security_scanner"
    IMPORTED_REVISION = "imported_revision"


class GraphDirection(StrEnum):
    """Traversal direction requested by a reader."""

    OUTBOUND = "outbound"
    INBOUND = "inbound"
    BOTH = "both"


class GraphEdgeDirection(StrEnum):
    """Direction stored on an edge, independent from query traversal."""

    DIRECTED = "directed"
    BIDIRECTIONAL = "bidirectional"


class _FrozenGraphModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _validate_safe_display_text(value: str) -> str:
    if _CONTROL_CHARACTER.search(value):
        raise ValueError("display text contains a control character")
    if _RAW_HTML.search(value):
        raise ValueError("display text must not contain raw HTML")
    if any(pattern.search(value) for pattern in _SECRET_LIKE_PATTERNS):
        raise ValueError("display text resembles a secret and must be redacted")
    return value


class GraphProvenance(_FrozenGraphModel):
    """Evidence required for every graph fact."""

    schema_version: Literal[1]
    provenance_id: UUID
    project_id: UUID
    source_type: GraphSourceType
    source_reference: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
    ]
    source_content_sha256: Sha256Digest
    observed_at: AwareDatetime
    observed_revision: int = Field(ge=1)
    parser_id: Identifier
    parser_version: Identifier
    trust_class: GraphTrustClass
    sensitivity: GraphSensitivity
    confidence: int = Field(ge=0, le=10)
    fact_mode: FactMode
    inference_method: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ] = None
    review_state: GraphReviewState
    freshness_state: FreshnessState

    @field_validator("source_reference")
    @classmethod
    def validate_source_reference(cls, value: str) -> str:
        return _validate_safe_display_text(value)

    @model_validator(mode="after")
    def validate_inference_evidence(self) -> Self:
        if self.fact_mode is FactMode.INFERRED and self.inference_method is None:
            raise ValueError("inferred provenance requires inference_method")
        if self.fact_mode is FactMode.OBSERVED and self.inference_method is not None:
            raise ValueError("observed provenance must not claim an inference_method")
        return self


class GraphNode(_FrozenGraphModel):
    """One immutable graph-node revision."""

    schema_version: Literal[1]
    node_id: UUID
    project_id: UUID
    revision: int = Field(ge=1)
    kind: GraphNodeKind
    source_type: GraphSourceType
    label: GraphLabel
    summary: GraphSummary | None = None
    fact_mode: FactMode
    review_state: GraphReviewState
    freshness_state: FreshnessState
    trust_class: GraphTrustClass
    sensitivity: GraphSensitivity
    confidence: int = Field(ge=0, le=10)
    provenance: tuple[GraphProvenance, ...] = Field(min_length=1, max_length=32)
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @field_validator("label", "summary")
    @classmethod
    def validate_display_text(cls, value: str | None) -> str | None:
        return None if value is None else _validate_safe_display_text(value)

    @model_validator(mode="after")
    def validate_node_evidence(self) -> Self:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if any(item.project_id != self.project_id for item in self.provenance):
            raise ValueError("all provenance must be scoped to the node project")
        if not any(item.source_type is self.source_type for item in self.provenance):
            raise ValueError("node source_type requires matching provenance")
        if self.fact_mode is FactMode.INFERRED and not any(
            item.fact_mode is FactMode.INFERRED for item in self.provenance
        ):
            raise ValueError("an inferred node requires inferred provenance")
        return self

    @property
    def requires_review(self) -> bool:
        """Low-confidence and inferred data can never appear implicitly confirmed."""

        return (
            self.confidence <= 4
            or self.fact_mode is FactMode.INFERRED
            or self.review_state is not GraphReviewState.CONFIRMED
        )


class GraphEdge(_FrozenGraphModel):
    """One immutable directed edge revision."""

    schema_version: Literal[1]
    edge_id: UUID
    project_id: UUID
    revision: int = Field(ge=1)
    source_node_id: UUID
    target_node_id: UUID
    kind: GraphEdgeKind
    direction: GraphEdgeDirection
    label: GraphLabel | None = None
    fact_mode: FactMode
    review_state: GraphReviewState
    freshness_state: FreshnessState
    trust_class: GraphTrustClass
    sensitivity: GraphSensitivity
    confidence: int = Field(ge=0, le=10)
    provenance: tuple[GraphProvenance, ...] = Field(min_length=1, max_length=32)
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @field_validator("label")
    @classmethod
    def validate_label(cls, value: str | None) -> str | None:
        return None if value is None else _validate_safe_display_text(value)

    @model_validator(mode="after")
    def validate_edge_evidence(self) -> Self:
        if self.source_node_id == self.target_node_id:
            raise ValueError("self-referential graph edges are not supported in schema v1")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if any(item.project_id != self.project_id for item in self.provenance):
            raise ValueError("all provenance must be scoped to the edge project")
        if self.fact_mode is FactMode.INFERRED and not any(
            item.fact_mode is FactMode.INFERRED for item in self.provenance
        ):
            raise ValueError("an inferred edge requires inferred provenance")
        return self

    @property
    def requires_review(self) -> bool:
        return (
            self.confidence <= 4
            or self.fact_mode is FactMode.INFERRED
            or self.review_state is not GraphReviewState.CONFIRMED
        )


class GraphFilter(_FrozenGraphModel):
    """Bounded, non-authorizing filters accepted by the graph reader."""

    text: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ] = None
    node_kinds: tuple[GraphNodeKind, ...] = Field(default=(), max_length=16)
    edge_kinds: tuple[GraphEdgeKind, ...] = Field(default=(), max_length=32)
    source_types: tuple[GraphSourceType, ...] = Field(default=(), max_length=16)
    trust_classes: tuple[GraphTrustClass, ...] = Field(default=(), max_length=8)
    sensitivities: tuple[GraphSensitivity, ...] = Field(default=(), max_length=8)
    fact_modes: tuple[FactMode, ...] = Field(default=(), max_length=2)
    review_states: tuple[GraphReviewState, ...] = Field(default=(), max_length=4)
    freshness_states: tuple[FreshnessState, ...] = Field(default=(), max_length=3)
    minimum_confidence: int = Field(default=0, ge=0, le=10)

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str | None) -> str | None:
        return None if value is None else _validate_safe_display_text(value)


class GraphPageRequest(_FrozenGraphModel):
    cursor: OpaqueCursor | None = None
    page_size: int = Field(default=50, ge=1, le=100)


class GraphQuery(_FrozenGraphModel):
    """A server-bounded graph request scoped to exactly one project."""

    schema_version: Literal[1]
    project_id: UUID
    start_node_ids: tuple[UUID, ...] = Field(default=(), max_length=100)
    direction: GraphDirection = GraphDirection.BOTH
    maximum_hops: int = Field(default=3, ge=0, le=MAX_GRAPH_HOPS)
    maximum_nodes: int = Field(default=100, ge=1, le=MAX_GRAPH_NODES)
    maximum_edges: int = Field(default=200, ge=0, le=MAX_GRAPH_EDGES)
    timeout_ms: int = Field(default=2_000, ge=50, le=5_000)
    filters: GraphFilter = Field(default_factory=GraphFilter)
    page: GraphPageRequest = Field(default_factory=GraphPageRequest)

    @model_validator(mode="after")
    def reject_duplicate_start_nodes(self) -> Self:
        if len(set(self.start_node_ids)) != len(self.start_node_ids):
            raise ValueError("start_node_ids must be unique")
        return self


class GraphPage(_FrozenGraphModel):
    returned_nodes: int = Field(ge=0, le=MAX_GRAPH_NODES)
    returned_edges: int = Field(ge=0, le=MAX_GRAPH_EDGES)
    has_more: bool
    next_cursor: OpaqueCursor | None = None

    @model_validator(mode="after")
    def validate_cursor_state(self) -> Self:
        if self.has_more != (self.next_cursor is not None):
            raise ValueError("next_cursor must be present exactly when has_more is true")
        return self


class GraphQueryResult(_FrozenGraphModel):
    """A bounded graph projection, never an authorization decision."""

    schema_version: Literal[1]
    project_id: UUID
    revision: int = Field(ge=0)
    query_sha256: Sha256Digest
    nodes: tuple[GraphNode, ...] = Field(max_length=MAX_GRAPH_NODES)
    edges: tuple[GraphEdge, ...] = Field(max_length=MAX_GRAPH_EDGES)
    page: GraphPage
    truncated: bool
    generated_at: AwareDatetime

    @model_validator(mode="after")
    def validate_projection_scope(self) -> Self:
        from jarvis_backend.graph.validation import validate_edge_scope

        node_by_id = {node.node_id: node for node in self.nodes}
        if len(node_by_id) != len(self.nodes):
            raise ValueError("graph result contains duplicate node IDs")
        if len({edge.edge_id for edge in self.edges}) != len(self.edges):
            raise ValueError("graph result contains duplicate edge IDs")
        if any(node.project_id != self.project_id for node in self.nodes):
            raise ValueError("graph result contains a node from another project")
        for edge in self.edges:
            if edge.project_id != self.project_id:
                raise ValueError("graph result contains an edge from another project")
            source = node_by_id.get(edge.source_node_id)
            target = node_by_id.get(edge.target_node_id)
            if source is None or target is None:
                raise ValueError("graph result edges require both endpoint nodes")
            validate_edge_scope(edge, source, target)
        if self.page.returned_nodes != len(self.nodes):
            raise ValueError("returned_nodes does not match the projection")
        if self.page.returned_edges != len(self.edges):
            raise ValueError("returned_edges does not match the projection")
        return self


class GraphReader(Protocol):
    """Provider-independent read port for a policy-gated graph repository."""

    async def query(self, request: GraphQuery) -> GraphQueryResult:
        """Return one bounded, project-scoped projection."""
        ...
