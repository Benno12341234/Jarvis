"""Strict Project Context Graph contracts.

The graph package intentionally contains no persistence or execution logic.
Graph data is untrusted context and cannot grant permissions or approvals.
"""

from jarvis_backend.graph.contracts import (
    GRAPH_SCHEMA_VERSION,
    FactMode,
    FreshnessState,
    GraphDirection,
    GraphEdge,
    GraphEdgeDirection,
    GraphEdgeKind,
    GraphFilter,
    GraphNode,
    GraphNodeKind,
    GraphPage,
    GraphPageRequest,
    GraphProvenance,
    GraphQuery,
    GraphQueryResult,
    GraphReader,
    GraphReviewState,
    GraphSensitivity,
    GraphSourceType,
    GraphTrustClass,
)
from jarvis_backend.graph.validation import (
    GraphScopeViolationError,
    validate_edge_scope,
)

__all__ = [
    "GRAPH_SCHEMA_VERSION",
    "FactMode",
    "FreshnessState",
    "GraphDirection",
    "GraphEdge",
    "GraphEdgeDirection",
    "GraphEdgeKind",
    "GraphFilter",
    "GraphNode",
    "GraphNodeKind",
    "GraphPage",
    "GraphPageRequest",
    "GraphProvenance",
    "GraphQuery",
    "GraphQueryResult",
    "GraphReader",
    "GraphReviewState",
    "GraphScopeViolationError",
    "GraphSensitivity",
    "GraphSourceType",
    "GraphTrustClass",
    "validate_edge_scope",
]
