"""Cross-record graph invariant helpers."""

from __future__ import annotations

from jarvis_backend.graph.contracts import GraphEdge, GraphNode


class GraphScopeViolationError(ValueError):
    """Raised when an edge attempts to cross a project or endpoint boundary."""


def validate_edge_scope(
    edge: GraphEdge,
    source_node: GraphNode,
    target_node: GraphNode,
) -> None:
    """Validate edge endpoints without consulting storage or authorization state."""

    if source_node.node_id != edge.source_node_id:
        raise GraphScopeViolationError("source node does not match edge source")
    if target_node.node_id != edge.target_node_id:
        raise GraphScopeViolationError("target node does not match edge target")
    if source_node.project_id != target_node.project_id:
        raise GraphScopeViolationError("edge endpoints must belong to the same project")
    if edge.project_id != source_node.project_id:
        raise GraphScopeViolationError("edge and endpoint project scopes must match")
