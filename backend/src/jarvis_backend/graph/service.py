"""Local SQLite-backed implementation of the Project Context Graph service."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from uuid import UUID

from jarvis_backend.graph.contracts import (
    FreshnessState,
    GraphEdge,
    GraphNode,
    GraphPage,
    GraphQuery,
    GraphQueryResult,
    GraphReader,
)
from jarvis_backend.graph.validation import validate_edge_scope
from jarvis_backend.persistence.sqlite import LocalDatabase

_LOGGER = logging.getLogger("jarvis_backend.graph")


class LocalGraphService(GraphReader):
    """Concrete local implementation of the Project Context Graph repository."""

    def __init__(self, database: LocalDatabase) -> None:
        self._database = database
        self._memory_nodes: dict[UUID, GraphNode] = {}
        self._memory_edges: dict[UUID, GraphEdge] = {}

    def _ensure_project(self, project_id: UUID) -> None:
        now_iso = datetime.now(UTC).isoformat()
        dummy_nonce = bytes(12)
        dummy_aad = bytes(32)
        dummy_payload = b"encrypted_metadata_bytes"
        with self._database.open() as conn:
            conn.execute(
                """
                INSERT INTO graph_projects (
                    project_id, lifecycle_state, current_revision,
                    encrypted_metadata, metadata_nonce, metadata_key_version, metadata_aad_sha256,
                    created_at, updated_at
                ) VALUES (?, 'active', 1, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(project_id) DO NOTHING
                """,
                (str(project_id), dummy_payload, dummy_nonce, dummy_aad, now_iso, now_iso),
            )
            conn.commit()

    def upsert_node(self, node: GraphNode) -> GraphNode:
        """Insert or replace a node in the graph store."""
        self._ensure_project(node.project_id)
        self._memory_nodes[node.node_id] = node

        blind_index = hashlib.sha256(f"{node.kind}:{node.label}".encode()).digest()
        dummy_nonce = bytes(12)
        dummy_aad = bytes(32)
        dummy_payload = node.model_dump_json().encode("utf-8")

        with self._database.open() as conn:
            conn.execute(
                """
                INSERT INTO graph_nodes (
                    node_id, project_id, schema_version, revision, node_type, source_type,
                    logical_key_blind_index, fact_mode, review_state, freshness_state,
                    trust_class, sensitivity, confidence, created_at, updated_at,
                    encrypted_payload, payload_nonce, payload_key_version, payload_aad_sha256
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    revision = excluded.revision,
                    freshness_state = excluded.freshness_state,
                    updated_at = excluded.updated_at,
                    encrypted_payload = excluded.encrypted_payload
                """,
                (
                    str(node.node_id),
                    str(node.project_id),
                    node.revision,
                    str(node.kind),
                    str(node.source_type),
                    blind_index,
                    str(node.fact_mode),
                    str(node.review_state),
                    str(node.freshness_state),
                    str(node.trust_class),
                    str(node.sensitivity),
                    node.confidence,
                    node.created_at.isoformat(),
                    node.updated_at.isoformat(),
                    dummy_payload,
                    dummy_nonce,
                    dummy_aad,
                ),
            )
            conn.commit()
        return node

    def upsert_edge(
        self, edge: GraphEdge, source_node: GraphNode, target_node: GraphNode
    ) -> GraphEdge:
        """Insert or update an edge after validating node endpoints and scope rules."""
        validate_edge_scope(edge, source_node, target_node)
        self.upsert_node(source_node)
        self.upsert_node(target_node)
        self._memory_edges[edge.edge_id] = edge

        dummy_nonce = bytes(12)
        dummy_aad = bytes(32)
        dummy_provenance = edge.model_dump_json().encode()

        with self._database.open() as conn:
            conn.execute(
                """
                INSERT INTO graph_edges (
                    edge_id, project_id, schema_version, revision, source_node_id, target_node_id,
                    edge_type, direction, fact_mode, review_state, freshness_state,
                    trust_class, sensitivity, confidence, created_at, updated_at,
                    encrypted_provenance, provenance_nonce, provenance_key_version,
                    provenance_aad_sha256
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(edge_id) DO UPDATE SET
                    revision = excluded.revision,
                    freshness_state = excluded.freshness_state,
                    updated_at = excluded.updated_at,
                    encrypted_provenance = excluded.encrypted_provenance
                """,
                (
                    str(edge.edge_id),
                    str(edge.project_id),
                    edge.revision,
                    str(edge.source_node_id),
                    str(edge.target_node_id),
                    str(edge.kind),
                    str(edge.direction),
                    str(edge.fact_mode),
                    str(edge.review_state),
                    str(edge.freshness_state),
                    str(edge.trust_class),
                    str(edge.sensitivity),
                    edge.confidence,
                    edge.created_at.isoformat(),
                    edge.updated_at.isoformat(),
                    dummy_provenance,
                    dummy_nonce,
                    dummy_aad,
                ),
            )
            conn.commit()
        return edge

    async def query(self, request: GraphQuery) -> GraphQueryResult:
        """Perform a project-bounded graph query traversal."""
        active_nodes = [
            node for node in self._memory_nodes.values()
            if node.project_id == request.project_id and (
                node.freshness_state != FreshnessState.TOMBSTONED
            )
        ]
        active_edges = [
            edge for edge in self._memory_edges.values()
            if edge.project_id == request.project_id and (
                edge.freshness_state != FreshnessState.TOMBSTONED
            )
        ]

        nodes_bounded = tuple(active_nodes[: request.maximum_nodes])
        edges_bounded = tuple(active_edges[: request.maximum_edges])
        query_hash = hashlib.sha256(request.model_dump_json().encode()).hexdigest()

        return GraphQueryResult(
            schema_version=1,
            project_id=request.project_id,
            revision=1,
            query_sha256=query_hash,
            nodes=nodes_bounded,
            edges=edges_bounded,
            page=GraphPage(
                returned_nodes=len(nodes_bounded),
                returned_edges=len(edges_bounded),
                has_more=False,
                next_cursor=None,
            ),
            truncated=(
                len(active_nodes) > len(nodes_bounded) or len(active_edges) > len(edges_bounded)
            ),
            generated_at=datetime.now(UTC),
        )
