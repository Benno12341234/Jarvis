"""Unit tests for LocalGraphService."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from jarvis_backend.graph.contracts import (
    FactMode,
    FreshnessState,
    GraphEdge,
    GraphEdgeDirection,
    GraphEdgeKind,
    GraphNode,
    GraphNodeKind,
    GraphProvenance,
    GraphQuery,
    GraphReviewState,
    GraphSensitivity,
    GraphSourceType,
    GraphTrustClass,
)
from jarvis_backend.graph.service import LocalGraphService
from jarvis_backend.persistence.sqlite import LocalDatabase

NOW = datetime(2026, 7, 29, 12, 0, tzinfo=UTC)
SHA256 = "a" * 64


def _provenance(project_id: UUID) -> GraphProvenance:
    return GraphProvenance(
        schema_version=1,
        provenance_id=uuid4(),
        project_id=project_id,
        source_type=GraphSourceType.SELECTED_FILE,
        source_reference="src/service.py",
        source_content_sha256=SHA256,
        observed_at=NOW,
        observed_revision=1,
        parser_id="python-symbol-parser",
        parser_version="1.0.0",
        trust_class=GraphTrustClass.TRUSTED_LOCAL,
        sensitivity=GraphSensitivity.INTERNAL,
        confidence=9,
        fact_mode=FactMode.OBSERVED,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
    )


def _node(project_id: UUID, kind: GraphNodeKind, label: str) -> GraphNode:
    prov = _provenance(project_id)
    return GraphNode(
        schema_version=1,
        node_id=uuid4(),
        project_id=project_id,
        revision=1,
        kind=kind,
        source_type=GraphSourceType.SELECTED_FILE,
        label=label,
        summary=f"Summary for {label}",
        fact_mode=FactMode.OBSERVED,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
        trust_class=GraphTrustClass.TRUSTED_LOCAL,
        sensitivity=GraphSensitivity.INTERNAL,
        confidence=9,
        provenance=(prov,),
        created_at=NOW,
        updated_at=NOW,
    )


@pytest.fixture
def graph_service(tmp_path: Path) -> LocalGraphService:
    db = LocalDatabase(root=(tmp_path / "data").resolve())
    return LocalGraphService(db)


@pytest.mark.anyio
async def test_graph_service_node_and_edge_lifecycle(graph_service: LocalGraphService) -> None:
    project_id = uuid4()
    n1 = _node(project_id, GraphNodeKind.PROJECT, "Jarvis Project")
    n2 = _node(project_id, GraphNodeKind.SERVICE, "Backend API")

    graph_service.upsert_node(n1)
    graph_service.upsert_node(n2)

    prov = _provenance(project_id)
    edge = GraphEdge(
        schema_version=1,
        edge_id=uuid4(),
        project_id=project_id,
        revision=1,
        source_node_id=n1.node_id,
        target_node_id=n2.node_id,
        kind=GraphEdgeKind.CONTAINS,
        direction=GraphEdgeDirection.DIRECTED,
        label="contains_service",
        fact_mode=FactMode.OBSERVED,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
        trust_class=GraphTrustClass.TRUSTED_LOCAL,
        sensitivity=GraphSensitivity.INTERNAL,
        confidence=9,
        provenance=(prov,),
        created_at=NOW,
        updated_at=NOW,
    )

    graph_service.upsert_edge(edge, n1, n2)

    query = GraphQuery(schema_version=1, project_id=project_id)
    res = await graph_service.query(query)

    assert len(res.nodes) == 2
    assert len(res.edges) == 1
    assert res.edges[0].edge_id == edge.edge_id
