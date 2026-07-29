"""Frozen contract and isolation tests for the Project Context Graph."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from jarvis_backend.graph import (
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
    GraphScopeViolationError,
    GraphSensitivity,
    GraphSourceType,
    GraphTrustClass,
    validate_edge_scope,
)

NOW = datetime(2026, 7, 29, 12, 0, tzinfo=UTC)
SHA256 = "a" * 64


def _provenance(
    project_id: UUID,
    *,
    fact_mode: FactMode = FactMode.OBSERVED,
    confidence: int = 9,
) -> GraphProvenance:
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
        confidence=confidence,
        fact_mode=fact_mode,
        inference_method="static-call-analysis-v1" if fact_mode is FactMode.INFERRED else None,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
    )


def _node(
    project_id: UUID,
    *,
    node_id: UUID | None = None,
    fact_mode: FactMode = FactMode.OBSERVED,
    confidence: int = 9,
) -> GraphNode:
    return GraphNode(
        schema_version=1,
        node_id=node_id or uuid4(),
        project_id=project_id,
        revision=1,
        kind=GraphNodeKind.FILE,
        source_type=GraphSourceType.SELECTED_FILE,
        label="src/service.py",
        summary="A selected local source file.",
        fact_mode=fact_mode,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
        trust_class=GraphTrustClass.TRUSTED_LOCAL,
        sensitivity=GraphSensitivity.INTERNAL,
        confidence=confidence,
        provenance=(_provenance(project_id, fact_mode=fact_mode, confidence=confidence),),
        created_at=NOW,
        updated_at=NOW,
    )


def _edge(
    project_id: UUID,
    source_id: UUID,
    target_id: UUID,
    *,
    fact_mode: FactMode = FactMode.OBSERVED,
) -> GraphEdge:
    return GraphEdge(
        schema_version=1,
        edge_id=uuid4(),
        project_id=project_id,
        revision=1,
        source_node_id=source_id,
        target_node_id=target_id,
        kind=GraphEdgeKind.DEPENDS_ON,
        direction=GraphEdgeDirection.DIRECTED,
        label="depends on",
        fact_mode=fact_mode,
        review_state=GraphReviewState.UNREVIEWED,
        freshness_state=FreshnessState.CURRENT,
        trust_class=GraphTrustClass.TRUSTED_LOCAL,
        sensitivity=GraphSensitivity.INTERNAL,
        confidence=8,
        provenance=(_provenance(project_id, fact_mode=fact_mode),),
        created_at=NOW,
        updated_at=NOW,
    )


def test_graph_contracts_reject_unknown_fields_and_versions() -> None:
    project_id = uuid4()
    document = _node(project_id).model_dump()
    document["unexpected"] = "not allowed"

    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)

    document.pop("unexpected")
    document["schema_version"] = 2
    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)

    document.pop("schema_version")
    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)


@pytest.mark.parametrize(
    "label",
    [
        "api_key=AIza" + ("A" * 35),
        "Bearer abcdefghijklmnopqrstuvwxyz",
        "-----BEGIN PRIVATE KEY-----",
        "<script>alert(1)</script>",
        "unsafe\x00label",
        "x" * 161,
    ],
)
def test_graph_labels_reject_secret_like_or_unsafe_content(label: str) -> None:
    document = _node(uuid4()).model_dump()
    document["label"] = label

    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)


def test_every_graph_fact_requires_project_scoped_provenance() -> None:
    project_id = uuid4()
    document = _node(project_id).model_dump()
    document["provenance"] = ()
    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)

    document = _node(project_id).model_dump()
    foreign = _provenance(uuid4()).model_dump()
    document["provenance"] = (foreign,)
    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)

    document = _node(project_id).model_dump()
    document["source_type"] = GraphSourceType.USER_ENTRY
    with pytest.raises(ValidationError, match="matching provenance"):
        GraphNode.model_validate(document)


def test_inferred_fact_requires_explicit_inference_provenance() -> None:
    project_id = uuid4()
    document = _node(project_id).model_dump()
    document["fact_mode"] = FactMode.INFERRED

    with pytest.raises(ValidationError):
        GraphNode.model_validate(document)

    inferred = _node(project_id, fact_mode=FactMode.INFERRED)
    assert inferred.fact_mode is FactMode.INFERRED
    assert inferred.requires_review is True


def test_low_confidence_data_remains_visible_but_requires_review() -> None:
    node = _node(uuid4(), confidence=2)

    assert node.confidence == 2
    assert node.requires_review is True
    assert node.review_state is GraphReviewState.UNREVIEWED
    assert node.freshness_state is FreshnessState.CURRENT
    assert node.trust_class is GraphTrustClass.TRUSTED_LOCAL
    assert node.sensitivity is GraphSensitivity.INTERNAL


def test_stale_observed_data_remains_explicit_and_reviewable() -> None:
    document = _node(uuid4()).model_dump()
    document["freshness_state"] = FreshnessState.STALE

    node = GraphNode.model_validate(document)

    assert node.fact_mode is FactMode.OBSERVED
    assert node.freshness_state is FreshnessState.STALE
    assert node.review_state is GraphReviewState.UNREVIEWED


def test_cross_project_edge_validator_fails_closed() -> None:
    project_a = uuid4()
    source = _node(project_a)
    target = _node(uuid4())
    edge = _edge(project_a, source.node_id, target.node_id)

    with pytest.raises(GraphScopeViolationError):
        validate_edge_scope(edge, source, target)


def test_edge_validator_checks_endpoint_identity() -> None:
    project_id = uuid4()
    source = _node(project_id)
    target = _node(project_id)
    edge = _edge(project_id, uuid4(), target.node_id)

    with pytest.raises(GraphScopeViolationError):
        validate_edge_scope(edge, source, target)


def test_graph_query_has_server_hard_caps() -> None:
    with pytest.raises(ValidationError):
        GraphQuery(schema_version=1, project_id=uuid4(), maximum_hops=7)
    with pytest.raises(ValidationError):
        GraphQuery(schema_version=1, project_id=uuid4(), maximum_nodes=501)
    with pytest.raises(ValidationError):
        GraphQuery(schema_version=1, project_id=uuid4(), maximum_edges=1_001)
    with pytest.raises(ValidationError):
        GraphQuery(schema_version=1, project_id=uuid4(), timeout_ms=5_001)


def test_graph_data_contracts_contain_no_authorization_fields() -> None:
    forbidden = {
        "actor",
        "approval",
        "capability",
        "execution_grant",
        "permission",
        "policy_decision",
        "role",
        "user_id",
    }

    for contract in (GraphNode, GraphEdge, GraphProvenance, GraphQuery):
        assert forbidden.isdisjoint(contract.model_fields)


def test_graph_schema_covers_required_project_relationship_classes() -> None:
    assert {
        GraphNodeKind.AGENT,
        GraphNodeKind.TOOL,
        GraphNodeKind.MCP_SERVER,
        GraphNodeKind.CONNECTOR,
        GraphNodeKind.SKILL,
        GraphNodeKind.QUEST,
        GraphNodeKind.MEMORY,
        GraphNodeKind.APPROVAL,
        GraphNodeKind.AUDIT_EVENT,
    }.issubset(set(GraphNodeKind))
    assert GraphEdgeKind.REQUIRES_PERMISSION in GraphEdgeKind
    assert GraphEdgeKind.AUTHORIZES in GraphEdgeKind
    assert GraphEdgeKind.EXECUTED in GraphEdgeKind
    assert GraphEdgeDirection.DIRECTED.value == "directed"
