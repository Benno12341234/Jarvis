"""Integration tests for FastAPI Security Findings endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from jarvis_backend.main import create_app
from jarvis_backend.persistence.crypto import AesGcmFieldCipher, InMemoryNonceRegistry
from jarvis_backend.persistence.sqlite import LocalDatabase
from jarvis_backend.security_findings.contracts import (
    ApplicabilityState,
    ApprovalState,
    ComponentIdentity,
    Ecosystem,
    EvidenceReference,
    ExploitationState,
    FalsePositiveReview,
    FalsePositiveState,
    FindingApproval,
    FindingKind,
    FindingSeverity,
    FindingStatus,
    FixKind,
    FixRecommendation,
    OriginalSeverity,
    ReproductionKind,
    ReproductionReference,
    SecurityFinding,
    SourceScanner,
    TrustBoundary,
    VerificationState,
)
from jarvis_backend.security_findings.service import LocalSecurityFindingsService

SESSION_TOKEN = "a" * 43
NOW = datetime(2026, 7, 29, 12, 0, tzinfo=UTC)
SHA_A = "a" * 64
SHA_B = "b" * 64


@pytest.fixture
def key_material() -> bytes:
    return bytes(range(32))


@pytest.fixture
def cipher(key_material: bytes) -> AesGcmFieldCipher:
    return AesGcmFieldCipher(key_material, key_version=1, nonce_registry=InMemoryNonceRegistry())


@pytest.fixture
def database(tmp_path: Path) -> LocalDatabase:
    root = (tmp_path / "data").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return LocalDatabase(root=root)


@pytest.fixture
def service(database: LocalDatabase, cipher: AesGcmFieldCipher) -> LocalSecurityFindingsService:
    return LocalSecurityFindingsService(database, cipher)


@pytest.fixture
def client(service: LocalSecurityFindingsService) -> TestClient:
    app = create_app(session_token=SESSION_TOKEN)
    app.state.security_findings_service = service
    return TestClient(app)


def _make_finding(fid: UUID | None = None) -> SecurityFinding:
    f_uuid = fid or uuid4()
    return SecurityFinding(
        schema_version=1,
        finding_id=f_uuid,
        fingerprint_algorithm="jarvis-security-finding-v1",
        normalized_fingerprint=SHA_A,
        canonical_advisory_key="cve:CVE-2026-12345",
        alias_keys=("ghsa:GHSA-2345-6789-cfgh",),
        source_scanner=SourceScanner(
            scanner_id="agent-audit-kit",
            scanner_version="0.3.61",
            rule_id="AAK-001",
            invocation_sha256=SHA_A,
        ),
        title="Unsafe agent tool boundary",
        kind=FindingKind.AGENT_ATTACK_PATTERN,
        weakness_ids=("CWE-20",),
        sanitized_summary="Untrusted model output reached a privileged boundary.",
        component=ComponentIdentity(
            component_id="jarvis-backend",
            display_name="JARVIS backend",
            ecosystem=Ecosystem.PYPI,
            installed_version="0.1.0",
            affected_version_expression="<0.2.0",
            fixed_version="0.2.0",
            repository_path="backend/src/jarvis_backend",
            sbom_evidence_sha256=SHA_B,
        ),
        severity=FindingSeverity.HIGH,
        original_severity=OriginalSeverity(
            system="SARIF",
            value="error",
            source="agent-audit-kit",
        ),
        confidence=8,
        evidence=(
            EvidenceReference(
                evidence_id=uuid4(),
                source_snapshot_id=uuid4(),
                evidence_uri="https://github.com/example/project/security/advisories/GHSA-test",
                immutable_revision="commit-123",
                content_sha256=SHA_A,
                retrieved_at=NOW,
                primary_source=True,
                sanitized_excerpt="Maintainer advisory evidence.",
            ),
        ),
        reproduction=(
            ReproductionReference(
                kind=ReproductionKind.SAFE_TEST,
                summary="Use an inert policy-denial fixture.",
                fixture_path="backend/tests/fixtures/policy_denial.json",
                fixture_sha256=SHA_B,
                executable=False,
            ),
        ),
        trust_boundaries=(TrustBoundary.MODEL_OUTPUT, TrustBoundary.LOCAL_PROCESS),
        verification_state=VerificationState.PRIMARY_VERIFIED,
        applicability_state=ApplicabilityState.APPLICABLE,
        exploitation_state=ExploitationState.UNKNOWN,
        fix=FixRecommendation(
            kind=FixKind.POLICY,
            summary="Require the Policy Gateway before tool execution.",
            target_paths=("backend/src/jarvis_backend/policy/gateway.py",),
            auto_apply=False,
            approval_required=True,
        ),
        false_positive=FalsePositiveReview(state=FalsePositiveState.NOT_REVIEWED),
        approval=FindingApproval(state=ApprovalState.NOT_REQUESTED),
        status=FindingStatus.OPEN,
        first_seen_at=NOW,
        last_checked_at=NOW,
        suppressed=False,
    )


def test_list_findings_api(client: TestClient, service: LocalSecurityFindingsService) -> None:
    finding = _make_finding()
    service.ingest_finding(finding)

    response = client.get(
        "/api/v1/security-findings",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
    )

    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["finding_id"] == str(finding.finding_id)


def test_get_findings_summary_api(
    client: TestClient, service: LocalSecurityFindingsService
) -> None:
    finding = _make_finding()
    service.ingest_finding(finding)

    response = client.get(
        "/api/v1/security-findings/summary",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["by_severity"]["high"] == 1


def test_triage_finding_api(client: TestClient, service: LocalSecurityFindingsService) -> None:
    finding = _make_finding()
    service.ingest_finding(finding)

    response = client.post(
        f"/api/v1/security-findings/{finding.finding_id}/triage",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
        json={
            "false_positive_status": "false_positive",
            "finding_status": "closed",
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert data["false_positive"]["state"] == "false_positive"
    assert data["status"] == "closed"
