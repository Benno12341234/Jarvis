"""Unit tests for LocalSecurityFindingsService."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest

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


def _scanner() -> SourceScanner:
    return SourceScanner(
        scanner_id="agent-audit-kit",
        scanner_version="0.3.61",
        rule_id="AAK-001",
        invocation_sha256=SHA_A,
    )


def _evidence() -> EvidenceReference:
    return EvidenceReference(
        evidence_id=uuid4(),
        source_snapshot_id=uuid4(),
        evidence_uri="https://github.com/example/project/security/advisories/GHSA-test",
        immutable_revision="commit-123",
        content_sha256=SHA_A,
        retrieved_at=NOW,
        primary_source=True,
        sanitized_excerpt="Maintainer advisory evidence.",
    )


def _make_finding(
    finding_id: UUID | None = None,
    rule_id: str = "AAK-001",
    severity: FindingSeverity = FindingSeverity.HIGH,
) -> SecurityFinding:
    fid = finding_id or uuid4()
    fp_sha256 = sha256(fid.bytes).hexdigest()
    return SecurityFinding(
        schema_version=1,
        finding_id=fid,
        fingerprint_algorithm="jarvis-security-finding-v1",
        normalized_fingerprint=fp_sha256,
        canonical_advisory_key="cve:CVE-2026-12345",
        alias_keys=("ghsa:GHSA-2345-6789-cfgh",),
        source_scanner=SourceScanner(
            scanner_id="agent-audit-kit",
            scanner_version="0.3.61",
            rule_id=rule_id,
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
        severity=severity,
        original_severity=OriginalSeverity(
            system="SARIF",
            value="error",
            source="agent-audit-kit",
        ),
        confidence=8,
        evidence=(_evidence(),),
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


def test_ingest_and_get_finding(service: LocalSecurityFindingsService) -> None:
    finding = _make_finding()
    service.ingest_finding(finding)

    retrieved, details = service.get_finding(str(finding.finding_id))
    assert retrieved.finding_id == finding.finding_id
    assert retrieved.source_scanner.scanner_id == "agent-audit-kit"
    assert retrieved.source_scanner.rule_id == "AAK-001"
    assert retrieved.severity == FindingSeverity.HIGH
    assert details["title"] == "Unsafe agent tool boundary"


def test_list_findings_and_filtering(service: LocalSecurityFindingsService) -> None:
    f1 = _make_finding(rule_id="RULE-1", severity=FindingSeverity.CRITICAL)
    f2 = _make_finding(rule_id="RULE-2", severity=FindingSeverity.LOW)
    service.ingest_finding(f1)
    service.ingest_finding(f2)

    critical_findings = service.list_findings(severity=FindingSeverity.CRITICAL)
    assert len(critical_findings) == 1
    assert critical_findings[0].finding_id == f1.finding_id

    all_findings = service.list_findings()
    assert len(all_findings) == 2


def test_update_triage_status(service: LocalSecurityFindingsService) -> None:
    finding = _make_finding()
    service.ingest_finding(finding)

    updated = service.update_triage_status(
        str(finding.finding_id),
        false_positive_status=FalsePositiveState.FALSE_POSITIVE,
        finding_status=FindingStatus.CLOSED,
    )

    assert updated.false_positive.state == FalsePositiveState.FALSE_POSITIVE
    assert updated.status == FindingStatus.CLOSED

    retrieved, _ = service.get_finding(str(finding.finding_id))
    assert retrieved.false_positive.state == FalsePositiveState.FALSE_POSITIVE
    assert retrieved.status == FindingStatus.CLOSED


def test_ingest_sarif_payload(service: LocalSecurityFindingsService) -> None:
    sarif_data = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-audit-kit",
                        "version": "0.3.61",
                    }
                },
                "results": [
                    {
                        "ruleId": "AAK-001",
                        "level": "error",
                        "message": {"text": "Dynamic execution risk"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "backend/src/jarvis_backend/main.py"
                                    },
                                    "region": {"startLine": 15},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }

    raw_bytes = json.dumps(sarif_data).encode("utf-8")
    findings = service.ingest_sarif_payload(
        raw_bytes, scanner_id="agent-audit-kit", scanner_version="0.3.61"
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "AAK-001"
    assert findings[0].source_scanner.scanner_id == "agent-audit-kit"
