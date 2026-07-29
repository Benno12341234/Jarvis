"""SecurityFinding and hostile-SARIF normalization tests."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from jarvis_backend.security_findings import (
    ApplicabilityState,
    ApprovalState,
    ComponentIdentity,
    ConflictRecord,
    DeterministicSarifNormalizer,
    Ecosystem,
    EvidenceReference,
    ExploitationState,
    FalsePositiveReview,
    FalsePositiveState,
    FindingApproval,
    FindingKind,
    FindingSeverity,
    FindingStatus,
    FingerprintInput,
    FixKind,
    FixRecommendation,
    ReproductionKind,
    ReproductionReference,
    SarifNormalizationError,
    SecurityFinding,
    SourceScanner,
    TrustBoundary,
    VerificationState,
    normalize_finding_fingerprint,
)
from jarvis_backend.security_findings.contracts import (
    ConflictState,
    ConflictValue,
    OriginalSeverity,
)
from jarvis_backend.security_findings.sarif import MAX_SARIF_BYTES

NOW = datetime(2026, 7, 29, 12, 0, tzinfo=UTC)
SHA_A = "a" * 64
SHA_B = "b" * 64


def _scanner() -> SourceScanner:
    return SourceScanner(
        scanner_id="agent-audit-kit",
        scanner_version="0.3.61",
        rule_id="AAK-001",
        invocation_sha256=SHA_A,
    )


def _evidence(*, primary: bool = True) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=uuid4(),
        source_snapshot_id=uuid4(),
        evidence_uri="https://github.com/example/project/security/advisories/GHSA-test",
        immutable_revision="commit-123",
        content_sha256=SHA_A,
        retrieved_at=NOW,
        primary_source=primary,
        sanitized_excerpt="Maintainer advisory evidence.",
    )


def _finding(
    *,
    verification: VerificationState = VerificationState.PRIMARY_VERIFIED,
    applicability: ApplicabilityState = ApplicabilityState.APPLICABLE,
    evidence: tuple[EvidenceReference, ...] | None = None,
    conflicts: tuple[ConflictRecord, ...] = (),
) -> SecurityFinding:
    finding_id = uuid4()
    rebound_conflicts = tuple(
        conflict.model_copy(update={"finding_id": finding_id}) for conflict in conflicts
    )
    return SecurityFinding(
        schema_version=1,
        finding_id=finding_id,
        fingerprint_algorithm="jarvis-security-finding-v1",
        normalized_fingerprint=SHA_A,
        canonical_advisory_key="cve:CVE-2026-12345",
        alias_keys=("ghsa:GHSA-2345-6789-cfgh",),
        source_scanner=_scanner(),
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
        evidence=evidence or (_evidence(),),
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
        verification_state=verification,
        applicability_state=applicability,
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
        status=FindingStatus.PROPOSED,
        conflicts=rebound_conflicts,
        first_seen_at=NOW,
        last_checked_at=NOW,
        suppressed=False,
    )


def _sarif(
    results: list[dict[str, object]],
    *,
    version: str = "2.1.0",
    extra: dict[str, object] | None = None,
) -> bytes:
    document: dict[str, object] = {
        "version": version,
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-audit-kit",
                        "version": "0.3.61",
                    }
                },
                "results": results,
            }
        ],
    }
    if extra:
        document.update(extra)
    return json.dumps(document, separators=(",", ":")).encode()


def _sarif_result(
    *,
    message: str = "Policy gateway can be bypassed.",
    level: str = "error",
    path: str = "backend/src/service.py",
    fingerprint: str = "stable-result-1",
) -> dict[str, object]:
    return {
        "ruleId": "AAK-001",
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": 12, "startColumn": 4},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
    }


def test_finding_contract_is_strict_and_versioned() -> None:
    finding = _finding()
    document = finding.model_dump()
    document["unexpected"] = "rejected"
    with pytest.raises(ValidationError):
        SecurityFinding.model_validate(document)

    document.pop("unexpected")
    document["schema_version"] = 2
    with pytest.raises(ValidationError):
        SecurityFinding.model_validate(document)

    document.pop("schema_version")
    with pytest.raises(ValidationError):
        SecurityFinding.model_validate(document)


def test_unverified_or_conflicting_evidence_cannot_be_applicable() -> None:
    with pytest.raises(ValidationError):
        _finding(
            verification=VerificationState.UNVERIFIED,
            applicability=ApplicabilityState.APPLICABLE,
        )

    unverified = _finding(
        verification=VerificationState.UNVERIFIED,
        applicability=ApplicabilityState.UNKNOWN,
    )
    assert unverified.applicability_state is ApplicabilityState.UNKNOWN


def test_primary_verified_finding_requires_primary_evidence() -> None:
    with pytest.raises(ValidationError):
        _finding(evidence=(_evidence(primary=False),))


def test_conflicting_finding_requires_attributable_conflict_record() -> None:
    finding_id = uuid4()
    evidence_a = uuid4()
    evidence_b = uuid4()
    conflict = ConflictRecord(
        schema_version=1,
        conflict_id=uuid4(),
        finding_id=finding_id,
        field_name="severity",
        values=(
            ConflictValue(
                source="vendor",
                value_sha256=SHA_A,
                evidence_ids=(evidence_a,),
            ),
            ConflictValue(
                source="scanner",
                value_sha256=SHA_B,
                evidence_ids=(evidence_b,),
            ),
        ),
        state=ConflictState.OPEN,
        detected_at=NOW,
    )

    finding = _finding(
        verification=VerificationState.CONFLICTING,
        applicability=ApplicabilityState.UNKNOWN,
        conflicts=(conflict,),
    )

    assert finding.verification_state is VerificationState.CONFLICTING
    assert finding.conflicts[0].field_name == "severity"


def test_normalized_fingerprint_is_canonical_and_domain_separated() -> None:
    lower = FingerprintInput(
        source_owner_namespace="Example",
        affected_product_identity="JARVIS Backend",
        primary_evidence_uri="https://EXAMPLE.com:443/advisory?id=1",
        affected_version_expression="< 0.2.0",
        original_publication_date=date(2026, 7, 1),
    )
    normalized = FingerprintInput(
        source_owner_namespace="example",
        affected_product_identity="JARVIS Backend",
        primary_evidence_uri="https://example.com/advisory?id=1",
        affected_version_expression="< 0.2.0",
        original_publication_date=date(2026, 7, 1),
    )

    first = normalize_finding_fingerprint(lower)
    assert first == normalize_finding_fingerprint(normalized)
    assert len(first) == 64
    assert first != SHA_A


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not-json",
        b'{"version":"2.1.0","version":"2.1.0","runs":[]}',
        _sarif([_sarif_result()], version="2.0.0"),
        _sarif([_sarif_result()], extra={"unknown": True}),
    ],
)
def test_sarif_invalid_documents_fail_closed(raw: bytes) -> None:
    with pytest.raises(SarifNormalizationError):
        DeterministicSarifNormalizer().normalize(raw, source_scanner=_scanner())


def test_sarif_oversize_is_rejected_before_parsing() -> None:
    raw = b"{" + (b" " * MAX_SARIF_BYTES) + b"}"

    with pytest.raises(SarifNormalizationError) as raised:
        DeterministicSarifNormalizer().normalize(raw, source_scanner=_scanner())

    assert str(raised.value) == "JARVIS-SARIF-SIZE"


@pytest.mark.parametrize(
    "path",
    [
        "../outside.py",
        "/absolute/path.py",
        "C:/Windows/System32/file.dll",
        r"backend\src\service.py",
        "https://example.com/file.py",
        "backend//service.py",
    ],
)
def test_sarif_rejects_unsafe_artifact_paths(path: str) -> None:
    raw = _sarif([_sarif_result(path=path)])

    with pytest.raises(SarifNormalizationError):
        DeterministicSarifNormalizer().normalize(raw, source_scanner=_scanner())


def test_sarif_normalization_is_deterministic_and_inert() -> None:
    raw = _sarif([_sarif_result()])
    normalizer = DeterministicSarifNormalizer()

    first = normalizer.normalize(raw, source_scanner=_scanner())
    second = normalizer.normalize(raw, source_scanner=_scanner())

    assert first == second
    assert len(first.findings) == 1
    assert first.findings[0].severity.value == "high"
    assert first.findings[0].locations[0].repository_path == "backend/src/service.py"
    assert not first.conflicts
    assert {
        "approval",
        "capability",
        "execution_grant",
        "permission",
        "policy_decision",
    }.isdisjoint(type(first.findings[0]).model_fields)


def test_sarif_conflicting_results_are_retained_as_conflict_evidence() -> None:
    raw = _sarif(
        [
            _sarif_result(message="first claim", level="warning"),
            _sarif_result(message="changed claim", level="error"),
        ]
    )

    result = DeterministicSarifNormalizer().normalize(raw, source_scanner=_scanner())

    assert len(result.findings) == 1
    assert len(result.conflicts) == 1
    conflict = result.conflicts[0]
    assert conflict.normalized_fingerprint == result.findings[0].normalized_fingerprint
    assert set(conflict.field_names) == {"message", "severity"}
    assert len(set(conflict.candidate_sha256)) == 2
