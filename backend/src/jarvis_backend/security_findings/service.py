"""Local encrypted SQLite Security Findings Service implementing SARIF intake and triage."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any

from jarvis_backend.persistence.crypto import AesGcmFieldCipher, EncryptedField, FieldBinding
from jarvis_backend.persistence.sqlite import LocalDatabase
from jarvis_backend.security_findings.contracts import (
    ApprovalState,
    FalsePositiveReview,
    FalsePositiveState,
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
    SourceScanner,
)
from jarvis_backend.security_findings.sarif import (
    DeterministicSarifNormalizer,
    NormalizedSarifFinding,
)


class SecurityFindingsServiceError(RuntimeError):
    """Raised when a security finding storage, SARIF ingestion, or triage operation fails."""


class LocalSecurityFindingsService:
    """Encrypted SQLite security findings engine implementing SARIF report intake and triage."""

    def __init__(
        self,
        database: LocalDatabase,
        cipher: AesGcmFieldCipher,
    ) -> None:
        self._database = database
        self._cipher = cipher

    def ingest_finding(
        self,
        finding: SecurityFinding,
    ) -> SecurityFinding:
        """Store or update a normalized SecurityFinding with AES-256-GCM encrypted details."""
        finding_id_str = str(finding.finding_id)
        details_bytes = json.dumps(
            finding.model_dump(mode="json"), separators=(",", ":"), sort_keys=True
        ).encode("utf-8")

        binding = FieldBinding(
            record_type="security_finding",
            record_id=finding_id_str,
            field_name="details",
            schema_version=1,
            key_version=self._cipher.key_version,
        )

        encrypted = self._cipher.encrypt(details_bytes, binding=binding)

        fingerprint_sha256 = bytes.fromhex(finding.normalized_fingerprint)

        if finding.evidence and finding.evidence[0].content_sha256:
            evidence_sha256 = bytes.fromhex(finding.evidence[0].content_sha256)
        else:
            evidence_sha256 = sha256(finding_id_str.encode("utf-8")).digest()

        first_seen_at_str = finding.first_seen_at.isoformat()
        last_checked_at_str = finding.last_checked_at.isoformat()
        expires_at_str = (
            finding.expires_at.isoformat() if finding.expires_at is not None else None
        )

        query = """
        insert into security_findings (
          finding_id, schema_version, fingerprint_algorithm, fingerprint_sha256,
          source_scanner, rule_id, component_id, finding_kind, severity, confidence,
          verification_state, applicability_state, exploitation_state, false_positive_status,
          approval_status, finding_status, first_seen_at, last_checked_at, expires_at,
          suppressed, evidence_sha256, encrypted_details, details_nonce, details_key_version,
          details_aad_sha256
        ) values (
          ?, 1, 'jarvis-security-finding-v1', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?
        )
        on conflict(finding_id) do update set
          last_checked_at = excluded.last_checked_at,
          confidence = excluded.confidence,
          verification_state = excluded.verification_state,
          applicability_state = excluded.applicability_state,
          exploitation_state = excluded.exploitation_state,
          false_positive_status = excluded.false_positive_status,
          approval_status = excluded.approval_status,
          finding_status = excluded.finding_status,
          encrypted_details = excluded.encrypted_details,
          details_nonce = excluded.details_nonce,
          details_key_version = excluded.details_key_version,
          details_aad_sha256 = excluded.details_aad_sha256
        """

        conn = self._database.open()
        try:
            conn.execute(
                query,
                (
                    finding_id_str,
                    fingerprint_sha256,
                    str(finding.source_scanner.scanner_id),
                    str(finding.source_scanner.rule_id),
                    str(finding.component.component_id),
                    str(finding.kind),
                    str(finding.severity),
                    int(finding.confidence),
                    str(finding.verification_state),
                    str(finding.applicability_state),
                    str(finding.exploitation_state),
                    str(finding.false_positive.state),
                    str(finding.approval.state),
                    str(finding.status),
                    first_seen_at_str,
                    last_checked_at_str,
                    expires_at_str,
                    1 if finding.suppressed else 0,
                    evidence_sha256,
                    encrypted.ciphertext,
                    encrypted.nonce,
                    encrypted.key_version,
                    encrypted.aad_sha256,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        return finding

    def ingest_sarif_payload(
        self,
        sarif_bytes_or_dict: bytes | str | dict[str, Any],
        *,
        scanner_id: str = "agentauditkit",
        scanner_version: str = "0.3.61",
        rule_id: str = "AAK-001",
        invocation_sha256: str = "a" * 64,
    ) -> list[NormalizedSarifFinding]:
        """Parse a SARIF report document and return extracted SARIF findings result."""
        if isinstance(sarif_bytes_or_dict, bytes):
            raw_bytes = sarif_bytes_or_dict
        elif isinstance(sarif_bytes_or_dict, str):
            raw_bytes = sarif_bytes_or_dict.encode("utf-8")
        else:
            raw_bytes = json.dumps(sarif_bytes_or_dict, separators=(",", ":")).encode("utf-8")

        scanner = SourceScanner(
            scanner_id=scanner_id,
            scanner_version=scanner_version,
            rule_id=rule_id,
            invocation_sha256=invocation_sha256,
        )
        normalizer = DeterministicSarifNormalizer()
        res = normalizer.normalize(raw_bytes, source_scanner=scanner)
        return list(res.findings)

    def get_finding(self, finding_id: str) -> tuple[SecurityFinding, dict[str, Any]]:
        """Retrieve and decrypt a SecurityFinding record by finding_id."""
        query = """
        select
          finding_id, schema_version, fingerprint_algorithm, fingerprint_sha256,
          source_scanner, rule_id, component_id, finding_kind, severity, confidence,
          verification_state, applicability_state, exploitation_state, false_positive_status,
          approval_status, finding_status, first_seen_at, last_checked_at, expires_at,
          suppressed, evidence_sha256, encrypted_details, details_nonce, details_key_version,
          details_aad_sha256
        from security_findings
        where finding_id = ?
        """

        conn = self._database.open()
        try:
            cursor = conn.execute(query, (finding_id,))
            row = cursor.fetchone()
            if row is None:
                raise KeyError(f"Security finding '{finding_id}' not found.")

            (
                fid,
                _schema_ver,
                _algo,
                _fingerprint_sha256,
                _source_scanner,
                _rule_id,
                _component_id,
                _finding_kind,
                _severity,
                _confidence,
                _verification_state,
                _applicability_state,
                _exploitation_state,
                _false_positive_status,
                _approval_status,
                _finding_status,
                _first_seen_at_str,
                _last_checked_at_str,
                _expires_at_str,
                _suppressed_int,
                _evidence_sha256,
                encrypted_details,
                details_nonce,
                details_key_version,
                details_aad_sha256,
            ) = row

            binding = FieldBinding(
                record_type="security_finding",
                record_id=fid,
                field_name="details",
                schema_version=1,
                key_version=details_key_version,
            )

            encrypted_field = EncryptedField(
                key_version=details_key_version,
                nonce=bytes(details_nonce),
                ciphertext=bytes(encrypted_details),
                aad_sha256=bytes(details_aad_sha256),
            )

            decrypted_bytes = self._cipher.decrypt(encrypted_field, binding=binding)
            finding = SecurityFinding.model_validate_json(decrypted_bytes)
            details_dict = json.loads(decrypted_bytes.decode("utf-8"))
            return finding, details_dict
        finally:
            conn.close()

    def list_findings(
        self,
        *,
        severity: FindingSeverity | str | None = None,
        finding_status: FindingStatus | str | None = None,
        source_scanner: str | None = None,
        limit: int = 100,
    ) -> list[SecurityFinding]:
        """Query security findings filtered by optional severity, status, or scanner."""
        conditions: list[str] = []
        params: list[Any] = []

        if severity is not None:
            conditions.append("severity = ?")
            params.append(str(severity))
        if finding_status is not None:
            conditions.append("finding_status = ?")
            params.append(str(finding_status))
        if source_scanner is not None:
            conditions.append("source_scanner = ?")
            params.append(source_scanner)

        base_sql = (
            "select finding_id, encrypted_details, details_nonce, details_key_version, "
            "details_aad_sha256 from security_findings"
        )
        if conditions:
            where_str = " and ".join(conditions)
            query = f"{base_sql} where {where_str} order by last_checked_at desc limit ?"
        else:
            query = f"{base_sql} order by last_checked_at desc limit ?"
        params.append(limit)

        findings: list[SecurityFinding] = []
        conn = self._database.open()
        try:
            cursor = conn.execute(query, tuple(params))
            rows = cursor.fetchall()
            for fid, enc_details, d_nonce, d_key_ver, d_aad_sha256 in rows:
                binding = FieldBinding(
                    record_type="security_finding",
                    record_id=fid,
                    field_name="details",
                    schema_version=1,
                    key_version=d_key_ver,
                )

                encrypted_field = EncryptedField(
                    key_version=d_key_ver,
                    nonce=bytes(d_nonce),
                    ciphertext=bytes(enc_details),
                    aad_sha256=bytes(d_aad_sha256),
                )

                decrypted_bytes = self._cipher.decrypt(encrypted_field, binding=binding)
                finding = SecurityFinding.model_validate_json(decrypted_bytes)
                findings.append(finding)

            return findings
        finally:
            conn.close()

    def update_triage_status(
        self,
        finding_id: str,
        *,
        false_positive_status: FalsePositiveState | str | None = None,
        approval_status: ApprovalState | str | None = None,
        finding_status: FindingStatus | str | None = None,
    ) -> SecurityFinding:
        """Update triage states for a finding."""
        finding, _ = self.get_finding(finding_id)

        new_fp = (
            FalsePositiveState(false_positive_status)
            if false_positive_status is not None
            else finding.false_positive.state
        )
        new_appr = (
            ApprovalState(approval_status)
            if approval_status is not None
            else finding.approval.state
        )
        new_status = (
            FindingStatus(finding_status)
            if finding_status is not None
            else finding.status
        )

        if new_fp != FalsePositiveState.NOT_REVIEWED:
            fp_review = FalsePositiveReview(
                state=new_fp,
                rationale="Reviewed and verified during security triage process.",
                reviewer_reference="security-triage-operator",
                reviewed_at=datetime.now(UTC),
            )
        else:
            fp_review = FalsePositiveReview(state=FalsePositiveState.NOT_REVIEWED)

        appr = finding.approval.model_copy(update={"state": new_appr})

        updated_finding = finding.model_copy(
            update={
                "false_positive": fp_review,
                "approval": appr,
                "status": new_status,
                "last_checked_at": datetime.now(UTC),
            }
        )

        return self.ingest_finding(updated_finding)

    def get_summary(self) -> dict[str, Any]:
        """Aggregate counts of findings by severity and triage status."""
        query = """
        select severity, finding_status, false_positive_status, count(*)
        from security_findings
        group by severity, finding_status, false_positive_status
        """

        summary: dict[str, Any] = {
            "total": 0,
            "by_severity": {sev.value: 0 for sev in FindingSeverity},
            "by_status": {stat.value: 0 for stat in FindingStatus},
            "by_false_positive_status": {fp.value: 0 for fp in FalsePositiveState},
        }

        conn = self._database.open()
        try:
            cursor = conn.execute(query)
            rows = cursor.fetchall()
            for sev, status_val, fp_status, count in rows:
                summary["total"] += count
                if sev in summary["by_severity"]:
                    summary["by_severity"][sev] += count
                if status_val in summary["by_status"]:
                    summary["by_status"][status_val] += count
                if fp_status in summary["by_false_positive_status"]:
                    summary["by_false_positive_status"][fp_status] += count

            return summary
        finally:
            conn.close()
