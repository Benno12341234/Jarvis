"""Canonical row digests for the append-only audit and Quest ledgers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence


class LedgerDigestError(ValueError):
    """Raised when a ledger row cannot be represented canonically."""


_AUDIT_EVENT_FIELDS = (
    "audit_id",
    "sequence",
    "occurred_at",
    "actor_id",
    "correlation_id",
    "event_type",
    "resource_type",
    "resource_id",
    "result",
    "risk_classification",
    "policy_id",
    "policy_version",
    "previous_event_sha256",
    "integrity_key_version",
    "previous_event_hmac",
    "encrypted_metadata",
    "metadata_nonce",
    "metadata_key_version",
    "metadata_aad_sha256",
)

_QUEST_EVENT_FIELDS = (
    "event_id",
    "quest_id",
    "sequence",
    "event_type",
    "idempotency_key",
    "occurred_at",
    "previous_event_sha256",
    "integrity_key_version",
    "previous_event_hmac",
    "encrypted_payload",
    "payload_nonce",
    "payload_key_version",
    "payload_aad_sha256",
)


def audit_event_sha256(row: Mapping[str, object]) -> bytes:
    """Hash every security-relevant stored audit-event field."""

    return _row_sha256(
        domain="JARVIS/audit-event-row/v1",
        field_names=_AUDIT_EVENT_FIELDS,
        row=row,
    )


def quest_event_sha256(row: Mapping[str, object]) -> bytes:
    """Hash every security-relevant stored Quest-event field."""

    return _row_sha256(
        domain="JARVIS/quest-event-row/v1",
        field_names=_QUEST_EVENT_FIELDS,
        row=row,
    )


def _row_sha256(
    *,
    domain: str,
    field_names: Sequence[str],
    row: Mapping[str, object],
) -> bytes:
    try:
        fields = [[name, _canonical_value(row[name])] for name in field_names]
    except KeyError as exc:
        raise LedgerDigestError(f"Ledger row is missing required field: {exc.args[0]}") from exc
    encoded = json.dumps(
        {"domain": domain, "fields": fields},
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).digest()


def _canonical_value(value: object) -> object:
    if value is None or isinstance(value, (str, int)):
        if isinstance(value, bool):
            raise LedgerDigestError("Boolean values are not valid ledger scalar values.")
        return value
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, bytearray | memoryview):
        return {"bytes_hex": bytes(value).hex()}
    raise LedgerDigestError(f"Unsupported ledger value type: {type(value).__name__}")
