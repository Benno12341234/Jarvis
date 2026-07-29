"""Deterministic v1 security-finding fingerprinting."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from datetime import date
from typing import Annotated
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from jarvis_backend.security_findings.contracts import validate_https_uri


class FingerprintInput(BaseModel):
    """Canonical non-secret inputs for a finding without a stable advisory ID."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    source_owner_namespace: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ]
    affected_product_identity: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ]
    primary_evidence_uri: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=2_048, strict=True),
    ]
    affected_version_expression: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=256, strict=True),
    ]
    original_publication_date: date

    @field_validator("primary_evidence_uri")
    @classmethod
    def validate_uri(cls, value: str) -> str:
        return validate_https_uri(value)


def _normalize_text(value: str) -> str:
    return unicodedata.normalize("NFC", value).strip()


def _canonicalize_https_uri(value: str) -> str:
    split = urlsplit(value)
    host = (split.hostname or "").lower()
    port = split.port
    authority = host if port in {None, 443} else f"{host}:{port}"
    path = split.path or "/"
    return urlunsplit(("https", authority, path, split.query, ""))


def normalize_finding_fingerprint(value: FingerprintInput) -> str:
    """Return the domain-separated SHA-256 fingerprint defined by ADR-M1-017."""

    canonical = {
        "affected_product_identity": _normalize_text(value.affected_product_identity),
        "affected_version_expression": _normalize_text(value.affected_version_expression),
        "original_publication_date": value.original_publication_date.isoformat(),
        "primary_evidence_uri": _canonicalize_https_uri(value.primary_evidence_uri),
        "source_owner_namespace": _normalize_text(value.source_owner_namespace).lower(),
    }
    encoded = json.dumps(
        canonical,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"jarvis-security-finding-v1\x00" + encoded).hexdigest()
