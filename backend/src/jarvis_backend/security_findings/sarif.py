"""Bounded SARIF 2.1.0 parsing and normalization.

External SARIF is hostile input. This module accepts bytes, rejects duplicate
JSON keys and unknown schema fields, and emits inert finding candidates only.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Any, Literal, Protocol, Self
from uuid import UUID, uuid5

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from jarvis_backend.security_findings.contracts import (
    FindingSeverity,
    Sha256Digest,
    SourceScanner,
    validate_relative_repository_path,
)

MAX_SARIF_BYTES = 2 * 1024 * 1024
MAX_SARIF_RUNS = 32
MAX_SARIF_RESULTS = 1_000
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_CONFLICT_NAMESPACE = UUID("a3a57e14-8d35-5ae3-9532-4fa8efe24c83")


class SarifNormalizationError(ValueError):
    """Safe, content-free error raised for rejected SARIF input."""


class _StrictSarifModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        populate_by_name=True,
    )


class _RawSarifModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=False,
        populate_by_name=True,
    )


class _RawMessage(_RawSarifModel):
    text: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=2_000, strict=True),
    ]


class _RawArtifactLocation(_RawSarifModel):
    uri: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
    ]

    @field_validator("uri")
    @classmethod
    def validate_uri(cls, value: str) -> str:
        return validate_relative_repository_path(value)


class _RawRegion(_RawSarifModel):
    start_line: int = Field(alias="startLine", ge=1, le=10_000_000, strict=True)
    start_column: int | None = Field(
        default=None,
        alias="startColumn",
        ge=1,
        le=100_000,
        strict=True,
    )
    end_line: int | None = Field(
        default=None,
        alias="endLine",
        ge=1,
        le=10_000_000,
        strict=True,
    )
    end_column: int | None = Field(
        default=None,
        alias="endColumn",
        ge=1,
        le=100_000,
        strict=True,
    )

    @model_validator(mode="after")
    def validate_region(self) -> Self:
        if self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("SARIF region ends before it starts")
        if (
            self.end_line in {None, self.start_line}
            and self.end_column is not None
            and self.start_column is not None
            and self.end_column < self.start_column
        ):
            raise ValueError("SARIF region column range is reversed")
        return self


class _RawPhysicalLocation(_RawSarifModel):
    artifact_location: _RawArtifactLocation = Field(alias="artifactLocation")
    region: _RawRegion | None = None


class _RawLocation(_RawSarifModel):
    physical_location: _RawPhysicalLocation = Field(alias="physicalLocation")


class _RawResult(_RawSarifModel):
    rule_id: Annotated[
        str,
        StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$", strict=True),
    ] = Field(alias="ruleId")
    level: Literal["none", "note", "warning", "error"] = "warning"
    message: _RawMessage
    locations: tuple[_RawLocation, ...] = Field(min_length=1, max_length=8)
    fingerprints: dict[
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._/-]{1,128}$", strict=True)],
        Annotated[
            str,
            StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
        ],
    ] = Field(default_factory=dict, max_length=16)
    partial_fingerprints: dict[
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._/-]{1,128}$", strict=True)],
        Annotated[
            str,
            StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
        ],
    ] = Field(default_factory=dict, alias="partialFingerprints", max_length=16)


class _RawDriver(_RawSarifModel):
    name: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ]
    version: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ] = None
    semantic_version: Annotated[
        str | None,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=128, strict=True),
    ] = Field(default=None, alias="semanticVersion")


class _RawTool(_RawSarifModel):
    driver: _RawDriver


class _RawRun(_RawSarifModel):
    tool: _RawTool
    results: tuple[_RawResult, ...] = Field(default=(), max_length=MAX_SARIF_RESULTS)


class _RawSarifLog(_RawSarifModel):
    version: Literal["2.1.0"]
    schema_uri: Literal["https://json.schemastore.org/sarif-2.1.0.json"] | None = Field(
        default=None,
        alias="$schema",
    )
    runs: tuple[_RawRun, ...] = Field(min_length=1, max_length=MAX_SARIF_RUNS)

    @model_validator(mode="after")
    def validate_total_result_limit(self) -> Self:
        if sum(len(run.results) for run in self.runs) > MAX_SARIF_RESULTS:
            raise ValueError("SARIF result limit exceeded")
        return self


class NormalizedSarifLocation(_StrictSarifModel):
    repository_path: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=512, strict=True),
    ]
    start_line: int = Field(ge=1, le=10_000_000)
    start_column: int | None = Field(default=None, ge=1, le=100_000)
    end_line: int | None = Field(default=None, ge=1, le=10_000_000)
    end_column: int | None = Field(default=None, ge=1, le=100_000)


class NormalizedSarifFinding(_StrictSarifModel):
    schema_version: Literal[1] = 1
    normalized_fingerprint: Sha256Digest
    source_scanner: SourceScanner
    rule_id: Annotated[
        str,
        StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$", strict=True),
    ]
    severity: FindingSeverity
    message: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=2_000, strict=True),
    ]
    locations: tuple[NormalizedSarifLocation, ...] = Field(min_length=1, max_length=8)
    upstream_fingerprints: tuple[
        Annotated[
            str,
            StringConstraints(strip_whitespace=True, min_length=1, max_length=768, strict=True),
        ],
        ...,
    ] = Field(default=(), max_length=32)


class SarifConflictState(StrEnum):
    OPEN = "open"


class SarifConflictRecord(_StrictSarifModel):
    schema_version: Literal[1] = 1
    conflict_id: UUID
    normalized_fingerprint: Sha256Digest
    field_names: tuple[
        Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$", strict=True)],
        ...,
    ] = Field(min_length=1, max_length=8)
    candidate_sha256: tuple[Sha256Digest, ...] = Field(min_length=2, max_length=16)
    state: Literal[SarifConflictState.OPEN] = SarifConflictState.OPEN

    @model_validator(mode="after")
    def validate_distinct_candidates(self) -> Self:
        if len(set(self.candidate_sha256)) < 2:
            raise ValueError("SARIF conflict candidates must be distinct")
        return self


class SarifNormalizationResult(_StrictSarifModel):
    schema_version: Literal[1] = 1
    sarif_version: Literal["2.1.0"] = "2.1.0"
    source_scanner: SourceScanner
    source_sha256: Sha256Digest
    findings: tuple[NormalizedSarifFinding, ...] = Field(max_length=MAX_SARIF_RESULTS)
    conflicts: tuple[SarifConflictRecord, ...] = Field(max_length=MAX_SARIF_RESULTS)


class SarifNormalizer(Protocol):
    """Port for safely normalizing one bounded SARIF byte stream."""

    def normalize(
        self,
        raw: bytes,
        *,
        source_scanner: SourceScanner,
    ) -> SarifNormalizationResult:
        """Normalize hostile SARIF into inert, strict candidates."""
        ...


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SarifNormalizationError("JARVIS-SARIF-DUPLICATE-KEY")
        result[key] = value
    return result


def _candidate_digest(candidate: Mapping[str, object]) -> str:
    encoded = json.dumps(
        candidate,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _level_to_severity(level: str) -> FindingSeverity:
    return {
        "none": FindingSeverity.INFORMATIONAL,
        "note": FindingSeverity.LOW,
        "warning": FindingSeverity.MEDIUM,
        "error": FindingSeverity.HIGH,
    }[level]


def _upstream_fingerprints(result: _RawResult) -> tuple[str, ...]:
    values = [
        f"{key}:{value}"
        for collection in (result.fingerprints, result.partial_fingerprints)
        for key, value in collection.items()
    ]
    return tuple(sorted(values))


def _identity_fingerprint(
    source_scanner: SourceScanner,
    result: _RawResult,
    locations: tuple[NormalizedSarifLocation, ...],
) -> str:
    upstream = _upstream_fingerprints(result)
    identity: dict[str, object] = {
        "rule_id": result.rule_id,
        "scanner_id": source_scanner.scanner_id,
    }
    if upstream:
        identity["upstream_fingerprints"] = upstream
    else:
        first = locations[0]
        identity.update(
            {
                "path": first.repository_path,
                "start_column": first.start_column,
                "start_line": first.start_line,
            }
        )
    encoded = json.dumps(
        identity,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"jarvis-sarif-finding-v1\x00" + encoded).hexdigest()


class DeterministicSarifNormalizer:
    """Strict SARIF 2.1.0 normalizer with deterministic conflict retention."""

    def normalize(
        self,
        raw: bytes,
        *,
        source_scanner: SourceScanner,
    ) -> SarifNormalizationResult:
        if not raw or len(raw) > MAX_SARIF_BYTES:
            raise SarifNormalizationError("JARVIS-SARIF-SIZE")
        try:
            decoded = raw.decode("utf-8", errors="strict")
            document = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
            parsed = _RawSarifLog.model_validate(document)
        except SarifNormalizationError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, TypeError) as exc:
            raise SarifNormalizationError("JARVIS-SARIF-INVALID") from exc

        candidates: dict[str, NormalizedSarifFinding] = {}
        candidate_digests: dict[str, list[str]] = {}
        conflict_fields: dict[str, set[str]] = {}

        for run in parsed.runs:
            if run.tool.driver.name.casefold() != source_scanner.scanner_id.casefold():
                raise SarifNormalizationError("JARVIS-SARIF-SCANNER-MISMATCH")
            for result in run.results:
                locations = tuple(
                    NormalizedSarifLocation(
                        repository_path=location.physical_location.artifact_location.uri,
                        start_line=(
                            location.physical_location.region.start_line
                            if location.physical_location.region is not None
                            else 1
                        ),
                        start_column=(
                            location.physical_location.region.start_column
                            if location.physical_location.region is not None
                            else None
                        ),
                        end_line=(
                            location.physical_location.region.end_line
                            if location.physical_location.region is not None
                            else None
                        ),
                        end_column=(
                            location.physical_location.region.end_column
                            if location.physical_location.region is not None
                            else None
                        ),
                    )
                    for location in result.locations
                )
                fingerprint = _identity_fingerprint(source_scanner, result, locations)
                normalized = NormalizedSarifFinding(
                    normalized_fingerprint=fingerprint,
                    source_scanner=source_scanner,
                    rule_id=result.rule_id,
                    severity=_level_to_severity(result.level),
                    message=result.message.text,
                    locations=locations,
                    upstream_fingerprints=_upstream_fingerprints(result),
                )
                digest_payload = normalized.model_dump(mode="json")
                digest = _candidate_digest(digest_payload)
                prior = candidates.get(fingerprint)
                if prior is None:
                    candidates[fingerprint] = normalized
                    candidate_digests[fingerprint] = [digest]
                    continue
                if prior == normalized:
                    continue

                fields = {
                    field_name
                    for field_name in ("severity", "message", "locations", "upstream_fingerprints")
                    if getattr(prior, field_name) != getattr(normalized, field_name)
                }
                conflict_fields.setdefault(fingerprint, set()).update(fields)
                candidate_digests[fingerprint].append(digest)

        conflicts = tuple(
            SarifConflictRecord(
                conflict_id=uuid5(
                    _CONFLICT_NAMESPACE,
                    f"{fingerprint}:{','.join(sorted(conflict_fields[fingerprint]))}",
                ),
                normalized_fingerprint=fingerprint,
                field_names=tuple(sorted(conflict_fields[fingerprint])),
                candidate_sha256=tuple(dict.fromkeys(candidate_digests[fingerprint])),
            )
            for fingerprint in sorted(conflict_fields)
        )
        return SarifNormalizationResult(
            source_scanner=source_scanner,
            source_sha256=hashlib.sha256(raw).hexdigest(),
            findings=tuple(candidates[key] for key in sorted(candidates)),
            conflicts=conflicts,
        )
