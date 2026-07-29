"""Bounded parsing for the inherited one-use bootstrap pipe."""

from __future__ import annotations

from io import BufferedIOBase

from pydantic import ValidationError

from jarvis_backend.runtime.contracts import (
    MAX_BOOTSTRAP_BYTES,
    MAX_READINESS_BYTES,
    BackendBootstrap,
    BackendReadiness,
    BootstrapValidationError,
)


def read_bootstrap(stream: BufferedIOBase) -> BackendBootstrap:
    """Read one bounded JSON document and never echo rejected content."""

    raw = stream.read(MAX_BOOTSTRAP_BYTES + 1)
    if not raw:
        raise BootstrapValidationError("JARVIS-RUNTIME-BOOTSTRAP-MISSING")
    if len(raw) > MAX_BOOTSTRAP_BYTES:
        raise BootstrapValidationError("JARVIS-RUNTIME-BOOTSTRAP-TOO-LARGE")
    try:
        return BackendBootstrap.model_validate_json(raw, strict=True)
    except (ValidationError, ValueError) as error:
        raise BootstrapValidationError("JARVIS-RUNTIME-BOOTSTRAP-INVALID") from error


def encode_readiness(readiness: BackendReadiness) -> bytes:
    """Serialize a compact, length-bounded readiness record."""

    encoded = readiness.model_dump_json().encode("utf-8") + b"\n"
    if len(encoded) > MAX_READINESS_BYTES:
        raise BootstrapValidationError("JARVIS-RUNTIME-READINESS-TOO-LARGE")
    return encoded

