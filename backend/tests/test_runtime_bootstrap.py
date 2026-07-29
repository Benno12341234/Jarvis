"""Security contract tests for the inherited bootstrap channel."""

from __future__ import annotations

import json
import os
from io import BytesIO
from pathlib import Path

import pytest
from pydantic import ValidationError

from jarvis_backend.runtime.bootstrap import encode_readiness, read_bootstrap
from jarvis_backend.runtime.contracts import (
    MAX_BOOTSTRAP_BYTES,
    BackendBootstrap,
    BackendReadiness,
    BootstrapValidationError,
)

TOKEN = "A" * 43
KEY_PASSWORD = "B" * 43


def _valid_document(tmp_path: Path) -> dict[str, object]:
    certificate = tmp_path / "certificate.pem"
    private_key = tmp_path / "private-key.pem"
    certificate.write_text("certificate", encoding="utf-8")
    private_key.write_text("private key", encoding="utf-8")
    return {
        "protocol_version": 1,
        "session_token": TOKEN,
        "host": "127.0.0.1",
        "port": 0,
        "certificate_path": str(certificate.resolve()),
        "private_key_path": str(private_key.resolve()),
        "private_key_password": KEY_PASSWORD,
        "parent_process_id": os.getppid(),
    }


def test_reads_one_strict_bounded_bootstrap_document(tmp_path: Path) -> None:
    document = _valid_document(tmp_path)

    parsed = read_bootstrap(BytesIO(json.dumps(document).encode("utf-8")))

    assert parsed.host == "127.0.0.1"
    assert parsed.port == 0
    parsed.validate_parent()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("protocol_version", 2),
        ("session_token", "short"),
        ("host", "0.0.0.0"),  # noqa: S104 - deliberately rejected test input
        ("port", 8000),
        ("private_key_password", "short"),
    ],
)
def test_rejects_unsafe_bootstrap_fields(
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    document = _valid_document(tmp_path)
    document[field] = value

    with pytest.raises(BootstrapValidationError) as raised:
        read_bootstrap(BytesIO(json.dumps(document).encode("utf-8")))

    assert str(raised.value) == "JARVIS-RUNTIME-BOOTSTRAP-INVALID"


def test_rejects_unknown_bootstrap_fields(tmp_path: Path) -> None:
    document = _valid_document(tmp_path)
    document["unexpected"] = "rejected"

    with pytest.raises(BootstrapValidationError):
        read_bootstrap(BytesIO(json.dumps(document).encode("utf-8")))


def test_rejects_oversized_bootstrap_before_parsing() -> None:
    with pytest.raises(BootstrapValidationError) as raised:
        read_bootstrap(BytesIO(b"x" * (MAX_BOOTSTRAP_BYTES + 1)))

    assert str(raised.value) == "JARVIS-RUNTIME-BOOTSTRAP-TOO-LARGE"


def test_rejects_nonexistent_tls_material(tmp_path: Path) -> None:
    document = _valid_document(tmp_path)
    document["certificate_path"] = str((tmp_path / "missing.pem").resolve())

    with pytest.raises(BootstrapValidationError):
        read_bootstrap(BytesIO(json.dumps(document).encode("utf-8")))


def test_readiness_is_compact_and_contains_no_secret() -> None:
    encoded = encode_readiness(BackendReadiness(process_id=42, port=54321))

    assert encoded.endswith(b"\n")
    assert TOKEN.encode("ascii") not in encoded
    assert json.loads(encoded) == {
        "protocol_version": 1,
        "process_id": 42,
        "host": "127.0.0.1",
        "port": 54321,
    }


def test_parent_mismatch_is_rejected(tmp_path: Path) -> None:
    document = _valid_document(tmp_path)
    document["parent_process_id"] = os.getppid() + 1
    bootstrap = BackendBootstrap.model_validate(document)

    with pytest.raises(BootstrapValidationError) as raised:
        bootstrap.validate_parent()

    assert str(raised.value) == "JARVIS-RUNTIME-PARENT-MISMATCH"


def test_strict_contract_rejects_coerced_types(tmp_path: Path) -> None:
    document = _valid_document(tmp_path)
    document["parent_process_id"] = str(os.getppid())

    with pytest.raises(ValidationError):
        BackendBootstrap.model_validate(document)
