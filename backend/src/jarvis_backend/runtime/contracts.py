"""Strict wire contracts for the one-use desktop/backend bootstrap pipe."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

PROTOCOL_VERSION: Literal[1] = 1
MAX_BOOTSTRAP_BYTES = 4096
MAX_READINESS_BYTES = 1024
_BASE64URL_256_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")


class BackendBootstrap(BaseModel):
    """Secrets and launch constraints accepted exactly once through standard input."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    protocol_version: Literal[1]
    session_token: str = Field(min_length=43, max_length=43)
    host: Literal["127.0.0.1"]
    port: Literal[0]
    certificate_path: str = Field(min_length=1, max_length=1024)
    private_key_path: str = Field(min_length=1, max_length=1024)
    private_key_password: str = Field(min_length=43, max_length=128)
    parent_process_id: int = Field(gt=0)

    @model_validator(mode="after")
    def validate_security_invariants(self) -> Self:
        if not _BASE64URL_256_PATTERN.fullmatch(self.session_token):
            raise ValueError("session_token must be an unpadded 256-bit Base64URL value")
        if not _BASE64URL_256_PATTERN.fullmatch(self.private_key_password):
            raise ValueError("private_key_password must begin as a 256-bit Base64URL value")

        certificate = Path(self.certificate_path)
        private_key = Path(self.private_key_path)
        if not certificate.is_absolute() or not private_key.is_absolute():
            raise ValueError("TLS material paths must be absolute")
        if certificate == private_key:
            raise ValueError("certificate and private key paths must differ")
        if not certificate.is_file() or not private_key.is_file():
            raise ValueError("TLS material must exist as regular files")
        return self

    def validate_parent(self) -> None:
        """Reject launch data that was not supplied by the direct parent process."""

        if os.getppid() != self.parent_process_id:
            raise BootstrapValidationError("JARVIS-RUNTIME-PARENT-MISMATCH")


class BackendReadiness(BaseModel):
    """Only message emitted by the backend over its standard output pipe."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    protocol_version: Literal[1] = PROTOCOL_VERSION
    process_id: int = Field(gt=0)
    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: int = Field(ge=49152, le=65535)


class BootstrapValidationError(RuntimeError):
    """Safe, content-free failure raised for malformed bootstrap input."""
