"""Key-separated HMAC evidence for append-only local ledgers."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import ClassVar, Self

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from jarvis_backend.persistence.crypto import AES_256_KEY_BYTES


class LedgerIntegrityError(RuntimeError):
    """Raised when ledger integrity material is missing or invalid."""


class _LedgerIntegrityKeyRing:
    """Shared versioned HMAC mechanics with domain-separated derived keys."""

    _hkdf_salt: ClassVar[bytes]
    _key_info_prefix: ClassVar[bytes]
    _hmac_domain: ClassVar[bytes]
    _ledger_name: ClassVar[str]

    def __init__(self, integrity_keys: Mapping[int, bytes]) -> None:
        if not integrity_keys:
            raise LedgerIntegrityError(
                f"At least one {self._ledger_name} integrity key is required."
            )
        if any(version < 1 for version in integrity_keys):
            raise LedgerIntegrityError("Ledger integrity key versions must be positive.")
        if any(len(key) != AES_256_KEY_BYTES for key in integrity_keys.values()):
            raise LedgerIntegrityError("Ledger integrity keys must be 32 bytes.")
        self._keys = dict(integrity_keys)

    @classmethod
    def from_master_keys(
        cls,
        master_keys: Mapping[int, bytes | bytearray],
    ) -> Self:
        derived: dict[int, bytes] = {}
        for version, master_key in master_keys.items():
            if version < 1 or len(master_key) != AES_256_KEY_BYTES:
                raise LedgerIntegrityError("A local master key is invalid.")
            info = cls._key_info_prefix + version.to_bytes(8, "big")
            derived[version] = HKDF(
                algorithm=hashes.SHA256(),
                length=AES_256_KEY_BYTES,
                salt=cls._hkdf_salt,
                info=info,
            ).derive(bytes(master_key))
        return cls(derived)

    def calculate(
        self,
        *,
        key_version: int,
        sequence: int,
        previous_event_hmac: bytes | None,
        event_sha256: bytes,
        stream_id: str = "",
    ) -> bytes:
        key = self._key_for(key_version)
        if sequence < 1 or len(event_sha256) != hashlib.sha256().digest_size:
            raise LedgerIntegrityError("Ledger event integrity inputs are invalid.")
        if not stream_id.strip() and stream_id:
            raise LedgerIntegrityError("Ledger stream identifiers cannot be whitespace.")
        if "\x00" in stream_id:
            raise LedgerIntegrityError("Ledger stream identifiers cannot contain NUL.")
        if sequence == 1 and previous_event_hmac is not None:
            raise LedgerIntegrityError("The first ledger event cannot have a predecessor.")
        if sequence > 1 and (
            previous_event_hmac is None or len(previous_event_hmac) != hashlib.sha256().digest_size
        ):
            raise LedgerIntegrityError("A chained ledger event requires the previous HMAC.")
        stream = stream_id.encode("utf-8")
        previous = previous_event_hmac or bytes(hashlib.sha256().digest_size)
        message = (
            self._hmac_domain
            + key_version.to_bytes(8, "big")
            + len(stream).to_bytes(4, "big")
            + stream
            + sequence.to_bytes(8, "big")
            + previous
            + event_sha256
        )
        return hmac.digest(key, message, "sha256")

    def verify(
        self,
        *,
        key_version: int,
        sequence: int,
        previous_event_hmac: bytes | None,
        event_sha256: bytes,
        event_hmac: bytes,
        stream_id: str = "",
    ) -> None:
        expected = self.calculate(
            key_version=key_version,
            sequence=sequence,
            previous_event_hmac=previous_event_hmac,
            event_sha256=event_sha256,
            stream_id=stream_id,
        )
        if not hmac.compare_digest(expected, event_hmac):
            raise LedgerIntegrityError(
                f"{self._ledger_name.capitalize()} event HMAC verification failed."
            )

    def _key_for(self, version: int) -> bytes:
        try:
            return self._keys[version]
        except KeyError as exc:
            raise LedgerIntegrityError(
                f"The {self._ledger_name} integrity key version is unavailable."
            ) from exc


class AuditIntegrityKeyRing(_LedgerIntegrityKeyRing):
    """Derive and verify audit-only HMAC keys from local master keys."""

    _hkdf_salt = b"JARVIS/audit-integrity/salt/v1"
    _key_info_prefix = b"JARVIS/audit-integrity/key/v1/"
    _hmac_domain = b"JARVIS/audit-chain/event/v1\0"
    _ledger_name = "audit"


class QuestIntegrityKeyRing(_LedgerIntegrityKeyRing):
    """Derive and verify Quest-event HMAC keys from local master keys."""

    _hkdf_salt = b"JARVIS/quest-integrity/salt/v1"
    _key_info_prefix = b"JARVIS/quest-integrity/key/v1/"
    _hmac_domain = b"JARVIS/quest-event-chain/event/v1\0"
    _ledger_name = "Quest"
