"""Versioned local keyring protected by the approved operating-system boundary."""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from jarvis_backend.persistence.crypto import (
    AES_256_KEY_BYTES,
    KeyProtectionUnavailableError,
    KeyProtector,
    zero_mutable_secret,
)

_KEY_DOCUMENT_VERSION: Final = 3
_KEY_MANIFEST_VERSION: Final = 1
_WINDOWS_REPARSE_POINT_ATTRIBUTE: Final = 0x400


class LocalKeyStoreError(RuntimeError):
    """Raised when a protected local keyring cannot be loaded safely."""


@dataclass(slots=True)
class LocalKeyRing:
    """In-memory keyring retaining old keys until verified re-encryption completes."""

    generation: int
    current_version: int
    keys: dict[int, bytearray]
    _closed: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.validate()

    @property
    def current_key(self) -> bytearray:
        self._ensure_open()
        return self.keys[self.current_version]

    def key_for(self, version: int) -> bytearray:
        self._ensure_open()
        try:
            return self.keys[version]
        except KeyError as exc:
            raise LocalKeyStoreError("The requested local key version is unavailable.") from exc

    @property
    def is_closed(self) -> bool:
        return self._closed

    def validate(self) -> None:
        """Validate the monotonic keyring shape before any protected persistence."""

        self._ensure_open()
        if (
            not isinstance(self.generation, int)
            or isinstance(self.generation, bool)
            or self.generation < 1
        ):
            raise LocalKeyStoreError("The local keyring generation must be positive.")
        versions = sorted(self.keys)
        if (
            not versions
            or any(
                not isinstance(version, int) or isinstance(version, bool) or version < 1
                for version in versions
            )
            or versions != list(range(1, versions[-1] + 1))
        ):
            raise LocalKeyStoreError("Local key versions must be positive and contiguous.")
        if self.current_version != versions[-1]:
            raise LocalKeyStoreError("The current local key version must be the newest version.")
        if any(len(key) != AES_256_KEY_BYTES for key in self.keys.values()):
            raise LocalKeyStoreError("A local encryption key has an invalid length.")

    def close(self) -> None:
        """Best-effort erase owned keys, clear the mapping, and make the ring unusable."""

        if self._closed:
            return
        for key in self.keys.values():
            zero_mutable_secret(key)
            key.clear()
        self.keys.clear()
        self._closed = True

    destroy = close
    zero = close

    def __enter__(self) -> LocalKeyRing:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise LocalKeyStoreError("The local keyring is closed.")


class LocalKeyStore:
    """Load, create, and rotate a DPAPI-protected AES-256 keyring."""

    def __init__(self, *, root: Path, protector: KeyProtector) -> None:
        lexical_root = _validate_lexical_root(root)
        self._root = lexical_root.resolve(strict=False)
        self._path = self._root / "master-keyring.v2.json"
        self._lock_path = self._root / ".master-keyring.lock"
        self._protector = protector

    @property
    def path(self) -> Path:
        return self._path

    def load_or_create(self) -> LocalKeyRing:
        self._prepare_root()
        with _exclusive_store_lock(self._lock_path):
            if self._path.exists():
                return self._load()
            ring = LocalKeyRing(
                generation=1,
                current_version=1,
                keys={1: bytearray(secrets.token_bytes(AES_256_KEY_BYTES))},
            )
            try:
                self._persist(ring)
            except Exception:
                ring.zero()
                raise
            return ring

    def rotate(
        self,
        *,
        expected_current_version: int,
        expected_generation: int,
    ) -> LocalKeyRing:
        """Add one key version atomically while retaining all prior wrapped keys."""

        self._prepare_root()
        with _exclusive_store_lock(self._lock_path):
            ring = self._load()
            if (
                ring.current_version != expected_current_version
                or ring.generation != expected_generation
            ):
                ring.close()
                raise LocalKeyStoreError("The local keyring changed before rotation.")
            next_version = ring.current_version + 1
            ring.keys[next_version] = bytearray(secrets.token_bytes(AES_256_KEY_BYTES))
            ring.current_version = next_version
            ring.generation += 1
            try:
                self._persist(ring)
            except Exception:
                ring.close()
                raise
            return ring

    def _prepare_root(self) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        _reject_reparse_chain(self._root)
        _reject_unsafe_file(self._path, allow_missing=True)
        _reject_unsafe_file(self._lock_path, allow_missing=True)

    def _load(self) -> LocalKeyRing:
        _reject_unsafe_file(self._path)
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise LocalKeyStoreError("The protected local keyring is unreadable.") from exc
        if not isinstance(payload, dict) or set(payload) != {
            "document_version",
            "protected_manifest",
            "protection_id",
        }:
            raise LocalKeyStoreError("The protected local keyring has an invalid schema.")
        if payload["document_version"] != _KEY_DOCUMENT_VERSION:
            raise LocalKeyStoreError("The protected local keyring version is unsupported.")
        if payload["protection_id"] != self._protector.protection_id:
            raise LocalKeyStoreError("The protected local key mechanism does not match.")

        keys: dict[int, bytearray] = {}
        plaintext_manifest = bytearray()
        try:
            encoded_manifest = payload["protected_manifest"]
            if not isinstance(encoded_manifest, str):
                raise LocalKeyStoreError("The protected local keyring metadata is invalid.")
            protected_manifest = base64.b64decode(encoded_manifest, validate=True)
            plaintext_manifest.extend(self._protector.unprotect(protected_manifest))
            manifest = json.loads(plaintext_manifest)
            if not isinstance(manifest, dict) or set(manifest) != {
                "current_key_version",
                "generation",
                "keys",
                "manifest_version",
                "protection_id",
            }:
                raise LocalKeyStoreError("The protected local key manifest has an invalid schema.")
            if _canonical_json_bytes(manifest) != bytes(plaintext_manifest):
                raise LocalKeyStoreError("The protected local key manifest is not canonical.")
            if manifest["manifest_version"] != _KEY_MANIFEST_VERSION:
                raise LocalKeyStoreError("The protected local key manifest version is unsupported.")
            if manifest["protection_id"] != self._protector.protection_id:
                raise LocalKeyStoreError(
                    "The protected local key manifest mechanism does not match."
                )
            generation = manifest["generation"]
            current_version = manifest["current_key_version"]
            key_entries = manifest["keys"]
            if (
                not isinstance(generation, int)
                or isinstance(generation, bool)
                or generation < 1
                or not isinstance(current_version, int)
                or isinstance(current_version, bool)
                or current_version < 1
                or not isinstance(key_entries, list)
                or not key_entries
            ):
                raise LocalKeyStoreError("The protected local keyring metadata is invalid.")
            for expected_version, item in enumerate(key_entries, start=1):
                if not isinstance(item, dict) or set(item) != {"key", "key_version"}:
                    raise LocalKeyStoreError("A protected local key entry is invalid.")
                version = item["key_version"]
                encoded = item["key"]
                if (
                    not isinstance(version, int)
                    or isinstance(version, bool)
                    or version != expected_version
                    or version in keys
                    or not isinstance(encoded, str)
                ):
                    raise LocalKeyStoreError("A protected local key entry is invalid.")
                plaintext_key = bytearray(base64.b64decode(encoded, validate=True))
                if len(plaintext_key) != AES_256_KEY_BYTES:
                    zero_mutable_secret(plaintext_key)
                    raise LocalKeyStoreError("An unprotected local key has an invalid length.")
                keys[version] = plaintext_key
            return LocalKeyRing(
                generation=generation,
                current_version=current_version,
                keys=keys,
            )
        except (
            UnicodeError,
            ValueError,
            json.JSONDecodeError,
            KeyProtectionUnavailableError,
        ) as exc:
            for key in keys.values():
                zero_mutable_secret(key)
            raise LocalKeyStoreError("The protected local keyring cannot be unprotected.") from exc
        except Exception:
            for key in keys.values():
                zero_mutable_secret(key)
            raise
        finally:
            zero_mutable_secret(plaintext_manifest)
            plaintext_manifest.clear()

    def _persist(self, ring: LocalKeyRing) -> None:
        ring.validate()
        key_entries: list[dict[str, int | str]] = []
        for version in sorted(ring.keys):
            key_entries.append(
                {
                    "key": base64.b64encode(ring.keys[version]).decode("ascii"),
                    "key_version": version,
                }
            )
        manifest = {
            "current_key_version": ring.current_version,
            "generation": ring.generation,
            "keys": key_entries,
            "manifest_version": _KEY_MANIFEST_VERSION,
            "protection_id": self._protector.protection_id,
        }
        plaintext_manifest = bytearray(_canonical_json_bytes(manifest))
        try:
            protected_manifest = self._protector.protect(bytes(plaintext_manifest))
        except KeyProtectionUnavailableError as exc:
            raise LocalKeyStoreError("The local keyring cannot be protected.") from exc
        finally:
            zero_mutable_secret(plaintext_manifest)
            plaintext_manifest.clear()

        payload = {
            "document_version": _KEY_DOCUMENT_VERSION,
            "protected_manifest": base64.b64encode(protected_manifest).decode("ascii"),
            "protection_id": self._protector.protection_id,
        }
        encoded = _canonical_json_bytes(payload) + b"\n"
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=self._root,
                prefix=".master-keyring-",
                suffix=".tmp",
                delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                temporary.write(encoded)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.chmod(temporary_path, 0o600)
            os.replace(temporary_path, self._path)
            temporary_path = None
            _reject_unsafe_file(self._path)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def _validate_lexical_root(root: Path) -> Path:
    if not root.is_absolute():
        raise LocalKeyStoreError("The local key root must be absolute.")
    lexical = Path(os.path.abspath(root))
    _reject_reparse_chain(lexical)
    return lexical


def _reject_reparse_chain(path: Path) -> None:
    existing: list[Path] = []
    current = path
    while True:
        if current.exists():
            existing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for component in reversed(existing):
        try:
            details = os.lstat(component)
        except OSError as exc:
            raise LocalKeyStoreError("The local key path cannot be inspected safely.") from exc
        attributes = getattr(details, "st_file_attributes", 0)
        if stat.S_ISLNK(details.st_mode) or attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE:
            raise LocalKeyStoreError("Reparse points are not permitted for local key storage.")


def _reject_unsafe_file(path: Path, *, allow_missing: bool = False) -> None:
    try:
        details = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return
        raise LocalKeyStoreError("The protected local keyring is missing.") from None
    except OSError as exc:
        raise LocalKeyStoreError("The protected local keyring cannot be inspected safely.") from exc
    attributes = getattr(details, "st_file_attributes", 0)
    if stat.S_ISLNK(details.st_mode) or attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE:
        raise LocalKeyStoreError("Reparse points are not permitted for local key storage.")
    if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
        raise LocalKeyStoreError("The protected local keyring must be one regular file.")


@contextmanager
def _exclusive_store_lock(path: Path) -> Iterator[None]:
    """Serialize keyring replacement across JARVIS processes on Windows."""

    if sys.platform != "win32":
        raise LocalKeyStoreError("The approved local keyring requires Windows file locking.")
    import msvcrt

    _reject_unsafe_file(path, allow_missing=True)
    with path.open("a+b") as stream:
        try:
            path_details = os.lstat(path)
            opened_details = os.fstat(stream.fileno())
        except OSError as exc:
            raise LocalKeyStoreError("The local keyring lock cannot be inspected safely.") from exc
        attributes = getattr(path_details, "st_file_attributes", 0)
        if (
            stat.S_ISLNK(path_details.st_mode)
            or attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE
            or not stat.S_ISREG(opened_details.st_mode)
            or not os.path.samestat(path_details, opened_details)
            or path_details.st_nlink != 1
        ):
            raise LocalKeyStoreError("The local keyring lock path is unsafe.")
        if stream.seek(0, os.SEEK_END) == 0:
            stream.write(b"\0")
            stream.flush()
            os.fsync(stream.fileno())
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        except OSError as exc:
            raise LocalKeyStoreError("The local keyring lock is unavailable.") from exc
        try:
            yield
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
