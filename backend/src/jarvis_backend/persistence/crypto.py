"""AES-256-GCM field encryption and Windows current-user DPAPI protection."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import sys
import threading
from collections.abc import Mapping
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_256_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_DPAPI_ENTROPY = b"JARVIS/local-key/v1"


class FieldEncryptionError(RuntimeError):
    """Raised when encrypted field material is invalid or cannot be authenticated."""


class KeyProtectionUnavailableError(RuntimeError):
    """Raised when the approved operating-system key protection is unavailable."""


class KeyProtector(Protocol):
    """Protect a local master key without persisting the unprotected key."""

    @property
    def protection_id(self) -> str:
        """Return the stable protection mechanism identifier."""

    def protect(self, plaintext: bytes) -> bytes:
        """Protect plaintext for the current approved identity."""

    def unprotect(self, protected: bytes) -> bytes:
        """Recover plaintext for the current approved identity."""


class NonceRegistry(Protocol):
    """Atomically reserve AES-GCM nonces for one key version."""

    def claim(self, *, key_version: int, nonce: bytes, binding_sha256: bytes) -> bool:
        """Return true only when this key-version/nonce pair was unused."""


class InMemoryNonceRegistry:
    """Thread-safe test registry; production uses the durable SQLite registry."""

    def __init__(self) -> None:
        self._claims: set[tuple[int, bytes]] = set()
        self._lock = threading.Lock()

    def claim(self, *, key_version: int, nonce: bytes, binding_sha256: bytes) -> bool:
        del binding_sha256
        identity = (key_version, nonce)
        with self._lock:
            if identity in self._claims:
                return False
            self._claims.add(identity)
            return True


@dataclass(frozen=True, slots=True)
class FieldBinding:
    """Non-secret metadata authenticated with an encrypted field."""

    record_type: str
    record_id: str
    field_name: str
    schema_version: int
    key_version: int

    def canonical_bytes(self) -> bytes:
        if not self.record_type or not self.record_id or not self.field_name:
            raise FieldEncryptionError("Field binding identifiers must not be empty.")
        if self.schema_version < 1 or self.key_version < 1:
            raise FieldEncryptionError("Field binding versions must be positive.")
        value = {
            "field_name": self.field_name,
            "key_version": self.key_version,
            "record_id": self.record_id,
            "record_type": self.record_type,
            "schema_version": self.schema_version,
        }
        return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


@dataclass(frozen=True, slots=True)
class EncryptedField:
    """Authenticated encrypted value suitable for local persistence."""

    key_version: int
    nonce: bytes
    ciphertext: bytes
    aad_sha256: bytes


class AesGcmFieldCipher:
    """Encrypt individual fields using unique nonces and bound canonical AAD."""

    def __init__(
        self,
        key: bytes | bytearray,
        *,
        key_version: int = 1,
        nonce_registry: NonceRegistry,
    ) -> None:
        key_bytes = bytes(key)
        if len(key_bytes) != AES_256_KEY_BYTES:
            raise FieldEncryptionError("AES-256-GCM requires a 32-byte key.")
        if key_version < 1:
            raise FieldEncryptionError("Encryption key version must be positive.")
        self._key = bytearray(key_bytes)
        self._key_version = key_version
        self._nonce_registry = nonce_registry
        self._closed = False
        self._lock = threading.RLock()

    @property
    def key_version(self) -> int:
        return self._key_version

    def encrypt(self, plaintext: bytes, binding: FieldBinding) -> EncryptedField:
        with self._lock:
            self._ensure_open()
            if binding.key_version != self._key_version:
                raise FieldEncryptionError("Field binding does not match the active key version.")
            aad = binding.canonical_bytes()
            aad_sha256 = hashlib.sha256(aad).digest()
            nonce = self._claim_unique_nonce(aad_sha256)
            ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, aad)
            return EncryptedField(
                key_version=self._key_version,
                nonce=nonce,
                ciphertext=ciphertext,
                aad_sha256=aad_sha256,
            )

    def decrypt(self, value: EncryptedField, binding: FieldBinding) -> bytes:
        with self._lock:
            self._ensure_open()
            if len(value.nonce) != GCM_NONCE_BYTES:
                raise FieldEncryptionError("Encrypted field nonce must be 12 bytes.")
            if len(value.ciphertext) < 16:
                raise FieldEncryptionError("Encrypted field is shorter than the GCM tag.")
            if value.key_version != binding.key_version or value.key_version != self._key_version:
                raise FieldEncryptionError(
                    "Encrypted field key version does not match its binding."
                )
            aad = binding.canonical_bytes()
            if not _constant_time_equal(value.aad_sha256, hashlib.sha256(aad).digest()):
                raise FieldEncryptionError("Encrypted field AAD evidence does not match.")
            try:
                return AESGCM(self._key).decrypt(value.nonce, value.ciphertext, aad)
            except InvalidTag as exc:
                raise FieldEncryptionError("Encrypted field authentication failed.") from exc

    def close(self) -> None:
        """Best-effort destroy the owned key and reject subsequent cryptographic work."""

        with self._lock:
            if self._closed:
                return
            zero_mutable_secret(self._key)
            self._key.clear()
            self._closed = True

    destroy = close

    def __enter__(self) -> AesGcmFieldCipher:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise FieldEncryptionError("The field cipher is closed.")

    def _claim_unique_nonce(self, binding_sha256: bytes) -> bytes:
        for _ in range(32):
            nonce = os.urandom(GCM_NONCE_BYTES)
            if self._nonce_registry.claim(
                key_version=self._key_version,
                nonce=nonce,
                binding_sha256=binding_sha256,
            ):
                return nonce
        raise FieldEncryptionError("Unable to reserve a unique AES-GCM nonce.")


class AesGcmKeyRingCipher:
    """Encrypt with the active key while retaining old keys for verified migration."""

    def __init__(
        self,
        keys: Mapping[int, bytes | bytearray],
        *,
        current_version: int,
        nonce_registry: NonceRegistry,
    ) -> None:
        versions = sorted(keys)
        if (
            not versions
            or any(
                not isinstance(version, int) or isinstance(version, bool) or version < 1
                for version in versions
            )
            or versions != list(range(1, versions[-1] + 1))
        ):
            raise FieldEncryptionError("Encryption key versions must be positive and contiguous.")
        if current_version != versions[-1]:
            raise FieldEncryptionError("The active encryption key version is unavailable.")
        self._ciphers = {
            version: AesGcmFieldCipher(
                key,
                key_version=version,
                nonce_registry=nonce_registry,
            )
            for version, key in keys.items()
        }
        self._current_version = current_version
        self._closed = False
        self._lock = threading.RLock()

    @property
    def current_version(self) -> int:
        with self._lock:
            self._ensure_open()
            return self._current_version

    def encrypt(self, plaintext: bytes, binding: FieldBinding) -> EncryptedField:
        with self._lock:
            self._ensure_open()
            if binding.key_version != self._current_version:
                raise FieldEncryptionError("New fields must use the active encryption key version.")
            return self._ciphers[self._current_version].encrypt(plaintext, binding)

    def decrypt(self, value: EncryptedField, binding: FieldBinding) -> bytes:
        with self._lock:
            self._ensure_open()
            cipher = self._ciphers.get(value.key_version)
            if cipher is None:
                raise FieldEncryptionError("The encrypted field key version is unavailable.")
            return cipher.decrypt(value, binding)

    def close(self) -> None:
        """Close all versioned ciphers and clear the owned version mapping."""

        with self._lock:
            if self._closed:
                return
            for cipher in self._ciphers.values():
                cipher.close()
            self._ciphers.clear()
            self._closed = True

    destroy = close

    def __enter__(self) -> AesGcmKeyRingCipher:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise FieldEncryptionError("The keyring cipher is closed.")


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class WindowsDpapiKeyProtector:
    """Bind a master key to the current Windows user through DPAPI."""

    @property
    def protection_id(self) -> str:
        return "windows-dpapi-current-user-v1"

    def protect(self, plaintext: bytes) -> bytes:
        return self._transform(plaintext, protect=True)

    def unprotect(self, protected: bytes) -> bytes:
        return self._transform(protected, protect=False)

    def _transform(self, value: bytes, *, protect: bool) -> bytes:
        if sys.platform != "win32":
            raise KeyProtectionUnavailableError("Windows DPAPI is required for local key storage.")
        if not value:
            raise KeyProtectionUnavailableError("DPAPI input must not be empty.")

        crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        _configure_dpapi_functions(crypt32, kernel32)
        input_blob, input_buffer = _to_blob(value)
        entropy_blob, entropy_buffer = _to_blob(_DPAPI_ENTROPY)
        output_blob = _DataBlob()
        try:
            if protect:
                result = crypt32.CryptProtectData(
                    ctypes.byref(input_blob),
                    None,
                    ctypes.byref(entropy_blob),
                    None,
                    None,
                    _CRYPTPROTECT_UI_FORBIDDEN,
                    ctypes.byref(output_blob),
                )
            else:
                result = crypt32.CryptUnprotectData(
                    ctypes.byref(input_blob),
                    None,
                    ctypes.byref(entropy_blob),
                    None,
                    None,
                    _CRYPTPROTECT_UI_FORBIDDEN,
                    ctypes.byref(output_blob),
                )
            if not result:
                error_code = ctypes.get_last_error()
                raise KeyProtectionUnavailableError(f"Windows DPAPI failed ({error_code}).")
            return ctypes.string_at(output_blob.pbData, output_blob.cbData)
        finally:
            _secure_zero_windows(kernel32, input_blob.pbData, input_blob.cbData)
            _secure_zero_windows(kernel32, entropy_blob.pbData, entropy_blob.cbData)
            if output_blob.pbData:
                _secure_zero_windows(kernel32, output_blob.pbData, output_blob.cbData)
                kernel32.LocalFree(ctypes.cast(output_blob.pbData, wintypes.HLOCAL))
            del input_buffer, entropy_buffer


def zero_mutable_secret(secret: bytearray) -> None:
    """Best-effort zero a mutable secret owned by the caller."""

    for index in range(len(secret)):
        secret[index] = 0


def _to_blob(value: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char]]:
    buffer = ctypes.create_string_buffer(value, len(value))
    pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    return _DataBlob(len(value), pointer), buffer


def _constant_time_equal(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)


def _configure_dpapi_functions(crypt32: ctypes.WinDLL, kernel32: ctypes.WinDLL) -> None:
    blob_pointer = ctypes.POINTER(_DataBlob)
    crypt32.CryptProtectData.argtypes = [
        blob_pointer,
        wintypes.LPCWSTR,
        blob_pointer,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        blob_pointer,
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        blob_pointer,
        ctypes.POINTER(wintypes.LPWSTR),
        blob_pointer,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        blob_pointer,
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    # SecureZeroMemory is an SDK inline alias and is not exported on every supported
    # Windows build. An out-of-process RtlZeroMemory call cannot be optimized away
    # by Python and provides the required best-effort wipe at this FFI boundary.
    kernel32.RtlZeroMemory.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    kernel32.RtlZeroMemory.restype = None


def _secure_zero_windows(
    kernel32: ctypes.WinDLL,
    pointer: Any,
    length: int,
) -> None:
    if pointer and length:
        kernel32.RtlZeroMemory(ctypes.cast(pointer, ctypes.c_void_p), length)
