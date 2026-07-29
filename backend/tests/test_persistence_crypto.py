"""Tests for authenticated field encryption and protected local key storage."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from jarvis_backend.persistence.crypto import (
    AesGcmFieldCipher,
    AesGcmKeyRingCipher,
    EncryptedField,
    FieldBinding,
    FieldEncryptionError,
    InMemoryNonceRegistry,
    WindowsDpapiKeyProtector,
)
from jarvis_backend.persistence.key_store import LocalKeyStore, LocalKeyStoreError


class _ReversibleTestProtector:
    protection_id = "test-protector-v1"
    _authentication_key = bytes(range(32))

    def protect(self, plaintext: bytes) -> bytes:
        body = b"test:" + plaintext[::-1]
        return body + hmac.digest(self._authentication_key, body, "sha256")

    def unprotect(self, protected: bytes) -> bytes:
        if len(protected) < 37:
            raise ValueError("invalid")
        body, supplied_tag = protected[:-32], protected[-32:]
        expected_tag = hmac.digest(self._authentication_key, body, "sha256")
        if not body.startswith(b"test:") or not hmac.compare_digest(supplied_tag, expected_tag):
            raise ValueError("invalid")
        return body.removeprefix(b"test:")[::-1]


def _binding(*, field_name: str = "content", key_version: int = 1) -> FieldBinding:
    return FieldBinding(
        record_type="memory",
        record_id="00000000-0000-0000-0000-000000000001",
        field_name=field_name,
        schema_version=1,
        key_version=key_version,
    )


def test_aes_gcm_round_trip_uses_unique_nonces() -> None:
    cipher = AesGcmFieldCipher(
        bytes(range(32)),
        nonce_registry=InMemoryNonceRegistry(),
    )

    first = cipher.encrypt(b"private value", _binding())
    second = cipher.encrypt(b"private value", _binding())

    assert first.nonce != second.nonce
    assert cipher.decrypt(first, _binding()) == b"private value"
    assert cipher.decrypt(second, _binding()) == b"private value"


def test_aes_gcm_rejects_tampering_and_wrong_binding() -> None:
    cipher = AesGcmFieldCipher(
        bytes(range(32)),
        nonce_registry=InMemoryNonceRegistry(),
    )
    encrypted = cipher.encrypt(b"private value", _binding())
    tampered = EncryptedField(
        key_version=encrypted.key_version,
        nonce=encrypted.nonce,
        ciphertext=encrypted.ciphertext[:-1] + bytes([encrypted.ciphertext[-1] ^ 1]),
        aad_sha256=encrypted.aad_sha256,
    )

    with pytest.raises(FieldEncryptionError):
        cipher.decrypt(tampered, _binding())
    with pytest.raises(FieldEncryptionError):
        cipher.decrypt(encrypted, _binding(field_name="different"))


def test_aes_gcm_key_version_is_owned_by_cipher_and_keyring() -> None:
    registry = InMemoryNonceRegistry()
    version_one_key = bytes(range(32))
    version_two_key = bytes(reversed(range(32)))
    version_one = AesGcmFieldCipher(
        version_one_key,
        key_version=1,
        nonce_registry=registry,
    )
    with pytest.raises(FieldEncryptionError):
        version_one.encrypt(b"wrong label", _binding(key_version=2))

    historical = version_one.encrypt(b"historical", _binding(key_version=1))
    keyring = AesGcmKeyRingCipher(
        {1: version_one_key, 2: version_two_key},
        current_version=2,
        nonce_registry=registry,
    )
    current = keyring.encrypt(b"current", _binding(key_version=2))

    assert keyring.decrypt(historical, _binding(key_version=1)) == b"historical"
    assert keyring.decrypt(current, _binding(key_version=2)) == b"current"


def test_ciphers_destroy_owned_keys_and_refuse_operations_after_close() -> None:
    registry = InMemoryNonceRegistry()
    field_cipher = AesGcmFieldCipher(
        bytes(range(32)),
        nonce_registry=registry,
    )
    encrypted = field_cipher.encrypt(b"private", _binding())
    field_cipher.close()
    field_cipher.close()

    with pytest.raises(FieldEncryptionError, match="closed"):
        field_cipher.encrypt(b"new", _binding())
    with pytest.raises(FieldEncryptionError, match="closed"):
        field_cipher.decrypt(encrypted, _binding())

    keyring_cipher = AesGcmKeyRingCipher(
        {1: bytes(range(32))},
        current_version=1,
        nonce_registry=InMemoryNonceRegistry(),
    )
    encrypted_by_ring = keyring_cipher.encrypt(b"private", _binding())
    keyring_cipher.destroy()

    with pytest.raises(FieldEncryptionError, match="closed"):
        _ = keyring_cipher.current_version
    with pytest.raises(FieldEncryptionError, match="closed"):
        keyring_cipher.encrypt(b"new", _binding())
    with pytest.raises(FieldEncryptionError, match="closed"):
        keyring_cipher.decrypt(encrypted_by_ring, _binding())


def test_keyring_cipher_rejects_non_contiguous_or_historical_active_version() -> None:
    registry = InMemoryNonceRegistry()

    with pytest.raises(FieldEncryptionError, match="contiguous"):
        AesGcmKeyRingCipher(
            {1: bytes(range(32)), 3: bytes(reversed(range(32)))},
            current_version=3,
            nonce_registry=registry,
        )
    with pytest.raises(FieldEncryptionError, match="active"):
        AesGcmKeyRingCipher(
            {1: bytes(range(32)), 2: bytes(reversed(range(32)))},
            current_version=1,
            nonce_registry=registry,
        )


def test_local_key_store_round_trip_rotation_and_corruption_fail_closed(
    tmp_path: Path,
) -> None:
    root = tmp_path / "keys"
    store = LocalKeyStore(root=root, protector=_ReversibleTestProtector())

    created = store.load_or_create()
    loaded = store.load_or_create()

    assert len(created.current_key) == 32
    assert loaded.current_key == created.current_key
    assert bytes(created.current_key) not in store.path.read_bytes()
    assert created.generation == 1

    rotated = store.rotate(expected_current_version=1, expected_generation=1)
    reopened = store.load_or_create()

    assert rotated.current_version == 2
    assert rotated.generation == 2
    assert reopened.current_version == 2
    assert reopened.generation == 2
    assert reopened.key_for(1) == created.key_for(1)
    assert reopened.key_for(2) == rotated.key_for(2)
    assert reopened.key_for(1) != reopened.key_for(2)

    store.path.write_text("{}", encoding="utf-8")
    with pytest.raises(LocalKeyStoreError):
        store.load_or_create()

    created.zero()
    loaded.zero()
    rotated.zero()
    reopened.zero()


def test_local_keyring_close_zeroes_references_clears_mapping_and_refuses_access(
    tmp_path: Path,
) -> None:
    ring = LocalKeyStore(
        root=tmp_path / "closed-keyring",
        protector=_ReversibleTestProtector(),
    ).load_or_create()
    key_reference = ring.current_key

    ring.close()
    ring.destroy()

    assert ring.is_closed
    assert not ring.keys
    assert not key_reference
    with pytest.raises(LocalKeyStoreError, match="closed"):
        _ = ring.current_key
    with pytest.raises(LocalKeyStoreError, match="closed"):
        ring.key_for(1)
    with pytest.raises(LocalKeyStoreError, match="closed"):
        ring.validate()


def test_keyring_manifest_rejects_authenticated_removal_and_reordering(tmp_path: Path) -> None:
    protector = _ReversibleTestProtector()
    store = LocalKeyStore(root=tmp_path / "manifest-shape", protector=protector)
    first = store.load_or_create()
    first.close()
    second = store.rotate(expected_current_version=1, expected_generation=1)
    second.close()

    original = store.path.read_bytes()
    manifest = _read_manifest(store.path, protector)
    manifest["keys"].pop(0)
    _write_manifest(store.path, protector, manifest)
    with pytest.raises(LocalKeyStoreError):
        store.load_or_create()

    store.path.write_bytes(original)
    manifest = _read_manifest(store.path, protector)
    manifest["keys"].reverse()
    _write_manifest(store.path, protector, manifest)
    with pytest.raises(LocalKeyStoreError):
        store.load_or_create()


def test_keyring_manifest_rejects_current_version_not_equal_to_maximum(tmp_path: Path) -> None:
    protector = _ReversibleTestProtector()
    store = LocalKeyStore(root=tmp_path / "current-version", protector=protector)
    first = store.load_or_create()
    first.close()
    second = store.rotate(expected_current_version=1, expected_generation=1)
    second.close()

    manifest = _read_manifest(store.path, protector)
    manifest["current_key_version"] = 1
    _write_manifest(store.path, protector, manifest)

    with pytest.raises(LocalKeyStoreError, match="newest"):
        store.load_or_create()


def test_keyring_manifest_rejects_noncanonical_and_cryptographic_tampering(
    tmp_path: Path,
) -> None:
    protector = _ReversibleTestProtector()
    store = LocalKeyStore(root=tmp_path / "tampered-manifest", protector=protector)
    ring = store.load_or_create()
    ring.close()

    outer = json.loads(store.path.read_text(encoding="utf-8"))
    protected = bytearray(base64.b64decode(outer["protected_manifest"], validate=True))
    protected[len(protected) // 2] ^= 1
    outer["protected_manifest"] = base64.b64encode(protected).decode("ascii")
    store.path.write_text(_canonical_json(outer) + "\n", encoding="utf-8")
    with pytest.raises(LocalKeyStoreError, match="cannot be unprotected"):
        store.load_or_create()

    store.path.unlink()
    replacement = store.load_or_create()
    replacement.close()
    manifest = _read_manifest(store.path, protector)
    noncanonical = json.dumps(manifest, indent=2, sort_keys=False).encode("utf-8")
    outer = json.loads(store.path.read_text(encoding="utf-8"))
    outer["protected_manifest"] = base64.b64encode(protector.protect(noncanonical)).decode("ascii")
    store.path.write_text(_canonical_json(outer) + "\n", encoding="utf-8")
    with pytest.raises(LocalKeyStoreError, match="not canonical"):
        store.load_or_create()


def test_stale_rotation_expectations_detect_rolled_back_keyring(tmp_path: Path) -> None:
    protector = _ReversibleTestProtector()
    store = LocalKeyStore(root=tmp_path / "rollback", protector=protector)
    first = store.load_or_create()
    generation_one_document = store.path.read_bytes()
    first.close()
    second = store.rotate(expected_current_version=1, expected_generation=1)
    assert second.generation == 2
    second.close()

    store.path.write_bytes(generation_one_document)

    with pytest.raises(LocalKeyStoreError, match="changed before rotation"):
        store.rotate(expected_current_version=2, expected_generation=2)

    rolled_back = store.load_or_create()
    try:
        # The database anchor compares this exposed generation and rejects the rollback.
        assert rolled_back.generation == 1
        assert rolled_back.current_version == 1
    finally:
        rolled_back.close()


def test_rotation_requires_matching_generation_and_version(tmp_path: Path) -> None:
    store = LocalKeyStore(
        root=tmp_path / "rotation-cas",
        protector=_ReversibleTestProtector(),
    )
    ring = store.load_or_create()
    ring.close()

    with pytest.raises(LocalKeyStoreError, match="changed before rotation"):
        store.rotate(expected_current_version=1, expected_generation=2)
    with pytest.raises(LocalKeyStoreError, match="changed before rotation"):
        store.rotate(expected_current_version=2, expected_generation=1)


def test_concurrent_first_start_creates_one_stable_keyring(tmp_path: Path) -> None:
    root = tmp_path / "concurrent-keys"

    def load_current_key() -> bytes:
        ring = LocalKeyStore(root=root, protector=_ReversibleTestProtector()).load_or_create()
        try:
            return bytes(ring.current_key)
        finally:
            ring.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        keys = tuple(executor.map(lambda _: load_current_key(), range(2)))

    assert keys[0] == keys[1]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI is platform-specific.")
def test_windows_dpapi_round_trip() -> None:
    protector = WindowsDpapiKeyProtector()
    plaintext = hashlib.sha256(b"ephemeral-dpapi-test").digest()

    protected = protector.protect(plaintext)

    assert plaintext not in protected
    assert protector.unprotect(protected) == plaintext


def _read_manifest(path: Path, protector: _ReversibleTestProtector) -> dict[str, Any]:
    outer = json.loads(path.read_text(encoding="utf-8"))
    protected = base64.b64decode(outer["protected_manifest"], validate=True)
    manifest = json.loads(protector.unprotect(protected))
    assert isinstance(manifest, dict)
    return manifest


def _write_manifest(
    path: Path,
    protector: _ReversibleTestProtector,
    manifest: dict[str, Any],
) -> None:
    outer = json.loads(path.read_text(encoding="utf-8"))
    canonical = _canonical_json(manifest).encode("utf-8")
    outer["protected_manifest"] = base64.b64encode(protector.protect(canonical)).decode("ascii")
    path.write_text(_canonical_json(outer) + "\n", encoding="utf-8")


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
