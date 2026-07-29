"""Persistence-level tests for nonce uniqueness and append-only audit structure."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from jarvis_backend.persistence.integrity import (
    AuditIntegrityKeyRing,
    QuestIntegrityKeyRing,
)
from jarvis_backend.persistence.ledger import (
    audit_event_sha256,
    quest_event_sha256,
)
from jarvis_backend.persistence.sqlite import (
    LocalDatabase,
    LocalDatabaseError,
    SqliteNonceRegistry,
)

_NOW = "2026-07-29T12:00:00+00:00"
_SHA_A = bytes([1]) * 32
_SHA_B = bytes([2]) * 32
_AUDIT_INTEGRITY = AuditIntegrityKeyRing({1: bytes([9]) * 32})
_QUEST_INTEGRITY = QuestIntegrityKeyRing({1: bytes([8]) * 32})


def _insert_audit(
    connection: sqlite3.Connection,
    *,
    audit_id: str,
    sequence: int,
    previous_event_sha256: bytes | None,
    previous_event_hmac: bytes | None,
) -> tuple[bytes, bytes]:
    row: dict[str, object] = {
        "audit_id": audit_id,
        "sequence": sequence,
        "occurred_at": _NOW,
        "actor_id": "actor:test",
        "correlation_id": "correlation:test",
        "event_type": "test.event",
        "resource_type": "test_resource",
        "resource_id": "resource:test",
        "result": "success",
        "risk_classification": "low",
        "policy_id": None,
        "policy_version": None,
        "previous_event_sha256": previous_event_sha256,
        "integrity_key_version": 1,
        "previous_event_hmac": previous_event_hmac,
        "encrypted_metadata": None,
        "metadata_nonce": None,
        "metadata_key_version": None,
        "metadata_aad_sha256": None,
    }
    event_sha256 = audit_event_sha256(row)
    event_hmac = _AUDIT_INTEGRITY.calculate(
        key_version=1,
        sequence=sequence,
        previous_event_hmac=previous_event_hmac,
        event_sha256=event_sha256,
    )
    connection.execute(
        """
        insert into audit_events (
          audit_id,
          sequence,
          occurred_at,
          actor_id,
          correlation_id,
          event_type,
          resource_type,
          resource_id,
          result,
          risk_classification,
          previous_event_sha256,
          event_sha256,
          integrity_key_version,
          previous_event_hmac,
          event_hmac
        ) values (?, ?, ?, 'actor:test', 'correlation:test', 'test.event',
          'test_resource', 'resource:test', 'success', 'low', ?, ?, 1, ?, ?)
        """,
        (
            audit_id,
            sequence,
            _NOW,
            previous_event_sha256,
            event_sha256,
            previous_event_hmac,
            event_hmac,
        ),
    )
    return event_sha256, event_hmac


def test_sqlite_nonce_registry_rejects_reuse_and_mutation(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())
    with database.open() as connection, database.open_nonce_registry() as registry:
        nonce = bytes(range(12))

        assert registry.claim(key_version=1, nonce=nonce, binding_sha256=_SHA_A)
        assert not registry.claim(key_version=1, nonce=nonce, binding_sha256=_SHA_B)
        assert registry.claim(key_version=2, nonce=nonce, binding_sha256=_SHA_B)
        connection.execute("begin immediate")
        connection.execute("create table nonce_transaction_probe (value integer)")
        connection.execute("rollback")
        assert (
            connection.execute(
                """
            select count(*)
              from encryption_nonces
             where nonce = ?
            """,
                (nonce,),
            ).fetchone()[0]
            == 2
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "update encryption_nonces set binding_sha256 = ? where key_version = 1",
                (_SHA_B,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("delete from encryption_nonces where key_version = 1")

        connection.execute("begin immediate")
        transactional_registry = SqliteNonceRegistry(connection)
        with pytest.raises(LocalDatabaseError, match="dedicated connection"):
            transactional_registry.claim(
                key_version=3,
                nonce=nonce,
                binding_sha256=_SHA_A,
            )
        connection.execute("rollback")


def test_audit_chain_is_ordered_append_only_and_structurally_verified(
    tmp_path: Path,
) -> None:
    database = LocalDatabase(
        root=(tmp_path / "data").resolve(),
        audit_integrity=_AUDIT_INTEGRITY,
    )
    with database.open() as connection:
        first_sha256, first_hmac = _insert_audit(
            connection,
            audit_id="audit-1",
            sequence=1,
            previous_event_sha256=None,
            previous_event_hmac=None,
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit(
                connection,
                audit_id="audit-gap",
                sequence=3,
                previous_event_sha256=first_sha256,
                previous_event_hmac=first_hmac,
            )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit(
                connection,
                audit_id="audit-wrong-parent",
                sequence=2,
                previous_event_sha256=_SHA_B,
                previous_event_hmac=first_hmac,
            )
        _insert_audit(
            connection,
            audit_id="audit-2",
            sequence=2,
            previous_event_sha256=first_sha256,
            previous_event_hmac=first_hmac,
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "update audit_events set result = 'failure' where audit_id = 'audit-1'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("delete from audit_events where audit_id = 'audit-1'")

        database.verify(connection)
        connection.execute(
            "update audit_chain_head set last_event_hmac = ? where singleton_id = 1",
            (first_hmac,),
        )
        with pytest.raises(LocalDatabaseError, match="chain head"):
            database.verify(connection)


def test_populated_audit_requires_the_dpapi_derived_integrity_keyring(
    tmp_path: Path,
) -> None:
    root = (tmp_path / "data").resolve()
    database = LocalDatabase(root=root, audit_integrity=_AUDIT_INTEGRITY)
    with database.open() as connection:
        _insert_audit(
            connection,
            audit_id="audit-1",
            sequence=1,
            previous_event_sha256=None,
            previous_event_hmac=None,
        )

    with pytest.raises(LocalDatabaseError, match="integrity keys"):
        LocalDatabase(root=root).open()


def test_ledger_hmac_keys_are_domain_separated() -> None:
    master_keys = {1: bytes([7]) * 32}
    audit = AuditIntegrityKeyRing.from_master_keys(master_keys)
    quest = QuestIntegrityKeyRing.from_master_keys(master_keys)

    audit_hmac = audit.calculate(
        key_version=1,
        sequence=1,
        previous_event_hmac=None,
        event_sha256=_SHA_A,
    )
    quest_hmac = quest.calculate(
        key_version=1,
        sequence=1,
        previous_event_hmac=None,
        event_sha256=_SHA_A,
        stream_id="quest-a",
    )

    assert audit_hmac != quest_hmac


def test_optional_encrypted_tuples_are_all_or_nothing(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())
    with database.open() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit_with_partial_metadata(connection)

        connection.execute(
            """
            insert into outbox_events (
              outbox_id, aggregate_type, aggregate_id, event_type, sequence, status,
              available_at, created_at, encrypted_payload, payload_nonce,
              payload_key_version, payload_aad_sha256
            ) values (
              'outbox-1', 'test', 'aggregate-1', 'test.event', 1, 'failed', ?, ?,
              zeroblob(16), zeroblob(12), 1, zeroblob(32)
            )
            """,
            (_NOW, _NOW),
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                insert into dead_letters (
                  dead_letter_id, outbox_id, failure_code, failed_at, retry_count,
                  encrypted_failure
                ) values ('dead-1', 'outbox-1', 'TEST_FAILURE', ?, 1, zeroblob(16))
                """,
                (_NOW,),
            )


def test_quest_event_stream_is_hmac_verified_and_append_only(tmp_path: Path) -> None:
    database = LocalDatabase(
        root=(tmp_path / "data").resolve(),
        quest_integrity=_QUEST_INTEGRITY,
    )
    quest_id = "quest-integrity"
    with database.open() as connection:
        _insert_minimal_quest(connection, quest_id)
        first_sha256, first_hmac = _insert_quest_event(
            connection,
            quest_id=quest_id,
            event_id="event-1",
            sequence=1,
            previous_event_sha256=None,
            previous_event_hmac=None,
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_quest_event(
                connection,
                quest_id=quest_id,
                event_id="event-gap",
                sequence=3,
                previous_event_sha256=first_sha256,
                previous_event_hmac=first_hmac,
            )
        _insert_quest_event(
            connection,
            quest_id=quest_id,
            event_id="event-2",
            sequence=2,
            previous_event_sha256=first_sha256,
            previous_event_hmac=first_hmac,
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "update quest_events set event_type = 'tampered' where event_id = 'event-1'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("delete from quest_events where event_id = 'event-1'")
        database.verify(connection)


def test_audit_verification_recomputes_the_stored_row_digest(tmp_path: Path) -> None:
    database = LocalDatabase(
        root=(tmp_path / "data").resolve(),
        audit_integrity=_AUDIT_INTEGRITY,
    )
    with database.open() as connection:
        _insert_audit(
            connection,
            audit_id="audit-tamper",
            sequence=1,
            previous_event_sha256=None,
            previous_event_hmac=None,
        )
        connection.execute("drop trigger audit_events_reject_update")
        connection.execute(
            "update audit_events set actor_id = 'actor:tampered' where audit_id = 'audit-tamper'"
        )

        with pytest.raises(LocalDatabaseError, match="row digest"):
            database.verify(connection)


def test_quest_verification_recomputes_the_stored_row_digest(tmp_path: Path) -> None:
    database = LocalDatabase(
        root=(tmp_path / "data").resolve(),
        quest_integrity=_QUEST_INTEGRITY,
    )
    with database.open() as connection:
        _insert_minimal_quest(connection, "quest-tamper")
        _insert_quest_event(
            connection,
            quest_id="quest-tamper",
            event_id="event-tamper",
            sequence=1,
            previous_event_sha256=None,
            previous_event_hmac=None,
        )
        connection.execute("drop trigger quest_events_reject_update")
        connection.execute(
            "update quest_events set event_type = 'quest.tampered' where event_id = 'event-tamper'"
        )

        with pytest.raises(LocalDatabaseError, match="row digest"):
            database.verify(connection)


class _AcceptingCheckpointVerifier:
    def __init__(self) -> None:
        self.verified_ids: list[str] = []

    def verify(self, row: dict[str, object]) -> None:
        self.verified_ids.append(str(row["checkpoint_id"]))


class _RejectingCheckpointVerifier:
    def verify(self, row: dict[str, object]) -> None:
        del row
        raise ValueError("invalid signature")


def test_populated_quest_checkpoints_require_a_trusted_verifier(tmp_path: Path) -> None:
    root = (tmp_path / "data").resolve()
    with LocalDatabase(root=root).open() as connection:
        _insert_minimal_quest(connection, "quest-checkpoint")
        _insert_checkpoint(connection, quest_id="quest-checkpoint")

    with pytest.raises(LocalDatabaseError, match="trusted checkpoint verifier"):
        LocalDatabase(root=root).open()

    with pytest.raises(LocalDatabaseError, match="cryptographic verification"):
        LocalDatabase(
            root=root,
            checkpoint_verifier=_RejectingCheckpointVerifier(),
        ).open()

    verifier = _AcceptingCheckpointVerifier()
    with LocalDatabase(root=root, checkpoint_verifier=verifier).open():
        pass
    assert verifier.verified_ids == ["checkpoint-1"]


def _insert_minimal_quest(connection: sqlite3.Connection, quest_id: str) -> None:
    connection.execute(
        """
        insert into quests (
          quest_id, owner_identity, quest_type, schema_version, project_id, state,
          projection_version, event_sequence, checkpoint_version, approval_status,
          expiration_status, audit_correlation_id, objective_sha256, state_sha256,
          encrypted_state, state_nonce, state_key_version, state_aad_sha256, created_at,
          last_transition_at, updated_at
        ) values (
          ?, 'windows:test-user', 'test', '1.0', 'project:test', 'draft',
          0, 0, 0, 'not_required', 'no_expiration', 'correlation:test', ?, ?,
          zeroblob(16), zeroblob(12), 1, zeroblob(32), ?, ?, ?
        )
        """,
        (quest_id, _SHA_A, _SHA_A, _NOW, _NOW, _NOW),
    )


def _insert_quest_event(
    connection: sqlite3.Connection,
    *,
    quest_id: str,
    event_id: str,
    sequence: int,
    previous_event_sha256: bytes | None,
    previous_event_hmac: bytes | None,
) -> tuple[bytes, bytes]:
    row: dict[str, object] = {
        "event_id": event_id,
        "quest_id": quest_id,
        "sequence": sequence,
        "event_type": "quest.test",
        "idempotency_key": f"idempotency:{event_id}",
        "occurred_at": _NOW,
        "previous_event_sha256": previous_event_sha256,
        "integrity_key_version": 1,
        "previous_event_hmac": previous_event_hmac,
        "encrypted_payload": bytes(16),
        "payload_nonce": bytes(12),
        "payload_key_version": 1,
        "payload_aad_sha256": bytes(32),
    }
    event_sha256 = quest_event_sha256(row)
    event_hmac = _QUEST_INTEGRITY.calculate(
        key_version=1,
        sequence=sequence,
        previous_event_hmac=previous_event_hmac,
        event_sha256=event_sha256,
        stream_id=quest_id,
    )
    connection.execute(
        """
        insert into quest_events (
          event_id, quest_id, sequence, event_type, idempotency_key, occurred_at,
          previous_event_sha256, event_sha256, integrity_key_version,
          previous_event_hmac, event_hmac, encrypted_payload, payload_nonce,
          payload_key_version, payload_aad_sha256
        ) values (
          ?, ?, ?, 'quest.test', ?, ?, ?, ?, 1, ?, ?, zeroblob(16),
          zeroblob(12), 1, zeroblob(32)
        )
        """,
        (
            event_id,
            quest_id,
            sequence,
            f"idempotency:{event_id}",
            _NOW,
            previous_event_sha256,
            event_sha256,
            previous_event_hmac,
            event_hmac,
        ),
    )
    return event_sha256, event_hmac


def _insert_checkpoint(connection: sqlite3.Connection, *, quest_id: str) -> None:
    connection.execute(
        """
        insert into quest_checkpoints (
          checkpoint_id, schema_version, quest_id, checkpoint_version,
          last_event_sequence, last_event_sha256, state_sha256,
          approval_status, captured_runtime_id, safe_boundary,
          event_chain_verified, verification_state_sha256, verifier_version,
          verifier_runtime_id, verified_at, verified, integrity_algorithm,
          canonicalization, proof_content_sha256, signing_key_id,
          signature_algorithm, proof_signature, created_at, encrypted_snapshot,
          snapshot_nonce, snapshot_key_version, snapshot_aad_sha256
        ) values (
          'checkpoint-1', '1.0', ?, 1, 0, ?, ?, 'not_required',
          'runtime:capture', 1, 1, ?, 'test-verifier-1',
          'runtime:verify', ?, 1, 'sha256', 'jarvis-json-v1', ?,
          'test-signing-key', 'ed25519', zeroblob(64), ?, zeroblob(16),
          zeroblob(12), 1, zeroblob(32)
        )
        """,
        (quest_id, _SHA_A, _SHA_A, _SHA_A, _NOW, _SHA_A, _NOW),
    )


def _insert_audit_with_partial_metadata(connection: sqlite3.Connection) -> None:
    row: dict[str, object] = {
        "audit_id": "audit-partial",
        "sequence": 1,
        "occurred_at": _NOW,
        "actor_id": "actor:test",
        "correlation_id": "correlation:test",
        "event_type": "test.event",
        "resource_type": "test_resource",
        "resource_id": "resource:test",
        "result": "success",
        "risk_classification": "low",
        "policy_id": None,
        "policy_version": None,
        "previous_event_sha256": None,
        "integrity_key_version": 1,
        "previous_event_hmac": None,
        "encrypted_metadata": bytes(16),
        "metadata_nonce": None,
        "metadata_key_version": None,
        "metadata_aad_sha256": None,
    }
    event_sha256 = audit_event_sha256(row)
    event_hmac = _AUDIT_INTEGRITY.calculate(
        key_version=1,
        sequence=1,
        previous_event_hmac=None,
        event_sha256=event_sha256,
    )
    connection.execute(
        """
        insert into audit_events (
          audit_id, sequence, occurred_at, actor_id, correlation_id, event_type,
          resource_type, resource_id, result, risk_classification, event_sha256,
          integrity_key_version, event_hmac, encrypted_metadata
        ) values (
          'audit-partial', 1, ?, 'actor:test', 'correlation:test', 'test.event',
          'test_resource', 'resource:test', 'success', 'low', ?, 1, ?, zeroblob(16)
        )
        """,
        (_NOW, event_sha256, event_hmac),
    )
