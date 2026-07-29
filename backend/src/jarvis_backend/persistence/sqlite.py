"""Hardened local SQLite connection and hash-verified migration runner."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from jarvis_backend.persistence.integrity import (
    AuditIntegrityKeyRing,
    LedgerIntegrityError,
    QuestIntegrityKeyRing,
)
from jarvis_backend.persistence.ledger import (
    LedgerDigestError,
    audit_event_sha256,
    quest_event_sha256,
)

_MIGRATION_NAME = re.compile(r"^[0-9]{4}_[a-z0-9_]+$")
_WAL_SAFE_VERSION = (3, 51, 3)
_WINDOWS_REPARSE_POINT_ATTRIBUTE = 0x400


class LocalDatabaseError(RuntimeError):
    """Raised when the local database cannot be opened or verified safely."""


class CheckpointRowVerifier(Protocol):
    """Cryptographically authenticate a persisted Quest checkpoint row."""

    def verify(self, row: dict[str, object]) -> None:
        """Raise when the checkpoint proof or bound state is not trusted."""


@dataclass(frozen=True, slots=True)
class SQLiteRuntimeState:
    sqlite_version: str
    journal_mode: str
    foreign_keys: bool
    synchronous: int


class SqliteNonceRegistry:
    """Durably reserve nonces on a connection dedicated to nonce claims."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        owns_connection: bool = False,
    ) -> None:
        self._connection = connection
        self._owns_connection = owns_connection
        self._closed = False

    def claim(self, *, key_version: int, nonce: bytes, binding_sha256: bytes) -> bool:
        if key_version < 1 or len(nonce) != 12 or len(binding_sha256) != 32:
            raise LocalDatabaseError("The encryption nonce claim is invalid.")
        if self._closed:
            raise LocalDatabaseError("The encryption nonce registry is closed.")
        if self._connection.in_transaction:
            raise LocalDatabaseError(
                "Nonce claims require their dedicated connection outside a transaction."
            )
        claimed_at = datetime.now(UTC).isoformat()
        try:
            self._connection.execute("begin immediate")
            self._connection.execute(
                """
                insert into encryption_nonces (
                  key_version,
                  nonce,
                  binding_sha256,
                  claimed_at
                ) values (?, ?, ?, ?)
                """,
                (key_version, nonce, binding_sha256, claimed_at),
            )
            self._connection.execute("commit")
            return True
        except sqlite3.IntegrityError as exc:
            with suppress(sqlite3.Error):
                self._connection.execute("rollback")
            existing = self._connection.execute(
                """
                select 1
                  from encryption_nonces
                 where key_version = ? and nonce = ?
                """,
                (key_version, nonce),
            ).fetchone()
            if existing is not None:
                return False
            raise LocalDatabaseError("The encryption nonce claim was rejected.") from exc
        except sqlite3.Error as exc:
            with suppress(sqlite3.Error):
                self._connection.execute("rollback")
            raise LocalDatabaseError("The encryption nonce claim could not be persisted.") from exc

    def close(self) -> None:
        if self._closed:
            return
        if self._owns_connection:
            self._connection.close()
        self._closed = True

    def __enter__(self) -> SqliteNonceRegistry:
        if self._closed:
            raise LocalDatabaseError("The encryption nonce registry is closed.")
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class LocalDatabase:
    """Own hardened SQLite connections beneath a fixed approved root."""

    def __init__(
        self,
        *,
        root: Path,
        filename: str = "jarvis.db",
        audit_integrity: AuditIntegrityKeyRing | None = None,
        quest_integrity: QuestIntegrityKeyRing | None = None,
        checkpoint_verifier: CheckpointRowVerifier | None = None,
    ) -> None:
        if not root.is_absolute():
            raise LocalDatabaseError("The local database root must be absolute.")
        if Path(filename).name != filename or not filename.endswith(".db"):
            raise LocalDatabaseError("The local database filename is invalid.")
        lexical_root = Path(os.path.abspath(root))
        _reject_reparse_chain(lexical_root)
        self._root = lexical_root.resolve(strict=False)
        self._path = self._root / filename
        self._migrations = Path(__file__).with_name("migrations")
        self._audit_integrity = audit_integrity
        self._quest_integrity = quest_integrity
        self._checkpoint_verifier = checkpoint_verifier

    @property
    def path(self) -> Path:
        return self._path

    def open(self) -> sqlite3.Connection:
        self._root.mkdir(parents=True, exist_ok=True)
        _reject_reparse_chain(self._root)
        _reject_unsafe_database_file(self._path, allow_missing=True)
        connection = sqlite3.connect(
            self._path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        connection.row_factory = sqlite3.Row
        try:
            self._configure(connection)
            self._ensure_migration_table(connection)
            self._apply_migrations(connection)
            self.verify(connection)
        except Exception:
            connection.close()
            raise
        return connection

    def open_nonce_registry(self) -> SqliteNonceRegistry:
        """Open an independently committed nonce-claim connection."""

        return SqliteNonceRegistry(self.open(), owns_connection=True)

    def runtime_state(self, connection: sqlite3.Connection) -> SQLiteRuntimeState:
        return SQLiteRuntimeState(
            sqlite_version=str(connection.execute("select sqlite_version()").fetchone()[0]),
            journal_mode=str(connection.execute("pragma journal_mode").fetchone()[0]).lower(),
            foreign_keys=bool(connection.execute("pragma foreign_keys").fetchone()[0]),
            synchronous=int(connection.execute("pragma synchronous").fetchone()[0]),
        )

    def verify(self, connection: sqlite3.Connection) -> None:
        state = self.runtime_state(connection)
        expected_journal = (
            "wal" if _version_tuple(state.sqlite_version) >= _WAL_SAFE_VERSION else "delete"
        )
        if not state.foreign_keys:
            raise LocalDatabaseError("SQLite foreign-key enforcement is disabled.")
        if state.synchronous != 2:
            raise LocalDatabaseError("SQLite synchronous mode is not FULL.")
        if state.journal_mode != expected_journal:
            raise LocalDatabaseError("SQLite journal mode does not match the approved runtime.")
        integrity = str(connection.execute("pragma quick_check").fetchone()[0])
        if integrity != "ok":
            raise LocalDatabaseError("SQLite quick integrity verification failed.")
        violations = tuple(connection.execute("pragma foreign_key_check"))
        if violations:
            raise LocalDatabaseError("SQLite foreign-key verification failed.")
        self._verify_migration_hashes(connection)
        self._verify_audit_chain_structure(connection)
        self._verify_quest_event_chains(connection)
        self._verify_quest_checkpoints(connection)

    def _configure(self, connection: sqlite3.Connection) -> None:
        connection.execute("pragma trusted_schema=off")
        connection.execute("pragma foreign_keys=on")
        connection.execute("pragma recursive_triggers=on")
        connection.execute("pragma secure_delete=on")
        connection.execute("pragma temp_store=memory")
        connection.execute("pragma busy_timeout=5000")
        connection.execute("pragma synchronous=full")
        journal = "wal" if sqlite3.sqlite_version_info >= _WAL_SAFE_VERSION else "delete"
        actual = str(connection.execute(f"pragma journal_mode={journal}").fetchone()[0]).lower()
        if actual != journal:
            raise LocalDatabaseError("SQLite refused the approved journal mode.")

    def _ensure_migration_table(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            create table if not exists schema_migrations (
              migration_id text primary key,
              migration_sha256 blob not null check (length(migration_sha256) = 32),
              applied_at text not null
            ) strict
            """
        )

    def _migration_files(self) -> Iterable[Path]:
        return sorted(
            path
            for path in self._migrations.glob("[0-9][0-9][0-9][0-9]_*.sql")
            if not path.name.endswith(".down.sql")
        )

    def _apply_migrations(self, connection: sqlite3.Connection) -> None:
        applied = {
            str(row["migration_id"]): bytes(row["migration_sha256"])
            for row in connection.execute(
                "select migration_id, migration_sha256 from schema_migrations"
            )
        }
        for path in self._migration_files():
            migration_id = path.stem
            if not _MIGRATION_NAME.fullmatch(migration_id):
                raise LocalDatabaseError(f"Invalid migration identifier: {migration_id}")
            sql = path.read_text(encoding="utf-8")
            digest = hashlib.sha256(sql.encode("utf-8")).digest()
            if migration_id in applied:
                if applied[migration_id] != digest:
                    raise LocalDatabaseError(f"Migration hash mismatch: {migration_id}")
                continue
            applied_at = datetime.now(UTC).isoformat()
            digest_hex = digest.hex()
            applied_at_sql = applied_at.replace("'", "''")
            migration_sql = (
                "begin immediate;\n"
                f"{sql}\n"
                "insert into schema_migrations "
                "(migration_id, migration_sha256, applied_at) values "
                f"('{migration_id}', x'{digest_hex}', '{applied_at_sql}');\n"
                "commit;\n"
            )
            try:
                connection.executescript(migration_sql)
            except sqlite3.Error as exc:
                with suppress(sqlite3.Error):
                    connection.execute("rollback")
                raise LocalDatabaseError(f"Migration failed: {migration_id}") from exc

    def _verify_migration_hashes(self, connection: sqlite3.Connection) -> None:
        expected = {
            path.stem: hashlib.sha256(path.read_bytes()).digest()
            for path in self._migration_files()
        }
        rows = tuple(
            connection.execute(
                "select migration_id, migration_sha256 from schema_migrations order by migration_id"
            )
        )
        actual = {str(row[0]): bytes(row[1]) for row in rows}
        if actual != expected:
            raise LocalDatabaseError("The local migration history is incomplete or modified.")

    def _verify_audit_chain_structure(self, connection: sqlite3.Connection) -> None:
        head = connection.execute(
            """
            select last_sequence, last_event_sha256, last_event_hmac
              from audit_chain_head
             where singleton_id = 1
            """
        ).fetchone()
        if head is None:
            raise LocalDatabaseError("The audit chain head is missing.")
        rows = tuple(
            connection.execute(
                """
                select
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
                  policy_id,
                  policy_version,
                  integrity_key_version,
                  previous_event_sha256,
                  event_sha256,
                  previous_event_hmac,
                  event_hmac,
                  encrypted_metadata,
                  metadata_nonce,
                  metadata_key_version,
                  metadata_aad_sha256
                from audit_events
                order by sequence
                """
            )
        )
        previous_sha256: bytes | None = None
        previous_hmac: bytes | None = None
        for expected_sequence, row in enumerate(rows, start=1):
            if int(row["sequence"]) != expected_sequence:
                raise LocalDatabaseError("The audit event sequence is not contiguous.")
            stored_previous_sha256 = (
                None
                if row["previous_event_sha256"] is None
                else bytes(row["previous_event_sha256"])
            )
            stored_previous_hmac = (
                None if row["previous_event_hmac"] is None else bytes(row["previous_event_hmac"])
            )
            if stored_previous_sha256 != previous_sha256 or stored_previous_hmac != previous_hmac:
                raise LocalDatabaseError("The audit event chain is structurally invalid.")
            previous_sha256 = bytes(row["event_sha256"])
            previous_hmac = bytes(row["event_hmac"])
            try:
                calculated_sha256 = audit_event_sha256(dict(row))
            except LedgerDigestError as exc:
                raise LocalDatabaseError("An audit event cannot be hashed canonically.") from exc
            if calculated_sha256 != previous_sha256:
                raise LocalDatabaseError("An audit event row digest does not match its contents.")
            if self._audit_integrity is None:
                raise LocalDatabaseError(
                    "Audit integrity keys are required when audit records exist."
                )
            try:
                self._audit_integrity.verify(
                    key_version=int(row["integrity_key_version"]),
                    sequence=expected_sequence,
                    previous_event_hmac=stored_previous_hmac,
                    event_sha256=previous_sha256,
                    event_hmac=previous_hmac,
                )
            except LedgerIntegrityError as exc:
                raise LocalDatabaseError("Audit event HMAC verification failed.") from exc
        if (
            int(head["last_sequence"]) != len(rows)
            or (None if head["last_event_sha256"] is None else bytes(head["last_event_sha256"]))
            != previous_sha256
            or (None if head["last_event_hmac"] is None else bytes(head["last_event_hmac"]))
            != previous_hmac
        ):
            raise LocalDatabaseError("The audit chain head does not match the event ledger.")

    def _verify_quest_event_chains(self, connection: sqlite3.Connection) -> None:
        quest_rows = tuple(
            connection.execute(
                """
                select
                  q.quest_id,
                  q.event_sequence,
                  h.last_sequence,
                  h.last_event_sha256,
                  h.last_event_hmac
                from quests q
                left join quest_event_heads h on h.quest_id = q.quest_id
                order by q.quest_id
                """
            )
        )
        heads: dict[str, sqlite3.Row] = {}
        for row in quest_rows:
            quest_id = str(row["quest_id"])
            if row["last_sequence"] is None:
                raise LocalDatabaseError("A Quest event chain head is missing.")
            if int(row["event_sequence"]) != int(row["last_sequence"]):
                raise LocalDatabaseError("A Quest projection does not match its event chain head.")
            heads[quest_id] = row

        previous_by_quest: dict[str, tuple[int, bytes | None, bytes | None]] = {}
        rows = tuple(
            connection.execute(
                """
                select
                  event_id,
                  quest_id,
                  sequence,
                  event_type,
                  idempotency_key,
                  occurred_at,
                  integrity_key_version,
                  previous_event_sha256,
                  event_sha256,
                  previous_event_hmac,
                  event_hmac,
                  encrypted_payload,
                  payload_nonce,
                  payload_key_version,
                  payload_aad_sha256
                from quest_events
                order by quest_id, sequence
                """
            )
        )
        for row in rows:
            quest_id = str(row["quest_id"])
            prior_sequence, prior_sha256, prior_hmac = previous_by_quest.get(
                quest_id,
                (0, None, None),
            )
            sequence = int(row["sequence"])
            stored_previous_sha256 = (
                None
                if row["previous_event_sha256"] is None
                else bytes(row["previous_event_sha256"])
            )
            stored_previous_hmac = (
                None if row["previous_event_hmac"] is None else bytes(row["previous_event_hmac"])
            )
            if (
                sequence != prior_sequence + 1
                or stored_previous_sha256 != prior_sha256
                or stored_previous_hmac != prior_hmac
            ):
                raise LocalDatabaseError("A Quest event chain is structurally invalid.")
            event_sha256 = bytes(row["event_sha256"])
            event_hmac = bytes(row["event_hmac"])
            try:
                calculated_sha256 = quest_event_sha256(dict(row))
            except LedgerDigestError as exc:
                raise LocalDatabaseError("A Quest event cannot be hashed canonically.") from exc
            if calculated_sha256 != event_sha256:
                raise LocalDatabaseError("A Quest event row digest does not match its contents.")
            if self._quest_integrity is None:
                raise LocalDatabaseError(
                    "Quest integrity keys are required when Quest events exist."
                )
            try:
                self._quest_integrity.verify(
                    key_version=int(row["integrity_key_version"]),
                    sequence=sequence,
                    previous_event_hmac=stored_previous_hmac,
                    event_sha256=event_sha256,
                    event_hmac=event_hmac,
                    stream_id=quest_id,
                )
            except LedgerIntegrityError as exc:
                raise LocalDatabaseError("Quest event HMAC verification failed.") from exc
            previous_by_quest[quest_id] = (sequence, event_sha256, event_hmac)

        for quest_id, head in heads.items():
            final_sequence, final_event_sha256, final_event_hmac = previous_by_quest.get(
                quest_id,
                (0, None, None),
            )
            if (
                int(head["last_sequence"]) != final_sequence
                or (None if head["last_event_sha256"] is None else bytes(head["last_event_sha256"]))
                != final_event_sha256
                or (None if head["last_event_hmac"] is None else bytes(head["last_event_hmac"]))
                != final_event_hmac
            ):
                raise LocalDatabaseError(
                    "A Quest event chain head does not match its event ledger."
                )

    def _verify_quest_checkpoints(self, connection: sqlite3.Connection) -> None:
        rows = tuple(
            connection.execute(
                """
                select *
                  from quest_checkpoints
                 order by quest_id, checkpoint_version
                """
            )
        )
        if rows and self._checkpoint_verifier is None:
            raise LocalDatabaseError(
                "A trusted checkpoint verifier is required when Quest checkpoints exist."
            )
        if self._checkpoint_verifier is None:
            return
        for row in rows:
            try:
                self._checkpoint_verifier.verify(dict(row))
            except Exception as exc:
                raise LocalDatabaseError(
                    "Quest checkpoint cryptographic verification failed."
                ) from exc


def _version_tuple(version: str) -> tuple[int, int, int]:
    try:
        parts = tuple(int(part) for part in version.split("."))
    except ValueError as exc:
        raise LocalDatabaseError("SQLite returned an invalid version.") from exc
    if len(parts) < 3:
        raise LocalDatabaseError("SQLite returned an incomplete version.")
    return parts[0], parts[1], parts[2]


def _reject_reparse_chain(path: Path) -> None:
    current = path
    existing: list[Path] = []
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
            raise LocalDatabaseError("The local database path cannot be inspected safely.") from exc
        attributes = getattr(details, "st_file_attributes", 0)
        if stat.S_ISLNK(details.st_mode) or attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE:
            raise LocalDatabaseError("Reparse points are not permitted for local persistence.")


def _reject_unsafe_database_file(path: Path, *, allow_missing: bool) -> None:
    try:
        details = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return
        raise LocalDatabaseError("The local database file is missing.") from None
    except OSError as exc:
        raise LocalDatabaseError("The local database file cannot be inspected safely.") from exc
    attributes = getattr(details, "st_file_attributes", 0)
    if stat.S_ISLNK(details.st_mode) or attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE:
        raise LocalDatabaseError("Reparse points are not permitted for local persistence.")
    if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
        raise LocalDatabaseError("The local database must be one regular file.")
