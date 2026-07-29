"""Tests for local SQLite hardening and migration integrity."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from jarvis_backend.persistence.sqlite import LocalDatabase, LocalDatabaseError

_NOW = "2026-07-29T00:00:00+00:00"
_SHA256 = bytes([0xA5]) * 32
_NONCE = bytes([0x5A]) * 12
_MIGRATIONS = Path(__file__).parents[1] / "src" / "jarvis_backend" / "persistence" / "migrations"


def _insert_quest(
    connection: sqlite3.Connection,
    *,
    quest_id: str,
    state: str = "ready",
) -> None:
    connection.execute(
        """
        insert into quests (
          quest_id, owner_identity, quest_type, schema_version, project_id, state,
          projection_version, event_sequence, checkpoint_version, approval_status,
          expiration_status, current_operation_sha256, audit_correlation_id,
          objective_sha256, state_sha256, encrypted_state, state_nonce,
          state_key_version, state_aad_sha256, created_at, last_transition_at,
          updated_at
        ) values (
          ?, 'windows:test-user', 'test', '1.0', 'project-a', ?, 0, 0, 0,
          'not_required', 'no_expiration', ?, ?, ?, ?, zeroblob(16), ?, 1, ?, ?, ?, ?
        )
        """,
        (
            quest_id,
            state,
            _SHA256,
            f"correlation:{quest_id}",
            _SHA256,
            _SHA256,
            _NONCE,
            _SHA256,
            _NOW,
            _NOW,
            _NOW,
        ),
    )


def _insert_effect_intent(
    connection: sqlite3.Connection,
    *,
    intent_id: str,
    quest_id: str,
    tool_call_id: str,
    effect_class: str = "idempotent",
    approval_required: bool = False,
    approval_grant_id: str | None = None,
) -> None:
    connection.execute(
        """
        insert into quest_effect_intents (
          intent_id, schema_version, quest_id, step_id, tool_call_id, tool_id,
          workflow_version, capability, resource_id, effect_class, parameter_sha256,
          idempotency_key, policy_decision_id, policy_id, policy_version,
          authorization_runtime_id, approval_required, approval_grant_id,
          dispatch_state, created_at
        ) values (
          :intent_id, '1.0', :quest_id, 'step-1', :tool_call_id, 'tool:test',
          'workflow-v1', 'Test.Execute', 'resource:test', :effect_class, :sha256,
          :idempotency_key, 'decision-1', 'policy-1', '1.0', 'runtime-1',
          :approval_required, :approval_grant_id, 'not_dispatched', :now
        )
        """,
        {
            "intent_id": intent_id,
            "quest_id": quest_id,
            "tool_call_id": tool_call_id,
            "effect_class": effect_class,
            "sha256": _SHA256,
            "idempotency_key": f"idempotency:{intent_id}",
            "approval_required": int(approval_required),
            "approval_grant_id": approval_grant_id,
            "now": _NOW,
        },
    )


def _insert_effect_receipt(
    connection: sqlite3.Connection,
    *,
    receipt_id: str,
    intent_id: str,
    quest_id: str,
    dispatch_event_id: str,
    outcome: str = "succeeded",
) -> None:
    connection.execute(
        """
        insert into quest_effect_receipts (
          receipt_id, schema_version, intent_id, quest_id, dispatch_event_id,
          dispatch_state, outcome, idempotency_confirmed, result_sha256, received_at
        ) values (?, '1.0', ?, ?, ?, 'dispatched', ?, 1, ?, ?)
        """,
        (receipt_id, intent_id, quest_id, dispatch_event_id, outcome, _SHA256, _NOW),
    )


def _insert_quest_outbox(
    connection: sqlite3.Connection,
    *,
    outbox_id: str,
    intent_id: str,
    quest_id: str,
    status: str = "dispatching",
) -> None:
    sequence = int(
        connection.execute(
            "select coalesce(max(sequence), 0) + 1 from quest_outbox where quest_id = ?",
            (quest_id,),
        ).fetchone()[0]
    )
    connection.execute(
        """
        insert into quest_outbox (
          outbox_id, schema_version, quest_id, intent_id, event_type, sequence,
          status, attempt_count, available_at, created_at, encrypted_payload,
          payload_nonce, payload_key_version, payload_aad_sha256
        ) values (
          ?, '1.0', ?, ?, 'quest.effect.dispatch', ?, ?, 0, ?, ?,
          zeroblob(16), ?, 1, ?
        )
        """,
        (outbox_id, quest_id, intent_id, sequence, status, _NOW, _NOW, _NONCE, _SHA256),
    )


def _insert_dispatch_event(
    connection: sqlite3.Connection,
    *,
    dispatch_event_id: str,
    intent_id: str,
    quest_id: str,
    outbox_id: str,
    attempt_number: int = 1,
    dispatch_state: str = "dispatched",
) -> None:
    connection.execute(
        """
        insert into quest_effect_dispatch_events (
          dispatch_event_id, schema_version, intent_id, quest_id, outbox_id,
          attempt_number, dispatch_state, occurred_at, evidence_sha256,
          encrypted_evidence, evidence_nonce, evidence_key_version,
          evidence_aad_sha256
        ) values (
          ?, '1.0', ?, ?, ?, ?, ?, ?, ?, zeroblob(16), ?, 1, ?
        )
        """,
        (
            dispatch_event_id,
            intent_id,
            quest_id,
            outbox_id,
            attempt_number,
            dispatch_state,
            _NOW,
            _SHA256,
            _NONCE,
            _SHA256,
        ),
    )


def _insert_grant_consumption(
    connection: sqlite3.Connection,
    *,
    grant_id: str,
    intent_id: str,
    quest_id: str,
    tool_call_id: str,
) -> None:
    connection.execute(
        """
        insert into grant_consumptions (
          grant_id, schema_version, approval_id, subject_agent_id, quest_id,
          workflow_version, intent_id, tool_call_id, tool_id, effect_class,
          capability, resource_id, parameter_sha256, authorization_epoch,
          expires_at, consumed_at
        ) values (
          ?, '1.0', 'approval-a', 'agent-a', ?, 'workflow-v1', ?, ?,
          'tool:test', 'idempotent', 'Test.Execute', 'resource:test', ?, 1,
          '2026-07-30T00:00:00+00:00', ?
        )
        """,
        (grant_id, quest_id, intent_id, tool_call_id, _SHA256, _NOW),
    )


def _insert_memory_item(
    connection: sqlite3.Connection,
    *,
    memory_id: str,
    version: int = 1,
    access_scope_kind: str = "owner",
    workspace_id: str | None = None,
    project_id: str | None = None,
    quest_id: str | None = None,
    session_id: str | None = None,
) -> None:
    connection.execute(
        """
        insert into memory_items (
          memory_id, version, schema_version, owner_id, memory_type, source_type,
          created_at, updated_at, last_verified_at, confidence_score, sensitivity,
          trust_level, retention_policy_id, retention_mode, expiration_mode,
          related_project_id, related_quest_id, access_scope_kind, workspace_id,
          access_project_id, access_quest_id, session_id, authority, deletion_state,
          content_sha256, encrypted_content, content_nonce, content_key_version,
          content_aad_sha256, encrypted_provenance, provenance_nonce,
          provenance_key_version, provenance_aad_sha256
        ) values (
          :memory_id, :version, '1.0', 'owner-a', 'durable_fact', 'user',
          :now, :now, :now, 8, 'personal', 'user_asserted', 'manual',
          'until_manual_deletion', 'never', :project_id, :quest_id,
          :access_scope_kind, :workspace_id, :project_id, :quest_id, :session_id,
          'context_only', 'active', :sha256, zeroblob(16), :nonce, 1, :sha256,
          zeroblob(16), :nonce, 1, :sha256
        )
        """,
        {
            "memory_id": memory_id,
            "version": version,
            "now": _NOW,
            "project_id": project_id,
            "quest_id": quest_id,
            "access_scope_kind": access_scope_kind,
            "workspace_id": workspace_id,
            "session_id": session_id,
            "sha256": _SHA256,
            "nonce": _NONCE,
        },
    )


def _insert_memory_candidate(
    connection: sqlite3.Connection,
    *,
    candidate_id: str,
    state: str,
    approval_id: str | None = None,
    promoted_memory_id: str | None = None,
    promoted_memory_version: int | None = None,
) -> None:
    connection.execute(
        """
        insert into memory_candidates (
          candidate_id, schema_version, owner_id, memory_type, source_type,
          proposed_at, confidence_score, sensitivity, trust_level, retention_mode,
          expiration_mode, access_scope_kind, authority, content_sha256,
          encrypted_candidate, candidate_nonce, candidate_key_version,
          candidate_aad_sha256, candidate_state, approval_id, promoted_memory_id,
          promoted_memory_version
        ) values (
          :candidate_id, '1.0', 'owner-a', 'durable_fact', 'user', :now, 7,
          'personal', 'user_asserted', 'until_manual_deletion', 'never', 'owner',
          'context_only', :sha256, zeroblob(16), :nonce, 1, :sha256, :state,
          :approval_id, :promoted_memory_id, :promoted_memory_version
        )
        """,
        {
            "candidate_id": candidate_id,
            "now": _NOW,
            "sha256": _SHA256,
            "nonce": _NONCE,
            "state": state,
            "approval_id": approval_id,
            "promoted_memory_id": promoted_memory_id,
            "promoted_memory_version": promoted_memory_version,
        },
    )


def test_local_database_applies_all_foundation_migrations(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        tables = {
            str(row[0])
            for row in connection.execute("select name from sqlite_schema where type = 'table'")
        }
        state = database.runtime_state(connection)

    assert {
        "agent_messages",
        "audit_chain_head",
        "audit_events",
        "encryption_nonces",
        "grant_consumptions",
        "graph_edges",
        "graph_nodes",
        "memory_items",
        "outbox_events",
        "quest_checkpoints",
        "quest_completion_proofs",
        "quest_dead_letters",
        "quest_effect_dispatch_events",
        "quest_effect_intents",
        "quest_effect_receipts",
        "quest_event_heads",
        "quest_events",
        "quest_outbox",
        "quest_step_attempts",
        "quests",
        "schema_migrations",
        "security_findings",
    } <= tables
    assert state.foreign_keys is True
    assert state.synchronous == 2
    expected_journal = "wal" if sqlite3.sqlite_version_info >= (3, 51, 3) else "delete"
    assert state.journal_mode == expected_journal


def test_agent_and_quest_schema_exposes_hardened_contracts(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    expected_columns = {
        "agent_messages": {
            "quest_id",
            "message_timestamp",
            "expires_at",
            "schema_version",
            "idempotency_key",
            "effect_intent_id",
            "tool_call_id",
            "provider_id",
            "interaction_id",
            "response_id",
            "function_call_id",
            "bound_tool_call_id",
            "trust_classification",
        },
        "quests": {
            "schema_version",
            "project_id",
            "state",
            "event_sequence",
            "approval_status",
            "expiration_status",
            "recovery_classification",
            "repository_state_sha256",
        },
        "quest_checkpoints": {
            "last_event_sequence",
            "last_event_sha256",
            "state_sha256",
            "repository_state_sha256",
            "approval_status",
            "captured_runtime_id",
            "current_operation_sha256",
            "safe_boundary",
            "event_chain_verified",
            "verification_state_sha256",
            "verifier_version",
            "verifier_runtime_id",
            "verified_at",
            "verified",
            "proof_content_sha256",
            "signing_key_id",
            "signature_algorithm",
            "proof_signature",
        },
        "quest_effect_intents": {
            "schema_version",
            "tool_call_id",
            "tool_id",
            "workflow_version",
            "provider_id",
            "effect_class",
            "policy_decision_id",
            "authorization_runtime_id",
            "approval_evidence_id",
            "approval_required",
            "approval_grant_id",
            "dispatch_state",
        },
        "grant_consumptions": {
            "schema_version",
            "approval_id",
            "subject_agent_id",
            "quest_id",
            "workflow_version",
            "intent_id",
            "tool_call_id",
            "tool_id",
            "effect_class",
            "capability",
            "resource_id",
            "parameter_sha256",
            "authorization_epoch",
            "expires_at",
            "consumed_at",
        },
        "quest_effect_receipts": {
            "schema_version",
            "quest_id",
            "dispatch_event_id",
            "dispatch_state",
            "outcome",
            "idempotency_confirmed",
            "replay_provider_id",
            "replay_interaction_id",
            "replay_response_id",
            "replay_function_call_id",
            "replay_bound_tool_call_id",
            "received_at",
        },
        "quest_effect_dispatch_events": {
            "schema_version",
            "intent_id",
            "quest_id",
            "outbox_id",
            "attempt_number",
            "dispatch_state",
            "evidence_sha256",
            "encrypted_evidence",
            "evidence_nonce",
            "evidence_key_version",
            "evidence_aad_sha256",
        },
    }

    with database.open() as connection:
        for table, required in expected_columns.items():
            actual = {
                str(row["name"]) for row in connection.execute(f"pragma table_info('{table}')")
            }
            assert required <= actual, f"{table} is missing {sorted(required - actual)}"

        replay_indexes = {
            str(row["name"]) for row in connection.execute("pragma index_list('agent_messages')")
        }
        assert {
            "agent_messages_tool_intent_replay_idx",
            "agent_messages_effect_intent_replay_idx",
            "agent_messages_provider_replay_idx",
        } <= replay_indexes

        unique_intent_indexes = []
        for row in connection.execute("pragma index_list('quest_effect_intents')"):
            if int(row["unique"]) == 1:
                columns = tuple(
                    str(column["name"])
                    for column in connection.execute(f"pragma index_info('{row['name']}')")
                )
                unique_intent_indexes.append(columns)
        assert ("intent_id", "quest_id") in unique_intent_indexes

        receipt_foreign_keys: dict[int, list[tuple[str, str]]] = {}
        for row in connection.execute("pragma foreign_key_list('quest_effect_receipts')"):
            receipt_foreign_keys.setdefault(int(row["id"]), []).append(
                (str(row["from"]), str(row["to"]))
            )
        assert [("intent_id", "intent_id"), ("quest_id", "quest_id")] in (
            sorted(columns) for columns in receipt_foreign_keys.values()
        )


def test_quest_effect_round_trip_and_replay_binding_fail_closed(
    tmp_path: Path,
) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-a")
        _insert_quest(connection, quest_id="quest-b")
        _insert_effect_intent(
            connection,
            intent_id="intent-a",
            quest_id="quest-a",
            tool_call_id="tool-call-a",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-a",
            intent_id="intent-a",
            quest_id="quest-a",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-a",
            intent_id="intent-a",
            quest_id="quest-a",
            outbox_id="outbox-a",
        )
        _insert_effect_receipt(
            connection,
            receipt_id="receipt-a",
            intent_id="intent-a",
            quest_id="quest-a",
            dispatch_event_id="dispatch-a",
        )

        persisted = connection.execute(
            """
            select i.quest_id, i.tool_call_id, i.effect_class, i.dispatch_state,
                   r.outcome, r.idempotency_confirmed
            from quest_effect_intents as i
            join quest_effect_receipts as r
              on r.intent_id = i.intent_id and r.quest_id = i.quest_id
            where i.intent_id = 'intent-a'
            """
        ).fetchone()
        assert persisted is not None
        assert dict(persisted) == {
            "quest_id": "quest-a",
            "tool_call_id": "tool-call-a",
            "effect_class": "idempotent",
            "dispatch_state": "not_dispatched",
            "outcome": "succeeded",
            "idempotency_confirmed": 1,
        }

        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_intent(
                connection,
                intent_id="intent-replay",
                quest_id="quest-b",
                tool_call_id="tool-call-a",
            )

        _insert_effect_intent(
            connection,
            intent_id="intent-cross-quest",
            quest_id="quest-a",
            tool_call_id="tool-call-cross-quest",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-cross-quest",
            intent_id="intent-cross-quest",
            quest_id="quest-a",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-cross-quest",
            intent_id="intent-cross-quest",
            quest_id="quest-a",
            outbox_id="outbox-cross-quest",
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_receipt(
                connection,
                receipt_id="receipt-cross-quest",
                intent_id="intent-cross-quest",
                quest_id="quest-b",
                dispatch_event_id="dispatch-cross-quest",
            )


def test_quest_effect_rejects_conflicting_receipt(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-receipt")
        _insert_effect_intent(
            connection,
            intent_id="intent-receipt",
            quest_id="quest-receipt",
            tool_call_id="tool-call-receipt",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-receipt",
            intent_id="intent-receipt",
            quest_id="quest-receipt",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-receipt",
            intent_id="intent-receipt",
            quest_id="quest-receipt",
            outbox_id="outbox-receipt",
        )
        _insert_effect_receipt(
            connection,
            receipt_id="receipt-succeeded",
            intent_id="intent-receipt",
            quest_id="quest-receipt",
            dispatch_event_id="dispatch-receipt",
            outcome="succeeded",
        )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_receipt(
                connection,
                receipt_id="receipt-conflicting",
                intent_id="intent-receipt",
                quest_id="quest-receipt",
                dispatch_event_id="dispatch-receipt",
                outcome="failed",
            )


def test_quest_effect_dispatch_lifecycle_is_append_only(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-dispatch")
        _insert_effect_intent(
            connection,
            intent_id="intent-dispatch",
            quest_id="quest-dispatch",
            tool_call_id="tool-call-dispatch",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-dispatch",
            intent_id="intent-dispatch",
            quest_id="quest-dispatch",
        )

        intent = connection.execute(
            "select dispatch_state from quest_effect_intents where intent_id = ?",
            ("intent-dispatch",),
        ).fetchone()
        assert intent is not None
        assert intent["dispatch_state"] == "not_dispatched"
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "update quest_effect_intents set dispatch_state = 'dispatched' "
                "where intent_id = 'intent-dispatch'"
            )

        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-failed",
            intent_id="intent-dispatch",
            quest_id="quest-dispatch",
            outbox_id="outbox-dispatch",
            dispatch_state="failed",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-succeeded",
            intent_id="intent-dispatch",
            quest_id="quest-dispatch",
            outbox_id="outbox-dispatch",
            attempt_number=2,
        )

        lifecycle = tuple(
            (int(row["attempt_number"]), str(row["dispatch_state"]))
            for row in connection.execute(
                """
                select attempt_number, dispatch_state
                  from quest_effect_dispatch_events
                 where intent_id = 'intent-dispatch'
                 order by attempt_number
                """
            )
        )
        assert lifecycle == ((1, "failed"), (2, "dispatched"))

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "update quest_effect_dispatch_events set dispatch_state = 'failed' "
                "where dispatch_event_id = 'dispatch-succeeded'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "delete from quest_effect_dispatch_events "
                "where dispatch_event_id = 'dispatch-failed'"
            )

        _insert_effect_receipt(
            connection,
            receipt_id="receipt-dispatch",
            intent_id="intent-dispatch",
            quest_id="quest-dispatch",
            dispatch_event_id="dispatch-succeeded",
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_dispatch_event(
                connection,
                dispatch_event_id="dispatch-after-receipt",
                intent_id="intent-dispatch",
                quest_id="quest-dispatch",
                outbox_id="outbox-dispatch",
                attempt_number=3,
            )


def test_quest_effect_dispatch_requires_outbox_and_dispatched_receipt(
    tmp_path: Path,
) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-outbox")
        _insert_effect_intent(
            connection,
            intent_id="intent-outbox",
            quest_id="quest-outbox",
            tool_call_id="tool-call-outbox",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-pending",
            intent_id="intent-outbox",
            quest_id="quest-outbox",
            status="pending",
        )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_dispatch_event(
                connection,
                dispatch_event_id="dispatch-too-early",
                intent_id="intent-outbox",
                quest_id="quest-outbox",
                outbox_id="outbox-pending",
                dispatch_state="failed",
            )

        connection.execute(
            "update quest_outbox set status = 'dispatching' where outbox_id = ?",
            ("outbox-pending",),
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-failed-outbox",
            intent_id="intent-outbox",
            quest_id="quest-outbox",
            outbox_id="outbox-pending",
            dispatch_state="failed",
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_receipt(
                connection,
                receipt_id="receipt-without-dispatch",
                intent_id="intent-outbox",
                quest_id="quest-outbox",
                dispatch_event_id="dispatch-failed-outbox",
            )

        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-after-failure",
            intent_id="intent-outbox",
            quest_id="quest-outbox",
            outbox_id="outbox-pending",
            attempt_number=2,
        )
        _insert_effect_receipt(
            connection,
            receipt_id="receipt-after-dispatch",
            intent_id="intent-outbox",
            quest_id="quest-outbox",
            dispatch_event_id="dispatch-after-failure",
        )


def test_unknown_non_idempotent_dispatch_cannot_be_retried(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-unknown")
        _insert_effect_intent(
            connection,
            intent_id="intent-unknown",
            quest_id="quest-unknown",
            tool_call_id="tool-call-unknown",
            effect_class="non_idempotent",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-unknown",
            intent_id="intent-unknown",
            quest_id="quest-unknown",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-unknown",
            intent_id="intent-unknown",
            quest_id="quest-unknown",
            outbox_id="outbox-unknown",
            dispatch_state="unknown",
        )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_dispatch_event(
                connection,
                dispatch_event_id="dispatch-unsafe-retry",
                intent_id="intent-unknown",
                quest_id="quest-unknown",
                outbox_id="outbox-unknown",
                attempt_number=2,
                dispatch_state="failed",
            )


def test_approval_grant_can_be_consumed_exactly_once(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-grant")
        connection.execute("begin immediate")
        _insert_effect_intent(
            connection,
            intent_id="intent-grant",
            quest_id="quest-grant",
            tool_call_id="tool-call-grant",
            approval_required=True,
            approval_grant_id="grant-a",
        )
        _insert_grant_consumption(
            connection,
            grant_id="grant-a",
            intent_id="intent-grant",
            quest_id="quest-grant",
            tool_call_id="tool-call-grant",
        )
        connection.execute("commit")

        persisted = connection.execute(
            """
            select i.approval_grant_id, g.approval_id, g.intent_id, g.tool_call_id
              from quest_effect_intents as i
              join grant_consumptions as g
                on g.grant_id = i.approval_grant_id and g.intent_id = i.intent_id
             where i.intent_id = 'intent-grant'
            """
        ).fetchone()
        assert persisted is not None
        assert dict(persisted) == {
            "approval_grant_id": "grant-a",
            "approval_id": "approval-a",
            "intent_id": "intent-grant",
            "tool_call_id": "tool-call-grant",
        }

        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_intent(
                connection,
                intent_id="intent-second-use",
                quest_id="quest-grant",
                tool_call_id="tool-call-second-use",
                approval_required=True,
                approval_grant_id="grant-a",
            )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_grant_consumption(
                connection,
                grant_id="grant-second-use",
                intent_id="intent-grant",
                quest_id="quest-grant",
                tool_call_id="tool-call-grant",
            )


def test_agent_and_quest_enums_reject_unknown_values(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_quest(connection, quest_id="quest-invalid", state="executing")

        _insert_quest(connection, quest_id="quest-valid")

        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_intent(
                connection,
                intent_id="intent-invalid-effect",
                quest_id="quest-valid",
                tool_call_id="tool-call-invalid-effect",
                effect_class="best_effort",
            )

        _insert_effect_intent(
            connection,
            intent_id="intent-valid",
            quest_id="quest-valid",
            tool_call_id="tool-call-valid",
        )
        _insert_quest_outbox(
            connection,
            outbox_id="outbox-valid",
            intent_id="intent-valid",
            quest_id="quest-valid",
        )
        _insert_dispatch_event(
            connection,
            dispatch_event_id="dispatch-valid",
            intent_id="intent-valid",
            quest_id="quest-valid",
            outbox_id="outbox-valid",
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_effect_receipt(
                connection,
                receipt_id="receipt-invalid",
                intent_id="intent-valid",
                quest_id="quest-valid",
                dispatch_event_id="dispatch-valid",
                outcome="probably_succeeded",
            )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                insert into agent_messages (
                  message_id, source_agent_id, target_agent_id, quest_id,
                  correlation_id, message_timestamp, schema_version, payload_type,
                  idempotency_key, trust_classification, integrity_sha256,
                  encrypted_envelope, envelope_nonce, envelope_key_version,
                  envelope_aad_sha256
                ) values (
                  'message-invalid', 'agent-a', 'agent-b', 'quest-valid',
                  'correlation-a', ?, '1.0', 'status', 'message-idempotency-a',
                  'trusted_by_default', ?, zeroblob(16), ?, 1, ?
                )
                """,
                (_NOW, _SHA256, _NONCE, _SHA256),
            )


def test_agent_provider_replay_tuple_is_unique(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-replay")

        def insert_agent_message(message_id: str, idempotency_key: str) -> None:
            connection.execute(
                """
                insert into agent_messages (
                  message_id, source_agent_id, target_agent_id, quest_id,
                  correlation_id, message_timestamp, schema_version, payload_type,
                  idempotency_key, tool_call_id, provider_id, interaction_id,
                  response_id, function_call_id, bound_tool_call_id, trust_classification,
                  integrity_sha256, encrypted_envelope, envelope_nonce,
                  envelope_key_version, envelope_aad_sha256
                ) values (
                  ?, 'agent-a', 'agent-b', 'quest-replay', 'correlation-replay', ?,
                  '1.0', 'tool_intent', ?, 'tool-call-1', 'gemini', 'interaction-1',
                  'response-1', 'function-call-1', 'tool-call-1',
                  'remote_verified', ?, zeroblob(16), ?, 1, ?
                )
                """,
                (message_id, _NOW, idempotency_key, _SHA256, _NONCE, _SHA256),
            )

        insert_agent_message("message-a", "message-idempotency-a")
        with pytest.raises(sqlite3.IntegrityError):
            insert_agent_message("message-b", "message-idempotency-b")


@pytest.mark.parametrize(
    ("scope_kind", "workspace_id", "project_id", "quest_id", "session_id"),
    [
        ("owner", "workspace-a", None, None, None),
        ("workspace", None, None, None, None),
        ("project", None, "project-a", None, None),
        ("quest", "workspace-a", None, "quest-a", None),
        ("session", "workspace-a", "project-a", "quest-a", None),
    ],
)
def test_memory_scope_hierarchy_rejects_missing_or_excess_ancestors(
    tmp_path: Path,
    scope_kind: str,
    workspace_id: str | None,
    project_id: str | None,
    quest_id: str | None,
    session_id: str | None,
) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection, pytest.raises(sqlite3.IntegrityError):
        _insert_memory_item(
            connection,
            memory_id=f"memory-invalid-{scope_kind}",
            access_scope_kind=scope_kind,
            workspace_id=workspace_id,
            project_id=project_id,
            quest_id=quest_id,
            session_id=session_id,
        )


def test_memory_candidate_state_binds_approval_and_promoted_version(
    tmp_path: Path,
) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_memory_item(connection, memory_id="memory-a")
        _insert_memory_candidate(
            connection,
            candidate_id="candidate-staged",
            state="staged",
        )
        _insert_memory_candidate(
            connection,
            candidate_id="candidate-consumed",
            state="consumed",
            approval_id="approval-a",
            promoted_memory_id="memory-a",
            promoted_memory_version=1,
        )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_memory_candidate(
                connection,
                candidate_id="candidate-staged-with-approval",
                state="staged",
                approval_id="approval-should-not-exist",
            )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_memory_candidate(
                connection,
                candidate_id="candidate-consumed-without-approval",
                state="consumed",
                promoted_memory_id="memory-a",
                promoted_memory_version=1,
            )

        with pytest.raises(sqlite3.IntegrityError):
            _insert_memory_candidate(
                connection,
                candidate_id="candidate-wrong-version",
                state="consumed",
                approval_id="approval-b",
                promoted_memory_id="memory-a",
                promoted_memory_version=2,
            )


def test_memory_access_event_is_bound_to_exact_memory_version(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_memory_item(connection, memory_id="memory-versioned")
        connection.execute(
            """
            insert into memory_access_events (
              access_id, memory_id, memory_version, owner_id, access_scope_kind,
              actor_id, accessed_at, purpose_code, correlation_id
            ) values (
              'access-valid', 'memory-versioned', 1, 'owner-a', 'owner', 'actor-a',
              ?, 'chat_context', 'correlation-memory-a'
            )
            """,
            (_NOW,),
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                insert into memory_access_events (
                  access_id, memory_id, memory_version, owner_id, access_scope_kind,
                  actor_id, accessed_at, purpose_code, correlation_id
                ) values (
                  'access-wrong-version', 'memory-versioned', 2, 'owner-a', 'owner',
                  'actor-a', ?, 'chat_context', 'correlation-memory-b'
                )
                """,
                (_NOW,),
            )


def test_security_finding_rejects_unknown_severity(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection, pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            """
            insert into security_findings (
              finding_id, schema_version, fingerprint_algorithm, fingerprint_sha256,
              source_scanner, rule_id, component_id, finding_kind, severity,
              confidence, verification_state, applicability_state, exploitation_state,
              false_positive_status, approval_status, finding_status, first_seen_at,
              last_checked_at, evidence_sha256, encrypted_details, details_nonce,
              details_key_version, details_aad_sha256
            ) values (
              'finding-invalid', 1, 'jarvis-security-finding-v1', ?, 'scanner-a',
              'RULE-1', 'component-a', 'misconfiguration', 'urgent', 8, 'unverified',
              'unknown', 'unknown', 'not_reviewed', 'not_requested', 'open', ?, ?, ?,
              zeroblob(16), ?, 1, ?
            )
            """,
            (_SHA256, _NOW, _NOW, _SHA256, _NONCE, _SHA256),
        )


def test_local_database_rejects_cross_project_graph_edge(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())
    with database.open() as connection:
        for project_id in ("project-a", "project-b"):
            connection.execute(
                """
                insert into graph_projects (
                  project_id, lifecycle_state, encrypted_metadata, metadata_nonce,
                  metadata_key_version, metadata_aad_sha256, created_at, updated_at
                ) values (
                  ?, 'active', zeroblob(16), zeroblob(12), 1, zeroblob(32), ?, ?
                )
                """,
                (project_id, "2026-07-29T00:00:00+00:00", "2026-07-29T00:00:00+00:00"),
            )
        connection.execute(
            """
            insert into graph_nodes (
              node_id, project_id, schema_version, revision, node_type, source_type,
              logical_key_blind_index, fact_mode, review_state, freshness_state,
              trust_class, sensitivity, confidence, created_at, updated_at,
              encrypted_payload, payload_nonce, payload_key_version,
              payload_aad_sha256
            ) values (
              ?, ?, 1, 1, 'file', 'selected_file', ?, 'observed', 'confirmed',
              'current', 'trusted_local', 'internal', 10, ?, ?, zeroblob(16),
              zeroblob(12), 1, zeroblob(32)
            )
            """,
            (
                "node-a",
                "project-a",
                bytes([1]) * 32,
                "2026-07-29T00:00:00+00:00",
                "2026-07-29T00:00:00+00:00",
            ),
        )
        connection.execute(
            """
            insert into graph_nodes (
              node_id, project_id, schema_version, revision, node_type, source_type,
              logical_key_blind_index, fact_mode, review_state, freshness_state,
              trust_class, sensitivity, confidence, created_at, updated_at,
              encrypted_payload, payload_nonce, payload_key_version,
              payload_aad_sha256
            ) values (
              ?, ?, 1, 1, 'file', 'selected_file', ?, 'observed', 'confirmed',
              'current', 'trusted_local', 'internal', 10, ?, ?, zeroblob(16),
              zeroblob(12), 1, zeroblob(32)
            )
            """,
            (
                "node-b",
                "project-b",
                bytes([2]) * 32,
                "2026-07-29T00:00:00+00:00",
                "2026-07-29T00:00:00+00:00",
            ),
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                insert into graph_edges (
                  edge_id, project_id, schema_version, revision, source_node_id,
                  target_node_id, edge_type, direction, fact_mode, review_state,
                  freshness_state, trust_class, sensitivity, confidence, created_at,
                  updated_at, encrypted_provenance, provenance_nonce,
                  provenance_key_version, provenance_aad_sha256
                ) values (
                  'edge-invalid', 'project-a', 1, 1, 'node-a', 'node-b',
                  'depends_on', 'directed', 'observed', 'confirmed', 'current',
                  'trusted_local', 'internal', 10, '2026-07-29T00:00:00+00:00',
                  '2026-07-29T00:00:00+00:00', zeroblob(16), zeroblob(12), 1,
                  zeroblob(32)
                )
                """
            )


def test_local_database_rejects_modified_migration_history(tmp_path: Path) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())
    with database.open() as connection:
        connection.execute(
            "update schema_migrations set migration_sha256 = zeroblob(32) "
            "where migration_id = '0001_audit_outbox'"
        )

    with pytest.raises(LocalDatabaseError):
        database.open()


def test_empty_agent_quest_rollback_preserves_foreign_key_integrity() -> None:
    connection = sqlite3.connect(":memory:", isolation_level=None)
    try:
        connection.execute("pragma foreign_keys=on")
        connection.execute(
            """
            create table schema_migrations (
              migration_id text primary key,
              migration_sha256 blob not null check (length(migration_sha256) = 32),
              applied_at text not null
            ) strict
            """
        )
        connection.executescript((_MIGRATIONS / "0002_agent_quest.sql").read_text(encoding="utf-8"))
        connection.execute(
            """
            insert into schema_migrations (
              migration_id, migration_sha256, applied_at
            ) values ('0002_agent_quest', zeroblob(32), ?)
            """,
            (_NOW,),
        )

        connection.executescript(
            (_MIGRATIONS / "0002_agent_quest.down.sql").read_text(encoding="utf-8")
        )

        remaining = {
            str(row[0])
            for row in connection.execute("select name from sqlite_schema where type = 'table'")
        }
        assert remaining == {"schema_migrations"}
        assert tuple(connection.execute("pragma foreign_key_check")) == ()
        assert connection.execute("select count(*) from schema_migrations").fetchone()[0] == 0
    finally:
        connection.close()


def test_populated_agent_quest_rollback_refuses_without_partial_destruction(
    tmp_path: Path,
) -> None:
    database = LocalDatabase(root=(tmp_path / "data").resolve())

    with database.open() as connection:
        _insert_quest(connection, quest_id="quest-rollback-guard")
        tables_before = {
            str(row[0])
            for row in connection.execute("select name from sqlite_schema where type = 'table'")
        }
        migrations_before = tuple(
            str(row[0])
            for row in connection.execute(
                "select migration_id from schema_migrations order by migration_id"
            )
        )

        with pytest.raises(sqlite3.IntegrityError):
            connection.executescript(
                (_MIGRATIONS / "0002_agent_quest.down.sql").read_text(encoding="utf-8")
            )
        if connection.in_transaction:
            connection.execute("rollback")

        tables_after = {
            str(row[0])
            for row in connection.execute("select name from sqlite_schema where type = 'table'")
        }
        migrations_after = tuple(
            str(row[0])
            for row in connection.execute(
                "select migration_id from schema_migrations order by migration_id"
            )
        )
        assert tables_after == tables_before
        assert migrations_after == migrations_before
        assert (
            connection.execute(
                "select count(*) from quests where quest_id = 'quest-rollback-guard'"
            ).fetchone()[0]
            == 1
        )
        assert tuple(connection.execute("pragma foreign_key_check")) == ()
