"""Static safety checks for the additive encrypted-sync migration."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_MIGRATION = (
    _ROOT / "supabase" / "migrations" / "20260729124315_expand_jarvis_sync_object_types.sql"
)
_ROLLBACK = (
    _ROOT / "supabase" / "rollbacks" / "20260729124315_expand_jarvis_sync_object_types.rollback.sql"
)
_NEW_TYPES = {
    "agent_message",
    "project_graph_revision",
    "quest",
    "quest_checkpoint",
    "quest_event",
    "security_finding",
}


def test_sync_migration_extends_ciphertext_vocabulary_only() -> None:
    sql = _MIGRATION.read_text(encoding="utf-8").lower()

    assert "create table" not in sql
    assert "create policy" not in sql
    assert "grant " not in sql
    assert "jarvis_api.sync_records" in sql
    assert "jarvis_api.sync_tombstones" in sql
    assert set(re.findall(r"'([a-z_]+)'", sql)) >= _NEW_TYPES
    assert "xnoiazfiofnhvgxgkpgs" in sql
    assert "angelpilot" in sql


def test_sync_migration_has_refusal_first_rollback() -> None:
    sql = _ROLLBACK.read_text(encoding="utf-8").lower()

    assert "raise exception" in sql
    assert "delete from" not in sql
    assert set(re.findall(r"'([a-z_]+)'", sql)) >= _NEW_TYPES
