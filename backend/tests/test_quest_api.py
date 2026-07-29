"""Integration tests for FastAPI Quest routes."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from jarvis_backend.main import create_app
from jarvis_backend.persistence.crypto import AesGcmFieldCipher, InMemoryNonceRegistry
from jarvis_backend.persistence.integrity import QuestIntegrityKeyRing
from jarvis_backend.persistence.sqlite import LocalDatabase
from jarvis_backend.quest.service import QuestService

TEST_TOKEN = "test-session-token-that-is-long-enough-for-validation-0001"  # noqa: S105


@pytest.fixture
def test_app(tmp_path: Path) -> TestClient:
    key_material = bytes(range(32))
    cipher = AesGcmFieldCipher(key_material, key_version=1, nonce_registry=InMemoryNonceRegistry())
    integrity = QuestIntegrityKeyRing({1: bytes([8]) * 32})
    database = LocalDatabase(root=(tmp_path / "data").resolve(), quest_integrity=integrity)

    quest_service = QuestService(
        database=database,
        cipher=cipher,
        quest_integrity=integrity,
        runtime_id=uuid4(),
    )

    app = create_app(session_token=TEST_TOKEN)
    app.state.quest_service = quest_service

    return TestClient(app)


def test_quest_api_create_and_get(test_app: TestClient) -> None:
    headers = {"X-JARVIS-Session": TEST_TOKEN}
    create_res = test_app.post(
        "/api/v1/quests",
        headers=headers,
        json={
            "owner_identity": "user:test",
            "quest_type": "automated_task",
            "objective": "Build durable quest API endpoints",
        },
    )
    assert create_res.status_code == 201
    data = create_res.json()
    quest_id = data["record"]["quest_id"]
    assert data["record"]["state"] == "draft"

    get_res = test_app.get(f"/api/v1/quests/{quest_id}", headers=headers)
    assert get_res.status_code == 200
    assert get_res.json()["record"]["quest_id"] == quest_id


def test_quest_api_transition(test_app: TestClient) -> None:
    headers = {"X-JARVIS-Session": TEST_TOKEN}
    create_res = test_app.post(
        "/api/v1/quests",
        headers=headers,
        json={
            "owner_identity": "user:test",
            "quest_type": "automated_task",
            "objective": "Transition test",
        },
    )
    quest_id = create_res.json()["record"]["quest_id"]

    trans_res = test_app.post(
        f"/api/v1/quests/{quest_id}/transition",
        headers=headers,
        json={"requested_state": "awaiting_approval"},
    )
    assert trans_res.status_code == 200
    assert trans_res.json()["record"]["state"] == "awaiting_approval"


def test_quest_api_recovery_scan(test_app: TestClient) -> None:
    headers = {"X-JARVIS-Session": TEST_TOKEN}
    scan_res = test_app.post(
        "/api/v1/quests/recovery/scan",
        headers=headers,
    )
    assert scan_res.status_code == 200
    assert "decisions" in scan_res.json()
