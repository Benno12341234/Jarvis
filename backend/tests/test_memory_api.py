"""Integration tests for FastAPI Memory endpoints."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from jarvis_backend.main import create_app
from jarvis_backend.memory.service import AutomatedMemoryService, LocalMemoryService
from jarvis_backend.persistence.crypto import AesGcmFieldCipher, InMemoryNonceRegistry
from jarvis_backend.persistence.sqlite import LocalDatabase

SESSION_TOKEN = "a" * 43


@pytest.fixture
def key_material() -> bytes:
    return bytes(range(32))


@pytest.fixture
def cipher(key_material: bytes) -> AesGcmFieldCipher:
    return AesGcmFieldCipher(key_material, key_version=1, nonce_registry=InMemoryNonceRegistry())


@pytest.fixture
def database(tmp_path: Path) -> LocalDatabase:
    root = (tmp_path / "data").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return LocalDatabase(root=root)


@pytest.fixture
def memory_service(database: LocalDatabase, cipher: AesGcmFieldCipher) -> LocalMemoryService:
    return LocalMemoryService(database, cipher)


@pytest.fixture
def automated_memory_service(memory_service: LocalMemoryService) -> AutomatedMemoryService:
    return AutomatedMemoryService(memory_service=memory_service)


@pytest.fixture
def client(automated_memory_service: AutomatedMemoryService) -> TestClient:
    app = create_app(session_token=SESSION_TOKEN)
    app.state.automated_memory_service = automated_memory_service
    return TestClient(app)


def test_detect_and_confirm_memory_api(client: TestClient) -> None:
    # 1. Detect candidate
    detect_resp = client.post(
        "/api/v1/memory/detect",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
        json={
            "text": "I prefer dark mode in all UI components.",
            "owner_id": "user:bob",
        },
    )
    assert detect_resp.status_code == 201
    detect_data = detect_resp.json()
    candidates = detect_data["candidates"]
    assert len(candidates) == 1
    candidate_id = candidates[0]["candidate_id"]

    # 2. Confirm candidate
    confirm_resp = client.post(
        f"/api/v1/memory/candidates/{candidate_id}/confirm",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
        json={"owner_id": "user:bob"},
    )
    assert confirm_resp.status_code == 200
    confirm_data = confirm_resp.json()
    assert confirm_data["durable_memory"]["content"] == candidates[0]["content"]

    # 3. Query memory
    query_resp = client.get(
        "/api/v1/memory/query?query=dark+mode&owner_id=user:bob",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
    )
    assert query_resp.status_code == 200
    query_data = query_resp.json()
    assert len(query_data) == 1


def test_reject_memory_candidate_api(client: TestClient) -> None:
    detect_resp = client.post(
        "/api/v1/memory/detect",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
        json={
            "text": "Our convention is to use pytest for tests.",
            "owner_id": "user:bob",
        },
    )
    candidates = detect_resp.json()["candidates"]
    candidate_id = candidates[0]["candidate_id"]

    reject_resp = client.post(
        f"/api/v1/memory/candidates/{candidate_id}/reject",
        headers={"X-JARVIS-Session": SESSION_TOKEN},
        json={"owner_id": "user:bob"},
    )
    assert reject_resp.status_code == 204
