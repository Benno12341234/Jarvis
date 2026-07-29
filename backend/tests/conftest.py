"""Shared API fixtures."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from jarvis_backend.main import create_app

TEST_SESSION_TOKEN = (
    "test-session-token-that-is-long-enough-for-validation-0001"  # noqa: S105
)


@pytest.fixture
def client() -> TestClient:
    app = create_app(session_token=TEST_SESSION_TOKEN)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def session_headers() -> dict[str, str]:
    return {"X-JARVIS-Session": TEST_SESSION_TOKEN}
