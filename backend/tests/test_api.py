"""End-to-end tests for the first local backend slice."""

from __future__ import annotations

from uuid import UUID, uuid4

from fastapi.testclient import TestClient


def _turn_payload(*, execution_mode: str = "local_deterministic") -> dict[str, str]:
    return {
        "conversation_id": str(uuid4()),
        "message_id": str(uuid4()),
        "content": "Hallo JARVIS",
        "input_mode": "text",
        "execution_mode": execution_mode,
    }


def test_health_requires_the_per_start_session(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    denied = client.get("/api/v1/health")
    assert denied.status_code == 401
    assert denied.json()["code"] == "JARVIS-2401"

    response = client.get("/api/v1/health", headers=session_headers)
    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "jarvis-backend",
        "version": "0.1.0",
        "ai_mode": "local-deterministic",
    }
    UUID(response.headers["X-Correlation-ID"])
    assert response.headers["Cache-Control"] == "no-store"


def test_local_turn_is_deterministic_and_policy_traced(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    payload = _turn_payload()
    correlation_id = uuid4()
    headers = {**session_headers, "X-Correlation-ID": str(correlation_id)}

    first = client.post("/api/v1/conversation/turn", json=payload, headers=headers)
    second = client.post("/api/v1/conversation/turn", json=payload, headers=headers)

    assert first.status_code == 200
    assert first.json() == second.json()
    body = first.json()
    assert body["correlation_id"] == str(correlation_id)
    assert body["provider_id"] == "local-test"
    assert body["model_id"] == "jarvis-deterministic-v1"
    assert body["output_text"].endswith("Hallo JARVIS")
    assert body["policy"] == {
        "policy_id": "m1.chat.baseline",
        "policy_version": "1.1.0",
        "decision": "allow",
        "capability": "ai.chat.local",
    }


def test_cloud_intent_is_denied_before_adapter_execution(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    response = client.post(
        "/api/v1/conversation/turn",
        json=_turn_payload(execution_mode="cloud"),
        headers=session_headers,
    )

    assert response.status_code == 403
    assert response.json()["code"] == "JARVIS-2403"


def test_undocumented_and_blank_input_is_rejected(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    extra_payload = {**_turn_payload(), "unexpected": "value"}
    extra = client.post(
        "/api/v1/conversation/turn",
        json=extra_payload,
        headers=session_headers,
    )
    assert extra.status_code == 422
    assert "unexpected" in extra.json()["fields"]

    blank_payload = {**_turn_payload(), "content": "   \n"}
    blank = client.post(
        "/api/v1/conversation/turn",
        json=blank_payload,
        headers=session_headers,
    )
    assert blank.status_code == 422
    assert "content" in blank.json()["fields"]


def test_runtime_shutdown_requires_session_and_supervision(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    unauthenticated = client.post("/api/v1/runtime/shutdown")
    assert unauthenticated.status_code == 401

    unsupervised = client.post(
        "/api/v1/runtime/shutdown",
        headers=session_headers,
    )
    assert unsupervised.status_code == 503
    assert unsupervised.json()["code"] == "JARVIS-2503"


def test_supervised_runtime_shutdown_invokes_the_bound_callback(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    requested: list[bool] = []
    client.app.state.request_runtime_shutdown = lambda: requested.append(True)

    response = client.post(
        "/api/v1/runtime/shutdown",
        headers=session_headers,
    )

    assert response.status_code == 204
    assert response.content == b""
    assert requested == [True]
