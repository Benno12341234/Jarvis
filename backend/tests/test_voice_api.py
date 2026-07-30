"""HTTP boundary tests for local voice transcription."""

from __future__ import annotations

import struct
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from jarvis_backend.api.routes.voice import MAXIMUM_AUDIO_BYTES


def _pcm_wav(
    duration_ms: int,
    *,
    sample_rate: int = 16_000,
    channels: int = 1,
    bits_per_sample: int = 16,
) -> bytes:
    bytes_per_sample = bits_per_sample // 8
    frame_count = (sample_rate * duration_ms) // 1_000
    block_align = channels * bytes_per_sample
    byte_rate = sample_rate * block_align
    audio_data = bytes(frame_count * block_align)
    return (
        struct.pack(
            "<4sI4s4sIHHIIHH4sI",
            b"RIFF",
            36 + len(audio_data),
            b"WAVE",
            b"fmt ",
            16,
            1,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
            b"data",
            len(audio_data),
        )
        + audio_data
    )


def _voice_headers(
    session_headers: dict[str, str],
    *,
    correlation_id: UUID | None = None,
    content_type: str = "audio/wav",
) -> dict[str, str]:
    headers = {**session_headers, "Content-Type": content_type}
    if correlation_id is not None:
        headers["X-Correlation-ID"] = str(correlation_id)
    return headers


def test_voice_transcription_requires_the_per_start_session(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(500),
        headers={"Content-Type": "audio/wav"},
    )

    assert response.status_code == 401
    assert response.json()["code"] == "JARVIS-2401"


def test_valid_wav_is_transcribed_locally_with_policy_evidence(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    correlation_id = uuid4()
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(500),
        headers=_voice_headers(session_headers, correlation_id=correlation_id),
    )

    assert response.status_code == 200
    body = response.json()
    UUID(body["id"])
    assert response.headers["X-Correlation-ID"] == str(correlation_id)
    assert response.headers["Cache-Control"] == "no-store"
    assert body == {
        "id": body["id"],
        "text": "Lokale deterministische Testtranskription.",
        "language": "de",
        "language_probability": 0.99,
        "quality_score": 0.99,
        "requires_manual_confirmation": False,
        "duration_ms": 500,
        "model": {
            "provider_id": "local-test",
            "model_id": "jarvis-deterministic-transcriber",
            "model_version": "1.0.0",
            "quantization": "none",
        },
        "policy_evidence": {
            "policy_id": "m1.chat.baseline",
            "policy_version": "1.1.0",
            "decision": "allow",
            "capability": "voice.transcribe.local",
            "matched_rule_ids": ["allow-local-voice-transcription"],
            "reason_code": "explicit_allow",
        },
    }


@pytest.mark.parametrize(
    "content_type",
    ["application/octet-stream", "audio/x-wav", "audio/wav; charset=binary"],
)
def test_content_type_must_be_exactly_audio_wav(
    client: TestClient,
    session_headers: dict[str, str],
    content_type: str,
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(500),
        headers=_voice_headers(session_headers, content_type=content_type),
    )

    assert response.status_code == 415
    assert response.json()["code"] == "JARVIS-2423"


def test_encoded_audio_body_is_rejected(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(500),
        headers={
            **_voice_headers(session_headers),
            "Content-Encoding": "gzip",
        },
    )

    assert response.status_code == 415
    assert response.json()["code"] == "JARVIS-2423"


def test_audio_body_is_limited_to_eight_mib(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=bytes(MAXIMUM_AUDIO_BYTES + 1),
        headers=_voice_headers(session_headers),
    )

    assert response.status_code == 413
    assert response.json()["code"] == "JARVIS-2424"


@pytest.mark.parametrize(
    "audio",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"not-a-wave-file", id="not-wave"),
        pytest.param(
            _pcm_wav(500).replace(b"RIFF", b"NOPE", 1),
            id="invalid-riff",
        ),
        pytest.param(
            _pcm_wav(500).replace(b"WAVE", b"NOPE", 1),
            id="invalid-wave",
        ),
        pytest.param(_pcm_wav(500)[:-1], id="truncated"),
    ],
)
def test_malformed_riff_wave_is_rejected(
    client: TestClient,
    session_headers: dict[str, str],
    audio: bytes,
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=audio,
        headers=_voice_headers(session_headers),
    )

    assert response.status_code == 422
    assert response.json()["code"] == "JARVIS-2425"


@pytest.mark.parametrize("duration_ms", [200, 60_100])
def test_duration_must_be_between_quarter_and_sixty_seconds(
    client: TestClient,
    session_headers: dict[str, str],
    duration_ms: int,
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(duration_ms),
        headers=_voice_headers(session_headers),
    )

    assert response.status_code == 422
    assert response.json()["code"] == "JARVIS-2426"


@pytest.mark.parametrize("duration_ms", [250, 60_000])
def test_duration_limits_are_inclusive(
    client: TestClient,
    session_headers: dict[str, str],
    duration_ms: int,
) -> None:
    response = client.post(
        "/api/v1/voice/transcriptions",
        content=_pcm_wav(duration_ms),
        headers=_voice_headers(session_headers),
    )

    assert response.status_code == 200
    assert response.json()["duration_ms"] == duration_ms


def test_speech_synthesis_api(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    response = client.post(
        "/api/v1/voice/synthesis",
        headers=session_headers,
        json={"text": "Synthesize this sentence.", "voice_id": "de_DE-male-local"},
    )
    assert response.status_code == 200
    assert response.headers["content-type"] == "audio/wav"
    assert response.content[:4] == b"RIFF"
    assert len(response.content) > 44
