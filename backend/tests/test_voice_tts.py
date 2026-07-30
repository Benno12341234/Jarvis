"""Unit tests for Local TTS Synthesis Adapter and Service."""

from __future__ import annotations

import pytest

from jarvis_backend.voice.tts import (
    DeterministicTtsAdapter,
    LocalTtsService,
    SynthesisRequest,
)
from jarvis_backend.voice.wav import inspect_wav


@pytest.mark.anyio
async def test_deterministic_tts_adapter_synthesize() -> None:
    adapter = DeterministicTtsAdapter()
    req = SynthesisRequest(text="Hallo JARVIS!", voice_id="de_DE-male-local")
    res = await adapter.synthesize(req)

    assert res.format == "audio/wav"
    assert res.sample_rate_hz == 16000
    assert res.duration_ms >= 250
    assert res.voice_id == "de_DE-male-local"
    assert len(res.audio_bytes) > 44

    # Verify WAV header validity with inspect_wav
    metadata = inspect_wav(res.audio_bytes)
    assert metadata.sample_rate_hz == 16000
    assert metadata.channels == 1
    assert metadata.bits_per_sample == 16


@pytest.mark.anyio
async def test_local_tts_service_synthesize() -> None:
    service = LocalTtsService()
    res = await service.synthesize("Jarvis Backend Test Speech")

    assert res.provider_id == "deterministic-tts"
    assert res.duration_ms >= 250
    assert res.audio_bytes[:4] == b"RIFF"
