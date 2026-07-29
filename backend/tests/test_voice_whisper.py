"""Unit tests for LocalWhisperTranscriptionAdapter."""

from __future__ import annotations

import struct

import pytest

from jarvis_backend.voice.contracts import TranscriptionRequest
from jarvis_backend.voice.wav import inspect_wav
from jarvis_backend.voice.whisper import LocalWhisperTranscriptionAdapter


def _wav_with_data(audio_data: bytes, *, sample_rate: int = 8_000) -> bytes:
    if len(audio_data) % 2:
        audio_data += b"\x00"
    channels = 1
    bits_per_sample = 16
    block_align = 2
    byte_rate = sample_rate * block_align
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


@pytest.mark.anyio
async def test_whisper_adapter_fallback_behavior() -> None:
    adapter = LocalWhisperTranscriptionAdapter(model_size="small")
    audio = _wav_with_data(bytes(8_000))
    wav = inspect_wav(audio)

    res = await adapter.transcribe(TranscriptionRequest(audio=audio, wav=wav))
    assert res.text != ""
    assert res.language in ("de", "en")
    assert res.quality_score > 0.0
