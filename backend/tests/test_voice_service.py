"""Orchestration, concurrency, and privacy tests for local transcription."""

from __future__ import annotations

import asyncio
import io
import logging
import struct
from hashlib import sha256
from uuid import uuid4

import pytest

from jarvis_backend.observability.logging import SafeJsonFormatter
from jarvis_backend.policy.engine import DeterministicPolicyEngine, load_default_policy
from jarvis_backend.policy.gateway import CapabilityManager, PolicyGateway
from jarvis_backend.policy.models import Capability
from jarvis_backend.voice.contracts import TranscriptionRequest, TranscriptionResult
from jarvis_backend.voice.errors import VoiceTranscriptionBusyError
from jarvis_backend.voice.service import VoiceTranscriptionService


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


def _gateway() -> PolicyGateway:
    return PolicyGateway(
        DeterministicPolicyEngine(load_default_policy()),
        CapabilityManager(available=frozenset({Capability.VOICE_TRANSCRIBE_LOCAL})),
    )


class _LowQualityAdapter:
    async def transcribe(self, request: TranscriptionRequest) -> TranscriptionResult:
        del request
        return TranscriptionResult(
            text="manual review required",
            language="en",
            language_probability=0.70,
            quality_score=0.79,
            provider_id="local-test",
            model_id="low-quality-test",
            model_version="1.0.0",
            quantization="none",
        )


def test_low_quality_requires_manual_confirmation() -> None:
    async def scenario() -> None:
        service = VoiceTranscriptionService(_LowQualityAdapter(), _gateway())
        response = await service.transcribe(
            _wav_with_data(bytes(8_000)),
            correlation_id=uuid4(),
        )
        assert response.requires_manual_confirmation is True
        assert response.quality_score == 0.79

    asyncio.run(scenario())


def test_only_one_transcription_can_run_at_a_time() -> None:
    async def scenario() -> None:
        started = asyncio.Event()
        release = asyncio.Event()

        class BlockingAdapter:
            async def transcribe(
                self,
                request: TranscriptionRequest,
            ) -> TranscriptionResult:
                del request
                started.set()
                await release.wait()
                return TranscriptionResult(
                    text="completed",
                    language="en",
                    language_probability=1.0,
                    quality_score=1.0,
                    provider_id="local-test",
                    model_id="blocking-test",
                    model_version="1.0.0",
                    quantization="none",
                )

        service = VoiceTranscriptionService(BlockingAdapter(), _gateway())
        audio = _wav_with_data(bytes(8_000))
        first = asyncio.create_task(service.transcribe(audio, correlation_id=uuid4()))
        await started.wait()

        with pytest.raises(VoiceTranscriptionBusyError):
            await service.transcribe(audio, correlation_id=uuid4())

        release.set()
        await first

    asyncio.run(scenario())


def test_transcription_log_excludes_audio_transcript_and_audio_hash() -> None:
    async def scenario() -> None:
        private_audio_marker = b"private-audio-marker"
        audio = _wav_with_data(private_audio_marker * 400)
        expected_hash = sha256(audio, usedforsecurity=False).hexdigest()
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(SafeJsonFormatter())
        logger = logging.getLogger("jarvis_backend.voice")
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        try:
            service = VoiceTranscriptionService(_LowQualityAdapter(), _gateway())
            await service.transcribe(audio, correlation_id=uuid4())
        finally:
            logger.removeHandler(handler)

        log_output = stream.getvalue()
        assert "private-audio-marker" not in log_output
        assert "manual review required" not in log_output
        assert expected_hash not in log_output

    asyncio.run(scenario())
