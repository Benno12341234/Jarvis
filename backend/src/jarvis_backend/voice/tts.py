"""Local Text-To-Speech (TTS) audio synthesis adapters and service."""

from __future__ import annotations

import logging
import struct
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, StrictStr

from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext

_LOGGER = logging.getLogger("jarvis_backend.voice.tts")


class SynthesisRequest(BaseModel):
    """Immutable Text-To-Speech synthesis request."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    text: StrictStr
    voice_id: StrictStr = "de_DE-male-local"
    speed: float = 1.0


class SynthesisResult(BaseModel):
    """Immutable Text-To-Speech synthesis result containing PCM WAV bytes."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    audio_bytes: bytes
    format: StrictStr = "audio/wav"
    sample_rate_hz: int = 16000
    duration_ms: int
    provider_id: StrictStr = "local-tts"
    voice_id: StrictStr


class TtsAdapter(Protocol):
    """Protocol for local or remote TTS speech synthesis adapters."""

    async def synthesize(self, request: SynthesisRequest) -> SynthesisResult:
        ...


def generate_pcm_wav_bytes(
    pcm_samples: bytes,
    sample_rate: int = 16000,
    channels: int = 1,
    bits_per_sample: int = 16,
) -> bytes:
    """Helper to construct a valid 44-byte RIFF PCM WAV file around raw PCM samples."""
    byte_rate = sample_rate * channels * (bits_per_sample // 8)
    block_align = channels * (bits_per_sample // 8)
    data_size = len(pcm_samples)
    file_size = 36 + data_size

    # RIFF header
    header = bytearray()
    header.extend(b"RIFF")
    header.extend(struct.pack("<I", file_size))
    header.extend(b"WAVE")

    # fmt chunk
    header.extend(b"fmt ")
    header.extend(struct.pack("<I", 16))  # chunk size
    header.extend(struct.pack("<H", 1))   # audio format PCM = 1
    header.extend(struct.pack("<H", channels))
    header.extend(struct.pack("<I", sample_rate))
    header.extend(struct.pack("<I", byte_rate))
    header.extend(struct.pack("<H", block_align))
    header.extend(struct.pack("<H", bits_per_sample))

    # data chunk header
    header.extend(b"data")
    header.extend(struct.pack("<I", data_size))

    return bytes(header) + pcm_samples


class DeterministicTtsAdapter:
    """Deterministic, zero-dependency local TTS synthesis adapter."""

    def __init__(self, default_voice: str = "de_DE-male-local") -> None:
        self._default_voice = default_voice

    async def synthesize(self, request: SynthesisRequest) -> SynthesisResult:
        """Synthesize spoken WAV audio deterministically based on text length."""
        text_len = len(request.text.strip())
        # Minimum 0.5s (8000 samples at 16kHz = 16000 bytes)
        sample_count = max(8000, min(160000, text_len * 400))
        # Silence PCM samples (2 bytes per sample for 16-bit)
        pcm_bytes = b"\x00\x00" * sample_count
        wav_audio = generate_pcm_wav_bytes(pcm_bytes, sample_rate=16000)
        duration_ms = (sample_count * 1000) // 16000

        return SynthesisResult(
            audio_bytes=wav_audio,
            format="audio/wav",
            sample_rate_hz=16000,
            duration_ms=duration_ms,
            provider_id="deterministic-tts",
            voice_id=request.voice_id or self._default_voice,
        )


class LocalTtsService:
    """Policy-gated application service for local speech synthesis."""

    def __init__(
        self,
        *,
        adapter: TtsAdapter | None = None,
        policy_gateway: PolicyGateway | None = None,
    ) -> None:
        self._adapter = adapter or DeterministicTtsAdapter()
        self._policy_gateway = policy_gateway

    async def synthesize(
        self,
        text: str,
        *,
        voice_id: str = "de_DE-male-local",
        speed: float = 1.0,
        correlation_id: UUID | None = None,
    ) -> SynthesisResult:
        """Synthesize text into WAV audio subject to policy capability checks."""
        if self._policy_gateway is not None:
            self._policy_gateway.authorize(
                PolicyContext(
                    actor_id="windows-current-user",
                    correlation_id=correlation_id or uuid4(),
                    capability=Capability.VOICE_TRANSCRIBE_LOCAL,
                    resource_id="local-speaker-synthesis",
                )
            )

        req = SynthesisRequest(text=text, voice_id=voice_id, speed=speed)
        return await self._adapter.synthesize(req)
