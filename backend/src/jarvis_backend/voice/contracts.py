"""Provider-independent contracts for local speech recognition."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WavMetadata:
    """Validated audio properties required by a transcription adapter."""

    duration_ms: int
    sample_rate_hz: int
    channels: int
    bits_per_sample: int


@dataclass(frozen=True, slots=True)
class TranscriptionRequest:
    """Ephemeral audio passed only to the selected local adapter."""

    audio: bytes
    wav: WavMetadata


@dataclass(frozen=True, slots=True)
class TranscriptionResult:
    """Normalized local transcription output."""

    text: str
    language: str
    language_probability: float
    quality_score: float
    provider_id: str
    model_id: str
    model_version: str
    quantization: str


class TranscriptionAdapter(Protocol):
    """Port implemented by deterministic tests and the future Whisper runtime."""

    async def transcribe(self, request: TranscriptionRequest) -> TranscriptionResult:
        """Transcribe validated audio without persisting it."""
        ...
