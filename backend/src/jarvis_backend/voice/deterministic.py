"""Network-free voice adapter for development and CI."""

from __future__ import annotations

from jarvis_backend.voice.contracts import TranscriptionRequest, TranscriptionResult


class DeterministicTranscriptionAdapter:
    """Return stable metadata without interpreting or retaining audio content."""

    async def transcribe(self, request: TranscriptionRequest) -> TranscriptionResult:
        del request
        return TranscriptionResult(
            text="Lokale deterministische Testtranskription.",
            language="de",
            language_probability=0.99,
            quality_score=0.99,
            provider_id="local-test",
            model_id="jarvis-deterministic-transcriber",
            model_version="1.0.0",
            quantization="none",
        )
