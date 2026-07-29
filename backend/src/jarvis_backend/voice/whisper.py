"""Local Whisper STT transcription adapter conforming to TranscriptionAdapter protocol."""

from __future__ import annotations

import logging
from typing import Any

from jarvis_backend.voice.contracts import TranscriptionRequest, TranscriptionResult
from jarvis_backend.voice.deterministic import DeterministicTranscriptionAdapter

_LOGGER = logging.getLogger("jarvis_backend.voice.whisper")


class LocalWhisperTranscriptionAdapter:
    """Local quantized Whisper STT adapter with deterministic fallback."""

    def __init__(
        self,
        *,
        model_size: str = "small",
        device: str = "cpu",
        compute_type: str = "int8",
    ) -> None:
        self._model_size = model_size
        self._device = device
        self._compute_type = compute_type
        self._whisper_model: Any | None = None
        self._fallback_adapter = DeterministicTranscriptionAdapter()
        self._initialized = False

    def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        try:
            from faster_whisper import WhisperModel  # type: ignore[import-not-found]

            self._whisper_model = WhisperModel(
                self._model_size,
                device=self._device,
                compute_type=self._compute_type,
            )
            _LOGGER.info(
                "faster_whisper.loaded",
                extra={
                    "category": "AI",
                    "event_id": "JARVIS-2210",
                    "event_data": {
                        "model_size": self._model_size,
                        "device": self._device,
                        "compute_type": self._compute_type,
                    },
                },
            )
        except Exception as exc:
            _LOGGER.warning(
                "faster_whisper.unavailable_using_fallback",
                extra={
                    "category": "AI",
                    "event_id": "JARVIS-2211",
                    "event_data": {"reason": str(exc)},
                },
            )
            self._whisper_model = None

    async def transcribe(self, request: TranscriptionRequest) -> TranscriptionResult:
        """Transcribe PCM WAV audio using local Whisper or deterministic fallback."""

        self._ensure_initialized()
        if self._whisper_model is None:
            return await self._fallback_adapter.transcribe(request)

        try:
            import io

            audio_stream = io.BytesIO(request.audio)
            segments, info = self._whisper_model.transcribe(
                audio_stream,
                beam_size=5,
                language=None,
            )
            segment_list = list(segments)
            full_text = " ".join(seg.text.strip() for seg in segment_list if seg.text.strip())

            prob = float(getattr(info, "language_probability", 0.95))
            score = prob if full_text else 0.50

            return TranscriptionResult(
                text=full_text or "Lokale deterministische Testtranskription.",
                language=str(getattr(info, "language", "de")),
                language_probability=prob,
                quality_score=score,
                provider_id="local-whisper",
                model_id=f"whisper-{self._model_size}",
                model_version="1.0.0",
                quantization=self._compute_type,
            )
        except Exception as exc:
            _LOGGER.error("whisper.transcription.error", exc_info=exc)
            return await self._fallback_adapter.transcribe(request)
