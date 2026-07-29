"""Policy-gated orchestration for local voice transcription."""

from __future__ import annotations

import asyncio
import logging
from uuid import NAMESPACE_URL, UUID, uuid5

from jarvis_backend.api.models import (
    PolicyEvidence,
    TranscriptionModelMetadata,
    VoiceTranscriptionResponse,
)
from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext
from jarvis_backend.voice.contracts import TranscriptionAdapter, TranscriptionRequest
from jarvis_backend.voice.errors import VoiceTranscriptionBusyError
from jarvis_backend.voice.wav import inspect_wav

_LOGGER = logging.getLogger("jarvis_backend.voice")
MANUAL_CONFIRMATION_THRESHOLD = 0.80


class VoiceTranscriptionService:
    """Validate, authorize, serialize, and normalize one local transcription."""

    def __init__(
        self,
        adapter: TranscriptionAdapter,
        policy_gateway: PolicyGateway,
    ) -> None:
        self._adapter = adapter
        self._policy_gateway = policy_gateway
        self._state_lock = asyncio.Lock()
        self._transcription_active = False

    async def transcribe(
        self,
        audio: bytes,
        *,
        correlation_id: UUID,
    ) -> VoiceTranscriptionResponse:
        wav = inspect_wav(audio)
        decision = self._policy_gateway.authorize(
            PolicyContext(
                actor_id="windows-current-user",
                correlation_id=correlation_id,
                capability=Capability.VOICE_TRANSCRIBE_LOCAL,
                resource_id="local-microphone-recording",
            )
        )

        await self._claim_transcription_slot()
        try:
            result = await self._adapter.transcribe(
                TranscriptionRequest(audio=audio, wav=wav)
            )
        finally:
            await self._release_transcription_slot()

        transcription_id = uuid5(
            NAMESPACE_URL,
            f"jarvis:voice:transcription:{correlation_id}",
        )
        requires_confirmation = result.quality_score < MANUAL_CONFIRMATION_THRESHOLD

        _LOGGER.info(
            "voice.transcription.completed",
            extra={
                "category": "AI",
                "event_id": "JARVIS-2200",
                "event_data": {
                    "transcription_id": str(transcription_id),
                    "duration_ms": wav.duration_ms,
                    "language": result.language,
                    "language_probability": result.language_probability,
                    "quality_score": result.quality_score,
                    "requires_manual_confirmation": requires_confirmation,
                    "provider_id": result.provider_id,
                    "model_id": result.model_id,
                    "model_version": result.model_version,
                    "quantization": result.quantization,
                    "policy_id": decision.policy_id,
                    "policy_version": decision.policy_version,
                },
            },
        )
        return VoiceTranscriptionResponse(
            id=transcription_id,
            text=result.text,
            language=result.language,
            language_probability=result.language_probability,
            quality_score=result.quality_score,
            requires_manual_confirmation=requires_confirmation,
            duration_ms=wav.duration_ms,
            model=TranscriptionModelMetadata(
                provider_id=result.provider_id,
                model_id=result.model_id,
                model_version=result.model_version,
                quantization=result.quantization,
            ),
            policy_evidence=PolicyEvidence(
                policy_id=decision.policy_id,
                policy_version=decision.policy_version,
                capability=decision.capability.value,
                matched_rule_ids=decision.matched_rule_ids,
                reason_code=decision.reason_code,
            ),
        )

    async def _claim_transcription_slot(self) -> None:
        async with self._state_lock:
            if self._transcription_active:
                raise VoiceTranscriptionBusyError
            self._transcription_active = True

    async def _release_transcription_slot(self) -> None:
        async with self._state_lock:
            self._transcription_active = False
