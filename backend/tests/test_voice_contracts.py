"""Provider-neutral voice contract and compatibility tests."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

import pytest
from pydantic import ValidationError

from jarvis_backend.voice.contracts import (
    SpeechSynthesisRequest,
    TranscriptionAdapter,
    TranscriptionRequest,
    TranscriptionResult,
    VoiceAudioFrame,
    VoiceBindingMismatchError,
    VoiceCancellation,
    VoiceCancellationReason,
    VoiceEvent,
    VoiceEventType,
    VoiceMetrics,
    VoiceNetworkState,
    VoiceSessionBinding,
    VoiceSessionState,
    VoiceSessionStatus,
    VoiceTelemetryBinding,
    WavMetadata,
    require_voice_binding,
)


def _binding() -> VoiceSessionBinding:
    return VoiceSessionBinding(
        session_id=uuid4(),
        correlation_id=uuid4(),
        actor_id="windows-current-user",
    )


def test_existing_batch_transcription_adapter_remains_compatible() -> None:
    class ExistingAdapter:
        async def transcribe(self, request: TranscriptionRequest) -> TranscriptionResult:
            assert request.audio == b"\x00\x00"
            return TranscriptionResult(
                text="test",
                language="de",
                language_probability=1.0,
                quality_score=1.0,
                provider_id="existing",
                model_id="existing-model",
                model_version="1.0.0",
                quantization="none",
            )

    async def scenario(adapter: TranscriptionAdapter) -> None:
        result = await adapter.transcribe(
            TranscriptionRequest(
                audio=b"\x00\x00",
                wav=WavMetadata(
                    duration_ms=1,
                    sample_rate_hz=16_000,
                    channels=1,
                    bits_per_sample=16,
                ),
            )
        )
        assert result.provider_id == "existing"

    asyncio.run(scenario(ExistingAdapter()))


def test_voice_frame_is_strict_bounded_and_session_bound() -> None:
    binding = _binding()
    frame = VoiceAudioFrame(
        binding=binding,
        frame_id=uuid4(),
        sequence_number=0,
        captured_at=datetime.now(UTC),
        sample_rate_hz=16_000,
        channels=1,
        payload=b"\x00\x00",
        payload_sha256=sha256(b"\x00\x00", usedforsecurity=True).hexdigest(),
    )

    assert frame.binding == binding
    assert frame.sequence_number == 0

    with pytest.raises(ValidationError):
        VoiceAudioFrame(
            binding=binding,
            frame_id=uuid4(),
            sequence_number=0,
            captured_at=datetime.now(UTC),
            sample_rate_hz=16_000,
            channels=1,
            payload=b"\x00",
            payload_sha256=sha256(b"\x00", usedforsecurity=True).hexdigest(),
        )

    with pytest.raises(ValidationError):
        VoiceAudioFrame(
            binding=binding,
            frame_id=uuid4(),
            sequence_number="0",
            captured_at=datetime.now(UTC),
            sample_rate_hz=16_000,
            channels=1,
            payload=b"\x00\x00",
            payload_sha256=sha256(b"\x00\x00", usedforsecurity=True).hexdigest(),
        )

    with pytest.raises(ValidationError, match="does not match"):
        VoiceAudioFrame(
            binding=binding,
            frame_id=uuid4(),
            sequence_number=1,
            captured_at=datetime.now(UTC),
            sample_rate_hz=16_000,
            channels=1,
            payload=b"\x00\x00",
            payload_sha256="0" * 64,
        )


def test_voice_events_status_and_metrics_cannot_cross_session_silently() -> None:
    binding = _binding()
    now = datetime.now(UTC)
    event = VoiceEvent(
        binding=binding,
        event_id=uuid4(),
        sequence_number=3,
        occurred_at=now,
        event_type=VoiceEventType.BARGE_IN,
        provider_id="local",
    )
    status = VoiceSessionStatus(
        binding=binding,
        provider_id="local",
        state=VoiceSessionState.INTERRUPTING,
        network_state=VoiceNetworkState.LOCAL,
        updated_at=now,
        last_input_sequence=3,
    )
    metrics = VoiceMetrics(
        binding=VoiceTelemetryBinding.from_session(binding),
        provider_id="local",
        reported_at=now,
        input_frames=4,
        interruption_latency_ms=20,
    )

    assert event.binding.session_id == status.binding.session_id
    assert metrics.binding.correlation_id == binding.correlation_id
    assert "actor_id" not in metrics.binding.model_dump()
    assert "quest_id" not in metrics.binding.model_dump()

    with pytest.raises(ValidationError):
        VoiceMetrics(
            binding=VoiceTelemetryBinding.from_session(binding),
            provider_id="local",
            reported_at=now,
            transcript="must-not-be-telemetry",
        )


def test_voice_binding_gate_rejects_cross_session_inputs_and_cancellation() -> None:
    expected = _binding()
    foreign = _binding()
    now = datetime.now(UTC)

    class Token:
        binding = foreign
        cancellation = None
        is_cancelled = False

        async def wait_cancelled(self) -> VoiceCancellation:
            raise AssertionError("not used")

    request = SpeechSynthesisRequest(
        binding=foreign,
        request_id=uuid4(),
        text="Hallo",
        language="de",
        voice_id="local.voice",
    )

    with pytest.raises(VoiceBindingMismatchError, match="cancellation_binding_mismatch"):
        require_voice_binding(expected, cancellation=Token())
    with pytest.raises(VoiceBindingMismatchError, match="voice_contract_binding_mismatch"):
        require_voice_binding(expected, contracts=(request,))

    cancellation = VoiceCancellation(
        binding=foreign,
        cancellation_id=uuid4(),
        requested_at=now,
        reason=VoiceCancellationReason.USER_INTERRUPTION,
    )
    with pytest.raises(VoiceBindingMismatchError, match="voice_contract_binding_mismatch"):
        require_voice_binding(expected, contracts=(cancellation,))


@pytest.mark.parametrize(
    "reason_code",
    (
        "Bearer secret-token",
        "provider error included transcript",
        "api_key=unsafe",
        "UPPERCASE",
    ),
)
def test_voice_reason_codes_cannot_carry_content(reason_code: str) -> None:
    with pytest.raises(ValidationError, match="content-free"):
        VoiceEvent(
            binding=_binding(),
            event_id=uuid4(),
            sequence_number=0,
            occurred_at=datetime.now(UTC),
            event_type=VoiceEventType.PROVIDER_ERROR,
            provider_id="local",
            reason_code=reason_code,
        )


def test_voice_contracts_require_timezone_aware_timestamps() -> None:
    with pytest.raises(ValidationError):
        VoiceEvent(
            binding=_binding(),
            event_id=uuid4(),
            sequence_number=0,
            occurred_at=datetime.now(),
            event_type=VoiceEventType.SESSION_OPENED,
            provider_id="local",
        )
