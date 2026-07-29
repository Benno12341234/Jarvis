"""Provider-independent contracts for local and future remote voice sessions.

The small batch-transcription contract at the bottom of this module is the
Milestone 1 compatibility boundary.  The session contracts deliberately contain
no LiveKit, NVIDIA, microphone, or UI types so that adapters remain removable.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterable, AsyncIterator
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from hashlib import sha256
from typing import Annotated, Literal, Protocol, TypeVar
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBytes,
    StrictStr,
    field_validator,
    model_validator,
)

VOICE_SCHEMA_VERSION: Literal["1.0"] = "1.0"
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SAFE_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SAFE_REASON_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")
_BoundVoiceContract = TypeVar("_BoundVoiceContract", bound="VoiceContract")


class VoiceContract(BaseModel):
    """Immutable wire/domain contract that rejects undocumented fields."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class VoiceSessionState(StrEnum):
    CREATED = "created"
    CONNECTING = "connecting"
    ACTIVE = "active"
    RECONNECTING = "reconnecting"
    INTERRUPTING = "interrupting"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"


class VoiceNetworkState(StrEnum):
    LOCAL = "local"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    DISCONNECTED = "disconnected"


class VoiceEventType(StrEnum):
    SESSION_OPENED = "session_opened"
    SESSION_RECONNECTED = "session_reconnected"
    SESSION_CLOSED = "session_closed"
    SPEECH_STARTED = "speech_started"
    SPEECH_ENDED = "speech_ended"
    SILENCE = "silence"
    FALSE_ENDPOINT = "false_endpoint"
    PARTIAL_TRANSCRIPT = "partial_transcript"
    FINAL_TRANSCRIPT = "final_transcript"
    SYNTHESIS_STARTED = "synthesis_started"
    SYNTHESIS_COMPLETED = "synthesis_completed"
    BARGE_IN = "barge_in"
    CANCELLED = "cancelled"
    PROVIDER_ERROR = "provider_error"


class VoiceCancellationReason(StrEnum):
    USER_INTERRUPTION = "user_interruption"
    LOCKDOWN = "lockdown"
    SESSION_CLOSED = "session_closed"
    PROVIDER_FAILURE = "provider_failure"
    TIMEOUT = "timeout"
    SUPERSEDED = "superseded"


class VoiceAudioEncoding(StrEnum):
    PCM_S16LE = "pcm_s16le"


class VoiceSessionBinding(VoiceContract):
    """Identity carried by every frame, event, status, and metric record."""

    schema_version: Literal["1.0"] = VOICE_SCHEMA_VERSION
    session_id: UUID
    correlation_id: UUID
    actor_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    quest_id: UUID | None = None

    @field_validator("actor_id")
    @classmethod
    def reject_blank_actor(cls, value: str) -> str:
        if not _SAFE_IDENTIFIER_PATTERN.fullmatch(value):
            raise ValueError("actor_id must be a safe opaque identifier")
        return value


class VoiceTelemetryBinding(VoiceContract):
    """Content-minimized correlation identity for metrics and diagnostics."""

    schema_version: Literal["1.0"] = VOICE_SCHEMA_VERSION
    session_id: UUID
    correlation_id: UUID

    @classmethod
    def from_session(cls, binding: VoiceSessionBinding) -> VoiceTelemetryBinding:
        return cls(
            session_id=binding.session_id,
            correlation_id=binding.correlation_id,
        )


class VoiceSessionRequest(VoiceContract):
    binding: VoiceSessionBinding
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    language_hints: tuple[Annotated[StrictStr, Field(min_length=2, max_length=35)], ...] = ()
    push_to_talk: bool = True

    @field_validator("provider_id")
    @classmethod
    def validate_provider_id(cls, value: str) -> str:
        if not _SAFE_IDENTIFIER_PATTERN.fullmatch(value):
            raise ValueError("provider_id must be a safe opaque identifier")
        return value

    @field_validator("language_hints")
    @classmethod
    def validate_language_hints(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) > 8:
            raise ValueError("language_hints exceeds the supported limit")
        if len(values) != len(set(values)):
            raise ValueError("language_hints contains duplicates")
        return values


class VoiceAudioFrame(VoiceContract):
    """Bounded audio frame with integrity evidence and deterministic ordering."""

    binding: VoiceSessionBinding
    frame_id: UUID
    sequence_number: Annotated[int, Field(ge=0)]
    captured_at: datetime
    encoding: Literal[VoiceAudioEncoding.PCM_S16LE] = VoiceAudioEncoding.PCM_S16LE
    sample_rate_hz: Annotated[int, Field(ge=8_000, le=96_000)]
    channels: Annotated[int, Field(ge=1, le=2)]
    payload: Annotated[StrictBytes, Field(min_length=1, max_length=64 * 1024)]
    payload_sha256: Annotated[StrictStr, Field(min_length=64, max_length=64)]
    is_final: bool = False

    @field_validator("captured_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("captured_at must be timezone-aware")
        return value

    @model_validator(mode="after")
    def validate_pcm_alignment(self) -> VoiceAudioFrame:
        bytes_per_frame = self.channels * 2
        if len(self.payload) % bytes_per_frame:
            raise ValueError("payload must contain complete 16-bit PCM frames")
        if not _SHA256_PATTERN.fullmatch(self.payload_sha256):
            raise ValueError("payload_sha256 must be lowercase SHA-256 hexadecimal")
        actual_digest = sha256(self.payload, usedforsecurity=True).hexdigest()
        if self.payload_sha256 != actual_digest:
            raise ValueError("payload_sha256 does not match payload")
        return self


class VoiceEvent(VoiceContract):
    """Content-minimized provider event bound to exactly one voice session."""

    binding: VoiceSessionBinding
    event_id: UUID
    sequence_number: Annotated[int, Field(ge=0)]
    occurred_at: datetime
    event_type: VoiceEventType
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    reason_code: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @field_validator("occurred_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must be timezone-aware")
        return value

    @field_validator("provider_id")
    @classmethod
    def validate_provider_id(cls, value: str) -> str:
        if not _SAFE_IDENTIFIER_PATTERN.fullmatch(value):
            raise ValueError("provider_id must be a safe opaque identifier")
        return value

    @field_validator("reason_code")
    @classmethod
    def validate_reason_code(cls, value: str | None) -> str | None:
        if value is not None and not _SAFE_REASON_PATTERN.fullmatch(value):
            raise ValueError("reason_code must be a content-free machine code")
        return value


class SpeechToTextEvent(VoiceEvent):
    event_type: Literal[
        VoiceEventType.PARTIAL_TRANSCRIPT,
        VoiceEventType.FINAL_TRANSCRIPT,
    ]
    text: Annotated[StrictStr, Field(min_length=1, max_length=16_000)]
    language: Annotated[StrictStr, Field(min_length=2, max_length=35)]
    language_probability: Annotated[float, Field(ge=0.0, le=1.0)]
    quality_score: Annotated[float, Field(ge=0.0, le=1.0)]
    provider_sequence_id: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None = None

    @field_validator("text")
    @classmethod
    def reject_blank_transcript(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must contain a visible character")
        return value


class TurnDetectionEvent(VoiceEvent):
    event_type: Literal[
        VoiceEventType.SPEECH_STARTED,
        VoiceEventType.SPEECH_ENDED,
        VoiceEventType.SILENCE,
        VoiceEventType.FALSE_ENDPOINT,
        VoiceEventType.BARGE_IN,
    ]
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]


class VoiceCancellation(VoiceContract):
    """One cancellation request; adapters must discard later provider output."""

    binding: VoiceSessionBinding
    cancellation_id: UUID
    requested_at: datetime
    reason: VoiceCancellationReason

    @field_validator("requested_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("requested_at must be timezone-aware")
        return value


class VoiceSessionStatus(VoiceContract):
    binding: VoiceSessionBinding
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    state: VoiceSessionState
    network_state: VoiceNetworkState
    updated_at: datetime
    last_input_sequence: Annotated[int, Field(ge=-1)] = -1
    last_output_sequence: Annotated[int, Field(ge=-1)] = -1
    reason_code: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @field_validator("updated_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("updated_at must be timezone-aware")
        return value

    @field_validator("provider_id")
    @classmethod
    def validate_provider_id(cls, value: str) -> str:
        if not _SAFE_IDENTIFIER_PATTERN.fullmatch(value):
            raise ValueError("provider_id must be a safe opaque identifier")
        return value

    @field_validator("reason_code")
    @classmethod
    def validate_reason_code(cls, value: str | None) -> str | None:
        if value is not None and not _SAFE_REASON_PATTERN.fullmatch(value):
            raise ValueError("reason_code must be a content-free machine code")
        return value


class VoiceMetrics(VoiceContract):
    """Content-free measurements safe for the observability pipeline."""

    binding: VoiceTelemetryBinding
    provider_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    reported_at: datetime
    input_frames: Annotated[int, Field(ge=0)] = 0
    output_frames: Annotated[int, Field(ge=0)] = 0
    duplicate_frames: Annotated[int, Field(ge=0)] = 0
    dropped_frames: Annotated[int, Field(ge=0)] = 0
    reconnect_count: Annotated[int, Field(ge=0)] = 0
    time_to_first_transcript_ms: Annotated[int, Field(ge=0)] | None = None
    final_transcript_latency_ms: Annotated[int, Field(ge=0)] | None = None
    time_to_first_audio_ms: Annotated[int, Field(ge=0)] | None = None
    interruption_latency_ms: Annotated[int, Field(ge=0)] | None = None
    network_bytes_sent: Annotated[int, Field(ge=0)] = 0
    network_bytes_received: Annotated[int, Field(ge=0)] = 0

    @field_validator("reported_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("reported_at must be timezone-aware")
        return value

    @field_validator("provider_id")
    @classmethod
    def validate_provider_id(cls, value: str) -> str:
        if not _SAFE_IDENTIFIER_PATTERN.fullmatch(value):
            raise ValueError("provider_id must be a safe opaque identifier")
        return value


class SpeechSynthesisRequest(VoiceContract):
    binding: VoiceSessionBinding
    request_id: UUID
    text: Annotated[StrictStr, Field(min_length=1, max_length=16_000)]
    language: Annotated[StrictStr, Field(min_length=2, max_length=35)]
    voice_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]

    @field_validator("text")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must contain a visible character")
        return value


class VoiceCancellationToken(Protocol):
    """Cooperative, session-bound cancellation observed by streaming adapters."""

    @property
    def binding(self) -> VoiceSessionBinding:
        """Return the session identity this token can cancel."""
        ...

    @property
    def cancellation(self) -> VoiceCancellation | None:
        """Return immutable cancellation evidence once cancelled."""
        ...

    @property
    def is_cancelled(self) -> bool:
        """Return whether the operation must stop and discard late output."""
        ...

    async def wait_cancelled(self) -> VoiceCancellation:
        """Wait until cancellation and return its immutable evidence."""
        ...


class VoiceBindingMismatchError(ValueError):
    """Raised before an adapter receives data from another voice session."""


def require_voice_binding(
    expected: VoiceSessionBinding,
    *,
    cancellation: VoiceCancellationToken | None = None,
    contracts: tuple[
        VoiceAudioFrame
        | VoiceEvent
        | VoiceCancellation
        | VoiceSessionStatus
        | SpeechSynthesisRequest,
        ...,
    ] = (),
) -> None:
    """Fail closed when any input is bound to a different session identity."""

    if cancellation is not None:
        if cancellation.binding != expected:
            raise VoiceBindingMismatchError("cancellation_binding_mismatch")
        evidence = cancellation.cancellation
        if evidence is not None and evidence.binding != expected:
            raise VoiceBindingMismatchError("cancellation_evidence_binding_mismatch")
    if any(contract.binding != expected for contract in contracts):
        raise VoiceBindingMismatchError("voice_contract_binding_mismatch")


class SpeechToTextProvider(Protocol):
    """Normalize streaming or batch ASR behind the JARVIS voice boundary."""

    def transcribe_stream(
        self,
        frames: AsyncIterable[VoiceAudioFrame],
        *,
        binding: VoiceSessionBinding,
        cancellation: VoiceCancellationToken,
    ) -> AsyncIterator[SpeechToTextEvent]:
        """Yield ordered transcript events for the bound session only."""
        ...


class TextToSpeechProvider(Protocol):
    """Generate cancellable, ordered audio without owning playback policy."""

    def synthesize(
        self,
        request: SpeechSynthesisRequest,
        *,
        cancellation: VoiceCancellationToken,
    ) -> AsyncIterator[VoiceAudioFrame]:
        """Yield bounded audio frames and stop on cancellation."""
        ...


class TurnDetectionProvider(Protocol):
    """Detect normalized turn boundaries without authorizing an action."""

    def detect_turns(
        self,
        frames: AsyncIterable[VoiceAudioFrame],
        *,
        binding: VoiceSessionBinding,
        cancellation: VoiceCancellationToken,
    ) -> AsyncIterator[TurnDetectionEvent]:
        """Yield ordered speech, silence, endpoint, and interruption events."""
        ...


class VoiceTransportProvider(Protocol):
    """Move voice frames and control events without exposing SDK objects."""

    async def connect(
        self,
        request: VoiceSessionRequest,
        *,
        cancellation: VoiceCancellationToken,
    ) -> VoiceSessionStatus:
        """Open the exact requested local or remote transport session."""
        ...

    def receive_audio(
        self,
        *,
        binding: VoiceSessionBinding,
        cancellation: VoiceCancellationToken,
    ) -> AsyncIterator[VoiceAudioFrame]:
        """Receive inbound frames for the bound session."""
        ...

    async def send_audio(
        self,
        frames: AsyncIterable[VoiceAudioFrame],
        *,
        binding: VoiceSessionBinding,
        cancellation: VoiceCancellationToken,
    ) -> None:
        """Send outbound frames once in deterministic sequence order."""
        ...

    async def close(self, cancellation: VoiceCancellation) -> VoiceSessionStatus:
        """Close only the session named by the cancellation binding."""
        ...


class VoiceSessionProvider(Protocol):
    """Own voice-session lifecycle while leaving JARVIS policy authoritative."""

    async def open_session(
        self,
        request: VoiceSessionRequest,
        *,
        cancellation: VoiceCancellationToken,
    ) -> VoiceSessionStatus:
        """Create one provider session bound to the supplied identity."""
        ...

    def events(
        self,
        *,
        binding: VoiceSessionBinding,
        cancellation: VoiceCancellationToken,
    ) -> AsyncIterator[VoiceEvent]:
        """Stream ordered, session-bound lifecycle events."""
        ...

    async def cancel_session(self, cancellation: VoiceCancellation) -> VoiceSessionStatus:
        """Cancel exactly one session and make cancellation visible."""
        ...

    async def get_status(self, binding: VoiceSessionBinding) -> VoiceSessionStatus:
        """Return current state for exactly one session."""
        ...

    async def get_metrics(self, binding: VoiceSessionBinding) -> VoiceMetrics:
        """Return content-free measurements for exactly one session."""
        ...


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
