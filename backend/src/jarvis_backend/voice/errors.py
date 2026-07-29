"""Safe domain errors for rejected voice requests."""

from __future__ import annotations


class VoiceRequestError(RuntimeError):
    """Base class carrying only safe, non-content error metadata."""

    status_code = 422
    code = "JARVIS-2425"
    public_message = "The audio request is not valid."
    reason_code = "invalid_audio"
    retry_after_seconds: int | None = None


class UnsupportedVoiceMediaTypeError(VoiceRequestError):
    status_code = 415
    code = "JARVIS-2423"
    public_message = "Content-Type must be exactly audio/wav."
    reason_code = "unsupported_media_type"


class VoicePayloadTooLargeError(VoiceRequestError):
    status_code = 413
    code = "JARVIS-2424"
    public_message = "The audio request exceeds the 8 MiB limit."
    reason_code = "payload_too_large"


class MalformedWavError(VoiceRequestError):
    code = "JARVIS-2425"
    public_message = "The request body is not a supported RIFF/WAVE recording."
    reason_code = "malformed_wav"


class VoiceDurationError(VoiceRequestError):
    code = "JARVIS-2426"
    public_message = "Audio duration must be between 0.25 and 60 seconds."
    reason_code = "duration_out_of_range"


class VoiceTranscriptionBusyError(VoiceRequestError):
    status_code = 429
    code = "JARVIS-2429"
    public_message = "A local transcription is already running."
    reason_code = "transcription_busy"
    retry_after_seconds = 1
