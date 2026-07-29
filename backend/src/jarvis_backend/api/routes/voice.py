"""Policy-gated local voice endpoints."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from jarvis_backend.api.dependencies import get_voice_transcription_service
from jarvis_backend.api.models import VoiceTranscriptionResponse
from jarvis_backend.security.session import require_session
from jarvis_backend.voice.errors import (
    UnsupportedVoiceMediaTypeError,
    VoicePayloadTooLargeError,
)
from jarvis_backend.voice.service import VoiceTranscriptionService

MAXIMUM_AUDIO_BYTES = 8 * 1024 * 1024

router = APIRouter(
    prefix="/api/v1/voice",
    tags=["voice"],
    dependencies=[Depends(require_session)],
)


@router.post(
    "/transcriptions",
    response_model=VoiceTranscriptionResponse,
    status_code=status.HTTP_200_OK,
)
async def create_transcription(
    request: Request,
    service: Annotated[
        VoiceTranscriptionService,
        Depends(get_voice_transcription_service),
    ],
) -> VoiceTranscriptionResponse:
    if request.headers.get("content-type") != "audio/wav":
        raise UnsupportedVoiceMediaTypeError
    if request.headers.get("content-encoding") not in {None, "identity"}:
        raise UnsupportedVoiceMediaTypeError

    audio = await _read_bounded_audio(request)
    correlation_id: UUID = request.state.correlation_id
    return await service.transcribe(audio, correlation_id=correlation_id)


async def _read_bounded_audio(request: Request) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAXIMUM_AUDIO_BYTES:
                raise VoicePayloadTooLargeError
        except ValueError:
            pass

    audio = bytearray()
    async for chunk in request.stream():
        if len(audio) + len(chunk) > MAXIMUM_AUDIO_BYTES:
            raise VoicePayloadTooLargeError
        audio.extend(chunk)
    return bytes(audio)
