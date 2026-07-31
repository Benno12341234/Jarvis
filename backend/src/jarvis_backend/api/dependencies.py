"""Typed access to application-scoped services."""

from __future__ import annotations

from fastapi import Request

from jarvis_backend.conversation.service import ConversationService
from jarvis_backend.voice.livekit import VoiceSessionManager
from jarvis_backend.voice.service import VoiceTranscriptionService
from jarvis_backend.voice.tts import LocalTtsService


def get_conversation_service(request: Request) -> ConversationService:
    service: ConversationService = request.app.state.conversation_service
    return service


def get_voice_transcription_service(request: Request) -> VoiceTranscriptionService:
    service: VoiceTranscriptionService = request.app.state.voice_transcription_service
    return service


def get_voice_tts_service(request: Request) -> LocalTtsService:
    service: LocalTtsService | None = getattr(request.app.state, "voice_tts_service", None)
    if service is None:
        service = LocalTtsService()
        request.app.state.voice_tts_service = service
    return service


def get_voice_session_manager(request: Request) -> VoiceSessionManager:
    manager: VoiceSessionManager | None = getattr(request.app.state, "voice_session_manager", None)
    if manager is None:
        manager = VoiceSessionManager()
        request.app.state.voice_session_manager = manager
    return manager
