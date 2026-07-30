"""Composition root for the local FastAPI process."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import FastAPI

from jarvis_backend import __version__
from jarvis_backend.ai.deterministic import InMemoryDeterministicChatAdapter
from jarvis_backend.api.errors import register_error_handlers
from jarvis_backend.api.routes import (
    conversation,
    health,
    memory,
    quest,
    runtime,
    security_findings,
    voice,
)
from jarvis_backend.conversation.service import ConversationService
from jarvis_backend.observability.logging import configure_logging
from jarvis_backend.observability.middleware import (
    CorrelationMiddleware,
    SecurityHeadersMiddleware,
)
from jarvis_backend.policy.engine import DeterministicPolicyEngine, load_default_policy
from jarvis_backend.policy.gateway import CapabilityManager, PolicyGateway
from jarvis_backend.policy.models import Capability
from jarvis_backend.security.session import SessionAuthenticator, resolve_session_token
from jarvis_backend.voice.contracts import TranscriptionAdapter
from jarvis_backend.voice.deterministic import DeterministicTranscriptionAdapter
from jarvis_backend.voice.service import VoiceTranscriptionService
from jarvis_backend.voice.tts import LocalTtsService


def create_app(
    *,
    session_token: str | None = None,
    transcription_adapter: TranscriptionAdapter | None = None,
) -> FastAPI:
    """Build an isolated application instance for production or deterministic tests."""

    configure_logging()
    authenticated_token = resolve_session_token(session_token)

    policy_gateway = PolicyGateway(
        policy_engine=DeterministicPolicyEngine(load_default_policy()),
        capability_manager=CapabilityManager(
            available=frozenset(
                {
                    Capability.AI_CHAT_LOCAL,
                    Capability.VOICE_TRANSCRIBE_LOCAL,
                    Capability.RUNTIME_SHUTDOWN_LOCAL,
                    Capability.QUEST_EXECUTE_LOCAL,
                    Capability.QUEST_RECOVER_LOCAL,
                }
            )
        ),
    )
    conversation_service = ConversationService(
        adapter=InMemoryDeterministicChatAdapter(),
        policy_gateway=policy_gateway,
    )
    voice_transcription_service = VoiceTranscriptionService(
        adapter=transcription_adapter or DeterministicTranscriptionAdapter(),
        policy_gateway=policy_gateway,
    )
    voice_tts_service = LocalTtsService(policy_gateway=policy_gateway)

    app = FastAPI(
        title="JARVIS Local Backend",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.session_authenticator = SessionAuthenticator(authenticated_token)
    app.state.policy_gateway = policy_gateway
    request_runtime_shutdown: Callable[[], None] | None = None
    app.state.request_runtime_shutdown = request_runtime_shutdown
    app.state.conversation_service = conversation_service
    app.state.voice_transcription_service = voice_transcription_service
    app.state.voice_tts_service = voice_tts_service

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CorrelationMiddleware)
    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(conversation.router)
    app.include_router(voice.router)
    app.include_router(quest.router)
    app.include_router(security_findings.router)
    app.include_router(memory.router)
    app.include_router(runtime.router)
    return app
