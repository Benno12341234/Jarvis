"""A deterministic, network-free adapter for development and CI."""

from __future__ import annotations

from hashlib import sha256

from jarvis_backend.ai.contracts import (
    ChatGenerationRequest,
    ChatGenerationResult,
)


class InMemoryDeterministicChatAdapter:
    """Generate repeatable responses without credentials, storage, or network access."""

    model_id = "jarvis-deterministic-v1"
    provider_id = "local-test"

    async def generate(self, request: ChatGenerationRequest) -> ChatGenerationResult:
        normalized = " ".join(request.content.split())
        digest_input = (
            f"{request.conversation_id}:{request.message_id}:{normalized}".encode()
        )
        fingerprint = sha256(digest_input).hexdigest()[:12]
        response = f"Lokale Testantwort [{fingerprint}]: {normalized}"
        return ChatGenerationResult(
            text=response,
            model_id=self.model_id,
            provider_id=self.provider_id,
        )

