"""Provider-independent AI contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID


@dataclass(frozen=True, slots=True)
class ChatGenerationRequest:
    """The minimum provider-independent context required for one chat turn."""

    conversation_id: UUID
    message_id: UUID
    content: str


@dataclass(frozen=True, slots=True)
class ChatGenerationResult:
    """A validated response returned by a chat adapter."""

    text: str
    model_id: str
    provider_id: str


class ChatAdapter(Protocol):
    """Port implemented by every text-chat provider adapter."""

    async def generate(self, request: ChatGenerationRequest) -> ChatGenerationResult:
        """Generate a response without mutating application state."""
        ...

