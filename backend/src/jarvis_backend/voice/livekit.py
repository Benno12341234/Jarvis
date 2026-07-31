"""LiveKit / Remote live voice streaming session adapter and interruption handling."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from uuid import UUID, uuid4

from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext
from jarvis_backend.voice.contracts import (
    VoiceAudioFrame,
    VoiceCancellationReason,
    VoiceEvent,
    VoiceEventType,
    VoiceNetworkState,
    VoiceSessionBinding,
    VoiceSessionState,
)

_LOGGER = logging.getLogger("jarvis_backend.voice.livekit")


class LiveKitVoiceSessionAdapter:
    """Manages one live voice session with barge-in interruption handling."""

    def __init__(
        self,
        binding: VoiceSessionBinding,
        *,
        provider_id: str = "livekit-remote",
        policy_gateway: PolicyGateway | None = None,
    ) -> None:
        self.binding = binding
        self.provider_id = provider_id
        self._policy_gateway = policy_gateway
        self._state = VoiceSessionState.CREATED
        self._network_state = VoiceNetworkState.LOCAL
        self._sequence = 0
        self._frame_queue: asyncio.Queue[VoiceAudioFrame] = asyncio.Queue()
        self._interrupted = False

    @property
    def state(self) -> VoiceSessionState:
        return self._state

    @property
    def network_state(self) -> VoiceNetworkState:
        return self._network_state

    async def connect(self) -> VoiceEvent:
        """Authorize and transition session state to ACTIVE."""
        if self._policy_gateway is not None:
            self._policy_gateway.authorize(
                PolicyContext(
                    actor_id=self.binding.actor_id,
                    correlation_id=self.binding.correlation_id,
                    capability=Capability.VOICE_TRANSCRIBE_LOCAL,
                    resource_id="livekit-voice-session",
                )
            )

        self._state = VoiceSessionState.ACTIVE
        self._network_state = VoiceNetworkState.CONNECTED
        self._sequence += 1

        return VoiceEvent(
            binding=self.binding,
            event_id=uuid4(),
            sequence_number=self._sequence,
            occurred_at=datetime.now(UTC),
            event_type=VoiceEventType.SESSION_OPENED,
            provider_id=self.provider_id,
        )

    async def submit_frame(self, frame: VoiceAudioFrame) -> None:
        """Queue an incoming PCM audio frame for processing if active and not interrupted."""
        if self._state != VoiceSessionState.ACTIVE:
            return
        if self._interrupted:
            return
        await self._frame_queue.put(frame)

    async def interrupt(
        self,
        reason: VoiceCancellationReason = VoiceCancellationReason.USER_INTERRUPTION,
    ) -> VoiceEvent:
        """Handle user barge-in / interruption: drain queued frames and emit BARGE_IN."""
        self._interrupted = True
        self._state = VoiceSessionState.INTERRUPTING

        # Drain queued frames
        while not self._frame_queue.empty():
            try:
                self._frame_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

        self._sequence += 1
        event = VoiceEvent(
            binding=self.binding,
            event_id=uuid4(),
            sequence_number=self._sequence,
            occurred_at=datetime.now(UTC),
            event_type=VoiceEventType.BARGE_IN,
            provider_id=self.provider_id,
            reason_code=reason.value,
        )

        # Reset interrupted flag and restore active state
        self._interrupted = False
        self._state = VoiceSessionState.ACTIVE
        return event

    async def close(self) -> VoiceEvent:
        """Close active voice session cleanly."""
        self._state = VoiceSessionState.COMPLETED
        self._network_state = VoiceNetworkState.DISCONNECTED
        self._sequence += 1

        return VoiceEvent(
            binding=self.binding,
            event_id=uuid4(),
            sequence_number=self._sequence,
            occurred_at=datetime.now(UTC),
            event_type=VoiceEventType.SESSION_CLOSED,
            provider_id=self.provider_id,
        )


class VoiceSessionManager:
    """Manages active live voice session instances."""

    def __init__(self, policy_gateway: PolicyGateway | None = None) -> None:
        self._policy_gateway = policy_gateway
        self._sessions: dict[UUID, LiveKitVoiceSessionAdapter] = {}

    async def create_session(
        self,
        actor_id: str,
        correlation_id: UUID,
        *,
        quest_id: UUID | None = None,
        provider_id: str = "livekit-remote",
    ) -> LiveKitVoiceSessionAdapter:
        binding = VoiceSessionBinding(
            session_id=uuid4(),
            correlation_id=correlation_id,
            actor_id=actor_id,
            quest_id=quest_id,
        )
        adapter = LiveKitVoiceSessionAdapter(
            binding,
            provider_id=provider_id,
            policy_gateway=self._policy_gateway,
        )
        await adapter.connect()
        self._sessions[binding.session_id] = adapter
        return adapter

    def get_session(self, session_id: UUID) -> LiveKitVoiceSessionAdapter | None:
        return self._sessions.get(session_id)

    async def close_session(self, session_id: UUID) -> VoiceEvent | None:
        adapter = self._sessions.pop(session_id, None)
        if adapter is not None:
            return await adapter.close()
        return None
