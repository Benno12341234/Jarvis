"""Unit tests for LiveKit Voice Session Adapter and Manager."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

import pytest

from jarvis_backend.voice.contracts import (
    VoiceAudioEncoding,
    VoiceAudioFrame,
    VoiceCancellationReason,
    VoiceEventType,
    VoiceSessionBinding,
    VoiceSessionState,
)
from jarvis_backend.voice.livekit import LiveKitVoiceSessionAdapter, VoiceSessionManager


@pytest.mark.anyio
async def test_livekit_voice_session_connect_and_close() -> None:
    binding = VoiceSessionBinding(
        session_id=uuid4(),
        correlation_id=uuid4(),
        actor_id="test-user",
    )
    adapter = LiveKitVoiceSessionAdapter(binding)
    assert adapter.state == VoiceSessionState.CREATED

    open_event = await adapter.connect()
    assert adapter.state == VoiceSessionState.ACTIVE
    assert open_event.event_type == VoiceEventType.SESSION_OPENED

    close_event = await adapter.close()
    assert adapter.state == VoiceSessionState.COMPLETED
    assert close_event.event_type == VoiceEventType.SESSION_CLOSED


@pytest.mark.anyio
async def test_livekit_voice_session_interruption_barge_in() -> None:
    binding = VoiceSessionBinding(
        session_id=uuid4(),
        correlation_id=uuid4(),
        actor_id="test-user",
    )
    adapter = LiveKitVoiceSessionAdapter(binding)
    await adapter.connect()

    payload = b"\x00\x00" * 80
    digest = sha256(payload).hexdigest()
    frame = VoiceAudioFrame(
        binding=binding,
        frame_id=uuid4(),
        sequence_number=1,
        captured_at=datetime.now(UTC),
        encoding=VoiceAudioEncoding.PCM_S16LE,
        sample_rate_hz=16000,
        channels=1,
        payload=payload,
        payload_sha256=digest,
    )
    await adapter.submit_frame(frame)

    barge_in_event = await adapter.interrupt(VoiceCancellationReason.USER_INTERRUPTION)
    assert barge_in_event.event_type == VoiceEventType.BARGE_IN
    assert barge_in_event.reason_code == "user_interruption"
    assert adapter.state == VoiceSessionState.ACTIVE


@pytest.mark.anyio
async def test_voice_session_manager_lifecycle() -> None:
    manager = VoiceSessionManager()
    session = await manager.create_session("alice", uuid4())
    session_id = session.binding.session_id

    fetched = manager.get_session(session_id)
    assert fetched is not None
    assert fetched.binding.session_id == session_id

    close_event = await manager.close_session(session_id)
    assert close_event is not None
    assert close_event.event_type == VoiceEventType.SESSION_CLOSED
    assert manager.get_session(session_id) is None
