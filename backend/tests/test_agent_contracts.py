"""Security and replay tests for typed agent contracts."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from jarvis_backend.agent.contracts import (
    AgentIdentity,
    AgentMessage,
    AgentMessageRejectedError,
    AuthenticatedAgentContext,
    IntegrityMetadata,
    ProviderId,
    ProviderReplayMetadata,
    ProviderReplayMode,
    ProviderSignatureKind,
    ToolEffectKind,
    TrustClassification,
    compute_agent_message_digest,
    preserve_provider_replay_metadata,
    seal_agent_message,
    validate_agent_message_batch,
    verify_agent_message_authority,
    verify_agent_message_integrity,
)

_DIGEST = "a" * 64
_NOW = datetime(2026, 7, 29, 12, tzinfo=UTC)


def _identity(*, kind: str = "local_subagent") -> dict[str, object]:
    return {
        "agent_id": uuid4(),
        "installation_id": uuid4(),
        "kind": kind,
        "identity_version": 1,
    }


def _tool_message_data() -> dict[str, object]:
    source = _identity()
    target = _identity(kind="orchestrator")
    return {
        "message_id": uuid4(),
        "source_agent": source,
        "target_agent": target,
        "quest_id": uuid4(),
        "parent_step_id": uuid4(),
        "timestamp": _NOW,
        "schema_version": "1.0",
        "payload_type": "tool_intent",
        "payload": {
            "kind": "tool_intent",
            "effect_intent_id": uuid4(),
            "tool_call_id": uuid4(),
            "tool_id": "project-reader",
            "workflow_version": "workflow-7",
            "capability": "project.read",
            "resource_id": "project:approved",
            "parameter_hash": _DIGEST,
            "effect_kind": "read_only",
            "approval_required": False,
        },
        "integrity": {
            "algorithm": "sha256",
            "canonicalization": "jarvis-json-v1",
            "content_digest": "0" * 64,
            "signing_key_id": None,
            "signature_algorithm": None,
            "signature": None,
        },
        "permission_context": {
            "subject_agent_id": source["agent_id"],
            "requested_capabilities": ["project.read"],
            "resource_scope": ["project:approved"],
            "policy_decision_id": uuid4(),
            "policy_version": "1.0.0",
            "authorization_epoch": 4,
            "grant_binding": None,
        },
        "trust_classification": "local_restricted",
        "correlation_id": uuid4(),
        "causation_id": None,
        "expires_at": _NOW + timedelta(minutes=2),
        "idempotency_key": uuid4(),
        "provider_replay_metadata": None,
    }


def _sealed_message() -> AgentMessage:
    return seal_agent_message(AgentMessage.model_validate(_tool_message_data()))


def _authenticated_context(message: AgentMessage) -> AuthenticatedAgentContext:
    return AuthenticatedAgentContext(
        identity=message.source_agent,
        trust_classification=message.trust_classification,
        allowed_capabilities=frozenset(message.permission_context.requested_capabilities),
        allowed_resources=frozenset(message.permission_context.resource_scope),
        authorization_epoch=message.permission_context.authorization_epoch,
    )


def _attach_matching_grant(
    data: dict[str, object],
    *,
    expires_at: datetime = _NOW + timedelta(minutes=1),
) -> None:
    source_id = data["source_agent"]["agent_id"]  # type: ignore[index]
    payload = data["payload"]
    assert isinstance(payload, dict)
    data["permission_context"]["grant_binding"] = {  # type: ignore[index]
        "grant_id": uuid4(),
        "approval_id": uuid4(),
        "subject_agent_id": source_id,
        "quest_id": data["quest_id"],
        "workflow_version": payload["workflow_version"],
        "effect_intent_id": payload["effect_intent_id"],
        "tool_call_id": payload["tool_call_id"],
        "tool_id": payload["tool_id"],
        "effect_kind": payload["effect_kind"],
        "capability": "project.read",
        "resource_id": "project:approved",
        "parameter_hash": _DIGEST,
        "expires_at": expires_at,
        "authorization_epoch": 4,
        "transferable": False,
    }


def _signed_message(
    private_key: Ed25519PrivateKey,
    *,
    signing_key_id: str = "key-1",
) -> AgentMessage:
    data = _tool_message_data()
    data["integrity"] = {
        "algorithm": "sha256",
        "canonicalization": "jarvis-json-v1",
        "content_digest": "0" * 64,
        "signing_key_id": signing_key_id,
        "signature_algorithm": "ed25519",
        "signature": base64.b64encode(b"\0" * 64).decode("ascii"),
    }
    sealed = seal_agent_message(AgentMessage.model_validate(data))
    signature = private_key.sign(bytes.fromhex(sealed.integrity.content_digest))
    integrity = sealed.integrity.model_copy(
        update={"signature": base64.b64encode(signature).decode("ascii")}
    )
    return sealed.model_copy(update={"integrity": integrity})


def _verified_tool_replay(tool_call_id: UUID) -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "provider_id": "openai",
        "model_id": "gpt-provider-model",
        "interaction_id": "interaction-1",
        "response_id": "response-1",
        "function_call_id": "provider-call-1",
        "bound_tool_call_id": tool_call_id,
        "replay_mode": "verified_replay",
        "provider_signature": None,
    }


def test_agent_message_is_frozen_and_rejects_schema_drift() -> None:
    message = _sealed_message()
    with pytest.raises(ValidationError):
        message.message_id = uuid4()

    data = _tool_message_data()
    data["schema_version"] = "2.0"
    data["unexpected"] = True
    with pytest.raises(ValidationError):
        AgentMessage.model_validate(data)


def test_authenticated_sender_spoofing_fails_closed() -> None:
    message = _sealed_message()
    impostor = AuthenticatedAgentContext(
        identity=AgentIdentity.model_validate(_identity()),
        trust_classification=TrustClassification.LOCAL_RESTRICTED,
        allowed_capabilities=frozenset({"project.read"}),
        allowed_resources=frozenset({"project:approved"}),
        authorization_epoch=4,
    )

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_authority(message, impostor, evaluated_at=_NOW)
    assert raised.value.reason_code == "source_identity_spoofed"


def test_authenticated_sender_cannot_self_assign_capability() -> None:
    message = _sealed_message()
    context = AuthenticatedAgentContext(
        identity=message.source_agent,
        trust_classification=message.trust_classification,
        allowed_capabilities=frozenset({"voice.transcribe.local"}),
        allowed_resources=frozenset({"project:approved"}),
        authorization_epoch=4,
    )

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_authority(message, context, evaluated_at=_NOW)
    assert raised.value.reason_code == "capability_scope_escalation"


def test_authority_verification_requires_explicit_evaluation_time() -> None:
    message = _sealed_message()

    with pytest.raises(TypeError, match="evaluated_at"):
        verify_agent_message_authority(  # type: ignore[call-arg]
            message,
            _authenticated_context(message),
        )


@pytest.mark.parametrize(
    "evaluated_at",
    [
        datetime(2026, 7, 29, 12),
        datetime(2026, 7, 29, 13, tzinfo=timezone(timedelta(hours=1))),
    ],
)
def test_authority_verification_rejects_non_utc_evaluation_time(
    evaluated_at: datetime,
) -> None:
    message = _sealed_message()

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_authority(
            message,
            _authenticated_context(message),
            evaluated_at=evaluated_at,
        )
    assert raised.value.reason_code == "evaluation_time_must_use_utc"


def test_authority_verification_rejects_message_expired_at_evaluation() -> None:
    message = _sealed_message()

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_authority(
            message,
            _authenticated_context(message),
            evaluated_at=_NOW + timedelta(minutes=2),
        )
    assert raised.value.reason_code == "message_expired"


def test_authority_verification_rejects_grant_expired_at_evaluation() -> None:
    data = _tool_message_data()
    data["expires_at"] = _NOW + timedelta(minutes=10)
    _attach_matching_grant(data)
    message = seal_agent_message(AgentMessage.model_validate(data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_authority(
            message,
            _authenticated_context(message),
            evaluated_at=_NOW + timedelta(minutes=1),
        )
    assert raised.value.reason_code == "grant_expired"


def test_handoff_cannot_expand_sender_scope() -> None:
    data = _tool_message_data()
    data["payload_type"] = "handoff_request"
    target_id = data["target_agent"]["agent_id"]  # type: ignore[index]
    data["payload"] = {
        "kind": "handoff_request",
        "handoff_id": uuid4(),
        "requested_agent_id": target_id,
        "reason_code": "specialist_needed",
        "requested_capabilities": ["project.write"],
        "requested_resources": ["project:approved"],
        "context_references": [],
    }
    with pytest.raises(ValidationError, match="capability escalation"):
        AgentMessage.model_validate(data)


@pytest.mark.parametrize(
    "payload_type",
    ["handoff_request", "handoff_acceptance", "provider_handoff"],
)
def test_no_one_use_grant_can_cross_any_handoff(payload_type: str) -> None:
    data = _tool_message_data()
    source_id = data["source_agent"]["agent_id"]  # type: ignore[index]
    target_id = data["target_agent"]["agent_id"]  # type: ignore[index]
    _attach_matching_grant(data)
    data["payload_type"] = payload_type
    if payload_type == "handoff_request":
        data["payload"] = {
            "kind": payload_type,
            "handoff_id": uuid4(),
            "requested_agent_id": target_id,
            "reason_code": "specialist_needed",
            "requested_capabilities": ["project.read"],
            "requested_resources": ["project:approved"],
            "context_references": [],
        }
    elif payload_type == "handoff_acceptance":
        data["payload"] = {
            "kind": payload_type,
            "handoff_id": uuid4(),
            "accepting_agent_id": source_id,
            "accepted": True,
            "accepted_capabilities": ["project.read"],
            "accepted_resources": ["project:approved"],
            "rejection_reason": None,
        }
    else:
        data["payload"] = {
            "kind": payload_type,
            "source_provider": "gemini",
            "target_provider": "openai",
            "reason_code": "provider_unavailable",
            "preserved_replay_metadata": None,
        }
    with pytest.raises(ValidationError, match="one-use grant cannot cross a handoff"):
        AgentMessage.model_validate(data)


def test_gemini_function_call_requires_bound_thought_signature() -> None:
    tool_call_id = uuid4()
    metadata = {
        "schema_version": "1.0",
        "provider_id": "gemini",
        "model_id": "gemini-3.5-flash",
        "interaction_id": "interaction-1",
        "response_id": "response-1",
        "function_call_id": "call-1",
        "bound_tool_call_id": tool_call_id,
        "replay_mode": "verified_replay",
        "provider_signature": None,
    }
    with pytest.raises(ValidationError, match="thought signature"):
        ProviderReplayMetadata.model_validate(metadata)

    metadata["provider_signature"] = {
        "kind": "gemini_thought_signature",
        "value": "opaque-provider-signature",
        "signed_function_call_id": "call-1",
    }
    validated = ProviderReplayMetadata.model_validate(metadata)
    assert (
        validated.provider_signature is not None
        and validated.provider_signature.kind is ProviderSignatureKind.GEMINI_THOUGHT_SIGNATURE
    )


@pytest.mark.parametrize("missing_anchor", ["interaction_id", "response_id"])
def test_verified_replay_requires_provider_anchors(missing_anchor: str) -> None:
    metadata = _verified_tool_replay(uuid4())
    metadata[missing_anchor] = None

    with pytest.raises(ValidationError, match="provider replay anchors must be supplied together"):
        ProviderReplayMetadata.model_validate(metadata)


def test_verified_tool_replay_requires_complete_provider_evidence() -> None:
    data = _tool_message_data()
    data["provider_replay_metadata"] = {
        "schema_version": "1.0",
        "provider_id": "openai",
        "model_id": "gpt-provider-model",
        "interaction_id": "interaction-1",
        "response_id": "response-1",
        "function_call_id": None,
        "bound_tool_call_id": None,
        "replay_mode": "verified_replay",
        "provider_signature": None,
    }

    with pytest.raises(ValidationError, match="provider replay anchors must be supplied together"):
        AgentMessage.model_validate(data)


def test_verified_replay_is_bound_to_exact_jarvis_tool_call() -> None:
    data = _tool_message_data()
    data["provider_replay_metadata"] = _verified_tool_replay(uuid4())

    with pytest.raises(ValidationError, match="bound to another tool call"):
        AgentMessage.model_validate(data)


def test_matching_verified_tool_replay_metadata_is_accepted() -> None:
    data = _tool_message_data()
    tool_call_id = data["payload"]["tool_call_id"]  # type: ignore[index]
    assert isinstance(tool_call_id, UUID)
    data["provider_replay_metadata"] = _verified_tool_replay(tool_call_id)

    message = AgentMessage.model_validate(data)

    assert message.provider_replay_metadata is not None
    assert message.provider_replay_metadata.bound_tool_call_id == message.payload.tool_call_id  # type: ignore[union-attr]


def test_new_provider_call_does_not_require_replay_metadata() -> None:
    message = AgentMessage.model_validate(_tool_message_data())

    assert message.provider_replay_metadata is None


def test_provider_switch_drops_incompatible_replay_metadata() -> None:
    metadata = ProviderReplayMetadata.model_validate(
        {
            "schema_version": "1.0",
            "provider_id": "gemini",
            "model_id": "gemini-3.5-flash",
            "interaction_id": "interaction-1",
            "response_id": "response-1",
            "function_call_id": "call-1",
            "bound_tool_call_id": uuid4(),
            "replay_mode": "verified_replay",
            "provider_signature": {
                "kind": "gemini_thought_signature",
                "value": "opaque-provider-signature",
                "signed_function_call_id": "call-1",
            },
        }
    )
    assert (
        preserve_provider_replay_metadata(
            metadata,
            target_provider=ProviderId.OPENAI,
            supported_signature_kinds=frozenset(),
        )
        is None
    )


def test_duplicate_semantic_tool_call_is_rejected() -> None:
    first = _sealed_message()
    duplicate_data = _tool_message_data()
    duplicate_data["payload"]["tool_call_id"] = first.payload.tool_call_id  # type: ignore[union-attr,index]
    duplicate = seal_agent_message(AgentMessage.model_validate(duplicate_data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        validate_agent_message_batch((first, duplicate))
    assert raised.value.reason_code == "duplicate_tool_call"


def test_tampered_message_fails_integrity_verification() -> None:
    message = _sealed_message()
    tampered_payload = message.payload.model_copy(update={"tool_id": "other-tool"})
    tampered = message.model_copy(update={"payload": tampered_payload})

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_integrity(tampered)
    assert raised.value.reason_code == "integrity_digest_mismatch"


def test_unsigned_digest_is_accepted_only_inside_local_trust_boundary() -> None:
    local_message = _sealed_message()
    verify_agent_message_integrity(local_message)

    remote_data = _tool_message_data()
    remote_data["source_agent"]["kind"] = "remote_agent"  # type: ignore[index]
    remote_data["trust_classification"] = "remote_verified"
    remote_message = seal_agent_message(AgentMessage.model_validate(remote_data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_integrity(remote_message)
    assert raised.value.reason_code == "unsigned_message_outside_local_trust_boundary"


def test_ed25519_signature_verifies_with_explicit_trusted_public_key() -> None:
    private_key = Ed25519PrivateKey.generate()
    message = _signed_message(private_key)

    verify_agent_message_integrity(
        message,
        trusted_public_key=private_key.public_key(),
    )


def test_ed25519_signature_verifies_with_trusted_key_resolver() -> None:
    private_key = Ed25519PrivateKey.generate()
    message = _signed_message(private_key, signing_key_id="installation-key-7")
    resolved_key_ids: list[str] = []

    def resolve_key(key_id: str):
        resolved_key_ids.append(key_id)
        return private_key.public_key()

    verify_agent_message_integrity(
        message,
        trusted_public_key_resolver=resolve_key,
    )

    assert resolved_key_ids == ["installation-key-7"]


def test_signed_message_without_external_trust_anchor_fails_closed() -> None:
    message = _signed_message(Ed25519PrivateKey.generate())

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_integrity(message)
    assert raised.value.reason_code == "trusted_signing_key_required"


def test_ed25519_signature_from_untrusted_key_is_rejected() -> None:
    message = _signed_message(Ed25519PrivateKey.generate())

    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_integrity(
            message,
            trusted_public_key=Ed25519PrivateKey.generate().public_key(),
        )
    assert raised.value.reason_code == "signature_verification_failed"


@pytest.mark.parametrize(
    ("field_name", "replacement"),
    [("signing_key_id", "key-2"), ("signature_algorithm", None)],
)
def test_signature_metadata_is_bound_by_canonical_digest(
    field_name: str,
    replacement: str | None,
) -> None:
    private_key = Ed25519PrivateKey.generate()
    message = _signed_message(private_key, signing_key_id="key-1")
    changed_integrity = message.integrity.model_copy(update={field_name: replacement})
    tampered = message.model_copy(update={"integrity": changed_integrity})

    assert compute_agent_message_digest(tampered) != message.integrity.content_digest
    with pytest.raises(AgentMessageRejectedError) as raised:
        verify_agent_message_integrity(
            tampered,
            trusted_public_key=private_key.public_key(),
        )
    assert raised.value.reason_code == "integrity_digest_mismatch"


def test_batch_verification_accepts_signed_messages_only_with_trusted_resolver() -> None:
    private_key = Ed25519PrivateKey.generate()
    message = _signed_message(private_key)

    with pytest.raises(AgentMessageRejectedError, match="trusted_signing_key_required"):
        validate_agent_message_batch((message,))

    assert validate_agent_message_batch(
        (message,),
        trusted_public_key_resolver=lambda key_id: (
            private_key.public_key() if key_id == "key-1" else None
        ),
    ) == (message,)


def test_approval_required_tool_intent_rejects_absent_grant() -> None:
    data = _tool_message_data()
    data["payload"]["approval_required"] = True  # type: ignore[index]

    with pytest.raises(ValidationError, match="requires a one-use grant"):
        AgentMessage.model_validate(data)


@pytest.mark.parametrize(
    ("field_name", "replacement"),
    [
        ("quest_id", uuid4()),
        ("workflow_version", "workflow-8"),
        ("effect_intent_id", uuid4()),
        ("tool_call_id", uuid4()),
        ("tool_id", "different-tool"),
        ("effect_kind", "non_idempotent"),
        ("parameter_hash", "b" * 64),
        ("capability", "project.write"),
        ("resource_id", "project:other"),
    ],
)
def test_grant_must_match_exact_tool_intent(
    field_name: str,
    replacement: object,
) -> None:
    data = _tool_message_data()
    _attach_matching_grant(data)
    grant = data["permission_context"]["grant_binding"]  # type: ignore[index]
    assert isinstance(grant, dict)
    grant[field_name] = replacement
    if field_name == "capability":
        data["permission_context"]["requested_capabilities"].append(replacement)  # type: ignore[index,union-attr]
    if field_name == "resource_id":
        data["permission_context"]["resource_scope"].append(replacement)  # type: ignore[index,union-attr]

    with pytest.raises(ValidationError, match="does not match its one-use grant"):
        AgentMessage.model_validate(data)


def test_batch_rejects_repeated_one_use_grant_id() -> None:
    first_data = _tool_message_data()
    second_data = _tool_message_data()
    _attach_matching_grant(first_data)
    _attach_matching_grant(second_data)
    first_grant = first_data["permission_context"]["grant_binding"]  # type: ignore[index]
    second_grant = second_data["permission_context"]["grant_binding"]  # type: ignore[index]
    assert isinstance(first_grant, dict)
    assert isinstance(second_grant, dict)
    second_grant["grant_id"] = first_grant["grant_id"]
    first = seal_agent_message(AgentMessage.model_validate(first_data))
    second = seal_agent_message(AgentMessage.model_validate(second_data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        validate_agent_message_batch((first, second))
    assert raised.value.reason_code == "duplicate_one_use_grant"


@pytest.mark.parametrize(
    "present_anchors",
    [
        {"interaction_id"},
        {"interaction_id", "response_id"},
        {"function_call_id", "bound_tool_call_id"},
        {"interaction_id", "response_id", "function_call_id"},
    ],
)
def test_provider_replay_identity_rejects_partial_anchors(
    present_anchors: set[str],
) -> None:
    values: dict[str, object] = {
        "interaction_id": "interaction-1",
        "response_id": "response-1",
        "function_call_id": "provider-call-1",
        "bound_tool_call_id": uuid4(),
    }
    metadata = {
        "schema_version": "1.0",
        "provider_id": "openai",
        "model_id": "gpt-provider-model",
        **{field: value if field in present_anchors else None for field, value in values.items()},
        "replay_mode": "new_call",
        "provider_signature": None,
    }

    with pytest.raises(ValidationError, match="provider replay anchors must be supplied together"):
        ProviderReplayMetadata.model_validate(metadata)


def test_batch_rejects_duplicate_canonical_provider_replay_identity() -> None:
    first_data = _tool_message_data()
    second_data = _tool_message_data()
    first_payload = first_data["payload"]
    second_payload = second_data["payload"]
    assert isinstance(first_payload, dict)
    assert isinstance(second_payload, dict)
    second_payload["tool_call_id"] = first_payload["tool_call_id"]
    first_data["provider_replay_metadata"] = _verified_tool_replay(
        first_payload["tool_call_id"]  # type: ignore[arg-type]
    )
    second_data["provider_replay_metadata"] = _verified_tool_replay(
        second_payload["tool_call_id"]  # type: ignore[arg-type]
    )
    first = seal_agent_message(AgentMessage.model_validate(first_data))
    second = seal_agent_message(AgentMessage.model_validate(second_data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        validate_agent_message_batch((first, second))
    assert raised.value.reason_code == "duplicate_provider_replay"


def test_batch_rejects_conflicting_receipts_for_one_effect_intent() -> None:
    first_data = _tool_message_data()
    first_data["payload_type"] = "tool_result"
    first_data["payload"] = {
        "kind": "tool_result",
        "effect_intent_id": uuid4(),
        "receipt_id": uuid4(),
        "outcome": "succeeded",
        "result_digest": _DIGEST,
        "provider_operation_id": None,
        "idempotency_confirmed": True,
    }
    second_data = _tool_message_data()
    second_data["payload_type"] = "tool_result"
    first_payload = first_data["payload"]
    assert isinstance(first_payload, dict)
    second_data["payload"] = {
        **first_payload,
        "receipt_id": uuid4(),
        "outcome": "failed",
    }
    first = seal_agent_message(AgentMessage.model_validate(first_data))
    second = seal_agent_message(AgentMessage.model_validate(second_data))

    with pytest.raises(AgentMessageRejectedError) as raised:
        validate_agent_message_batch((first, second))
    assert raised.value.reason_code == "conflicting_effect_receipt"


def test_unknown_provider_and_payload_states_are_rejected() -> None:
    data = _tool_message_data()
    data["provider_replay_metadata"] = {
        "schema_version": "1.0",
        "provider_id": "latest-unknown-provider",
        "model_id": "latest",
        "interaction_id": None,
        "response_id": None,
        "function_call_id": None,
        "bound_tool_call_id": None,
        "replay_mode": ProviderReplayMode.NEW_CALL,
        "provider_signature": None,
    }
    with pytest.raises(ValidationError):
        AgentMessage.model_validate(data)


def test_integrity_metadata_rejects_partial_signature() -> None:
    with pytest.raises(ValidationError, match="supplied together"):
        IntegrityMetadata.model_validate(
            {
                "algorithm": "sha256",
                "canonicalization": "jarvis-json-v1",
                "content_digest": _DIGEST,
                "signing_key_id": "key-1",
                "signature_algorithm": None,
                "signature": None,
            }
        )


def test_identity_ids_are_uuid_values() -> None:
    message = _sealed_message()
    assert isinstance(message.source_agent.agent_id, UUID)
    assert message.payload.effect_kind is ToolEffectKind.READ_ONLY  # type: ignore[union-attr]
