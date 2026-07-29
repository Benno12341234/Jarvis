"""Deterministic policy and capability tests."""

from __future__ import annotations

from uuid import uuid4

import pytest

from jarvis_backend.policy.engine import DeterministicPolicyEngine
from jarvis_backend.policy.gateway import (
    AuthorizationDeniedError,
    CapabilityManager,
    PolicyGateway,
)
from jarvis_backend.policy.models import (
    Capability,
    PolicyContext,
    PolicyDocument,
)


def _context(capability: Capability) -> PolicyContext:
    return PolicyContext(
        actor_id="test-user",
        correlation_id=uuid4(),
        capability=capability,
        resource_id="test-resource",
    )


def test_deny_rule_wins_over_allow_rule() -> None:
    document = PolicyDocument.model_validate(
        {
            "policy_id": "test",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "allow",
                    "capability": "ai.chat.cloud",
                    "effect": "allow",
                },
                {
                    "rule_id": "deny",
                    "capability": "ai.chat.cloud",
                    "effect": "deny",
                },
            ],
        }
    )
    decision = DeterministicPolicyEngine(document).evaluate(
        _context(Capability.AI_CHAT_CLOUD)
    )
    assert decision.allowed is False
    assert decision.reason_code == "explicit_deny"


def test_capability_manager_can_reject_a_policy_allowed_operation() -> None:
    document = PolicyDocument.model_validate(
        {
            "policy_id": "test",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "allow-local",
                    "capability": "ai.chat.local",
                    "effect": "allow",
                }
            ],
        }
    )
    gateway = PolicyGateway(
        DeterministicPolicyEngine(document),
        CapabilityManager(available=frozenset()),
    )

    with pytest.raises(AuthorizationDeniedError) as raised:
        gateway.authorize(_context(Capability.AI_CHAT_LOCAL))

    assert raised.value.decision.reason_code == "capability_unavailable"

