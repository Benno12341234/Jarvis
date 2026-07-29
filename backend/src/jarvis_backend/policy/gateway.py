"""The only gateway permitted to authorize protected backend execution."""

from __future__ import annotations

from dataclasses import dataclass

from jarvis_backend.policy.engine import DeterministicPolicyEngine
from jarvis_backend.policy.models import Capability, PolicyContext, PolicyDecision


class AuthorizationDeniedError(RuntimeError):
    """Raised when policy or capability evaluation rejects an operation."""

    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__("The requested operation is not authorized.")
        self.decision = decision


@dataclass(frozen=True, slots=True)
class CapabilityManager:
    available: frozenset[Capability]

    def is_available(self, capability: Capability) -> bool:
        return capability in self.available


class PolicyGateway:
    """Enforce Policy Engine -> Capability Manager before returning authorization."""

    def __init__(
        self,
        policy_engine: DeterministicPolicyEngine,
        capability_manager: CapabilityManager,
    ) -> None:
        self._policy_engine = policy_engine
        self._capability_manager = capability_manager

    def authorize(self, context: PolicyContext) -> PolicyDecision:
        policy_decision = self._policy_engine.evaluate(context)
        if not policy_decision.allowed:
            raise AuthorizationDeniedError(policy_decision)
        if not self._capability_manager.is_available(context.capability):
            unavailable = PolicyDecision(
                allowed=False,
                policy_id=policy_decision.policy_id,
                policy_version=policy_decision.policy_version,
                capability=context.capability,
                matched_rule_ids=policy_decision.matched_rule_ids,
                reason_code="capability_unavailable",
            )
            raise AuthorizationDeniedError(unavailable)
        return policy_decision

