"""Deterministic policy evaluation with deny-overrides semantics."""

from __future__ import annotations

import json
from importlib import resources

from jarvis_backend.policy.models import (
    PolicyContext,
    PolicyDecision,
    PolicyDocument,
    PolicyEffect,
)


def load_default_policy() -> PolicyDocument:
    policy_text = (
        resources.files("jarvis_backend.policy")
        .joinpath("default_policies.json")
        .read_text(encoding="utf-8")
    )
    return PolicyDocument.model_validate(json.loads(policy_text))


class DeterministicPolicyEngine:
    """Evaluate an immutable policy document with default-deny behavior."""

    def __init__(self, policy: PolicyDocument) -> None:
        self._policy = policy

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        matches = tuple(
            rule for rule in self._policy.rules if rule.capability is context.capability
        )
        matched_rule_ids = tuple(rule.rule_id for rule in matches)

        if any(rule.effect is PolicyEffect.DENY for rule in matches):
            return self._decision(
                context=context,
                allowed=False,
                matched_rule_ids=matched_rule_ids,
                reason_code="explicit_deny",
            )
        if any(rule.effect is PolicyEffect.ALLOW for rule in matches):
            return self._decision(
                context=context,
                allowed=True,
                matched_rule_ids=matched_rule_ids,
                reason_code="explicit_allow",
            )
        return self._decision(
            context=context,
            allowed=self._policy.default_effect is PolicyEffect.ALLOW,
            matched_rule_ids=(),
            reason_code="default_policy",
        )

    def _decision(
        self,
        *,
        context: PolicyContext,
        allowed: bool,
        matched_rule_ids: tuple[str, ...],
        reason_code: str,
    ) -> PolicyDecision:
        return PolicyDecision(
            allowed=allowed,
            policy_id=self._policy.policy_id,
            policy_version=self._policy.version,
            capability=context.capability,
            matched_rule_ids=matched_rule_ids,
            reason_code=reason_code,
        )

