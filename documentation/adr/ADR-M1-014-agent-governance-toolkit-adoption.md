# ADR-M1-014: Agent Governance Toolkit Adoption

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 governance and protected execution boundaries
- Supersedes: none
- Related: `ADR-M1-008-secure-loopback-backend-session.md`

## Context

JARVIS needs stronger agent governance as it grows from a one-turn chat adapter
toward typed agent identities, bounded delegation, quotas, circuit breakers,
durable decision evidence, and Lockdown. The Microsoft Agent Governance Toolkit
(AGT) documents useful patterns for action governance, identity, audit, and
reliability.

JARVIS already has an architectural authority boundary: every protected action
must pass through its local `PolicyGateway`, deterministic policy engine,
capability availability check, and, where required, an exact approval and
one-time grant. Adding a second authoritative policy runtime would create
ambiguous outcomes and a new bypass surface.

AGT 3.7.0 is also a public-preview release. Its official limitations document
states that an evaluator with no loaded policy defaults to `allow`, although
runtime evaluation errors fail closed. The no-policy behavior is incompatible
with JARVIS's default-deny contract.

## Current state

- `backend/src/jarvis_backend/policy/engine.py` implements deterministic
  deny-overrides evaluation and falls back to the policy document's default.
- `backend/src/jarvis_backend/policy/default_policies.json` sets that default to
  `deny`.
- `backend/src/jarvis_backend/policy/gateway.py` requires both an allowed policy
  decision and an available capability.
- The composed policy currently permits only deterministic local chat, local
  transcription, and authenticated local shutdown. Cloud chat is explicitly
  denied.
- There is no general agent orchestrator, agent identity registry, approval
  engine, grant ledger, quota manager, circuit breaker, or tamper-evident audit
  store.
- No AGT package, service, dashboard, policy file, or cloud integration is
  declared in the Python, .NET, or deployment manifests.
- No GitLab MCP integration exists.

## Options considered

### Option A: Install the complete AGT stack and make it authoritative

This would provide many governance components quickly, but it would replace or
duplicate JARVIS's policy boundary, add a large public-preview dependency
surface, and inherit initialization semantics that are not fail-closed enough
for JARVIS.

### Option B: Run JARVIS and AGT as peer policy engines

Both engines could evaluate every request. This still requires a deterministic
conflict rule, duplicates policy configuration, and creates drift and
availability risks.

### Option C: Adopt selected AGT concepts in JARVIS-owned contracts

JARVIS retains one authoritative gateway and implements only the concepts that
fit its threat model and milestone scope.

### Option D: Ignore AGT

This avoids a dependency but also discards useful, reviewed vocabulary for
identity, action interception, audit evidence, quotas, circuit breakers, and
kill switches.

## Decision

Option C is selected. JARVIS adopts governance concepts only. It does not install
or embed the Agent Governance Toolkit in Milestone 1.

### JARVIS remains the sole authority

All protected execution remains behind the JARVIS `PolicyGateway`. No model,
agent framework, provider, memory service, scanner, UI component, or external
governor may call an executor directly.

Production policy documents must declare `default_effect: deny`. Startup rejects
an absent policy, an empty effective policy, an invalid signature/version, or an
allow-by-default policy before protected capabilities are composed.

The effective decision is `allow` only when all required conditions explicitly
allow:

1. JARVIS policy explicitly allows the exact capability and bound resource.
2. The capability is available in the current runtime.
3. Any required human approval and one-time grant are present, current,
   unconsumed, and bound to the canonical request hash.
4. Every configured mandatory secondary control explicitly allows.

An explicit deny from any required control wins. Unknown capability, absent
policy, missing required control, disagreement, malformed result, timeout,
exception, unavailable evidence, or indeterminate state is a denial. An
unconfigured optional design-time comparator is not a runtime control and grants
no authority. An external `allow` can never override a JARVIS denial.

### Concepts adopted

JARVIS-owned contracts may adopt these patterns:

- stable agent and delegation identities propagated in every request;
- least-privilege, task-scoped capabilities;
- policy interception immediately before side effects;
- immutable policy ID, version, matched-rule, actor, resource, and correlation
  evidence for each decision;
- bounded rate, cost, concurrency, recursion, retry, and tool-call budgets;
- circuit breakers with explicit open, half-open, and closed state evidence;
- lifecycle states for registration, activation, suspension, revocation, and
  retirement;
- a local kill switch integrated with JARVIS Lockdown;
- tamper-evident audit records that distinguish requested, authorized, started,
  completed, failed, and outcome-unverified states.

These are JARVIS domain concepts, not copied package APIs. Names and schemas are
kept provider-neutral.

### Concepts not adopted in Milestone 1

The following AGT runtime components remain outside the application:

- AGT policy evaluators, permissive mode, policy loaders, and dashboards;
- AgentMesh identity, DID, trust, discovery, marketplace, or routing services;
- AGT orchestration, runtime rings, RAG governance, or managed/cloud services;
- OPA, Cedar, SPIFFE, Redis, or distributed governance infrastructure introduced
  only to mirror AGT examples;
- any MCP bridge, including GitLab MCP.

AGT documentation is design input, not production policy. Upstream examples,
templates, scores, and compliance claims do not authorize a JARVIS action.

## Rejected alternatives

- **Full-stack AGT installation:** rejected because it adds a second governance
  runtime, public-preview churn, and unsafe no-policy behavior.
- **AGT as the primary engine with JARVIS as fallback:** rejected because a
  fallback can become an authorization bypass and reverses the existing trust
  boundary.
- **Allow-wins or priority-based conflict resolution:** rejected because a less
  restrictive engine could override a local denial.
- **Silent failover when a governor is unavailable:** rejected because control
  failure must not expand authority.
- **Copying AGT source into the repository:** rejected because it obscures
  provenance, patch status, and licensing and creates an unmaintainable fork.
- **Adding GitLab MCP for governance or repository discovery:** rejected; it is
  outside Milestone 1 and must remain absent.

## Security impact

### Positive

- Preserves one auditable authorization boundary.
- Keeps existing default-deny and deny-overrides behavior.
- Avoids a large new software-supply-chain and configuration surface.
- Makes disagreement and control failure deterministic and fail-closed.
- Allows useful identity, quota, circuit-breaker, and audit patterns without
  granting upstream code authority.

### Risks and mitigations

- **Divergence from upstream lessons:** periodically review pinned AGT releases
  as non-executable design input and record accepted changes in new ADRs.
- **Incomplete local implementation:** each adopted concept requires a contract,
  threat-model entry, tests, and observable failure state before use.
- **False sense of coverage:** UI and documentation must say which governance
  controls are actually composed; importing terminology is not implementation.
- **Direct executor bypass:** architecture tests must fail when a protected
  adapter or service can be reached without `PolicyGateway` authorization.
- **Policy drift:** decision evidence always records the exact JARVIS policy ID
  and version; deployment rejects missing or invalid policy documents.

## Migration

1. Keep the current `PolicyGateway` and default policy unchanged.
2. Define provider-neutral agent identity, delegation, budget, circuit-breaker,
   and decision-evidence contracts inside the JARVIS domain.
3. Add controls incrementally behind the gateway; no control becomes mandatory
   until its deny, timeout, restart, and Lockdown paths are tested.
4. Add durable audit storage only after its separate local persistence and key
   management requirements are approved.
5. Update threat models and traceability so each adopted concept maps to code,
   tests, and operational evidence.
6. Treat any future AGT executable evaluation as a new architecture decision,
   not as an implementation detail of this ADR.

No production code or dependency change is made by accepting this ADR.

## Rollback

Because no AGT runtime is installed, rollback does not require data or package
migration. A faulty newly introduced governance concept can be disabled or
removed behind its feature boundary while preserving:

- the JARVIS `PolicyGateway`;
- default-deny policy loading;
- deny-overrides evaluation;
- capability availability checks;
- Lockdown and existing audit evidence.

Rollback must never replace a failed control with implicit allow. Requests that
depend on the removed control remain denied until an explicitly reviewed
alternative exists.

## Test plan

Automated tests must prove:

1. Empty, missing, malformed, unversioned, or allow-by-default JARVIS policy
   fails closed.
2. Explicit deny beats every allow, independent of evaluation order.
3. Unknown capabilities and unavailable capabilities are denied.
4. Any mandatory-control deny, timeout, exception, missing response, or
   indeterminate response is denied.
5. A secondary `allow` cannot override a JARVIS denial.
6. Missing, stale, altered, or replayed approvals and grants are denied.
7. Rate, cost, concurrency, recursion, retry, and tool-call bounds cannot be
   exceeded by parallel or replayed requests.
8. Circuit-breaker state survives the required restart scope and fails closed
   when its state cannot be validated.
9. Lockdown cancels in-flight work, rejects new protected actions, and revokes
   active grants.
10. Decision evidence contains no prompt, secret, memory text, or personal
    content.
11. Dependency and import scans find no AGT runtime package and no GitLab MCP
    component.
12. Architecture tests find no protected executor path that bypasses the
    gateway.

Property tests must cover all combinations of JARVIS, capability, approval,
grant, and mandatory-secondary-control outcomes.

## Activation boundaries

- This ADR immediately governs design but activates no new runtime capability.
- AGT packages, services, dashboards, policies, identities, and network calls
  remain disabled and absent.
- A future executable AGT trial requires a separate ADR, exact version and
  artifact-digest pinning, SBOM and license review, isolated offline fixtures,
  reproduced fail-closed behavior, and explicit infrastructure approval.
- A future secondary evaluator is mandatory only after it is explicitly
  configured as such; once mandatory, its absence or failure denies.
- The JARVIS gateway and most-restrictive aggregation rule cannot be bypassed by
  a feature flag.
- GitLab MCP and all other MCP integrations remain outside Milestone 1.

## Official sources and version status

Sources were checked on 2026-07-29:

- [Microsoft Agent Governance Toolkit repository](https://github.com/microsoft/agent-governance-toolkit)
- [Agent Governance Toolkit v3.7.0 release](https://github.com/microsoft/agent-governance-toolkit/releases/tag/v3.7.0) —
  released 2026-05-18 and marked Public Preview with possible breaking changes
  before GA.
- [Official AGT limitations](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/LIMITATIONS.md) —
  documents action-governance limits, the knowledge-provenance gap, and the
  allow default when no policy is loaded.
- [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) —
  supports least privilege, external-input validation, human review for
  high-impact actions, structured outputs, bounded resources, and separation of
  authorization from model output.

The upstream limitations page is a moving `main` document. Any later review must
record its commit SHA and date; it is not a silently updating normative
dependency of JARVIS.
