# ADR-M1-009: Microsoft Agent Framework Pattern Adoption

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 foundations
- Runtime activation: Inactive; design patterns only
- Supersedes: none

## Context

JARVIS needs typed agent messages, explicit handoffs, replay protection,
checkpoint-aware execution, human approval boundaries, and observable lifecycle
events before it can safely add agents or long-running Quests. Microsoft Agent
Framework (MAF) documents useful patterns for agents, middleware, typed workflow
routing, handoffs, checkpoints, and human-in-the-loop execution.

MAF is also a complete agent and workflow framework. Installing it now would add
a second orchestration surface before JARVIS has a first internal orchestrator,
durable store, agent identity model, or tool-execution contract. Its provider and
workflow features must not bypass the existing local Policy Gateway or change the
local-first deployment model.

## Current implementation

As of this ADR:

- `backend/src/jarvis_backend/ai/contracts.py` contains a provider-neutral,
  one-turn `ChatAdapter`.
- `backend/src/jarvis_backend/ai/deterministic.py` is the only composed chat
  implementation and performs no network access.
- `backend/src/jarvis_backend/policy/gateway.py` is the authoritative execution
  boundary and applies Policy Engine followed by Capability Manager.
- Policy context carries actor, correlation, capability, and resource identifiers
  only. It does not carry agent identity, Quest identity, approval, grant,
  parameter hash, expiry, or replay state.
- There is no agent orchestrator, subagent lifecycle, typed cross-agent envelope,
  handoff ledger, checkpoint repository, Quest runtime, or durable audit chain.
- Neither the Python `agent-framework` package nor any
  `Microsoft.Agents.AI.*` .NET package is declared in a manifest.

This ADR does not claim that any MAF behavior is implemented.

## Decision drivers

- Preserve one authoritative Policy Gateway and one future JARVIS orchestrator.
- Add contracts incrementally without importing a large runtime prematurely.
- Keep deterministic, offline tests possible.
- Make later framework evaluation reversible and evidence-based.
- Prevent framework sessions, middleware, memory, or tools from becoming an
  alternate authorization or persistence path.

## Options considered

### Option A: Install and compose MAF now

Use MAF agents and workflows as the initial JARVIS orchestrator.

This provides ready-made workflow and checkpoint abstractions but introduces
runtime ownership, dependencies, and provider behavior before JARVIS has defined
its own policy, replay, and persistence invariants.

### Option B: Adopt selected patterns without a framework dependency

Use the documented concepts to shape JARVIS-owned contracts while keeping all
runtime code independent of MAF.

This provides a deliberate migration path without creating a second
orchestrator.

### Option C: Ignore MAF

Design all contracts without reference to an established implementation.

This avoids external influence but discards useful, documented patterns and
makes later interoperability harder to assess.

## Decision

JARVIS adopts **Option B**. MAF is a reference pattern source only. No MAF
runtime or package is approved by this ADR.

The following patterns are adopted in JARVIS-owned types:

1. **Typed, versioned messages.** Every future agent or workflow message has a
   message ID, source agent identity, target agent identity, Quest ID, parent
   step ID, UTC timestamp, schema version, payload type, strictly validated
   payload, integrity metadata, permission context, trust classification,
   correlation ID, causation ID, optional expiry, and idempotency key. Fields
   that are semantically inapplicable are explicit nulls where the schema
   permits them; they are never silently omitted or inferred from payload text.
2. **Explicit execution topology.** Deterministic steps and edges are preferred
   for defined business processes. Open-ended model behavior remains bounded
   inside a step and does not choose its own authorization boundary.
3. **Middleware-shaped interception.** Validation, policy authorization,
   quotas, observability, and redaction are composable interceptors, but the
   existing JARVIS Policy Gateway remains the final authority.
4. **Recorded handoffs.** A handoff is a request and acceptance recorded as
   separate events. It never transfers broader capabilities, active grants,
   secrets, or implicit trust.
5. **Checkpoint and resume semantics.** A checkpoint records validated workflow
   state at a safe boundary. Resume reconstructs state from durable JARVIS
   evidence and re-authorizes future work.
6. **Human-in-the-loop suspension.** Work that needs approval enters a visible
   suspended state. Approval is bound to the exact operation parameters and is
   not represented by model text or framework state.
7. **Lifecycle events.** Start, suspend, resume, handoff, tool intent, tool
   result, completion, cancellation, and failure become typed observable events.

MAF terminology must not leak into public JARVIS APIs where a neutral domain term
is sufficient. Internal contracts must be usable without importing MAF.

## Authoritative boundaries

MAF patterns do not change this execution chain:

```text
Windows identity
-> JARVIS Policy Gateway
-> Policy Engine
-> Capability Manager
-> optional Approval Engine
-> one-use, parameter-bound grant
-> JARVIS executor
```

- A framework agent, workflow, session, middleware component, or model response
  cannot mint, extend, inherit, or reuse a JARVIS grant.
- Framework state is never the source of truth for authorization.
- Provider calls, tool calls, persistence, handoffs, and recovery remain behind
  JARVIS ports.
- A more permissive framework outcome cannot override a JARVIS denial.
- Unknown message versions, identities, capabilities, or state transitions fail
  closed.

## Exact activation boundaries

### Boundary 0: Pattern adoption

This ADR activates only the design rules above. It authorizes documentation and
future JARVIS-owned contracts. It authorizes **zero** MAF packages, imports,
services, hosted resources, model calls, or telemetry.

### Boundary 1: Framework evaluation

A MAF proof of concept may begin only when all of the following are true:

1. The typed message envelope, agent identity, handoff record, and replay ledger
   exist as framework-neutral JARVIS contracts.
2. The Policy Gateway has automated tests proving deny-overrides behavior for
   agent, handoff, tool, and resume requests.
3. Durable Quest checkpoint and recovery tests described by ADR-M1-012 pass
   without MAF.
4. A written evaluation names one concrete requirement that the existing
   JARVIS implementation cannot meet economically or safely.
5. The evaluation pins one exact MAF version and transitive lock, records
   package hashes, license, SBOM, supported Python/.NET versions, and security
   review.
6. The proof of concept is an adapter outside domain and policy packages and can
   be removed without a database migration.
7. All evaluation tests run with deterministic model and tool doubles and zero
   production credentials.

At the 2026-07-29 source baseline, these conditions are not met.

### Boundary 2: Runtime composition

Production composition requires a new ADR amendment and all of these measurable
results:

- 1,000 deterministic workflow replays produce identical ordered JARVIS event
  IDs and final state hashes.
- 100 injected crash/restart runs at every supported checkpoint boundary produce
  no duplicate external side effect.
- 100 handoff/replay adversarial cases produce zero identity, capability, or
  grant escalation.
- No unresolved critical or high dependency or static-analysis finding remains.
- The MAF adapter adds no path around the Policy Gateway, verified by an
  architecture test.
- Removing the adapter and running the same contract suite against the native
  implementation succeeds.

Until a new ADR records those results, MAF remains uncomposed.

## Rejected alternatives

- **MAF as the policy engine:** rejected because JARVIS already has a fail-closed
  local authority and framework policy semantics may differ.
- **MAF as the Quest source of truth:** rejected because Quest durability must
  be local, inspectable, encrypted, and recoverable without a framework runtime.
- **MAF sessions as approval evidence:** rejected because session state does not
  provide an exact, one-use, parameter-bound authorization grant.
- **Dual orchestration with automatic fallback:** rejected because two active
  schedulers make replay, cancellation, and side-effect ownership ambiguous.
- **Unpinned preview/latest dependencies:** rejected because the dependency
  graph and behavior would not be reproducible.

## Security impact

The immediate decision reduces supply-chain and authority-expansion risk because
no new executable dependency is added. The adopted patterns improve identity,
replay, and lifecycle evidence when implemented.

The main residual risk is copying a framework pattern without preserving JARVIS
invariants. Reviews must therefore trace every new agent or workflow entry point
to the Policy Gateway and verify that messages are treated as untrusted input.
Prompts, tool descriptions, handoff payloads, checkpoint payloads, and framework
metadata never authorize an action.

No third-party framework telemetry or cloud service is activated by this ADR.

## Migration plan

1. Define framework-neutral message, identity, lifecycle-event, and replay
   schemas in the backend domain/application boundary.
2. Add canonical serialization and version-upgrade rules.
3. Extend policy context with explicit agent, Quest, grant, expiry, and parameter
   evidence without weakening current callers.
4. Implement a native deterministic dispatcher and durable Quest repository.
5. Add adapter conformance tests that any future framework integration must pass.
6. Only after Boundary 1 is satisfied, evaluate MAF behind that adapter.

Existing chat and voice routes remain unchanged during these steps.

## Rollback plan

Before runtime composition, rollback means deleting unused framework-neutral
experimental contracts or ceasing their use; no production state conversion is
required.

After contracts are persisted, rollback must:

1. stop accepting the new schema version;
2. retain existing events read-only;
3. project them through the last supported down-converter where lossless;
4. suspend Quests that cannot be represented safely; and
5. remove the optional adapter while retaining the native Policy Gateway and
   executor.

Rollback never deletes audit or replay evidence and never auto-completes
suspended work.

## Test plan

- Manifest test proving no MAF dependency is present before Boundary 1.
- Strict schema tests for missing, extra, malformed, expired, and unknown-version
  message fields.
- Property tests for canonical serialization and stable message hashes.
- Duplicate, reordered, delayed, and replayed message tests.
- Sender/recipient spoofing and handoff capability-escalation tests.
- Policy tests proving that every dispatch, handoff, tool intent, and resume
  reaches the Policy Gateway.
- Checkpoint tests proving active grants and secrets are not serialized.
- Deterministic native-dispatch tests and framework-adapter conformance tests if
  an evaluation is later approved.

## Consequences

### Positive

- JARVIS gains a clear target design without immediate framework lock-in.
- The existing security authority and provider-neutral seams remain intact.
- A future MAF evaluation can compare equivalent contracts and evidence.

### Costs and limitations

- JARVIS must implement initial message, dispatcher, and durability primitives.
- It does not immediately receive MAF workflow tooling or integrations.
- Pattern drift must be reviewed deliberately rather than inherited through
  package upgrades.

## Official sources and version baseline

Sources were checked on 2026-07-29.

- [Microsoft Agent Framework overview](https://learn.microsoft.com/en-us/agent-framework/overview/)
  describes agents, workflows, sessions, middleware, typed routing,
  checkpointing, and human-in-the-loop support. The page reported an update date
  of 2026-07-10.
- [Microsoft Agent Framework workflows](https://learn.microsoft.com/en-us/agent-framework/workflows/)
  documents executors, typed edges, events, handoffs, and checkpointing.
- [Microsoft Agent Framework middleware](https://learn.microsoft.com/en-us/agent-framework/agents/middleware/)
  documents interception around agent and function execution.
- [Microsoft Agent Framework on PyPI](https://pypi.org/project/agent-framework/)
  listed Python package `agent-framework` 1.12.0, released 2026-07-21, with
  Python 3.10 through 3.14 support.
- [Microsoft Agent Framework source and releases](https://github.com/microsoft/agent-framework)
  are the upstream implementation reference.

Version 1.12.0 is a research baseline, not an approved JARVIS dependency. Any
later evaluation must re-check the then-current official documentation and pin
the exact evaluated package.
