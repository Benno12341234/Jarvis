# ADR-M1-015: MemMachine Integration

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 long-term memory provider boundary
- Supersedes: none
- Related: `ADR-M1-007-supabase-e2ee-sync-and-rls.md`

## Context

Milestone 1 requires controlled long-term memory while preserving local-first
operation, exact confirmation before durable promotion, provenance, deletion,
and encrypted optional sync. MemMachine offers a REST API and several memory
models, but adopting its storage and deployment topology as the default would
introduce new services, databases, credentials, model integrations, and failure
modes.

The integration must therefore be real enough to test the upstream HTTP
contract, but it must not make JARVIS dependent on unapproved infrastructure.
Memory is contextual evidence only. It must never grant a capability, satisfy an
approval, or authorize an action.

## Current state

- `memory` and `memory_version` exist only as permitted encrypted object labels
  in the Supabase sync migrations.
- There is no local memory schema, repository, candidate service, retrieval
  service, provenance history, access history, export/import, or deletion
  workflow.
- `backend/pyproject.toml` has no MemMachine client or server dependency and no
  general-purpose HTTP dependency in production requirements.
- No MemMachine endpoint, token, Docker topology, Neo4j instance, PostgreSQL
  instance, embedding provider, LLM provider, or project configuration is
  present.
- The approved milestone plan requires automatic candidate detection followed
  by exact per-memory confirmation. It prohibits silent durable promotion of
  every conversation.
- The existing local policy gateway and encrypted Supabase envelope boundary
  must remain in force.

## Options considered

### Option A: Keep memory permanently local with no MemMachine integration

This has the smallest attack surface but does not validate the requested
integration or preserve an interchangeable provider seam.

### Option B: Embed MemMachine internals or its Python SDK directly

This is convenient but couples JARVIS domain logic to upstream models,
transitive dependencies, configuration, and storage assumptions.

### Option C: Add a versioned MemMachine HTTP adapter behind `MemoryProvider`

JARVIS owns the memory contract and local authority while a real, exact-version
HTTP adapter can be tested and later enabled after evidence and infrastructure
approval.

### Option D: Use the MemMachine MCP server

This adds an MCP execution surface that is outside Milestone 1 and is not needed
for a backend-to-backend memory integration.

## Decision

Option C is selected. JARVIS will implement a provider-neutral
`MemoryProvider`, a local provider as the default, and a real MemMachine v0.3.9
HTTP adapter that is disabled by default.

### Authority and provider contract

The JARVIS memory service owns:

- candidate eligibility and prohibited categories;
- exact user confirmation and content-hash binding;
- canonical memory ID, version, scope, provenance, trust, and retention;
- local operation and deletion ledger;
- access checks, policy decisions, audit evidence, and encrypted sync;
- the rule that memory cannot authorize an action.

`MemoryProvider` is a bounded storage/retrieval port. Its minimum asynchronous
operations are:

- readiness and contract-version health;
- store one already confirmed canonical memory version with a JARVIS operation
  ID;
- retrieve one memory by canonical ID and scope;
- bounded search within an exact scope and result limit;
- bounded listing with an opaque cursor;
- delete one memory and all provider-side versions addressed by the canonical
  deletion operation.

Provider responses are schema-validated, length-bounded, and treated as
untrusted data. Providers do not see candidates that have not been confirmed,
do not decide promotion, and do not return policy or approval decisions.

### Default local composition

The local provider is the only default composition and the local JARVIS ledger
remains authoritative even if another provider is enabled. With no valid
configuration, on startup error, after Lockdown, or after provider circuit
breaker activation, JARVIS uses the local provider and reports the external
provider as disabled or degraded. It does not silently route data to a cloud
MemMachine service.

The local provider must support all user-visible memory workflows before the
external adapter can be considered for activation. Offline operation, review,
versioning, deletion, export, and encrypted Supabase sync must not depend on
MemMachine availability.

### MemMachine HTTP adapter

`MemMachineHttpProvider` targets the tagged MemMachine v0.3.9 REST/OpenAPI
contract. It is an HTTP adapter, not an import of MemMachine server internals,
Python client types, or MCP tools.

The adapter must:

- pin the reviewed v0.3.9 contract and validate every request and response;
- use a configured absolute base URL from an allowlist, disable cross-origin
  redirects, and reject URL user-info, fragments, and unexpected paths;
- require authenticated TLS with normal certificate validation for any
  non-test connection; cleartext HTTP is permitted only on an isolated
  test-only network with synthetic data;
- obtain tokens from the approved secret store, never from source, logs,
  command-line arguments, memory content, or Supabase;
- bind every request to exact JARVIS user, agent, project/workspace, and session
  scope fields supported by the upstream contract;
- use bounded connect/read/total timeouts, response sizes, concurrency, and
  circuit breaking;
- persist a local operation record before mutation and retry mutations only
  when the upstream operation is proven idempotent or reconciliation can prove
  the result;
- keep a durable local mapping between canonical JARVIS IDs and provider IDs;
- normalize upstream errors without logging request or response bodies;
- verify deletion by subsequent scoped lookup/search before declaring external
  deletion complete;
- expose upstream health separately from JARVIS memory health.

An upstream memory hit retains its source, upstream version, retrieval time, and
scope in JARVIS provenance. It is never trusted merely because MemMachine ranked
it highly.

### Data restrictions

Only confirmed memories in allowed categories may be projected to MemMachine.
Passwords, tokens, keys, financial data, health or biometric data, intimate
data, precise private addresses, government identifiers, third-party
confidential data, one-time codes, and uncertain-source content are rejected
before the provider boundary.

No raw transcript, full conversation, project file, approval token, execution
grant, or JARVIS policy document is sent merely to improve retrieval. Side-by-
side tests use synthetic or deliberately sanitized fixtures until a separate
data-use approval explicitly permits otherwise.

### Infrastructure is not implicitly authorized

This ADR does not authorize JARVIS to install or start Docker, Neo4j,
PostgreSQL, embedding services, LLM providers, a managed MemMachine account, or
new network listeners. Official MemMachine documentation describes Neo4j for
episodic memory and SQL/PostgreSQL for profile or semantic memory; those are
material infrastructure additions and require manual approval.

MemMachine's internal graph, if later approved, is a provider implementation
detail. It is not the authoritative JARVIS Project Context Graph and cannot be
queried as one.

## Rejected alternatives

- **MemMachine as the default or sole memory store:** rejected because local
  operation, consent, deletion, and recovery would depend on external
  infrastructure.
- **Direct SDK/domain-model coupling:** rejected because v0.x API churn and
  transitive types would leak across the JARVIS boundary.
- **Automatic upload of all conversations:** rejected because it violates
  category, confirmation, minimization, and provenance rules.
- **Provider ranking as authorization or truth:** rejected because retrieved
  memory is untrusted context, not a control decision.
- **Automatic Docker or database provisioning:** rejected because this ADR does
  not grant host or infrastructure mutation authority.
- **MemMachine MCP or any GitLab MCP integration:** rejected because MCP is
  outside Milestone 1 and unnecessary for this port.
- **Silent fallback from a configured external write to local success:** rejected
  because it would hide divergence; local durability may succeed, but external
  state must be reported as pending or failed.

## Security impact

### Positive

- Keeps consent, policy, provenance, and deletion under JARVIS control.
- Preserves an offline-capable local default and rapid rollback.
- Limits upstream coupling to a small, schema-validated HTTP boundary.
- Makes side-by-side evidence available before private data or production
  availability depends on a new system.

### Risks and mitigations

- **Memory poisoning:** enforce source provenance, scope isolation, allowed
  categories, exact confirmation, and untrusted-result handling.
- **Cross-scope recall:** include all scope dimensions in every operation and
  require zero-leak isolation tests.
- **SSRF or endpoint substitution:** allowlisted absolute base URL, DNS/IP policy,
  redirect rejection, TLS validation, and no user-controlled endpoint.
- **Credential disclosure:** approved secret storage, redacted structured logs,
  bounded diagnostics, and Lockdown zeroization.
- **Duplicate writes or lost deletes:** local operation ledger, deterministic
  reconciliation, idempotency evidence, tombstones, and deletion verification.
- **Upstream compromise or breaking change:** exact v0.3.9 contract pin, artifact
  digest/SBOM review at deployment, schema rejection, circuit breaker, and local
  fallback.
- **Exfiltration through metadata:** send only necessary opaque identifiers and
  scope fields; never include secrets or approval data.
- **Model influence on controls:** extraction and retrieval may propose context,
  but deterministic policy and user confirmation remain outside the provider.

## Migration

1. Define the provider-neutral canonical memory and `MemoryProvider` contracts.
2. Implement and compose the local provider with provenance, versioning,
   review, export, deletion, tombstones, and policy checks.
3. Add contract tests shared by every provider.
4. Implement `MemMachineHttpProvider` against the pinned v0.3.9 OpenAPI
   contract, behind a build/runtime feature that defaults to disabled.
5. Run network-emulated error tests and an isolated real-server test using only
   synthetic fixtures.
6. Run a recorded side-by-side evaluation using the same approved corpus,
   scopes, queries, updates, and deletions against local and MemMachine
   providers.
7. Review security, retrieval quality, latency, resource use, deletion
   convergence, licenses, SBOM, and operating procedures.
8. Obtain explicit manual infrastructure and data-use approval before setting a
   non-test endpoint or enabling any real-data projection.
9. Enable gradually with the local ledger still authoritative and a visible
   provider status.

No external infrastructure is provisioned and no provider is enabled by this
ADR alone.

## Rollback

1. Set provider mode to local and block new MemMachine reads and writes.
2. Preserve and reconcile the authoritative local operation/deletion ledger.
3. Revoke and remove MemMachine credentials from the approved secret store.
4. Export only the provider-to-canonical ID map and non-sensitive operation
   evidence needed to verify cleanup.
5. Delete projected provider data through a separately approved cleanup run and
   verify that scoped retrieval returns no deleted content.
6. Stop or remove external infrastructure only under the infrastructure
   owner's explicit procedure; JARVIS must not destructively remove it.

Rollback never re-promotes unconfirmed provider data and does not remove local
tombstones or provenance.

## Test plan

Automated tests must prove:

1. Local is selected when configuration is absent, disabled, malformed, or
   rejected.
2. The application remains functional when MemMachine is offline, slow,
   malformed, or returns oversized data.
3. All provider operations pass through policy and exact scope checks.
4. Unconfirmed and prohibited-category data never reaches the HTTP adapter.
5. Contract fixtures match the pinned v0.3.9 request and response schemas.
6. Redirects, unexpected hosts, invalid TLS, invalid auth, unsupported versions,
   malformed JSON, unknown fields where forbidden, and size-limit violations
   fail closed.
7. Parallel retries do not create duplicate canonical memories.
8. User, project/workspace, agent, and session scopes never leak into each
   other.
9. Provider results cannot satisfy a capability, approval, or grant check.
10. Delete, update, restart, and interrupted-reconciliation tests converge to
    the local authoritative state.
11. Request bodies, response bodies, tokens, memory text, and prohibited
    metadata do not appear in logs, audit, crash artifacts, or Supabase.
12. Lockdown cancels requests, clears credentials from memory, and prevents new
    external calls.
13. Dependency scans find no MemMachine MCP and no GitLab MCP integration.

The side-by-side acceptance report must show:

- 100% contract and scope-isolation tests passing;
- 100% confirmed deletion fixtures no longer retrievable;
- zero prohibited-data or plaintext-log canary findings;
- local continuity during every injected external outage;
- predeclared retrieval-quality and latency thresholds met, with all
  differences manually reviewed;
- a reviewed resource, license, vulnerability, SBOM, backup, and recovery
  assessment for the proposed infrastructure.

## Activation boundaries

- Provider mode is `local` by default in every environment.
- `MemMachineHttpProvider` remains disabled unless an exact v0.3.9 deployment,
  endpoint, credentials, scopes, and artifact digests are approved.
- Passing unit tests is insufficient; the recorded side-by-side report and
  explicit manual infrastructure approval are both mandatory.
- No private or production data is used during pre-approval testing.
- Any version change, including a v0.3.9 image rebuilt from different inputs,
  requires contract, SBOM, vulnerability, and side-by-side requalification.
- Failure to verify upstream version, identity, scope, or response schema opens
  the circuit and denies external use.
- Memory never authorizes actions, even after activation.
- MemMachine MCP, GitLab MCP, automatic infrastructure provisioning, and
  MemMachine-as-authority remain prohibited.

## Official sources and version status

Sources were checked on 2026-07-29:

- [MemMachine repository](https://github.com/MemMachine/MemMachine) — Apache
  2.0 project documenting REST, Python, TypeScript, and MCP interfaces.
- [MemMachine v0.3.9 release](https://github.com/MemMachine/MemMachine/releases/tag/v0.3.9) —
  released 2026-05-18 and reported as the latest official release when this ADR
  was written.
- [Tagged v0.3.9 source tree](https://github.com/MemMachine/MemMachine/tree/v0.3.9) —
  the normative source for the adapter contract; moving `main` documentation is
  informative only.
- [Official API overview](https://docs.memmachine.ai/api_reference/intro) —
  describes the REST API as the web-standard interoperability interface.
- [Official open-source configuration](https://docs.memmachine.ai/open_source/configuration) —
  documents modular resources and memory configuration.
- [Official database architecture](https://docs.memmachine.ai/open_source/databases) —
  documents Neo4j and PostgreSQL roles, which is why deployment needs separate
  infrastructure approval.

Version `0.3.9` is pre-1.0 and must be treated as change-prone. The implementation
must pin the reviewed OpenAPI artifact and deployment digest rather than trust a
floating image, package, documentation page, or `latest` tag.
