# JARVIS Production Integration Inventory

**Status:** Phase 0 baseline  
**Date:** 2026-07-29  
**Scope:** Executable source, migrations, dependency manifests, tests, build
configuration, and currently approved architecture records in this repository.

## Executive finding

JARVIS is an early but functional Windows-first vertical slice, not yet the
feature-complete production platform described by the long-term specification.
It already has a native WinUI Orb, a supervised local FastAPI backend, a
fail-closed policy boundary, deterministic chat and transcription test adapters,
secure loopback session bootstrapping, and a hardened Supabase encrypted-sync
schema. Most requested production integrations do not yet exist in executable
code.

The implementation work must therefore extend the existing policy, runtime,
voice, and sync boundaries. It must not describe planned Quest, Memory, graph,
scanner, Android, or cloud-provider functionality as if it were already active.

## Current architecture

| Area | Current production reality |
|---|---|
| Desktop | C# 14 / .NET 10 / WinUI 3. The Orb and its interaction controller are implemented. Native microphone capture and a secure backend process host exist but are not composed into `MainWindow`; the active voice service is deliberately unconfigured. |
| Backend | Python 3.13 target, modular FastAPI monolith, Pydantic schemas, Uvicorn TLS runtime, and structured redacting logs. |
| Local process boundary | The desktop creates a one-launch token and ephemeral TLS identity, starts the backend as a non-administrator child, communicates only with `127.0.0.1` on an OS-selected port, pins the backend SPKI identity, and supervises process lifetime. This host exists but is not yet wired into application startup. |
| Policy | Local `PolicyGateway` plus deterministic deny-overrides `PolicyEngine`. Local chat, local transcription, and authenticated shutdown are the only composed capabilities. Cloud chat remains explicitly denied. |
| AI | One provider-neutral `ChatAdapter` and a deterministic, network-free test implementation. No Gemini client, model router, tool loop, subagent runtime, or provider handoff implementation exists. |
| Voice | Provider-neutral transcription contract, bounded WAV validation, serialized local transcription service, and deterministic test adapter. Native 16 kHz mono PCM capture exists. No Whisper runtime, TTS, wake word, streaming transport, LiveKit, NVIDIA adapter, or end-to-end UI composition exists. |
| Data | Hardened Supabase/PostgreSQL migrations implement E2EE sync envelopes, device registration/revocation, revisions, tombstones, grants, RLS, forced RLS, and indexes. There is no runtime Supabase client. SQLite is documented as the local source of truth but has no schema or repository implementation yet. |
| Observability | Correlation IDs, normalized API errors, no-store responses, and safe JSON logs exist. Durable log retention, metrics, traces, and tamper-evident audit persistence do not. |
| Deployment | The WinUI project builds as a self-contained Windows x64 application. MSIX tooling is enabled, but packaging, signing, release automation, and CI are not implemented. |

## Requested subsystem inventory

### Agent framework and messages

- No central agent orchestrator or subagent lifecycle exists in executable code.
- The current adjacent abstraction is a one-turn `ChatAdapter`.
- There is no typed cross-agent envelope, replay ledger, provider handoff record,
  agent identity propagation, verified checkpoint, or Quest Log.
- Microsoft Agent Framework is not installed.

**Required extension point:** add internal typed message and replay contracts
behind the existing Policy Gateway before introducing any autonomous execution.
Adopt patterns selectively; do not add a second orchestrator.

### Voice

- LiveKit and NVIDIA voice dependencies are absent.
- The existing local path has strong input bounds and an appropriate provider
  seam, but it ends at a deterministic transcription adapter.
- Desktop capture, secure backend hosting, transcription, chat, playback, and Orb
  states are not connected end to end.
- Android remote voice is absent.

**Required extension point:** formalize provider-neutral session, STT, TTS, turn
detection, and transport interfaces. Keep the working local push-to-talk path as
the first production composition. Treat LiveKit as a measured, isolated remote
transport candidate and NVIDIA as an optional adapter/reference because the
approved PC has no suitable NVIDIA GPU.

### Quest durability

- No Quest entity, state machine, checkpoint table, recovery service, route, or
  UI exists.
- Restart recovery and renewed post-restart approvals are therefore absent.
- Mastra is not installed.

**Required extension point:** implement one Quest domain with stable scoped
sessions, an append-only execution/replay ledger, verified checkpoints, and
visible recovery states. Mastra patterns may inform this design but must not
create a parallel workflow engine.

### Memory

- `memory` and `memory_version` currently exist only as encrypted Supabase sync
  object labels.
- No local Memory repository, candidate review, extraction, retrieval,
  provenance, access history, export/import, or deletion workflow exists.
- MemMachine is absent.

**Required extension point:** create a bounded `MemoryProvider` and safe local
implementation first, then a real but disabled-by-default MemMachine HTTP
adapter. The adapter may be enabled only after side-by-side tests and explicit
infrastructure approval. Memory content must never authorize an action.

### Project Context Graph

- No graph schema, repository, indexer, API, or UI exists.
- No Neo4j, pgvector, or graph dependency is installed.

**Required extension point:** use versioned relational node/edge contracts.
Because the approved Supabase boundary permits only encrypted sync envelopes,
the authoritative Milestone 1 graph should remain local; encrypted graph
revisions may synchronize through Supabase. A dedicated graph database is not
justified.

### Governance and security scanners

- JARVIS already has a small, local, fail-closed Policy Gateway and
  deny-overrides engine.
- It lacks agent identities, quotas, rate limits, circuit breakers, persistent
  tamper-evident audit records, and unified security findings.
- Microsoft Agent Governance Toolkit, AgentAuditKit, Semgrep, Snyk, SARIF
  ingestion, secret scanning workflows, and CI are absent.
- The rejected GitLab MCP integration is absent and must remain absent.

**Required extension point:** retain JARVIS as the authoritative policy boundary,
adapt compatible governance patterns, normalize scanner output into one findings
model, and introduce AgentAuditKit as exact-version-pinned and non-blocking until
each blocking rule has a reproduced fixture and reviewed severity.

### Security intelligence

- No Security Scout state, source fingerprinting, deduplication, advisory
  verification, or generated regression-test workflow exists.
- The `awesome-ai-agent-attacks` list is not a runtime dependency.

**Required extension point:** implement a proposal-only workflow whose output is
reports, fixtures, and proposed diffs. It must never activate production policy
without approval.

## Database baseline

Current Supabase migrations define:

- `jarvis_api.devices`
- `jarvis_api.device_revocations`
- `jarvis_api.sync_records`
- `jarvis_api.sync_tombstones`
- private helper functions and constraints used by RLS
- composite foreign-key indexes

The migrations use authenticated ownership checks, deny anonymous access, force
RLS, append-only records, idempotency keys, bounded ciphertext, unique 12-byte
nonces, and SHA-256 evidence. No application-side database connection exists.

Future migrations must be additive, explicitly grant only required operations,
preserve RLS/forced RLS, target only the approved JARVIS Supabase project, and
include rollback instructions. Plaintext private content, graph labels, memory
content, prompts, transcripts, and secrets must not be moved into Supabase.

## Verification baseline

| Check | Result |
|---|---|
| Backend pytest suite | 40 passed |
| Ruff lint | Passed |
| Desktop restore | Passed after the pinned NuGet packages were made available |
| Desktop Debug build | Passed with 0 warnings and 0 errors |
| Desktop automated tests | None exist |
| Python strict type check | Not yet established as a passing baseline |
| Python reproducible transitive lock | Missing |
| CI | Missing |
| Supabase live security advisors | Previously reported clean for the current two migrations; new migrations require fresh verification |

## Conflicts and governing resolutions

1. **Long-term specification versus executable reality.** The supplied task
   describes existing orchestrator, Quest, Memory, Android, graph, and audit
   systems that are not present here. Implementation must build them
   incrementally and documentation must label inactive capabilities honestly.
2. **Milestone 1 scope versus expanded production task.** Earlier approved
   Milestone 1 documentation excludes Android, autonomous workflows, RAG, and
   general connector/MCP behavior. The new task authorizes foundational schemas,
   interfaces, recovery, graph, memory-provider, security, and voice work, but
   it does not silently authorize external production activation or Android
   deployment.
3. **Local-first privacy versus PostgreSQL graph preference.** The existing
   approved sync ADR prohibits plaintext personal data in Supabase. Therefore,
   relational graph data is authoritative locally and only encrypted envelopes
   may sync. This least-privileged exception must be captured in the graph ADR.
4. **Automatic long-term memory versus manual-memory safety.** The user later
   requested automatic long-term memory, while the approved security rules
   prohibit converting all conversations directly into durable memory. The safe
   implementation is automatic *candidate proposal* plus policy/review,
   provenance, trust, and deletion controls—not silent durable promotion.
5. **LiveKit/NVIDIA goals versus current hardware and platform.** The current
   local push-to-talk path does not need a network session layer, and the target
   PC lacks NVIDIA hardware. Provider seams and measurable experiments are
   justified; unconditional runtime activation is not.
6. **MemMachine “real integration” versus new infrastructure.** A real adapter
   and contract tests are authorized. Enabling MemMachine's external services,
   Docker topology, provider keys, or migration as default requires separate
   environment approval and successful side-by-side evidence.
7. **External governance defaults.** Any toolkit behavior that can allow when
   no policy is loaded is incompatible. The most restrictive decision wins and
   JARVIS remains fail-closed.

## Phase 0 conclusion

The repository can be extended safely without a rewrite. The protected seams are
the Policy Gateway, the supervised loopback boundary, provider protocols, and
encrypted Supabase envelope model. The next step is to record nine ADRs before
adding shared schemas, local persistence, UI composition, or dependencies.

