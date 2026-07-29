# Codebase Concerns

**Analysis Date:** 2026-07-29

## Critical Gaps

- The WinUI composition root does not start or own
  `SecureBackendProcessHost`; the real desktop stops at
  `UnconfiguredVoiceInteractionService`. The Orb therefore cannot currently
  transcribe, chat, or speak end to end.
- SQLite is documented as the local source of truth, but no local schema,
  repository, migration runner, encryption boundary, or backup integration
  exists.
- Quest, durable checkpoints, replay ledgers, Approval Engine, one-time grants,
  tamper-evident Audit, Memory, Event Bus, Context Graph, Security Findings, and
  Security Scout are absent. Long-term documentation must not be mistaken for
  implementation evidence.
- Supabase has a hardened schema but no runtime authentication or sync client.
  Its existence does not currently provide application persistence.

## Security Risks

- `PolicyContext.actor_id` is hard-coded as `windows-current-user` at current
  call sites; Windows identity is not actually resolved or cryptographically
  propagated.
- The policy model has only allow/deny and capability availability. It has no
  parameter binding, resource-bound approval, expiry, replay prevention,
  agent identity, quota, circuit breaker, or Lockdown revocation.
- Current structured logs are privacy-aware but are not immutable audit
  records. A process with write access can alter or remove operational logs
  without chain verification.
- The backend process host creates a strong per-launch loopback trust boundary,
  but it is unreachable from the real desktop composition and therefore has no
  end-to-end lifecycle evidence.
- The backend README still describes a `JARVIS_SESSION_TOKEN` environment
  fallback that executable code no longer supports. Following that stale
  instruction produces an insecure mental model and a failed launch.
- No dependency, secret, source, SARIF, or supply-chain scanner is configured in
  CI because CI itself is absent.

## Reliability Risks

- There is no durable local state, so current conversation and transcription
  services cannot recover anything after process or Windows restart.
- The chat API does not have a request/message idempotency ledger. Repeating a
  request can repeat a future non-idempotent tool unless execution is redesigned
  before tools are added.
- Voice transcription is single-flight and bounded, but there is no end-to-end
  cancellation proof across microphone, HTTP, provider, TTS, and UI state.
- There is no startup composition or retry strategy for an unexpected backend
  crash after readiness.
- No Python transitive lockfile exists; direct dependencies are pinned, but the
  resolved environment is not reproducible.

## Test and Release Risks

- Forty backend tests pass and Ruff lint is clean, but the current Ruff format
  check reports widespread formatting drift.
- Strict mypy has not been established as a passing baseline with the declared
  Python 3.13 toolchain.
- The desktop builds, but no C# test project exists for process supervision,
  TLS pinning, Orb cancellation, duplicate submission, or buffer disposal.
- Supabase migrations lack a checked-in CLI configuration and automated RLS
  regression suite.
- No workflow builds both stacks or captures security findings. Packaging,
  signing, installation, upgrade, and rollback remain unverified.

## Scope Conflicts

- The production-improvement prompt assumes an existing orchestrator, Quest
  engine, Memory stack, Android client, graph, and audit subsystem. None are
  present in this checkout. They must be introduced as bounded contexts rather
  than “integrated” through empty adapters.
- Earlier Milestone 1 decisions exclude Android, autonomous workflows, RAG,
  MCP/connectors, and broad project writes. Foundational contracts may be
  implemented now, but activating those capabilities requires later approval.
- The PostgreSQL graph preference conflicts with the approved rule that
  Supabase stores only encrypted envelopes. Keep authoritative graph content
  local unless a new privacy decision explicitly permits cloud plaintext.
- Automatic long-term memory conflicts with the prohibition on silently turning
  all conversations into durable memory. Automatic candidate generation is
  compatible; automatic durable promotion is not.

## Priority Order

1. Preserve and wire the secure desktop/backend boundary.
2. Establish encrypted local persistence, immutable audit evidence, and
   resource-bound authorization before adding autonomous tools.
3. Add typed message/replay and durable Quest contracts with crash tests.
4. Complete the local push-to-talk path before activating remote voice
   transports.
5. Add Memory and graph behind provider/repository interfaces.
6. Add scanners and attack fixtures before enabling external agent, MCP,
   connector, or Android surfaces.

---

*Concern analysis: 2026-07-29*
