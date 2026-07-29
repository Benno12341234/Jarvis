# External Integrations

**Analysis Date:** 2026-07-29

## Status Semantics

- **Implemented and composed** means executable code is reached from the current application composition root in `backend/src/jarvis_backend/main.py` or `desktop/Jarvis.Desktop/App.xaml.cs`.
- **Implemented but not composed** means concrete code exists but the current application entry point does not instantiate or call it, as demonstrated by `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
- **Schema-only** means deployable PostgreSQL migration code exists in `supabase/migrations/`, but no application client or data path exists in `backend/src/jarvis_backend/`.
- **Planned/docs-only** means the capability is described in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` or `documentation/adr/` without a matching dependency and runtime adapter.
- **Not detected** means no manifest entry or feature-specific source exists in `backend/pyproject.toml`, `Directory.Packages.props`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, or `supabase/migrations/`.

## Integration Inventory

| Area | Current status | Concrete evidence |
|---|---|---|
| Local FastAPI API | Implemented and composed in the backend | `backend/src/jarvis_backend/main.py`, `backend/src/jarvis_backend/api/routes/conversation.py`, `backend/src/jarvis_backend/api/routes/voice.py`, `backend/src/jarvis_backend/api/routes/health.py`, `backend/src/jarvis_backend/api/routes/runtime.py` |
| Secure desktop-to-backend host | Implemented but not composed into the current desktop | `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs` exists, while `desktop/Jarvis.Desktop/App.xaml.cs` creates `MainWindow` and `desktop/Jarvis.Desktop/MainWindow.xaml.cs` creates only `UnconfiguredVoiceInteractionService` |
| Microphone capture | Implemented but not composed into the current desktop | `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`, `desktop/Jarvis.Desktop/MainWindow.xaml.cs` |
| Voice transcription API | Implemented with a deterministic local adapter | `backend/src/jarvis_backend/voice/service.py`, `backend/src/jarvis_backend/voice/deterministic.py`, `backend/src/jarvis_backend/main.py` |
| Whisper STT | Planned/docs-only | `backend/src/jarvis_backend/voice/contracts.py`, `backend/README.md`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no package in `backend/pyproject.toml` |
| TTS/audio playback | Planned/docs-only | `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; the active implementation is unavailable in `desktop/Jarvis.Desktop/Services/UnconfiguredVoiceInteractionService.cs` |
| LiveKit | Not detected | `backend/pyproject.toml`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `Directory.Packages.props` |
| Text chat | Implemented with a deterministic, network-free adapter | `backend/src/jarvis_backend/ai/deterministic.py`, `backend/src/jarvis_backend/conversation/service.py`, `backend/src/jarvis_backend/main.py` |
| Gemini chat/TTS | Planned/docs-only | `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no Gemini SDK or adapter in `backend/pyproject.toml` or `backend/src/jarvis_backend/ai/` |
| Supabase/PostgreSQL | Schema-only in repository | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`, `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`; no Supabase client in `backend/pyproject.toml` |
| SQLite local storage | Planned/docs-only | `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`, `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md`; no repository/driver in `backend/src/jarvis_backend/` or `backend/pyproject.toml` |
| Long-term Memory | Cloud envelope object types exist; feature logic is planned/docs-only | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no memory module under `backend/src/jarvis_backend/` |
| MemMachine | Not detected | `backend/pyproject.toml`, `backend/src/jarvis_backend/`, `supabase/migrations/` |
| Quest system | Not detected | `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, `supabase/migrations/`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` |
| Agent framework/orchestration | Not detected; only one provider-neutral chat adapter port exists | `backend/src/jarvis_backend/ai/contracts.py`, `backend/src/jarvis_backend/ai/deterministic.py`, `backend/pyproject.toml` |
| Graph/knowledge graph/vector store | Not detected | `backend/pyproject.toml`, `backend/src/jarvis_backend/`, `supabase/migrations/`; `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` explicitly excludes RAG, vector search, and embeddings |
| Governance/policy gateway | Implemented locally and composed in the backend | `backend/src/jarvis_backend/policy/engine.py`, `backend/src/jarvis_backend/policy/gateway.py`, `backend/src/jarvis_backend/policy/default_policies.json`, `backend/src/jarvis_backend/main.py` |
| AgentAuditKit | Not detected | `backend/pyproject.toml`, `backend/src/jarvis_backend/`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` |
| Tamper-evident audit store | Planned/docs-only | `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; current events are ordinary structured logs in `backend/src/jarvis_backend/observability/logging.py` |
| External monitoring | Not detected | `backend/pyproject.toml`, `backend/src/jarvis_backend/observability/`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj` |

## APIs & External Services

**Local backend API — implemented:**
- FastAPI exposes authenticated routes under `/api/v1` in `backend/src/jarvis_backend/api/routes/`:
  - `POST /api/v1/conversation/turn` in `backend/src/jarvis_backend/api/routes/conversation.py`.
  - `POST /api/v1/voice/transcriptions` in `backend/src/jarvis_backend/api/routes/voice.py`.
  - `GET /api/v1/health` in `backend/src/jarvis_backend/api/routes/health.py`.
  - `POST /api/v1/runtime/shutdown` in `backend/src/jarvis_backend/api/routes/runtime.py`.
- SDK/Client: FastAPI 0.139.2 and Uvicorn 0.51.0 from `backend/pyproject.toml`; .NET `HttpClient` in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Auth: per-launch `X-JARVIS-Session` header, checked with `hmac.compare_digest` in `backend/src/jarvis_backend/security/session.py`.
- Transport: TLS 1.2 minimum on `127.0.0.1` and a dynamic port in `backend/src/jarvis_backend/runtime/server.py`; the desktop pins the launch-specific SPKI hash in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Composition gap: `SecureBackendProcessHost` is not instantiated by `desktop/Jarvis.Desktop/App.xaml.cs` or `desktop/Jarvis.Desktop/MainWindow.xaml.cs`, so the current desktop does not call these routes.

**AI text generation — deterministic local implementation:**
- `ChatAdapter` defines the provider-neutral port in `backend/src/jarvis_backend/ai/contracts.py`.
- `InMemoryDeterministicChatAdapter` creates a repeatable, network-free response and reports provider `local-test` in `backend/src/jarvis_backend/ai/deterministic.py`.
- `ConversationService` performs policy authorization before calling the adapter in `backend/src/jarvis_backend/conversation/service.py`.
- Cloud mode is represented by `ExecutionMode.CLOUD` in `backend/src/jarvis_backend/api/models.py`, but the default policy explicitly denies `ai.chat.cloud` in `backend/src/jarvis_backend/policy/default_policies.json`.
- Gemini is described as the planned provider in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no SDK, HTTP adapter, endpoint, model ID, or credential resolution exists in `backend/pyproject.toml` or `backend/src/jarvis_backend/ai/`.

**Voice and media — partially implemented local path:**
- Microphone capture uses Windows `MediaCapture` and produces mono, 16 kHz, 16-bit PCM WAV entirely in memory in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`.
- Captured buffers are cleared on disposal in `desktop/Jarvis.Desktop/Models/CapturedAudio.cs`.
- Backend ingestion accepts only unencoded `audio/wav`, enforces an 8 MiB request ceiling, and streams into bounded memory in `backend/src/jarvis_backend/api/routes/voice.py`.
- RIFF/WAVE validation permits 0.25–60 seconds, mono/stereo PCM, 8–192 kHz, and 8/16/24/32-bit samples in `backend/src/jarvis_backend/voice/wav.py`.
- Transcription is serialized to one active operation, policy-gated, and normalized with quality/manual-confirmation metadata in `backend/src/jarvis_backend/voice/service.py`.
- The active adapter discards audio and returns fixed local-test metadata in `backend/src/jarvis_backend/voice/deterministic.py`; no speech recognition model is loaded.
- The desktop UI uses `UnconfiguredVoiceInteractionService` in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`, so microphone capture, transcription API, chat submission, and speech playback are not currently connected end to end.
- Whisper and Gemini TTS are next-stage roadmap items in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; LiveKit is absent from both manifests and source in `backend/pyproject.toml` and `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.

**Supabase — schema present, application adapter absent:**
- Service: a dedicated Supabase-managed PostgreSQL project is the intended encrypted-sync target in `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md`; the repository contains deployable migrations under `supabase/migrations/`.
- SDK/Client: not detected in `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Auth: migrations rely on Supabase Auth roles and `auth.uid()` in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Runtime status: no code in `backend/src/jarvis_backend/` performs Anonymous Auth, stores access/refresh tokens, validates a Supabase project/host, calls the Data API, encrypts an envelope, uploads/downloads a record, or processes a sync cursor.
- Deployment status: `README.md` states that the dedicated project contains the first schema, but the repository contains no Supabase CLI config, migration-application script, CI job, or deployment evidence beyond `supabase/migrations/`.

**Operating-system integrations:**
- Windows microphone/privacy broker: `Windows.Media.Capture` in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`.
- Windows process supervision and anonymous standard pipes: `System.Diagnostics.Process` in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Windows/.NET cryptography: ephemeral ECDSA P-256 certificates, encrypted PKCS#8 keys, SHA-256 SPKI pins, and secret memory clearing in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Parent-process liveness: Windows `kernel32` process APIs via `ctypes` in `backend/src/jarvis_backend/runtime/parent.py`.
- Windows Credential Manager, DPAPI, Windows Hello, and MSIX signing are described in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` but have no implementation in `desktop/Jarvis.Desktop/` or `backend/src/jarvis_backend/`.

## Data Storage

**Databases:**
- Supabase/PostgreSQL schema — implemented as migrations:
  - `jarvis_api.devices`: one installation identity per authenticated user in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
  - `jarvis_api.device_revocations`: immutable revocations in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
  - `jarvis_api.sync_records`: append-only encrypted object revisions with operation idempotency, revision uniqueness, 12-byte nonces, ciphertext bounds, and SHA-256 evidence in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
  - `jarvis_api.sync_tombstones`: immutable deletion markers in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
  - Composite foreign-key indexes are added by `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`.
- Connection: not implemented; there is no database URL or Supabase endpoint configuration in `backend/src/jarvis_backend/` or `backend/pyproject.toml`.
- Client: not implemented; no ORM, PostgreSQL driver, REST client, or Supabase SDK is declared in `backend/pyproject.toml`.
- SQLite: planned as the local source of truth in `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md` and `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`, but no SQLite database schema, migration, repository, or driver exists in `backend/src/jarvis_backend/` or `backend/pyproject.toml`.

**Memory data status:**
- `memory` and `memory_version` are permitted ciphertext envelope types in checks on `jarvis_api.sync_records` and `jarvis_api.sync_tombstones` in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Those object-type labels do not implement memory extraction, candidate review, confirmation, local persistence, retrieval, versioning, or deletion; those steps remain roadmap items in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- MemMachine is not referenced or declared in `backend/pyproject.toml`, `backend/src/jarvis_backend/`, or `supabase/migrations/`.

**File Storage:**
- Runtime TLS material is created in a unique temporary directory and deleted after readiness/shutdown by `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Audio is kept in an `InMemoryRandomAccessStream` and promoted to a disposable byte buffer only on stop in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs` and `desktop/Jarvis.Desktop/Models/CapturedAudio.cs`.
- Persistent application files, project-context files, model artifacts, backups, and encrypted local databases are not implemented under `backend/src/jarvis_backend/` or `desktop/Jarvis.Desktop/`.

**Caching:**
- No Redis, distributed cache, HTTP cache, or application cache dependency is declared in `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- API responses explicitly receive `Cache-Control: no-store` and `Pragma: no-cache` in `backend/src/jarvis_backend/observability/middleware.py`.
- Current chat and transcription adapters are in-process and stateless apart from the one-operation voice lock in `backend/src/jarvis_backend/voice/service.py`.

## Authentication & Identity

**Local desktop/backend session — implemented:**
- Auth Provider: custom per-launch session authentication in `backend/src/jarvis_backend/security/session.py`.
- Desktop creates a 256-bit Base64URL token and transmits it through redirected standard input in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Backend validates the bounded one-use bootstrap, exact loopback host, dynamic port request, absolute TLS paths, parent PID, and protocol version in `backend/src/jarvis_backend/runtime/contracts.py` and `backend/src/jarvis_backend/runtime/bootstrap.py`.
- Every API router depends on `require_session` in `backend/src/jarvis_backend/api/routes/`; session comparison is constant-time in `backend/src/jarvis_backend/security/session.py`.
- Endpoint identity is separately pinned to an ephemeral certificate SPKI hash in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

**Supabase identity — schema expectation only:**
- Auth Provider: planned Supabase Anonymous Auth installation identity in `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md`.
- RLS uses `(select auth.uid()) = user_id`, denies `anon`, and grants minimal operations only to `authenticated` in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Anonymous sign-up, token refresh, Windows Credential Manager storage, revocation calls, and app-session recovery are not implemented in `backend/src/jarvis_backend/`.

**Human identity — planned:**
- Windows is the intended only visible human identity, and Windows Hello is planned for Lockdown recovery in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- Current authorization context hard-codes actor `windows-current-user` rather than querying Windows identity in `backend/src/jarvis_backend/conversation/service.py`, `backend/src/jarvis_backend/voice/service.py`, and `backend/src/jarvis_backend/api/routes/runtime.py`.

## Policy, Governance & Audit

**Implemented governance core:**
- Default-deny, deny-overrides policy evaluation is implemented in `backend/src/jarvis_backend/policy/engine.py`.
- `PolicyGateway` enforces policy first and capability availability second in `backend/src/jarvis_backend/policy/gateway.py`.
- The composed capability set permits local deterministic chat, local transcription, and authenticated local runtime shutdown in `backend/src/jarvis_backend/main.py`.
- Cloud chat is explicitly denied until a provider and approval path exist in `backend/src/jarvis_backend/policy/default_policies.json`.
- API responses include policy ID/version/capability evidence in `backend/src/jarvis_backend/api/models.py`, `backend/src/jarvis_backend/conversation/service.py`, and `backend/src/jarvis_backend/voice/service.py`.

**Governance gaps/planned layers:**
- Approval Engine, one-time grants, grant hashing, executor isolation, and Lockdown orchestration are roadmap items in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no corresponding modules exist under `backend/src/jarvis_backend/`.
- AgentAuditKit is not declared in `backend/pyproject.toml` and has no adapter under `backend/src/jarvis_backend/`.
- A tamper-evident HMAC-chained audit database is planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; current audit-like evidence is emitted as ordinary structured logs by `backend/src/jarvis_backend/observability/logging.py`.

**Agent, Quest, and graph boundaries:**
- The only agent-adjacent abstraction is the one-turn `ChatAdapter` protocol in `backend/src/jarvis_backend/ai/contracts.py`; it has no tools, planning loop, memory binding, graph access, subagents, or autonomous execution.
- The roadmap explicitly excludes plugins, connectors, MCP, and autonomous workflows in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- No Quest entity, service, table, route, state machine, or dependency exists under `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, or `supabase/migrations/`.
- No graph model, edge/node table, graph database driver, knowledge graph service, embedding provider, vector extension, or `pgvector` dependency exists in `backend/pyproject.toml` or `supabase/migrations/`; RAG/vector search/embeddings are explicitly out of scope in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.

## Monitoring & Observability

**Error Tracking:**
- External service: none detected in `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- FastAPI exception handlers normalize validation, authentication, policy, voice, runtime, and unexpected errors in `backend/src/jarvis_backend/api/errors.py`.

**Logs:**
- Python standard logging emits compact JSON to the process stream through `SafeJsonFormatter` in `backend/src/jarvis_backend/observability/logging.py`.
- Sensitive field names such as content, prompts, audio, tokens, credentials, and transcripts are redacted by construction in `backend/src/jarvis_backend/observability/logging.py`.
- Correlation IDs are accepted/generated per request and returned in `X-Correlation-ID` by `backend/src/jarvis_backend/observability/middleware.py`.
- The desktop drains backend standard error without routing it to a vendor in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- No Sentry, OpenTelemetry, Application Insights, metrics exporter, tracing backend, log collector, or retention implementation is declared in `backend/pyproject.toml`; log rotation remains planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.

## CI/CD & Deployment

**Hosting:**
- Desktop: local Windows 11 x64 self-contained WinUI process configured in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Backend: desktop-owned local child process with an HTTPS listener on `127.0.0.1:0` in `backend/src/jarvis_backend/runtime/server.py`.
- Database: Supabase/PostgreSQL migration target represented by `supabase/migrations/`.
- No remote backend hosting platform or container target is configured alongside `backend/pyproject.toml` or `Jarvis_Assistant.slnx`.

**CI Pipeline:**
- None detected; no GitHub Actions, Azure Pipelines, GitLab CI, container build, or other pipeline file exists with `Jarvis_Assistant.slnx` and `backend/pyproject.toml`.
- Windows GitHub Actions, security scans, SBOM creation, and deterministic AI-only CI are planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.

**Release/Deployment:**
- `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj` enables MSIX tooling but sets `WindowsPackageType=None`; current build configuration produces a self-contained unpackaged `win-x64` app.
- Manual signed MSIX installation, signing keys, release evidence, upgrade, and rollback are planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- No Supabase CLI project config, migration deployment command, environment promotion, or project-ref guard implementation is checked in under `supabase/`.

## Environment Configuration

**Required env vars:**
- None are consumed by current executable source in `backend/src/jarvis_backend/` or `desktop/Jarvis.Desktop/`.
- `backend/README.md` documents `JARVIS_SESSION_TOKEN` for local development, but `backend/src/jarvis_backend/security/session.py` requires an explicit function argument and does not inspect the process environment.
- No Gemini key, Supabase URL/key, database URL, LiveKit URL/key, MemMachine configuration, AgentAuditKit configuration, Whisper model path, or graph endpoint variable is defined in `backend/pyproject.toml` or executable source.

**Secrets location:**
- The runtime session token and ephemeral private-key password live in memory and the one-use bootstrap pipe in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs` and `backend/src/jarvis_backend/runtime/bootstrap.py`.
- The encrypted private key and certificate exist only in a unique temporary launch directory and are deleted best-effort by `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- No `.env` files are present in the repository, and no checked-in provider secret configuration is represented by `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Windows Credential Manager storage for cloud tokens and DPAPI storage for encryption keys are planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`, not implemented under `backend/src/jarvis_backend/` or `desktop/Jarvis.Desktop/`.

## Webhooks & Callbacks

**Incoming:**
- None; the only incoming network interface is the authenticated local FastAPI API in `backend/src/jarvis_backend/api/routes/`.
- No public callback, OAuth redirect, webhook signature verifier, or externally reachable listener exists in `backend/src/jarvis_backend/`.

**Outgoing:**
- None to external services; current chat and voice adapters are network-free in `backend/src/jarvis_backend/ai/deterministic.py` and `backend/src/jarvis_backend/voice/deterministic.py`.
- The desktop's only HTTP client is scoped to the pinned loopback backend in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Supabase sync, Gemini requests, TTS requests, LiveKit sessions, MemMachine operations, AgentAuditKit export, and graph calls are not implemented in `backend/src/jarvis_backend/`.

---

*Integration audit: 2026-07-29*
