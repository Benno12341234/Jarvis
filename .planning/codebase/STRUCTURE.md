# Codebase Structure

**Analysis Date:** 2026-07-29

## Directory Layout

```text
Jarvis_Assistant/
├── backend/
│   ├── pyproject.toml                 # Python package/tool configuration
│   ├── README.md                      # Backend boundary and manual-run notes
│   ├── src/jarvis_backend/
│   │   ├── main.py                    # FastAPI composition root
│   │   ├── ai/                        # Chat provider port + deterministic adapter
│   │   ├── api/
│   │   │   └── routes/                # Health, conversation, voice, runtime HTTP routes
│   │   ├── conversation/              # Conversation application service
│   │   ├── observability/             # Correlation, headers, safe JSON logging
│   │   ├── policy/                    # Capability models, engine, gateway, policy JSON
│   │   ├── runtime/                   # Supervised bootstrap/server/parent lifecycle
│   │   ├── security/                  # Per-launch session authentication
│   │   └── voice/                     # WAV validation, transcription port/service/adapter
│   └── tests/                         # Python backend unit/API contract tests
├── desktop/
│   ├── README.md                      # Desktop slice status
│   └── Jarvis.Desktop/
│       ├── App.xaml*                  # WinUI application entry/resources
│       ├── MainWindow.xaml*           # Main Orb workflow view
│       ├── Controls/                  # Reusable JarvisOrb XAML control
│       ├── Models/                    # Presentation/audio/backend-session value objects
│       ├── Presentation/              # Orb interaction state machine
│       └── Services/
│           ├── Audio/                 # Microphone port + Windows MediaCapture adapter
│           └── Backend/               # Child-process port + secure supervisor
├── documentation/
│   ├── adr/                           # Accepted architecture decisions
│   └── planning/                      # Milestone implementation plan
├── supabase/
│   └── migrations/                    # PostgreSQL encrypted-sync schema and indexes
├── .planning/
│   └── codebase/                      # Generated codebase maps
├── Directory.Build.props              # Shared .NET compiler/build policy
├── Directory.Packages.props           # Central .NET package versions
├── global.json                        # Pinned .NET SDK
├── Jarvis_Assistant.slnx              # Desktop-only .NET solution
└── README.md                          # Product boundary and security invariants
```

No source directories for Agent, Quest, Memory, Event, Audit, Graph, SQLite persistence, Supabase runtime integration, Android, MCP, or connectors exist under `backend/src/jarvis_backend/` or `desktop/Jarvis.Desktop/`.

## Directory Purposes

### `backend/src/jarvis_backend/`

- Purpose: Local modular FastAPI backend process.
- Contains: API, application orchestration, deterministic provider adapters, policy enforcement, session authentication, observability, voice validation, and supervised runtime code.
- Key files: `backend/src/jarvis_backend/main.py`, `backend/src/jarvis_backend/runtime/server.py`, `backend/src/jarvis_backend/policy/gateway.py`.
- Boundary: This is the correct side of the desktop/backend process boundary for business logic, persistence, cloud adapters, agent orchestration, Quest recovery, Memory, Event, Audit, and Graph services.

### `backend/src/jarvis_backend/api/`

- Purpose: HTTP transport boundary.
- Contains: Strict Pydantic wire models, FastAPI dependency accessors, safe error mapping, and versioned routers.
- Key files: `backend/src/jarvis_backend/api/models.py`, `backend/src/jarvis_backend/api/errors.py`, `backend/src/jarvis_backend/api/routes/`.
- Placement rule: Put HTTP parsing/serialization here; keep provider and persistence logic in domain/application packages.

### `backend/src/jarvis_backend/ai/`

- Purpose: Provider-independent text-generation boundary.
- Contains: `ChatAdapter`, immutable generation request/result records, and a deterministic network-free adapter.
- Key files: `backend/src/jarvis_backend/ai/contracts.py`, `backend/src/jarvis_backend/ai/deterministic.py`.
- Boundary: This directory does not implement an agent framework, model router, tool executor, subagents, streaming, or provider failover.

### `backend/src/jarvis_backend/conversation/`

- Purpose: Orchestrate one authenticated/policy-gated conversation turn.
- Contains: One `ConversationService`.
- Key file: `backend/src/jarvis_backend/conversation/service.py`.
- Boundary: The service is stateless and does not persist conversations/messages.

### `backend/src/jarvis_backend/policy/`

- Purpose: Deterministic protected-operation authorization.
- Contains: Capabilities, contexts, decisions, JSON rule schema, deny-overrides engine, capability manager, and gateway.
- Key files: `backend/src/jarvis_backend/policy/models.py`, `backend/src/jarvis_backend/policy/engine.py`, `backend/src/jarvis_backend/policy/gateway.py`, `backend/src/jarvis_backend/policy/default_policies.json`.
- Placement rule: Every new protected backend executor must call this gateway or a deliberately evolved successor; do not authorize inside provider/model code.
- Boundary: Approval records, one-use grants, parameter hashes, agent identities, Quest scope, and durable revocation are absent.

### `backend/src/jarvis_backend/runtime/`

- Purpose: Own the child side of the secure desktop/backend lifecycle.
- Contains: Bootstrap/readiness contracts, bounded pipe parsing, HTTPS Uvicorn setup, parent liveness checks, graceful shutdown callback, and stable startup errors.
- Key files: `backend/src/jarvis_backend/runtime/__main__.py`, `backend/src/jarvis_backend/runtime/server.py`, `backend/src/jarvis_backend/runtime/contracts.py`.
- Placement rule: Keep process/bootstrap mechanics here; do not place conversation, voice, Quest, or persistence logic in the runtime package.

### `backend/src/jarvis_backend/security/`

- Purpose: Authenticate the exact per-start desktop session.
- Contains: Header name, constant-time token comparison, and FastAPI dependency.
- Key file: `backend/src/jarvis_backend/security/session.py`.
- Boundary: This is authentication, not capability authorization; authorization remains in `backend/src/jarvis_backend/policy/`.

### `backend/src/jarvis_backend/voice/`

- Purpose: Local transcription HTTP/application boundary.
- Contains: Transcription port, deterministic adapter, strict WAV inspection, safe voice errors, concurrency guard, and normalized response construction.
- Key files: `backend/src/jarvis_backend/voice/contracts.py`, `backend/src/jarvis_backend/voice/service.py`, `backend/src/jarvis_backend/voice/wav.py`.
- Boundary: Whisper, TTS, LiveKit, NVIDIA voice adapters, VAD, streaming, session transport, and barge-in are absent.

### `backend/src/jarvis_backend/observability/`

- Purpose: Request correlation, cache/security response headers, and privacy-aware operational logging.
- Contains: `ContextVar`, middleware, JSON formatter, and sensitive-key redaction.
- Key files: `backend/src/jarvis_backend/observability/context.py`, `backend/src/jarvis_backend/observability/middleware.py`, `backend/src/jarvis_backend/observability/logging.py`.
- Boundary: This is not an Audit bounded context; no durable append-only/HMAC-chained audit data exists here.

### `backend/tests/`

- Purpose: Verify backend application factory, session boundary, policy behavior, runtime bootstrap contracts, voice validation/concurrency, and log redaction.
- Contains: Pytest fixtures and test modules.
- Key files: `backend/tests/conftest.py`, `backend/tests/test_api.py`, `backend/tests/test_runtime_bootstrap.py`, `backend/tests/test_policy.py`, `backend/tests/test_voice_api.py`, `backend/tests/test_voice_service.py`, `backend/tests/test_safe_logging.py`.
- Boundary: No tests cover the C# supervisor, desktop/backend end-to-end startup, post-readiness crash recovery, SQLite, Supabase runtime sync, Quest, Memory, Event, Audit, or Graph.

### `desktop/Jarvis.Desktop/`

- Purpose: Windows 11 WinUI 3 desktop process.
- Contains: App/window XAML, Orb control, interaction state, microphone infrastructure, and backend child-process infrastructure.
- Key files: `desktop/Jarvis.Desktop/App.xaml.cs`, `desktop/Jarvis.Desktop/MainWindow.xaml.cs`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Boundary: `MainWindow` directly constructs `UnconfiguredVoiceInteractionService`, so real capture and backend infrastructure are not part of the launched graph.

### `desktop/Jarvis.Desktop/Controls/`

- Purpose: Reusable visual and input controls.
- Contains: The accessible Orb’s XAML/storyboards and pointer/keyboard behavior.
- Key files: `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml`, `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml.cs`.
- Placement rule: Keep visual behavior here; do not call HTTP, databases, or providers from controls.

### `desktop/Jarvis.Desktop/Presentation/`

- Purpose: UI-facing state transitions independent of XAML rendering.
- Contains: `OrbInteractionController`.
- Key file: `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Placement rule: Depend on desktop service interfaces; do not move policy or backend business rules into this layer.

### `desktop/Jarvis.Desktop/Models/`

- Purpose: Desktop-local state and resource ownership.
- Contains: Orb state/presentation records, zeroing audio owner, and non-secret backend session information.
- Key files: `desktop/Jarvis.Desktop/Models/CapturedAudio.cs`, `desktop/Jarvis.Desktop/Models/BackendSessionInfo.cs`.
- Boundary: These are not backend domain/persistence entities.

### `desktop/Jarvis.Desktop/Services/Audio/`

- Purpose: Isolate Windows microphone capture.
- Contains: `IMicrophoneCaptureService`, typed errors, and `MediaCaptureMicrophoneService`.
- Key files: `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs`, `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`.
- Boundary: Captures only in-memory PCM WAV; it does not transcribe or send HTTP requests.

### `desktop/Jarvis.Desktop/Services/Backend/`

- Purpose: Isolate backend process supervision and authenticated loopback client construction.
- Contains: Launch options, typed host errors, interface, secure child owner, ephemeral TLS material, readiness validation, health verification, and shutdown cleanup.
- Key files: `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs`, `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Boundary: It exposes an authenticated `HttpClient` but no typed conversation/voice API client.

### `supabase/migrations/`

- Purpose: Version the cloud-side encrypted synchronization schema.
- Contains: Base schema/RLS/grants and composite-FK indexes.
- Key files: `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`, `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`.
- Boundary: It is deployment DDL, not a backend runtime adapter or local data model.

### `documentation/`

- Purpose: Hold repository architecture decisions and milestone intent.
- Contains: Two ADRs and one Milestone 1 plan.
- Key files: `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md`, `documentation/adr/ADR-M1-008-secure-loopback-backend-session.md`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- Boundary: Planned components described here are not implementation evidence.

## Key File Locations

### Entry Points

- `desktop/Jarvis.Desktop/App.xaml.cs`: WinUI application launch.
- `desktop/Jarvis.Desktop/MainWindow.xaml.cs`: Desktop interaction composition and event boundary.
- `backend/src/jarvis_backend/runtime/__main__.py`: Supervised Python process entry.
- `backend/src/jarvis_backend/runtime/server.py`: Bootstrap-to-Uvicorn runtime.
- `backend/src/jarvis_backend/main.py`: FastAPI application factory/composition root.

### Configuration

- `backend/pyproject.toml`: Python dependencies, packaging, pytest, Ruff, and mypy settings.
- `global.json`: .NET SDK pin.
- `Directory.Build.props`: Shared C# language/analyzer/build settings.
- `Directory.Packages.props`: Central NuGet versions.
- `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`: WinUI target/runtime/publish settings.
- `desktop/Jarvis.Desktop/packages.lock.json`: Locked .NET dependency graph.
- `desktop/Jarvis.Desktop/app.manifest`: As-invoker Windows process and compatibility settings.
- `backend/src/jarvis_backend/policy/default_policies.json`: Runtime policy data packaged with the backend.

### Core Logic

- `backend/src/jarvis_backend/policy/gateway.py`: Protected-operation authorization choke point.
- `backend/src/jarvis_backend/conversation/service.py`: Conversation application service.
- `backend/src/jarvis_backend/voice/service.py`: Voice transcription application service.
- `backend/src/jarvis_backend/runtime/server.py`: Child server lifecycle.
- `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`: Desktop voice workflow state machine.
- `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`: Parent-side child-process trust/lifecycle.
- `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`: Ephemeral microphone capture.

### Database

- `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`: Schemas, tables, constraints, grants, and RLS.
- `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`: Supporting composite-FK indexes.
- Local SQLite schema/migrations: Not detected under `backend/` or `supabase/`.

### Testing

- `backend/tests/conftest.py`: Authenticated FastAPI test client.
- `backend/tests/test_api.py`: Health, conversation, cloud-deny, validation, and shutdown API tests.
- `backend/tests/test_runtime_bootstrap.py`: Bootstrap/readiness/parent contract tests.
- `backend/tests/test_policy.py`: Deny-overrides and capability-availability tests.
- `backend/tests/test_voice_api.py`: Voice HTTP/media/size/WAV/duration tests.
- `backend/tests/test_voice_service.py`: Manual-confirmation, single-flight, and privacy tests.
- `backend/tests/test_safe_logging.py`: Sensitive-metadata redaction test.
- Desktop test project: Not detected under `desktop/`.

## Actual Reachability

```text
Reachable from desktop:
`App.xaml.cs`
  -> `MainWindow.xaml.cs`
  -> `Presentation/OrbInteractionController.cs`
  -> `Services/UnconfiguredVoiceInteractionService.cs`

Present but unreachable from desktop composition:
`Services/Audio/MediaCaptureMicrophoneService.cs`
`Services/Backend/SecureBackendProcessHost.cs`

Reachable from Python supervised entry:
`runtime/__main__.py`
  -> `runtime/server.py`
  -> `main.py`
  -> `api/`, `conversation/`, `voice/`, `policy/`, `security/`, `observability/`, `ai/`

Deployment-only:
`supabase/migrations/`
```

## Missing Bounded Contexts

| Requested/Planned Context | Existing directory | Closest evidence | Structural status |
|---|---|---|---|
| Agent/orchestrator/subagents | None under `backend/src/jarvis_backend/` | Stateless chat port in `backend/src/jarvis_backend/ai/contracts.py` | Not detected |
| Quest/task/checkpoint/recovery | None under `backend/src/jarvis_backend/` | No model/table/route in `backend/src/jarvis_backend/` or `supabase/migrations/` | Not detected |
| Memory provider/repository | None under `backend/src/jarvis_backend/` | Encrypted object-type labels in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` | Schema vocabulary only |
| Event bus/outbox/dead letter | None under `backend/src/jarvis_backend/` | Plan text in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` | Planned-only |
| Tamper-evident Audit | None under `backend/src/jarvis_backend/` | Operational logs in `backend/src/jarvis_backend/observability/` | Planned-only |
| Project Context Graph | None under `backend/src/jarvis_backend/` or `desktop/Jarvis.Desktop/` | No schema/UI/indexer evidence | Not detected |
| Local SQLite persistence | None under `backend/src/jarvis_backend/` | Architecture intent in `README.md` and `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` | Planned-only |
| Supabase runtime adapter | None under `backend/src/jarvis_backend/` | DDL in `supabase/migrations/` | Schema-only |
| Android remote | No root Android project | Excluded by `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` | Not detected / scope conflict |

## Naming Conventions

### Files

- Python modules use lowercase snake_case: `backend/src/jarvis_backend/runtime/server.py`, `backend/src/jarvis_backend/voice/service.py`.
- Python bounded contexts are lowercase packages with `__init__.py`: `backend/src/jarvis_backend/conversation/`, `backend/src/jarvis_backend/policy/`.
- FastAPI route files use the resource name: `backend/src/jarvis_backend/api/routes/conversation.py`, `backend/src/jarvis_backend/api/routes/voice.py`.
- C# files use PascalCase and align with the primary type: `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- C# interface files use an `I` prefix: `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`, `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs`.
- XAML/code-behind pairs share a stem: `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml` and `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml.cs`.
- Supabase migrations use a sortable timestamp plus snake_case description: `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- ADR files use an ID and kebab-case subject: `documentation/adr/ADR-M1-008-secure-loopback-backend-session.md`.

### Directories

- Python bounded contexts use lowercase singular domain names: `backend/src/jarvis_backend/policy/`, `backend/src/jarvis_backend/voice/`.
- .NET folders and namespaces use PascalCase: `desktop/Jarvis.Desktop/Presentation/`, `desktop/Jarvis.Desktop/Services/Backend/`.
- Tests remain in the separate snake_case `backend/tests/` tree and mirror behavior rather than package paths.

## Where to Add New Code

### New Backend Feature

- Primary application code: `backend/src/jarvis_backend/<bounded_context>/`.
- HTTP contracts/routes: `backend/src/jarvis_backend/api/models.py` and `backend/src/jarvis_backend/api/routes/<resource>.py`.
- Composition: `backend/src/jarvis_backend/main.py`.
- Tests: `backend/tests/test_<bounded_context>.py`.
- Rule: Keep protected execution behind `backend/src/jarvis_backend/policy/gateway.py`.

### New Provider Adapter

- Chat contract extensions: `backend/src/jarvis_backend/ai/contracts.py`.
- Chat provider implementation: `backend/src/jarvis_backend/ai/<provider>.py`.
- Transcription contract extensions: `backend/src/jarvis_backend/voice/contracts.py`.
- Voice provider implementation: `backend/src/jarvis_backend/voice/<provider>.py`.
- Session/transport/TTS abstractions: create explicit modules under `backend/src/jarvis_backend/voice/`; do not place LiveKit/NVIDIA/provider code in `backend/src/jarvis_backend/conversation/` or desktop controls.
- Composition and capability registration: `backend/src/jarvis_backend/main.py` and `backend/src/jarvis_backend/policy/`.

### Agent and Quest

- No existing package can be extended safely as an “existing Agent/Quest engine.”
- Add distinct bounded contexts such as `backend/src/jarvis_backend/agent/` and `backend/src/jarvis_backend/quest/` only after the required ADR/schema work.
- Keep model-provider calls behind `backend/src/jarvis_backend/ai/`, permissions behind `backend/src/jarvis_backend/policy/`, and HTTP/UI mapping under `backend/src/jarvis_backend/api/` and `desktop/Jarvis.Desktop/`.
- Do not treat `backend/src/jarvis_backend/conversation/service.py` as a durable orchestrator; it owns one stateless turn.

### Memory, Event, Audit, and Graph

- No production directories exist for these contexts.
- Add separate backend packages under `backend/src/jarvis_backend/` after defining their ownership and persistence schemas.
- Shared durable storage code should live in a dedicated backend persistence package, not `desktop/Jarvis.Desktop/` and not `backend/src/jarvis_backend/api/`.
- Graph UI belongs under a new desktop presentation/view area, but graph ingestion, provenance, authorization, and queries belong in the backend.
- Operational logging extensions belong in `backend/src/jarvis_backend/observability/`; tamper-evident Audit storage must remain a separate bounded context rather than being folded into the formatter.

### Desktop Backend Integration

- Application-lifetime ownership/composition: `desktop/Jarvis.Desktop/App.xaml.cs`.
- Typed backend API client: add under `desktop/Jarvis.Desktop/Services/Backend/`.
- Real voice workflow implementation: add beside `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`, depending on `IMicrophoneCaptureService` and `IBackendProcessHost`.
- Window injection/rendering: `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
- Tests: create a separate `desktop/Jarvis.Desktop.Tests/` project; no desktop test project exists.

### Database Changes

- Supabase cloud DDL: add a new immutable timestamped file in `supabase/migrations/`; never edit an applied migration.
- Local SQLite DDL/repositories: establish a dedicated backend persistence/migration directory after its ADR; none exists.
- Do not add database calls to `desktop/Jarvis.Desktop/`; `README.md` requires desktop access to remain behind the backend.

### Utilities

- Backend cross-cutting request correlation/logging: `backend/src/jarvis_backend/observability/`.
- Backend process/session security: `backend/src/jarvis_backend/runtime/` or `backend/src/jarvis_backend/security/`, according to lifecycle versus request authentication.
- Desktop resource-owning services: the matching interface/concrete subdirectory under `desktop/Jarvis.Desktop/Services/`.
- Avoid a generic catch-all helper directory until behavior is shared by more than one bounded context.

## Special Directories

### `desktop/Jarvis.Desktop/bin/` and `desktop/Jarvis.Desktop/obj/`

- Purpose: .NET/WinUI build and generated XAML outputs.
- Generated: Yes.
- Committed: No; excluded by `.gitignore`.
- Rule: Never inspect these as source-of-truth when matching application structure; use `desktop/Jarvis.Desktop/*.cs`, `*.xaml`, and `*.csproj`.

### `backend/.pytest_cache/`, `backend/.ruff_cache/`, and `backend/.uv-cache/`

- Purpose: Local test/lint/interpreter caches.
- Generated: Yes.
- Committed: No; cache/build paths are excluded by `.gitignore`.

### `.artifacts/`

- Purpose: Local publish/build artifacts.
- Generated: Yes.
- Committed: No; excluded by `.gitignore`.

### `.tools/`

- Purpose: Local toolchain material, including a local .NET directory.
- Generated/local: Yes.
- Committed: No; excluded by `.gitignore`.

### `.agents/`

- Purpose: Local agent state/instructions.
- Generated/local: Yes.
- Committed: No; excluded by `.gitignore`.
- Project skill subdirectories: None detected under `.agents/skills/` or `.Codex/skills/`.

### `.planning/codebase/`

- Purpose: Generated architecture/stack/quality/concern maps for later planning and execution.
- Generated: Yes.
- Committed: Intended to be reviewable project documentation; only `.planning/.cache/` is excluded by `.gitignore`.

### `supabase/migrations/`

- Purpose: Ordered cloud schema history.
- Generated: No.
- Committed: Intended source.
- Rule: Add forward-only timestamped migrations and preserve the dedicated JARVIS project guard in each file.

---

*Structure analysis: 2026-07-29*
