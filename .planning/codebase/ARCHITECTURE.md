<!-- refreshed: 2026-07-29 -->
# Architecture

**Analysis Date:** 2026-07-29

## Evidence Status

This map distinguishes repository evidence from design intent:

- **Implemented and wired:** reachable from a real entry point in `desktop/Jarvis.Desktop/App.xaml.cs` or `backend/src/jarvis_backend/runtime/__main__.py`.
- **Implemented but unwired:** concrete code exists, but no composition path references it from the running desktop in `desktop/Jarvis.Desktop/App.xaml.cs` or `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
- **Schema-only:** database objects exist in `supabase/migrations/`, but no runtime adapter calls them from `backend/src/jarvis_backend/`.
- **Planned-only:** described in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` without a corresponding implementation package.
- **Not detected:** absent from `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, and `supabase/migrations/`.

## System Overview

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ WinUI 3 desktop process — implemented shell                                │
│ `desktop/Jarvis.Desktop/App.xaml.cs`                                       │
├───────────────────────┬────────────────────────┬────────────────────────────┤
│ Orb/UI                │ Interaction state      │ Infrastructure present     │
│ `Controls/`           │ `Presentation/`        │ `Services/Audio/`          │
│ `MainWindow.xaml*`    │                        │ `Services/Backend/`        │
└──────────┬────────────┴────────────┬───────────┴──────────────┬─────────────┘
           │                         │                          │
           │ wired                   │ wired                    │ NOT wired
           ▼                         ▼                          ▼
  `JarvisOrb` events      `OrbInteractionController`   microphone + secure
           │                         │                  child-process services
           └─────────────────────────┤
                                     ▼
                         `UnconfiguredVoiceInteractionService`
                         (always unavailable; no backend request)

              Intended secure process boundary exists as reusable code
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ FastAPI child process — independently runnable supervised runtime           │
│ `backend/src/jarvis_backend/runtime/__main__.py`                            │
│ stdin bootstrap → HTTPS 127.0.0.1:dynamic → parent-liveness watcher         │
└────────────────────────────────────┬────────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ HTTP boundary                                                               │
│ correlation/security middleware → session authentication → strict routes    │
│ `backend/src/jarvis_backend/api/`                                            │
└────────────────────────────────────┬────────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ Application services                                                        │
│ conversation service                    voice transcription service          │
│ `conversation/service.py`               `voice/service.py`                  │
└──────────────────────┬──────────────────────────────┬───────────────────────┘
                       ▼                              ▼
          Policy Gateway / capability check     provider contracts
          `policy/gateway.py`                   `ai/contracts.py`
          `policy/engine.py`                    `voice/contracts.py`
                       │                              │
                       └──────────────┬───────────────┘
                                      ▼
                         deterministic local adapters
                         `ai/deterministic.py`
                         `voice/deterministic.py`

┌─────────────────────────────────────────────────────────────────────────────┐
│ Separate deployment-time Supabase schema — no runtime dependency edge       │
│ `supabase/migrations/`                                                       │
│ devices + revocations + encrypted sync envelopes + tombstones               │
└─────────────────────────────────────────────────────────────────────────────┘
```

The actual desktop launch path stops at `UnconfiguredVoiceInteractionService`; it does not instantiate `SecureBackendProcessHost`, `MediaCaptureMicrophoneService`, or an HTTP-backed `IVoiceInteractionService` in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

## Implementation Inventory

| Area | Status | Repository evidence |
|---|---|---|
| Windows desktop shell | Implemented and wired | `desktop/Jarvis.Desktop/App.xaml.cs`, `desktop/Jarvis.Desktop/MainWindow.xaml`, `desktop/Jarvis.Desktop/MainWindow.xaml.cs` |
| Desktop/backend supervisor | Implemented but unwired | `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`; no construction site in `desktop/Jarvis.Desktop/App.xaml.cs` or `desktop/Jarvis.Desktop/MainWindow.xaml.cs` |
| Local FastAPI runtime | Implemented | `backend/src/jarvis_backend/runtime/__main__.py`, `backend/src/jarvis_backend/runtime/server.py` |
| Policy Gateway | Implemented and wired in backend | `backend/src/jarvis_backend/policy/gateway.py`, composed by `backend/src/jarvis_backend/main.py` |
| Text conversation | Deterministic test slice only | `backend/src/jarvis_backend/conversation/service.py`, `backend/src/jarvis_backend/ai/deterministic.py` |
| Agent/orchestrator framework | Not detected | No agent, orchestrator, subagent, tool-executor, or typed agent-message package under `backend/src/jarvis_backend/`; `ai/contracts.py` defines only one chat-generation port |
| Quest/task engine | Not detected | No Quest model, repository, route, checkpoint, or recovery module under `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, or `supabase/migrations/` |
| Voice | Partial and disconnected | Desktop state machine and microphone service exist in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs` and `desktop/Jarvis.Desktop/Services/Audio/`; backend validation/transcription exists in `backend/src/jarvis_backend/voice/`; the desktop uses `desktop/Jarvis.Desktop/Services/UnconfiguredVoiceInteractionService.cs` |
| Memory | Planned-only plus schema vocabulary | Milestone work is described in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` accepts encrypted `memory` and `memory_version` envelope types, but no Memory service/provider exists |
| Event system | Planned-only | `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` calls for an event bus/outbox/dead-letter flow; no event package or tables exist in `backend/src/jarvis_backend/` or `supabase/migrations/` |
| Audit system | Planned-only; operational logging only | `backend/src/jarvis_backend/observability/logging.py` emits redacted JSON logs, but no audit repository, HMAC chain, immutable audit schema, or audit API exists |
| Project Context Graph | Not detected | No graph node/edge schema, indexer, query service, or desktop graph view exists under `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, or `supabase/migrations/` |
| Local SQLite source of truth | Planned-only | Required by `README.md` and `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`; no SQLite repository, migration, ORM, or client import exists in `backend/src/jarvis_backend/` |
| Supabase encrypted sync | Schema-only | DDL/RLS exists in `supabase/migrations/`; no Supabase/Auth/sync adapter exists in `backend/src/jarvis_backend/` |
| Android remote support | Not detected and conflicts with in-repo M1 scope | No Android project exists at repository root; `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` explicitly excludes Android from Milestone 1 |

## Component Responsibilities

| Component | Responsibility | File |
|---|---|---|
| Desktop application | Creates and activates one `MainWindow`; owns no backend lifecycle | `desktop/Jarvis.Desktop/App.xaml.cs` |
| Main window | Converts XAML events into controller calls and renders controller state | `desktop/Jarvis.Desktop/MainWindow.xaml.cs` |
| Orb control | Handles pointer/keyboard hold semantics, accessibility labels, color, and animation | `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml.cs` |
| Orb interaction controller | Owns in-memory listen/transcribe/confirm/submit/speak/cancel/lockdown state transitions | `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs` |
| Voice interaction port | Defines the desktop-facing capture, transcription, submit, and speech workflow | `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs` |
| Unconfigured voice service | Fails every active voice operation with an honest unavailable state | `desktop/Jarvis.Desktop/Services/UnconfiguredVoiceInteractionService.cs` |
| Microphone port | Defines ephemeral capture start/stop/cancel lifecycle | `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs` |
| MediaCapture microphone | Captures 16 kHz mono PCM WAV to memory with 60-second/8-MiB limits | `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs` |
| Captured audio owner | Exposes in-memory audio and zeroes its byte buffer on dispose | `desktop/Jarvis.Desktop/Models/CapturedAudio.cs` |
| Backend process port | Defines ownership of one backend child and its authenticated `HttpClient` | `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs` |
| Secure backend process host | Generates ephemeral TLS/session material, launches one child, validates readiness, pins TLS, verifies health, and performs bounded shutdown | `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs` |
| Backend runtime entry | Reads a one-use bootstrap document and runs the supervised server | `backend/src/jarvis_backend/runtime/server.py` |
| FastAPI composition root | Constructs policy, conversation, voice, middleware, session authentication, and routes | `backend/src/jarvis_backend/main.py` |
| API routes | Authenticate HTTP requests and hand them to application services | `backend/src/jarvis_backend/api/routes/` |
| Conversation service | Selects a capability, authorizes it, invokes a chat adapter, and normalizes the response | `backend/src/jarvis_backend/conversation/service.py` |
| Voice transcription service | Validates WAV metadata, authorizes transcription, enforces one active transcription, invokes an adapter, and attaches policy evidence | `backend/src/jarvis_backend/voice/service.py` |
| Policy engine | Evaluates immutable JSON rules with deny-overrides/default-deny semantics | `backend/src/jarvis_backend/policy/engine.py` |
| Policy Gateway | Requires both a policy allow decision and an available capability | `backend/src/jarvis_backend/policy/gateway.py` |
| Session authenticator | Compares the per-launch session header in constant time | `backend/src/jarvis_backend/security/session.py` |
| Observability | Adds correlation IDs/security headers and emits redacted structured logs | `backend/src/jarvis_backend/observability/` |
| Supabase migrations | Define cloud-side encrypted synchronization storage and RLS | `supabase/migrations/` |

## Pattern Overview

**Overall:** Two-process Windows application with a modular FastAPI monolith, ports/adapters inside selected domains, and a separate migration-only cloud schema.

**Key Characteristics:**

- The WinUI process is intended to own the Python child through `IBackendProcessHost`, but the launch composition is absent from `desktop/Jarvis.Desktop/App.xaml.cs`.
- The FastAPI process uses `backend/src/jarvis_backend/main.py` as a manual composition root; services are stored on `app.state` and exposed through `backend/src/jarvis_backend/api/dependencies.py`.
- Protected execution follows route/session authentication, then service-level `PolicyGateway.authorize`, then a concrete adapter in `backend/src/jarvis_backend/conversation/service.py` and `backend/src/jarvis_backend/voice/service.py`.
- Provider boundaries use Python `Protocol` types in `backend/src/jarvis_backend/ai/contracts.py` and `backend/src/jarvis_backend/voice/contracts.py`.
- The cloud database is append-oriented encrypted sync infrastructure, not the application state store, in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.

## Layers

### Desktop Presentation

- Purpose: Render the Orb workflow and convert user input into controller operations.
- Location: `desktop/Jarvis.Desktop/MainWindow.xaml`, `desktop/Jarvis.Desktop/Controls/`, `desktop/Jarvis.Desktop/Presentation/`
- Contains: XAML views, a reusable Orb control, presentation records, and an in-memory state machine.
- Depends on: `desktop/Jarvis.Desktop/Models/` and `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`.
- Used by: `desktop/Jarvis.Desktop/App.xaml.cs`.

### Desktop Infrastructure

- Purpose: Capture microphone audio and supervise an authenticated HTTPS backend child.
- Location: `desktop/Jarvis.Desktop/Services/Audio/`, `desktop/Jarvis.Desktop/Services/Backend/`
- Contains: interfaces, Windows MediaCapture implementation, process lifecycle, ephemeral TLS, readiness validation, and a pinned `HttpClient`.
- Depends on: Windows APIs, .NET process/cryptography/network APIs, and `desktop/Jarvis.Desktop/Models/`.
- Used by: No desktop composition path; implementations are unwired in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

### Runtime Supervision

- Purpose: Validate the parent-provided bootstrap, bind one TLS socket, report readiness, watch the parent, and expose graceful shutdown.
- Location: `backend/src/jarvis_backend/runtime/`
- Contains: strict Pydantic wire contracts, bounded stdin/stdout encoding, parent liveness checks, and Uvicorn server ownership.
- Depends on: `backend/src/jarvis_backend/main.py` and Uvicorn.
- Used by: `backend/src/jarvis_backend/runtime/__main__.py`.

### API Boundary

- Purpose: Define strict HTTP contracts, authenticate every route, enforce size/media constraints, and map exceptions to safe responses.
- Location: `backend/src/jarvis_backend/api/`, `backend/src/jarvis_backend/security/session.py`
- Contains: routers for health, conversation, voice, and runtime shutdown; Pydantic API models; error handlers.
- Depends on: application services, policy/runtime exceptions, and FastAPI.
- Used by: `backend/src/jarvis_backend/main.py`.

### Application Services

- Purpose: Orchestrate a conversation turn or local transcription after policy authorization.
- Location: `backend/src/jarvis_backend/conversation/service.py`, `backend/src/jarvis_backend/voice/service.py`
- Contains: capability selection, adapter calls, deterministic IDs, concurrency control, result normalization, and safe event metadata.
- Depends on: API models, policy contracts/gateway, and provider protocols.
- Used by: `backend/src/jarvis_backend/api/routes/conversation.py` and `backend/src/jarvis_backend/api/routes/voice.py`.

### Policy and Capability Enforcement

- Purpose: Make deterministic allow/deny decisions outside provider/model code.
- Location: `backend/src/jarvis_backend/policy/`
- Contains: capability/context/decision models, immutable rule documents, deny-overrides engine, capability availability check, and baseline JSON policy.
- Depends on: Pydantic and standard-library resource loading only.
- Used by: `backend/src/jarvis_backend/main.py`, `backend/src/jarvis_backend/conversation/service.py`, `backend/src/jarvis_backend/voice/service.py`, and `backend/src/jarvis_backend/api/routes/runtime.py`.

### Provider Ports and Adapters

- Purpose: Keep chat generation and transcription implementations replaceable at their service boundary.
- Location: `backend/src/jarvis_backend/ai/`, `backend/src/jarvis_backend/voice/contracts.py`, `backend/src/jarvis_backend/voice/deterministic.py`
- Contains: request/result dataclasses, `Protocol` ports, and deterministic network-free adapters.
- Depends on: Standard library and domain contracts.
- Used by: `backend/src/jarvis_backend/main.py`.

### Observability

- Purpose: Correlate requests and emit content-minimized operational events.
- Location: `backend/src/jarvis_backend/observability/`
- Contains: `ContextVar` correlation state, middleware, JSON formatter, and sensitive-key redaction.
- Depends on: Python logging and Starlette middleware.
- Used by: `backend/src/jarvis_backend/main.py` and service/error loggers.
- Boundary: This is not a tamper-evident audit store; no persistence or chain verification exists outside `backend/src/jarvis_backend/observability/logging.py`.

### Cloud Synchronization Schema

- Purpose: Store client-encrypted revisions and non-reconstructable deletion markers for one authenticated installation identity.
- Location: `supabase/migrations/`
- Contains: PostgreSQL schemas, tables, checks, indexes, grants, and RLS policies.
- Depends on: Supabase `auth.users` and authenticated database roles.
- Used by: Deployment/migration tooling only; no application import or adapter exists in `backend/src/jarvis_backend/`.

## Dependency Direction

```text
Desktop wired path:
App.xaml.cs
  -> MainWindow.xaml.cs
     -> OrbInteractionController
        -> IVoiceInteractionService
           -> UnconfiguredVoiceInteractionService

Desktop unwired infrastructure:
SecureBackendProcessHost -> IBackendProcessHost -> BackendSessionInfo
MediaCaptureMicrophoneService -> IMicrophoneCaptureService -> CapturedAudio

Backend request path:
api/routes -> api/dependencies -> conversation/service or voice/service
services -> policy/gateway -> policy/engine -> policy/models
services -> ai/contracts or voice/contracts -> deterministic adapter
runtime/server -> main.create_app -> all backend modules

Deployment-only:
supabase/migrations (no runtime edge to or from backend source)
```

Use these directions when adding code. Desktop presentation must depend on desktop-facing interfaces, while cloud, persistence, agent, Quest, Memory, Event, Audit, and Graph execution must remain behind the local backend and `PolicyGateway` boundary established in `README.md` and `backend/src/jarvis_backend/policy/gateway.py`.

## Data Flow

### Actual Desktop Launch and Orb Interaction

1. WinUI constructs one `MainWindow` (`desktop/Jarvis.Desktop/App.xaml.cs:14`).
2. `MainWindow` constructs `UnconfiguredVoiceInteractionService` and `OrbInteractionController` (`desktop/Jarvis.Desktop/MainWindow.xaml.cs:14`).
3. Pointer/keyboard hold events originate in `JarvisOrb` and call controller methods (`desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml.cs:130`).
4. `BeginHoldAsync` sees `IsAvailable == false` and transitions to `Error` without recording or making an HTTP request (`desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs:115`).
5. `MainWindow` renders the error and availability message (`desktop/Jarvis.Desktop/MainWindow.xaml.cs:83`).

### Independently Invoked Backend Conversation Turn

1. An authenticated client sends `POST /api/v1/conversation/turn`; FastAPI validates the frozen/extra-forbidden request model (`backend/src/jarvis_backend/api/routes/conversation.py:22`, `backend/src/jarvis_backend/api/models.py:12`).
2. Correlation middleware supplies the request correlation ID and the route requires the session header (`backend/src/jarvis_backend/observability/middleware.py:26`, `backend/src/jarvis_backend/security/session.py:42`).
3. `ConversationService` maps execution mode to `ai.chat.local` or `ai.chat.cloud` and calls the Policy Gateway before the adapter (`backend/src/jarvis_backend/conversation/service.py:26`).
4. The default policy allows local deterministic chat and explicitly denies cloud chat (`backend/src/jarvis_backend/policy/default_policies.json`).
5. `InMemoryDeterministicChatAdapter` returns a repeatable, network-free response (`backend/src/jarvis_backend/ai/deterministic.py:13`).
6. The service returns deterministic turn/message IDs and policy trace metadata; it does not persist the turn (`backend/src/jarvis_backend/conversation/service.py:49`).

### Independently Invoked Backend Voice Transcription

1. An authenticated client sends exact `audio/wav`, identity encoding, and at most 8 MiB to `POST /api/v1/voice/transcriptions` (`backend/src/jarvis_backend/api/routes/voice.py:28`).
2. The route bounds the streamed body before assembling it (`backend/src/jarvis_backend/api/routes/voice.py:50`).
3. `inspect_wav` validates RIFF/WAVE structure, PCM format, and a 0.25–60 second duration (`backend/src/jarvis_backend/voice/wav.py:16`).
4. `VoiceTranscriptionService` authorizes `voice.transcribe.local`, claims the single in-process slot, invokes the adapter, then releases the slot (`backend/src/jarvis_backend/voice/service.py:37`).
5. The deterministic adapter returns fixed German test output; no Whisper model executes (`backend/src/jarvis_backend/voice/deterministic.py:8`).
6. The response includes quality/manual-confirmation status and full policy evidence, while logs exclude audio/transcript content (`backend/src/jarvis_backend/voice/service.py:61`).

### Secure Desktop/Backend Startup Capability (Unwired)

1. `SecureBackendProcessHost.StartAsync` serializes lifecycle operations and validates an absolute executable/working directory (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:71`).
2. It creates a per-launch ECDSA P-256 certificate, encrypted private key, SPKI hash, and 256-bit Base64URL session token (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:770`, `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:841`).
3. It starts exactly one redirected child and writes a bounded bootstrap JSON document through stdin, then closes stdin (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:234`, `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:258`).
4. The Python runtime validates the strict bootstrap and direct parent PID (`backend/src/jarvis_backend/runtime/bootstrap.py:18`, `backend/src/jarvis_backend/runtime/contracts.py:49`).
5. The backend binds TLS only to `127.0.0.1` on an OS-selected dynamic port and emits one bounded readiness record through stdout (`backend/src/jarvis_backend/runtime/server.py:41`).
6. The desktop verifies protocol, process ID, host, dynamic port, SPKI pin, session-authenticated health, and then deletes temporary key files (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:304`, `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:425`).
7. This flow is not reached by `desktop/Jarvis.Desktop/App.xaml.cs` or `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

### Shutdown and Failure Cleanup

1. The desktop host requests authenticated, policy-gated `POST /api/v1/runtime/shutdown` when a client and live child exist (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:591`).
2. The route authorizes `runtime.shutdown.local` and flips the retained Uvicorn server’s `should_exit` flag through an app-state callback (`backend/src/jarvis_backend/api/routes/runtime.py:25`, `backend/src/jarvis_backend/runtime/server.py:75`).
3. If graceful shutdown times out or fails, the desktop kills only its retained child process tree and waits again (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:682`).
4. Independently, the backend polls the verified parent every second and stops when the parent disappears (`backend/src/jarvis_backend/runtime/server.py:79`).
5. Startup failures dispose the client/process/TLS resources; no adoption of an existing process occurs (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs:650`).

### Persistence and Sync

No runtime persistence flow exists. Conversation/voice services return in-memory results in `backend/src/jarvis_backend/conversation/service.py` and `backend/src/jarvis_backend/voice/service.py`. Supabase DDL exists in `supabase/migrations/`, but no SQLite repository, local outbox, encryption service, Supabase client, sync worker, or restore path exists under `backend/src/jarvis_backend/`.

**State Management:**

- Desktop interaction state, transcript, response, countdown, and Lockdown flag are process-memory fields in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Backend service instances and shutdown callback live on FastAPI `app.state` in `backend/src/jarvis_backend/main.py`.
- Voice serialization is one `asyncio.Lock` plus a boolean in `backend/src/jarvis_backend/voice/service.py`; it is per-process and not durable.
- Correlation state is request-local through `ContextVar` in `backend/src/jarvis_backend/observability/context.py`.
- No Quest checkpoint, Memory repository, event outbox, audit chain, graph store, or local SQLite state exists in `backend/src/jarvis_backend/`.

## Key Abstractions

### PolicyContext / PolicyDecision

- Purpose: Represent the deterministic authorization input and evidence.
- Examples: `backend/src/jarvis_backend/policy/models.py`, `backend/src/jarvis_backend/policy/gateway.py`
- Pattern: Frozen dataclasses and a fail-closed gateway.
- Limit: Context carries actor, correlation, capability, and resource only; no approval, grant, parameter hash, Quest, agent identity, expiry, or replay state exists in `backend/src/jarvis_backend/policy/models.py`.

### ChatAdapter

- Purpose: Separate conversation orchestration from a text-generation provider.
- Examples: `backend/src/jarvis_backend/ai/contracts.py`, `backend/src/jarvis_backend/ai/deterministic.py`
- Pattern: Async structural `Protocol` plus immutable request/result dataclasses.
- Limit: It is a stateless generation adapter, not an agent/orchestrator/tool contract.

### TranscriptionAdapter

- Purpose: Separate validated WAV handling from speech recognition.
- Examples: `backend/src/jarvis_backend/voice/contracts.py`, `backend/src/jarvis_backend/voice/deterministic.py`
- Pattern: Async structural `Protocol` plus immutable request/result dataclasses.
- Limit: No provider-neutral session, transport, VAD, TTS, barge-in, streaming, or LiveKit abstraction exists in `backend/src/jarvis_backend/voice/`.

### IVoiceInteractionService

- Purpose: Present one complete capture → transcribe → submit → speak workflow to the desktop controller.
- Examples: `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`, `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`
- Pattern: Desktop application port.
- Limit: The sole implementation used by the window is the unavailable stub in `desktop/Jarvis.Desktop/Services/UnconfiguredVoiceInteractionService.cs`.

### IBackendProcessHost

- Purpose: Own one concrete backend child and an authenticated client.
- Examples: `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs`, `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`
- Pattern: Async lifecycle owner with fail-closed startup.
- Limit: No construction, restart policy, crash event, health monitor, or application-lifetime owner exists in `desktop/Jarvis.Desktop/App.xaml.cs`.

## Entry Points

### WinUI Desktop

- Location: `desktop/Jarvis.Desktop/App.xaml.cs`
- Triggers: Windows launches the unpackaged/self-contained WinUI executable declared by `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Responsibilities: Initialize application resources, construct `MainWindow`, and activate it.
- Runtime composition: UI plus `UnconfiguredVoiceInteractionService` only.

### Supervised Python Backend

- Location: `backend/src/jarvis_backend/runtime/__main__.py`
- Triggers: A parent launches `python -m jarvis_backend.runtime` or an equivalent packaged command with redirected stdin/stdout/stderr.
- Responsibilities: Delegate to `backend/src/jarvis_backend/runtime/server.py`, consume one strict bootstrap, validate parent identity/TLS material, and run HTTPS Uvicorn.

### FastAPI Application Factory

- Location: `backend/src/jarvis_backend/main.py`
- Triggers: Tests call `create_app(session_token=...)`; the supervised server calls it with the inherited token.
- Responsibilities: Compose middleware, session authentication, policy, deterministic adapters, services, and routers.
- Caveat: The development command in `backend/README.md` invokes the factory without passing `session_token`, while `backend/src/jarvis_backend/security/session.py` rejects a missing explicit token; the supervised entry is the coherent runtime path.

### Supabase Schema Deployment

- Location: `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`, `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`
- Triggers: External Supabase migration tooling.
- Responsibilities: Create/restrict the cloud sync schema and add supporting foreign-key indexes.

## Process Model and Recovery

### Implemented Lifecycle

- One WinUI process launches one child at most per `SecureBackendProcessHost` instance; lifecycle transitions are serialized by `_lifecycleGate` in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- The desktop never adopts an existing listener or process; trust is bound to the retained process handle, readiness PID, per-launch token, and SPKI pin in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- The child serves on one loopback dynamic-port TLS socket and watches the parent PID in `backend/src/jarvis_backend/runtime/server.py`.
- Graceful shutdown is bounded and falls back to killing the owned process tree in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

### Recovery Limits

- The secure host cleans up a failed start, but it does not retry, restart, back off, surface a crash event, or recreate a client after post-readiness failure in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- No application entry point owns the secure host, so desktop close/Lockdown does not invoke this lifecycle in `desktop/Jarvis.Desktop/App.xaml.cs` or `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
- `OrbInteractionController` can cancel an in-memory operation and countdown, but its transcript, response, Lockdown state, and workflow position disappear with the process in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- No Quest/task state exists to checkpoint or recover under `backend/src/jarvis_backend/`, `desktop/Jarvis.Desktop/`, or `supabase/migrations/`.
- No backup/restore implementation exists; it is planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.
- The plan calls for Windows Job Object kill-on-parent-close, but no Job Object API appears in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`; parent polling and owned-process termination are the implemented mechanisms.

## Supabase Schema

### Schemas and Authority

- `jarvis_api` is the explicitly exposed authenticated schema; `jarvis_private` is created and denied to client roles in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- `public` loses schema-create permission and default privileges revoke automatic access in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Application tables force RLS and expose only explicit table/column privileges to `authenticated`; `anon` receives none in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.

### Tables

| Table | Role | Key constraints | File |
|---|---|---|---|
| `jarvis_api.devices` | One installation identity per authenticated user | `auth.users` FK, one device per user, signing-key/fingerprint size checks | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |
| `jarvis_api.device_revocations` | Append-only device revocation | Owner/device composite FK, one revocation per device, bounded reason codes | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |
| `jarvis_api.sync_records` | Append-only encrypted object revisions | Idempotent operation ID, unique object revision, AES-GCM-sized nonce/ciphertext/hash checks | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |
| `jarvis_api.sync_tombstones` | Immutable deletion marker | Idempotent operation ID, one tombstone per object, deletion proof size check | `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |

`sync_records` and `sync_tombstones` accept only `conversation`, `message`, `memory`, `memory_version`, and `setting` object types in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`. They do not define Quest, agent, event, audit, project-graph, repository, worktree, skill, tool, ADR, or security-finding records.

### RLS and Deletion

- All reads/writes bind `user_id` to `auth.uid()` in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Sync operations require an active non-revoked device, and inserts bind `source_device_id` to that owner in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Ciphertext revisions can be deleted only after a covering tombstone exists in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Composite-FK lookup indexes are added in `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`.

### Runtime Gap

No code under `backend/src/jarvis_backend/` authenticates with Supabase, creates devices, encrypts envelopes, writes tombstones, manages a local outbox, or applies downloaded revisions. The DDL is therefore schema-only.

## Architectural Constraints

- **Operating system:** Production code is Windows-first: WinUI 3 and Windows MediaCapture live under `desktop/Jarvis.Desktop/`; the backend parent check has a non-Windows fallback only in `backend/src/jarvis_backend/runtime/parent.py`.
- **Threading:** Desktop lifecycle/capture use `SemaphoreSlim`; backend requests run on the async event loop; voice transcription admits one active adapter call per app instance in `backend/src/jarvis_backend/voice/service.py`.
- **Process trust:** Use only the child retained by `SecureBackendProcessHost`; do not discover or adopt arbitrary loopback listeners (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`).
- **Transport:** The supervised backend is HTTPS-only on `127.0.0.1` with TLS 1.2/1.3, SPKI pinning, and `X-JARVIS-Session` authentication (`desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`, `backend/src/jarvis_backend/runtime/server.py`).
- **Global state:** FastAPI services/authenticator/shutdown callback live on `app.state` in `backend/src/jarvis_backend/main.py`; correlation lives in a `ContextVar` in `backend/src/jarvis_backend/observability/context.py`.
- **Policy:** Conversation, voice, and runtime shutdown call `PolicyGateway`; health requires session authentication but no capability in `backend/src/jarvis_backend/api/routes/health.py`.
- **No model authorization:** Deterministic adapters receive work only after service-level policy authorization in `backend/src/jarvis_backend/conversation/service.py` and `backend/src/jarvis_backend/voice/service.py`.
- **No desktop persistence/cloud access:** The repository rule in `README.md` places SQLite, Supabase, and provider access behind the backend; no desktop source under `desktop/Jarvis.Desktop/` imports a database/cloud SDK.
- **Circular imports:** No circular import chain is evident among `backend/src/jarvis_backend/`; however, services import `backend/src/jarvis_backend/api/models.py`, so the application layer depends inward on a transport-named module.
- **Deployment boundary:** `Jarvis_Assistant.slnx` contains only `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`; the Python backend is packaged/tested separately under `backend/`.

## Anti-Patterns

### Infrastructure Exists Outside the Composition Root

**What happens:** `SecureBackendProcessHost` and `MediaCaptureMicrophoneService` are complete concrete services, but the desktop constructs only `UnconfiguredVoiceInteractionService` in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

**Why it's wrong:** The UI can display a full voice state machine while no supported path reaches capture, the authenticated backend, transcription, chat, or TTS.

**Do this instead:** Create an application-lifetime composition owner in `desktop/Jarvis.Desktop/App.xaml.cs` that constructs and disposes the existing interfaces, then inject a real `IVoiceInteractionService` into `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

### Application Services Depend on API Models

**What happens:** `backend/src/jarvis_backend/conversation/service.py` and `backend/src/jarvis_backend/voice/service.py` import request/response types from `backend/src/jarvis_backend/api/models.py`.

**Why it's wrong:** Domain/application orchestration is coupled to the HTTP contract package, making non-HTTP agent, Quest, event, and recovery consumers harder to add without importing the API layer.

**Do this instead:** Place provider-independent application commands/results in their domain package, keep Pydantic wire models in `backend/src/jarvis_backend/api/models.py`, and map at `backend/src/jarvis_backend/api/routes/`.

### Schema Without Runtime Ownership

**What happens:** `supabase/migrations/` defines an encrypted-sync database, while `backend/src/jarvis_backend/` has no local repository, encryption boundary, Supabase adapter, sync worker, or conflict handler.

**Why it's wrong:** Database objects alone do not produce local-first state, Memory durability, Quest recovery, audit continuity, or synchronization.

**Do this instead:** Keep all sync execution behind `backend/src/jarvis_backend/policy/gateway.py`; add explicit local persistence and adapter packages only after their schemas, failure model, and rollback path are decided.

### Product Concepts Are Not Runtime Components

**What happens:** Agent, Quest, Memory, Event, Audit, and Graph are requested or planned concepts, but there are no corresponding packages under `backend/src/jarvis_backend/`; encrypted Memory object labels in `supabase/migrations/` are the only partial data vocabulary.

**Why it's wrong:** Treating planning prose or schema labels as implemented systems would create false migration assumptions and duplicate-system risk.

**Do this instead:** Treat each area as a missing bounded context. Extend the existing FastAPI composition and Policy Gateway rather than assuming an existing engine or creating desktop-side business logic.

## Error Handling

**Strategy:** Fail closed at process, authentication, policy, validation, and adapter boundaries; return stable public codes and retain detailed exceptions only in local structured logs.

**Patterns:**

- Desktop infrastructure throws typed exceptions with stable codes in `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs` and `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs`.
- `OrbInteractionController` converts unknown errors to a generic safe UI message in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Runtime bootstrap exposes only stable `JARVIS-RUNTIME-*` identifiers on stderr in `backend/src/jarvis_backend/runtime/server.py`.
- FastAPI exception handlers map authentication, authorization, validation, voice, supervision, and unknown errors to bounded `ErrorResponse` bodies in `backend/src/jarvis_backend/api/errors.py`.
- Voice resource ownership uses `finally` to release its single slot in `backend/src/jarvis_backend/voice/service.py`; desktop capture/process owners use async disposal in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs` and `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

## Cross-Cutting Concerns

**Logging:** Python emits structured JSON to stderr/stdout streams through `backend/src/jarvis_backend/observability/logging.py`; the desktop process host drains and discards child stderr in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`. No persisted audit/log viewer exists.

**Validation:** Pydantic rejects undocumented/coerced API/bootstrap fields in `backend/src/jarvis_backend/api/models.py` and `backend/src/jarvis_backend/runtime/contracts.py`; voice bytes receive independent media, size, RIFF, PCM, and duration checks in `backend/src/jarvis_backend/api/routes/voice.py` and `backend/src/jarvis_backend/voice/wav.py`.

**Authentication:** Every registered API route requires a per-launch session token through `backend/src/jarvis_backend/security/session.py`; the supervised desktop additionally authenticates the endpoint with an ephemeral SPKI pin in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

**Authorization:** `backend/src/jarvis_backend/policy/gateway.py` combines a deterministic rule decision with a capability-availability decision. Approval engines, one-use grants, parameter binding, actor-specific policy, agent identities, and durable revocation are not implemented in `backend/src/jarvis_backend/policy/`.

**Privacy:** Captured audio is memory-only and zeroed on disposal in `desktop/Jarvis.Desktop/Models/CapturedAudio.cs`; backend voice content is not included in service log metadata in `backend/src/jarvis_backend/voice/service.py`; Supabase content columns are ciphertext envelopes in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.

**Correlation:** HTTP requests receive a UUID in `backend/src/jarvis_backend/observability/middleware.py`; conversation and voice results/log events propagate it. There is no durable correlation link to Quest, agent, audit, event, Memory, or Graph records because those records do not exist.

---

*Architecture analysis: 2026-07-29*
