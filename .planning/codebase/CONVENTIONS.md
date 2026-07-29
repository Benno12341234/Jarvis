# Coding Conventions

**Analysis Date:** 2026-07-29

## Naming Patterns

**Files:**
- Use lowercase `snake_case.py` for Python modules, as in `backend/src/jarvis_backend/runtime/contracts.py` and `backend/src/jarvis_backend/voice/service.py`.
- Use `PascalCase.cs` for C# files that own a matching public type, as in `desktop/Jarvis.Desktop/Models/CapturedAudio.cs` and `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Pair WinUI markup with matching code-behind names, as in `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml` and `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml.cs`.
- Name SQL migrations with a sortable UTC-style timestamp followed by a lowercase action, as in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Name Python tests `test_<area>.py` under `backend/tests/`, as in `backend/tests/test_policy.py` and `backend/tests/test_voice_api.py`.

**Functions:**
- Use `snake_case` for Python functions and methods, including explicit verb phrases such as `load_default_policy`, `read_bootstrap`, and `inspect_wav` in `backend/src/jarvis_backend/policy/engine.py`, `backend/src/jarvis_backend/runtime/bootstrap.py`, and `backend/src/jarvis_backend/voice/wav.py`.
- Prefix private Python helpers with `_`, as in `_read_bounded_audio` in `backend/src/jarvis_backend/api/routes/voice.py`.
- Use `PascalCase` for C# methods and append `Async` to task-returning operations, as in `StartAsync`, `StopAsync`, and `CancelAsync` in `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs`.
- Name WinUI event handlers `On<Event>`, as in `OnOrbHoldStarted` and `OnSendClicked` in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.

**Variables:**
- Use `snake_case` for Python locals and parameters, with uppercase names for module constants such as `MAXIMUM_AUDIO_BYTES` in `backend/src/jarvis_backend/api/routes/voice.py`.
- Use `_camelCase` for C# private fields and `camelCase` for locals and parameters, as in `_activeOperation` and `voiceService` in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Use `PascalCase` for C# constants and static readonly values, as in `MaximumBootstrapBytes` and `HealthPath` in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

**Types:**
- Use `PascalCase` for Python classes, Pydantic models, protocols, dataclasses, and enums, as in `PolicyDocument`, `ChatAdapter`, and `ExecutionMode` in `backend/src/jarvis_backend/policy/models.py`, `backend/src/jarvis_backend/ai/contracts.py`, and `backend/src/jarvis_backend/api/models.py`.
- Use `I<Type>` for C# interfaces, as in `IVoiceInteractionService` and `IBackendProcessHost` in `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs` and `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs`.
- Prefer `sealed` C# implementation and value types unless inheritance is intentional; examples include `CapturedAudio` in `desktop/Jarvis.Desktop/Models/CapturedAudio.cs` and the records in `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`.
- Use stable, dot-delimited lowercase machine error codes in desktop exceptions, as in `microphone.permission_denied` in `desktop/Jarvis.Desktop/Services/Audio/IMicrophoneCaptureService.cs`; use stable `JARVIS-####` identifiers at the HTTP boundary in `backend/src/jarvis_backend/api/errors.py`.

## Code Style

**Formatting:**
- Treat `.editorconfig` as the repository-wide baseline: four spaces, UTF-8, final newline, trimmed trailing whitespace, and two spaces for JSON/YAML in `.editorconfig`.
- Keep Python lines at or below 100 characters, matching both `.editorconfig` and `[tool.ruff]` in `backend/pyproject.toml`.
- Use LF for Python and CRLF for C#, XAML, project files, and Windows scripts, as specified by `.editorconfig` and `.gitattributes`.
- Format XAML with one significant attribute per line and nested resources/elements indented four spaces, following `desktop/Jarvis.Desktop/MainWindow.xaml`.
- Run the pinned Ruff formatter before merging Python changes. A diagnostic with the available Ruff 0.15.10 reports 30 files would be reformatted, including `backend/src/jarvis_backend/conversation/service.py` and `backend/tests/test_voice_api.py`; verify with the declared Ruff 0.15.22 from `backend/pyproject.toml` before applying a repository-wide formatting change.

**Linting:**
- Use Ruff for Python linting with `E`, `F`, `I`, `N`, `S`, `UP`, `B`, `SIM`, and `RUF`, as configured in `backend/pyproject.toml`.
- Permit test assertions only through the scoped `S101` test ignore in `backend/pyproject.toml`; add narrow `# noqa` comments with a reason for intentionally dangerous test literals, following `backend/tests/conftest.py` and `backend/tests/test_runtime_bootstrap.py`.
- Use strict mypy checking with the Pydantic plugin for `jarvis_backend`, as configured in `backend/pyproject.toml`.
- Treat .NET warnings as errors, enable nullable reference types, use the recommended analyzer level, and keep deterministic builds enabled through `Directory.Build.props`.
- Do not suppress analyzer warnings broadly. The only project suppression is missing XML documentation (`CS1591`) in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.

## Import Organization

**Order:**
1. Python future imports, then standard-library imports, then third-party imports, then absolute `jarvis_backend` imports; preserve blank lines between groups as in `backend/src/jarvis_backend/main.py`.
2. C# `System` namespaces, then `Jarvis.Desktop` namespaces, then Microsoft/Windows namespaces, as in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
3. XAML namespace declarations place the default presentation namespace before `x:` and project-specific aliases, as in `desktop/Jarvis.Desktop/MainWindow.xaml`.

**Path Aliases:**
- Python uses absolute package imports rooted at `jarvis_backend`; package discovery and test path injection are configured in `backend/pyproject.toml`.
- C# uses the `Jarvis.Desktop` root namespace from `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- No custom Python import alias, C# global-using file, or JavaScript path alias is detected in `backend/src/` or `desktop/Jarvis.Desktop/`.

## Error Handling

**Patterns:**
- Raise domain-specific exceptions inside backend services and translate them centrally into safe correlated responses in `backend/src/jarvis_backend/api/errors.py`.
- Keep public HTTP errors content-free and stable: return an error code, safe message, correlation ID, and field names through `ErrorResponse` in `backend/src/jarvis_backend/api/models.py`.
- Preserve the original exception as a cause for diagnostics while exposing only a stable bootstrap code, following `backend/src/jarvis_backend/runtime/bootstrap.py`.
- Distinguish caller cancellation from timeouts and operational failures, following `StartAsync` in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Use best-effort catch blocks only for cleanup or cancellation paths, and explain why the original failure remains authoritative, as in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`.
- Convert unexpected desktop interaction failures to a generic German message and expose only explicitly safe exception messages, following `ToSafeMessage` in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Fail closed on authorization. `PolicyGateway.authorize` raises instead of returning an executable denied result in `backend/src/jarvis_backend/policy/gateway.py`.

## Logging

**Framework:** Python standard `logging` with a custom JSON formatter in `backend/src/jarvis_backend/observability/logging.py`; no desktop logging framework or durable audit writer is detected under `desktop/Jarvis.Desktop/`.

**Patterns:**
- Log a stable event name as the message and structured values through `category`, `event_id`, and `event_data`, following `backend/src/jarvis_backend/conversation/service.py` and `backend/src/jarvis_backend/voice/service.py`.
- Carry request correlation through `ContextVar` and the `X-Correlation-ID` response header using `backend/src/jarvis_backend/observability/context.py` and `backend/src/jarvis_backend/observability/middleware.py`.
- Never place prompts, content, transcripts, raw audio, audio hashes, credentials, tokens, or secrets in log messages or metadata. The exact-key redaction list lives in `backend/src/jarvis_backend/observability/logging.py`, and privacy tests live in `backend/tests/test_safe_logging.py` and `backend/tests/test_voice_service.py`.
- Keep the top-level log message a fixed event identifier. `record.getMessage()` is not passed through `_sanitize` in `backend/src/jarvis_backend/observability/logging.py`.
- Treat structured operational logs as distinct from tamper-evident audit records; no audit persistence implementation exists under `backend/src/jarvis_backend/`.

## Comments

**When to Comment:**
- Comment security intent, resource ownership, bounded cleanup, and counterintuitive fail-closed behavior, as in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Explain why a caught exception is intentionally ignored in cleanup code, as in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`.
- Do not narrate straightforward control flow. Python source favors descriptive names and focused helpers in `backend/src/jarvis_backend/voice/wav.py`.
- Use migration comments for scope and security intent, but do not treat comments as executable guards; the target notes in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` require separate enforcement.

**JSDoc/TSDoc:**
- Use module docstrings in every Python module and docstrings on public contracts, security boundaries, and non-obvious functions, following `backend/src/jarvis_backend/ai/contracts.py`.
- Use XML documentation on C# public boundary types where ownership or security behavior matters, following `desktop/Jarvis.Desktop/Services/Backend/IBackendProcessHost.cs`.
- Missing C# XML comments do not fail the build because `CS1591` is suppressed in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`; add comments for security-sensitive APIs even with that suppression.

## Function Design

**Size:** Keep Python route functions thin and place orchestration in services, following `backend/src/jarvis_backend/api/routes/conversation.py` and `backend/src/jarvis_backend/conversation/service.py`. Extract new responsibilities from the large desktop host/controller classes instead of extending `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs` or `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.

**Parameters:** Use keyword-only Python parameters for contextual values such as correlation IDs, following `ConversationService.execute` in `backend/src/jarvis_backend/conversation/service.py`. Pass `CancellationToken` through every C# asynchronous boundary, following `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`.

**Return Values:** Use frozen, slotted dataclasses for internal Python adapter values in `backend/src/jarvis_backend/ai/contracts.py`; use frozen Pydantic models with `extra="forbid"` for public or wire contracts in `backend/src/jarvis_backend/api/models.py`; use immutable C# records for small interaction results in `desktop/Jarvis.Desktop/Services/IVoiceInteractionService.cs`.

**Async behavior:**
- Use `async` for I/O boundaries and preserve cancellation. Backend adapters expose async protocols in `backend/src/jarvis_backend/ai/contracts.py` and `backend/src/jarvis_backend/voice/contracts.py`.
- Use `ConfigureAwait(false)` in non-UI C# services, as in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`; remain on the UI context in `desktop/Jarvis.Desktop/MainWindow.xaml.cs`.
- Dispose cancellation sources, streams, native capture objects, HTTP clients, and child process handles deterministically, following `desktop/Jarvis.Desktop/Models/CapturedAudio.cs` and `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

## Module Design

**Exports:** Import concrete services from their defining modules. Python `__init__.py` files contain package docstrings rather than re-export barrels, as in `backend/src/jarvis_backend/voice/__init__.py`.

**Barrel Files:** Not used. Add new Python code to the owning subpackage and import it directly, matching `backend/src/jarvis_backend/main.py`.

**Boundaries:**
- Define provider-neutral ports with `Protocol`, then keep concrete adapters separate, following `ChatAdapter` in `backend/src/jarvis_backend/ai/contracts.py` and `TranscriptionAdapter` in `backend/src/jarvis_backend/voice/contracts.py`.
- Construct application services in the composition root `backend/src/jarvis_backend/main.py`; route dependencies read typed application-scoped services through `backend/src/jarvis_backend/api/dependencies.py`.
- Put deterministic policy evaluation behind the single gateway in `backend/src/jarvis_backend/policy/gateway.py`; protected service code must call it before adapter execution.
- Keep desktop service ownership behind interfaces in `desktop/Jarvis.Desktop/Services/`; inject interfaces into presentation logic as `OrbInteractionController` does in `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Keep user-facing state explicit through enums and immutable presentation records in `desktop/Jarvis.Desktop/Models/OrbInteractionState.cs` and `desktop/Jarvis.Desktop/Models/OrbPresentation.cs`.

## SQL Conventions

**Schema and identifiers:**
- Use lowercase SQL keywords and `snake_case` schema objects, following `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Name constraints and indexes by table, columns/purpose, and kind, as in `sync_records_operation_idempotency` and `sync_records_user_cursor_idx` in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Qualify objects with `jarvis_api` or `jarvis_private`; do not place JARVIS data in `public`, as enforced in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Enable and force RLS explicitly for exposed tables and bind owner predicates to `(select auth.uid())`, following `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.
- Keep schema changes additive and separately timestamped, following `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`.

---

*Convention analysis: 2026-07-29*
