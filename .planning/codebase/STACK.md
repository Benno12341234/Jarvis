# Technology Stack

**Analysis Date:** 2026-07-29

## Analysis Scope

- This map describes executable source, dependency manifests, lockfiles, SQL migrations, and checked-in build configuration under `backend/`, `desktop/`, `supabase/`, and the repository root.
- Roadmap statements in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` and architectural intent in `documentation/adr/` are identified as planned or design-only when no matching runtime code or dependency exists.
- Dependency-bearing manifests are `backend/pyproject.toml`, `Directory.Packages.props`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, and `desktop/Jarvis.Desktop/packages.lock.json`.

## Languages

**Primary:**
- Python 3.13 target - FastAPI backend, local runtime supervision, AI/voice ports, policy enforcement, and tests under `backend/src/jarvis_backend/` and `backend/tests/`; the supported range is `>=3.13,<3.15` in `backend/pyproject.toml`.
- C# 14.0 - native Windows desktop application, microphone capture, UI state management, and secure child-process hosting under `desktop/Jarvis.Desktop/`; the language level is pinned in `Directory.Build.props`.
- PostgreSQL SQL - Supabase schemas, tables, grants, row-level-security policies, and indexes in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` and `supabase/migrations/20260720190000_add_sync_foreign_key_indexes.sql`; a PostgreSQL server version is not pinned in the repository.

**Secondary:**
- XAML - WinUI window and custom Orb presentation in `desktop/Jarvis.Desktop/App.xaml`, `desktop/Jarvis.Desktop/MainWindow.xaml`, and `desktop/Jarvis.Desktop/Controls/JarvisOrb.xaml`.
- JSON - immutable backend policy data in `backend/src/jarvis_backend/policy/default_policies.json`, NuGet resolution data in `desktop/Jarvis.Desktop/packages.lock.json`, and .NET SDK selection in `global.json`.
- XML/MSBuild - desktop project and central build/package configuration in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `Directory.Build.props`, `Directory.Packages.props`, and `Jarvis_Assistant.slnx`.

## Runtime

**Environment:**
- .NET SDK 10.0.302 - selected with latest-patch roll-forward and prereleases disabled in `global.json`.
- .NET target `net10.0-windows10.0.26100.0` - x64, `win-x64`, self-contained WinUI executable in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Python `>=3.13,<3.15` - backend runtime contract in `backend/pyproject.toml`; Ruff and mypy both target Python 3.13 in the same file.
- Uvicorn 0.51.0 - hosts the backend over TLS on an OS-selected loopback port in `backend/pyproject.toml` and `backend/src/jarvis_backend/runtime/server.py`.
- Windows 11 - desktop minimum platform `10.0.22000.0`, target SDK `10.0.26100.0`, and Windows-compatible manifest in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj` and `desktop/Jarvis.Desktop/app.manifest`.

**Package Manager:**
- NuGet/MSBuild central package management - enabled in `Directory.Packages.props`, with direct and transitive resolution locked in `desktop/Jarvis.Desktop/packages.lock.json`.
- Lockfile: present for .NET at `desktop/Jarvis.Desktop/packages.lock.json`.
- Python PEP 517/setuptools - build backend `setuptools.build_meta` with `setuptools==80.9.0` in `backend/pyproject.toml`.
- Python installer: not prescribed; `backend/pyproject.toml` pins direct dependencies but no Python transitive lockfile is present.

## Frameworks

**Core:**
- FastAPI 0.139.2 - local REST application and route composition in `backend/src/jarvis_backend/main.py` and `backend/src/jarvis_backend/api/routes/`, declared in `backend/pyproject.toml`.
- Pydantic 2.13.4 - strict request, response, policy, bootstrap, and readiness validation in `backend/src/jarvis_backend/api/models.py`, `backend/src/jarvis_backend/policy/models.py`, and `backend/src/jarvis_backend/runtime/contracts.py`, declared in `backend/pyproject.toml`.
- Uvicorn 0.51.0 - HTTPS-only ASGI serving and lifecycle control in `backend/src/jarvis_backend/runtime/server.py`, declared in `backend/pyproject.toml`.
- Microsoft Windows App SDK 2.2.0 / WinUI 3 - native unpackaged desktop shell in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, centrally pinned in `Directory.Packages.props`, and resolved in `desktop/Jarvis.Desktop/packages.lock.json`.
- Windows Media Capture APIs - PCM WAV microphone capture through `Windows.Media.Capture`, `Windows.Media.MediaProperties`, and `Windows.Storage.Streams` in `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`; these APIs arrive through the Windows platform/App SDK rather than a separate package.

**Testing:**
- pytest 9.1.1 - backend unit/API tests in `backend/tests/`, configured under `[tool.pytest.ini_options]` in `backend/pyproject.toml`.
- HTTPX 0.28.1 - development-only transport used beneath FastAPI's `TestClient` in `backend/tests/conftest.py`, declared in the `dev` extra of `backend/pyproject.toml`.
- FastAPI/Starlette TestClient - in-process API testing in `backend/tests/test_api.py` and `backend/tests/test_voice_api.py`; Starlette is imported by runtime middleware in `backend/src/jarvis_backend/observability/middleware.py` but is not directly pinned in `backend/pyproject.toml`.
- .NET test framework: not detected; `Jarvis_Assistant.slnx` contains only `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, and that project has no test SDK or test-framework package reference.

**Build/Dev:**
- MSBuild/.NET SDK 10.0.302 - solution and desktop build through `Jarvis_Assistant.slnx`, `global.json`, and `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- setuptools 80.9.0 - Python wheel/sdist build backend in `backend/pyproject.toml`.
- Ruff 0.15.22 - Python formatting/lint-quality gate with a 100-character line length, Python 3.13 target, and explicit rule families in `backend/pyproject.toml`.
- mypy 2.3.0 - strict Python type checking with the Pydantic plugin in `backend/pyproject.toml`.
- C# compiler/analyzers - nullable references, implicit usings, warnings-as-errors, deterministic builds, generated XML docs, and `latest-recommended` analysis in `Directory.Build.props`.

## Key Dependencies

**Critical:**
- `fastapi==0.139.2` - REST routing, dependency injection, validation integration, and error handlers in `backend/src/jarvis_backend/main.py` and `backend/src/jarvis_backend/api/`; pinned in `backend/pyproject.toml`.
- `pydantic==2.13.4` - fail-closed wire and policy schemas in `backend/src/jarvis_backend/api/models.py`, `backend/src/jarvis_backend/policy/models.py`, and `backend/src/jarvis_backend/runtime/contracts.py`; pinned in `backend/pyproject.toml`.
- `uvicorn==0.51.0` - supervised TLS listener and graceful shutdown in `backend/src/jarvis_backend/runtime/server.py`; pinned in `backend/pyproject.toml`.
- `Microsoft.WindowsAppSDK` 2.2.0 - WinUI 3 runtime and Windows APIs in `desktop/Jarvis.Desktop/`; pinned in `Directory.Packages.props` and locked in `desktop/Jarvis.Desktop/packages.lock.json`.

**Infrastructure:**
- Python standard library `ssl`, `socket`, `asyncio`, `ctypes`, `hmac`, and `logging` - TLS binding, parent liveness, constant-time session authentication, and JSON logging in `backend/src/jarvis_backend/runtime/server.py`, `backend/src/jarvis_backend/runtime/parent.py`, `backend/src/jarvis_backend/security/session.py`, and `backend/src/jarvis_backend/observability/logging.py`.
- .NET `System.Net.Http`, `System.Security.Cryptography`, and `System.Security.Cryptography.X509Certificates` - loopback HTTPS client, SPKI pin validation, ephemeral ECDSA P-256 certificate generation, and memory clearing in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Supabase-managed PostgreSQL primitives - `auth.users`, `auth.uid()`, `anon`, `authenticated`, and `service_role` appear in `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`; no Supabase SDK is declared in `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.

## Dependency Presence Audit

| Capability or repository | Dependency/code status | Evidence |
|---|---|---|
| LiveKit | Not detected in manifests, source, migrations, or checked-in docs | `backend/pyproject.toml`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `Directory.Packages.props` |
| MemMachine | Not detected in manifests, source, migrations, or checked-in docs | `backend/pyproject.toml`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |
| AgentAuditKit | Not detected in manifests, source, migrations, or checked-in docs | `backend/pyproject.toml`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` |
| Gemini SDK | Not detected; Gemini exists only in roadmap/design text | `backend/pyproject.toml`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` |
| Whisper runtime/model package | Not detected; only a provider-neutral port and deterministic adapter exist | `backend/src/jarvis_backend/voice/contracts.py`, `backend/src/jarvis_backend/voice/deterministic.py`, `backend/pyproject.toml` |
| Supabase client SDK | Not detected; only PostgreSQL migrations exist | `backend/pyproject.toml`, `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`, `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql` |
| SQLite driver/ORM | Not detected; SQLite is roadmap/ADR intent only | `backend/pyproject.toml`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`, `documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md` |
| Graph/vector database, embeddings, or RAG library | Not detected; roadmap explicitly excludes RAG, vector search, and embeddings | `backend/pyproject.toml`, `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md` |
| External agent framework/tool runtime | Not detected; current abstraction is a single `ChatAdapter` protocol | `backend/src/jarvis_backend/ai/contracts.py`, `backend/pyproject.toml` |
| External audit/governance package | Not detected; governance is implemented locally as policy code | `backend/src/jarvis_backend/policy/engine.py`, `backend/src/jarvis_backend/policy/gateway.py`, `backend/pyproject.toml` |

## Configuration

**Environment:**
- No `.env`-style files are present in the inspected repository; provider credentials and endpoint configuration are not implemented in `backend/pyproject.toml` or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Production backend startup uses a one-use JSON bootstrap document over inherited standard input, validated by `backend/src/jarvis_backend/runtime/bootstrap.py` and `backend/src/jarvis_backend/runtime/contracts.py`.
- Bootstrap configuration is limited to protocol version, a 256-bit session token, `127.0.0.1`, port `0`, ephemeral certificate/key paths, the private-key password, and the parent PID in `backend/src/jarvis_backend/runtime/contracts.py`.
- `backend/README.md` mentions `JARVIS_SESSION_TOKEN` for local development, but `backend/src/jarvis_backend/security/session.py` does not read environment variables; the executable composition path requires an explicit token supplied by `backend/src/jarvis_backend/runtime/server.py`.
- External-provider keys, database URLs, model IDs, and Supabase endpoint variables are not defined in executable configuration; Gemini, SQLite, and Supabase client setup remain roadmap items in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`.

**Build:**
- SDK pin: `global.json`.
- Cross-project C# defaults: `Directory.Build.props`.
- Central NuGet version: `Directory.Packages.props`.
- Desktop target/publish configuration: `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Python build, direct dependencies, dev tools, and tool configuration: `backend/pyproject.toml`.
- Solution composition: `Jarvis_Assistant.slnx`.
- No Dockerfile, Compose file, GitHub Actions workflow, other CI pipeline, or cloud-host deployment manifest is present alongside `Jarvis_Assistant.slnx` and `backend/pyproject.toml`.

## Platform Requirements

**Development:**
- Use .NET SDK 10.0.302 because `global.json` requires that feature band and only permits latest-patch roll-forward.
- Use Windows 11 with a Windows SDK capable of target `10.0.26100.0`; the desktop minimum is Windows 11 build `10.0.22000.0` in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Use an x64 host for the desktop build because `PlatformTarget` and `RuntimeIdentifier` are `x64`/`win-x64` in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- Use Python 3.13 or 3.14 for the backend; Python 3.12 and earlier are outside the declared range in `backend/pyproject.toml`.
- Install the `dev` extra from `backend/pyproject.toml` for pytest, HTTPX, mypy, and Ruff; no Python lockfile currently guarantees transitive reproducibility.
- A repository-local .NET SDK and self-contained desktop publish output may exist under ignored/generated `.tools/dotnet/` and `.artifacts/publish/orb/`; authoritative source pins remain `global.json` and `desktop/Jarvis.Desktop/packages.lock.json`.

**Production:**
- Desktop target is a self-contained, unpackaged `win-x64` WinUI executable (`WindowsPackageType=None`, `SelfContained=true`) with MSIX tooling enabled in `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.
- A signed, manually installed MSIX is planned in `documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md`, but signing, packaging, and deployment automation are not present in executable build configuration.
- The backend is intended to run as a desktop-supervised child over local HTTPS, not as a remotely hosted service, as implemented in `backend/src/jarvis_backend/runtime/server.py` and `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.
- Supabase/PostgreSQL is the only cloud platform represented by executable infrastructure, through migrations in `supabase/migrations/`; no runtime client, deployment script, or CI application step exists.

---

*Stack analysis: 2026-07-29*
