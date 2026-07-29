# Testing Patterns

**Analysis Date:** 2026-07-29

## Test Framework

**Runner:**
- Pytest `9.1.1` is declared for backend development in `backend/pyproject.toml`.
- Config: `backend/pyproject.toml`
- Strict configuration and marker validation are enabled with `-ra --strict-config --strict-markers` in `backend/pyproject.toml`.
- Tests import the source tree through `pythonpath = ["src"]` and are discovered only under `backend/tests/` through `backend/pyproject.toml`.
- No C# test project, WinUI test project, SQL test harness, or end-to-end runner is detected in `Jarvis_Assistant.slnx`, `desktop/Jarvis.Desktop/`, or `supabase/`.

**Assertion Library:**
- Use plain Python `assert` statements and `pytest.raises`; examples are in `backend/tests/test_policy.py`.
- HTTP integration assertions use FastAPI/Starlette `TestClient` responses in `backend/tests/test_api.py` and `backend/tests/test_voice_api.py`.
- No mocking library is declared in `backend/pyproject.toml`; tests use hand-written adapters and callbacks.

**Run Commands:**
```powershell
python -m pytest backend\tests
python -m ruff check --no-cache backend\src backend\tests
python -m ruff format --check --no-cache backend\src backend\tests
python -m mypy backend\src
dotnet build Jarvis_Assistant.slnx --no-restore
```

- No watch-mode command is configured in `backend/pyproject.toml`.
- No coverage command is configured because no coverage dependency or threshold exists in `backend/pyproject.toml` or `Directory.Build.props`.
- Supabase migration validation has no repository command or config under `supabase/`.

## Verification Results

**Local diagnostic on 2026-07-29:**

| Check | Result | Evidence and limitation |
|---|---|---|
| Backend pytest | **PASS (diagnostic)** — 40 passed in 0.89 s | Ran `python -m pytest -p no:cacheprovider backend\tests`; suite sources are `backend/tests/`. The host used Python 3.11.15, pytest 9.0.2, FastAPI 0.133.1, and Uvicorn 0.41.0 rather than versions declared in `backend/pyproject.toml`, so this is not release-toolchain evidence. |
| Ruff lint | **PASS (diagnostic)** | Ruff 0.15.10 reported “All checks passed” for `backend/src/` and `backend/tests/`; `backend/pyproject.toml` declares Ruff 0.15.22. |
| Ruff format check | **FAIL** | Ruff 0.15.10 reported 30 files would be reformatted, including `backend/src/jarvis_backend/conversation/service.py` and `backend/tests/test_voice_api.py`. Re-run with the pinned 0.15.22 before formatting. |
| mypy strict | **BLOCKED** | `python -m mypy backend\src` failed because mypy is not installed, although `backend/pyproject.toml` declares mypy 2.3.0 and strict mode. |
| .NET build | **BLOCKED** | `global.json` requires SDK 10.0.302; the host has no .NET SDK and only .NET 6.0.36 runtimes. `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj` was not compiled. |
| C# / WinUI tests | **NOT DETECTED** | `Jarvis_Assistant.slnx` contains only `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`; no test project exists. |
| Supabase migration tests | **BLOCKED / NOT DETECTED** | The Supabase CLI is absent and `supabase/` contains only migrations, with no local config or SQL test suite. |
| Security scanners | **NOT DETECTED** | No CI workflow exists and no AgentAuditKit, Semgrep, Snyk, secret-scan, dependency-scan, SARIF, or SBOM configuration is present under the repository root. |

**Interpretation:**
- The 40 passing tests establish behavior for the in-process deterministic backend slice in `backend/src/jarvis_backend/`.
- They do not establish that the pinned Python dependency set installs, that strict typing passes, that the desktop compiles, that the loopback process host works, or that the SQL migrations are safe.
- Do not report the application build or production acceptance as passing until the blocked checks run with `global.json`, `backend/pyproject.toml`, and `desktop/Jarvis.Desktop/packages.lock.json`.

## Test File Organization

**Location:**
- Backend tests live separately under `backend/tests/`.
- Shared fixtures live in `backend/tests/conftest.py`.
- No tests are co-located with `backend/src/jarvis_backend/`.
- No test directories exist under `desktop/Jarvis.Desktop/` or `supabase/`.

**Naming:**
- Use `test_<area>.py` files and `test_<expected_behavior>` functions, following `backend/tests/test_runtime_bootstrap.py`.
- Use leading-underscore factory helpers for local test data, such as `_turn_payload` in `backend/tests/test_api.py` and `_pcm_wav` in `backend/tests/test_voice_api.py`.
- Give parameter cases explicit `id` values when the raw input is unclear, following malformed WAV cases in `backend/tests/test_voice_api.py`.

**Structure:**
```text
backend/
├── pyproject.toml
├── src/jarvis_backend/
└── tests/
    ├── conftest.py
    ├── test_api.py
    ├── test_policy.py
    ├── test_runtime_bootstrap.py
    ├── test_safe_logging.py
    ├── test_voice_api.py
    └── test_voice_service.py
```

## Suite Inventory

| File | Collected tests | Scope |
|---|---:|---|
| `backend/tests/test_api.py` | 6 | Authenticated health, deterministic chat, policy denial, strict input, and shutdown callback |
| `backend/tests/test_policy.py` | 2 | Deny-overrides and capability-unavailable behavior |
| `backend/tests/test_runtime_bootstrap.py` | 12 | Bounded/strict bootstrap parsing, parent identity, TLS path existence, and secret-free readiness |
| `backend/tests/test_safe_logging.py` | 1 | Recursive exact-key metadata redaction |
| `backend/tests/test_voice_api.py` | 16 | Session auth, content type/encoding, 8 MiB bound, WAV structure, duration limits, and response evidence |
| `backend/tests/test_voice_service.py` | 3 | Manual-confirmation threshold, one active transcription, and voice log privacy |

## Test Structure

**Suite Organization:**
```python
def test_cloud_intent_is_denied_before_adapter_execution(
    client: TestClient,
    session_headers: dict[str, str],
) -> None:
    response = client.post(
        "/api/v1/conversation/turn",
        json=_turn_payload(execution_mode="cloud"),
        headers=session_headers,
    )

    assert response.status_code == 403
    assert response.json()["code"] == "JARVIS-2403"
```

The pattern comes from `backend/tests/test_api.py`: arrange with typed fixtures/helpers, perform one boundary action, then assert the safe external contract.

**Patterns:**
- Use the `client` context-manager fixture in `backend/tests/conftest.py` so FastAPI lifecycle behavior is bounded.
- Set `raise_server_exceptions=False` in `backend/tests/conftest.py` when validating public error responses instead of leaking application exceptions into tests.
- Assert exact JSON for stable public contracts in `backend/tests/test_api.py` and `backend/tests/test_voice_api.py`.
- Use `pytest.mark.parametrize` for validation matrices in `backend/tests/test_runtime_bootstrap.py` and `backend/tests/test_voice_api.py`.
- Assert stable error identifiers rather than internal exception text at HTTP boundaries, following `backend/tests/test_api.py`.
- Use `try/finally` around temporary logger handlers in `backend/tests/test_voice_service.py`.

## Mocking

**Framework:** Hand-written protocol implementations and simple callbacks; no external mocking framework.

**Patterns:**
```python
class BlockingAdapter:
    async def transcribe(
        self,
        request: TranscriptionRequest,
    ) -> TranscriptionResult:
        del request
        started.set()
        await release.wait()
        return TranscriptionResult(
            text="completed",
            language="en",
            language_probability=1.0,
            quality_score=1.0,
            provider_id="local-test",
            model_id="blocking-test",
            model_version="1.0.0",
            quantization="none",
        )
```

This local fake from `backend/tests/test_voice_service.py` controls concurrency without mocking internals.

**What to Mock:**
- Mock adapter ports, process callbacks, clocks/events, and external provider boundaries defined in `backend/src/jarvis_backend/ai/contracts.py` and `backend/src/jarvis_backend/voice/contracts.py`.
- Use local deterministic adapters for CI-facing behavior, following `backend/src/jarvis_backend/ai/deterministic.py` and `backend/src/jarvis_backend/voice/deterministic.py`.

**What NOT to Mock:**
- Do not mock `PolicyGateway` when testing protected service behavior; construct it with an explicit policy as in `backend/tests/test_voice_service.py`.
- Do not mock Pydantic request parsing, session middleware, bounded body reads, or safe error translation in API tests; exercise them through `TestClient` as in `backend/tests/test_voice_api.py`.
- Do not use production provider credentials, cloud calls, microphones, transcripts, or personal data in deterministic tests; this constraint is documented in `backend/README.md`.

## Fixtures and Factories

**Test Data:**
```python
@pytest.fixture
def client() -> TestClient:
    app = create_app(session_token=TEST_SESSION_TOKEN)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client
```

This fixture is defined in `backend/tests/conftest.py`.

**Location:**
- Shared API/session fixtures: `backend/tests/conftest.py`
- Per-file request/WAV factories: `backend/tests/test_api.py`, `backend/tests/test_voice_api.py`, and `backend/tests/test_voice_service.py`
- Temporary bootstrap material: generated through `tmp_path` in `backend/tests/test_runtime_bootstrap.py`
- No fixture corpus, malicious-input fixture directory, golden files, database fixtures, or Android/voice media samples are detected under `backend/tests/`.

## Coverage

**Requirements:** None enforced. No pytest coverage plugin, Coverlet package, coverage configuration, or minimum threshold is present in `backend/pyproject.toml`, `Directory.Packages.props`, or `desktop/Jarvis.Desktop/Jarvis.Desktop.csproj`.

**View Coverage:**
```powershell
# Not configured in the repository.
```

- Add coverage only with a pinned tool and an explicit scope; do not claim a percentage from the existing suite.
- Prioritize behavioral coverage of security boundaries over a line-only target, especially `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`, `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`, and `supabase/migrations/20260720185252_create_jarvis_sync_foundation.sql`.

## Test Types

**Unit Tests:**
- Deterministic policy evaluation: `backend/tests/test_policy.py`
- Voice orchestration and logging behavior: `backend/tests/test_voice_service.py`
- Bootstrap contract serialization/parsing: `backend/tests/test_runtime_bootstrap.py`

**Integration Tests:**
- In-process FastAPI requests through `TestClient`: `backend/tests/test_api.py` and `backend/tests/test_voice_api.py`
- These tests do not launch Uvicorn, exercise HTTPS/SPKI pinning, or create the desktop-supervised child process in `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`.

**Contract Tests:**
- Strict Pydantic input/output behavior and stable policy evidence are exercised in `backend/tests/test_api.py` and `backend/tests/test_voice_api.py`.
- Provider contracts themselves have no reusable conformance suite in `backend/tests/`.

**E2E Tests:**
- Not used. No test starts `desktop/Jarvis.Desktop/App.xaml.cs`, captures a real microphone, supervises `backend/src/jarvis_backend/runtime/server.py`, or validates the Supabase migrations.

## Common Patterns

**Async Testing:**
```python
def test_low_quality_requires_manual_confirmation() -> None:
    async def scenario() -> None:
        service = VoiceTranscriptionService(_LowQualityAdapter(), _gateway())
        response = await service.transcribe(
            _wav_with_data(bytes(8_000)),
            correlation_id=uuid4(),
        )
        assert response.requires_manual_confirmation is True

    asyncio.run(scenario())
```

This pattern is used in `backend/tests/test_voice_service.py`; no async pytest marker is required.

**Error Testing:**
```python
with pytest.raises(AuthorizationDeniedError) as raised:
    gateway.authorize(_context(Capability.AI_CHAT_LOCAL))

assert raised.value.decision.reason_code == "capability_unavailable"
```

This pattern is used in `backend/tests/test_policy.py`.

**Privacy Testing:**
- Insert unmistakable fake markers, serialize the log, and assert that neither values nor derived hashes appear, following `backend/tests/test_safe_logging.py` and `backend/tests/test_voice_service.py`.
- Use only synthetic content. Never read repository credential files or real recordings.

## Required Test Additions

**Release blockers:**
- Add a C# test project for lifecycle, certificate pinning, process cleanup, executable trust, microphone disposal, interaction cancellation, and duplicate-submit prevention around `desktop/Jarvis.Desktop/Services/Backend/SecureBackendProcessHost.cs`, `desktop/Jarvis.Desktop/Services/Audio/MediaCaptureMicrophoneService.cs`, and `desktop/Jarvis.Desktop/Presentation/OrbInteractionController.cs`.
- Add replay tests that count adapter/tool executions, not just equal response bodies. `backend/tests/test_api.py` posts the same message twice but does not prove single execution.
- Add real-runtime HTTPS tests for `backend/src/jarvis_backend/runtime/server.py`, including wrong pin, wrong token, startup timeout, crash, parent exit, and cleanup.
- Add RLS tests with distinct identities, revoked devices, duplicate operations, tombstones, wrong-project prevention, and migration rollback for `supabase/migrations/`.
- Add the production-integration security matrix for agent identity spoofing, stale approvals, tool replay, task flooding, malicious MCP/Skill metadata, SSRF, path traversal, Symlink/Junction escape, memory poisoning, graph provenance, scanner SARIF, and policy disagreement. No corresponding subsystems or tests exist under `backend/src/jarvis_backend/`.
- Add voice system tests for push-to-talk, wake-word handoff, barge-in, cancellation during speech/tool execution, German and mixed-language speech, network recovery, duplicate/delayed packets, Android transport, TTS cancellation, and simultaneous UI/voice updates. Existing coverage in `backend/tests/test_voice_api.py` is batch deterministic WAV validation only.

---

*Testing analysis: 2026-07-29*
