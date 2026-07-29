# JARVIS backend

This directory contains the local FastAPI process for the Milestone 1 private alpha.
The first vertical slice intentionally uses an in-memory deterministic AI adapter. It
performs no cloud calls and reads no provider credentials.

The local voice boundary is available at `POST /api/v1/voice/transcriptions`. It accepts
only an unencoded `audio/wav` request body containing PCM RIFF/WAVE audio between 0.25 and
60 seconds, with a hard request limit of 8 MiB. One transcription may execute at a time.
The current deterministic adapter proves the API, policy, privacy, and concurrency
boundaries without downloading a speech model; it is replaced by the pinned local Whisper
adapter in the next voice slice.

The application factory requires a cryptographically random per-start session token.
The desktop process will create that token and pass it only to its child backend process.
For local development, set `JARVIS_SESSION_TOKEN` for the lifetime of the process and run:

```powershell
python -m uvicorn jarvis_backend.main:create_app --factory --app-dir src \
  --host 127.0.0.1 --port 0
```

All protected requests, including health checks, require the same value in the
`X-JARVIS-Session` header. API documentation endpoints are disabled.
