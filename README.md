# JARVIS Assistant

JARVIS is a local-first Windows 11 AI companion. Milestone 1 targets a private,
single-user alpha on one approved PC.

## Current implementation status

- The dedicated JARVIS Supabase project contains the first encrypted-sync schema.
- Row-level security, append-only records, device revocation, and tombstones are active.
- The local FastAPI backend and WinUI 3 desktop Orb are being implemented as the
  first usable vertical slice.
- SQLite remains the local source of truth; Supabase receives only end-to-end
  encrypted synchronization envelopes and minimized metadata.

## Security boundaries

- Never add secrets, API keys, local databases, logs, certificates, model files,
  recordings, or personal data to this repository.
- The desktop must not access Gemini, Supabase, or SQLite directly.
- Protected operations must pass through the local Policy Gateway.
- The existing non-JARVIS Supabase project is outside this repository's scope and
  must never be modified by JARVIS migrations.

## Documentation

- [Milestone 1 implementation plan](documentation/planning/MILESTONE_1_IMPLEMENTATION_PLAN.md)
- [Supabase E2EE/RLS decision](documentation/adr/ADR-M1-007-supabase-e2ee-sync-and-rls.md)

Build and run instructions will be added after the pinned .NET 10, Windows App SDK,
Python, and FastAPI toolchain has been installed and verified on the target PC.
