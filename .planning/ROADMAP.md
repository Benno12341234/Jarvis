# Production Integration Roadmap

| Phase | Deliverable | State |
|---:|---|---|
| 0 | Repository inventory and verified baseline | Complete |
| 1 | Nine Architecture Decision Records | Complete |
| 2 | Shared schemas, provider interfaces, local/cloud migrations | Complete |
| 3 | Durable Quest recovery, replay controls, renewed approvals | In progress |
| 4 | Provider-neutral voice composition and measured adapters | Pending |
| 5 | Safe MemoryProvider and MemMachine side-by-side adapter | Pending |
| 6 | Project Context Graph storage, indexer, API, and UI | Pending |
| 7 | Governance controls, unified findings, non-blocking scanners | Pending |
| 8 | Security Scout and attack-regression suite | Pending |
| 9 | End-to-end validation, documentation, and rollback evidence | Pending |

## Governing constraints

- Preserve the existing WinUI + modular FastAPI architecture.
- Keep the JARVIS Policy Gateway authoritative and fail closed.
- Keep private content local by default; Supabase receives only encrypted
  envelopes.
- Add no GitLab MCP integration.
- Activate no external service or policy change without the required evidence
  and approval.
- Do not claim planned or adapter-only capabilities are active.
