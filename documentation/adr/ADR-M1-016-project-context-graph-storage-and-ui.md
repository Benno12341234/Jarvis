# ADR-M1-016: Project Context Graph Storage and UI

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 local Project Context Graph
- Supersedes: none
- Related: `ADR-M1-007-supabase-e2ee-sync-and-rls.md`

## Context

JARVIS needs a Project Context Graph that can preserve relationships among
approved projects, repositories, files, symbols, decisions, tasks, and security
findings without introducing RAG, embeddings, or autonomous file-system access.
The graph must work offline, retain provenance and history, and present an
inspectable, accessible UI.

The approved Supabase boundary is an end-to-end-encrypted synchronization
envelope store. It deliberately prohibits plaintext project names, paths, graph
labels, and semantic content in cloud tables. This is a JARVIS privacy decision,
not a claim that PostgreSQL is technically unable to represent graphs.

A dedicated graph database would add a service, credentials, backup path,
network surface, query language, and new operational authority before Milestone
1 has demonstrated a need for it. SQLite already supports foreign keys,
transactions, indexes, and recursive common table expressions suitable for the
bounded project graphs in this milestone.

## Current state

- SQLite is documented as the local source of truth but no local database
  schema, migration runner, repository, or driver is implemented.
- There is no graph node, edge, revision, provenance, indexer, API, or desktop
  view.
- No Neo4j, graph driver, pgvector, vector database, embedding, or RAG
  dependency is declared.
- The backend has no general project-file ingestion service.
- The milestone plan permits reading only registered project folders and
  explicitly selected text files. It excludes hidden paths, `.git`, path
  escapes, files over 1 MiB, and requests over 5 MiB.
- The current Supabase constraint permits only `conversation`, `message`,
  `memory`, `memory_version`, and `setting` sync object types. Graph revisions
  cannot currently be uploaded even as ciphertext.
- WinUI must not access SQLite or Supabase directly.

## Options considered

### Option A: Store an authoritative plaintext relational graph in Supabase

PostgreSQL can represent nodes and edges, but plaintext project metadata would
violate the accepted E2EE boundary and make offline operation cloud-dependent.

### Option B: Use Neo4j locally or in the cloud

Neo4j offers native graph traversal but adds a separate database lifecycle,
credentials, network/API surface, deployment, backup, and synchronization
problem that is not justified by the bounded Milestone 1 workload.

### Option C: Store a versioned relational adjacency graph in local SQLite

This reuses the planned local source of truth, supports atomic revisions and
bounded recursive traversal, and can synchronize encrypted revision envelopes
through the existing cloud boundary.

### Option D: Store graph snapshots as JSON files or only in memory

This is initially simple but gives poor transactional integrity, indexing,
concurrent update handling, provenance queries, migration, and recovery.

## Decision

Option C is selected. The authoritative Project Context Graph is a versioned
relational adjacency graph in local SQLite. No Neo4j or other dedicated graph
database is added.

### Logical model

The first schema uses JARVIS-owned relational contracts equivalent to:

- `graph_projects`: stable project UUID, lifecycle state, current revision, and
  encrypted project metadata;
- `graph_nodes`: stable node UUID, project UUID, constrained node kind, opaque
  logical-key index, lifecycle state, and encrypted payload;
- `graph_edges`: stable edge UUID, project UUID, source node UUID, target node
  UUID, constrained directed edge kind, lifecycle state, and encrypted payload;
- `graph_revisions`: append-only project revision number, operation UUID,
  parent revision, actor, source, schema/parser versions, timestamp, and
  revision evidence;
- `graph_revision_items`: the ordered node/edge create, replace, stale, or
  tombstone deltas that form a revision;
- `graph_provenance`: source type, encrypted source locator, source content
  evidence, observed revision, parser version, trust class, confidence, and
  stale/deleted state;
- `graph_sync_state`: local outbox, imported remote revision, conflict, and
  encrypted-sync cursor state.

Exact SQL names may change before implementation, but these invariants may not:

1. IDs are stable UUIDs and scoped to one registered project.
2. Node and edge kinds are closed, versioned enums; arbitrary labels cannot
   become executable capabilities.
3. Every edge references existing nodes in the same project.
4. Revisions are append-only, monotonic per project, and idempotent by operation
   UUID.
5. Replacement never destroys provenance; deletion creates a tombstone before
   content cleanup.
6. Observed facts and inferred relationships are distinguishable. Inferences
   require their own provenance, method, confidence, and review state.
7. Conflicting revisions are retained and made visible; there is no silent
   last-write-wins.

SQLite foreign-key enforcement is enabled and verified on every connection.
Indexes cover project/kind/state lookups, source and target adjacency,
revision/order, logical-key lookup, and stale/provenance queries. Recursive CTEs
perform bounded traversals with explicit depth, node, edge, time, and cycle
limits.

### Local confidentiality and integrity

Sensitive project names, file paths, symbol names, labels, excerpts, source
locators, and node/edge properties are encrypted before entering SQLite by the
approved local field-encryption boundary. Encryption applies before journaling,
so database pages, WAL, backups, logs, and crash evidence contain no such
plaintext.

Structural UUIDs, revision counters, constrained type codes, timestamps, and
non-reversible lookup evidence may remain queryable only when the local
cryptography threat model explicitly classifies them as non-content metadata.
Exact-match lookup uses a keyed, domain-separated blind index where required;
raw path or content hashes are not used as public identifiers. AAD binds at
least project ID, record kind, record ID, field, schema version, and key
version.

`PRAGMA integrity_check`, foreign-key checks, schema version checks, authenticated
field decryption, and revision-chain validation run during recovery. A failed
check quarantines the graph and does not fall back to unauthenticated content.

### Ingestion and provenance

Graph ingestion is local, explicit, read-only, and project-scoped:

- the project root must be registered and approved;
- each source file must be explicitly selected or match a separately approved
  local allow rule;
- canonical path checks reject traversal, symlink, junction, and reparse-point
  escape;
- hidden files, hidden directories, `.git`, binary files, and unsupported
  encodings are excluded;
- the existing 1 MiB per-file and 5 MiB per-run limits apply;
- source identity and bytes are revalidated immediately before parsing to
  detect time-of-check/time-of-use changes;
- parsers have fixed versions, bounded time/memory/output, and no network or
  code-execution ability.

Every produced node and edge references source evidence. A parser result is
data, not an instruction. Low-confidence or inferred relationships are visibly
marked and cannot overwrite confirmed facts.

### Query and authorization boundary

WinUI calls a versioned FastAPI graph service; it never opens SQLite. The service
passes graph reads, indexing, revision import, export, and sync through the
Policy Gateway with exact project/resource scope.

Graph content is untrusted context. A node, edge, label, relationship,
confidence, or imported revision can never grant a capability, satisfy an
approval, produce an execution grant, or trigger a tool. Any future action
originating from graph UI requires a separate explicit request and normal
authorization.

### Desktop UI

The primary UI is an accessible list/outline plus inspector, not an
animation-dependent canvas. It provides:

- registered project and revision selection;
- search and filters by node kind, edge kind, source, trust, confidence,
  freshness, and conflict state;
- keyboard-navigable neighbor and bounded-path exploration;
- a details panel showing provenance, revision history, stale/tombstone state,
  and whether a value is observed or inferred;
- explicit indexing/refresh controls with a preview of files and limits;
- visible local, pending-sync, conflict, degraded, and quarantined states;
- export of the current bounded result with provenance.

An optional visual canvas is a projection of a bounded query, never the only
way to access data. Milestone 1 defaults to at most 100 nodes, 200 edges, and
three traversal hops per view; server hard caps are 500 nodes, 1,000 edges, and
six hops. Larger graphs require filters or pagination. Reduced Motion disables
continuous layout and transition animation. Node color is never the sole carrier
of type, trust, freshness, or selection.

Raw HTML is not rendered. Labels and excerpts are length-bounded and safely
encoded. Secret-like content is redacted from previews, exports, logs, and
accessibility announcements.

### Encrypted Supabase synchronization

SQLite remains authoritative. After a separately reviewed additive migration,
complete logical graph deltas may be serialized as versioned
`project_graph_revision` objects and encrypted locally using the accepted sync
envelope protocol.

Supabase may receive only the generic envelope metadata already approved for
sync plus ciphertext, nonce, authentication tag/evidence, and tombstones. Node
and edge kinds, labels, project names, paths, source locators, content evidence,
provenance, parser output, and conflict detail remain inside ciphertext.

The current migration's object-type constraint does not allow graph data.
Graph sync therefore remains disabled until an additive migration:

1. adds `project_graph_revision` to both record and tombstone allowlists;
2. preserves append-only behavior, RLS, forced RLS, ownership, active-device
   checks, bounds, idempotency, and indexes;
3. passes two-user isolation, advisor, plaintext-canary, deletion, conflict, and
   rollback tests.

Downloaded revisions are authenticated, decrypted, schema-validated, and
provenance-validated before entering the local revision graph. Divergent parent
revisions create a visible conflict; remote state never silently replaces local
authority.

## Rejected alternatives

- **Plaintext Supabase node and edge tables:** rejected by the accepted E2EE
  privacy boundary.
- **Neo4j, NebulaGraph, or another graph service:** rejected because current
  scale and query needs do not justify another operational/security boundary.
- **Using MemMachine's internal graph as the Project Context Graph:** rejected
  because memory-provider internals have different ownership, provenance,
  consent, and lifecycle semantics.
- **pgvector, embeddings, or RAG:** rejected because they are outside Milestone
  1 and unnecessary for explicit relational traversal.
- **WinUI direct database access:** rejected because policy, encryption,
  validation, and audit belong in the backend.
- **Unbounded recursive queries or whole-database canvas rendering:** rejected
  because they enable resource exhaustion and inaccessible UI.
- **Silent inferred edges:** rejected because unreviewed inference can poison
  context and obscure provenance.

## Security impact

### Positive

- Keeps private graph content local and offline-capable.
- Reuses one planned persistence, key, backup, and recovery boundary.
- Preserves complete provenance and append-only revision evidence.
- Avoids a graph service, network listener, credentials, and supply-chain
  dependency.
- Makes encrypted cloud synchronization optional and content-blind.

### Risks and mitigations

- **Malicious project content or prompt injection:** parsers treat files as
  data, run without tools/network, emit strict schemas, and cannot trigger
  actions.
- **Path escape and TOCTOU:** canonical path, reparse-point, file identity, size,
  and content revalidation immediately before read.
- **Graph poisoning:** observed/inferred separation, provenance, confidence,
  review state, revision history, and quarantine.
- **Traversal denial of service:** depth/node/edge/time caps, cycle detection,
  pagination, cancellation, and per-project concurrency limits.
- **Local plaintext leakage:** encrypt before SQLite/WAL, redact logs and UI,
  and run canary scans over database, WAL, backups, and crash artifacts.
- **Tampered or replayed revisions:** authenticated encryption, monotonic
  revisions, operation idempotency, parent linkage, and visible conflicts.
- **Cloud metadata leakage:** put semantic and identifying fields inside the
  E2EE envelope and keep sync optional.
- **UI-driven overtrust:** always display provenance/trust and prohibit graph
  data from participating in authorization.

## Migration

1. Implement the approved local SQLite, migration, field-encryption, key, backup,
   and recovery foundation.
2. Add graph tables and indexes through a transactional, versioned local
   migration with downgrade/export instructions.
3. Implement repositories and revision validation before any indexer.
4. Add deterministic, sandboxed parsers for the smallest approved source set
   and create explicit provenance fixtures.
5. Add bounded backend query/index/revision APIs behind policy.
6. Build the accessible list/outline and inspector, then the optional bounded
   canvas.
7. Populate only from user-approved test projects and compare deterministic
   rebuilds.
8. Add encrypted graph revision serialization and local outbox support.
9. Only after separate approval, apply the additive Supabase object-type
   migration and enable manual graph sync.

No existing conversation, memory, or sync record is reinterpreted as graph data.
No production code or migration is changed by this ADR alone.

## Rollback

1. Disable indexing, graph mutation, import, and sync capabilities.
2. Keep existing source files untouched; the indexer is read-only.
3. Export a versioned encrypted graph snapshot and provenance manifest if the
   user requests retention.
4. Restore the last verified local schema snapshot or use the documented
   downgrade migration only after integrity and backup checks.
5. Keep tombstones and sync conflict evidence until remote cleanup is verified.
6. Fall back to the existing explicit project-file list/context preview; do not
   silently substitute MemMachine or a cloud graph.

If decryption, integrity, or revision validation fails, quarantine the graph and
rebuild only from reapproved source files. Do not accept unauthenticated rows to
salvage availability.

## Test plan

Automated tests must prove:

1. Schema migrations are transactional, repeatable, version-checked, and
   rollback-safe.
2. Foreign keys reject cross-project or missing-node edges on every connection.
3. Operation IDs make revision application idempotent under parallel retries.
4. Concurrent parent revisions create a visible conflict instead of
   last-write-wins.
5. Cycles, self-edges where disallowed, malformed kinds, unknown schemas,
   oversized payloads, and invalid provenance are rejected.
6. Traversal enforces hop, node, edge, time, memory, and cancellation limits.
7. Path traversal, case/normalization ambiguity, symlink, junction,
   reparse-point, hard-link/file-swap, hidden path, `.git`, binary, encoding,
   file-size, and run-size fixtures fail safely.
8. Reindexing unchanged inputs is deterministic and does not duplicate nodes or
   edges.
9. Database, WAL, backups, logs, audit, exports, and crash artifacts contain no
   plaintext path, label, excerpt, or secret canary.
10. Modified ciphertext, AAD, revision linkage, or tombstones are detected
    before query use.
11. Graph data cannot grant a capability, approval, or execution grant.
12. API project scope prevents cross-project reads and writes.
13. UI keyboard navigation, screen-reader names, contrast, high DPI, Reduced
    Motion, non-color status, pagination, cancellation, and bounded rendering
    pass automated and manual checks.
14. Offline operation and local recovery work with Supabase unavailable.
15. Supabase tests prove two-user RLS isolation, active-device enforcement,
    ciphertext-only storage, idempotency, conflict preservation, and deletion.
16. Dependency scans find no Neo4j, graph service, embedding, vector, or RAG
    package.

Performance tests use worst-case bounded cyclic and high-degree graphs on the
approved Windows PC and record query p50/p95, memory, cancellation latency, and
UI responsiveness.

## Activation boundaries

- No graph runtime activates until local SQLite migrations, encryption,
  recovery, and plaintext-canary tests pass.
- Indexing is local, read-only, manually initiated, and limited to registered,
  explicitly approved sources in Milestone 1.
- Graph UI is read/explore only; it exposes no general file, Git, terminal,
  connector, or tool execution.
- The server enforces traversal and result caps even if a client requests more.
- Graph content and relationships never authorize actions.
- Graph sync is off until the additive Supabase migration and its security
  evidence are separately approved.
- No plaintext graph schema is created in Supabase.
- No Neo4j or other dedicated graph service is installed or contacted.
- MemMachine data stores, if separately approved, cannot serve as this graph's
  authority or fallback.

## Official sources and version status

Sources were checked on 2026-07-29:

- [SQLite 3.53.4 release](https://sqlite.org/releaselog/3_53_4.html) — released
  2026-07-24 and the latest listed release when this ADR was written.
- [SQLite foreign-key documentation](https://sqlite.org/foreignkeys.html) —
  foreign-key enforcement must be explicitly enabled and verified per
  connection.
- [SQLite recursive CTE documentation](https://sqlite.org/lang_with.html) —
  documents bounded tree and graph traversal using recursive common table
  expressions.
- [SQLite write-ahead logging documentation](https://sqlite.org/wal.html) —
  informs checkpoint, backup, recovery, and plaintext-canary coverage.
- [Supabase Row Level Security documentation](https://supabase.com/docs/guides/database/postgres/row-level-security) —
  informative for the separately approved encrypted-envelope migration; the
  stricter JARVIS RLS rules remain normative.

The repository does not yet pin or compose a SQLite runtime. Version 3.53.4 is
the official upstream reference, not an implicit dependency upgrade. The local
implementation must record the actual runtime `sqlite_version()`, feature-probe
foreign keys and recursive CTEs, and pin the shipped runtime through the normal
dependency/release process.
