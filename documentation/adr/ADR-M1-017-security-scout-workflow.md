# ADR-M1-017: Security Scout Workflow

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 security-intelligence intake and proposal workflow
- Supersedes: none
- Related: `ADR-M1-014-agent-governance-toolkit-adoption.md`

## Context

JARVIS needs a repeatable way to discover relevant agent-security incidents,
vulnerabilities, and defensive test ideas. Security information is highly
mutable and often duplicated across community lists, news reports, vendor
advisories, CVE records, NVD enrichment, and CISA prioritization.

External security content is also hostile input. Advisory text, repository
README files, linked pages, samples, and proof-of-concept material can contain
prompt injection, malicious markup, oversized payloads, false attribution, or
instructions intended for an agent. A scout that browses freely or applies
changes automatically would create exactly the execution path it is meant to
defend.

The desired outcome is evidence-backed proposals: reports, safe regression
fixtures, and proposed diffs that a human can review. Security intelligence must
never silently alter production policy, source, dependencies, CI gates, or
infrastructure.

## Current state

- There is no Security Scout service, state store, source registry, fetcher,
  fingerprint, deduplication, verification, applicability, or proposal model.
- There is no CI pipeline or scheduled automation.
- Semgrep, Snyk, secret scanning workflows, SARIF ingestion, AgentAuditKit, and
  a unified security-findings store are absent.
- Current backend logging is structured and redacting, but it is not a durable
  findings database.
- `awesome-ai-agent-attacks` is not a dependency and has not been approved as
  authoritative evidence.
- Existing Supabase object types do not include security findings, source
  snapshots, or proposals.
- GitLab MCP is absent and must remain absent.

## Options considered

### Option A: Autonomous web-browsing scout that patches JARVIS

This maximizes coverage and speed but exposes general network access, follows
untrusted instructions, makes verification non-deterministic, and turns
external content into a production mutation path.

### Option B: Curated registry, deterministic intake, verification, proposals

This gives reproducible evidence while keeping source additions and production
changes under human control.

### Option C: Treat `awesome-ai-agent-attacks` as the findings database

The list is useful discovery material but is community-curated, mutable, and
frequently cites secondary reporting. It cannot establish applicability or
fixed versions by itself.

### Option D: Keep security research entirely manual

This has the smallest runtime surface but makes source revision tracking,
deduplication, dependency applicability, and regression-fixture follow-through
inconsistent.

## Decision

Option B is selected. Security Scout is a manually invoked, read-only intake
pipeline over a code-reviewed source registry. It fingerprints every fetched
snapshot, deduplicates normalized records, verifies claims against primary
sources, evaluates JARVIS applicability, and emits proposals only.

### Curated source registry

Every source has a stable `source_id` and reviewed configuration containing:

- source class and trust purpose;
- exact HTTPS origin and permitted path prefix;
- immutable revision rule or update channel;
- allowed media types and encodings;
- parser ID and version;
- maximum compressed and decoded sizes;
- timeout, concurrency, rate, and retry limits;
- redirect and authentication policy;
- whether the source is discovery, primary evidence, enrichment, taxonomy, or
  exploitation-priority evidence.

The initial eligible classes are:

1. the official CVE List V5 records and release deltas;
2. NVD CVE API 2.0 for normalized enrichment;
3. the CISA Known Exploited Vulnerabilities catalog for authoritative
   known-exploitation prioritization;
4. official vendor/maintainer security advisories, release notes, and affected
   repository advisories on separately allowlisted origins;
5. official OWASP agent-security guidance and taxonomies;
6. the exact `webpro255/awesome-ai-agent-attacks` repository revision as a
   discovery-only lead source.

A link found inside a source is not automatically approved. If verification
needs a new vendor or research origin, a reviewer adds the exact origin and
purpose to the registry before it is fetched. The scout does not perform general
web search, arbitrary crawling, JavaScript execution, browser automation, or
link-shortener expansion.

### Snapshot evidence

Every fetch produces an immutable local `SourceSnapshot` with at least:

- source ID and source class;
- canonical request URI;
- upstream immutable revision, release ID, ETag, or last-modified evidence when
  available;
- UTC retrieval time and HTTP status;
- media type, encoding, compressed size, and decoded size;
- SHA-256 of the exact received bytes;
- parser ID, parser version, and parse status;
- previous snapshot digest and change classification.

Raw snapshots are never inserted into a model prompt, executed, imported as
code, rendered as raw HTML, or trusted as Markdown instructions. Parsing runs in
a bounded, networkless process and emits only strict typed records. Snapshot
retention is local; raw upstream data is not synchronized to Supabase.

### Unified finding contract

Verified and proposed findings use a local, provider-neutral
`SecurityFinding` contract with at least:

- stable finding UUID;
- fingerprint algorithm version and SHA-256 fingerprint;
- canonical advisory key and explicit alias keys such as CVE, GHSA, or vendor
  advisory IDs;
- source snapshot IDs and primary-evidence URI/revision/digest;
- verification state and reviewer evidence;
- title, finding kind, weakness/taxonomy IDs, and sanitized summary;
- affected component identity, package ecosystem, affected version expression,
  and fixed version when verified;
- installed-version/SBOM evidence and applicability state;
- original severity system/value/source and normalized JARVIS severity;
- exploitation state and its evidence source;
- published, modified, first-seen, and last-checked timestamps;
- status, proposed remediation, safe fixture references, and proposal IDs;
- conflict, suppression, expiration, and review history.

Allowed verification states are `unverified`, `primary_verified`,
`conflicting`, `retracted`, and `rejected`. Allowed applicability states are
`applicable`, `not_applicable`, `possibly_applicable`, `pattern_relevant`, and
`unknown`. Unknown or conflicting data is never converted to applicable by a
language model.

### Fingerprinting and deduplication

Fingerprinting is deterministic and versioned:

1. Prefer a normalized namespaced advisory key such as `cve:CVE-YYYY-NNNN`,
   `ghsa:GHSA-...`, or `vendor:<vendor>:<advisory-id>`.
2. Record every independently verified identifier as an alias; aliases are
   merged only by an explicit deterministic rule or human review.
3. When no stable advisory ID exists, compute the v1 SHA-256 fingerprint over
   canonical UTF-8 JSON containing source-owner namespace, affected product
   identity, canonical primary-evidence URI, affected-version expression, and
   original publication date.
4. Separately hash the normalized evidence content. Changed content updates the
   same finding as a new evidence revision instead of creating a duplicate.
5. Title similarity, model similarity, or shared keywords may mark
   `possible_duplicate` but never merge records automatically.
6. Conflicting sources remain independently attributable and set the finding to
   `conflicting`; later data cannot silently overwrite earlier evidence.

Canonicalization rules, Unicode normalization, URI normalization, field order,
null handling, and algorithm version are fixture-tested and stored with the
fingerprint.

### Primary-source verification

A lead cannot become `primary_verified` until the technical claim and affected
version are supported by at least one of:

- the affected vendor or maintainer's official advisory or security release;
- the affected repository maintainer's immutable security advisory;
- the official CVE List V5 CNA record plus its cited original advisory or
  maintainer evidence;
- the original named research report for a non-CVE incident, cross-checked
  against the affected vendor's response when one exists.

NVD supplies enrichment and CISA KEV supplies authoritative exploitation
priority, but neither replaces vendor/maintainer evidence for exact JARVIS
version applicability. Community lists and news reports are discovery leads
only. Retractions, disputed records, unsupported products, modified ranges, and
conflicting vendor statements remain visible.

Critical or High proposals require a human to inspect the primary evidence and
the exact installed-version/SBOM match. Architectural incidents that do not
match a dependency may be marked `pattern_relevant`; they must not be described
as a JARVIS vulnerability.

### Applicability

Applicability is evaluated against reproducible local evidence:

- dependency manifests and lockfiles;
- shipped artifact and container digests;
- SBOM package URLs and versions;
- enabled feature/configuration state;
- platform and exposure prerequisites;
- source paths and code evidence for architecture-pattern findings.

Ambiguous version syntax, missing lock data, absent SBOM, or unknown feature
state yields `possibly_applicable` or `unknown`, never a definitive match.
Applicability evaluation is deterministic where possible and records the rule
and evidence used.

### Proposal-only output

A successful run may create only:

- a human-readable evidence report;
- normalized local finding records and review state;
- a minimized, inert regression-fixture proposal;
- a test-plan proposal;
- a proposed dependency, policy, configuration, documentation, or source diff;
- a proposal manifest binding every artifact to finding fingerprint, evidence
  digests, target files, and generated time.

It may not apply the diff, edit production policy, update dependencies, change a
lockfile, enable a scanner gate, run exploit code, modify a database migration,
create a commit/branch/issue/pull request, send a message, or deploy anything.
Each later mutation requires a separate explicit user approval and the normal
JARVIS policy path.

Model-generated summaries may be attached as untrusted annotations. They cannot
verify a source, determine applicability, change severity, merge records, or
produce executable fixture content without deterministic validation and human
review.

### Local storage and cloud boundary

Source snapshots, findings, aliases, review records, and proposals are local
Milestone 1 data. Public advisory text is not automatically harmless: local
records may reveal the user's exact installed versions, projects, and security
posture.

Nothing in this ADR expands the current Supabase object-type allowlist. Future
finding sync requires a separate decision and additive migration and may use
only encrypted envelopes. Raw snapshots, exact local inventory, proposed diffs,
and review annotations must not be stored as Supabase plaintext.

## Rejected alternatives

- **Free-form browsing or recursive link following:** rejected because it
  creates SSRF, prompt-injection, and source-expansion risk.
- **Community list as authoritative truth:** rejected because discovery curation
  is not primary-source verification.
- **News count as deduplication or confidence:** rejected because syndication
  duplicates the same unverified claim.
- **Fuzzy or model-only merging:** rejected because distinct vulnerabilities can
  look similar and evidence revisions must remain attributable.
- **Automatic policy/dependency/code changes:** rejected because external
  content must not gain a production mutation path.
- **Downloading or executing proof-of-concept exploits:** rejected; safe,
  minimized fixtures are designed locally after review.
- **Background scheduling in Milestone 1:** rejected because autonomous
  workflows and scheduled automations are out of scope.
- **GitLab MCP or another MCP source connector:** rejected; the scout uses no MCP
  integration.

## Security impact

### Positive

- Produces reproducible source and content evidence for every finding.
- Separates discovery, verification, applicability, and remediation decisions.
- Prevents external security content from directly changing JARVIS.
- Reduces duplicate alerts while preserving conflicts and revision history.
- Makes false-positive and not-applicable decisions auditable.

### Risks and mitigations

- **Prompt injection and malicious markup:** treat all bytes as data, use
  networkless strict parsers, sanitize display, and never send raw content to an
  executor or authorization prompt.
- **SSRF, redirect, or DNS rebinding:** exact allowlisted origins and paths,
  resolved-address policy, cross-origin redirect denial, revalidation on every
  connection, and no user-supplied URL.
- **Parser exploitation or decompression bomb:** media allowlist, compressed and
  decoded size caps, recursion limits, time/memory limits, patched parsers, and
  isolated parsing.
- **Source compromise or mutable history:** immutable revision where available,
  exact byte hash, prior-snapshot linkage, source conflicts, and manual review
  for high severity.
- **False version applicability:** exact lock/SBOM/config evidence and an
  explicit unknown state.
- **Deduplication collision or over-merge:** domain-separated SHA-256,
  namespaced keys, algorithm versioning, explicit aliases, and no fuzzy
  auto-merge.
- **Sensitive posture leakage:** local-only storage, encrypted sensitive fields,
  redacted logs, no plaintext Supabase records, and bounded report export.
- **Malicious fixture content:** proposals use inert minimized data; executable
  reproduction requires separate approval and isolation.
- **Stale intelligence:** record modified/last-checked times and expire or
  reverify findings before remediation approval.

## Migration

1. Define the source registry schema and review process with all network
   capabilities disabled.
2. Add local append-only snapshot, finding, alias, review, and proposal
   repositories after the local SQLite/encryption foundation is approved.
3. Implement the bounded fetcher and networkless parsers for one official
   fixture source at a time.
4. Implement fingerprint v1 and deduplication fixtures before ingesting multiple
   feeds.
5. Add primary verification and exact local inventory applicability.
6. Add safe report, fixture, test-plan, and diff proposal renderers.
7. Add a read-only review UI showing primary evidence, conflicts, applicability,
   and proposal scope.
8. Run a synthetic/offline corpus, then a manually approved live read-only run.
9. Add sources only through reviewed registry changes with recorded snapshots
   and parser fixtures.

No scanner is made blocking, no production file is changed, and no cloud
storage migration is authorized by this ADR.

## Rollback

1. Disable Security Scout fetch and proposal capabilities.
2. Revoke any source API rate-limit token and clear it from memory.
3. Cancel active fetch/parse work and delete unverified temporary bytes.
4. Preserve verified finding, source digest, review, and proposal manifests for
   audit unless the user requests secure deletion.
5. Remove generated unapproved proposal artifacts; there are no production
   changes to revert.
6. Restore the previous source registry and parser version only after its
   fixtures still validate current stored snapshots.

Rollback never converts an unverified record to verified and never suppresses a
known applicable finding without an explicit reviewed reason.

## Test plan

Automated tests must prove:

1. Only registered HTTPS origins and path prefixes can be requested.
2. Loopback, private, link-local, multicast, alternate-IP notation, user-info,
   DNS rebinding, cross-origin redirect, redirect loop, and scheme-confusion
   fixtures fail closed.
3. Media type, encoding, compressed size, decoded size, nesting, record count,
   timeout, concurrency, rate, and retry limits are enforced.
4. HTML/script, Markdown instruction, Unicode control, archive traversal,
   malformed JSON, duplicate-key JSON, and decompression-bomb inputs remain
   inert.
5. Exact snapshot bytes always produce the same SHA-256 and parser result.
6. CVE JSON 5.0 and 5.1 fixtures select the schema from each record's declared
   data version and preserve CNA and program containers.
7. Namespaced IDs and fingerprint v1 are stable across field order, safe URI
   normalization, and repeat ingestion.
8. Evidence-content changes create a revision of the same finding; distinct
   advisories do not fuzzy-merge.
9. Explicit aliases deduplicate CVE, GHSA, and vendor records while preserving
   each source.
10. Community or news-only leads cannot become `primary_verified`.
11. Retraction, dispute, conflicting range, and changed fixed-version fixtures
    remain visible and invalidate stale proposals.
12. Applicability matches exact manifests/locks/SBOM/configuration and returns
    unknown for insufficient evidence.
13. External content cannot alter severity, policy, capability, approval, or
    execution state.
14. Generated artifacts are proposals and no code, policy, dependency,
    lockfile, migration, CI, Git, issue tracker, message, or deployment is
    mutated.
15. Database, logs, audit, reports, and crash artifacts contain no tokens,
    private inventory canaries, or raw prohibited content.
16. Offline replay from stored snapshots is deterministic and performs no
    network access.
17. Lockdown cancels fetches and denies new network or proposal work.
18. Dependency and configuration scans find no GitLab MCP or other MCP source
    connector.

Manual review must additionally inspect one verified applicable finding, one
not-applicable finding, one conflicting finding, one revised advisory, one
discovery-only lead, and one rejected malicious source.

## Activation boundaries

- Milestone 1 runs Security Scout only after a visible, explicit manual request.
- Live fetching is off by default and limited to reviewed registry entries.
- Fetching is read-only `GET`/`HEAD`; no cookies, form submission, code
  execution, arbitrary search, or authenticated mutation is permitted.
- Source additions, path expansions, parser changes, fingerprint-version
  changes, and new output types require review and fixtures before use.
- A source lead produces no proposal until primary evidence and applicability
  checks reach the required state.
- Critical and High proposals require human inspection of primary evidence and
  exact local-version evidence.
- Proposals never self-apply and never become blocking release policy.
- Background schedules, autonomous remediation, proof-of-concept execution,
  general browser access, MCP connectors, and GitLab MCP remain prohibited.
- Security Scout data remains local; Supabase sync is disabled absent a separate
  encrypted-envelope decision and migration.

## Official sources and version status

Sources were checked on 2026-07-29:

- [Official CVE List V5 repository](https://github.com/CVEProject/cvelistV5) —
  the supported CVE record download source; records declare CVE JSON 5.0 or 5.1
  in `dataVersion` and require processing the CNA and applicable program
  containers.
- [NVD CVE API 2.0 documentation](https://nvd.nist.gov/developers/vulnerabilities) —
  live enrichment API at
  `https://services.nvd.nist.gov/rest/json/cves/2.0`.
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) —
  authoritative live catalog for vulnerabilities known to be exploited in the
  wild, with JSON and schema downloads.
- [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) —
  living official guidance for agent input, tools, memory, monitoring, bounded
  resources, and adversarial testing.
- [`awesome-ai-agent-attacks` repository](https://github.com/webpro255/awesome-ai-agent-attacks) —
  unversioned community-curated discovery source, reported as last updated
  2026-07-13 when reviewed; it is not primary evidence.

The CVE List, NVD, CISA KEV, OWASP page, and community list are live sources, not
fixed library releases. Every Security Scout run must record immutable release,
commit, record version, ETag/last-modified value, and exact byte digest where the
source provides them. A source that cannot be pinned or fingerprinted remains
discovery-only or is rejected.
