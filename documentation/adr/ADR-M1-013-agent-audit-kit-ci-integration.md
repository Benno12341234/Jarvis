# ADR-M1-013: AgentAuditKit CI Integration

- Status: Accepted
- Date: 2026-07-29
- Scope: CI security findings for agent-facing configuration and source
- Runtime activation: Deferred; CI does not yet exist
- Initial tool version: exactly `0.3.61`
- Supersedes: none

## Context

JARVIS will add agent messages, tools, Quests, adapters, and security-sensitive
configuration. AgentAuditKit is a third-party static scanner aimed at
MCP-connected agent pipelines and can emit SARIF. Its findings can complement
general linters, tests, secret scanning, dependency scanning, and manual threat
review.

The repository currently has no CI workflow and no AgentAuditKit dependency or
configuration. The tool is classified alpha by its package metadata, its rule
set changes quickly, and a scanner severity is not automatically equivalent to
a JARVIS release decision. Blocking all findings immediately would allow
unreproduced rules or false positives to stop development. Ignoring results
would provide no security value.

There is also a current upstream publication inconsistency: the upstream
repository README references GitHub Action/tag `v0.3.61`, while the official
PyPI project page checked on 2026-07-29 exposes `0.3.60` as its downloadable
release. JARVIS must not silently substitute a different version or an
unversioned branch.

## Current implementation

As of this ADR:

- There is no `.github/workflows`, Azure Pipelines, GitLab CI, or other pipeline
  configuration.
- There is no configured repository remote, so the hosted CI provider is not
  established by the local checkout.
- `backend/pyproject.toml` contains only application and development
  dependencies; AgentAuditKit is absent.
- No SARIF is generated, validated, retained, or uploaded.
- There are no scanner fixtures, baseline adjudications, suppressions, or
  blocking-rule owners.
- AgentAuditKit, Semgrep, Snyk, secret scanning, dependency scanning, and SBOM
  generation are all absent.
- GitLab MCP is absent and remains outside scope.

This ADR does not claim that a scan has run.

## Decision drivers

- Obtain deterministic, reviewable findings without granting runtime authority.
- Pin the exact scanner and rule behavior.
- Observe and adjudicate results before blocking development.
- Preserve CI failure when the scanner itself cannot produce trustworthy
  evidence.
- Use a standard artifact that can be uploaded by the selected CI provider.
- Minimize token permissions, network access, and exposure of source/SARIF.

## Options considered

### Option A: Make AgentAuditKit blocking immediately

This offers a strong-looking gate but lacks a baseline, reproduced fixtures, and
false-positive evidence.

### Option B: Add exact-version, non-blocking SARIF observation first

Pin version `0.3.61`, produce SARIF offline, preserve scanner errors, triage
findings, and promote only proven rules to blocking status.

### Option C: Run an unpinned latest version

This tracks new rules quickly but makes findings and build outcomes
non-reproducible.

### Option D: Do not integrate AgentAuditKit

This avoids a young dependency but leaves an intended agent-specific scanner
boundary untested.

## Decision

JARVIS adopts **Option B**.

The first AgentAuditKit integration uses exactly version `0.3.61`. It runs only
in CI or an explicit local security command, not in the JARVIS application. It
generates SARIF 2.1.0 and starts in observation mode: findings are reported and
triaged but do not fail the build.

No other version may be substituted. If `0.3.61` cannot be verified and fetched
from approved upstream artifacts, the job remains unactivated and reports a
setup blocker. It must not fall back to `0.3.60`, `latest`, `main`, or an
unreviewed fork.

AgentAuditKit supplements rather than replaces:

- the JARVIS Policy Gateway and threat model;
- Ruff, mypy, pytest, and .NET builds/tests;
- secret and dependency scanning;
- SBOM/provenance verification; and
- human review of each protected capability.

Scanner output never modifies runtime policy automatically.

## Reproducible execution

The preferred provider-neutral invocation is equivalent to:

```text
agent-audit-kit scan .
  --format sarif
  --fail-on none
  --strict-loading
  --output <ephemeral-artifact-directory>/agent-audit-kit.sarif
```

The actual command may use the exact upstream `v0.3.61` GitHub Action or the
exact PyPI package only after the artifact gates below pass.

- A PyPI installation uses `agent-audit-kit==0.3.61` in a dedicated CI lock with
  `--require-hashes`.
- A GitHub Action reference resolves tag `v0.3.61` to a verified full-length
  commit SHA and pins the SHA; a comment records the semantic version.
- Container use additionally pins the image digest, not only a tag.
- The resolved source commit, wheel/sdist or image hash, rule-bundle hash,
  license, SBOM, and provenance evidence are recorded in the dependency update.
- Rule/database updates are disabled during the job. Upgrades occur only through
  a reviewed dependency change.

## Observation-mode semantics

Observation mode distinguishes findings from scanner failure:

- Valid SARIF with any number or severity of findings does not fail the build.
- Missing output, invalid SARIF, unsupported schema, an unloaded required
  scanner module, process crash, timeout, or tool exit indicating configuration
  error fails the security job because no trustworthy evidence was produced.
- SARIF upload failure is visible and fails the upload job, but does not erase
  the locally retained artifact.
- Suppressions require a rule ID, affected scope, rationale, owner, approval
  date, expiry no later than 90 days, and a regression fixture.
- Auto-fix is disabled.

The default scan is offline after approved dependencies are fetched. Options
that probe live secrets, fetch remote cards/advisories, invoke a local/remote
LLM, scan user-global configuration, run a proxy, or update the rule database
are disabled.

## CI isolation and permissions

- The scanner receives a read-only checkout and writes only to an ephemeral
  artifact directory.
- It receives no production secret, cloud token, Supabase key, provider key,
  signing key, package-publish token, or deployment credential.
- CI uses deterministic adapters and performs no paid/provider calls.
- For GitHub, scanning and SARIF upload are separate jobs. The scan job has
  `contents: read` only. The upload job alone receives the minimum
  `security-events: write` permission and uses the official upload action pinned
  to a full commit SHA.
- Fork pull requests that cannot receive upload permission still produce a
  restricted artifact and an explicit upload-skipped result.
- SARIF artifacts are access-controlled, retained for 30 days, and are not
  committed because they may contain paths or code snippets.
- CI logs contain counts, rule IDs, and artifact locations, not secrets or full
  vulnerable content.

The chosen CI provider may implement equivalent separation. This ADR does not
select or install a GitLab MCP integration.

## Exact activation boundaries

### Boundary 0: Documentation only

This ADR is active, but no scanner dependency or workflow is added until a CI
provider and repository remote are approved.

### Boundary 1: Non-blocking observation

The observation job may activate only when all conditions are true:

1. Upstream `v0.3.61` exists as an immutable, fetchable tag/artifact and its
   source commit can be verified.
2. The selected wheel/sdist, action, or container has recorded cryptographic
   hashes and provenance. For PyPI, `0.3.61` must actually be published; the
   current `0.3.60` artifact is not a substitute.
3. License and supply-chain review is approved and no unresolved critical or
   high finding exists in the scanner artifact/dependency set.
4. The CI provider, token permissions, artifact access, and 30-day retention are
   configured.
5. The job runs without production secrets and without network after dependency
   acquisition.
6. Three scans of the same commit in fresh runners produce byte-valid SARIF and
   the same normalized finding-set SHA-256.
7. The SARIF validates against the supported SARIF 2.1.0 subset and is below
   10 MiB when GitHub Code Scanning is the upload target.
8. At least one checked-in positive and one negative fixture prove the scanner
   runs and that fixture paths appear correctly.

If any condition fails, no different scanner version is installed.

### Boundary 2: Selected critical rules become blocking

Only individually approved critical rule IDs may block after:

- at least 14 calendar days and 30 successful observation runs;
- every candidate rule reproduces on a checked-in positive fixture and does not
  trigger on its paired negative fixture;
- every existing critical result is manually classified as true positive, false
  positive, accepted risk, or fixed;
- each blocking rule has an owner, remediation text, and documented emergency
  suppression path;
- the manually adjudicated false-positive rate across critical/high matches is
  at most 2%; if fewer than 50 matches exist, all matches are reviewed;
- a deliberate critical fixture fails a test branch and removal of the fixture
  returns it to passing; and
- scanner/configuration errors continue to fail independently of findings.

Blocking is an explicit allowlist of proven rule IDs, not a blanket trust in the
tool's `critical` label.

### Boundary 3: Selected high rules become blocking

Individually approved high rule IDs may block only after an additional 14 days
and 30 successful runs following Boundary 2, with the same fixture and ownership
requirements, no unresolved critical baseline finding, and a high-rule
false-positive rate at or below 2%.

An upgrade from `0.3.61` resets the observation clock and fixture review for
changed or new rules. Version promotion requires its own reviewed change; this
ADR never authorizes automatic upgrades.

## Rejected alternatives

- **Unpinned `latest` or moving action tags:** rejected because build decisions
  must be reproducible.
- **Substituting upstream `0.3.60`:** rejected because the selected version is
  explicitly `0.3.61`.
- **Blocking by severity on day one:** rejected until each rule has local
  evidence and reviewed severity.
- **Ignoring scanner exit/configuration errors:** rejected because a green build
  without a scan is misleading.
- **AgentAuditKit auto-fix:** rejected because a scanner may propose but may not
  mutate security-sensitive source automatically.
- **Live secret verification, proxy, LLM scan, or remote update in CI:** rejected
  because they add credentials, nondeterminism, or network exposure.
- **Runtime scanner or policy authority:** rejected because static findings are
  not authorization decisions.
- **GitLab MCP:** explicitly rejected and not added by this integration.

## Security impact

The scanner may improve detection of unsafe agent/MCP configuration, secrets,
transport issues, tool poisoning, and tainted flows. It also introduces a
third-party executable with read access to the repository and a rapidly changing
rule set.

Supply-chain controls are exact version/hash/commit pins, provenance/SBOM review,
offline execution, no secrets, read-only checkout, separate least-privilege
upload, no auto-fix, and deterministic evidence. SARIF itself is sensitive and
is access-controlled and time-bounded.

AgentAuditKit findings are normalized into the future unified security-findings
model, but cannot create grants, change policy, install MCP servers, or enable a
provider.

## Migration plan

1. Establish the approved CI provider and deterministic build/test baseline.
2. Verify and pin the exact `0.3.61` upstream artifacts.
3. Add positive/negative scanner smoke fixtures and strict configuration.
4. Run the isolated scanner and validate/store SARIF.
5. Add provider-specific SARIF upload in a separate least-privilege job.
6. Triage the initial baseline without blocking.
7. Promote individual rules only through Boundaries 2 and 3.
8. Normalize results with other scanners when the common findings model exists.

No production application dependency is added.

## Rollback plan

- Immediately return all finding rules to observation mode while retaining scan
  and SARIF generation.
- If the scanner is compromised or cannot produce valid evidence, disable its
  execution, revoke CI caches/tokens, quarantine artifacts, and keep the failure
  visible rather than reporting a pass.
- Remove the exact dependency/action pin and configuration in a reviewed revert.
- Preserve prior SARIF, adjudications, fixtures, and audit decisions for their
  retention period.
- Continue all independent builds, tests, and security scanners.

Rollback never removes a valid JARVIS security fix merely because the scanner
that found it was removed.

## Test plan

- Exact-version assertion for CLI/action metadata and resolved commit/digest.
- Hash/provenance verification and refusal of `0.3.60`, `latest`, or `main`.
- Positive and negative fixture tests per candidate blocking rule.
- Three-run deterministic finding-digest test on clean runners.
- SARIF 2.1.0 schema, paths, fingerprints, rule IDs, severity, and size tests.
- Zero-finding, low/high/critical-finding, malformed-config, missing-module,
  timeout, crash, and invalid-SARIF exit-path tests.
- Tests proving findings are non-blocking in Boundary 1 and scanner errors are
  blocking.
- CI permission tests proving the scan job lacks `security-events: write` and
  all production secrets.
- Network-denial tests proving the selected default scan completes offline.
- Secret/audio/transcript canaries proving SARIF and logs do not contain
  prohibited content.
- Suppression owner, rationale, scope, expiry, and fixture validation.
- Promotion and emergency rollback drills for blocking rule allowlists.

## Consequences

### Positive

- Agent-specific security findings become visible in a standard format.
- Reproducibility and local fixtures constrain trust in a young scanner.
- Blocking policy can mature rule by rule without hiding scan failures.

### Costs and limitations

- Activation waits for a consistent, verifiable `0.3.61` release and a CI
  foundation.
- Findings require ongoing human triage and fixture maintenance.
- Non-blocking observation initially permits known findings to coexist with a
  green build; they remain visible and owned.
- AgentAuditKit does not cover all JARVIS code, dependencies, runtime behavior,
  or threat-model requirements.

## Official sources and version baseline

Sources were checked on 2026-07-29.

- [AgentAuditKit upstream repository](https://github.com/sattyamjjain/agent-audit-kit)
  documents offline deterministic scanning, SARIF output, strict-loading, exit
  behavior, and currently references GitHub Action/tag `v0.3.61`.
- [AgentAuditKit on PyPI](https://pypi.org/project/agent-audit-kit/) classified
  the package as alpha and exposed `0.3.60`, uploaded 2026-07-27, as the current
  downloadable artifact during the check. This discrepancy is why Boundary 1
  forbids substitution and requires fresh provenance verification.
- [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
  documents third-party SARIF upload, permissions, categories, and the official
  upload action.
- [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
  specifies GitHub's supported subset of SARIF 2.1.0.
- [GitHub secure use for Actions](https://docs.github.com/en/actions/reference/security/secure-use)
  states that full-length commit SHA pinning is the immutable way to reference
  an action.
- [SARIF 2.1.0 OASIS standard](https://www.oasis-open.org/standard/sarif-v2-1-0/)
  defines the interchange format.

`0.3.61` is the only version authorized for the first observation cycle, but it
is not active until the official artifact, tag, commit, hashes, and provenance
are mutually consistent.
