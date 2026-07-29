create table memory_items (
  memory_id text not null,
  version integer not null check (version > 0),
  schema_version text not null check (schema_version = '1.0'),
  owner_id text not null,
  memory_type text not null check (
    memory_type in (
      'short_term_context', 'quest_working', 'user_preference', 'project',
      'skill_capability', 'episodic', 'durable_fact', 'obsidian_reference',
      'security_audit', 'untrusted_import'
    )
  ),
  source_type text not null check (
    source_type in (
      'user', 'quest', 'project', 'document', 'obsidian', 'system',
      'provider', 'import'
    )
  ),
  created_at text not null,
  updated_at text not null,
  last_verified_at text not null,
  confidence_score integer not null check (confidence_score between 0 and 10),
  sensitivity text not null check (
    sensitivity in ('public', 'internal', 'personal', 'confidential', 'restricted')
  ),
  trust_level text not null check (
    trust_level in ('untrusted', 'user_asserted', 'derived', 'verified')
  ),
  retention_policy_id text not null,
  retention_mode text not null check (
    retention_mode in ('session', 'until_expiration', 'until_manual_deletion')
  ),
  minimum_retention_until text,
  expiration_mode text not null check (
    expiration_mode in ('session_end', 'at_time', 'never')
  ),
  expires_at text,
  related_project_id text,
  related_quest_id text,
  access_scope_kind text not null check (
    access_scope_kind in ('owner', 'workspace', 'project', 'quest', 'session')
  ),
  workspace_id text,
  access_project_id text,
  access_quest_id text,
  session_id text,
  authority text not null check (authority = 'context_only'),
  deletion_state text not null check (
    deletion_state in ('active', 'superseded', 'expired', 'deleted')
  ),
  deleted_at text,
  superseded_by text,
  content_sha256 blob not null check (length(content_sha256) = 32),
  encrypted_content blob not null check (length(encrypted_content) >= 16),
  content_nonce blob not null check (length(content_nonce) = 12),
  content_key_version integer not null check (content_key_version > 0),
  content_aad_sha256 blob not null check (length(content_aad_sha256) = 32),
  encrypted_provenance blob not null check (length(encrypted_provenance) >= 16),
  provenance_nonce blob not null check (length(provenance_nonce) = 12),
  provenance_key_version integer not null check (provenance_key_version > 0),
  provenance_aad_sha256 blob not null check (length(provenance_aad_sha256) = 32),
  primary key (memory_id, version),
  check (
    (access_scope_kind = 'owner'
      and workspace_id is null and access_project_id is null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'workspace'
      and workspace_id is not null and access_project_id is null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'project'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'quest'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is not null and session_id is null)
    or
    (access_scope_kind = 'session'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is not null and session_id is not null)
  ),
  check (related_project_id is access_project_id),
  check (related_quest_id is access_quest_id),
  check (
    (retention_mode = 'session' and expiration_mode = 'session_end'
      and expires_at is null and minimum_retention_until is null)
    or
    (retention_mode = 'until_expiration' and expiration_mode = 'at_time'
      and expires_at is not null)
    or
    (retention_mode = 'until_manual_deletion' and expiration_mode = 'never'
      and expires_at is null)
  ),
  check (
    (deletion_state = 'active' and deleted_at is null and superseded_by is null)
    or
    (deletion_state = 'superseded'
      and deleted_at is not null and superseded_by is not null)
    or
    (deletion_state in ('expired', 'deleted')
      and deleted_at is not null and superseded_by is null)
  )
) strict;

create index memory_items_scope_type_idx
  on memory_items (
    owner_id,
    access_scope_kind,
    workspace_id,
    access_project_id,
    access_quest_id,
    session_id,
    memory_type,
    deletion_state
  );
create index memory_items_project_idx
  on memory_items (related_project_id, deletion_state);

create trigger memory_items_reject_update
before update on memory_items
begin
  select raise(abort, 'durable memory versions are append-only');
end;

create trigger memory_items_reject_delete
before delete on memory_items
begin
  select raise(abort, 'durable memory versions are append-only');
end;

create table memory_candidates (
  candidate_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  owner_id text not null,
  memory_type text not null check (
    memory_type in (
      'short_term_context', 'quest_working', 'user_preference', 'project',
      'skill_capability', 'episodic', 'durable_fact', 'obsidian_reference',
      'security_audit', 'untrusted_import'
    )
  ),
  source_type text not null check (
    source_type in (
      'user', 'quest', 'project', 'document', 'obsidian', 'system',
      'provider', 'import'
    )
  ),
  proposed_at text not null,
  confidence_score integer not null check (confidence_score between 0 and 10),
  sensitivity text not null check (
    sensitivity in ('public', 'internal', 'personal', 'confidential', 'restricted')
  ),
  trust_level text not null check (
    trust_level in ('untrusted', 'user_asserted', 'derived', 'verified')
  ),
  retention_mode text not null check (
    retention_mode in ('session', 'until_expiration', 'until_manual_deletion')
  ),
  expiration_mode text not null check (
    expiration_mode in ('session_end', 'at_time', 'never')
  ),
  expires_at text,
  related_project_id text,
  related_quest_id text,
  access_scope_kind text not null check (
    access_scope_kind in ('owner', 'workspace', 'project', 'quest', 'session')
  ),
  workspace_id text,
  access_project_id text,
  access_quest_id text,
  session_id text,
  authority text not null check (authority = 'context_only'),
  content_sha256 blob not null check (length(content_sha256) = 32),
  encrypted_candidate blob not null check (length(encrypted_candidate) >= 16),
  candidate_nonce blob not null check (length(candidate_nonce) = 12),
  candidate_key_version integer not null check (candidate_key_version > 0),
  candidate_aad_sha256 blob not null check (length(candidate_aad_sha256) = 32),
  candidate_state text not null check (
    candidate_state in ('staged', 'consumed', 'discarded')
  ),
  approval_id text,
  promoted_memory_id text,
  promoted_memory_version integer,
  check (
    (source_type <> 'import' and memory_type <> 'untrusted_import')
    or trust_level = 'untrusted'
  ),
  check (
    (candidate_state = 'consumed'
      and approval_id is not null
      and promoted_memory_id is not null
      and promoted_memory_version is not null)
    or
    (candidate_state in ('staged', 'discarded')
      and approval_id is null
      and promoted_memory_id is null
      and promoted_memory_version is null)
  ),
  check (
    (access_scope_kind = 'owner'
      and workspace_id is null and access_project_id is null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'workspace'
      and workspace_id is not null and access_project_id is null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'project'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is null and session_id is null)
    or
    (access_scope_kind = 'quest'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is not null and session_id is null)
    or
    (access_scope_kind = 'session'
      and workspace_id is not null and access_project_id is not null
      and access_quest_id is not null and session_id is not null)
  ),
  check (related_project_id is access_project_id),
  check (related_quest_id is access_quest_id),
  foreign key (promoted_memory_id, promoted_memory_version)
    references memory_items(memory_id, version)
) strict;

create index memory_candidates_review_idx
  on memory_candidates (
    owner_id,
    access_scope_kind,
    candidate_state,
    proposed_at
  );

create table memory_access_events (
  access_id text primary key,
  memory_id text not null,
  memory_version integer not null,
  owner_id text not null,
  access_scope_kind text not null check (
    access_scope_kind in ('owner', 'workspace', 'project', 'quest', 'session')
  ),
  workspace_id text,
  project_id text,
  quest_id text,
  session_id text,
  actor_id text not null,
  accessed_at text not null,
  purpose_code text not null,
  correlation_id text not null,
  check (
    (access_scope_kind = 'owner'
      and workspace_id is null and project_id is null
      and quest_id is null and session_id is null)
    or
    (access_scope_kind = 'workspace'
      and workspace_id is not null and project_id is null
      and quest_id is null and session_id is null)
    or
    (access_scope_kind = 'project'
      and workspace_id is not null and project_id is not null
      and quest_id is null and session_id is null)
    or
    (access_scope_kind = 'quest'
      and workspace_id is not null and project_id is not null
      and quest_id is not null and session_id is null)
    or
    (access_scope_kind = 'session'
      and workspace_id is not null and project_id is not null
      and quest_id is not null and session_id is not null)
  ),
  foreign key (memory_id, memory_version)
    references memory_items(memory_id, version)
) strict;

create index memory_access_events_memory_time_idx
  on memory_access_events (memory_id, memory_version, accessed_at);

create trigger memory_access_events_reject_update
before update on memory_access_events
begin
  select raise(abort, 'memory access events are append-only');
end;

create trigger memory_access_events_reject_delete
before delete on memory_access_events
begin
  select raise(abort, 'memory access events are append-only');
end;

create table graph_projects (
  project_id text primary key,
  lifecycle_state text not null check (
    lifecycle_state in ('active', 'stale', 'quarantined', 'deleted')
  ),
  current_revision integer not null default 0 check (current_revision >= 0),
  encrypted_metadata blob not null check (length(encrypted_metadata) >= 16),
  metadata_nonce blob not null check (length(metadata_nonce) = 12),
  metadata_key_version integer not null check (metadata_key_version > 0),
  metadata_aad_sha256 blob not null check (length(metadata_aad_sha256) = 32),
  created_at text not null,
  updated_at text not null
) strict;

create table graph_nodes (
  node_id text primary key,
  project_id text not null references graph_projects(project_id),
  schema_version integer not null check (schema_version = 1),
  revision integer not null check (revision > 0),
  node_type text not null check (
    node_type in (
      'project', 'repository', 'branch', 'worktree', 'directory', 'file',
      'symbol', 'module', 'service', 'agent', 'tool', 'mcp_server',
      'connector', 'skill', 'quest', 'decision', 'documentation', 'memory',
      'task', 'security_finding', 'vulnerability', 'dependency', 'device',
      'model_provider', 'permission', 'approval', 'audit_event'
    )
  ),
  source_type text not null check (
    source_type in (
      'registered_project', 'selected_file', 'local_document', 'user_entry',
      'security_scanner', 'imported_revision'
    )
  ),
  logical_key_blind_index blob not null check (
    length(logical_key_blind_index) = 32
  ),
  fact_mode text not null check (fact_mode in ('observed', 'inferred')),
  review_state text not null check (
    review_state in ('unreviewed', 'confirmed', 'rejected', 'conflicting')
  ),
  freshness_state text not null check (
    freshness_state in ('current', 'stale', 'tombstoned')
  ),
  trust_class text not null check (
    trust_class in ('trusted_local', 'primary_verified', 'reviewed', 'untrusted')
  ),
  sensitivity text not null check (
    sensitivity in ('public', 'internal', 'confidential', 'restricted')
  ),
  confidence integer not null check (confidence between 0 and 10),
  created_at text not null,
  updated_at text not null,
  encrypted_payload blob not null check (length(encrypted_payload) >= 16),
  payload_nonce blob not null check (length(payload_nonce) = 12),
  payload_key_version integer not null check (payload_key_version > 0),
  payload_aad_sha256 blob not null check (length(payload_aad_sha256) = 32),
  unique (project_id, node_type, logical_key_blind_index),
  unique (node_id, project_id)
) strict;

create index graph_nodes_filter_idx
  on graph_nodes (
    project_id,
    node_type,
    source_type,
    trust_class,
    review_state,
    freshness_state
  );

create table graph_edges (
  edge_id text primary key,
  project_id text not null references graph_projects(project_id),
  schema_version integer not null check (schema_version = 1),
  revision integer not null check (revision > 0),
  source_node_id text not null references graph_nodes(node_id),
  target_node_id text not null references graph_nodes(node_id),
  edge_type text not null check (
    edge_type in (
      'contains', 'declares', 'depends_on', 'references', 'implements',
      'documents', 'tracks', 'affects', 'mitigates', 'supersedes',
      'relates_to', 'has_worktree', 'imports', 'uses', 'requires_permission',
      'modifies', 'created', 'authorizes', 'executed', 'handled'
    )
  ),
  direction text not null check (direction in ('directed', 'bidirectional')),
  fact_mode text not null check (fact_mode in ('observed', 'inferred')),
  review_state text not null check (
    review_state in ('unreviewed', 'confirmed', 'rejected', 'conflicting')
  ),
  freshness_state text not null check (
    freshness_state in ('current', 'stale', 'tombstoned')
  ),
  trust_class text not null check (
    trust_class in ('trusted_local', 'primary_verified', 'reviewed', 'untrusted')
  ),
  sensitivity text not null check (
    sensitivity in ('public', 'internal', 'confidential', 'restricted')
  ),
  confidence integer not null check (confidence between 0 and 10),
  created_at text not null,
  updated_at text not null,
  last_verified_at text,
  encrypted_provenance blob not null check (length(encrypted_provenance) >= 16),
  provenance_nonce blob not null check (length(provenance_nonce) = 12),
  provenance_key_version integer not null check (provenance_key_version > 0),
  provenance_aad_sha256 blob not null check (length(provenance_aad_sha256) = 32),
  check (source_node_id <> target_node_id),
  foreign key (source_node_id, project_id)
    references graph_nodes(node_id, project_id),
  foreign key (target_node_id, project_id)
    references graph_nodes(node_id, project_id)
) strict;

create index graph_edges_source_idx
  on graph_edges (project_id, source_node_id, edge_type);
create index graph_edges_target_idx
  on graph_edges (project_id, target_node_id, edge_type);

create table graph_revisions (
  revision_id text primary key,
  project_id text not null references graph_projects(project_id),
  revision integer not null check (revision > 0),
  parent_revision integer,
  operation_id text not null,
  actor_id text not null,
  source_type text not null,
  parser_version text not null,
  created_at text not null,
  revision_sha256 blob not null check (length(revision_sha256) = 32),
  unique (project_id, revision),
  unique (project_id, operation_id)
) strict;

create table graph_provenance (
  provenance_id text primary key,
  project_id text not null references graph_projects(project_id),
  schema_version integer not null check (schema_version = 1),
  node_id text references graph_nodes(node_id),
  edge_id text references graph_edges(edge_id),
  source_type text not null check (
    source_type in (
      'registered_project', 'selected_file', 'local_document', 'user_entry',
      'security_scanner', 'imported_revision'
    )
  ),
  source_content_sha256 blob not null check (length(source_content_sha256) = 32),
  observed_at text not null,
  trust_class text not null check (
    trust_class in ('trusted_local', 'primary_verified', 'reviewed', 'untrusted')
  ),
  sensitivity text not null check (
    sensitivity in ('public', 'internal', 'confidential', 'restricted')
  ),
  confidence integer not null check (confidence between 0 and 10),
  fact_mode text not null check (fact_mode in ('observed', 'inferred')),
  review_state text not null check (
    review_state in ('unreviewed', 'confirmed', 'rejected', 'conflicting')
  ),
  freshness_state text not null check (
    freshness_state in ('current', 'stale', 'tombstoned')
  ),
  observed_revision integer not null check (observed_revision > 0),
  parser_id text not null,
  parser_version text not null,
  created_at text not null,
  last_verified_at text,
  encrypted_locator blob not null check (length(encrypted_locator) >= 16),
  locator_nonce blob not null check (length(locator_nonce) = 12),
  locator_key_version integer not null check (locator_key_version > 0),
  locator_aad_sha256 blob not null check (length(locator_aad_sha256) = 32),
  check ((node_id is not null) <> (edge_id is not null))
) strict;

create table security_findings (
  finding_id text primary key,
  schema_version integer not null check (schema_version = 1),
  fingerprint_algorithm text not null check (
    fingerprint_algorithm = 'jarvis-security-finding-v1'
  ),
  fingerprint_sha256 blob not null unique check (length(fingerprint_sha256) = 32),
  source_scanner text not null,
  rule_id text not null,
  component_id text not null,
  finding_kind text not null check (
    finding_kind in (
      'vulnerability', 'secret_exposure', 'misconfiguration', 'supply_chain',
      'policy_gap', 'agent_attack_pattern', 'code_quality'
    )
  ),
  severity text not null check (
    severity in ('informational', 'low', 'medium', 'high', 'critical')
  ),
  confidence integer not null check (confidence between 0 and 10),
  verification_state text not null check (
    verification_state in (
      'unverified', 'primary_verified', 'conflicting', 'retracted', 'rejected'
    )
  ),
  applicability_state text not null check (
    applicability_state in (
      'applicable', 'not_applicable', 'possibly_applicable',
      'pattern_relevant', 'unknown'
    )
  ),
  exploitation_state text not null check (
    exploitation_state in (
      'unknown', 'not_known', 'proof_of_concept', 'known_exploited'
    )
  ),
  false_positive_status text not null check (
    false_positive_status in (
      'not_reviewed', 'confirmed_finding', 'false_positive'
    )
  ),
  approval_status text not null check (
    approval_status in ('not_requested', 'pending', 'approved', 'rejected', 'expired')
  ),
  finding_status text not null check (
    finding_status in ('open', 'proposed', 'accepted_risk', 'remediated', 'closed')
  ),
  first_seen_at text not null,
  last_checked_at text not null,
  expires_at text,
  suppressed integer not null default 0 check (suppressed in (0, 1)),
  evidence_sha256 blob not null check (length(evidence_sha256) = 32),
  encrypted_details blob not null check (length(encrypted_details) >= 16),
  details_nonce blob not null check (length(details_nonce) = 12),
  details_key_version integer not null check (details_key_version > 0),
  details_aad_sha256 blob not null check (length(details_aad_sha256) = 32)
) strict;

create index security_findings_triage_idx
  on security_findings (
    severity,
    verification_state,
    applicability_state,
    approval_status,
    finding_status,
    last_checked_at
  );

create table security_scout_snapshots (
  snapshot_id text primary key,
  source_id text not null,
  canonical_uri_sha256 blob not null check (length(canonical_uri_sha256) = 32),
  content_sha256 blob not null check (length(content_sha256) = 32),
  parser_id text not null,
  parser_version text not null,
  retrieved_at text not null,
  parse_status text not null,
  previous_snapshot_id text references security_scout_snapshots(snapshot_id),
  change_classification text not null,
  unique (source_id, content_sha256)
) strict;
