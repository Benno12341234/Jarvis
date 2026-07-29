create table agent_messages (
  message_id text primary key,
  source_agent_id text not null,
  target_agent_id text not null,
  quest_id text not null references quests(quest_id),
  parent_step_id text,
  correlation_id text not null,
  causation_id text,
  message_timestamp text not null,
  expires_at text,
  schema_version text not null check (schema_version = '1.0'),
  payload_type text not null,
  idempotency_key text not null unique,
  effect_intent_id text,
  tool_call_id text,
  provider_id text,
  interaction_id text,
  response_id text,
  function_call_id text,
  bound_tool_call_id text,
  trust_classification text not null check (
    trust_classification in (
      'local_system',
      'local_restricted',
      'remote_verified',
      'third_party_untrusted'
    )
  ),
  integrity_sha256 blob not null check (length(integrity_sha256) = 32),
  encrypted_envelope blob not null check (length(encrypted_envelope) >= 16),
  envelope_nonce blob not null check (length(envelope_nonce) = 12),
  envelope_key_version integer not null check (envelope_key_version > 0),
  envelope_aad_sha256 blob not null check (length(envelope_aad_sha256) = 32),
  check (
    (
      interaction_id is null
      and response_id is null
      and function_call_id is null
      and bound_tool_call_id is null
    )
    or (
      provider_id is not null
      and
      interaction_id is not null
      and response_id is not null
      and function_call_id is not null
      and bound_tool_call_id is not null
    )
  ),
  check (
    bound_tool_call_id is null
    or (tool_call_id is not null and bound_tool_call_id = tool_call_id)
  )
) strict;

create index agent_messages_quest_time_idx
  on agent_messages (quest_id, message_timestamp);
create index agent_messages_correlation_idx
  on agent_messages (correlation_id, message_timestamp);
create unique index agent_messages_tool_intent_replay_idx
  on agent_messages (tool_call_id)
  where payload_type = 'tool_intent' and tool_call_id is not null;
create unique index agent_messages_effect_intent_replay_idx
  on agent_messages (payload_type, effect_intent_id)
  where effect_intent_id is not null;
create unique index agent_messages_provider_replay_idx
  on agent_messages (
    provider_id,
    interaction_id,
    response_id,
    function_call_id,
    bound_tool_call_id
  )
  where bound_tool_call_id is not null;

create trigger agent_messages_reject_update
before update on agent_messages
begin
  select raise(abort, 'agent messages are append-only');
end;

create trigger agent_messages_reject_delete
before delete on agent_messages
begin
  select raise(abort, 'agent messages are append-only');
end;

create table quests (
  quest_id text primary key,
  owner_identity text not null,
  quest_type text not null,
  schema_version text not null check (schema_version = '1.0'),
  project_id text not null,
  repository_id text,
  worktree_id text,
  parent_quest_id text references quests(quest_id),
  state text not null check (
    state in (
      'draft',
      'awaiting_approval',
      'ready',
      'running',
      'suspended',
      'recovery_required',
      'completed',
      'failed',
      'cancelled'
    )
  ),
  current_step_id text,
  previous_completed_step_id text,
  next_intended_step_id text,
  projection_version integer not null check (projection_version >= 0),
  event_sequence integer not null check (event_sequence >= 0),
  checkpoint_version integer not null check (checkpoint_version >= 0),
  approval_status text not null check (
    approval_status in (
      'not_required',
      'pending',
      'approved',
      'rejected',
      'expired',
      'revoked',
      'renewal_required'
    )
  ),
  expiration_status text not null check (
    expiration_status in ('no_expiration', 'active', 'expired')
  ),
  expires_at text,
  current_operation_sha256 blob check (
    current_operation_sha256 is null or length(current_operation_sha256) = 32
  ),
  approval_evidence_id text,
  approved_by text,
  approved_at text,
  approval_expires_at text,
  approval_parameter_sha256 blob check (
    approval_parameter_sha256 is null or length(approval_parameter_sha256) = 32
  ),
  approval_authorization_runtime_id text,
  retry_count integer not null default 0 check (retry_count between 0 and 20),
  failure_code text,
  recovery_classification text,
  rollback_reference text,
  audit_correlation_id text not null,
  repository_state_sha256 blob check (
    repository_state_sha256 is null or length(repository_state_sha256) = 32
  ),
  objective_sha256 blob not null check (length(objective_sha256) = 32),
  state_sha256 blob not null check (length(state_sha256) = 32),
  encrypted_state blob not null check (length(encrypted_state) >= 16),
  state_nonce blob not null check (length(state_nonce) = 12),
  state_key_version integer not null check (state_key_version > 0),
  state_aad_sha256 blob not null check (length(state_aad_sha256) = 32),
  created_at text not null,
  last_transition_at text not null,
  updated_at text not null,
  check (
    (approval_status = 'not_required'
      and approval_evidence_id is null
      and approved_by is null
      and approved_at is null
      and approval_expires_at is null
      and approval_parameter_sha256 is null
      and approval_authorization_runtime_id is null)
    or approval_status <> 'not_required'
  ),
  check (
    approval_status <> 'approved'
    or (
      approval_evidence_id is not null
      and approved_by is not null
      and approved_at is not null
      and approval_expires_at is not null
      and approval_parameter_sha256 is not null
      and approval_authorization_runtime_id is not null
    )
  ),
  check (
    (expiration_status = 'no_expiration' and expires_at is null)
    or
    (expiration_status in ('active', 'expired') and expires_at is not null)
  ),
  check (state not in ('ready', 'running') or current_operation_sha256 is not null)
) strict;

create index quests_state_updated_idx on quests (state, updated_at);
create index quests_scope_idx on quests (project_id, repository_id, worktree_id);
create index quests_parent_idx on quests (parent_quest_id);

create table quest_event_heads (
  quest_id text primary key references quests(quest_id),
  last_sequence integer not null check (last_sequence >= 0),
  last_event_sha256 blob check (
    last_event_sha256 is null or length(last_event_sha256) = 32
  ),
  last_event_hmac blob check (
    last_event_hmac is null or length(last_event_hmac) = 32
  ),
  check (
    (last_sequence = 0 and last_event_sha256 is null and last_event_hmac is null)
    or
    (last_sequence > 0 and last_event_sha256 is not null and last_event_hmac is not null)
  )
) strict;

create trigger quests_initialize_event_head_after_insert
after insert on quests
begin
  insert into quest_event_heads (
    quest_id,
    last_sequence,
    last_event_sha256,
    last_event_hmac
  ) values (new.quest_id, 0, null, null);
end;

create table quest_events (
  event_id text primary key,
  quest_id text not null references quests(quest_id),
  sequence integer not null check (sequence > 0),
  event_type text not null,
  idempotency_key text not null,
  occurred_at text not null,
  previous_event_sha256 blob check (
    previous_event_sha256 is null or length(previous_event_sha256) = 32
  ),
  event_sha256 blob not null check (length(event_sha256) = 32),
  integrity_key_version integer not null check (integrity_key_version > 0),
  previous_event_hmac blob check (
    previous_event_hmac is null or length(previous_event_hmac) = 32
  ),
  event_hmac blob not null check (length(event_hmac) = 32),
  encrypted_payload blob not null check (length(encrypted_payload) >= 16),
  payload_nonce blob not null check (length(payload_nonce) = 12),
  payload_key_version integer not null check (payload_key_version > 0),
  payload_aad_sha256 blob not null check (length(payload_aad_sha256) = 32),
  check (
    (sequence = 1
      and previous_event_sha256 is null
      and previous_event_hmac is null)
    or
    (sequence > 1
      and previous_event_sha256 is not null
      and previous_event_hmac is not null)
  ),
  unique (quest_id, sequence),
  unique (quest_id, idempotency_key)
) strict;

create trigger quest_events_validate_chain_before_insert
before insert on quest_events
begin
  select case
    when new.sequence <> (
      select last_sequence + 1
        from quest_event_heads
       where quest_id = new.quest_id
    )
    then raise(abort, 'Quest event sequence does not extend the chain')
  end;
  select case
    when new.sequence = 1
      and (new.previous_event_sha256 is not null or new.previous_event_hmac is not null)
    then raise(abort, 'first Quest event cannot have a previous event')
    when new.sequence > 1
      and (
        new.previous_event_sha256 is not (
          select last_event_sha256
            from quest_event_heads
           where quest_id = new.quest_id
        )
        or
        new.previous_event_hmac is not (
          select last_event_hmac
            from quest_event_heads
           where quest_id = new.quest_id
        )
      )
    then raise(abort, 'Quest event does not match the chain head')
  end;
end;

create trigger quest_events_advance_chain_after_insert
after insert on quest_events
begin
  update quest_event_heads
     set last_sequence = new.sequence,
         last_event_sha256 = new.event_sha256,
         last_event_hmac = new.event_hmac
   where quest_id = new.quest_id;
  update quests
     set event_sequence = new.sequence
   where quest_id = new.quest_id;
end;

create trigger quest_events_reject_update
before update on quest_events
begin
  select raise(abort, 'Quest events are append-only');
end;

create trigger quest_events_reject_delete
before delete on quest_events
begin
  select raise(abort, 'Quest events are append-only');
end;

create table quest_checkpoints (
  checkpoint_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  quest_id text not null references quests(quest_id),
  checkpoint_version integer not null check (checkpoint_version > 0),
  last_event_sequence integer not null check (last_event_sequence >= 0),
  last_event_sha256 blob not null check (length(last_event_sha256) = 32),
  state_sha256 blob not null check (length(state_sha256) = 32),
  repository_state_sha256 blob check (
    repository_state_sha256 is null or length(repository_state_sha256) = 32
  ),
  approval_status text not null check (
    approval_status in (
      'not_required',
      'pending',
      'approved',
      'rejected',
      'expired',
      'revoked',
      'renewal_required'
    )
  ),
  captured_runtime_id text not null,
  current_operation_sha256 blob check (
    current_operation_sha256 is null or length(current_operation_sha256) = 32
  ),
  safe_boundary integer not null check (safe_boundary = 1),
  event_chain_verified integer not null check (event_chain_verified = 1),
  verification_state_sha256 blob not null check (
    length(verification_state_sha256) = 32
  ),
  verifier_version text not null,
  verifier_runtime_id text not null,
  verified_at text not null,
  verified integer not null check (verified = 1),
  integrity_algorithm text not null check (integrity_algorithm = 'sha256'),
  canonicalization text not null check (canonicalization = 'jarvis-json-v1'),
  proof_content_sha256 blob not null check (length(proof_content_sha256) = 32),
  signing_key_id text not null,
  signature_algorithm text not null check (signature_algorithm = 'ed25519'),
  proof_signature blob not null check (length(proof_signature) = 64),
  created_at text not null,
  encrypted_snapshot blob not null check (length(encrypted_snapshot) >= 16),
  snapshot_nonce blob not null check (length(snapshot_nonce) = 12),
  snapshot_key_version integer not null check (snapshot_key_version > 0),
  snapshot_aad_sha256 blob not null check (length(snapshot_aad_sha256) = 32),
  check (verification_state_sha256 = state_sha256),
  unique (quest_id, checkpoint_version)
) strict;

create trigger quest_checkpoints_reject_update
before update on quest_checkpoints
begin
  select raise(abort, 'Quest checkpoints are append-only');
end;

create trigger quest_checkpoints_reject_delete
before delete on quest_checkpoints
begin
  select raise(abort, 'Quest checkpoints are append-only');
end;

create table quest_completion_proofs (
  completion_event_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  quest_id text not null references quests(quest_id),
  previous_state text not null check (previous_state = 'running'),
  requested_state text not null check (requested_state = 'completed'),
  prior_projection_version integer not null check (prior_projection_version >= 0),
  prior_event_sequence integer not null check (prior_event_sequence >= 0),
  prior_event_sha256 blob not null check (length(prior_event_sha256) = 32),
  prior_state_sha256 blob not null check (length(prior_state_sha256) = 32),
  checkpoint_version integer not null check (checkpoint_version >= 0),
  completion_event_sequence integer not null check (completion_event_sequence > 0),
  completion_event_sha256 blob not null check (length(completion_event_sha256) = 32),
  output_manifest_sha256 blob not null check (length(output_manifest_sha256) = 32),
  effect_manifest_sha256 blob not null check (length(effect_manifest_sha256) = 32),
  verifier_version text not null,
  verifier_runtime_id text not null,
  verified_at text not null,
  integrity_algorithm text not null check (integrity_algorithm = 'sha256'),
  canonicalization text not null check (canonicalization = 'jarvis-json-v1'),
  proof_content_sha256 blob not null check (length(proof_content_sha256) = 32),
  signing_key_id text not null,
  signature_algorithm text not null check (signature_algorithm = 'ed25519'),
  proof_signature blob not null check (length(proof_signature) = 64),
  encrypted_evidence blob not null check (length(encrypted_evidence) >= 16),
  evidence_nonce blob not null check (length(evidence_nonce) = 12),
  evidence_key_version integer not null check (evidence_key_version > 0),
  evidence_aad_sha256 blob not null check (length(evidence_aad_sha256) = 32),
  check (completion_event_sequence = prior_event_sequence + 1),
  unique (quest_id, completion_event_sequence),
  foreign key (quest_id, completion_event_sequence)
    references quest_events(quest_id, sequence)
) strict;

create trigger quest_completion_proofs_reject_update
before update on quest_completion_proofs
begin
  select raise(abort, 'Quest completion proofs are append-only');
end;

create trigger quest_completion_proofs_reject_delete
before delete on quest_completion_proofs
begin
  select raise(abort, 'Quest completion proofs are append-only');
end;

create table quest_effect_intents (
  intent_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  quest_id text not null references quests(quest_id),
  step_id text not null,
  tool_call_id text not null unique,
  tool_id text not null,
  workflow_version text not null,
  provider_id text,
  capability text not null,
  resource_id text not null,
  effect_class text not null check (
    effect_class in ('read_only', 'idempotent', 'non_idempotent')
  ),
  parameter_sha256 blob not null check (length(parameter_sha256) = 32),
  idempotency_key text not null,
  policy_decision_id text not null,
  policy_id text not null,
  policy_version text not null,
  authorization_runtime_id text not null,
  approval_evidence_id text,
  approval_required integer not null default 0 check (approval_required in (0, 1)),
  approval_grant_id text unique,
  dispatch_state text not null check (dispatch_state = 'not_dispatched'),
  created_at text not null,
  check (
    (approval_required = 0 and approval_grant_id is null)
    or (approval_required = 1 and approval_grant_id is not null)
  ),
  unique (quest_id, idempotency_key),
  unique (intent_id, quest_id),
  unique (intent_id, quest_id, tool_call_id),
  unique (
    intent_id,
    quest_id,
    tool_call_id,
    tool_id,
    workflow_version,
    effect_class,
    capability,
    resource_id,
    parameter_sha256
  ),
  foreign key (approval_grant_id, intent_id)
    references grant_consumptions(grant_id, intent_id)
    deferrable initially deferred
) strict;

create table grant_consumptions (
  grant_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  approval_id text not null,
  subject_agent_id text not null,
  quest_id text not null references quests(quest_id),
  workflow_version text not null,
  intent_id text not null,
  tool_call_id text not null,
  tool_id text not null,
  effect_class text not null check (
    effect_class in ('read_only', 'idempotent', 'non_idempotent')
  ),
  capability text not null,
  resource_id text not null,
  parameter_sha256 blob not null check (length(parameter_sha256) = 32),
  authorization_epoch integer not null check (authorization_epoch >= 0),
  expires_at text not null,
  consumed_at text not null,
  unique (grant_id),
  unique (intent_id),
  unique (grant_id, intent_id),
  foreign key (
    intent_id,
    quest_id,
    tool_call_id,
    tool_id,
    workflow_version,
    effect_class,
    capability,
    resource_id,
    parameter_sha256
  ) references quest_effect_intents(
    intent_id,
    quest_id,
    tool_call_id,
    tool_id,
    workflow_version,
    effect_class,
    capability,
    resource_id,
    parameter_sha256
  )
) strict;

create trigger quest_effect_intents_reject_update
before update on quest_effect_intents
begin
  select raise(abort, 'Quest effect intents are append-only');
end;

create trigger quest_effect_intents_reject_delete
before delete on quest_effect_intents
begin
  select raise(abort, 'Quest effect intents are append-only');
end;

create trigger grant_consumptions_reject_update
before update on grant_consumptions
begin
  select raise(abort, 'approval grant consumptions are append-only');
end;

create trigger grant_consumptions_reject_delete
before delete on grant_consumptions
begin
  select raise(abort, 'approval grant consumptions are append-only');
end;

create table quest_effect_dispatch_events (
  dispatch_event_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  intent_id text not null,
  quest_id text not null,
  outbox_id text not null,
  attempt_number integer not null check (attempt_number > 0),
  dispatch_state text not null check (
    dispatch_state in ('dispatched', 'failed', 'unknown')
  ),
  provider_operation_id text,
  occurred_at text not null,
  evidence_sha256 blob not null check (length(evidence_sha256) = 32),
  encrypted_evidence blob not null check (length(encrypted_evidence) >= 16),
  evidence_nonce blob not null check (length(evidence_nonce) = 12),
  evidence_key_version integer not null check (evidence_key_version > 0),
  evidence_aad_sha256 blob not null check (length(evidence_aad_sha256) = 32),
  unique (intent_id, attempt_number),
  unique (
    dispatch_event_id,
    intent_id,
    quest_id,
    dispatch_state
  ),
  foreign key (intent_id, quest_id)
    references quest_effect_intents(intent_id, quest_id),
  foreign key (outbox_id, quest_id, intent_id)
    references quest_outbox(outbox_id, quest_id, intent_id)
) strict;

create index quest_effect_dispatch_events_intent_idx
  on quest_effect_dispatch_events (intent_id, attempt_number);

create trigger quest_effect_dispatch_events_validate_sequence
before insert on quest_effect_dispatch_events
begin
  select case
    when new.attempt_number <> coalesce(
      (
        select max(attempt_number) + 1
          from quest_effect_dispatch_events
         where intent_id = new.intent_id
      ),
      1
    )
    then raise(abort, 'Quest effect dispatch attempt does not extend the sequence')
  end;
  select case
    when exists (
      select 1
        from quest_effect_dispatch_events
       where intent_id = new.intent_id
         and dispatch_state = 'dispatched'
    )
    then raise(abort, 'Quest effect was already dispatched')
  end;
  select case
    when exists (
      select 1
        from quest_effect_dispatch_events as dispatch
        join quest_effect_intents as intent
          on intent.intent_id = dispatch.intent_id
       where dispatch.intent_id = new.intent_id
         and dispatch.dispatch_state = 'unknown'
         and intent.effect_class = 'non_idempotent'
    )
    then raise(abort, 'unknown non-idempotent effect cannot be retried automatically')
  end;
end;

create trigger quest_effect_dispatch_events_reject_update
before update on quest_effect_dispatch_events
begin
  select raise(abort, 'Quest effect dispatch events are append-only');
end;

create trigger quest_effect_dispatch_events_reject_delete
before delete on quest_effect_dispatch_events
begin
  select raise(abort, 'Quest effect dispatch events are append-only');
end;

create table quest_effect_receipts (
  receipt_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  intent_id text not null unique,
  quest_id text not null references quests(quest_id),
  dispatch_event_id text not null unique,
  dispatch_state text not null check (dispatch_state = 'dispatched'),
  provider_operation_id text,
  outcome text not null check (
    outcome in ('succeeded', 'failed', 'cancelled', 'timed_out', 'unknown')
  ),
  idempotency_confirmed integer not null check (idempotency_confirmed in (0, 1)),
  replay_provider_id text,
  replay_interaction_id text,
  replay_response_id text,
  replay_function_call_id text,
  replay_bound_tool_call_id text,
  result_sha256 blob not null check (length(result_sha256) = 32),
  received_at text not null,
  encrypted_receipt blob,
  receipt_nonce blob check (receipt_nonce is null or length(receipt_nonce) = 12),
  receipt_key_version integer check (
    receipt_key_version is null or receipt_key_version > 0
  ),
  receipt_aad_sha256 blob check (
    receipt_aad_sha256 is null or length(receipt_aad_sha256) = 32
  ),
  check (
    (encrypted_receipt is null
      and receipt_nonce is null
      and receipt_key_version is null
      and receipt_aad_sha256 is null)
    or
    (encrypted_receipt is not null
      and length(encrypted_receipt) >= 16
      and receipt_nonce is not null
      and receipt_key_version is not null
      and receipt_aad_sha256 is not null)
  ),
  check (
    (
      replay_provider_id is null
      and replay_interaction_id is null
      and replay_response_id is null
      and replay_function_call_id is null
      and replay_bound_tool_call_id is null
    )
    or (
      replay_provider_id is not null
      and replay_interaction_id is not null
      and replay_response_id is not null
      and replay_function_call_id is not null
      and replay_bound_tool_call_id is not null
    )
  ),
  unique (receipt_id, quest_id),
  foreign key (intent_id, quest_id)
    references quest_effect_intents(intent_id, quest_id),
  foreign key (dispatch_event_id, intent_id, quest_id, dispatch_state)
    references quest_effect_dispatch_events(
      dispatch_event_id,
      intent_id,
      quest_id,
      dispatch_state
    ),
  foreign key (intent_id, quest_id, replay_bound_tool_call_id)
    references quest_effect_intents(intent_id, quest_id, tool_call_id)
) strict;

create unique index quest_effect_receipts_provider_replay_idx
  on quest_effect_receipts (
    replay_provider_id,
    replay_interaction_id,
    replay_response_id,
    replay_function_call_id,
    replay_bound_tool_call_id
  )
  where replay_provider_id is not null;

create trigger quest_effect_receipts_reject_update
before update on quest_effect_receipts
begin
  select raise(abort, 'Quest effect receipts are append-only');
end;

create trigger quest_effect_receipts_reject_delete
before delete on quest_effect_receipts
begin
  select raise(abort, 'Quest effect receipts are append-only');
end;

create trigger quest_effect_dispatch_events_reject_after_receipt
before insert on quest_effect_dispatch_events
when exists (
  select 1
    from quest_effect_receipts
   where intent_id = new.intent_id
)
begin
  select raise(abort, 'Quest effect already has a terminal receipt');
end;

create table quest_step_attempts (
  attempt_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  quest_id text not null references quests(quest_id),
  step_id text not null,
  attempt_number integer not null check (attempt_number > 0),
  input_sha256 blob not null check (length(input_sha256) = 32),
  status text not null check (
    status in (
      'pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'
    )
  ),
  started_at text not null,
  completed_at text,
  result_sha256 blob check (
    result_sha256 is null or length(result_sha256) = 32
  ),
  receipt_id text,
  encrypted_result blob,
  result_nonce blob check (result_nonce is null or length(result_nonce) = 12),
  result_key_version integer check (
    result_key_version is null or result_key_version > 0
  ),
  result_aad_sha256 blob check (
    result_aad_sha256 is null or length(result_aad_sha256) = 32
  ),
  check (
    (status in ('pending', 'running')
      and completed_at is null
      and result_sha256 is null
      and receipt_id is null
      and encrypted_result is null
      and result_nonce is null
      and result_key_version is null
      and result_aad_sha256 is null)
    or
    (status in ('succeeded', 'failed', 'cancelled', 'unknown')
      and completed_at is not null
      and (
        (encrypted_result is null
          and result_nonce is null
          and result_key_version is null
          and result_aad_sha256 is null)
        or
        (encrypted_result is not null
          and length(encrypted_result) >= 16
          and result_nonce is not null
          and result_key_version is not null
          and result_aad_sha256 is not null)
      ))
  ),
  unique (quest_id, step_id, attempt_number),
  foreign key (receipt_id, quest_id)
    references quest_effect_receipts(receipt_id, quest_id)
) strict;

create index quest_step_attempts_status_idx
  on quest_step_attempts (quest_id, status, step_id, attempt_number);

create table quest_outbox (
  outbox_id text primary key,
  schema_version text not null check (schema_version = '1.0'),
  quest_id text not null references quests(quest_id),
  step_id text,
  intent_id text,
  event_type text not null,
  sequence integer not null check (sequence > 0),
  status text not null check (
    status in ('pending', 'dispatching', 'completed', 'failed')
  ),
  attempt_count integer not null default 0 check (attempt_count between 0 and 20),
  available_at text not null,
  created_at text not null,
  encrypted_payload blob not null check (length(encrypted_payload) >= 16),
  payload_nonce blob not null check (length(payload_nonce) = 12),
  payload_key_version integer not null check (payload_key_version > 0),
  payload_aad_sha256 blob not null check (length(payload_aad_sha256) = 32),
  unique (quest_id, sequence),
  unique (outbox_id, quest_id, intent_id),
  foreign key (intent_id, quest_id)
    references quest_effect_intents(intent_id, quest_id),
  check (intent_id is null or event_type = 'quest.effect.dispatch')
) strict;

create index quest_outbox_dispatch_idx
  on quest_outbox (status, available_at, created_at);

create unique index quest_outbox_intent_once_idx
  on quest_outbox (intent_id)
  where intent_id is not null;

create trigger quest_effect_dispatch_events_require_active_outbox
before insert on quest_effect_dispatch_events
begin
  select case
    when not exists (
      select 1
        from quest_outbox
       where outbox_id = new.outbox_id
         and quest_id = new.quest_id
         and intent_id = new.intent_id
         and status in ('dispatching', 'completed')
    )
    then raise(abort, 'Quest effect dispatch requires an active durable outbox item')
  end;
end;

create table quest_dead_letters (
  dead_letter_id text primary key,
  outbox_id text not null unique references quest_outbox(outbox_id),
  failure_code text not null,
  failed_at text not null,
  retry_count integer not null check (retry_count between 1 and 20),
  encrypted_failure blob,
  failure_nonce blob check (failure_nonce is null or length(failure_nonce) = 12),
  failure_key_version integer check (
    failure_key_version is null or failure_key_version > 0
  ),
  failure_aad_sha256 blob check (
    failure_aad_sha256 is null or length(failure_aad_sha256) = 32
  ),
  check (
    (encrypted_failure is null
      and failure_nonce is null
      and failure_key_version is null
      and failure_aad_sha256 is null)
    or
    (encrypted_failure is not null
      and length(encrypted_failure) >= 16
      and failure_nonce is not null
      and failure_key_version is not null
      and failure_aad_sha256 is not null)
  )
) strict;
