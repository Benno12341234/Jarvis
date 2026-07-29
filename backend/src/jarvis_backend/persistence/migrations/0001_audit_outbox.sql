create table encryption_nonces (
  key_version integer not null check (key_version > 0),
  nonce blob not null check (length(nonce) = 12),
  binding_sha256 blob not null check (length(binding_sha256) = 32),
  claimed_at text not null,
  primary key (key_version, nonce)
) strict;

create trigger encryption_nonces_reject_update
before update on encryption_nonces
begin
  select raise(abort, 'encryption nonce claims are append-only');
end;

create trigger encryption_nonces_reject_delete
before delete on encryption_nonces
begin
  select raise(abort, 'encryption nonce claims are append-only');
end;

create table audit_events (
  audit_id text primary key,
  sequence integer not null unique check (sequence > 0),
  occurred_at text not null,
  actor_id text not null,
  correlation_id text not null,
  event_type text not null,
  resource_type text not null,
  resource_id text not null,
  result text not null check (
    result in ('success', 'failure', 'cancelled', 'rejected', 'timed_out', 'rolled_back')
  ),
  risk_classification text not null check (
    risk_classification in ('low', 'medium', 'high', 'critical')
  ),
  policy_id text,
  policy_version text,
  previous_event_sha256 blob check (
    previous_event_sha256 is null or length(previous_event_sha256) = 32
  ),
  event_sha256 blob not null check (length(event_sha256) = 32),
  integrity_key_version integer not null check (integrity_key_version > 0),
  previous_event_hmac blob check (
    previous_event_hmac is null or length(previous_event_hmac) = 32
  ),
  event_hmac blob not null check (length(event_hmac) = 32),
  encrypted_metadata blob,
  metadata_nonce blob check (metadata_nonce is null or length(metadata_nonce) = 12),
  metadata_key_version integer check (
    metadata_key_version is null or metadata_key_version > 0
  ),
  metadata_aad_sha256 blob check (
    metadata_aad_sha256 is null or length(metadata_aad_sha256) = 32
  ),
  check (
    (encrypted_metadata is null
      and metadata_nonce is null
      and metadata_key_version is null
      and metadata_aad_sha256 is null)
    or
    (encrypted_metadata is not null
      and length(encrypted_metadata) >= 16
      and metadata_nonce is not null
      and metadata_key_version is not null
      and metadata_aad_sha256 is not null)
  ),
  check (
    (sequence = 1
      and previous_event_sha256 is null
      and previous_event_hmac is null)
    or
    (sequence > 1
      and previous_event_sha256 is not null
      and previous_event_hmac is not null)
  )
) strict;

create table audit_chain_head (
  singleton_id integer primary key check (singleton_id = 1),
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

insert into audit_chain_head (
  singleton_id,
  last_sequence,
  last_event_sha256,
  last_event_hmac
) values (1, 0, null, null);

create trigger audit_events_validate_chain_before_insert
before insert on audit_events
begin
  select case
    when new.sequence <> (
      select last_sequence + 1 from audit_chain_head where singleton_id = 1
    )
    then raise(abort, 'audit sequence does not extend the chain')
  end;
  select case
    when new.sequence = 1
      and (new.previous_event_sha256 is not null or new.previous_event_hmac is not null)
    then raise(abort, 'first audit event cannot have a previous event')
    when new.sequence > 1
      and (
        new.previous_event_sha256 is not (
          select last_event_sha256 from audit_chain_head where singleton_id = 1
        )
        or
        new.previous_event_hmac is not (
          select last_event_hmac from audit_chain_head where singleton_id = 1
        )
      )
    then raise(abort, 'audit event does not match the chain head')
  end;
end;

create trigger audit_events_advance_chain_after_insert
after insert on audit_events
begin
  update audit_chain_head
     set last_sequence = new.sequence,
         last_event_sha256 = new.event_sha256,
         last_event_hmac = new.event_hmac
   where singleton_id = 1;
end;

create trigger audit_events_reject_update
before update on audit_events
begin
  select raise(abort, 'audit events are append-only');
end;

create trigger audit_events_reject_delete
before delete on audit_events
begin
  select raise(abort, 'audit events are append-only');
end;

create unique index audit_events_chain_idx
  on audit_events (sequence, occurred_at, audit_id);
create index audit_events_correlation_idx
  on audit_events (correlation_id, occurred_at);

create table outbox_events (
  outbox_id text primary key,
  aggregate_type text not null,
  aggregate_id text not null,
  event_type text not null,
  sequence integer not null check (sequence > 0),
  status text not null check (status in ('pending', 'dispatching', 'completed', 'failed')),
  attempt_count integer not null default 0 check (attempt_count between 0 and 20),
  available_at text not null,
  created_at text not null,
  encrypted_payload blob not null check (length(encrypted_payload) >= 16),
  payload_nonce blob not null check (length(payload_nonce) = 12),
  payload_key_version integer not null check (payload_key_version > 0),
  payload_aad_sha256 blob not null check (length(payload_aad_sha256) = 32),
  unique (aggregate_type, aggregate_id, sequence)
) strict;

create index outbox_events_dispatch_idx
  on outbox_events (status, available_at, created_at);

create table dead_letters (
  dead_letter_id text primary key,
  outbox_id text not null references outbox_events(outbox_id),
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
