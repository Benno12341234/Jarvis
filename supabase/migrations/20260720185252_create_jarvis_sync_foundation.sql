-- JARVIS Milestone 1 cloud-sync foundation.
-- Target project guard: xnoiazfiofnhvgxgkpgs (Jarvis_Assistant, eu-central-1).
-- Never apply this migration to AngelPilot, Wemmby, or any other project.

create schema if not exists jarvis_api;
create schema if not exists jarvis_private;

comment on schema jarvis_api is
  'Explicitly exposed JARVIS API schema. All content payloads are client-side encrypted.';
comment on schema jarvis_private is
  'Unexposed JARVIS internal schema. No client role receives access.';

revoke create on schema public from public;

revoke all on schema jarvis_api from public, anon, authenticated, service_role;
revoke all on schema jarvis_private from public, anon, authenticated, service_role;
grant usage on schema jarvis_api to authenticated;

alter default privileges for role postgres in schema jarvis_api
  revoke all on tables from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_api
  revoke all on sequences from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_api
  revoke all on functions from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_api
  revoke all on types from public, anon, authenticated, service_role;

alter default privileges for role postgres in schema jarvis_private
  revoke all on tables from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_private
  revoke all on sequences from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_private
  revoke all on functions from public, anon, authenticated, service_role;
alter default privileges for role postgres in schema jarvis_private
  revoke all on types from public, anon, authenticated, service_role;

create table jarvis_api.devices (
  id uuid primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  protocol_version smallint not null default 1,
  signing_public_key bytea not null,
  key_fingerprint bytea not null,
  client_created_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint devices_single_installation_per_user unique (user_id),
  constraint devices_id_user_unique unique (id, user_id),
  constraint devices_protocol_version_valid
    check (protocol_version between 1 and 32767),
  constraint devices_signing_key_size_valid
    check (octet_length(signing_public_key) between 33 and 256),
  constraint devices_key_fingerprint_size_valid
    check (octet_length(key_fingerprint) = 32)
);

comment on table jarvis_api.devices is
  'One immutable technical Supabase Auth installation identity per M1 user.';

create table jarvis_api.device_revocations (
  id uuid primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id uuid not null,
  reason_code text not null,
  client_revoked_at timestamptz not null,
  revoked_at timestamptz not null default now(),
  constraint device_revocations_device_owner_fk
    foreign key (device_id, user_id)
    references jarvis_api.devices(id, user_id)
    on delete cascade,
  constraint device_revocations_once unique (user_id, device_id),
  constraint device_revocations_reason_valid
    check (reason_code in ('user_revoked', 'security', 'replaced', 'lockdown', 'other'))
);

comment on table jarvis_api.device_revocations is
  'Append-only device revocations; revocations cannot be updated or deleted by clients.';

create table jarvis_api.sync_records (
  server_seq bigint generated always as identity primary key,
  operation_id uuid not null,
  user_id uuid not null references auth.users(id) on delete cascade,
  object_type text not null,
  object_id uuid not null,
  revision bigint not null,
  source_device_id uuid not null,
  schema_version smallint not null,
  key_version smallint not null,
  nonce bytea not null,
  ciphertext bytea not null,
  ciphertext_sha256 bytea not null,
  aad_sha256 bytea not null,
  client_created_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint sync_records_source_device_owner_fk
    foreign key (source_device_id, user_id)
    references jarvis_api.devices(id, user_id),
  constraint sync_records_operation_idempotency unique (user_id, operation_id),
  constraint sync_records_object_revision_unique
    unique (user_id, object_type, object_id, revision),
  constraint sync_records_object_type_valid
    check (object_type in ('conversation', 'message', 'memory', 'memory_version', 'setting')),
  constraint sync_records_revision_valid check (revision > 0),
  constraint sync_records_schema_version_valid
    check (schema_version between 1 and 32767),
  constraint sync_records_key_version_valid
    check (key_version between 1 and 32767),
  constraint sync_records_nonce_size_valid check (octet_length(nonce) = 12),
  constraint sync_records_ciphertext_size_valid
    check (octet_length(ciphertext) between 17 and 1048576),
  constraint sync_records_ciphertext_hash_size_valid
    check (octet_length(ciphertext_sha256) = 32),
  constraint sync_records_aad_hash_size_valid
    check (octet_length(aad_sha256) = 32)
);

comment on table jarvis_api.sync_records is
  'Append-only AES-256-GCM ciphertext revisions. Supabase never receives content plaintext.';

create table jarvis_api.sync_tombstones (
  server_seq bigint generated always as identity primary key,
  operation_id uuid not null,
  user_id uuid not null references auth.users(id) on delete cascade,
  object_type text not null,
  object_id uuid not null,
  deletion_revision bigint not null,
  source_device_id uuid not null,
  deletion_proof bytea not null,
  client_deleted_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint sync_tombstones_source_device_owner_fk
    foreign key (source_device_id, user_id)
    references jarvis_api.devices(id, user_id),
  constraint sync_tombstones_operation_idempotency unique (user_id, operation_id),
  constraint sync_tombstones_one_per_object unique (user_id, object_type, object_id),
  constraint sync_tombstones_object_type_valid
    check (object_type in ('conversation', 'message', 'memory', 'memory_version', 'setting')),
  constraint sync_tombstones_revision_valid check (deletion_revision > 0),
  constraint sync_tombstones_proof_size_valid check (octet_length(deletion_proof) = 32)
);

comment on table jarvis_api.sync_tombstones is
  'Non-reconstructable deletion markers. Tombstones are immutable for client roles.';

create index devices_user_id_idx
  on jarvis_api.devices (user_id);
create index device_revocations_user_device_idx
  on jarvis_api.device_revocations (user_id, device_id);
create index sync_records_user_cursor_idx
  on jarvis_api.sync_records (user_id, server_seq);
create index sync_records_user_object_revision_idx
  on jarvis_api.sync_records (user_id, object_type, object_id, revision desc);
create index sync_records_user_source_device_idx
  on jarvis_api.sync_records (user_id, source_device_id);
create index sync_tombstones_user_cursor_idx
  on jarvis_api.sync_tombstones (user_id, server_seq);
create index sync_tombstones_user_object_idx
  on jarvis_api.sync_tombstones (user_id, object_type, object_id);

alter table jarvis_api.devices enable row level security;
alter table jarvis_api.devices force row level security;
alter table jarvis_api.device_revocations enable row level security;
alter table jarvis_api.device_revocations force row level security;
alter table jarvis_api.sync_records enable row level security;
alter table jarvis_api.sync_records force row level security;
alter table jarvis_api.sync_tombstones enable row level security;
alter table jarvis_api.sync_tombstones force row level security;

revoke all on all tables in schema jarvis_api
  from public, anon, authenticated, service_role;
revoke all on all sequences in schema jarvis_api
  from public, anon, authenticated, service_role;

grant select on jarvis_api.devices to authenticated;
grant insert (
  id,
  user_id,
  protocol_version,
  signing_public_key,
  key_fingerprint,
  client_created_at
) on jarvis_api.devices to authenticated;

grant select on jarvis_api.device_revocations to authenticated;
grant insert (
  id,
  user_id,
  device_id,
  reason_code,
  client_revoked_at
) on jarvis_api.device_revocations to authenticated;

grant select, delete on jarvis_api.sync_records to authenticated;
grant insert (
  operation_id,
  user_id,
  object_type,
  object_id,
  revision,
  source_device_id,
  schema_version,
  key_version,
  nonce,
  ciphertext,
  ciphertext_sha256,
  aad_sha256,
  client_created_at
) on jarvis_api.sync_records to authenticated;

grant select on jarvis_api.sync_tombstones to authenticated;
grant insert (
  operation_id,
  user_id,
  object_type,
  object_id,
  deletion_revision,
  source_device_id,
  deletion_proof,
  client_deleted_at
) on jarvis_api.sync_tombstones to authenticated;

grant usage, select on sequence jarvis_api.sync_records_server_seq_seq
  to authenticated;
grant usage, select on sequence jarvis_api.sync_tombstones_server_seq_seq
  to authenticated;

create policy devices_select_own
  on jarvis_api.devices
  for select
  to authenticated
  using (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
  );

create policy devices_insert_own
  on jarvis_api.devices
  for insert
  to authenticated
  with check (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
  );

create policy device_revocations_select_own
  on jarvis_api.device_revocations
  for select
  to authenticated
  using (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
  );

create policy device_revocations_insert_own
  on jarvis_api.device_revocations
  for insert
  to authenticated
  with check (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.id = device_id
        and device.user_id = (select auth.uid())
    )
  );

create policy sync_records_select_own_active_device
  on jarvis_api.sync_records
  for select
  to authenticated
  using (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.user_id = (select auth.uid())
        and not exists (
          select 1
          from jarvis_api.device_revocations as revocation
          where revocation.user_id = device.user_id
            and revocation.device_id = device.id
        )
    )
  );

create policy sync_records_insert_own_active_device
  on jarvis_api.sync_records
  for insert
  to authenticated
  with check (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.id = source_device_id
        and device.user_id = (select auth.uid())
        and not exists (
          select 1
          from jarvis_api.device_revocations as revocation
          where revocation.user_id = device.user_id
            and revocation.device_id = device.id
        )
    )
  );

create policy sync_records_delete_own_after_tombstone
  on jarvis_api.sync_records
  for delete
  to authenticated
  using (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.user_id = (select auth.uid())
        and not exists (
          select 1
          from jarvis_api.device_revocations as revocation
          where revocation.user_id = device.user_id
            and revocation.device_id = device.id
        )
    )
    and exists (
      select 1
      from jarvis_api.sync_tombstones as tombstone
      where tombstone.user_id = sync_records.user_id
        and tombstone.object_type = sync_records.object_type
        and tombstone.object_id = sync_records.object_id
        and tombstone.deletion_revision >= sync_records.revision
    )
  );

create policy sync_tombstones_select_own_active_device
  on jarvis_api.sync_tombstones
  for select
  to authenticated
  using (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.user_id = (select auth.uid())
        and not exists (
          select 1
          from jarvis_api.device_revocations as revocation
          where revocation.user_id = device.user_id
            and revocation.device_id = device.id
        )
    )
  );

create policy sync_tombstones_insert_own_active_device
  on jarvis_api.sync_tombstones
  for insert
  to authenticated
  with check (
    (select auth.uid()) is not null
    and (select auth.uid()) = user_id
    and exists (
      select 1
      from jarvis_api.devices as device
      where device.id = source_device_id
        and device.user_id = (select auth.uid())
        and not exists (
          select 1
          from jarvis_api.device_revocations as revocation
          where revocation.user_id = device.user_id
            and revocation.device_id = device.id
        )
    )
  );

