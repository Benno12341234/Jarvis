-- Cover composite foreign keys in their declared column order.
-- Target project guard: xnoiazfiofnhvgxgkpgs only.

create index device_revocations_device_owner_fk_idx
  on jarvis_api.device_revocations (device_id, user_id);

create index sync_records_source_device_owner_fk_idx
  on jarvis_api.sync_records (source_device_id, user_id);

create index sync_tombstones_source_device_owner_fk_idx
  on jarvis_api.sync_tombstones (source_device_id, user_id);

