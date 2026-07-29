-- Manual rollback for 20260729124315_expand_jarvis_sync_object_types.sql.
-- Target project guard: xnoiazfiofnhvgxgkpgs only.
--
-- This rollback refuses to run while any new encrypted object type exists.
-- Export or tombstone/clean those objects through the approved application
-- workflow before retrying. Do not delete them inside this rollback.

do $$
begin
  if exists (
    select 1
    from jarvis_api.sync_records
    where object_type in (
      'agent_message',
      'project_graph_revision',
      'quest',
      'quest_checkpoint',
      'quest_event',
      'security_finding'
    )
  ) or exists (
    select 1
    from jarvis_api.sync_tombstones
    where object_type in (
      'agent_message',
      'project_graph_revision',
      'quest',
      'quest_checkpoint',
      'quest_event',
      'security_finding'
    )
  ) then
    raise exception
      'JARVIS rollback refused: new encrypted object types still exist';
  end if;
end
$$;

alter table jarvis_api.sync_records
  drop constraint sync_records_object_type_valid;

alter table jarvis_api.sync_records
  add constraint sync_records_object_type_valid
  check (
    object_type in ('conversation', 'message', 'memory', 'memory_version', 'setting')
  );

alter table jarvis_api.sync_tombstones
  drop constraint sync_tombstones_object_type_valid;

alter table jarvis_api.sync_tombstones
  add constraint sync_tombstones_object_type_valid
  check (
    object_type in ('conversation', 'message', 'memory', 'memory_version', 'setting')
  );
