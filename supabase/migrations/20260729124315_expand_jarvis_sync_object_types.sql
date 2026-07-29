-- Expand only the encrypted sync envelope vocabulary for Phase 2.
-- Applied migration version: 20260729124315.
-- Target project guard: xnoiazfiofnhvgxgkpgs (Jarvis_Assistant, eu-central-1).
-- Never apply this migration to AngelPilot, Wemmby, or any other project.
--
-- This migration creates no plaintext Quest, agent, graph, or security tables.
-- Existing grants, RLS, FORCE RLS, ownership checks, active-device checks,
-- ciphertext bounds, and append-only semantics remain unchanged.

alter table jarvis_api.sync_records
  drop constraint sync_records_object_type_valid;

alter table jarvis_api.sync_records
  add constraint sync_records_object_type_valid
  check (
    object_type in (
      'agent_message',
      'conversation',
      'memory',
      'memory_version',
      'message',
      'project_graph_revision',
      'quest',
      'quest_checkpoint',
      'quest_event',
      'security_finding',
      'setting'
    )
  ) not valid;

alter table jarvis_api.sync_records
  validate constraint sync_records_object_type_valid;

alter table jarvis_api.sync_tombstones
  drop constraint sync_tombstones_object_type_valid;

alter table jarvis_api.sync_tombstones
  add constraint sync_tombstones_object_type_valid
  check (
    object_type in (
      'agent_message',
      'conversation',
      'memory',
      'memory_version',
      'message',
      'project_graph_revision',
      'quest',
      'quest_checkpoint',
      'quest_event',
      'security_finding',
      'setting'
    )
  ) not valid;

alter table jarvis_api.sync_tombstones
  validate constraint sync_tombstones_object_type_valid;
