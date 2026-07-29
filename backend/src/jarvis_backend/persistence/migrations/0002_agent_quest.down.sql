begin immediate;

-- This migration contains immutable security evidence and a deliberately circular
-- one-use approval binding. A populated rollback cannot be lossless, so refuse
-- before dropping anything. Later migrations must be rolled back first.
create temp table _jarvis_0002_rollback_guard (
  populated_row_count integer not null check (populated_row_count = 0)
) strict;

insert into _jarvis_0002_rollback_guard (populated_row_count)
select
  (select count(*) from agent_messages)
  + (select count(*) from quests)
  + (select count(*) from quest_event_heads)
  + (select count(*) from quest_events)
  + (select count(*) from quest_checkpoints)
  + (select count(*) from quest_completion_proofs)
  + (select count(*) from quest_effect_intents)
  + (select count(*) from grant_consumptions)
  + (select count(*) from quest_effect_dispatch_events)
  + (select count(*) from quest_effect_receipts)
  + (select count(*) from quest_step_attempts)
  + (select count(*) from quest_outbox)
  + (select count(*) from quest_dead_letters)
  + (
    select count(*)
      from schema_migrations
     where migration_id > '0002_agent_quest'
  );

drop table _jarvis_0002_rollback_guard;

drop table quest_dead_letters;
drop table quest_step_attempts;
drop table quest_effect_receipts;
drop table quest_effect_dispatch_events;
drop table quest_outbox;
drop table grant_consumptions;
drop table quest_effect_intents;
drop table quest_completion_proofs;
drop table quest_checkpoints;
drop table agent_messages;
drop table quest_events;
drop table quest_event_heads;
drop table quests;

delete from schema_migrations where migration_id = '0002_agent_quest';

commit;
