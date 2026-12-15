-- BreachBell database audit (layer 5) for PostgreSQL 13+ (Supabase, Neon, RDS, self-hosted).
--
-- What it does
--   * Statement-level triggers on the tables you choose record how many rows each INSERT/UPDATE/DELETE touched
--     (never the row contents) into breachbell.outbox as data.write / data.delete events.
--   * Optional: role-change tracking on your users/profiles table (auth.role_changed).
--   * breachbell_sender.sql (separate file) ships the outbox to BreachBell every minute using pg_cron + pg_net,
--     and sends a heartbeat so BreachBell notices if the audit is removed.
--
-- What it can't do
--   * Triggers don't fire on SELECT, so bulk reads are seen by layers 2 and 4, not here.
--
-- Install
--   1. Run this file once (as the database owner, e.g. `postgres` on Supabase).
--   2. Choose tables:   select breachbell.watch('public.customers');
--   3. Optional roles:  select breachbell.watch_roles('public.profiles', 'id', 'role', array['admin','owner']);
--   4. Run breachbell_sender.sql (needs pg_cron and pg_net) or forward breachbell.outbox yourself.
--
-- Remove: select breachbell.unwatch('public.customers');  or  drop schema breachbell cascade;

create schema if not exists breachbell;
revoke all on schema breachbell from public;

create table if not exists breachbell.outbox (
  id bigserial primary key,
  event jsonb not null,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists outbox_unsent on breachbell.outbox (id) where sent_at is null;
revoke all on breachbell.outbox from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then execute 'revoke all on breachbell.outbox from anon'; end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then execute 'revoke all on breachbell.outbox from authenticated'; end if;
end $$;
alter table breachbell.outbox enable row level security;

create table if not exists breachbell.watched (
  table_name regclass primary key,
  kind text not null default 'rows' check (kind in ('rows', 'roles')),
  added_at timestamptz not null default now()
);
revoke all on breachbell.watched from public;
alter table breachbell.watched enable row level security;

-- Who is acting, when the database knows: Supabase/PostgREST JWT claims, else the database role.
create or replace function breachbell.current_actor() returns jsonb
language plpgsql stable
set search_path = ''
as $$
declare
  claims jsonb;
  actor jsonb := '{}'::jsonb;
begin
  begin
    claims := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
  exception when others then
    claims := null;
  end;
  if claims ? 'sub' then
    actor := actor || jsonb_build_object('userId', claims ->> 'sub');
  end if;
  if claims ? 'role' and (claims ->> 'role') = 'service_role' then
    actor := actor || jsonb_build_object('userId', 'service_role', 'isAdmin', true);
  end if;
  if actor = '{}'::jsonb then
    actor := jsonb_build_object('userId', 'db:' || current_user);
  end if;
  return actor;
end;
$$;

create or replace function breachbell.enqueue(event_type text, details jsonb, actor jsonb default null)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into breachbell.outbox (event)
  values (
    jsonb_strip_nulls(jsonb_build_object(
      'id', gen_random_uuid()::text,
      'layer', 5,
      'type', event_type,
      'at', to_char(clock_timestamp() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'actor', coalesce(actor, breachbell.current_actor()),
      'details', details
    ))
  );
$$;
revoke all on function breachbell.enqueue(text, jsonb, jsonb) from public;

-- Statement-level row counting via transition tables: one event per statement, never row contents.
create or replace function breachbell.count_rows() returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  n bigint;
  tbl text := tg_table_schema || '.' || tg_table_name;
begin
  if tg_op = 'DELETE' then
    select count(*) into n from old_rows;
    if n > 0 then
      perform breachbell.enqueue('data.delete', jsonb_build_object('table', tbl, 'rows', n));
    end if;
  elsif tg_op = 'INSERT' then
    select count(*) into n from new_rows;
    if n > 0 then
      perform breachbell.enqueue('data.write', jsonb_build_object('table', tbl, 'rows', n, 'op', 'insert'));
    end if;
  else
    select count(*) into n from new_rows;
    if n > 0 then
      perform breachbell.enqueue('data.write', jsonb_build_object('table', tbl, 'rows', n, 'op', 'update'));
    end if;
  end if;
  return null;
end;
$$;

create or replace function breachbell.watch(target regclass) returns void
language plpgsql
set search_path = ''
as $$
declare
  t text := target::text;
begin
  execute format('drop trigger if exists breachbell_ins on %s', t);
  execute format('drop trigger if exists breachbell_upd on %s', t);
  execute format('drop trigger if exists breachbell_del on %s', t);
  execute format('create trigger breachbell_ins after insert on %s referencing new table as new_rows for each statement execute function breachbell.count_rows()', t);
  execute format('create trigger breachbell_upd after update on %s referencing new table as new_rows for each statement execute function breachbell.count_rows()', t);
  execute format('create trigger breachbell_del after delete on %s referencing old table as old_rows for each statement execute function breachbell.count_rows()', t);
  insert into breachbell.watched (table_name, kind) values (target, 'rows')
    on conflict (table_name) do update set kind = 'rows';
end;
$$;

-- Role changes on a users/profiles table: auth.role_changed with elevated=true when the new role is privileged.
create or replace function breachbell.role_changed() returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  id_col text := tg_argv[0];
  role_col text := tg_argv[1];
  privileged text[] := tg_argv[2]::text[];
  old_role text;
  new_role text;
  target_id text;
begin
  new_role := to_jsonb(new) ->> role_col;
  target_id := to_jsonb(new) ->> id_col;
  if tg_op = 'UPDATE' then
    old_role := to_jsonb(old) ->> role_col;
    if old_role is not distinct from new_role then
      return null;
    end if;
  end if;
  if tg_op = 'INSERT' and not (new_role = any (privileged)) then
    return null; -- ordinary sign-ups are not role changes
  end if;
  perform breachbell.enqueue(
    'auth.role_changed',
    jsonb_strip_nulls(jsonb_build_object(
      'targetUserId', target_id,
      'newRole', new_role,
      'oldRole', old_role,
      'elevated', (new_role = any (privileged)) and not coalesce(old_role = any (privileged), false)
    ))
  );
  return null;
end;
$$;

create or replace function breachbell.watch_roles(target regclass, id_column text, role_column text, privileged_roles text[])
returns void
language plpgsql
set search_path = ''
as $$
declare
  t text := target::text;
begin
  execute format('drop trigger if exists breachbell_roles on %s', t);
  execute format(
    'create trigger breachbell_roles after insert or update of %I on %s for each row execute function breachbell.role_changed(%L, %L, %L)',
    role_column, t, id_column, role_column, privileged_roles::text
  );
  insert into breachbell.watched (table_name, kind) values (target, 'roles')
    on conflict (table_name) do update set kind = 'roles';
end;
$$;

create or replace function breachbell.unwatch(target regclass) returns void
language plpgsql
set search_path = ''
as $$
declare
  t text := target::text;
begin
  execute format('drop trigger if exists breachbell_ins on %s', t);
  execute format('drop trigger if exists breachbell_upd on %s', t);
  execute format('drop trigger if exists breachbell_del on %s', t);
  execute format('drop trigger if exists breachbell_roles on %s', t);
  delete from breachbell.watched where table_name = target;
end;
$$;

-- Tables that exist in public but aren't watched: reported by the sender as schema.changed (covered=false).
create or replace function breachbell.uncovered_tables() returns table (name text)
language sql stable
set search_path = ''
as $$
  select n.nspname || '.' || c.relname
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where c.relkind = 'r'
    and n.nspname = 'public'
    and not exists (select 1 from breachbell.watched w where w.table_name = c.oid);
$$;

-- Tables in public with row level security switched off (Supabase-style exposure): config.changed rls_disabled.
create or replace function breachbell.rls_off_tables() returns table (name text)
language sql stable
set search_path = ''
as $$
  select n.nspname || '.' || c.relname
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where c.relkind = 'r' and n.nspname = 'public' and not c.relrowsecurity;
$$;

revoke all on all functions in schema breachbell from public;
