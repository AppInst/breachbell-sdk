-- Ships breachbell.outbox to BreachBell every minute. Requires pg_cron and pg_net (both available on Supabase).
-- Run after breachbell_audit.sql.
--
-- Before running, store your SECRET ingest key (bb_sec_…) in Vault (Supabase: Project Settings → Vault, or SQL):
--   select vault.create_secret('bb_sec_…', 'breachbell_ingest_key');
-- Without Vault, use breachbell.set_key('bb_sec_…') instead (stored in a table only the owner can read).
--
-- Optional: point at a different endpoint
--   select breachbell.set_endpoint('https://breachbell.dev/api/public/ingest/v1/events');

create extension if not exists pg_net;
create extension if not exists pg_cron;

create table if not exists breachbell.settings (
  name text primary key,
  value text not null
);
revoke all on breachbell.settings from public;
alter table breachbell.settings enable row level security;

create or replace function breachbell.set_endpoint(url text) returns void
language sql set search_path = '' as $$
  insert into breachbell.settings (name, value) values ('endpoint', url)
  on conflict (name) do update set value = excluded.value;
$$;

create or replace function breachbell.set_key(key text) returns void
language plpgsql set search_path = '' as $$
begin
  if key !~ '^bb_sec_[0-9a-f]{32}$' then
    raise exception 'BreachBell: expected a secret ingest key (bb_sec_ followed by 32 hex characters)';
  end if;
  insert into breachbell.settings (name, value) values ('key', key)
  on conflict (name) do update set value = excluded.value;
end;
$$;

create or replace function breachbell.ingest_key() returns text
language plpgsql stable security definer set search_path = '' as $$
declare
  k text;
begin
  begin
    execute 'select decrypted_secret from vault.decrypted_secrets where name = $1 limit 1' into k using 'breachbell_ingest_key';
  exception when others then
    k := null; -- no Vault
  end;
  if k is null then
    select value into k from breachbell.settings where name = 'key';
  end if;
  return k;
end;
$$;

-- Remembers which pg_net request carried each row, so failed deliveries are retried on the next run.
alter table breachbell.outbox add column if not exists request_id bigint;

-- Sends up to 500 unsent events plus a heartbeat (every minute) and coverage/config findings (every 15 minutes).
-- Safe to run concurrently: rows are claimed with SKIP LOCKED.
create or replace function breachbell.ship() returns integer
language plpgsql security definer set search_path = '' as $$
declare
  k text := breachbell.ingest_key();
  url text := coalesce((select value from breachbell.settings where name = 'endpoint'),
                       'https://breachbell.dev/api/public/ingest/v1/events');
  ids bigint[];
  events jsonb;
  req bigint;
  t record;
begin
  if k is null then
    raise warning 'BreachBell: no ingest key configured; outbox not sent';
    return 0;
  end if;

  -- Retry rows whose earlier delivery failed, timed out, or never got an answer within 10 minutes.
  begin
    update breachbell.outbox o set sent_at = null, request_id = null
    where o.request_id is not null
      and (
        exists (select 1 from net._http_response r
                where r.id = o.request_id and (r.timed_out or r.status_code is distinct from 202)
                  and coalesce(r.status_code, 0) not in (400, 401, 413, 415, 422))
        or (o.sent_at < now() - interval '10 minutes'
            and not exists (select 1 from net._http_response r where r.id = o.request_id))
      );
  exception when others then
    null; -- pg_net response table not readable: deliveries are best-effort
  end;

  perform breachbell.enqueue('heartbeat', jsonb_build_object('component', 'database'), '{}'::jsonb);
  if extract(minute from now())::int % 15 = 0 then
    for t in select name from breachbell.uncovered_tables() loop
      perform breachbell.enqueue('schema.changed', jsonb_build_object('name', t.name, 'objectType', 'table', 'covered', false), '{}'::jsonb);
    end loop;
    for t in select name from breachbell.rls_off_tables() loop
      perform breachbell.enqueue('config.changed', jsonb_build_object('kind', 'rls_disabled', 'target', t.name), '{}'::jsonb);
    end loop;
  end if;

  with batch as (
    select id from breachbell.outbox
    where sent_at is null
    order by id
    limit 500
    for update skip locked
  ), claimed as (
    update breachbell.outbox o set sent_at = now()
    from batch where o.id = batch.id
    returning o.id, o.event
  )
  select array_agg(id order by id), jsonb_agg(event order by id) into ids, events from claimed;

  if ids is null then
    return 0;
  end if;

  select net.http_post(
    url := url,
    headers := jsonb_build_object('Content-Type', 'application/json', 'Authorization', 'Bearer ' || k, 'X-BreachBell-SDK', 'postgres/0.1.0'),
    body := jsonb_build_object('events', events),
    timeout_milliseconds := 10000
  ) into req;
  update breachbell.outbox set request_id = req where id = any (ids);

  -- Keep a day of delivered history for troubleshooting.
  delete from breachbell.outbox where sent_at < now() - interval '1 day';
  return array_length(ids, 1);
end;
$$;
revoke all on function breachbell.ship() from public;

select cron.schedule('breachbell-ship', '* * * * *', $$select breachbell.ship()$$);
