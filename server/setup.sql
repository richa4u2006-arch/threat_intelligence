-- Run once in the Supabase SQL Editor. Re-running preserves the counter.
create schema if not exists classroom;
revoke all on schema classroom from public, anon, authenticated;

create table if not exists classroom.usage (
    id smallint primary key check (id = 1),
    date_utc date not null,
    calls integer not null default 0 check (calls >= 0),
    last_call timestamptz
);

-- The second timestamp keeps the provider cooldown separate from the overall counter.
alter table classroom.usage add column if not exists last_vt timestamptz;

-- Only the backend database connection needs access.
alter table classroom.usage enable row level security;
revoke all on classroom.usage from public, anon, authenticated;
comment on table classroom.usage is 'One shared quota for TrustIssues. No search history.';
comment on column classroom.usage.date_utc is 'UTC day of the counter. Resets on the first eligible check of a new day.';
comment on column classroom.usage.calls is 'Checks accepted on this day, including checks where providers later failed.';
comment on column classroom.usage.last_call is 'Time of the last accepted check, used for the shared cooldown.';

insert into classroom.usage (id, date_utc)
values (1, (now() at time zone 'UTC')::date)
on conflict (id) do nothing;
