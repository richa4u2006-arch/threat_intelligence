-- Apply after setup.sql. Only public feed records and aggregate import health.
create table if not exists classroom.threat_indicators (
  indicator text primary key check (length(indicator) between 1 and 253),
  kind text not null check (kind in ('domains','files','ip_addresses'))
);
create table if not exists classroom.threat_sources (
  source text not null,
  indicator text references classroom.threat_indicators,
  category text, family text, confidence smallint check (confidence between 0 and 100),
  first_seen timestamptz, last_seen timestamptz,
  imported_at timestamptz not null,
  primary key (indicator, source)
);
create index if not exists feed_source_idx on classroom.threat_sources(source);
create table if not exists classroom.feed_sync_logs (
  source text not null, synced_at timestamptz not null default now(),
  total integer not null, success boolean not null,
  primary key (source, synced_at)
);
alter table classroom.threat_indicators enable row level security;
alter table classroom.threat_sources enable row level security;
alter table classroom.feed_sync_logs enable row level security;
revoke all on classroom.threat_indicators, classroom.threat_sources, classroom.feed_sync_logs
from public, anon, authenticated;
