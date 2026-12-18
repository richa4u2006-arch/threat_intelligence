-- Apply after feeds.sql. Only the local backend needs access.
create or replace view classroom.ip_addresses with (security_invoker=true) as
  select indicator as ip_address from classroom.threat_indicators where kind='ip_addresses';
create or replace view classroom.domains with (security_invoker=true) as
  select indicator as domain from classroom.threat_indicators where kind='domains';
create or replace view classroom.file_hashes with (security_invoker=true) as
  select indicator as sha256 from classroom.threat_indicators where kind='files';
create table if not exists classroom.c2_listings (
  published date not null, indicator text not null, country text, tag text,
  primary key (published, indicator)
);
alter table classroom.c2_listings enable row level security;
alter table classroom.c2_listings add column if not exists inbound text,
  add column if not exists outbound text, add column if not exists scan_time text;
create index if not exists c2_country_day on classroom.c2_listings(country, published desc, indicator);
create index if not exists c2_tag_day on classroom.c2_listings(tag, published desc, indicator);
revoke all on classroom.ip_addresses, classroom.domains, classroom.file_hashes,
  classroom.c2_listings from public, anon, authenticated;
create index if not exists threat_recent_idx on classroom.threat_sources(imported_at desc,indicator,source);
create index if not exists threat_kind_idx on classroom.threat_indicators(kind,indicator);
create index if not exists threat_dated_idx on classroom.threat_sources
  (coalesce(last_seen, first_seen, imported_at) desc, indicator, source);
create index if not exists threat_feed_dated_idx on classroom.threat_sources
  (source, coalesce(last_seen, first_seen, imported_at) desc, indicator);
create index if not exists c2_ip_recent_idx on classroom.c2_listings(indicator, published desc);

-- Seven UTC days. One retained version per source, indicator and evidence day.
create table if not exists classroom.feed_events (
  source text not null, indicator text not null, kind text not null,
  category text, family text, confidence smallint, first_seen timestamptz,
  last_seen timestamptz, imported_at timestamptz, published date, country text,
  inbound text, outbound text, scan_time text, event_at timestamptz not null,
  event_day date generated always as ((event_at at time zone 'UTC')::date) stored,
  primary key (source,indicator,event_day)
);
create table if not exists classroom.feed_days (
  day date primary key, total integer not null, imports integer not null
);
alter table classroom.feed_events enable row level security;
alter table classroom.feed_days enable row level security;
revoke all on classroom.feed_events,classroom.feed_days from public,anon,authenticated;
create index if not exists events_recent on classroom.feed_events(event_at desc,indicator,source);
create index if not exists events_kind on classroom.feed_events(kind,event_at desc,indicator,source);
create index if not exists events_source on classroom.feed_events(source,event_at desc,indicator);
create index if not exists events_import on classroom.feed_events(imported_at desc,indicator,source);
create or replace function classroom.capture_events(feed text) returns void
language plpgsql security invoker set search_path='' as $$
declare
  today date := (now() at time zone 'UTC')::date;
  cutoff timestamptz := (today-6)::timestamp at time zone 'UTC';
begin
  delete from classroom.feed_events where event_at < cutoff;
  if feed is null or feed <> 'Criminal IP C2 Daily' then
    insert into classroom.feed_events as e
      (source,indicator,kind,category,family,confidence,first_seen,last_seen,imported_at,event_at)
    select s.source,s.indicator,i.kind,s.category,s.family,s.confidence,s.first_seen,s.last_seen,
      s.imported_at,coalesce(s.last_seen,s.first_seen,s.imported_at)
    from classroom.threat_sources s join classroom.threat_indicators i using(indicator)
    where s.source <> 'Criminal IP C2 Daily'
      and (feed is null or (s.source=feed and s.imported_at=now()))
      and coalesce(s.last_seen,s.first_seen,s.imported_at) between cutoff and now()
    on conflict(source,indicator,event_day) do update set
      category=excluded.category,family=excluded.family,confidence=excluded.confidence,
      first_seen=excluded.first_seen,last_seen=excluded.last_seen,
      imported_at=excluded.imported_at,event_at=excluded.event_at
    where e.imported_at < excluded.imported_at;
  end if;
  if feed is null or feed='Criminal IP C2 Daily' then
    insert into classroom.feed_events as e
      (source,indicator,kind,family,published,country,inbound,outbound,scan_time,event_at)
    select 'Criminal IP C2 Daily',indicator,'ip_addresses',tag,published,country,
      inbound,outbound,scan_time,published::timestamp at time zone 'UTC'
    from classroom.c2_listings where published between today-6 and today
    on conflict(source,indicator,event_day) do update set
      family=excluded.family,country=excluded.country,inbound=excluded.inbound,
      outbound=excluded.outbound,scan_time=excluded.scan_time
    where (e.family,e.country,e.inbound,e.outbound,e.scan_time) is distinct from
      (excluded.family,excluded.country,excluded.inbound,excluded.outbound,excluded.scan_time);
  end if;
  delete from classroom.feed_days where day < today-6;
  insert into classroom.feed_days(day,total,imports)
    select event_day,count(*),count(*) filter(where published is null and first_seen is null and last_seen is null)
    from classroom.feed_events group by event_day
    on conflict(day) do update set total=excluded.total,imports=excluded.imports;
end $$;
create or replace function classroom.after_feed_sync() returns trigger
language plpgsql security invoker set search_path='' as $$
begin
  perform classroom.capture_events(new.source);
  return new;
end $$;
revoke all on function classroom.capture_events(text),classroom.after_feed_sync() from public,anon,authenticated;
create or replace trigger dashboard_sync after insert on classroom.feed_sync_logs
  for each row when (new.success) execute function classroom.after_feed_sync();
select classroom.capture_events(null);
