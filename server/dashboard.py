"""Local dashboard. Never persist queries or send indicators to third parties."""
from datetime import date, datetime, timezone, timedelta
from time import monotonic
from typing import Literal
try:
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import PoolTimeout
    PG_ERRORS = (psycopg.Error, PoolTimeout)
except ImportError:
    from . import pgcompat as psycopg
    from .pgcompat import PoolTimeout, dict_row
    PG_ERRORS = (psycopg.Error, PoolTimeout)
from pydantic import BaseModel, Field
from fastapi import HTTPException
from . import feeds


class Slice(BaseModel):
    field: Literal["country", "tag", "repeat"]
    value: str | None = Field(default=None, max_length=140)
    start: date
    end: date


class Filter(BaseModel):
    day: date | None = None
    window: Literal["24h","7d","today"] = "24h"
    basis: Literal["feed", "import", "dated"] = "feed"
    severity: Literal["","Critical","High","Moderate","Context only","Unknown"] = ""
    family: str = Field(default="", max_length=140)
    listing: Slice | None = None
    query: str = Field(default="", max_length=253)
    kind: Literal["", "ip_addresses", "files", "domains"] = ""
    source: str = Field(default="", max_length=64)
    page: int = Field(default=0, ge=0, le=20000)


def health(logs, now):
    result = []
    for name, hours in feeds.HOURS.items():
        latest, success, total = logs.get(name, (None, None, None))
        state = "Unavailable"
        if latest and timedelta() <= now-latest < timedelta(hours=hours*2):
            state = "Current" if success else "Retrying"
        result.append(dict(name=name, hours=hours, updated=latest, total=total, state=state))
    return result


_totals = None


def summary(cursor, span=7):
    global _totals
    cursor.execute("""select source, max(synced_at) filter(where success) as updated,
        (array_agg(success order by synced_at desc))[1] as ok,
        (array_agg(total order by synced_at desc) filter(where success))[1] as total
        from classroom.feed_sync_logs group by source""")
    now = datetime.now(timezone.utc)
    logs = {r["source"]:(r["updated"],r["ok"],r["total"]) for r in cursor}
    status = health(logs, now)
    # Feed writes and their success timestamps commit atomically. Cache only aggregates.
    revision = {name: info[0] for name,info in logs.items()}
    cache = _totals
    if cache and cache[0] == revision and monotonic() < cache[1]:
        counts = cache[2]
    else:
        cursor.execute("select kind,count(*) as n from classroom.threat_indicators group by kind")
        counts = {r["kind"]: r["n"] for r in cursor}
        _totals = revision, monotonic()+300, counts
    cursor.execute("""with daily as (
        select published, indicator, country, tag,
        lag(published) over(partition by indicator order by published) as prior
        from classroom.c2_listings)
        select published, count(*) as n,
        count(*) filter(where prior = published-1) as repeated
        from daily group by published order by published""")
    history = cursor.fetchall()
    start = now.date()-timedelta(days=span-1)
    days = [d for d in history if d["published"] >= start]
    comparisons = [d for i,d in enumerate(history) if i and d["published"] >= start
                   and history[i-1]["published"] == d["published"] - timedelta(days=1)]
    cursor.execute("""select %s::date - i as day, total, imports
        from generate_series(0,6) i left join classroom.feed_days d on d.day = %s::date-i
        order by i""",(now.date(),now.date()))
    timeline = cursor.fetchall()
    cursor.execute("""with ranked as (
         select country, published, indicator, count(*) over(partition by country) as n,
              row_number() over(partition by country order by published desc, indicator) as rn
         from classroom.c2_listings where published >= %s)
         select country, published, indicator, n from ranked where rn=1
         order by n desc, country limit 24""", (start,))
    pins = cursor.fetchall()
    cursor.execute("""select tag,count(*) as n from classroom.c2_listings
        where published >= %s group by tag order by n desc,tag limit 6""", (start,))
    return dict(counts=counts, feeds=status, days=days, comparisons=comparisons,timeline=timeline,
                pins=pins, tags=cursor.fetchall(), span=span, checked=now)


def bounds(filters, now):
    if filters.day:
        if not now.date()-timedelta(days=6) <= filters.day <= now.date():
            raise HTTPException(422)
        start = datetime.combine(filters.day, datetime.min.time(), tzinfo=timezone.utc)
        return start, start + timedelta(days=1)
    if filters.window == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0), now
    if filters.window == "7d":
        return now.replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=6),now
    return now-timedelta(days=1),now


# Source assessments remain independent of the checker's verdict.
# Lower Criminal IP ratings cannot establish safety on their own.
RATING_MAP = {"Critical":"Critical", "Dangerous":"High", "Moderate":"Moderate"}
CONTEXT_REASONS = {
    feeds.HAUS: "URLhaus listed this host in connection with a malware URL. The host list gives no severity for the whole domain.",
    feeds.TIF: "HaGeZi included this exact domain in its threat list without an individual risk rating.",
    feeds.IPS: "IPsum level 3 indicates inclusion in at least three lists. No individual severity is supplied.",
}


def explain(row):
    source = row["source"]
    if row["assessment"] == "Unknown":
        if not row["fresh"]:
            return "No successful sync within two refresh intervals. Only historical evidence is available."
        if source not in row["matches"]:
            return "This historical listing is absent from the current snapshot. It cannot support a current priority."
        return "The source supplied no usable dated warning or directional rating."
    if source == feeds.CIP:
        if row["assessment"] == "Context only":
            return "This IP appeared in the C2 sample. A lower directional score alone cannot establish safety."
        directions = [label for label in ("inbound","outbound")
                      if RATING_MAP.get(row[label]) == row["assessment"]]
        return (f"Criminal IP rated {' and '.join(directions)} traffic {row[directions[0]]}. "
                "The stronger direction sets this listing’s review priority.")
    if source in CONTEXT_REASONS:
        return CONTEXT_REASONS[source]
    subject = "SHA-256" if row["kind"]=="files" else "domain"
    return f"Exact {subject} match in the current {source} with a dated malware report. Policy 0.2 assigns High review priority. Confidence is separate."


def records(cursor, filters):
    now = datetime.now(timezone.utc)
    if filters.source and filters.source not in feeds.HOURS:
        raise HTTPException(422)
    start,end = bounds(filters,now)
    scope = filters.listing
    if scope:
        if not now.date()-timedelta(days=6) <= scope.start <= scope.end <= now.date():
            raise HTTPException(422)
        start = datetime.combine(scope.start,datetime.min.time(),tzinfo=timezone.utc)
        end = datetime.combine(scope.end,datetime.min.time(),tzinfo=timezone.utc)+timedelta(days=1)
    cursor.execute("""select source,max(synced_at) as updated from classroom.feed_sync_logs
                      where success group by source""")
    latest = {r["source"]:r["updated"] for r in cursor}
    fresh = [name for name,hours in feeds.HOURS.items() if name in latest and
             timedelta() <= now-latest[name] < timedelta(hours=2*hours)]
    args = dict(start=start,end=end,fresh=fresh,fox=feeds.FOX,mb=feeds.MB,cip=feeds.CIP,
                context=list(CONTEXT_REASONS),offset=filters.page*12)
    conditions = ["e.event_at >= %(start)s","e.event_at < %(end)s"]
    if filters.basis=="dated":
        conditions.append("(e.published is not null or e.last_seen is not null or e.first_seen is not null)")
    elif filters.basis=="import":
        conditions.append("e.published is null and e.first_seen is null and e.last_seen is null")
    for col,value in (("kind",filters.kind),("source",filters.source)):
        if value:
            conditions.append(f"e.{col} = %({col})s")
            args[col]=value
    for col,value in (("indicator",filters.query),("family",filters.family)):
        if value.strip():
            conditions.append(f"strpos(lower(e.{col}),%({col})s)>0")
            args[col]=value.strip().lower()
    if scope:
        conditions.append("e.source=%(cip)s")
        if scope.field=="repeat":
            conditions.append("""exists (select 1 from classroom.c2_listings c
                where c.indicator=e.indicator and c.published=e.published-1)""")
        else:
            field = "country" if scope.field=="country" else "family"
            conditions.append(f"e.{field} is not distinct from %(value)s::text")
            args["value"]=scope.value
    case = """case
        when not (e.source=any(%(fresh)s::text[])) then 'Unknown'
        when e.source=any(%(context)s::text[]) then 'Context only'
        when e.source in (%(fox)s,%(mb)s) and coalesce(e.last_seen,e.first_seen)
          between now()-interval '30 days' and now()
          and exists(select 1 from classroom.threat_sources s where s.source=e.source
          and s.indicator=e.indicator) then 'High'
        when e.source=%(cip)s then case """
    for rating, band in RATING_MAP.items():
        case += f"when '{rating}' in (e.inbound,e.outbound) then '{band}' "
    case += """when e.inbound is not null or e.outbound is not null then 'Context only'
             else 'Unknown' end else 'Unknown' end"""
    if filters.severity:
        if filters.severity in ("Critical","Moderate"):
            conditions.append("e.source=%(cip)s")
        elif filters.severity=="High":
            conditions.append("e.source in (%(cip)s,%(fox)s,%(mb)s)")
        elif filters.severity=="Unknown":
            args["eligible"] = [name for name in feeds.HOURS
                                if name not in CONTEXT_REASONS or name not in fresh]
            conditions.append("e.source=any(%(eligible)s::text[])")
        conditions.append("("+case+")=%(band)s")
        args["band"]=filters.severity
    cursor.execute("select e.*, "+case+" as assessment from classroom.feed_events e where "+
        " and ".join(conditions)+" order by e.event_at desc,e.indicator,e.source limit 13 offset %(offset)s",args)
    rows=cursor.fetchall()
    if rows:
        cursor.execute("""select indicator,array_agg(source order by source) sources
            from classroom.threat_sources where indicator=any(%s) group by indicator""",
            ([r["indicator"] for r in rows[:12]],))
        matches={r["indicator"]:r for r in cursor}
    for row in rows[:12]:
        row["date_basis"] = ("Published" if row["published"] else "Last seen" if row["last_seen"]
                             else "First seen" if row["first_seen"] else "Imported")
        match=matches.get(row["indicator"],{})
        row["matches"]=match.get("sources",[])
        row["synced"]=latest.get(row["source"])
        row["fresh"]=row["source"] in fresh
        row["reason"]=explain(row)
        row.pop("event_at")
    return dict(rows=rows[:12],more=len(rows)>12)


def read(pool, filters=None, span=7):
    try:
        with pool.connection(timeout=5) as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute("set transaction isolation level repeatable read, read only")
            cur.execute("set local statement_timeout='5s'")
            return summary(cur, span) if filters is None else records(cur, filters)
    except PG_ERRORS:
        raise HTTPException(503, "Dashboard data unavailable") from None
