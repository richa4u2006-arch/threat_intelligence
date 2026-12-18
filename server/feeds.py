"""Fixed, read-only sources. No request values enter the importer."""
import asyncio
import csv
import io
from datetime import datetime, timedelta, timezone
import json
import os
import re
import zipfile
from pathlib import Path

from dotenv import load_dotenv
from fastapi import HTTPException
import httpx
try:
    import psycopg
except ImportError:
    from . import pgcompat as psycopg

from .indicators import target
from . import providers

FOX = "ThreatFox feed"
IPS = "IPsum"
MB = "MalwareBazaar feed"
HAUS = "URLhaus"
TIF = "HaGeZi TIF Mini"
CIP = "Criminal IP C2 Daily"
HOURS = {FOX: 6, MB: 6, HAUS: 6, IPS: 24, TIF: 24, CIP: 24}
SOURCES = {"files": (FOX, MB), "ip_addresses": (IPS, CIP), "domains": (FOX, HAUS, TIF)}
CONTEXT = {IPS: "Present in three or more IPsum lists",
           CIP: "Exact IP in Criminal IP's 30-day C2 sample",
           HAUS: "Host associated with a malware URL in the URLhaus host list",
           TIF: "Exact domain in the HaGeZi threat list"}
URLS = {FOX: "https://threatfox-api.abuse.ch/api/v1/",
        CIP: "https://codeload.github.com/criminalip/C2-Daily-Feed/zip/refs/heads/main",
        MB: "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        HAUS: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/hostfile.txt",
        TIF: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
        IPS: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"}


def flat_records(source, body):
    lines = io.StringIO(body.decode("utf-8-sig"))
    if source == MB:
        for fields in csv.reader(lines, skipinitialspace=True):
            if len(fields) >= 9 and not fields[0].startswith("#"):
                yield dict(ioc_type="sha256_hash", ioc=fields[1], first_seen=fields[0],
                           malware_printable=fields[8], threat_type_desc="Malware sample hash")
        return
    for line in lines:
        if not line.strip() or line.startswith(("#","!")):
            continue
        parts = line.split()
        if source == HAUS:
            if len(parts)!=2 or parts[0] not in ("127.0.0.1","0.0.0.0"):
                continue
        elif len(parts)!=1:
            continue
        yield dict(ioc=parts[-1], ioc_type="ip" if source == IPS else "domain")


class DailyRows(list):
    def __init__(self, records, listings):
        super().__init__(records)
        self.listings = listings


def criminal_ip(body, today):
    # GitHub moves earlier releases into monthly directories. Never extract files.
    try:
        archive = zipfile.ZipFile(io.BytesIO(body))
    except zipfile.BadZipFile as error:
        raise ValueError("Invalid daily archive") from error
    rows = {}
    listings = {}
    with archive:
        files = {}
        for item in archive.infolist():
            match = re.fullmatch(r"C2-Daily-Feed-main/(?:[0-9-]+/)?(\d{4}-\d{2}-\d{2})\.csv", item.filename)
            if match:
                day = match[1]
                if day in files:
                    raise ValueError("Duplicate daily file")
                files[day] = item
        end = today if today.isoformat() in files else today - timedelta(days=1)
        for offset in reversed(range(30)):
            day = (end - timedelta(days=offset)).isoformat()
            item = files.get(day)
            if not item or item.file_size > 256_000:
                raise ValueError("Incomplete daily archive")
            with archive.open(item) as stream:
                data = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig"), strict=True)
                if next(data, []) != ["IP","Target C2","OpenPorts","Score(Inbound/Outbound)","Country","Scan Time"]:
                    raise ValueError("Unexpected daily header")
                count = 0
                for address, tag, _, scores, country, scan in data:
                    kind, value = target(address.strip())
                    if kind != "ip_addresses":
                        raise ValueError("Expected a public IP")
                    # Publisher does not specify a time zone. Keep the printed time verbatim.
                    datetime.strptime(scan, "%Y-%m-%d %H:%M:%S")
                    country = country.strip().upper()
                    pair = scores.split("/")
                    inbound, outbound = map(providers.label, pair) if len(pair) == 2 else (None, None)
                    listings[day,value] = (country if re.fullmatch("[A-Z]{2}",country) else None,
                                           providers.label(tag), inbound, outbound, scan)
                    rows[value] = (value, kind, f"Listed {day}, scan {scan} (zone unspecified)",
                                   providers.label(tag), None, None, None)
                    count += 1
                if count < 50:
                    raise ValueError("Partial daily file")
    return DailyRows(rows.values(), listings)


def parse(source, body):
    if source == CIP:
        return criminal_ip(body, datetime.now(timezone.utc).date())
    if source == FOX:
        payload = json.loads(body)
        if payload.get("query_status") != "ok" or not isinstance(payload.get("data"), list):
            raise ValueError
        records = payload["data"]
    else:
        records = flat_records(source, body)
    rows = {}
    for item in records:
        # Never promote an ip:port or path-specific URL to a host finding.
        kind = {"domain": "domains", "sha256_hash": "files", "ip": "ip_addresses"}.get(item.get("ioc_type"))
        if not kind or (source == IPS) != (kind == "ip_addresses"):
            continue
        try:
            actual, value = target(item["ioc"].lower())
            if kind != actual:
                continue
            first, last = [providers.instant(item.get(key)) for key in ("first_seen", "last_seen")]
            if source in (FOX,MB) and not first:
                continue
            if last and last < first:
                continue
            confidence = item.get("confidence_level")
            if type(confidence) != int or not 0 <= confidence <= 100:
                confidence = None
            if value in rows and (rows[value][-1] or rows[value][-2] or 0) >= (last or first or 0):
                continue
            rows[value] = (value, kind, providers.label(item.get("threat_type_desc")),
                           providers.label(item.get("malware_printable")), confidence, first, last)
        except (HTTPException, KeyError, ValueError, TypeError, AttributeError, OverflowError):
            continue
    if not rows or len(rows) > 200000:
        raise ValueError("Empty or oversized snapshot")
    return rows.values()


def download(source):
    options = {}
    if source == FOX:
        options = dict(headers={"Auth-Key": os.environ["ABUSECH_AUTH_KEY"]},
                       json={"query": "get_iocs", "days": 7})
    url = URLS[source].format(key=os.getenv("ABUSECH_AUTH_KEY"))
    with httpx.stream("POST" if source == FOX else "GET", url,
                      timeout=20, trust_env=False, follow_redirects=False, **options) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > 24_000_000:
                raise ValueError("Feed too large")
        return parse(source, body)


def replace_snapshot(db, source, rows):
    with db.cursor() as cursor:
        # Reserve room for indexes, temporary data and other project tables.
        size = db.execute("select pg_database_size(current_database())").fetchone()[0]
        if size + len(rows)*900 > 350_000_000:
            raise ValueError("Storage guard")
        cursor.execute("set local statement_timeout = '45s'")
        if source == CIP and cursor.execute("select to_regclass('classroom.c2_listings')").fetchone()[0]:
            cursor.execute("delete from classroom.c2_listings")
            with cursor.copy("""copy classroom.c2_listings
                    (published,indicator,country,tag,inbound,outbound,scan_time) from stdin""") as stream:
                for key, facts in rows.listings.items():
                    stream.write_row((*key, *facts))
        cursor.execute("""create temporary table incoming (
            value text, kind text, category text, family text, confidence smallint,
            first_stamp float8, last_stamp float8) on commit drop""")
        with cursor.copy("copy incoming from stdin") as stream:
            for row in rows:
                stream.write_row(row)
        cursor.execute("analyze incoming")
        cursor.execute("""insert into classroom.threat_indicators
                          select value, kind from incoming on conflict do nothing""")
        cursor.execute("""delete from classroom.threat_sources s where source=%s
                          and not exists (select 1 from incoming where value=s.indicator)""", (source,))
        cursor.execute("""insert into classroom.threat_sources as s
                          select %s, value, category, family, confidence,
                          to_timestamp(first_stamp), to_timestamp(last_stamp), now() from incoming
                          on conflict (indicator,source) do update set category=excluded.category,
                          family=excluded.family,confidence=excluded.confidence,first_seen=excluded.first_seen,
                          last_seen=excluded.last_seen,imported_at=now()
                          where (s.category,s.family,s.confidence,s.first_seen,s.last_seen) is distinct from
                          (excluded.category,excluded.family,excluded.confidence,excluded.first_seen,excluded.last_seen)
                          """, (source,))
        cursor.execute("""delete from classroom.threat_indicators i where not exists
                          (select 1 from classroom.threat_sources s where s.indicator=i.indicator)""")
        cursor.execute("delete from classroom.feed_sync_logs where synced_at < now() - interval '30 days'")
        if db.execute("select pg_database_size(current_database())").fetchone()[0] > 350_000_000:
            raise ValueError("Storage guard")


def sync(dsn, sources=None):
    for source, hours in HOURS.items():
        if sources is not None and source not in sources:
            continue
        if source in (FOX,MB,HAUS) and not os.getenv("ABUSECH_AUTH_KEY"):
            continue
        with psycopg.connect(dsn, connect_timeout=6, prepare_threshold=None) as db:
            if not db.execute("select pg_try_advisory_xact_lock(681027)").fetchone()[0]:
                continue
            previous = db.execute("""select now()-synced_at,success from classroom.feed_sync_logs
                where source=%s order by synced_at desc limit 1""", (source,)).fetchone()
            if previous and previous[0] < timedelta(hours=hours if previous[1] else 1):
                continue
            try:
                rows = download(source)
                prior = db.execute("""select total from classroom.feed_sync_logs where source=%s
                                      and success order by synced_at desc limit 1""", (source,)).fetchone()
                if prior and len(rows) < prior[0] * 0.25:
                    raise ValueError("Unexpected feed shrinkage")
                with db.transaction():
                    replace_snapshot(db, source, rows)
                success, total = True, len(rows)
            except Exception as error:
                print(source, "refresh failed", type(error).__name__, flush=True)
                success, total = False, 0
            db.execute("insert into classroom.feed_sync_logs(source,success,total) values (%s,%s,%s)",
                       (source, success, total))
            print(source, "imported", total, flush=True)


async def scheduler(dsn):
    while True:
        try:
            await asyncio.to_thread(sync, dsn)
        except ((psycopg.Error,) if psycopg else ()):
            print("Feed database unavailable. Check feeds.sql and connection.", flush=True)
        await asyncio.sleep(900)


# Only transfer exact matches and one health timestamp per source.
QUERY = """
    with snapshots as (
        select source, max(synced_at) as updated from classroom.feed_sync_logs
        where success group by source
    )
    select l.source, updated, s.indicator, s.category, s.family, s.confidence, s.first_seen, s.last_seen
    from snapshots l left join classroom.threat_sources s
    on s.source=l.source and s.indicator=any(%s)
"""


def lookup(pool, values):
    snapshots, matches = {}, {}
    with pool.connection(timeout=3) as db:
        with db.pipeline():
            db.execute("set local statement_timeout = '3s'")
            result = db.execute(QUERY, (values,))
            db.commit()
        for source, updated, value, *facts in result:
            snapshots[source] = updated
            if value:
                matches[source,value] = facts
    now = datetime.now(timezone.utc)
    return {value: [evidence(source, now, snapshots.get(source), matches.get((source,value)))
                    for source in SOURCES[target(value)[0]]] for value in values}


def evidence(source, now, updated, match):
    if not updated or not timedelta() <= now-updated < timedelta(hours=HOURS[source]*2):
        row = providers.missing(source, "Unavailable")
    elif not match:
        row = providers.missing(source)
        row["fact"] = "No match in this feed snapshot"
    else:
        category, family, confidence, first, last = match
        if source in CONTEXT:
            row = providers.record(source, CONTEXT[source] + ". Context only.", status="Context")
            if source == CIP:
                row["classification"] = providers.clean_fields({"Feed details": category, "C2 tag": family})
        else:
            row = providers.dated(source, "Exact malware-associated feed match", "strong", (last or first).timestamp())
            row["classification"] = providers.clean_fields({"Threat": category, "Family": family,
                "Feed confidence": f"{confidence}%" if confidence is not None else None})
            row["events"] = {k: v.timestamp() for k,v in (("First seen",first),("Last seen",last)) if v}
        row["match"] = True
    if updated:
        row["snapshot"] = updated.timestamp()
    row["feed"] = True
    return row


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--criminal-ip-only", action="store_true")
    parser.add_argument("--github-only", action="store_true")
    args = parser.parse_args()
    load_dotenv(Path(__file__).resolve().parents[1]/".env", interpolate=False)
    sync(os.environ["DATABASE_URL"], [CIP,IPS,TIF] if args.github_only else [CIP] if args.criminal_ip_only else None)
