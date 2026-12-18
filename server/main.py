import os, asyncio, time
from threading import Lock
from dotenv import load_dotenv
from .indicators import target
from . import providers, feeds, dashboard
from contextlib import asynccontextmanager
try:
    import psycopg
    from psycopg_pool import ConnectionPool
    PG_ERRORS = (psycopg.Error, TimeoutError)
except ImportError:
    from . import pgcompat as psycopg
    from .pgcompat import ConnectionPool, PoolTimeout
    PG_ERRORS = (psycopg.Error, PoolTimeout, TimeoutError)
from math import ceil
from datetime import datetime, timezone, timedelta
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict

load_dotenv(Path(__file__).resolve().parents[1]/".env",interpolate=False)
DB = os.getenv("DATABASE_URL")
DAILY_LIMIT = int(os.getenv("DAILY_CHECK_LIMIT") or "40")
if not 1 <= DAILY_LIMIT <= 200:
    raise ValueError("DAILY_CHECK_LIMIT must be between 1 and 200")
MODE=os.getenv("ENABLE_LIVE","off")
LIVE=MODE=="local" or (MODE=="yes" and bool(DB))
FEEDS=bool(LIVE and DB and os.getenv("ENABLE_FEEDS")=="1")
pool = None

@asynccontextmanager
async def lifespan(app):
    global pool
    if DB and LIVE:
        if ConnectionPool is None:
            raise RuntimeError("PostgreSQL driver unavailable (psycopg/libpq blocked or missing). Clear DATABASE_URL for live-only checks or install signed libpq.dll.")
        pool = ConnectionPool(DB, min_size=1, max_size=3, max_waiting=8, timeout=3,
                              kwargs={"connect_timeout":4,"prepare_threshold":None}, open=True)
    task = asyncio.create_task(feeds.scheduler(DB)) if FEEDS else None
    try:
        yield
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
        if pool:
            pool.close()
            pool = None

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
RATINGS = [
    ("Critical","Very strong evidence of risk. Avoid interaction and contact your security team."),
    ("High","A significant warning was reported. Avoid interaction and verify through a trusted channel."),
    ("Moderate","A source raised a concern. Pause and verify the request independently."),
    ("Low","Limited evidence suggests lower risk. Verify sensitive requests independently."),
    ("Unknown","Insufficient current evidence. Use a trusted alternative or check again later.")
]

def priority(row):
    """Policy 0.2. Rank current warnings without treating engines as independent."""
    if row["status"] != "Report" or row["stale"]:
        return None
    if row["name"] == providers.VT:
        counts = row.get("counts")
        if not counts:
            return None
        weight = counts["malicious"] + 0.5 * counts["suspicious"]
        if not weight:
            return 10 if counts["harmless"] >= 5 else None
        # Diminishing returns on volume, plus a smaller, smoothed verdict share.
        volume = 55 * weight / (weight + 6)
        share = 20 * weight / (weight + counts["harmless"] + 5)
        return round(25 + volume + share)
    if row["name"] == providers.ABUSE:
        confidence = row.get("confidence")
        return round(25 + 0.65 * confidence) if confidence else None
    if row["name"] in (providers.FOX, providers.BAZAAR, providers.GOOGLE, feeds.FOX, feeds.MB) and row["signal"] == "strong":
        return 80
    return None

def rating(score):
    if score is None: return 5
    if score >= 85: return 1
    if score >= 60: return 2
    if score >= 25: return 3
    return 4

@app.middleware("http")
async def protect(request, call_next):
    if request.method == "POST":
        size = request.headers.get("content-length", "")
        limit=130000 if request.url.path=="/api/batch" else 4096
        if not size.isdecimal() or len(size)>6 or int(size)>limit:
            from starlette.responses import Response
            return Response(status_code=413)
    response = await call_next(request)
    response.headers.update({"Cache-Control":"no-store","Referrer-Policy":"no-referrer",
                             "X-Content-Type-Options":"nosniff","Content-Security-Policy":
                             "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
    return response

def tally(verdicts):
    valid = {source: value for source, value in verdicts.items() if type(value) is bool}
    positive = sum(valid.values())
    label = ("Safe", "Low", "Moderate", "Severe")[positive] if len(valid) == 3 else "Unknown"
    return dict(vote=label, voters=valid, positive=positive,
                quarantine=label in ("Unknown", "Severe"))


def report_votes(rows):
    votes = {}
    for row in rows:
        if row["status"] != "Report" or row["stale"]:
            continue
        name = row["name"].removesuffix(" feed")
        signal = row["signal"]
        if name == providers.VT and signal in ("negative","strong"):
            votes[name] = signal == "strong"
        elif name in (providers.FOX, providers.BAZAAR) and signal == "strong":
            votes[name] = True
        elif name == providers.GOOGLE and row.get("homepageMalware") is True:
            votes[name] = True
    return tally(votes)


def assess(subject,scope,sources,now):
    rows=[]
    for i,item in enumerate(sources,1):
        date=item["date"]
        observed=datetime.fromisoformat(date+"T12:00:00+00:00") if date else None
        if "timestamp" in item:
            observed=datetime.fromtimestamp(item["timestamp"],timezone.utc)
        current=observed and timedelta() <= now-observed <= timedelta(days=30)
        rows.append(dict(item,ref=f"E{i}",answered=item["status"] in ("Report","No record","Context"),
                         stale=item["status"]=="Report" and not current))
    answered=sum(r["answered"] for r in rows)
    for row in rows:
        row["priority"] = priority(row)
    # Providers can share feeds. Take the strongest result once.
    score = max((row["priority"] for row in rows if row["priority"] is not None), default=None)
    if score == 10 and (any((not r["answered"] and r["name"]!=providers.OTX and not r.get("feed"))
                            or (r.get("match") and r["status"]=="Context") for r in rows) or any(
        row["stale"] and row["signal"] in ("strong","caution") for row in rows)):
        score = None
    rule = rating(score)
    band,action = RATINGS[rule-1]
    drivers = [row["ref"] for row in rows if score is not None and row["priority"] == score]
    findings = [r for r in rows if r["ref"] in drivers or r.get("match") or r["stale"]]
    reasons = [f'{r["name"]} [{r["ref"]}] - {r["fact"].rstrip(".")}' +
               (" (outside the scoring window)" if r["stale"] else "") for r in findings]
    if not reasons:
        reasons.append("No current finding supports a score" if answered else "No sources responded")
    missing = [r["name"] for r in rows if not r["answered"]]
    if missing and answered:
        reasons.append("Unavailable sources include " + ", ".join(missing))
    if any(row["priority"] == 10 for row in rows) and rule<=3:
        reasons.append("Sources disagree. A lower rating cannot cancel a warning")
    return dict(subject=subject,scope=scope,rows=rows,answered=answered,rule=rule,band=band,
                score=score,action=action,at=now.isoformat(),policy="0.2",drivers=drivers,
                explanation=". ".join(reasons)+".")

@app.get("/api/config")
def config():
    return dict(live=LIVE,routes=providers.routes(),history=False,feeds=FEEDS)

class Lookup(BaseModel):
    model_config=ConfigDict(extra="forbid")
    value:str=Field(min_length=1,max_length=253)

    recipients:list[str]=Field(max_length=4)

lock=Lock()
last_call=0
used=0
day=None

def check_budget(calls, elapsed, interval):
    if calls >= DAILY_LIMIT:
        raise HTTPException(429, "Daily allowance exhausted")
    if elapsed < interval:
        wait = max(1, ceil(interval - elapsed))
        raise HTTPException(429, "Checks too close together", headers={"Retry-After": str(wait)})

def reserve(names):
    global last_call, used, day
    if DB:
        with (pool.connection() if pool else psycopg.connect(DB, connect_timeout=5, prepare_threshold=None)) as db:
            db.execute("set local statement_timeout = '2s'")
            return reserve_in_db(db, names)
    with lock:
        today = datetime.now(timezone.utc).date()
        if day != today:
            used, day = 0, today
        check_budget(used, time.time() - last_call, 16)
        used += 1
        last_call = time.time()
        return True

def reserve_in_db(db, names):
    # Serialize the quota decision, then release the lock before contacting any provider.
    row = db.execute("""
        select date_utc, calls, last_call, last_vt
        from classroom.usage where id = 1 for update
    """).fetchone()
    if row is None:
        raise HTTPException(503, "Quota unavailable")
    day_used, count, previous, vt = row
    now = db.execute("select clock_timestamp()").fetchone()[0].astimezone(timezone.utc)
    if day_used != now.date():
        count = 0
    available = vt is None or (now - vt).total_seconds() >= 16
    # When another reputation provider can answer, allow a partial report.
    alternatives = set(names) - {providers.VT, providers.INFO, providers.OTX}
    check_budget(count, (now - previous).total_seconds() if previous else 16, 3)
    if providers.VT in names and not available and not alternatives:
        check_budget(count, (now - vt).total_seconds(), 16)
    use_vt = providers.VT in names and available
    updated = db.execute("""
        update classroom.usage set date_utc = %s, calls = %s, last_call = %s, last_vt = %s
        where id = 1 returning calls
    """, (now.date(), count + 1, now, now if use_vt else vt)).fetchone()
    if not updated:
        raise HTTPException(503, "Quota unavailable")
    return use_vt

def authorize(request):
    if not LIVE:raise HTTPException(403)
    if MODE=="local" and (request.client.host not in ("127.0.0.1","::1") or
        request.url.hostname not in ("127.0.0.1","localhost","::1")): raise HTTPException(403)
    if request.headers.get("sec-fetch-site","same-origin")!="same-origin":raise HTTPException(403)

SCOPES={"domains":"Domain","files":"File hash","ip_addresses":"IP address"}

class Batch(BaseModel):
    model_config=ConfigDict(extra="forbid")
    values:list[str]=Field(min_length=1,max_length=500)

async def feed_rows(values):
    try:
        return await asyncio.wait_for(asyncio.to_thread(feeds.lookup,pool,values),5)
    except PG_ERRORS:
        raise HTTPException(503) from None

last_batch = 0

@app.post("/api/batch")
async def batch(data:Batch,request:Request):
    global last_batch
    authorize(request)
    if not FEEDS or not pool: raise HTTPException(503)
    if any(len(v)>253 for v in data.values): raise HTTPException(400)
    subjects={value:kind for kind,value in map(target,data.values)}
    with lock:
        if time.monotonic()-last_batch<2: raise HTTPException(429,headers={"Retry-After":"2"})
        last_batch=time.monotonic()
    rows=await feed_rows(list(subjects))
    now=datetime.now(timezone.utc)
    return [dict(assess(value,SCOPES[kind],rows[value],now),databaseOnly=True) for value,kind in subjects.items()]

async def single_feed(value):
    try:
        return (await feed_rows([value]))[value]
    except HTTPException:
        return [dict(providers.missing("Threat feeds","Unavailable"),feed=True)]

@app.post("/api/check")
async def live(data:Lookup,request:Request):
    authorize(request)
    kind,value=target(data.value)
    names=providers.routes()[kind]
    if not names or names!=data.recipients: raise HTTPException(400)
    try:
        use_vt = await asyncio.wait_for(asyncio.to_thread(reserve, names), 8)
    except PG_ERRORS:
        raise HTTPException(503) from None
    async with httpx.AsyncClient(timeout=4,trust_env=False,headers={"Accept-Encoding":"identity","Accept":"application/json"}) as client:
        async def lookup(name):
            if name == providers.VT and not use_vt:
                return dict(providers.missing(name, "Limited"), fact="Skipped during the 16-second VirusTotal cooldown")
            return await providers.lookup(client, name, kind, value)
        checks = [lookup(name) for name in names]
        if FEEDS:
            checks.append(single_feed(value))
        if kind == "domains":
            checks.append(providers.favicon(client, value))
        items = await asyncio.gather(*checks)
        icon = items.pop() if kind == "domains" else None
        rows=[item for name,item in zip(names,items) if name!=providers.INFO]
        if FEEDS:
            rows.extend(items.pop())
        result=assess(value,SCOPES[kind],
                      rows,datetime.now(timezone.utc))
        result["voting"] = report_votes(result["rows"])
        if providers.INFO in names:
            context=items[names.index(providers.INFO)]
            result["network"]=context if isinstance(context,str) and context else "Network details unavailable"
    if icon:
        result["favicon"] = icon
    return result

def local_dashboard():
    if MODE != "local":
        raise HTTPException(404)
    if not FEEDS or not pool:
        raise HTTPException(503)
    return pool


@app.get("/api/dashboard")
def dashboard_overview(span: int = 7):
    if span not in (3,7):
        raise HTTPException(422)
    return dashboard.read(local_dashboard(), span=span)


@app.post("/api/records")
def dashboard_records(filters: dashboard.Filter):
    return dashboard.read(local_dashboard(), filters)


@app.get("/dashboard/ioc checker")
@app.get("/dashboard/ioc-checker")
def checker_page():
    from fastapi.responses import FileResponse
    return FileResponse(Path(__file__).resolve().parents[1]/"out/index.html")


@app.get("/dashboard")
def dashboard_page():
    from fastapi.responses import FileResponse
    return FileResponse(Path(__file__).resolve().parents[1]/"out/dashboard.html")


app.mount("/",StaticFiles(directory=Path(__file__).resolve().parents[1]/"out",html=True,check_dir=False))
