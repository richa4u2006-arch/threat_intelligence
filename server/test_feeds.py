import asyncio
import io
import zipfile
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, Mock

import httpx
import psycopg
import pytest

from . import feeds, main, providers, dashboard


def test_feed_health_boundaries():
    now = datetime.now(timezone.utc)
    logs = {feeds.CIP: (now-timedelta(hours=48), True, 20),
            feeds.IPS: (now, False, 10), feeds.FOX: (now, True, 12)}
    status = {row["name"]: row["state"] for row in dashboard.health(logs, now)}
    assert status[feeds.CIP] == status[feeds.HAUS] == "Unavailable"
    assert status[feeds.IPS] == "Retrying"
    assert status[feeds.FOX] == "Current"


def test_dashboard_local_only(monkeypatch):
    monkeypatch.setattr(main, "MODE", "yes")
    with pytest.raises(main.HTTPException) as exc:
        main.dashboard_overview()
    assert exc.value.status_code == 404
    monkeypatch.setattr(main, "MODE", "local")
    monkeypatch.setattr(main, "FEEDS", False)
    with pytest.raises(main.HTTPException) as exc:
        main.dashboard_records(dashboard.Filter())
    assert exc.value.status_code == 503


def test_dashboard_filter_boundaries():
    listing = dict(field="country",value="XX",start="2026-01-01",end="2026-02-01")
    with pytest.raises(main.HTTPException):
        dashboard.records(Mock(), dashboard.Filter(listing=listing))
    with pytest.raises(ValueError):
        dashboard.Filter(listing={**listing, "field":"unknown"})
    with pytest.raises(ValueError):
        dashboard.Filter(kind="anything")
    with pytest.raises(ValueError):
        dashboard.Filter(page=-1)
    with pytest.raises(main.HTTPException):
        dashboard.records(Mock(), dashboard.Filter(source="unknown"))


def test_calendar_and_recent_bounds():
    now = datetime(2026,2,5,12,30,tzinfo=timezone.utc)
    assert dashboard.bounds(dashboard.Filter(),now)==(now-timedelta(days=1),now)
    start,end = dashboard.bounds(dashboard.Filter(day="2026-02-01"),now)
    assert start.isoformat()=="2026-02-01T00:00:00+00:00"
    assert end-start == timedelta(days=1)
    assert dashboard.bounds(dashboard.Filter(window="7d"),now)[0].date()==now.date()-timedelta(days=6)
    with pytest.raises(main.HTTPException):
        dashboard.bounds(dashboard.Filter(day="2026-01-29"),now)
    with pytest.raises(main.HTTPException):
        dashboard.bounds(dashboard.Filter(day="2026-02-06"),now)
    with pytest.raises(ValueError):
        dashboard.Filter(severity="invented")


def test_criminal_ip_window():
    today = datetime(2026, 2, 2, tzinfo=timezone.utc)
    body = io.BytesIO()
    with zipfile.ZipFile(body, "w") as archive:
        for offset in range(30):
            day = (today - timedelta(days=offset)).date()
            prefix = "2026-01/" if day.month == 1 else ""
            archive.writestr(f"C2-Daily-Feed-main/{prefix}{day}.csv",
                "IP,Target C2,OpenPorts,Score(Inbound/Outbound),Country,Scan Time\n" +
                f'8.8.8.8,test{offset},"[1,2]",{"Critical/Low" if offset else "Unknown"},xx,{day} 00:00:00\n' * 50)
    records = feeds.criminal_ip(body.getvalue(), today.date())
    assert len(records.listings) == 30
    assert records.listings["2026-02-01","8.8.8.8"][2:4] == ("Critical","Low")
    assert records.listings["2026-02-02","8.8.8.8"] == ("XX", "test0", None, None, "2026-02-02 00:00:00")
    row, = records
    assert row[3] == "test0" and row[-2:] == (None, None)
    match = feeds.evidence(feeds.CIP, today, today, row[2:])
    assert match["status"] == "Context" and match["match"]
    assert feeds.evidence(feeds.CIP, today, today-timedelta(days=2), row[2:])["status"] == "Unavailable"
    with pytest.raises(ValueError):
        feeds.criminal_ip(body.getvalue(), today.date()+timedelta(days=2))


def test_threatfox_scope_and_deduplication():
    record = dict(ioc_type="domain", ioc="EXAMPLE.org", first_seen="2026-01-01 10:00:00 UTC")
    data = [record, dict(record, last_seen="2026-01-03 10:00:00 UTC", malware_printable="Test"),
            dict(record, ioc_type="url"), dict(record, ioc_type="ip:port"),
            dict(record, ioc="private.local")]
    rows = list(feeds.parse(feeds.FOX, json.dumps(dict(query_status="ok", data=data))))
    assert len(rows) == 1
    assert rows[0][0] == "example.org" and rows[0][3] == "Test"
    assert rows[0][-1] > rows[0][-2]


def test_malware_csv():
    body = f'# header\n"2026-01-01 10:00:00", "{"a"*64}", "", "", "", "one,two", "", "", "Family"'
    row, = feeds.parse(feeds.MB, body.encode())
    assert row[0] == "a"*64 and row[3] == "Family"
    assert providers.instant("2026-01-01T15:30:00+05:30") == row[-2]


@pytest.mark.parametrize("source", list(feeds.HOURS))
def test_invalid_snapshot(source):
    with pytest.raises(ValueError):
        feeds.parse(source, b"<html>invalid response</html>")


def test_storage_limit_precedes_copy():
    db = MagicMock()
    db.execute.return_value.fetchone.return_value = (349999999,)
    with pytest.raises(ValueError, match="Storage guard"):
        feeds.replace_snapshot(db, feeds.TIF, [None])


def test_evidence_expiry_and_conflicts():
    now = datetime.now(timezone.utc)
    match = (None,"Family",90,now,None)
    stale = feeds.evidence(feeds.MB, now, now-timedelta(hours=12), match)
    assert stale["status"] == "Unavailable" and "match" not in stale
    current = feeds.evidence(feeds.MB,now,now,match)
    assert main.assess("", "", [current], now)["score"] == 80
    context = feeds.evidence(feeds.IPS,now,now,(None,)*5)
    low = dict(providers.dated(providers.VT,"","negative",now.timestamp()),
               counts=dict(malicious=0,suspicious=0,harmless=5))
    assert main.assess("", "", [low,context], now)["score"] is None
    assert main.assess("", "", [feeds.evidence(feeds.MB,now,now,None)], now)["band"] == "Unknown"


def test_batch_limits_and_failure(monkeypatch):
    monkeypatch.setattr(main,"LIVE",True)
    monkeypatch.setattr(main,"MODE","local")
    monkeypatch.setattr(main,"FEEDS",True)
    monkeypatch.setattr(main,"pool",object())
    monkeypatch.setattr(main,"last_batch",0)
    lookup = Mock(return_value={"example.org":[providers.missing(feeds.TIF)]})
    monkeypatch.setattr(feeds,"lookup",lookup)
    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),base_url="http://localhost") as client:
            async def send(values, **kwargs):
                return await client.post("/api/batch",json=dict(values=values),**kwargs)
            assert (await send(["example.org"]*501)).status_code == 422
            assert (await send(["127.0.0.1"])).status_code == 400
            assert (await send(["example.org"],headers={"sec-fetch-site":"cross-site"})).status_code == 403
            lookup.assert_not_called()
            response = await send(["example.org"]*500)
            assert len(response.json()) == 1 and response.json()[0]["score"] is None
            assert response.headers["cache-control"] == "no-store"
            assert (await send(["example.org"])).status_code == 429
            monkeypatch.setattr(main,"last_batch",0)
            lookup.side_effect = psycopg.OperationalError()
            assert (await send(["example.org"])).status_code == 503
    asyncio.run(check())


def test_classification_no_guess():
    details = {"popular_threat_classification":{"popular_threat_category":[{"value":"trojan"}]},
               "size":1234,"tags":["windows"]}
    assert providers.vt_fields(details,"files")["Category"] == "trojan"
    assert "Family" not in providers.vt_fields(details,"files")


def test_assessment_reasons_do_not_convert_confidence():
    context = dict(source=feeds.HAUS, assessment="Context only",confidence=100)
    assert "no severity" in dashboard.explain(context)
    hash_row = dict(source=feeds.MB, assessment="High", kind="files",confidence=None)
    assert "SHA-256" in dashboard.explain(hash_row)
    assert "historical" in dashboard.explain(dict(hash_row,assessment="Unknown",fresh=False))
    assert "absent" in dashboard.explain(dict(hash_row,assessment="Unknown",fresh=True,matches=[]))
    ip = dict(source=feeds.CIP, assessment="High", inbound="Low", outbound="Dangerous")
    assert "outbound traffic Dangerous" in dashboard.explain(ip)


def test_seven_day_limit_and_filter_validation():
    now = datetime.now(timezone.utc).date()
    with pytest.raises(main.HTTPException):
        dashboard.records(Mock(), dashboard.Filter(listing=dict(
            field="repeat",start=now-timedelta(days=7), end=now)))
    with pytest.raises(main.HTTPException):
        main.dashboard_overview(span=30)
    with pytest.raises(ValueError):
        dashboard.Filter(window="30d")


def test_retired_hash_has_reason():
    cursor = MagicMock()
    cursor.__iter__.side_effect = [iter([dict(source=feeds.MB,updated=datetime.now(timezone.utc))]),iter([])]
    cursor.fetchall.return_value=[dict(source=feeds.MB,indicator="a"*64,assessment="Unknown",
                                      first_seen=datetime.now(timezone.utc),last_seen=None,
                                      published=None,event_at=datetime.now(timezone.utc))]
    row = dashboard.records(cursor,dashboard.Filter(severity="Unknown"))["rows"][0]
    assert row["matches"]==[] and "absent" in row["reason"]
    assert "quarantine" not in row and "vote" not in row


@pytest.mark.parametrize("n,label",list(enumerate(("Safe","Low","Moderate","Severe"))))
def test_vote_boundaries(n,label):
    votes = main.tally({str(i): i<n for i in range(3)})
    assert votes["vote"] == label and votes["positive"] == n
    assert votes["quarantine"] == (n == 3)


def test_partial_votes_abstain():
    for n in range(3):
        result = main.tally({**{str(i):True for i in range(n)}, "missing":None})
        assert result["vote"] == "Unknown" and result["quarantine"]
        assert len(result["voters"]) == result["positive"] == n


def test_report_votes_deduplicate_and_abstain():
    def report(name, **kwargs):
        return dict(dict(name=name, signal="strong", status="Report", stale=False), **kwargs)
    rows = [report(providers.FOX), report(feeds.FOX), report(providers.ABUSE),
            report(providers.GOOGLE), report(providers.VT, stale=True),
            report(providers.OTX, status="Context")]
    assert main.report_votes(rows)["voters"] == {providers.FOX:True}
    rows.extend([report(providers.VT), report(providers.GOOGLE, homepageMalware=True)])
    assert main.report_votes(rows)["vote"] == "Severe"
    rows[-2]["signal"] = "negative"
    assert main.report_votes(rows)["vote"] == "Moderate"


def test_single_check_includes_vote_without_extra_calls(monkeypatch):
    monkeypatch.setattr(main,"LIVE",True)
    monkeypatch.setattr(main,"MODE","yes")
    monkeypatch.setattr(main,"FEEDS",False)
    monkeypatch.setattr(main,"reserve",lambda names: True)
    monkeypatch.setattr(providers,"routes",lambda:{"files":[providers.BAZAAR]})
    calls = []
    async def lookup(client, name, kind, value):
        calls.append(name)
        return providers.dated(name,"Test match","strong",datetime.now(timezone.utc).timestamp())
    monkeypatch.setattr(providers,"lookup",lookup)
    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://localhost") as client:
            response = await client.post("/api/check",json={"value":"a"*64,"recipients":[providers.BAZAAR]})
            assert response.status_code == 200
            assert response.json()["voting"] == dict(vote="Unknown",positive=1,
                voters={providers.BAZAAR:True},quarantine=True)
    asyncio.run(check())
    assert calls == [providers.BAZAAR]
