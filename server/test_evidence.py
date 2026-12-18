import pytest
from fastapi import HTTPException
from .main import assess, target, config, app, rating
from .providers import record, missing
from datetime import datetime, timezone, timedelta

def test_live_only():
    assert set(config()) == {"live", "routes", "history", "feeds"}
    assert isinstance(config()["history"], bool)
    assert not any(route.path.startswith("/api/example") for route in app.routes)

def vt(m=0,s=0,h=50):
    return dict(record("VirusTotal","","strong" if m>=3 else "caution" if m+s else "negative"),
                counts=dict(malicious=m,suspicious=s,harmless=h))

def evaluate(*items):
    now=datetime.now(timezone.utc)
    return assess("","",[dict(row,timestamp=now.timestamp()) for row in items],now)

@pytest.mark.parametrize("score,rule",[(None,5),(10,4),(24,4),(25,3),(59,3),(60,2),(84,2),(85,1),(100,1)])
def test_bands(score,rule):
    assert rating(score)==rule

def test_counts():
    scores=[evaluate(vt(n))["score"] for n in (1,3,9,12,65)]
    assert all(25<=a<b<=100 for a,b in zip(scores,scores[1:]))
    assert evaluate(vt(0,2))["score"]==evaluate(vt(1))["score"]
    assert evaluate(vt(9,0,0))["score"]>evaluate(vt(9,0,60))["score"]
    assert evaluate(vt(0,0,4))["score"] is None
    assert evaluate(vt(0,0,5))["score"]==10

@pytest.mark.parametrize("confidence,score",[(0,None),(20,38),(80,77),(100,90)])
def test_confidence(confidence,score):
    assert evaluate(dict(record("AbuseIPDB","","strong"),confidence=confidence))["score"]==score

def test_coverage():
    failed=missing("ThreatFox","Timeout")
    assert evaluate(failed,vt())["score"] is None
    assert evaluate(failed,vt(10))["score"]==evaluate(vt(10))["score"]
    assert evaluate(missing("ThreatFox"),missing("VirusTotal"))["score"] is None
    assert evaluate(missing("ThreatFox"),vt())["score"]==10
    for name in ("ThreatFox","Safe Browsing","MalwareBazaar"):
        listing=record(name,"","strong")
        result=evaluate(vt(9),listing)
        assert result["score"]==80 and result["drivers"]==["E2"]
        assert evaluate(listing,vt(9))["score"]==80

def test_stale_warning_blocks_low():
    now=datetime.now(timezone.utc)
    rows=[dict(vt(),timestamp=now.timestamp()),record("ThreatFox","","strong")]
    assert assess("","",rows,now)["score"] is None

@pytest.mark.parametrize("value",["127.0.0.1","::1","localhost","192.0.2.44","user:secret@domain.com","http://demo.example","x.local","0x7f000001"])
def test_reject(value):
    with pytest.raises(HTTPException): target(value)

def test_freshness():
    now=datetime.now(timezone.utc)
    item=vt()
    assert assess("","",[item],now)["score"] is None
    item["timestamp"]=(now-timedelta(days=30)).timestamp()
    assert assess("","",[item],now)["score"]==10
    assert assess("","",[item],now+timedelta(seconds=1))["score"] is None

def test_evidence_summary():
    result = evaluate(vt(12), missing("ThreatFox","Timeout"))
    assert "[E1]" in result["explanation"] and "ThreatFox" in result["explanation"]
    assert "ai" not in result

def test_otx_context_does_not_affect_score():
    context=record("AlienVault OTX","",status="Context")
    for row in [context,missing("AlienVault OTX","Timeout")]:
        assert evaluate(row,vt())["score"]==10
        assert evaluate(row,vt(12))["score"]==evaluate(vt(12))["score"]
        assert evaluate(row)["score"] is None
    assert evaluate(context)["answered"]==1
