import asyncio
import httpx
import pytest
from . import providers as p
from . import main

@pytest.mark.parametrize("code,payload,status", [
    (429, {}, "Limited"), (500, {}, "Unavailable"),
    (404, {"error":{"code":"NotFoundError"}}, "No record"),
    (404, {}, "Unavailable"), (200, {}, "Unavailable"),
    (200, {"data":{"attributes":{"last_analysis_stats":{"malicious":-1,"suspicious":0,"harmless":3}}}}, "Unavailable"),
    (None, {}, "Timeout"),
])
def test_failures(monkeypatch,code,payload,status):
    monkeypatch.setenv(p.KEYS[p.VT],"test")
    def handler(request):
        if code is None: raise httpx.ReadTimeout("offline")
        return httpx.Response(code,json=payload)
    async def check():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await p.lookup(client,p.VT,"domains","example.org")
    row=asyncio.run(check())
    assert (row["status"],row["signal"])==(status,"none")

def test_confirmation(monkeypatch):
    monkeypatch.setattr(main,"LIVE",True)
    monkeypatch.setattr(main,"MODE","yes")
    monkeypatch.setattr(p,"routes",lambda:{"domains":[p.VT]})
    def deny(names):
        raise main.HTTPException(429)
    monkeypatch.setattr(main,"reserve",deny)
    data=dict(value="example.org",recipients=[p.VT])
    async def check():
        transport=httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport,base_url="http://localhost") as client:
            async def status(body,headers=None):
                return (await client.post("/api/check",json=body,headers=headers)).status_code
            assert await status(data,{"sec-fetch-site":"cross-site"})==403
            assert await status(dict(data,recipients=[]))==400
            assert await status(dict(data,value="127.0.0.1"))==400
            assert await status(data)==429
    asyncio.run(check())

def test_context_and_privacy():
    attrs={"last_analysis_stats":{"malicious":0,"harmless":60,"undetected":32},
           "last_analysis_results":{"engine":{"result":"clean","category":"harmless"}},
           "last_dns_records":[{"type":"A","value":"private"}, {"type":"A"},None],
           "whois":"private","registrar":"private","last_https_certificate":{"issuer":{"O":"private"}}}
    details=p.report_details(attrs)
    assert len(details["engines"])==1 and details["dns"]=={"A":2}
    assert "whois" not in details
    assert details["stats"]["undetected"]==32
    assert p.report_details({"last_https_certificate":None,"last_dns_records":None})["engines"]==[]

def test_model_requests_disabled():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        main.Lookup(value="example.org", recipients=[p.VT], ai=True)

@pytest.mark.parametrize("kind,value,indexes",[
    ("domains","www.example.org",{"hostname","domain"}),
    ("ip_addresses","1.1.1.1",{"IPv4"}),
    ("ip_addresses","2606:4700:4700::1111",{"IPv6"}),
    ("files","a"*64,{"file"}),
])
def test_otx(monkeypatch,kind,value,indexes):
    monkeypatch.setenv("OTX_KEY","unit-test")
    assert p.OTX in p.routes()[kind]
    def handler(request):
        assert request.headers["X-OTX-API-KEY"]=="unit-test"
        assert request.url.host=="otx.alienvault.com"
        assert request.method=="GET" and request.url.path.endswith("/"+value+"/general")
        return httpx.Response(200,json={"indicator":value,"pulse_info":{"count":8}})
    async def check():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await p.lookup(c,p.OTX,kind,value)
    row=asyncio.run(check())
    assert row["pulses"]==dict.fromkeys(indexes,8)
    assert row["status"]=="Context"
    assert main.priority(row) is None
    monkeypatch.delenv("OTX_KEY")
    assert p.OTX not in p.routes()[kind]
