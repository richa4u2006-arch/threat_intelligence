"""Existing public reports only. Keys and response bodies stay server-side."""
import asyncio
import base64
import os
import re
from datetime import datetime,timezone
import httpx
VT="VirusTotal"


async def favicon(client, domain):
    # Only contact the fixed icon service. Never follow a redirect to a submitted host.
    params = dict(client="SOCIAL", type="FAVICON", fallback_opts="TYPE,SIZE,URL",
                  url="http://" + domain, size=64)
    try:
        async with asyncio.timeout(1.5):
            async with client.stream("GET", "https://t0.gstatic.com/faviconV2",
                                     params=params, headers={"Accept": "image/png"},
                                     follow_redirects=False) as response:
                if response.status_code != 200 or response.headers.get("content-type") != "image/png":
                    return None
                image = bytearray()
                async for chunk in response.aiter_raw():
                    if len(image) + len(chunk) > 65536:
                        return None
                    image.extend(chunk)
                if image.startswith(b"\x89PNG\r\n\x1a\n"):
                    return "data:image/png;base64," + base64.b64encode(image).decode("ascii")
    except (httpx.HTTPError, TimeoutError, OSError):
        return None

def record(name, fact, signal="none", date=None, status="Report"):
    return dict(name=name, fact=fact, signal=signal, date=date, status=status)

def missing(name, status="No record"):
    return record(name, {"No record":"No matching report", "Timeout":"No response in time",
                         "Limited":"Provider quota reached","Unavailable":"Report unavailable"}[status],
                  date=None, status=status)

FOX="ThreatFox"
GOOGLE="Safe Browsing"
ABUSE="AbuseIPDB"
BAZAAR="MalwareBazaar"
INFO="IPinfo"
OTX="AlienVault OTX"
KEYS={OTX:"OTX_KEY",VT:"VIRUSTOTAL_API_KEY",FOX:"ABUSECH_AUTH_KEY",BAZAAR:"ABUSECH_AUTH_KEY",
      GOOGLE:"GOOGLE_SAFE_BROWSING_API_KEY",ABUSE:"ABUSEIPDB_API_KEY",INFO:"IPINFO_TOKEN"}

def routes():
    return {kind:[name for name in names if os.getenv(KEYS[name])]
            for kind,names in {"domains":[VT,FOX,GOOGLE,OTX],"files":[VT,BAZAAR,OTX],
                               "ip_addresses":[VT,ABUSE,INFO,OTX]}.items()}

def instant(stamp):
    if isinstance(stamp,str):
        stamp=stamp.strip()
        if re.fullmatch(r"\d{10}|\d{13}",stamp):
            stamp=int(stamp)
        elif re.fullmatch(r"\d{4}-\d{2}-\d{2}", stamp):
            # Calendar-only metadata has no reliable local time of day.
            return None
        else:
            try:
                dt=datetime.fromisoformat(stamp.replace(" UTC","+00:00"))
                stamp=(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
            except (ValueError, OverflowError, OSError):
                return None
    if type(stamp) in (int,float) and 1_000_000_000_000 <= stamp < 10_000_000_000_000:
        return stamp/1000
    if type(stamp) in (int,float) and 0 < stamp < 253402300799:
        return stamp

def label(value):
    if isinstance(value,str) and value.strip().lower() not in ("", "n/a", "unknown", "none", "null"):
        return " ".join(value.split())[:140]

def clean_fields(fields):
    return {k:label(v) for k,v in fields.items() if label(v)}

def enrich(row, data, events, fields):
    row["events"]={}
    for title, key in events.items():
        raw=data.get(key)
        stamp=instant(raw)
        if stamp is not None:
            row["events"][title]=stamp
            if isinstance(raw,(float,int)) or (isinstance(raw,str) and raw.isdecimal()):
                row.setdefault("originalEpochs",{})[title]=str(raw)
    row["classification"]=clean_fields(fields)
    return row

def tags(values):
    if isinstance(values,list):
        return ", ".join(label(v) for v in values[:10] if label(v))

def vt_fields(data, kind):
    fields={"Tags":tags(data.get("tags"))}
    if kind=="files":
        info=data.get("popular_threat_classification")
        if isinstance(info,dict):
            fields["Label"]=info.get("suggested_threat_label")
            for key,title in [("popular_threat_category","Category"),("popular_threat_name","Family")]:
                group=info.get(key)
                if isinstance(group,list):
                    fields[title]=tags([x.get("value") for x in group[:3] if isinstance(x,dict)])
        fields["File type"]=data.get("type_description")
        fields["File name"]=data.get("meaningful_name")
        if type(data.get("size"))==int and data["size"]>=0:
            fields["Size"]=f"{data['size']:,} bytes"
    elif isinstance(data.get("categories"),dict):
        fields["Categories"]=tags(list(dict.fromkeys(v for v in data["categories"].values() if isinstance(v,str))))
    return fields

def dated(name,fact,signal,stamp):
    stamp=instant(stamp)
    date=datetime.fromtimestamp(stamp,timezone.utc).date().isoformat() if stamp else None
    item=record(name,fact,signal,date)
    if stamp: item["timestamp"]=stamp
    return item

def report_details(a):
    from collections import Counter

    def day(key):
        stamp=instant(a.get(key))
        if stamp is not None:
            return datetime.fromtimestamp(stamp,timezone.utc).date().isoformat()
        value=a.get(key)
        if isinstance(value,str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}",value):
            try:
                return datetime.fromisoformat(value).date().isoformat()
            except ValueError:
                return None

    def label(v):
        return v[:140] if isinstance(v,str) else None

    def obj(v):
        return v if isinstance(v,dict) else {}

    engines=[]
    for name,item in obj(a.get("last_analysis_results")).items():
        if not isinstance(item,dict): continue
        engines.append(dict(name=label(item.get("engine_name")) or name[:100],
                            category=label(item.get("category")) or "unknown",
                            verdict=label(item.get("result"))))
    dns=a.get("last_dns_records")
    types=Counter(row["type"] for row in (dns if isinstance(dns,list) else [])
                  if isinstance(row,dict) and isinstance(row.get("type"),str)
                  and re.fullmatch("[A-Z0-9]{1,16}",row["type"]))
    cert=obj(a.get("last_https_certificate"))
    validity=obj(cert.get("validity"))
    issuer=obj(cert.get("issuer"))
    stats={k:v for k,v in obj(a.get("last_analysis_stats")).items()
           if k in ("malicious","suspicious","harmless","undetected","timeout","failure","type-unsupported","confirmed-timeout")
           and type(v)==int and v>=0}
    return dict(engines=engines,stats=stats,dns=dict(types),dnsDate=day("last_dns_records_date"),
                registrar=label(a.get("registrar")),created=day("creation_date"),expires=day("expiration_date"),
                issuer=label(issuer.get("O")) or label(issuer.get("CN")),certificateDate=day("last_https_certificate_date"),
                validFrom=label(validity.get("not_before")),validUntil=label(validity.get("not_after")))

async def otx_context(client,kind,value,key):
    # OTX keeps domain and hostname matches in separate indexes. Do not sum them.
    if kind=="domains":
        indexes=["domain","hostname"]
    elif kind=="files":
        indexes=["file"]
    else:
        indexes=["IPv6" if ":" in value else "IPv4"]

    async def read(index):
        response=await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/{index}/{value}/general",
            headers={"X-OTX-API-KEY":key})
        data=response.raise_for_status().json()
        if data["indicator"].lower()!=value: raise ValueError
        count=data["pulse_info"]["count"]
        if type(count)!=int or count<0: raise ValueError
        return count

    counts=await asyncio.gather(*(read(index) for index in indexes))
    pulses=dict(zip(indexes,counts))
    summary=" · ".join(f"{index} {count}" for index,count in pulses.items())
    return dict(record(OTX,"Community pulse mentions · "+summary+". Context only.",status="Context"),
                pulses=pulses)

async def fetch(client,name,kind,value):
    key=os.environ[KEYS[name]]
    if name==OTX:
        return await otx_context(client,kind,value,key)
    if name==VT:
        r=await client.get(f"https://www.virustotal.com/api/v3/{kind}/{value}",headers={"x-apikey":key})
        if r.status_code==404 and r.json()["error"]["code"]=="NotFoundError":return missing(name)
        a=r.raise_for_status().json()["data"]["attributes"]
        m,s,h=(a["last_analysis_stats"][k] for k in ("malicious","suspicious","harmless"))
        if any(type(v)!=int or v<0 for v in (m,s,h)):raise ValueError
        signal="strong" if m>=3 else "caution" if m+s else "negative" if h>=5 else "none"
        row = dict(dated(name,f"{m} malicious · {s} suspicious · {h} harmless",signal,a.get("last_analysis_date")),
                    details=report_details(a),counts={"malicious":m,"suspicious":s,"harmless":h})
        events = {
            "First seen":"first_seen_date", "Last seen":"last_seen_date",
            "First submission":"first_submission_date", "Last submission":"last_submission_date",
            "Latest analysis":"last_analysis_date", "Record updated":"last_modification_date",
            "DNS observed":"last_dns_records_date", "WHOIS updated":"whois_date",
            "Certificate observed":"last_https_certificate_date",
            "Certificate valid from":"validFrom", "Certificate valid until":"validUntil",
        }
        if kind == "domains":
            events.update({"Domain registered":"creation_date","Domain expires":"expiration_date"})
        elif kind == "files":
            events["File creation metadata"]="creation_date"
            # A file creation date is not a domain registration.
            row["details"]["created"]=None
        return enrich(row,{**a, "validFrom":row["details"]["validFrom"],
                            "validUntil":row["details"]["validUntil"]},events,vt_fields(a,kind))
    if name==ABUSE:
        r=await client.get("https://api.abuseipdb.com/api/v2/check",params={"ipAddress":value,"maxAgeInDays":30},headers={"Key":key})
        a=r.raise_for_status().json()["data"]
        n=a["abuseConfidenceScore"]
        if type(n)!=int or not 0<=n<=100: raise ValueError
        reports=a["totalReports"]
        if type(reports)!=int or reports<0: raise ValueError
        if not reports:return missing(name)
        row = dict(dated(name,f"Abuse confidence {n} · {reports} reports in 30 days",
                          "strong" if n>=90 else "caution" if n else "none",a.get("lastReportedAt")),
                          confidence=n)
        return enrich(row,a,{"Last reported":"lastReportedAt"},{})
    if name==INFO:
        r=await client.get("https://api.ipinfo.io/lite/"+value,headers={"Authorization":"Bearer "+key})
        a=r.raise_for_status().json()
        return " · ".join(str(a[k])[:90] for k in ("as_name","asn","country") if a.get(k))
    if name==GOOGLE:
        r=await client.get("https://safebrowsing.googleapis.com/v5/urls:search",
            params={"urls":"https://"+value+"/","alt":"json"},headers={"X-Goog-Api-Key":key})
        a=r.raise_for_status().json()
        if not a.get("threats"):
            if "cacheDuration" not in a:raise ValueError
            return dict(missing(name),fact="No listing for the HTTPS homepage")
        exact = any(isinstance(t,dict) and t.get("url") == "https://"+value+"/"
                    and isinstance(t.get("threatTypes"),list) and "MALWARE" in t["threatTypes"]
                    for t in a["threats"])
        return dict(dated(name,"Google Safe Browsing reports a possible threat on the HTTPS homepage.",
                          "strong",datetime.now(timezone.utc).timestamp()), homepageMalware=exact)
    if name==FOX:
        r=await client.post("https://threatfox-api.abuse.ch/api/v1/",headers={"Auth-Key":key},
            json={"query":"search_ioc","search_term":value,"exact_match":True})
    else:
        r=await client.post("https://mb-api.abuse.ch/api/v1/",headers={"Auth-Key":key},
            data={"query":"get_info","hash":value})
    a=r.raise_for_status().json()
    if a["query_status"] in ("no_result","hash_not_found"):return missing(name)
    if a["query_status"]!="ok":raise ValueError
    for item in a["data"]:
        if name==FOX and (item["ioc_type"]!="domain" or item["ioc"].lower()!=value):continue
        if name==BAZAAR and item["sha256_hash"].lower()!=value:continue
        row=dated(name,"Exact malware-associated record","strong",item.get("last_seen") or item.get("first_seen"))
        size=item.get("file_size")
        return enrich(row,item,{"First seen":"first_seen","Last seen":"last_seen"},
                      {"Family":item.get("malware_printable") or item.get("signature"),
                       "Threat":item.get("threat_type_desc"),"Tags":tags(item.get("tags")),
                       "File type":item.get("file_type"),"File name":item.get("file_name"),
                       "Size":f"{size:,} bytes" if type(size)==int and size>=0 else None})
    return missing(name)

async def lookup(client,name,kind,value):
    try:
        async with asyncio.timeout(5):
            return await fetch(client,name,kind,value)
    except (TimeoutError,httpx.TimeoutException):
        return missing(name,"Timeout")
    except httpx.HTTPStatusError as exc:
        return missing(name,"Limited" if exc.response.status_code==429 else "Unavailable")
    except (httpx.HTTPError,ValueError,KeyError,TypeError,AttributeError,OSError,OverflowError):
        return missing(name,"Unavailable")
