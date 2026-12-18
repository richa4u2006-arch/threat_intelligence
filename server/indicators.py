import ipaddress, re
from fastapi import HTTPException

def target(value):
    if re.fullmatch("[a-fA-F0-9]{64}",value): return "files",value.lower()
    try:
        ip=ipaddress.ip_address(value)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",value):
            raise HTTPException(400)
        if value.split(".")[-1] in {"example","invalid","internal","test","lan","local","localhost","home","corp","onion","arpa"}:
            raise HTTPException(400)
        return "domains",value
    if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in value or str(ip)!=value:
        raise HTTPException(400)
    return "ip_addresses",str(ip)
