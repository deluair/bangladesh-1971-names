"""Shared rate limiter and logger."""
import ipaddress
import logging

from slowapi import Limiter
from starlette.requests import Request


def client_key(request: Request) -> str:
    """The visitor, as reported by our own proxy. A whole IPv6 /64 counts as one."""
    raw = (request.headers.get("x-real-ip") or (request.client.host if request.client else "")).strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return "unknown"
    if ip.version == 6 and ip.ipv4_mapped is None:
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(getattr(ip, "ipv4_mapped", None) or ip)


limiter = Limiter(key_func=client_key)
logger = logging.getLogger("names1971")
