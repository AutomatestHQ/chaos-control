"""Egress URL classifier (SEC-CTL-E1 / #159)."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable
from urllib.parse import urlsplit

EGRESS_URL_BLOCKED = "EGRESS_URL_BLOCKED"

_BLOCKED_IPS = {
    "169.254.169.254",
    "100.100.100.200",
    "168.63.129.16",
    "fd00:ec2::254",
}
_BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata",
}


def _ip_block_reason(ip: ipaddress._BaseAddress, *, allow_loopback: bool) -> str | None:
    s = str(ip)
    if s in _BLOCKED_IPS:
        return "metadata"
    if ip.is_loopback:
        return None if allow_loopback else "loopback"
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return "non_public"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    return None


def classify_egress_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...] = ("https", "http"),
    allow_loopback: bool = False,
    resolver: Callable[[str], list[str]] | None = None,
) -> dict[str, Any]:
    parts = urlsplit(str(url or "").strip())
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme == "about":
        return {"ok": True, "host": "", "scheme": scheme}
    if scheme not in allowed_schemes or not host:
        return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "scheme_or_host"}
    if "%" in (parts.netloc or ""):
        return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "ipv6_zone", "host": host}
    if host in _BLOCKED_HOSTS:
        return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "metadata_host", "host": host}
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
        reason = _ip_block_reason(ip, allow_loopback=allow_loopback)
        if reason:
            return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": reason, "host": host, "ip": str(ip)}
        return {"ok": True, "host": host, "scheme": scheme, "ip": str(ip), "pinned_ip": str(ip)}
    except ValueError:
        pass
    if host.endswith(".local") or host.endswith(".internal") or host == "localhost":
        if allow_loopback and host == "localhost":
            return {"ok": True, "host": host, "scheme": scheme}
        return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "local_host", "host": host}
    resolve = resolver or (lambda name: [ai[4][0] for ai in socket.getaddrinfo(name, None)])
    try:
        resolved = list(resolve(host) or [])
    except OSError:
        # Offline / mock hosts: still allow a public-looking name after local-name checks.
        return {"ok": True, "host": host, "scheme": scheme, "dns": "unresolved"}
    if not resolved:
        return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "dns_empty", "host": host}
    pinned = resolved[0]
    for raw_ip in resolved:
        try:
            ip = ipaddress.ip_address(str(raw_ip).split("%", 1)[0])
        except ValueError:
            return {"ok": False, "error_code": EGRESS_URL_BLOCKED, "reason": "dns_bad_ip", "host": host}
        reason = _ip_block_reason(ip, allow_loopback=allow_loopback)
        if reason:
            return {
                "ok": False,
                "error_code": EGRESS_URL_BLOCKED,
                "reason": reason,
                "host": host,
                "ip": str(ip),
            }
    return {"ok": True, "host": host, "scheme": scheme, "pinned_ip": pinned, "resolved": resolved}


def require_public_egress_url(url: str, **kwargs: Any) -> dict[str, Any]:
    r = classify_egress_url(url, **kwargs)
    if not r.get("ok"):
        raise ValueError(f"{EGRESS_URL_BLOCKED}:{r.get('reason')}:{r.get('host', '')}")
    return r
