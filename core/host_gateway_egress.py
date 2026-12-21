"""Default-deny host-gateway and bridge egress for networked workers (#141)."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

DENY_HOST_GATEWAY = "DENY_HOST_GATEWAY"
IPV6_ZONE_DENIED = "IPV6_ZONE_DENIED"
_DENIED_NAMES = frozenset(
    {
        "host.docker.internal",
        "gateway.docker.internal",
        "host.containers.internal",
        "metadata.google.internal",
    }
)
_DENIED_NETS = (
    ipaddress.ip_network("172.17.0.0/16"),
    ipaddress.ip_network("172.18.0.0/16"),
    ipaddress.ip_network("10.0.2.0/24"),
    ipaddress.ip_network("192.168.65.0/24"),
)


def has_ipv6_zone(target: str) -> bool:
    """True for RFC-4007 ``%zone_id`` / ``%25zone_id`` on an IPv6 literal (CVE-2026-107289)."""
    text = str(target or "")
    if "%" not in text:
        return False
    start = text.find("[")
    while start != -1:
        end = text.find("]", start + 1)
        if end == -1:
            return "%" in text[start + 1 :]
        if "%" in text[start + 1 : end]:
            return True
        start = text.find("[", end + 1)
    if "://" in text:
        return False
    head = text.split("%", 1)[0].strip()
    if ":" not in head:
        return False
    try:
        return ipaddress.ip_address(head).version == 6
    except ValueError:
        return False


def _host_of(target: str) -> str:
    text = str(target or "").strip()
    if "://" in text:
        return (urlsplit(text).hostname or "").strip().lower()
    return text.split("%", 1)[0].strip("[]").lower()


def deny_host_gateway_egress(target: str) -> dict[str, Any]:
    if has_ipv6_zone(target):
        return {"ok": False, "error_code": IPV6_ZONE_DENIED, "reason": "ipv6_zone"}
    host = _host_of(target)
    if not host:
        return {"ok": False, "error_code": DENY_HOST_GATEWAY, "reason": "empty_host"}
    if host in _DENIED_NAMES:
        return {"ok": False, "error_code": DENY_HOST_GATEWAY, "host": host}
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return {"ok": True, "host": host}
    if ip.is_loopback:
        return {"ok": True, "host": host}
    for net in _DENIED_NETS:
        if ip in net:
            return {"ok": False, "error_code": DENY_HOST_GATEWAY, "host": host}
    if str(ip) in {"172.17.0.1", "192.168.65.1", "10.0.2.2"}:
        return {"ok": False, "error_code": DENY_HOST_GATEWAY, "host": host}
    return {"ok": True, "host": host}
