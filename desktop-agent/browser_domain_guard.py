"""RFC-3986 canonical domain guard for browser navigation (#144)."""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable
from urllib.parse import urljoin, urlsplit

BROWSER_DOMAIN_DENIED = "BROWSER_DOMAIN_DENIED"
_BLOCKED_SCHEMES = frozenset({"file", "javascript", "data", "blob", "ftp"})


def _canonical_host(host: str) -> str:
    text = (host or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.endswith("."):
        text = text.rstrip(".")
    return text


def canonicalize_browser_url(url: str) -> dict[str, Any]:
    raw = str(url or "").strip()
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme in _BLOCKED_SCHEMES or scheme not in {"http", "https", "about"}:
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "scheme"}
    if scheme == "about":
        return {"ok": True, "scheme": scheme, "host": "", "url": raw}
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "userinfo"}
    host = _canonical_host(parts.hostname or "")
    if not host:
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "missing_host"}
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 6 and (ip.ipv4_mapped is not None or host.startswith("::ffff:")):
            return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "ipv6_mapped"}
        if not ip.is_loopback:
            return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "ip_literal"}
    except ValueError:
        pass
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    if port in {None, default_port}:
        port = None
    return {
        "ok": True,
        "scheme": scheme,
        "host": host,
        "port": port,
        "url": raw,
    }


def _matches(host: str, patterns: Iterable[str]) -> bool:
    host_c = _canonical_host(host)
    for raw in patterns:
        pat = _canonical_host(str(raw))
        if not pat:
            continue
        if host_c == pat:
            return True
        if host_c.endswith("." + pat):
            return True
    return False


def authorize_browser_url(
    url: str,
    *,
    allowed_domains: Iterable[str] | None = None,
    prohibited_domains: Iterable[str] | None = None,
) -> dict[str, Any]:
    canon = canonicalize_browser_url(url)
    if not canon.get("ok"):
        return canon
    host = str(canon.get("host") or "")
    prohibited = list(prohibited_domains or [])
    allowed = list(allowed_domains or [])
    if host and _matches(host, prohibited):
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "prohibited", "host": host}
    if allowed and host and not _matches(host, allowed):
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "not_allowed", "host": host}
    return {"ok": True, **canon}


def intercept_redirect(current_url: str, location: str, **policy: Any) -> dict[str, Any]:
    joined = urljoin(str(current_url or ""), str(location or ""))
    return authorize_browser_url(joined, **policy)
