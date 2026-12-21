"""RFC-3986 canonical domain guard for browser navigation (#144)."""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable
from urllib.parse import urljoin, urlsplit

try:
    from core.host_gateway_egress import has_ipv6_zone
except ImportError:  # pragma: no cover - desktop-agent run without the repo root on sys.path
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))
    from core.host_gateway_egress import has_ipv6_zone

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
    if has_ipv6_zone(parts.netloc or ""):
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "ipv6_zone"}
    try:
        hostname = parts.hostname or ""
        port = parts.port
    except ValueError:
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "malformed"}
    host = _canonical_host(hostname)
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


# ---- #149 Service-Worker / Shared-Worker domain enforcement (GHSA-xfxg-8r4q-wj4v) ----------------
WORKER_TARGET_TYPES = ("service_worker", "shared_worker", "worker")
GUARDED_TARGET_TYPES = ("page", "iframe", *WORKER_TARGET_TYPES)


def has_domain_policy(allowed_domains: Iterable[str] | None, prohibited_domains: Iterable[str] | None) -> bool:
    return bool(list(allowed_domains or [])) or bool(list(prohibited_domains or []))


def auto_attach_params() -> dict[str, Any]:
    """CDP ``Target.setAutoAttach`` params whose filter includes every worker target type."""
    return {
        "autoAttach": True,
        "waitForDebuggerOnStart": False,
        "flatten": True,
        "filter": [{"type": t, "exclude": False} for t in GUARDED_TARGET_TYPES],
    }


def discover_targets_params() -> dict[str, Any]:
    return {"discover": True, "filter": [{"type": t, "exclude": False} for t in GUARDED_TARGET_TYPES]}


def authorize_target(target_info: dict[str, Any] | None, **policy: Any) -> dict[str, Any]:
    """Decide whether an auto-attached/discovered CDP target may live. Workers are guarded too."""
    info = target_info if isinstance(target_info, dict) else {}
    ttype = str(info.get("type") or "")
    url = str(info.get("url") or "")
    if ttype not in GUARDED_TARGET_TYPES:
        return {"ok": True, "action": "ignore", "type": ttype}
    if not url or url == "about:blank":
        return {"ok": True, "action": "allow", "type": ttype}
    decision = authorize_browser_url(url, **policy)
    if decision.get("ok"):
        return {"ok": True, "action": "allow", "type": ttype}
    return {
        "ok": False,
        "action": "close",
        "type": ttype,
        "target_id": str(info.get("targetId") or ""),
        "error_code": BROWSER_DOMAIN_DENIED,
        "reason": decision.get("reason"),
    }


def route_decision(url: str, **policy: Any) -> dict[str, Any]:
    """Per-request decision for context routing (covers fetch() from dedicated workers too)."""
    scheme = urlsplit(str(url or "")).scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"}:
        return {"ok": True, "reason": "non_network_scheme"}
    if scheme in {"ws", "wss"}:
        url = ("https" if scheme == "wss" else "http") + str(url)[len(scheme):]
    return authorize_browser_url(url, **policy)
