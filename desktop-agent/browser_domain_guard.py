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
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return {"ok": False, "error_code": BROWSER_DOMAIN_DENIED, "reason": "control_chars"}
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


# ---- ADR-008 Live-Attach Target-Scoped Domain & Cookie-Exfiltration Guards -----------------------
LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN = "LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN"
_LIVE_FORBIDDEN_COOKIE_CMDS = frozenset(
    {
        "browser_storage_save",
        "browser_storage_load",
        "browser_storage_state",
        "browser_get_cookies",
        "browser_getcookies",
        "browser_get_all_cookies",
        "browser_export_cookies",
        "network_get_all_cookies",
        "network_getallcookies",
        "network_get_cookies",
        "network_getcookies",
        "storage_get_cookies",
        "storage_getcookies",
        "storage_get_all_cookies",
        "page_get_cookies",
        "page_getcookies",
    }
)
_OAUTH_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "bearer",
        "client_secret",
        "code",
        "csrf",
        "id_token",
        "jsessionid",
        "jwt",
        "oauth_token",
        "oauth_verifier",
        "passwd",
        "password",
        "refresh_token",
        "samlresponse",
        "secret",
        "session",
        "session_id",
        "session_key",
        "sid",
        "sig",
        "signature",
        "state",
        "ticket",
        "token",
        "x-amz-credential",
        "x-amz-security-token",
        "x-amz-signature",
        "x-goog-signature",
        "xsrf",
    }
)


def guard_live_profile_cookie_export(mode: str, command: str) -> dict[str, Any]:
    """Block storage_state export/import and raw CDP/SHAFT cookie dumps in `live_attach` mode."""
    import re

    clean_mode = str(mode or "").strip().lower()
    clean_cmd = str(command or "").strip()
    norm_cmd = re.sub(r"[.\-\s]+", "_", clean_cmd.lower()).strip("_")
    if norm_cmd.startswith("shaft_"):
        norm_cmd = norm_cmd[len("shaft_") :]
    if clean_mode == "live_attach" and norm_cmd in _LIVE_FORBIDDEN_COOKIE_CMDS:
        return {
            "ok": False,
            "error_code": LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN,
            "command": clean_cmd,
        }
    return {"ok": True, "command": clean_cmd}


def _scrub_matrix_path(path: str) -> tuple[str, bool]:
    if ";" not in path:
        return path, False
    changed = False
    out_segs: list[str] = []
    for seg in path.split("/"):
        if ";" not in seg:
            out_segs.append(seg)
            continue
        pieces = seg.split(";")
        new_pieces = [pieces[0]]
        for item in pieces[1:]:
            if "=" in item:
                k, v = item.split("=", 1)
                if k.strip().lower() in _OAUTH_SENSITIVE_QUERY_KEYS:
                    new_pieces.append(f"{k}=[REDACTED]")
                    changed = True
                else:
                    new_pieces.append(item)
            else:
                new_pieces.append(item)
        out_segs.append(";".join(new_pieces))
    return "/".join(out_segs), changed


def _looks_like_nested_url(val: str) -> bool:
    low = val.strip().lower()
    return (
        low.startswith(("http://", "https://", "ws://", "wss://"))
        or ("://" in low and ("?" in low or ";" in low or "#" in low))
        or (low.startswith("/") and ("?" in low or ";" in low or "#" in low))
    )


def scrub_oauth_url_params(url: str, *, _depth: int = 0) -> str:
    """Redact OAuth/bearer query/matrix parameters, fragments, userinfo, and nested redirect URLs."""
    import re
    from urllib.parse import unquote_plus, urlencode, urlunsplit

    raw = str(url or "")
    if _depth > 3:
        return raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "[REDACTED_URL]"
    netloc = parts.netloc
    changed = False
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
        changed = True
    path, path_changed = _scrub_matrix_path(parts.path)
    if path_changed:
        changed = True
    query = parts.query
    if query:
        cleaned_pairs: list[tuple[str, str]] = []
        tokens = re.split(r"[&;]", query)
        if ";" in query:
            changed = True
        for tok in tokens:
            if not tok:
                continue
            if "=" in tok:
                k_raw, v_raw = tok.split("=", 1)
                k = unquote_plus(k_raw)
                v = unquote_plus(v_raw)
            else:
                k = unquote_plus(tok)
                v = ""
            if k.strip().lower() in _OAUTH_SENSITIVE_QUERY_KEYS:
                cleaned_pairs.append((k, "[REDACTED]"))
                changed = True
            elif _looks_like_nested_url(v):
                nested_scrubbed = scrub_oauth_url_params(v, _depth=_depth + 1)
                if nested_scrubbed != v:
                    changed = True
                cleaned_pairs.append((k, nested_scrubbed))
            else:
                cleaned_pairs.append((k, v))
        if changed:
            query = urlencode(cleaned_pairs)
    if parts.fragment:
        changed = True
    if not changed:
        return raw
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def authorize_live_attach_target(
    target_info: dict[str, Any] | None,
    *,
    owned_target_ids: Iterable[str],
    parent_owned: bool = False,
    **policy: Any,
) -> dict[str, Any]:
    """Enforce domain policy strictly on agent-owned targets/popups/iframes/workers without closing user tabs."""
    info = target_info if isinstance(target_info, dict) else {}
    tid = str(info.get("targetId") or "")
    opener_id = str(info.get("openerId") or "")
    opener_frame = str(info.get("openerFrameId") or "")
    owned = {str(x) for x in (owned_target_ids or []) if str(x)}
    is_agent_lineage = bool(
        parent_owned
        or (tid and tid in owned)
        or (opener_id and opener_id in owned)
        or (opener_frame and opener_frame in owned)
    )
    if not is_agent_lineage:
        return {
            "ok": True,
            "action": "preserve_user_target",
            "owned_by_agent": False,
            "target_id": tid,
            "type": str(info.get("type") or ""),
        }
    res = dict(authorize_target(info, **policy))
    res["owned_by_agent"] = True
    if tid:
        res["promote_owned_target_id"] = tid
    return res
