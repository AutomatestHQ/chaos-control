# SPDX-License-Identifier: MIT
"""Scoped virtual MCP toolset composer, JTI replay guard, IPv6 SSRF & symlink firewall."""
from __future__ import annotations

import ipaddress
import os
import urllib.parse
from collections import OrderedDict
from pathlib import Path
from typing import Mapping, Sequence

try:
    from core.version import APP_VERSION, APP_VERSION_CODE
except ImportError:  # pragma: no cover - direct sys.path/core import fallback
    APP_VERSION = "4.0.3"
    APP_VERSION_CODE = 38

MAX_APPROVALS = 1
CANONICAL_DEVICE_ALIASES = frozenset({"phone", "desktop", "mobile", "workstation"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
SIIT_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
TEREDO_NET = ipaddress.IPv6Network("2001::/32")
SIX_TO_FOUR_NET = ipaddress.IPv6Network("2002::/16")
IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")


def _extract_embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        # teredo returns (server, client) where client is already bitwise-NOT decoded
        return ip.teredo[1]
    raw = int(ip)
    if ip in SIIT_NET or ip in NAT64_WELL_KNOWN or ip in NAT64_LOCAL or ip in IPV4_COMPAT_NET:
        return ipaddress.IPv4Address(raw & 0xFFFFFFFF)
    return None


def is_ssrf_blocked_ip(raw_ip: str) -> bool:
    """Block private, loopback, link-local, metadata, and IPv6-embedded IPv4 SSRF (GHSA-2qr3-gwqx-23xc)."""
    cleaned = raw_ip.strip().strip("[]")
    if "%" in cleaned:
        # IPv6 zone-scoped addresses are always link/host-local and must be blocked.
        return True
    ip = ipaddress.ip_address(cleaned)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in NAT64_LOCAL:
            return True
        if ip.teredo is not None:
            server_v4, client_v4 = ip.teredo
            if is_ssrf_blocked_ip(str(client_v4)) or is_ssrf_blocked_ip(str(server_v4)):
                return True
        else:
            embedded = _extract_embedded_ipv4(ip)
            if embedded is not None and is_ssrf_blocked_ip(str(embedded)):
                return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_loopback_proxy_request(bind_host: str, origin: str | None, bearer_token: str | None) -> bool:
    """Prevent CVE-2025-49596 0.0.0.0 DNS-rebinding proxy RCE."""
    if not isinstance(bind_host, str) or bind_host.strip().lower() not in LOOPBACK_HOSTS:
        return False
    if not isinstance(bearer_token, str):
        return False
    tok = bearer_token.strip()
    if len(tok) < 16 or any(ch.isspace() or ord(ch) < 0x20 for ch in tok):
        return False
    if origin is not None:
        if not isinstance(origin, str) or not origin.strip():
            return False
        parsed = urllib.parse.urlparse(origin.strip())
        if parsed.scheme != "http":
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
            return False
        origin_host = (parsed.hostname or "").strip().lower()
        if origin_host not in LOOPBACK_HOSTS:
            return False
    return True


def is_path_within_confined_roots(candidate_path: str, allowed_roots: Sequence[str]) -> bool:
    """Separator-bounded realpath confinement (blocks CVE-2025-53109 / CVE-2025-53110)."""
    if not isinstance(candidate_path, str) or not candidate_path or "\x00" in candidate_path:
        return False
    real_cand = Path(os.path.realpath(candidate_path))
    for root in allowed_roots:
        if not isinstance(root, str) or not root or "\x00" in root:
            continue
        real_root = Path(os.path.realpath(root))
        if real_cand == real_root:
            return True
        try:
            real_cand.relative_to(real_root)
            return True
        except ValueError:
            continue
    return False


class IdentityAndJtiGuard:
    """Per-upstream propagate_identity=False default + bounded JTI replay cache (CVE-2026-110278)."""

    def __init__(self, max_entries: int = 1024) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError(f"max_entries must be a positive int: {max_entries!r}")
        self._max_entries = max_entries
        self._seen: OrderedDict[str, int] = OrderedDict()

    def build_upstream_headers(
        self,
        *,
        incoming_headers: Mapping[str, str],
        propagate_identity: bool = False,
        jti: str,
        expires_at_ms: int,
        now_ms: int | None = None,
    ) -> dict[str, str]:
        norm_jti = jti.strip() if isinstance(jti, str) else ""
        if not norm_jti:
            raise ValueError("Missing or empty JTI (CWE-294)")
        if isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int):
            raise ValueError(f"Invalid expires_at_ms: {expires_at_ms!r}")
        if now_ms is not None:
            if isinstance(now_ms, bool) or not isinstance(now_ms, int):
                raise ValueError(f"Invalid now_ms: {now_ms!r}")
            expired = [k for k, exp in self._seen.items() if exp <= now_ms]
            for k in expired:
                self._seen.pop(k, None)
            if expires_at_ms <= now_ms:
                raise ValueError(f"Expired JTI rejected (CWE-294): {norm_jti}")
        if norm_jti in self._seen:
            raise ValueError(f"JTI replay rejected (CWE-294): {norm_jti}")
        self._seen[norm_jti] = expires_at_ms
        while len(self._seen) > self._max_entries:
            self._seen.popitem(last=False)
        out: dict[str, str] = {"X-Request-JTI": norm_jti}
        if propagate_identity:
            for k, v in incoming_headers.items():
                if k.lower() == "authorization":
                    out["Authorization"] = v
                    break
        return out


def compose_virtual_toolset(
    *,
    target_alias: str,
    requested_tools: Sequence[str],
    allowed_tools: Sequence[str],
) -> dict[str, object]:
    """Lock APP_VERSION=4.0.3, APP_VERSION_CODE=38, MAX_APPROVALS=1, canonical device aliases."""
    norm_alias = target_alias.strip().lower() if isinstance(target_alias, str) else ""
    if norm_alias not in CANONICAL_DEVICE_ALIASES:
        raise ValueError(f"Unsupported device alias: {target_alias!r}")
    allowed = set(allowed_tools)
    scoped = sorted({t for t in requested_tools if t in allowed})
    return {
        "app_version": APP_VERSION,
        "app_version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "target_alias": norm_alias,
        "tools": scoped,
    }
