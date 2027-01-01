# SPDX-License-Identifier: MIT
"""Scoped virtual MCP toolset composer, JTI replay guard, IPv6 SSRF & symlink firewall."""
from __future__ import annotations

import ipaddress
import os
import threading
import time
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

AZURE_WIRESERVER_IP = ipaddress.IPv4Address("168.63.129.16")
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
SIIT_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")


def _has_control_or_nul(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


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
    if isinstance(ip, ipaddress.IPv4Address) and (ip in CGNAT_NET or ip == AZURE_WIRESERVER_IP):
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_loopback_proxy_request(bind_host: str, origin: str | None, bearer_token: str | None) -> bool:
    """Prevent CVE-2025-49596 0.0.0.0 DNS-rebinding proxy RCE."""
    if not isinstance(bind_host, str) or bind_host.strip().lower() not in LOOPBACK_HOSTS:
        return False
    if not isinstance(bearer_token, str):
        return False
    if _has_control_or_nul(bearer_token) or any(ch.isspace() for ch in bearer_token):
        return False
    if len(bearer_token) < 16:
        return False
    if origin is not None:
        if (
            not isinstance(origin, str)
            or not origin
            or "\\" in origin
            or _has_control_or_nul(origin)
            or any(ch.isspace() for ch in origin)
        ):
            return False
        parsed = urllib.parse.urlparse(origin)
        if parsed.scheme != "http":
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is not None and not (1 <= port <= 65535):
            return False
        if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
            return False
        origin_host = (parsed.hostname or "").strip().lower()
        if origin_host not in LOOPBACK_HOSTS:
            return False
    return True


def is_path_within_confined_roots(candidate_path: str, allowed_roots: Sequence[str]) -> bool:
    """Separator-bounded realpath confinement (blocks CVE-2025-53109 / CVE-2025-53110)."""
    if isinstance(allowed_roots, (str, bytes)):
        return False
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
    """Per-upstream propagate_identity=False default + fail-closed bounded JTI replay cache (CVE-2026-110278)."""

    def __init__(self, max_entries: int = 1024) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError(f"max_entries must be a positive int: {max_entries!r}")
        self._max_entries = max_entries
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def build_upstream_headers(
        self,
        *,
        incoming_headers: Mapping[str, str],
        propagate_identity: bool = False,
        jti: str,
        expires_at_ms: int,
        now_ms: int | None = None,
    ) -> dict[str, str]:
        if not isinstance(jti, str) or not jti.strip() or _has_control_or_nul(jti):
            raise ValueError("Missing, empty, or unsafe JTI (CWE-294)")
        norm_jti = jti.strip()
        if isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int) or expires_at_ms <= 0:
            raise ValueError(f"Invalid expires_at_ms: {expires_at_ms!r}")

        if now_ms is not None:
            if isinstance(now_ms, bool) or not isinstance(now_ms, int):
                raise ValueError(f"Invalid now_ms: {now_ms!r}")
            effective_now_ms = now_ms
        else:
            effective_now_ms = int(time.time() * 1000)

        if expires_at_ms <= effective_now_ms:
            raise ValueError(f"Expired JTI rejected (CWE-294): {norm_jti}")

        auth_values: list[str] = []
        if propagate_identity:
            for k, v in incoming_headers.items():
                if isinstance(k, str) and k.lower() == "authorization":
                    if not isinstance(v, str) or _has_control_or_nul(v):
                        raise ValueError("Unsafe Authorization header value rejected")
                    auth_values.append(v)
            if len(auth_values) > 1:
                raise ValueError("Duplicate Authorization headers rejected")

        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= effective_now_ms]
            for k in expired:
                self._seen.pop(k, None)
            if norm_jti in self._seen:
                raise ValueError(f"JTI replay rejected (CWE-294): {norm_jti}")
            if len(self._seen) >= self._max_entries:
                raise ValueError("JTI replay cache full (CWE-294)")
            self._seen[norm_jti] = expires_at_ms

        out: dict[str, str] = {"X-Request-JTI": norm_jti}
        if auth_values:
            out["Authorization"] = auth_values[0]
        return out


def compose_virtual_toolset(
    *,
    target_alias: str,
    requested_tools: Sequence[str],
    allowed_tools: Sequence[str],
) -> dict[str, object]:
    """Lock APP_VERSION=4.0.3, APP_VERSION_CODE=38, MAX_APPROVALS=1, canonical device aliases."""
    if isinstance(requested_tools, (str, bytes)) or isinstance(allowed_tools, (str, bytes)):
        raise ValueError("requested_tools and allowed_tools must be sequences of tool names, not str/bytes")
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
