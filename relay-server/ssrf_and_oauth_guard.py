#!/usr/bin/env python3
"""Pure-stdlib Egress SSRF Private/CGNAT Blocker & OAuth Callback State/PKCE Guard (CC-5).

Clean-room defenses:
  - Blocks RFC1918, loopback, link-local/IMDS (169.254.0.0/16, fe80::/10), Azure WireServer
    (168.63.129.16), RFC6598 CGNAT (100.64.0.0/10), IPv6 ULA, NAT64/6to4/Teredo/IPv4-mapped
    private ranges, IPv6 zone IDs (%zone), non-https schemes, control/whitespace/userinfo/port-0
    URL smuggling, non-canonical numeric IPv4 literals, internal TLDs, and `*.onorca.dev` relays.
  - Returns pinned validated IP strings for direct connection without DNS-rebinding TOCTOU.
  - Enforces single-use 0600 cryptographic `state` + S256 PKCE + exact loopback port/origin check
    on local OAuth callbacks (closing Dyad CVE-2026-111988).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import time
from typing import Any, Callable
from urllib.parse import urlparse

BLOCKED_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),   # RFC3927 link-local & cloud IMDS
    ipaddress.ip_network("100.64.0.0/10"),    # RFC6598 CGNAT (OpenDesign SSRF guard)
    ipaddress.ip_network("168.63.129.16/32"), # Azure WireServer
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/96"),            # Deprecated IPv4-compatible IPv6
    ipaddress.ip_network("64:ff9b::/96"),     # RFC6052 NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),   # RFC8215 NAT64 local-use prefix
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_DENIED_EXACT_HOSTS: frozenset[str] = frozenset({
    "onorca.dev",
    "localhost",
    "metadata",
    "metadata.google.internal",
})
_DENIED_HOST_SUFFIXES: tuple[str, ...] = (
    ".onorca.dev",
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
)
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)
_MAX_PENDING_STATES = 256


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    """Detect decimal-int, hex, octal, or shorthand numeric IPv4 literals (e.g. 2130706433, 0177.0.0.1, 127.1)."""
    if ":" in host:
        return False
    labels = host.split(".")
    if not labels or not all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    try:
        canon = str(ipaddress.IPv4Address(host))
    except ValueError:
        return True
    return canon != host


def _is_blocked_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip_obj(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip_obj(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_blocked_ip_obj(server_ip) or _is_blocked_ip_obj(client_ip):
                return True
    if any(ip_obj in net for net in BLOCKED_NETWORKS):
        return True
    if (
        ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    return False


def _is_blocked_ip(ip_text: str) -> bool:
    if "%" in ip_text:
        return True
    ip_obj = ipaddress.ip_address(ip_text)
    return _is_blocked_ip_obj(ip_obj)


def assert_public_egress_url(
    raw_url: str,
    *,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> tuple[str, ...]:
    """Fail closed with PermissionError if URL or any resolved IP is non-global/blocked; return pinned IPs."""
    if not isinstance(raw_url, str) or not raw_url:
        raise PermissionError("SSRF_URL_EMPTY")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch == "\u00a0" for ch in raw_url):
        raise PermissionError("SSRF_URL_CONTROL_OR_WHITESPACE_DENIED")
    if "\\" in raw_url:
        raise PermissionError("SSRF_URL_BACKSLASH_DENIED")
    if "%" in raw_url and "[" in raw_url:
        raise PermissionError(f"SSRF_IPV6_ZONE_DENIED:{raw_url}")
    parsed = urlparse(raw_url)
    if (parsed.scheme or "").lower() != "https":
        raise PermissionError(f"SSRF_SCHEME_DENIED:{parsed.scheme}")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise PermissionError("SSRF_USERINFO_DENIED")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "%" in host:
        raise PermissionError(f"SSRF_OR_UNTRUSTED_RELAY_HOST_DENIED:{host}")
    if host in _DENIED_EXACT_HOSTS or any(host.endswith(suf) for suf in _DENIED_HOST_SUFFIXES):
        raise PermissionError(f"SSRF_OR_UNTRUSTED_RELAY_HOST_DENIED:{host}")
    if _is_non_canonical_numeric_ipv4(host):
        raise PermissionError(f"SSRF_NON_CANONICAL_NUMERIC_HOST_DENIED:{host}")
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise PermissionError(f"SSRF_INVALID_PORT:{host}") from exc
    if explicit_port is not None:
        if explicit_port <= 0 or explicit_port > 65535:
            raise PermissionError(f"SSRF_INVALID_PORT:{explicit_port}")
        port = explicit_port
    else:
        port = 443
    infos = resolver(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise PermissionError(f"SSRF_DNS_EMPTY:{host}")
    pinned_ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = str(info[4][0])
        if _is_blocked_ip(ip_str):
            raise PermissionError(f"SSRF_NON_GLOBAL_IP_DENIED:{host}->{ip_str}")
        canon_ip = str(ipaddress.ip_address(ip_str))
        if canon_ip not in seen:
            seen.add(canon_ip)
            pinned_ips.append(canon_ip)
    return tuple(pinned_ips)


def verify_oauth_callback_state(expected_nonce: str, received_state: str) -> None:
    """Constant-time OAuth CSRF state check (Dyad CVE-2026-111988)."""
    if (
        not expected_nonce
        or not received_state
        or len(expected_nonce) < 16
        or not hmac.compare_digest(expected_nonce.encode("utf-8"), received_state.encode("utf-8"))
    ):
        raise PermissionError("OAUTH_CSRF_STATE_MISMATCH")


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 PKCE code_challenge from a 43..128-char code_verifier."""
    verifier = str(code_verifier or "")
    if not (43 <= len(verifier) <= 128):
        raise PermissionError("OAUTH_PKCE_VERIFIER_LENGTH_INVALID")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> None:
    """Verify RFC 7636 S256 PKCE verifier against expected challenge in constant time."""
    if not expected_challenge:
        raise PermissionError("OAUTH_PKCE_CHALLENGE_MISSING")
    actual = compute_pkce_s256_challenge(code_verifier)
    if not hmac.compare_digest(actual.encode("ascii"), str(expected_challenge).encode("ascii")):
        raise PermissionError("OAUTH_PKCE_MISMATCH")


def verify_oauth_loopback_origin(
    *,
    host_header: str,
    origin_header: str | None,
    expected_port: int,
) -> None:
    """Enforce exact loopback Host:port and exact loopback Origin allowlist on local OAuth callbacks."""
    if isinstance(expected_port, bool) or not isinstance(expected_port, int) or expected_port <= 0 or expected_port > 65535:
        raise PermissionError("OAUTH_INVALID_PORT")
    norm_host = (host_header or "").strip().lower()
    allowed_hosts = {
        f"127.0.0.1:{expected_port}",
        f"localhost:{expected_port}",
        f"[::1]:{expected_port}",
    }
    if norm_host not in allowed_hosts:
        raise PermissionError(f"OAUTH_HOST_MISMATCH:{norm_host}")
    if origin_header is not None and str(origin_header).strip():
        norm_origin = str(origin_header).strip().lower()
        allowed_origins = {
            f"{scheme}://{host}:{expected_port}"
            for scheme in ("http", "https")
            for host in ("127.0.0.1", "localhost", "[::1]")
        }
        if norm_origin not in allowed_origins:
            raise PermissionError(f"OAUTH_ORIGIN_MISMATCH:{origin_header}")


class OauthCallbackGuard:
    """Bounded single-use OAuth state + S256 PKCE verifier with TTL expiration."""

    def __init__(self, *, ttl_s: float = 300.0, max_pending: int = _MAX_PENDING_STATES) -> None:
        self.ttl_s = max(10.0, float(ttl_s))
        self.max_pending = max(1, min(_MAX_PENDING_STATES, int(max_pending)))
        self._pending: OrderedDict[str, tuple[str, int, float]] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, (_, _, exp) in self._pending.items() if exp <= now]
        for k in expired:
            self._pending.pop(k, None)

    def issue(self, *, expected_port: int, now: float | None = None) -> dict[str, str]:
        if isinstance(expected_port, bool) or not isinstance(expected_port, int) or expected_port <= 0 or expected_port > 65535:
            raise PermissionError("OAUTH_INVALID_PORT")
        ts = time.monotonic() if now is None else float(now)
        self._evict_expired(ts)
        if len(self._pending) >= self.max_pending:
            raise PermissionError("OAUTH_PENDING_CAP_EXCEEDED")
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = compute_pkce_s256_challenge(verifier)
        self._pending[state] = (challenge, expected_port, ts + self.ttl_s)
        return {"state": state, "code_verifier": verifier, "code_challenge": challenge, "method": "S256"}

    def consume_and_verify(
        self,
        *,
        received_state: str,
        code_verifier: str,
        host_header: str,
        origin_header: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.monotonic() if now is None else float(now)
        self._evict_expired(ts)
        entry = self._pending.pop(str(received_state or ""), None)
        if entry is None:
            raise PermissionError("OAUTH_CSRF_STATE_MISMATCH")
        expected_challenge, expected_port, _exp = entry
        verify_oauth_loopback_origin(
            host_header=host_header,
            origin_header=origin_header,
            expected_port=expected_port,
        )
        verify_pkce_s256(code_verifier, expected_challenge)
        return {"ok": True, "port": expected_port}
