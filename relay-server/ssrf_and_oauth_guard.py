#!/usr/bin/env python3
"""Pure-stdlib Egress SSRF Private/CGNAT Blocker & OAuth Callback State/PKCE Guard (CC-5).

Clean-room defenses:
  - Blocks RFC1918, loopback, link-local/IMDS (169.254.0.0/16, fe80::/10), Azure WireServer
    (168.63.129.16), RFC6598 CGNAT (100.64.0.0/10), IPv6 ULA, IPv4-mapped IPv6 private ranges,
    IPv6 zone IDs (%zone), non-https schemes, and untrusted `*.onorca.dev` relays.
  - Enforces single-use 0600 cryptographic `state` + S256 PKCE + exact loopback port/origin check
    on local OAuth callbacks (closing Dyad CVE-2026-111988).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import hashlib
import hmac
import ipaddress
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
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_PENDING_STATES = 256


def _is_blocked_ip(ip_text: str) -> bool:
    if "%" in ip_text:
        return True
    ip_obj = ipaddress.ip_address(ip_text)
    resolved = ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj
    if any(resolved in net for net in BLOCKED_NETWORKS):
        return True
    return not resolved.is_global


def assert_public_egress_url(
    raw_url: str,
    *,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> None:
    """Fail closed with PermissionError if URL scheme, host, or any resolved IP is non-global/blocked."""
    text = str(raw_url or "").strip()
    if "%" in text and "[" in text:
        raise PermissionError(f"SSRF_IPV6_ZONE_DENIED:{text}")
    parsed = urlparse(text)
    if (parsed.scheme or "").lower() != "https":
        raise PermissionError(f"SSRF_SCHEME_DENIED:{parsed.scheme}")
    host = (parsed.hostname or "").strip().lower()
    if not host or host == "onorca.dev" or host.endswith(".onorca.dev") or "%" in host:
        raise PermissionError(f"SSRF_OR_UNTRUSTED_RELAY_HOST_DENIED:{host}")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise PermissionError(f"SSRF_INVALID_PORT:{host}") from exc
    infos = resolver(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise PermissionError(f"SSRF_DNS_EMPTY:{host}")
    for info in infos:
        ip_str = str(info[4][0])
        if _is_blocked_ip(ip_str):
            raise PermissionError(f"SSRF_NON_GLOBAL_IP_DENIED:{host}->{ip_str}")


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
    """Enforce exact loopback Host:port and optional loopback Origin match on local OAuth callbacks."""
    if expected_port <= 0 or expected_port > 65535:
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
        parts = urlparse(str(origin_header).strip())
        o_host = (parts.hostname or "").strip().lower()
        if (parts.scheme or "").lower() not in ("http", "https") or o_host not in _LOOPBACK_HOSTS or parts.port != expected_port:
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
        ts = time.monotonic() if now is None else float(now)
        self._evict_expired(ts)
        if len(self._pending) >= self.max_pending:
            raise PermissionError("OAUTH_PENDING_CAP_EXCEEDED")
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = compute_pkce_s256_challenge(verifier)
        self._pending[state] = (challenge, int(expected_port), ts + self.ttl_s)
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
