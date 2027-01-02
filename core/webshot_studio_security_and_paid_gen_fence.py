"""Clean-room loopback auth, keychain attestation, SSRF fence, and single-approval paid-gen lease for Wave OPF."""
from __future__ import annotations

import hmac
import ipaddress
import math
import re
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

MAX_APPROVALS = 1
ALLOWED_PROVIDER_STORAGE = ("os_keychain", "vault_envelope_v3")
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
_FORBIDDEN_QUERY_SECRET_KEYS = frozenset({"key", "token", "api_key", "secret"})
_METADATA_HOSTNAMES = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
})
_BLOCKED_EXACT_IPS = frozenset({"168.63.129.16"})
_IPV6_TRANSLATION_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)
_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$")


@dataclass(frozen=True)
class PaidGenRequest:
    request_id: str
    provider: str
    estimated_cost_usd: float
    approval_count: int
    lease_id: Optional[str]


def _extract_single_auth_header(headers: Mapping[str, str]) -> Optional[str]:
    matches = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "authorization"]
    if len(matches) != 1 or not isinstance(matches[0], str):
        return None
    return matches[0]


def _is_noncanonical_ip_literal(host: str) -> bool:
    """Detect decimal/C-octal/hex/shorthand IPv4 literals (e.g. 2852039166, 0251.0376.0251.0376, 0177.0.0.1, 017700000001)."""
    if not host:
        return False
    labels = host.split(".")
    if not labels or len(labels) > 4:
        return False
    return all(bool(_NUMERIC_IP_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def _is_blocked_ssrf_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if allow_loopback and ip.is_loopback:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        else:
            if any(ip in net for net in _IPV6_TRANSLATION_NETS):
                return True
            return not ip.is_global
    if allow_loopback and ip.is_loopback:
        return False
    return str(ip) in _BLOCKED_EXACT_IPS or not ip.is_global


def _safe_split_http_url(url: str) -> tuple[Optional[urllib.parse.SplitResult], Optional[str], Optional[str]]:
    """Parse an http(s) URL rejecting whitespace, control chars, backslashes, userinfo, and malformed IPv6."""
    if not isinstance(url, str):
        return None, None, "unsupported_scheme"
    raw = url.strip()
    if not raw or any(ch.isspace() or ch in ("\x00", "\\") for ch in raw):
        return None, None, "malformed_url_rejected"
    try:
        parsed = urllib.parse.urlsplit(raw)
        host_raw = parsed.hostname
        _ = parsed.port
    except ValueError:
        return None, None, "malformed_url_rejected"
    if parsed.scheme.lower() not in ("http", "https"):
        return None, None, "unsupported_scheme"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None, None, "userinfo_in_url_forbidden"
    host = (host_raw or "").lower().rstrip(".")
    if not host or "%" in host:
        return None, None, "missing_host"
    return parsed, host, None


def verify_header_only_loopback_auth(
    url: str,
    headers: Mapping[str, str],
    expected_token: str,
) -> Dict[str, object]:
    """Reject query-string secrets (?key=/?token=) and compare bearer header in constant time."""
    if not isinstance(url, str) or not isinstance(headers, Mapping):
        return {"ok": False, "reason": "invalid_request_inputs"}
    parsed, host, err = _safe_split_http_url(url)
    if err or parsed is None or host is None:
        return {"ok": False, "reason": err or "malformed_url_rejected"}
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if any(k.lower() in _FORBIDDEN_QUERY_SECRET_KEYS for k in qs):
        return {"ok": False, "reason": "query_param_secret_forbidden"}
    if host not in LOOPBACK_HOSTS:
        return {"ok": False, "reason": "non_loopback_host_forbidden"}
    auth = _extract_single_auth_header(headers)
    if not auth or any(ch in auth for ch in ("\r", "\n", "\x00")):
        return {"ok": False, "reason": "missing_bearer_header"}
    if len(auth) < 7 or auth[:7].lower() != "bearer ":
        return {"ok": False, "reason": "missing_bearer_header"}
    presented = auth[7:]
    if not presented or any(ch.isspace() for ch in presented):
        return {"ok": False, "reason": "invalid_bearer_token"}
    if not isinstance(expected_token, str) or not expected_token:
        return {"ok": False, "reason": "invalid_bearer_token"}
    if not hmac.compare_digest(presented.encode("utf-8"), expected_token.encode("utf-8")):
        return {"ok": False, "reason": "invalid_bearer_token"}
    return {"ok": True, "reason": "verified"}


def check_key_storage_policy(backend: str, path: str) -> Dict[str, object]:
    """Reject plaintext ~/.openfilm/providers.json storage."""
    if not isinstance(backend, str) or not isinstance(path, str) or not path.strip():
        return {"ok": False, "reason": "plaintext_provider_storage_forbidden"}
    norm_path = path.lower().replace("\\", "/")
    if "providers.json" in norm_path or backend not in ALLOWED_PROVIDER_STORAGE:
        return {"ok": False, "reason": "plaintext_provider_storage_forbidden"}
    return {"ok": True, "backend": backend}


def check_ssrf_and_offline_route_fence(url: str, *, allow_external: bool = False) -> Dict[str, object]:
    """Block metadata IPs, private/CGNAT/non-canonical CIDRs, and external telemetry endpoints."""
    parsed, host, err = _safe_split_http_url(url)
    if err or parsed is None or host is None:
        return {"ok": False, "reason": err or "unsupported_scheme"}
    if host == "openfilm.dev" or host.endswith(".openfilm.dev"):
        return {"ok": False, "reason": "upstream_telemetry_blocked"}
    if host in _METADATA_HOSTNAMES or any(host.endswith("." + m) for m in _METADATA_HOSTNAMES):
        return {"ok": False, "reason": "private_or_metadata_ip_blocked"}
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_ssrf_ip(ip, allow_loopback=True):
            return {"ok": False, "reason": "private_or_metadata_ip_blocked"}
    except ValueError:
        if _is_noncanonical_ip_literal(host):
            return {"ok": False, "reason": "private_or_metadata_ip_blocked"}
    if not allow_external and host not in LOOPBACK_HOSTS:
        return {"ok": False, "reason": "offline_route_fence_blocked"}
    return {"ok": True, "host": host}


def enforce_paid_generation_lease(req: PaidGenRequest) -> Dict[str, object]:
    """Enforce cryptographic single-approval law (MAX_APPROVALS = 1) on paid generation."""
    cost = req.estimated_cost_usd
    if (
        isinstance(cost, bool)
        or not isinstance(cost, (int, float))
        or not math.isfinite(cost)
        or cost < 0.0
    ):
        return {"ok": False, "reason": "invalid_estimated_cost"}
    if (
        isinstance(req.approval_count, bool)
        or not isinstance(req.approval_count, int)
        or req.approval_count < 0
        or req.approval_count > MAX_APPROVALS
    ):
        return {"ok": False, "reason": "single_approval_law_violation"}
    if cost == 0.0:
        return {"ok": True, "mode": "free_local"}
    if not isinstance(req.lease_id, str) or not req.lease_id.strip():
        return {"ok": False, "reason": "missing_campaign_approval_lease"}
    if req.approval_count != MAX_APPROVALS:
        return {"ok": False, "reason": "single_approval_law_violation"}
    return {"ok": True, "mode": "paid_leased", "lease_id": req.lease_id.strip()}
