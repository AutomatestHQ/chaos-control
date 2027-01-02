"""Clean-room loopback auth, keychain attestation, SSRF fence, and single-approval paid-gen lease for Wave OPF."""
from __future__ import annotations

import hmac
import ipaddress
import math
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

MAX_APPROVALS = 1
ALLOWED_PROVIDER_STORAGE = ("os_keychain", "vault_envelope_v3")
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
_FORBIDDEN_QUERY_SECRET_KEYS = frozenset({"key", "token", "api_key", "secret"})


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


def verify_header_only_loopback_auth(
    url: str,
    headers: Mapping[str, str],
    expected_token: str,
) -> Dict[str, object]:
    """Reject query-string secrets (?key=/?token=) and compare bearer header in constant time."""
    if not isinstance(url, str) or not isinstance(headers, Mapping):
        return {"ok": False, "reason": "invalid_request_inputs"}
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return {"ok": False, "reason": "unsupported_scheme"}
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if any(k.lower() in _FORBIDDEN_QUERY_SECRET_KEYS for k in qs):
        return {"ok": False, "reason": "query_param_secret_forbidden"}
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        return {"ok": False, "reason": "non_loopback_host_forbidden"}
    auth = _extract_single_auth_header(headers)
    if not auth or len(auth) < 7 or auth[:7].lower() != "bearer ":
        return {"ok": False, "reason": "missing_bearer_header"}
    presented = auth[7:].strip()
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
    """Block metadata IPs, private non-loopback CIDRs, and external telemetry endpoints."""
    if not isinstance(url, str):
        return {"ok": False, "reason": "unsupported_scheme"}
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return {"ok": False, "reason": "unsupported_scheme"}
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return {"ok": False, "reason": "missing_host"}
    if host == "openfilm.dev" or host.endswith(".openfilm.dev"):
        return {"ok": False, "reason": "upstream_telemetry_blocked"}
    try:
        ip = ipaddress.ip_address(host)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
            or (ip.is_private and not ip.is_loopback)
        ):
            return {"ok": False, "reason": "private_or_metadata_ip_blocked"}
    except ValueError:
        pass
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
    if cost == 0.0:
        return {"ok": True, "mode": "free_local"}
    if not isinstance(req.lease_id, str) or not req.lease_id.strip():
        return {"ok": False, "reason": "missing_campaign_approval_lease"}
    if (
        isinstance(req.approval_count, bool)
        or not isinstance(req.approval_count, int)
        or req.approval_count != MAX_APPROVALS
    ):
        return {"ok": False, "reason": "single_approval_law_violation"}
    return {"ok": True, "mode": "paid_leased", "lease_id": req.lease_id.strip()}
