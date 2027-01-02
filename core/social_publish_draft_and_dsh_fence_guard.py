"""ADR-VSC-CTL-003: ADR-005 private_draft social publish ceiling,
UNKNOWN_NO_RETRY idempotency reconciliation, bearer-token argv scrubber, and
fail-closed HiAPI/DSH-marketplace/Upload-Post egress denylist.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

MAX_APPROVALS = 1

DENYLIST_HOSTS: frozenset[str] = frozenset({
    "mcp.hiapi.sh",
    "hiapi.sh",
    "dsh-plugin.org",
    "api.upload-post.com",
    "cdn.freesound.org",
    "remotion.media",
})

_METADATA_HOSTNAMES: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
})

_BLOCKED_EXACT_IPS: frozenset[str] = frozenset({"168.63.129.16"})
_IPV6_TRANSLATION_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)
_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$")

BEARER_TOKEN_PATTERN = re.compile(
    r"(bearer\s+[A-Za-z0-9._\-~+/=]{12,}|sk-[A-Za-z0-9_-]{16,})",
    re.IGNORECASE,
)


def _is_noncanonical_ip_literal(host: str) -> bool:
    if not host:
        return False
    labels = host.split(".")
    if not labels or len(labels) > 4:
        return False
    return all(bool(_NUMERIC_IP_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def _is_blocked_egress_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        else:
            if any(ip in net for net in _IPV6_TRANSLATION_NETS):
                return True
            return not ip.is_global
    return str(ip) in _BLOCKED_EXACT_IPS or not ip.is_global


def enforce_publish_visibility_ceiling(
    requested_visibility: str,
    campaign_lease: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Clamp social publish visibility to private_draft unless owner-signed lease allows elevation."""
    req = str(requested_visibility or "").strip().lower()
    if req == "private_draft":
        return {"effective_visibility": "private_draft", "clamped": False, "reason": "ok"}

    lease_signed = False
    allows_public = False
    allows_unlisted = False
    if isinstance(campaign_lease, Mapping):
        raw_approvals = campaign_lease.get("approvals_consumed")
        approvals_ok = (
            not isinstance(raw_approvals, bool)
            and isinstance(raw_approvals, int)
            and raw_approvals == MAX_APPROVALS
        )
        lease_signed = bool(campaign_lease.get("owner_signed") is True and approvals_ok)
        allows_public = campaign_lease.get("allows_public_release") is True
        allows_unlisted = campaign_lease.get("allows_unlisted") is True or allows_public

    if req == "public_release":
        if lease_signed and allows_public:
            return {"effective_visibility": "public_release", "clamped": False, "reason": "ok"}
        return {
            "effective_visibility": "private_draft",
            "clamped": True,
            "reason": "missing_owner_signed_campaign_approval_lease",
        }
    if req == "unlisted":
        if lease_signed and allows_unlisted:
            return {"effective_visibility": "unlisted", "clamped": False, "reason": "ok"}
        return {
            "effective_visibility": "private_draft",
            "clamped": True,
            "reason": "missing_owner_signed_campaign_approval_lease",
        }
    return {
        "effective_visibility": "private_draft",
        "clamped": True,
        "reason": "unsupported_visibility_clamped",
    }


def detect_bearer_in_argv(argv: Sequence[str]) -> list[int]:
    """Return indices of CLI arguments that leak raw bearer/API tokens."""
    flagged: list[int] = []
    for idx, arg in enumerate(argv):
        if BEARER_TOKEN_PATTERN.search(str(arg)):
            flagged.append(idx)
    return flagged


def reconcile_upload_outcome(
    idempotency_key: str,
    http_status: int | None,
    timed_out: bool,
    remote_ledger: Mapping[str, str],
) -> dict[str, Any]:
    """Enforce UNKNOWN_NO_RETRY on HTTP 504 or timeouts so posts never duplicate-publish."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        return {"action": "BLOCK_MISSING_KEY", "safe_to_retry": False}
    key = idempotency_key.strip()
    existing = remote_ledger.get(key)
    if existing == "COMMITTED":
        return {"action": "ALREADY_PUBLISHED", "safe_to_retry": False}
    status_valid = http_status is None or (not isinstance(http_status, bool) and isinstance(http_status, int))
    if not status_valid or timed_out or http_status == 504:
        return {
            "action": "UNKNOWN_NO_RETRY",
            "safe_to_retry": False,
            "requires_reconciliation": True,
            "idempotency_key": key,
        }
    if http_status is not None and 200 <= http_status < 300:
        return {"action": "COMMITTED", "safe_to_retry": False}
    if http_status is not None and 400 <= http_status < 500:
        return {"action": "FAILED_CLIENT_NO_RETRY", "safe_to_retry": False}
    return {"action": "UNKNOWN_NO_RETRY", "safe_to_retry": False, "requires_reconciliation": True}


def check_egress_url(url: str, has_upload_lease: bool = False) -> dict[str, Any]:
    """Fail-closed egress/SSRF denylist for ChaosControl publish/DSH bridges."""
    raw = str(url or "").strip()
    if not raw or any(ch.isspace() or ch in ("\x00", "\\") for ch in raw):
        return {"allowed": False, "reason": "invalid_scheme_or_host", "host": ""}
    try:
        parsed = urlparse(raw)
        host_raw = parsed.hostname
        _ = parsed.port
    except ValueError:
        return {"allowed": False, "reason": "invalid_scheme_or_host", "host": ""}
    scheme = parsed.scheme.lower()
    host = (host_raw or "").lower().rstrip(".")
    if scheme not in {"https", "http"} or not host or "%" in host:
        return {"allowed": False, "reason": "invalid_scheme_or_host", "host": host}
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return {"allowed": False, "reason": "userinfo_in_url_forbidden", "host": host}
    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host in _METADATA_HOSTNAMES
        or any(host.endswith("." + m) for m in _METADATA_HOSTNAMES)
    ):
        return {"allowed": False, "reason": "ssrf_loopback_or_metadata_blocked", "host": host}
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_egress_ip(ip):
            return {"allowed": False, "reason": "ssrf_loopback_or_metadata_blocked", "host": host}
    except ValueError:
        if _is_noncanonical_ip_literal(host):
            return {"allowed": False, "reason": "ssrf_loopback_or_metadata_blocked", "host": host}
    if host == "api.upload-post.com" and has_upload_lease is True and scheme == "https":
        return {"allowed": True, "reason": "leased_upload_post", "host": host}
    if host in DENYLIST_HOSTS or any(host.endswith("." + d) for d in DENYLIST_HOSTS):
        return {"allowed": False, "reason": f"denylisted_host:{host}", "host": host}
    return {"allowed": True, "reason": "ok", "host": host}
