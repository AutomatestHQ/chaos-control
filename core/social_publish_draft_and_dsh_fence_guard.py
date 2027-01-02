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

BEARER_TOKEN_PATTERN = re.compile(
    r"(bearer\s+[A-Za-z0-9._\-~+/=]{12,}|sk-[A-Za-z0-9_-]{16,})",
    re.IGNORECASE,
)


def enforce_publish_visibility_ceiling(
    requested_visibility: str,
    campaign_lease: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Clamp social publish visibility to private_draft unless owner-signed lease allows public."""
    req = str(requested_visibility or "").strip().lower()
    lease_ok = False
    if isinstance(campaign_lease, Mapping):
        raw_approvals = campaign_lease.get("approvals_consumed", 0)
        approvals_ok = (
            not isinstance(raw_approvals, bool)
            and isinstance(raw_approvals, int)
            and 0 <= raw_approvals <= MAX_APPROVALS
        )
        lease_ok = bool(
            campaign_lease.get("owner_signed") is True
            and campaign_lease.get("allows_public_release") is True
            and approvals_ok
        )
    if req == "public_release" and not lease_ok:
        return {
            "effective_visibility": "private_draft",
            "clamped": True,
            "reason": "missing_owner_signed_campaign_approval_lease",
        }
    return {
        "effective_visibility": req if req in {"private_draft", "unlisted", "public_release"} else "private_draft",
        "clamped": req not in {"private_draft", "unlisted", "public_release"},
        "reason": "ok",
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
    existing = remote_ledger.get(idempotency_key)
    if existing == "COMMITTED":
        return {"action": "ALREADY_PUBLISHED", "safe_to_retry": False}
    status_valid = http_status is None or (not isinstance(http_status, bool) and isinstance(http_status, int))
    if not status_valid or timed_out or http_status == 504:
        return {
            "action": "UNKNOWN_NO_RETRY",
            "safe_to_retry": False,
            "requires_reconciliation": True,
            "idempotency_key": idempotency_key,
        }
    if http_status is not None and 200 <= http_status < 300:
        return {"action": "COMMITTED", "safe_to_retry": False}
    if http_status is not None and 400 <= http_status < 500:
        return {"action": "FAILED_CLIENT_NO_RETRY", "safe_to_retry": False}
    return {"action": "UNKNOWN_NO_RETRY", "safe_to_retry": False, "requires_reconciliation": True}


def check_egress_url(url: str, has_upload_lease: bool = False) -> dict[str, Any]:
    """Fail-closed egress/SSRF denylist for ChaosControl publish/DSH bridges."""
    parsed = urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if scheme not in {"https", "http"} or not host:
        return {"allowed": False, "reason": "invalid_scheme_or_host", "host": host}
    if host == "localhost" or host.endswith(".localhost"):
        return {"allowed": False, "reason": "ssrf_loopback_or_metadata_blocked", "host": host}
    try:
        ip = ipaddress.ip_address(host)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        ):
            return {"allowed": False, "reason": "ssrf_loopback_or_metadata_blocked", "host": host}
    except ValueError:
        pass
    if host == "api.upload-post.com" and has_upload_lease is True and scheme == "https":
        return {"allowed": True, "reason": "leased_upload_post", "host": host}
    if host in DENYLIST_HOSTS or any(host.endswith("." + d) for d in DENYLIST_HOSTS):
        return {"allowed": False, "reason": f"denylisted_host:{host}", "host": host}
    return {"allowed": True, "reason": "ok", "host": host}
