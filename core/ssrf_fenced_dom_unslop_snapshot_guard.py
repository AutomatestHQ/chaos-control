# SPDX-License-Identifier: MIT
"""Clean-room SSRF-fenced DOM & computed-style Unslop snapshot guard (Phase-0 READ_ONLY)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable

from core._ctl3_hardening import (
    is_blocked_ssrf_hostname,
    is_blocked_ssrf_ip,
    safe_split_http_url,
    scrub_jwts_with_placeholder,
    strict_bool,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-])")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,2048}")
_COOKIE_RE = re.compile(r"(?i)\b(?:cookie|set-cookie)\s*:\s*[^\r\n]+")
_GH_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z_-]{35})\b"
)
_INLINE_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(["']?)(password|passwd|pwd|token|secret|api[_-]?key|apikey|client_secret|authorization)\1(\s*[:=]\s*)(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;\"'<>}\]]+)"""
)


class SnapshotGuardError(ValueError):
    """Raised when a snapshot URL, resolved IP, or lease violates SSRF/PII/read-only invariants."""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> str | None:
    if not is_blocked_ssrf_ip(ip_obj, allow_loopback=allow_loopback):
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_forbidden_ip(ip_obj.ipv4_mapped, allow_loopback=allow_loopback) or "ipv4_mapped_forbidden"
        if ip_obj in _LINK_LOCAL_V6:
            return "ipv6_link_local_forbidden"
        if ip_obj.is_loopback:
            return "loopback_forbidden"
        if ip_obj.is_private:
            return "private_ipv6_forbidden"
        return "ipv6_translated_or_non_global_forbidden"
    if ip_obj.is_loopback:
        return "loopback_forbidden"
    if ip_obj in _CGNAT_NET:
        return "cgnat_100_64_forbidden"
    if ip_obj.is_link_local:
        return "link_local_imds_forbidden"
    if ip_obj.is_private:
        return "private_rfc1918_forbidden"
    if ip_obj.is_multicast:
        return "multicast_forbidden"
    if ip_obj.is_unspecified:
        return "unspecified_ip_forbidden"
    if ip_obj.is_reserved:
        return "reserved_ip_forbidden"
    return "non_global_ip_forbidden"


def validate_snapshot_url(
    url: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
    expected_ips: list[str] | tuple[str, ...] | None = None,
    allow_loopback_dev_lease: bool = False,
) -> dict[str, Any]:
    """Validate snapshot URL and resolved IPs against SSRF, octal/IPv6-translation, and DNS rebinding."""
    try:
        allow_loopback = strict_bool(allow_loopback_dev_lease, name="allow_loopback_dev_lease")
    except ValueError as exc:
        raise SnapshotGuardError("invalid_loopback_lease_flag") from exc

    parsed, host, err = safe_split_http_url(url, allowed_schemes=ALLOWED_SCHEMES)
    if err is not None or parsed is None or host is None:
        if err == "invalid_scheme":
            raise SnapshotGuardError("scheme_forbidden")
        raise SnapshotGuardError(err or "malformed_url_rejected")

    scheme = parsed.scheme.lower()
    if is_blocked_ssrf_hostname(host, allow_loopback=allow_loopback):
        try:
            literal_ip = ipaddress.ip_address(host)
            reason = _is_forbidden_ip(literal_ip, allow_loopback=allow_loopback) or "ssrf_host_forbidden"
            raise SnapshotGuardError(f"{reason}:{host}")
        except ValueError as exc:
            if isinstance(exc, SnapshotGuardError):
                raise
            raise SnapshotGuardError(f"ssrf_host_forbidden:{host}") from None

    resolved_ips: list[str]
    try:
        literal_ip = ipaddress.ip_address(host)
        reason = _is_forbidden_ip(literal_ip, allow_loopback=allow_loopback)
        if reason:
            raise SnapshotGuardError(f"{reason}:{host}")
        resolved_ips = [str(literal_ip)]
    except ValueError as exc:
        if isinstance(exc, SnapshotGuardError):
            raise
        if resolver is not None:
            raw_ips = list(resolver(host))
            if not raw_ips:
                raise SnapshotGuardError(f"dns_resolution_empty:{host}")
            resolved_ips = []
            for ip_str in raw_ips:
                try:
                    ip_obj = ipaddress.ip_address(str(ip_str).strip())
                except ValueError as ip_exc:
                    raise SnapshotGuardError(f"invalid_resolved_ip:{ip_str}") from ip_exc
                reason = _is_forbidden_ip(ip_obj, allow_loopback=allow_loopback)
                if reason:
                    raise SnapshotGuardError(f"{reason}:{ip_obj}")
                resolved_ips.append(str(ip_obj))
        elif host == "localhost" or host.endswith(".localhost"):
            resolved_ips = ["127.0.0.1"]
        else:
            resolved_ips = []

    if expected_ips is not None:
        if not resolved_ips:
            raise SnapshotGuardError(f"dns_rebinding_unverified:{host}")
        exp_set: set[str] = set()
        for raw_exp in expected_ips:
            try:
                exp_ip = ipaddress.ip_address(str(raw_exp).strip())
            except ValueError as ip_exc:
                raise SnapshotGuardError(f"invalid_expected_ip:{raw_exp}") from ip_exc
            exp_set.add(str(exp_ip))
        res_set = {str(ipaddress.ip_address(x)) for x in resolved_ips}
        if not res_set.issubset(exp_set):
            raise SnapshotGuardError(f"dns_rebinding_mismatch:{sorted(res_set)}!={sorted(exp_set)}")

    return {
        "ok": True,
        "url": url,
        "scheme": scheme,
        "host": host,
        "resolved_ips": resolved_ips,
        "phase": "READ_ONLY",
        "approvals_required": 0,
        "max_approvals": MAX_APPROVALS,
    }


def scrub_dom_pii(text: str) -> str:
    """Scrub emails, Bearer tokens, full Cookie lines, JWTs, PATs, and inline KV secrets after Cf/bidi strip."""
    cleaned, _, _ = strip_cf_and_bidi(str(text or ""))
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    out = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", out)
    out = _COOKIE_RE.sub("[REDACTED_COOKIE]", out)
    out = scrub_jwts_with_placeholder(out, "[REDACTED_JWT]")
    out = _GH_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _INLINE_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}[REDACTED_TOKEN]", out)
    return out


def build_readonly_snapshot_request(
    url: str,
    dom_text: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
    expected_ips: list[str] | tuple[str, ...] | None = None,
    allow_loopback_dev_lease: bool = False,
) -> dict[str, Any]:
    """Compile a Phase-0 READ_ONLY SSRF-checked, PII-scrubbed snapshot request envelope."""
    checked = validate_snapshot_url(
        url,
        resolver=resolver,
        expected_ips=expected_ips,
        allow_loopback_dev_lease=allow_loopback_dev_lease,
    )
    return {
        "schema": "chaoscontrol.unslop_snapshot.v1",
        "mode": "READ_ONLY",
        "approvals_required": 0,
        "max_approvals": MAX_APPROVALS,
        "target": checked,
        "scrubbed_dom_text": scrub_dom_pii(dom_text),
    }
