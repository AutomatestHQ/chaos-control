# SPDX-License-Identifier: MIT
"""Clean-room fail-closed SSRF guard & 60/30/10 CSS-to-DESIGN.md extractor (MAX_APPROVALS = 1)."""
from __future__ import annotations

import ipaddress
import math
import re
import urllib.parse
from typing import Any, Sequence

MAX_APPROVALS = 1
_HEX_COLOR_RE = re.compile(r"^#[0-9A-F]{6}$")
_BLOCKED_FLAG_TOKENS: tuple[str, ...] = (
    "--cookie-file",
    "--key",
    "wss://",
    "--remote-debugging-address=0.0.0.0",
)
_NPX_TOKEN_RE = re.compile(r"(?:^|[\s'\"=])npx(?:$|[\s@/'\"])", re.IGNORECASE)
_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "localhost",
        "localhost.localdomain",
    }
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_SIIT_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")

_STITCH_SECTIONS: tuple[str, ...] = (
    "Visual Theme & Atmosphere",
    "Color Palette & Roles",
    "Typography Rules",
    "Component Stylings",
    "Layout Principles",
    "Depth & Elevation",
    "Do's and Don'ts",
    "Responsive Behavior",
    "Agent Prompt Guide",
)


def _extract_embedded_v4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    raw = int(ip)
    if ip in _SIIT_NET or ip in _NAT64_WELL_KNOWN or ip in _IPV4_COMPAT_NET:
        return ipaddress.IPv4Address(raw & 0xFFFFFFFF)
    return None


def _check_ip_target(host: str, *, allow_rfc1918: bool) -> None:
    clean = host.strip("[]")
    if "%" in clean:
        raise ValueError(f"Blocked IPv6 zone identifier in host: {host!r}")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return

    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL:
            raise ValueError(f"Blocked local NAT64 IP: {host}")
        if ip.teredo is not None:
            for teredo_v4 in ip.teredo:
                _check_ip_target(str(teredo_v4), allow_rfc1918=allow_rfc1918)
        else:
            embedded = _extract_embedded_v4(ip)
            if embedded is not None:
                _check_ip_target(str(embedded), allow_rfc1918=allow_rfc1918)

    if (
        ip.is_link_local
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        raise ValueError(f"Blocked special IP: {host}")
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        raise ValueError(f"Blocked CGNAT IP: {host}")
    if ip.is_private:
        if not allow_rfc1918 or not isinstance(ip, ipaddress.IPv4Address):
            raise ValueError(f"Blocked unapproved RFC1918 IP: {host}")


def validate_extraction_target(
    url: str,
    args: Sequence[str] = (),
    *,
    allow_rfc1918: bool = False,
) -> dict[str, Any]:
    """Fail-closed SSRF and supply-chain fence for headless DOM extraction."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    raw = url.strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Blocked URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked URL userinfo credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Missing hostname")
    if host in _METADATA_HOSTS or host.endswith(".localhost") or host.endswith(".internal"):
        raise ValueError(f"Blocked cloud metadata or local host: {host}")
    _check_ip_target(host, allow_rfc1918=allow_rfc1918)

    arg_list = [str(a) for a in args]
    joined = " ".join(arg_list).lower()
    for flag in _BLOCKED_FLAG_TOKENS:
        if flag in joined:
            raise ValueError(f"Blocked extraction flag/token: {flag.strip()!r}")
    for token in arg_list:
        if _NPX_TOKEN_RE.search(token):
            raise ValueError("Blocked extraction flag/token: 'npx'")
    return {"ok": True, "url": raw, "host": host, "max_approvals": MAX_APPROVALS}


def cluster_60_30_10_css_samples(samples: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Cluster 1920x1080 + 390x844 computed-CSS samples into 60/30/10 palette + 9-section DESIGN.md + DTCG 2025.10."""
    weights: dict[str, float] = {}
    fonts: set[str] = set()
    viewports: set[str] = set()
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        color = str(sample.get("color", "")).strip().upper()
        raw_area = sample.get("area_ratio", 0.0)
        area = 0.0
        if not isinstance(raw_area, bool) and isinstance(raw_area, (int, float)):
            cand_area = float(raw_area)
            if math.isfinite(cand_area) and cand_area > 0.0:
                area = cand_area
        if _HEX_COLOR_RE.fullmatch(color) and area > 0.0:
            weights[color] = weights.get(color, 0.0) + area
        font = str(sample.get("font_family", "")).strip()
        if font:
            fonts.add(font)
        vp = str(sample.get("viewport", "")).strip()
        if vp:
            viewports.add(vp)

    ranked = [c for c, _ in sorted(weights.items(), key=lambda kv: (-kv[1], kv[0]))]
    primary_60 = ranked[0] if len(ranked) >= 1 else None
    secondary_30 = ranked[1] if len(ranked) >= 2 else None
    accent_10 = ranked[2] if len(ranked) >= 3 else None

    tokens: dict[str, Any] = {"color": {}}
    if primary_60:
        tokens["color"]["surface_60"] = {"$value": primary_60, "$type": "color"}
    if secondary_30:
        tokens["color"]["structure_30"] = {"$value": secondary_30, "$type": "color"}
    if accent_10:
        tokens["color"]["accent_10"] = {"$value": accent_10, "$type": "color"}

    body_lines: list[str] = []
    for sec in _STITCH_SECTIONS:
        body_lines.append(f"## {sec}")
        if sec == "Color Palette & Roles":
            parts: list[str] = []
            if primary_60:
                parts.append(f"60% surface: {primary_60}")
            if secondary_30:
                parts.append(f"30% structure: {secondary_30}")
            if accent_10:
                parts.append(f"10% accent: {accent_10}")
            body_lines.append("; ".join(parts) if parts else "Omitted (insufficient samples)")
        elif sec == "Typography Rules":
            body_lines.append(", ".join(sorted(fonts)) if fonts else "Omitted (no verified font)")
        elif sec == "Responsive Behavior":
            body_lines.append(", ".join(sorted(viewports)) if viewports else "Omitted (no viewport data)")
        else:
            body_lines.append("First-party clean-room specification.")

    return {
        "design_md": "\n".join(body_lines) + "\n",
        "dtcg_tokens": tokens,
        "viewports": sorted(viewports),
        "max_approvals": MAX_APPROVALS,
    }


def extract_first_party_design_md(
    url: str,
    samples: Sequence[dict[str, Any]],
    args: Sequence[str] = (),
    *,
    allow_rfc1918: bool = False,
) -> dict[str, Any]:
    """Validate extraction target fail-closed and emit 9-section DESIGN.md + W3C DTCG 2025.10 tokens."""
    target = validate_extraction_target(url, args=args, allow_rfc1918=allow_rfc1918)
    extracted = cluster_60_30_10_css_samples(samples)
    return {
        "target": target,
        **extracted,
    }
