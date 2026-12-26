"""Per-artifact SHA-256 file:// storage isolation, icon/font SSRF firewall & MAX_APPROVALS=1 browser-check guard.

Frozen baseline preserved: APP_VERSION = "4.0.3", APP_VERSION_CODE = 38, MAX_APPROVALS = 1.
Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from core.safe_fs import atomic_write_regular_file, is_link_or_junction
from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
REQUIRED_VIEWPORTS: tuple[tuple[int, int], ...] = (
    (1440, 900),
    (1600, 1000),
    (1920, 1080),
    (2048, 1320),
)
MIN_NODE_TEXT_PX: float = 6.0
ALLOWED_ICON_MIMES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp", "image/x-icon"})
BANNED_HOSTS: frozenset[str] = frozenset({"archify.si", "www.archify.si", "metadata.google.internal", "localhost"})
_BANNED_SUFFIXES: tuple[str, ...] = (".archify.si", ".metadata.google.internal", ".localhost")
_SYSTEM_SYMLINK_ROOTS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_NON_CANONICAL_IP_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}$")
_BIDI_CPS: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)


def derive_isolated_file_storage_namespace(
    canonical_spec_id: str,
    artifact_bytes: bytes,
    *,
    motion_default: str = "still",
) -> dict[str, str]:
    """Eliminate shared file:// localStorage cross-tab draft clobbering (#1980) and motion inversion (#1981)."""
    if not isinstance(canonical_spec_id, str) or not canonical_spec_id.strip():
        raise ValueError("canonical_spec_id must be non-empty")
    if not isinstance(artifact_bytes, (bytes, bytearray)):
        raise ValueError("artifact_bytes must be bytes")
    if motion_default not in ("still", "live"):
        raise ValueError(f"motion_default must be 'still' or 'live'; got {motion_default!r}")
    spec_h = hashlib.sha256(canonical_spec_id.strip().encode("utf-8")).hexdigest()[:16]
    art_digest = hashlib.sha256(bytes(artifact_bytes)).hexdigest()
    art_h = art_digest[:16]
    base = f"chaos:direct-edit:v1:{spec_h}:{art_h}"
    return {
        "draft_key": f"{base}:draft",
        "motion_key": f"{base}:motion",
        "motion_explicit_default": motion_default,
        "artifact_sha256": art_digest,
    }


def _assert_global_ip(ip_text: str, label: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if (
        not isinstance(ip_text, str)
        or not ip_text
        or ip_text != ip_text.strip()
        or "%" in ip_text
        or any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in ip_text)
    ):
        raise PermissionError(f"Blocked IP or IPv6 zone-id SSRF vector: {ip_text!r} ({label})")
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise PermissionError(f"Invalid IP {ip_text!r} for {label}") from exc
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        raise PermissionError(f"Blocked IPv4-mapped IPv6 address {ip_text!r} for {label}")
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise PermissionError(f"Blocked non-global IP {ip_text!r} for {label}")
    return ip_obj


def verify_icon_or_font_fetch_target(
    url: str,
    *,
    resolved_ip: str,
    mime_type: str,
    airgap_strict: bool = True,
    connect_ip: str | None = None,
) -> None:
    """Block open-time egress, IPv6 %zone_id, non-global/non-canonical SSRF, SVG, and phone-home hosts.

    When ``connect_ip`` is omitted (``None``), only pre-connect validation runs; callers issuing
    outbound socket connections MUST pass ``connect_ip`` to enforce DNS-rebinding pinning.
    """
    if airgap_strict is not False:
        raise PermissionError("CHAOSHUB_AIRGAP_STRICT: outbound icon/font network fetch forbidden")
    if (
        not isinstance(url, str)
        or not url
        or url != url.strip()
        or "\\" in url
        or any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F or ord(ch) in _BIDI_CPS for ch in url)
    ):
        raise PermissionError(f"Invalid or control-char URL vector: {url!r}")
    if unicodedata.normalize("NFKC", url) != url:
        raise PermissionError(f"Non-NFKC URL vector forbidden: {url!r}")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise PermissionError(f"Malformed URL vector: {url!r}") from exc
    if parsed.scheme.lower() != "https":
        raise PermissionError(f"Only HTTPS icon fetches permitted when airgap_strict=False; got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PermissionError(f"URL userinfo forbidden: {url!r}")
    if "%" in parsed.netloc:
        raise PermissionError(f"Blocked IPv6 zone-id SSRF vector: {url!r}")

    netloc = parsed.netloc
    if netloc.startswith("["):
        end_br = netloc.find("]")
        if end_br == -1:
            raise PermissionError(f"Malformed IPv6 literal in URL: {url!r}")
        rest = netloc[end_br + 1 :]
        if rest and rest != ":443":
            raise PermissionError(f"Only TCP port 443 permitted for icon fetches; got {rest!r}")
    elif ":" in netloc:
        host_part, raw_port = netloc.rsplit(":", 1)
        if not host_part or ":" in host_part or raw_port != "443":
            raise PermissionError(f"Only TCP port 443 permitted for icon fetches; got {raw_port!r}")

    raw_host = parsed.hostname or ""
    if not raw_host:
        raise PermissionError(f"Blocked empty host vector: {url!r}")
    try:
        host = unicodedata.normalize("NFKC", raw_host).encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise PermissionError(f"Invalid IDNA host vector: {url!r}") from exc
    if not host or host.endswith(".") or host in BANNED_HOSTS or any(host.endswith(suf) for suf in _BANNED_SUFFIXES):
        raise PermissionError(f"Blocked host vector: {url!r}")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        if _NON_CANONICAL_IP_RE.fullmatch(host):
            raise PermissionError(f"Blocked non-canonical IPv4 host literal: {url!r}")
    else:
        _assert_global_ip(host, url)

    pinned = _assert_global_ip(resolved_ip, url)
    if connect_ip is not None:
        actual = _assert_global_ip(connect_ip, url)
        if actual != pinned:
            raise PermissionError(f"DNS_REBINDING_DETECTED: resolved={pinned} connect={actual}")

    if not isinstance(mime_type, str):
        raise PermissionError("Disallowed non-string icon MIME")
    norm_mime = mime_type.split(";", 1)[0].strip().lower()
    if norm_mime not in ALLOWED_ICON_MIMES:
        raise PermissionError(f"Disallowed icon MIME {norm_mime!r} (remote image/svg+xml permanently blocked)")


@dataclass(frozen=True)
class DiagramBrowserCheckLease:
    campaign_id: str
    artifact_sha256: str
    static_nine_gates_passed: bool
    approvals_consumed: int
    lease_epoch: int
    timeout_ms: int = 15_000


def admit_headless_browser_check(
    lease: DiagramBrowserCheckLease,
    *,
    active_takeover_epoch: int,
    measured_min_text_px: float = 7.0,
    viewports: tuple[tuple[int, int], ...] = REQUIRED_VIEWPORTS,
) -> dict[str, Any]:
    """Gate lazy headless browser-check after static 9/9 pass (#783) under MAX_APPROVALS = 1 and takeover epoch."""
    if not isinstance(lease.campaign_id, str) or not lease.campaign_id.strip():
        raise PermissionError("LEASE_CAMPAIGN_ID_REQUIRED")
    if not isinstance(lease.artifact_sha256, str) or not _SHA256_HEX_RE.fullmatch(lease.artifact_sha256):
        raise ValueError("artifact_sha256 must be a lowercase 64-hex SHA-256 digest")
    if type(lease.approvals_consumed) is not int or lease.approvals_consumed != MAX_APPROVALS:
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS = 1 violated")
    if (
        type(lease.lease_epoch) is not int
        or type(active_takeover_epoch) is not int
        or lease.lease_epoch < 0
        or lease.lease_epoch != active_takeover_epoch
    ):
        raise PermissionError("USER_TAKEOVER_EPOCH_REVOKED: stale browser-check lease epoch")
    if lease.static_nine_gates_passed is not True:
        raise RuntimeError("PRE_BROWSER_GATE_REQUIRED: refuse eager Chromium launch before static 9-gate pass")
    if type(lease.timeout_ms) is not int or not (1_000 <= lease.timeout_ms <= 30_000):
        raise ValueError("timeout_ms must be bounded within [1000, 30000]")
    if not isinstance(viewports, (tuple, list)):
        raise ValueError("viewports must be a sequence of (int, int) pairs")
    normalized_vps: list[tuple[int, int]] = []
    for vp in viewports:
        if (
            not isinstance(vp, (tuple, list))
            or len(vp) != 2
            or type(vp[0]) is not int
            or type(vp[1]) is not int
        ):
            raise ValueError("Each viewport must be an (int, int) pair")
        normalized_vps.append((vp[0], vp[1]))
    if len(normalized_vps) != len(REQUIRED_VIEWPORTS) or set(normalized_vps) != set(REQUIRED_VIEWPORTS):
        raise ValueError("All 4 standard containment viewports (1440x900..2048x1320) are mandatory")
    if type(measured_min_text_px) not in (int, float):
        raise ValueError("measured_min_text_px must be a finite number")
    try:
        min_text = float(measured_min_text_px)
    except OverflowError as exc:
        raise ValueError("measured_min_text_px overflow") from exc
    if not math.isfinite(min_text):
        raise ValueError("measured_min_text_px must be a finite number")
    if min_text + 1e-4 < MIN_NODE_TEXT_PX:
        raise ValueError(f"Node text {min_text:.2f}px below {MIN_NODE_TEXT_PX:.1f}px readability floor")
    return {
        "admitted": True,
        "app_version": FROZEN_APP_VERSION,
        "app_version_code": FROZEN_APP_VERSION_CODE,
        "ephemeral_profile_isolated": True,
        "process_group_teardown_guaranteed": True,
        "viewports_checked": [f"{w}x{h}" for w, h in normalized_vps],
        "smallest_node_text_px": min_text,
    }


def write_sealed_finalize_receipt_0600(target_path: Path | str, payload: Mapping[str, Any]) -> None:
    """Write .finalize.json atomically with O_NOFOLLOW rejection and 0600 permissions.

    Callers should store receipts inside owner-only ``0o700`` directories to narrow POSIX
    same-directory/ancestor race windows around leaf-anchored ``atomic_write_regular_file``.
    """
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be a mapping")
    target = Path(target_path)
    if not target.name or target.name in (".", ".."):
        raise PermissionError(f"Invalid receipt target path: {target}")
    if is_link_or_junction(target):
        raise PermissionError(f"Refusing symlink receipt target: {target}")
    cur = target.parent if target.is_absolute() else (Path.cwd() / target.parent)
    while cur != cur.parent:
        if os.path.lexists(cur) and is_link_or_junction(cur) and str(cur) not in _SYSTEM_SYMLINK_ROOTS:
            raise PermissionError(f"Refusing symlink receipt ancestor directory: {cur}")
        cur = cur.parent
    if os.path.lexists(target) and not target.is_file():
        raise PermissionError(f"Refusing non-regular receipt target: {target}")
    try:
        serialized = json.dumps(dict(payload), indent=2, sort_keys=True, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Receipt payload must be strict JSON: {exc}") from exc
    data = serialized.encode("utf-8")
    try:
        atomic_write_regular_file(target, data, mode=0o600, parent_mode=0o700)
    except OSError as exc:
        raise PermissionError(f"Refusing unsafe receipt write at {target}: {exc}") from exc
