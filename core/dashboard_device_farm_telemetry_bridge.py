# SPDX-License-Identifier: Apache-2.0
"""Phase-0 read-only device-farm readiness snapshotter for SHAFT Dashboard (#413 / SDB-CTL-E1).

Enforces:
  - Preserves ChaosControl APP_VERSION / APP_VERSION_CODE from core.version and
    ADR-003 / ADR-005 (MAX_APPROVALS = 1, 0 mid-run/post-run prompts).
  - Canonical neutral device aliases (`phone` -> `mobile` slot, `workstation`/`desktop` ->
    `desktop` slot) while rejecting retired legacy phone aliases fail-closed.
  - Shared workstation <= 4,740 MiB VRAM ceiling and >= 10.0 C thermal headroom guard.
  - Zero-PII / token scrubbing on live timeline frame captions before emitting metadata.
  - Zero third-party dependencies (pure Python stdlib).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any, Mapping

from core.version import APP_VERSION, APP_VERSION_CODE

CHAOS_CONTROL_VERSION = APP_VERSION
CHAOS_CONTROL_VERSION_CODE = APP_VERSION_CODE
MAX_APPROVALS = 1
WORKSTATION_SHARED_VRAM_CEILING_MIB = 4_740
THERMAL_HEADROOM_MIN_C = 10.0

ALLOWED_SLOTS: dict[str, str] = {
    "phone": "mobile",
    "workstation": "desktop",
    "desktop": "desktop",
}

# Rejects retired legacy generation nicknames (e.g. two-digit S-series slugs) fail-closed
# without embedding personal device identifiers.
_LEGACY_RETIRED_MOBILE_RE = re.compile(r"^s2[0-9](?:u|ultra)?$", re.IGNORECASE)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_BEARER_RE = re.compile(r"(?i)((?:bearer|basic|dpop)\s+)[A-Za-z0-9._~+/=-]{6,}")
_CRED_KV_RE = re.compile(
    r'(?i)((?:[a-z0-9_]*_)?secret|token|pass(?:word|wd)?|(?:x-)?api[-_]?key|auth_key|authorization|cookie|session_id)(\s*[:=]\s*"?)[^\s&;,"}]+'
)
_PHONE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-])?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}(?![A-Za-z0-9])")


@dataclass(frozen=True)
class DeviceReadinessSnapshot:
    device_alias: str
    slot: str
    ready: bool
    blockers: tuple[str, ...]
    virtual_display_ready: bool | None
    vram_used_mib: int | None
    vram_ceiling_mib: int | None
    thermal_headroom_c: float | None
    caption: str
    pii_scrubbed: bool


def scrub_pii_and_tokens(text: str) -> str:
    """Scrub emails, bearer tokens, credential KV pairs, and phone numbers from frame text."""
    raw = str(text or "")
    scrubbed = _EMAIL_RE.sub("[REDACTED_EMAIL]", raw)
    scrubbed = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", scrubbed)
    scrubbed = _CRED_KV_RE.sub(r"\1\2[REDACTED]", scrubbed)
    scrubbed = _PHONE_RE.sub("[REDACTED_PHONE]", scrubbed)
    return scrubbed


def scrub_timeline_frame_metadata(raw_frame_caption: str, *, slot: str) -> dict[str, Any]:
    """Return scrubbed Live Timeline frame metadata with explicit piiScrubbed flag."""
    raw = str(raw_frame_caption or "")
    safe_caption = scrub_pii_and_tokens(raw)
    return {
        "slot": slot,
        "caption": safe_caption,
        "piiScrubbed": safe_caption != raw,
    }


def validate_dashboard_lease_budget(approvals_requested: int) -> int:
    """Enforce ADR-003 / ADR-005 single-upfront-approval ceiling (MAX_APPROVALS = 1)."""
    if (
        isinstance(approvals_requested, bool)
        or not isinstance(approvals_requested, int)
        or approvals_requested < 0
        or approvals_requested > MAX_APPROVALS
    ):
        raise ValueError(
            f"approvals_requested={approvals_requested!r} exceeds MAX_APPROVALS={MAX_APPROVALS} (ADR-003/ADR-005)"
        )
    return approvals_requested


def build_phase0_device_farm_snapshot(
    device_alias: str,
    *,
    approvals_requested: int,
    virtual_display_ready: bool = False,
    vram_used_mib: int = 0,
    thermal_headroom_c: float = 15.0,
    raw_frame_caption: str = "",
    adr_refs: tuple[str, ...] = ("ADR-003", "ADR-005"),
) -> dict[str, Any]:
    """Build a Phase-0 read-only readiness snapshot for SHAFT Dashboard."""
    alias = str(device_alias or "").strip().lower()
    if _LEGACY_RETIRED_MOBILE_RE.fullmatch(alias):
        raise ValueError(f"Legacy device nickname '{alias}' is forbidden; use 'phone' instead")
    if alias not in ALLOWED_SLOTS:
        raise ValueError(f"Unsupported device alias '{alias}'; expected one of {sorted(ALLOWED_SLOTS)}")

    validate_dashboard_lease_budget(approvals_requested)

    slot = ALLOWED_SLOTS[alias]
    blockers: list[str] = []

    if slot == "mobile":
        if not bool(virtual_display_ready):
            blockers.append("android_virtual_display_not_ready")
    elif slot == "desktop":
        if isinstance(vram_used_mib, bool) or not isinstance(vram_used_mib, int) or vram_used_mib < 0:
            raise ValueError(f"Invalid vram_used_mib={vram_used_mib!r}")
        if (
            isinstance(thermal_headroom_c, bool)
            or not isinstance(thermal_headroom_c, (int, float))
            or not math.isfinite(float(thermal_headroom_c))
        ):
            raise ValueError(f"Invalid thermal_headroom_c={thermal_headroom_c!r}")
        if vram_used_mib > WORKSTATION_SHARED_VRAM_CEILING_MIB:
            blockers.append(
                f"workstation_vram_ceiling_exceeded:{vram_used_mib}>{WORKSTATION_SHARED_VRAM_CEILING_MIB}"
            )
        if float(thermal_headroom_c) < THERMAL_HEADROOM_MIN_C:
            blockers.append(
                f"workstation_thermal_headroom_low:{float(thermal_headroom_c):.1f}C<{THERMAL_HEADROOM_MIN_C:.1f}C"
            )

    frame_meta = scrub_timeline_frame_metadata(raw_frame_caption, slot=slot)
    return {
        "schemaVersion": "sdb-ctl-phase0/v1",
        "chaosControlVersion": CHAOS_CONTROL_VERSION,
        "versionCode": CHAOS_CONTROL_VERSION_CODE,
        "mode": "READ_ONLY_PHASE_0",
        "maxApprovals": MAX_APPROVALS,
        "approvalsRequested": approvals_requested,
        "adrRefs": list(adr_refs),
        "environment": {
            "deviceAlias": alias,
            "slot": slot,
            "ready": len(blockers) == 0,
            "blockers": blockers,
            "virtualDisplayReady": bool(virtual_display_ready) if slot == "mobile" else None,
            "vramUsedMib": vram_used_mib if slot == "desktop" else None,
            "vramCeilingMib": WORKSTATION_SHARED_VRAM_CEILING_MIB if slot == "desktop" else None,
            "thermalHeadroomC": float(thermal_headroom_c) if slot == "desktop" else None,
        },
        "liveTimelineFrame": frame_meta,
    }


def build_device_farm_snapshot(
    device_alias: str,
    *,
    approvals_requested: int,
    virtual_display_ready: bool = False,
    vram_used_mib: int = 0,
    thermal_headroom_c: float = 15.0,
    raw_frame_caption: str = "",
) -> DeviceReadinessSnapshot:
    """Typed dataclass projection of build_phase0_device_farm_snapshot."""
    doc = build_phase0_device_farm_snapshot(
        device_alias,
        approvals_requested=approvals_requested,
        virtual_display_ready=virtual_display_ready,
        vram_used_mib=vram_used_mib,
        thermal_headroom_c=thermal_headroom_c,
        raw_frame_caption=raw_frame_caption,
    )
    env = doc["environment"]
    frame = doc["liveTimelineFrame"]
    return DeviceReadinessSnapshot(
        device_alias=str(env["deviceAlias"]),
        slot=str(env["slot"]),
        ready=bool(env["ready"]),
        blockers=tuple(env["blockers"]),
        virtual_display_ready=env["virtualDisplayReady"],
        vram_used_mib=env["vramUsedMib"],
        vram_ceiling_mib=env["vramCeilingMib"],
        thermal_headroom_c=env["thermalHeadroomC"],
        caption=str(frame["caption"]),
        pii_scrubbed=bool(frame["piiScrubbed"]),
    )


def merge_environment_metadata(snapshots: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Combine mobile and workstation Phase-0 snapshots into a dashboard environment block."""
    if not snapshots:
        return {
            "chaosControlVersion": CHAOS_CONTROL_VERSION,
            "versionCode": CHAOS_CONTROL_VERSION_CODE,
            "maxApprovals": MAX_APPROVALS,
            "allReady": False,
            "devices": [],
        }
    envs: list[dict[str, Any]] = []
    for snap in snapshots:
        if not isinstance(snap, Mapping) or not isinstance(snap.get("environment"), Mapping):
            raise ValueError("Each snapshot must be a mapping containing an 'environment' object")
        envs.append(dict(snap["environment"]))
    all_ready = all(bool(env.get("ready")) for env in envs)
    return {
        "chaosControlVersion": CHAOS_CONTROL_VERSION,
        "versionCode": CHAOS_CONTROL_VERSION_CODE,
        "maxApprovals": MAX_APPROVALS,
        "allReady": all_ready,
        "devices": envs,
    }
