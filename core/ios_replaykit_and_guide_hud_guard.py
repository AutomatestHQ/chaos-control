#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""iOS ReplayKit 50MB Jetsam streamer, iOS 27+ ScreenCaptureKit selector, and ActivityKit Guide HUD guard."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Mapping

REPLAYKIT_HARD_JETSAM_BYTES = 50 * 1024 * 1024
REPLAYKIT_SAFE_WORKING_CEILING_BYTES = 32 * 1024 * 1024
APP_GROUP_RING_BUFFER_BYTES = 4 * 1024 * 1024
LIVE_ACTIVITY_MAX_PAYLOAD_BYTES = 4_096
LIVE_ACTIVITY_MAX_HEIGHT_PT = 160


@dataclass(frozen=True)
class IosBroadcastMemoryPlan:
    capture_api: str
    pixel_format: str
    target_width: int
    target_height: int
    pool_depth: int
    estimated_working_bytes: int
    idle_fps_when_unsubscribed: int
    zero_b_frames: bool


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    return value


def plan_ios_screen_broadcast(
    *,
    ios_major_version: int,
    pixel_format: str = "NV12",
    target_width: int = 1280,
    target_height: int = 720,
    pool_depth: int = 3,
    encoder_overhead_bytes: int = 8 * 1024 * 1024,
    subscribers_count: int = 1,
) -> IosBroadcastMemoryPlan:
    """Enforce ReplayKit's 50 MB Jetsam ceiling on iOS 17-26 and switch to SCStream on iOS 27+."""
    major = _require_int(ios_major_version, "ios_major_version")
    width = _require_int(target_width, "target_width")
    height = _require_int(target_height, "target_height")
    depth = _require_int(pool_depth, "pool_depth")
    overhead = _require_int(encoder_overhead_bytes, "encoder_overhead_bytes")
    subs = _require_int(subscribers_count, "subscribers_count")

    if major < 17:
        raise ValueError("Minimum supported iOS version is 17")
    if not isinstance(pixel_format, str):
        raise ValueError("BGRA/UIImage expansion forbidden in ReplayKit extension; hardware NV12 required")
    fmt = pixel_format.strip().upper()
    if fmt != "NV12":
        raise ValueError("BGRA/UIImage expansion forbidden in ReplayKit extension; hardware NV12 required")
    if width <= 0 or height <= 0 or (width % 2 != 0) or (height % 2 != 0):
        raise ValueError("NV12 target_width and target_height must be positive even integers")
    if depth < 1 or depth > 4:
        raise ValueError("CVPixelBuffer pool_depth must be between 1 and 4")
    if overhead < 0:
        raise ValueError("encoder_overhead_bytes must be non-negative")
    if subs < 0:
        raise ValueError("subscribers_count must be non-negative")

    # NV12 uses 1.5 bytes per pixel (Y plane + interleaved UV plane).
    frame_bytes = (width * height * 3) // 2
    total_bytes = (frame_bytes * depth) + APP_GROUP_RING_BUFFER_BYTES + overhead
    api = "ScreenCaptureKit.SCStream" if major >= 27 else "ReplayKit.RPBroadcastSampleHandler"
    if major < 27 and total_bytes > REPLAYKIT_SAFE_WORKING_CEILING_BYTES:
        raise MemoryError(
            f"ReplayKit working set {total_bytes} B exceeds 32 MiB safety ceiling (50 MB Jetsam limit)"
        )
    return IosBroadcastMemoryPlan(
        capture_api=api,
        pixel_format="NV12",
        target_width=width,
        target_height=height,
        pool_depth=depth,
        estimated_working_bytes=total_bytes,
        idle_fps_when_unsubscribed=0 if subs <= 0 else 30,
        zero_b_frames=True,
    )


def validate_live_activity_guide_payload(
    static_attrs: Mapping[str, object],
    dynamic_state: Mapping[str, object],
    *,
    banner_height_pt: int = 120,
) -> int:
    """Enforce ActivityKit's strict 4 KB combined static+dynamic payload cap and <= 160pt height."""
    height_pt = _require_int(banner_height_pt, "banner_height_pt")
    if height_pt <= 0 or height_pt > LIVE_ACTIVITY_MAX_HEIGHT_PT:
        raise ValueError(f"Live Activity height {height_pt}pt exceeds 160pt truncation ceiling")
    if not isinstance(static_attrs, Mapping) or not isinstance(dynamic_state, Mapping):
        raise ValueError("static_attrs and dynamic_state must be mappings")
    combined = json.dumps(
        {"static": dict(static_attrs), "dynamic": dict(dynamic_state)},
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    ).encode("utf-8")
    if len(combined) > LIVE_ACTIVITY_MAX_PAYLOAD_BYTES:
        raise ValueError(f"ActivityKit payload {len(combined)} B exceeds 4096 B authorization limit")
    return len(combined)


def trigger_stop_guide_live_activity_killswitch(current_epoch: int) -> dict[str, object]:
    """Atomically increment generation_epoch when user taps Stop Guide in Dynamic Island or PiP HUD."""
    epoch = _require_int(current_epoch, "current_epoch")
    if epoch < 0:
        raise ValueError("current_epoch must be non-negative")
    return {
        "new_generation_epoch": epoch + 1,
        "halt_reason": "USER_STOPPED_GUIDE",
        "epoch_error_code": "USER_TAKEOVER_EPOCH_REVOKED",
        "dismissal_policy": "immediate",
    }
