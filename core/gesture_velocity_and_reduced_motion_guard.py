"""Gesture velocity, swipe contract, and reduced-motion guard for Chaos Control.

Preserves APP_VERSION, APP_VERSION_CODE, and MAX_APPROVALS invariants.
Pure Python stdlib; zero third-party dependencies and zero network calls.
"""

from __future__ import annotations

import math
from typing import Any

APP_VERSION = "4.0.3"
APP_VERSION_CODE = 38
MAX_APPROVALS = 1

_ABORT_STATES = frozenset({"USER_STOPPED_GUIDE", "USER_TAKEOVER_EPOCH_REVOKED"})


def _is_finite_real(value: Any) -> bool:
    """Return True only for finite int/float values (excluding bool)."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def estimate_window_velocity_px_s(
    samples_ms_px: tuple[tuple[float, float], ...],
    window_ms: float = 100.0,
) -> float:
    """Compute flick velocity in px/s over the trailing window_ms interval."""
    if not _is_finite_real(window_ms) or window_ms <= 0.0:
        return 0.0
    valid = [
        (float(t), float(p))
        for t, p in samples_ms_px
        if _is_finite_real(t) and _is_finite_real(p)
    ]
    if len(valid) < 2:
        return 0.0
    ordered = sorted(valid, key=lambda item: item[0])
    t_end, p_end = ordered[-1]
    in_window = [s for s in ordered if s[0] >= t_end - window_ms]
    if len(in_window) < 2:
        in_window = ordered[-2:]
    t_start, p_start = in_window[0]
    if not (math.isfinite(t_start) and math.isfinite(p_start) and math.isfinite(t_end) and math.isfinite(p_end)):
        return 0.0
    dt_ms = t_end - t_start
    if not math.isfinite(dt_ms) or dt_ms <= 0.0:
        return 0.0
    velocity = (p_end - p_start) / (dt_ms / 1000.0)
    if not math.isfinite(velocity):
        return 0.0
    return velocity


def resolve_momentum_snap_target(
    current_px: float,
    samples_ms_px: tuple[tuple[float, float], ...],
    snap_targets_px: tuple[float, ...],
    deceleration: float = 0.998,
) -> dict[str, Any]:
    """Project momentum from 100ms velocity window and choose nearest snap target."""
    if not _is_finite_real(current_px):
        raise ValueError("current_px must be a finite number")
    velocity = estimate_window_velocity_px_s(samples_ms_px, window_ms=100.0)
    if _is_finite_real(deceleration) and 0.0 < deceleration < 1.0:
        projected = float(current_px) + ((velocity / 1000.0) * deceleration) / (1.0 - deceleration)
        if not math.isfinite(projected):
            projected = float(current_px)
    else:
        projected = float(current_px)

    finite_targets = [t for t in snap_targets_px if _is_finite_real(t)]
    if not finite_targets:
        target = projected
    else:
        target = min(finite_targets, key=lambda cand: abs(cand - projected))

    return {
        "velocity_px_s": round(velocity, 4),
        "projected_px": round(projected, 4),
        "snap_target_px": target,
    }


def clamp_rubber_band(offset_px: float, container_size_px: float) -> float:
    """Bound overshoot asymptotically so |result| < container_size_px."""
    if not _is_finite_real(container_size_px) or container_size_px <= 0.0:
        raise ValueError("container_size_px must be a finite positive number")
    if not _is_finite_real(offset_px):
        raise ValueError("offset_px must be a finite number")
    if offset_px == 0.0:
        return 0.0
    sign = 1.0 if offset_px > 0.0 else -1.0
    c = float(container_size_px)
    ratio = 0.55 * abs(float(offset_px)) / c
    if not math.isfinite(ratio):
        mag = math.nextafter(c, 0.0)
    else:
        mag = c * (1.0 - 1.0 / (ratio + 1.0))
        if not math.isfinite(mag) or mag >= c:
            mag = math.nextafter(c, 0.0)
    return sign * mag


def validate_swipe_contract(distance_px: float, duration_ms: Any) -> dict[str, Any]:
    """Validate Chaos Control swipe gesture contract (distance >= 120, int duration >= 180)."""
    violations: list[str] = []
    if not _is_finite_real(distance_px):
        violations.append("SWIPE_DISTANCE_INVALID")
    elif distance_px < 120.0:
        violations.append("SWIPE_DISTANCE_TOO_SHORT")
    if not (isinstance(duration_ms, int) and not isinstance(duration_ms, bool) and duration_ms >= 180):
        violations.append("SWIPE_DURATION_INVALID")
    return {
        "ok": len(violations) == 0,
        "violations": violations,
    }


def apply_reduced_motion_and_guard(
    reduced_motion: bool,
    scale_delta: float,
    translation_px: float,
    autoplay: bool,
    opacity_progress: float,
    prod_devtools_exposed: bool = False,
    control_state: str = "ACTIVE",
) -> dict[str, Any]:
    """Enforce prefers-reduced-motion stripping, devtools guard, and 0ms instant abort."""
    violations: list[str] = []
    if prod_devtools_exposed:
        violations.append("PROD_DEVTOOLS_STRIP")

    if control_state in _ABORT_STATES:
        return {
            "ok": len(violations) == 0,
            "aborted": True,
            "abort_latency_ms": 0,
            "scale_delta": 0.0,
            "translation_px": 0.0,
            "autoplay": False,
            "opacity_progress": opacity_progress,
            "violations": violations,
        }

    if reduced_motion:
        return {
            "ok": len(violations) == 0,
            "aborted": False,
            "abort_latency_ms": None,
            "scale_delta": 0.0,
            "translation_px": 0.0,
            "autoplay": False,
            "opacity_progress": opacity_progress,
            "violations": violations,
        }

    return {
        "ok": len(violations) == 0,
        "aborted": False,
        "abort_latency_ms": None,
        "scale_delta": scale_delta,
        "translation_px": translation_px,
        "autoplay": autoplay,
        "opacity_progress": opacity_progress,
        "violations": violations,
    }
