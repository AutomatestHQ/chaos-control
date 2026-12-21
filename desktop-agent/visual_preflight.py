"""Fail-closed visual HIT_TEST / occlusion / FOCUS_OWNER preflight."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any


def bind_observation_id(
    *,
    secret: bytes,
    principal_hash: str,
    service_instance_id: str,
    root_id: str,
    root_generation: int,
    resource_epoch: int,
    captured_root_bounds: tuple[int, int, int, int],
    frame_sha256: str,
) -> str:
    material = "|".join(
        [
            principal_hash,
            service_instance_id,
            root_id,
            str(root_generation),
            str(resource_epoch),
            ",".join(str(x) for x in captured_root_bounds),
            frame_sha256,
        ]
    ).encode("utf-8")
    return hmac.new(secret, material, hashlib.sha256).hexdigest()


def preflight_pointer(
    *,
    root_exists: bool,
    root_visible: bool,
    root_minimized: bool,
    current_bounds: tuple[int, int, int, int],
    expected_bounds: tuple[int, int, int, int],
    point: tuple[int, int],
    topmost_root_id: str,
    expected_root_id: str,
    occluded: bool,
    geometry_tolerance_px: int = 2,
) -> dict[str, Any]:
    refused = {"focused": False, "raised": False}
    if not root_exists:
        return {"ok": False, "status": 410, "error_code": "root_gone", **refused}
    if not root_visible or root_minimized:
        return {"ok": False, "status": 409, "error_code": "visual_geometry_changed", **refused}
    deltas = [abs(a - b) for a, b in zip(current_bounds, expected_bounds)]
    if any(delta > geometry_tolerance_px for delta in deltas):
        return {"ok": False, "status": 409, "error_code": "visual_geometry_changed", **refused}
    x, y = point
    left, top, right, bottom = current_bounds
    if not (left <= x <= right and top <= y <= bottom):
        return {"ok": False, "status": 409, "error_code": "visual_target_occluded", **refused}
    if topmost_root_id != expected_root_id or occluded:
        return {"ok": False, "status": 409, "error_code": "visual_target_occluded", **refused}
    return {"ok": True, "status": 200, "focused": False, "raised": False}


def preflight_focus(*, root_exists: bool, focus_owner: str, expected_root_id: str) -> dict[str, Any]:
    if not root_exists:
        return {"ok": False, "status": 410, "error_code": "root_gone", "focused": False, "raised": False}
    if focus_owner != expected_root_id:
        return {"ok": False, "status": 409, "error_code": "visual_focus_precondition_failed", "focused": False, "raised": False}
    return {"ok": True, "status": 200, "focused": True, "raised": False}
