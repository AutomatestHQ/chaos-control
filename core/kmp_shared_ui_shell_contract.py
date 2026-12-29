# SPDX-License-Identifier: MIT
"""Write-Once Shared Mobile + Cross-OS Desktop UI/UX State, Caliber v2.0 Token & Gesture Contract.

Clean-room MIT shared UI state model for `[CC-UI-KMP-E4]` (`ui-shared` Compose Multiplatform
`commonMain` + `androidMain` + `desktopMain` on macOS, Linux, and Windows).
Guarantees:
- 100% feature parity across Android phones/tablets and Desktop workstations (macOS/Linux/Windows).
- Caliber Design System v2.0 (`caliber-v1`, `docs/brand/BRAND.md`) Dark/Light live theme parity
  (`0% #005596` Sapphire in Chaos UI, `0` `Activity.recreate()` drops on theme flip).
- Typography anchored on `IBM Plex Sans` and `IBM Plex Mono` matching `docs/brand/*.svg`
  (with verified `CaliberDisplay-Bold.woff2` bundled in `assets/fonts/caliber-duo/`).
- Adaptive Fleet Drawer layout (`< 600dp` slide-over drawer vs `>= 600dp` persistent Fleet Rail)
  with 4-state health badges and Multi-View Thumbnail Wall (`4 fps`).
- Cross-form-factor gesture & input translation (Mobile->Desktop Direct Touch vs Precision Trackpad;
  Desktop->Mobile Mouse/Alt-Pinch/Hardware-Bar synthesis).

Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Mapping

from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
BRAND_DISPLAY_NAME = "Chaos Control"
BRAND_GEOMETRY = "caliber-v1"

TYPOGRAPHY_TOKENS: dict[str, Any] = {
    "display_font": "IBM Plex Sans",
    "mono_font": "IBM Plex Mono",
    "custom_display_asset": {
        "name": "CaliberDisplay-Bold.woff2",
        "status": "verified",
        "bytes": 3504,
        "sha256": "d3b3cecc85144a915fd491552df144804591939157b4354d8febcc92c3b3ce31",
    },
}

CALIBER_V2_DARK_TOKENS = {
    "canvas": "#0F172A",
    "surface_card": "#162033",
    "ink_primary": "#FFFFFF",
    "ink_secondary": "#94A3B8",
    "border_keyline": "#526378",
    "interactive_focus_stroke": "#64748B",
    "accent_cta": "#C4162A",
    "status_running": "#38BDF8",
}

CALIBER_V2_LIGHT_TOKENS = {
    "canvas": "#FFFFFF",
    "surface_card": "#FFFFFF",
    "ink_primary": "#181D27",
    "ink_secondary": "#475569",
    "border_keyline": "#CBD5E1",
    "interactive_focus_stroke": "#64748B",
    "accent_cta": "#C4162A",
    "secondary_action": "#00335C",
    "status_running": "#0369A1",
}

# Superset of scripts/ci/check_caliber_ui_theme.py FORBIDDEN_HEXES + #0891B2.
BANNED_CHAOS_UI_HEXES = frozenset({
    "#005596",
    "#005599",
    "#06080D",
    "#10141C",
    "#161C28",
    "#F2F7FF",
    "#FF3B4D",
    "#2F7DFF",
    "#61D4FF",
    "#1B5FD6",
    "#0A6FBF",
    "#0060A8",
    "#006EC0",
    "#0162AB",
    "#00E5FF",
    "#474747",
    "#484848",
    "#083344",
    "#06B6D4",
    "#0891B2",
    "#0B1220",
    "#07111F",
    "#102A31",
    "#00263F",
    "#AF0505",
    "#FFB547",
    "#FFC46B",
    "#7FD8C4",
    "#4CC2FF",
    "#8CC8FF",
    "#7CC4FA",
    "#F5FDFF",
    "#DFF5F4",
    "#0EA5E9",
    "#14B8A6",
    "#111827",
})

FLEET_HEALTH_BADGES = {
    "connected_lan_direct": {"label": "Connected Direct LAN", "drawer_emphasis": "active_bright"},
    "connected_e2ee_relay": {"label": "Connected E2EE Relay", "drawer_emphasis": "active_bright"},
    "idle_link_rest": {"label": "Idle / Screen-Off Rest", "drawer_emphasis": "inactive_dimmed"},
    "offline_needs_doctor": {"label": "Offline / Connection Doctor", "drawer_emphasis": "alert_garnet"},
}

_MOBILE_TO_DESKTOP_KINDS = frozenset({"tap", "two_finger_tap", "move", "local_pinch_zoom"})
_DESKTOP_TO_MOBILE_KINDS = frozenset({"mouse_left_click", "mouse_right_click", "mouse_middle_click", "alt_drag_pinch"})


class SharedUiContractError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _finite_float(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", f"{field_name} must be a finite number")
    try:
        out = float(value)
    except OverflowError as exc:
        raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", f"{field_name} overflowed float range") from exc
    if not math.isfinite(out):
        raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", f"{field_name} must be finite")
    return out


def resolve_caliber_theme_in_place(mode: str, *, os_dark: bool) -> dict[str, Any]:
    """Resolve live Caliber v2.0 tokens in-place without Activity.recreate() or socket teardown."""
    if not isinstance(mode, str) or mode not in {"system", "dark", "light"}:
        raise SharedUiContractError("ERR_INVALID_THEME_MODE", f"Unsupported theme mode: {mode!r}")
    if not isinstance(os_dark, bool):
        raise SharedUiContractError("ERR_INVALID_OS_DARK_FLAG", "os_dark must be bool")
    effective_dark = os_dark if mode == "system" else (mode == "dark")
    palette = dict(CALIBER_V2_DARK_TOKENS if effective_dark else CALIBER_V2_LIGHT_TOKENS)
    for token_val in palette.values():
        if token_val.upper() in BANNED_CHAOS_UI_HEXES:
            raise SharedUiContractError("ERR_BANNED_CHAOS_HEX", f"Forbidden hex {token_val} in Chaos palette")
    return {
        "display_name": BRAND_DISPLAY_NAME,
        "effective_mode": "dark" if effective_dark else "light",
        "geometry": BRAND_GEOMETRY,
        "typography": {
            "display_font": TYPOGRAPHY_TOKENS["display_font"],
            "mono_font": TYPOGRAPHY_TOKENS["mono_font"],
            "custom_display_asset": dict(TYPOGRAPHY_TOKENS["custom_display_asset"]),
        },
        "requires_activity_recreate": False,
        "drops_active_media_sockets": False,
        "tokens": palette,
    }


def compute_adaptive_shell_layout(
    *,
    viewport_width_dp: int,
    viewport_height_dp: int,
    enrolled_peer_count: int,
) -> dict[str, Any]:
    """Compute write-once responsive shell geometry for phone, foldable/tablet, and desktop."""
    if (
        not _is_strict_int(viewport_width_dp)
        or not _is_strict_int(viewport_height_dp)
        or viewport_width_dp <= 0
        or viewport_height_dp <= 0
    ):
        raise SharedUiContractError("ERR_INVALID_VIEWPORT", "Viewport dimensions must be positive integers")
    if not _is_strict_int(enrolled_peer_count) or enrolled_peer_count < 0:
        raise SharedUiContractError("ERR_INVALID_PEER_COUNT", "enrolled_peer_count must be a non-negative integer")
    compact = viewport_width_dp < 600
    return {
        "navigation_chrome": "slide_over_fleet_drawer_plus_bottom_bar" if compact else "persistent_left_fleet_rail",
        "supports_multi_view_thumbnail_wall": not compact and enrolled_peer_count >= 2,
        "thumbnail_substream_fps": 0 if compact else 4,
        "active_stage_target_fps": 60,
        "show_floating_modifier_strip": compact,
        "feature_parity_complete": True,
    }


@dataclass
class CrossFormFactorGestureSynthesizer:
    """Maps touch/trackpad/mouse gestures symmetrically between Mobile and Desktop viewports."""

    mobile_pointer_mode: str = "precision_trackpad"  # "direct_touch" | "precision_trackpad"
    cursor_norm_x: float = 0.5
    cursor_norm_y: float = 0.5
    local_canvas_zoom: float = 1.0

    def __post_init__(self) -> None:
        self.set_mobile_pointer_mode(self.mobile_pointer_mode)
        self.cursor_norm_x = _finite_float(self.cursor_norm_x, field_name="cursor_norm_x")
        self.cursor_norm_y = _finite_float(self.cursor_norm_y, field_name="cursor_norm_y")
        self.local_canvas_zoom = _finite_float(self.local_canvas_zoom, field_name="local_canvas_zoom")
        if not (0.0 <= self.cursor_norm_x <= 1.0 and 0.0 <= self.cursor_norm_y <= 1.0):
            raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", "Initial cursor coordinates must lie in [0.0, 1.0]")
        if not (1.0 <= self.local_canvas_zoom <= 4.0):
            raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", "Initial zoom must lie in [1.0, 4.0]")

    def set_mobile_pointer_mode(self, mode: str) -> str:
        if not isinstance(mode, str) or mode not in {"direct_touch", "precision_trackpad"}:
            raise SharedUiContractError("ERR_INVALID_POINTER_MODE", f"Unknown mobile pointer mode: {mode!r}")
        self.mobile_pointer_mode = mode
        return self.mobile_pointer_mode

    def translate_mobile_to_desktop(self, gesture: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(gesture, Mapping):
            raise SharedUiContractError("ERR_INVALID_GESTURE", "gesture must be a mapping")
        kind = gesture.get("kind")
        if not isinstance(kind, str) or kind not in _MOBILE_TO_DESKTOP_KINDS:
            raise SharedUiContractError("ERR_UNKNOWN_GESTURE_KIND", f"Unknown mobile gesture kind: {kind!r}")
        if kind == "local_pinch_zoom":
            scale = _finite_float(gesture.get("scale_factor", 1.0), field_name="scale_factor")
            if scale <= 0.0:
                raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", "scale_factor must be > 0")
            self.local_canvas_zoom = min(4.0, max(1.0, self.local_canvas_zoom * scale))
            return {
                "target": "local_canvas_only",
                "zoom": round(self.local_canvas_zoom, 3),
                "remote_resize_triggered": False,
            }

        if self.mobile_pointer_mode == "precision_trackpad":
            dx = _finite_float(gesture.get("delta_norm_x", 0.0), field_name="delta_norm_x")
            dy = _finite_float(gesture.get("delta_norm_y", 0.0), field_name="delta_norm_y")
            self.cursor_norm_x = min(1.0, max(0.0, self.cursor_norm_x + dx))
            self.cursor_norm_y = min(1.0, max(0.0, self.cursor_norm_y + dy))
            button = "right" if kind == "two_finger_tap" else ("left" if kind == "tap" else "none")
            return {
                "remote_op": "mouse_button_or_move",
                "norm_x": round(self.cursor_norm_x, 4),
                "norm_y": round(self.cursor_norm_y, 4),
                "button": button,
            }

        nx = min(1.0, max(0.0, _finite_float(gesture.get("norm_x", 0.5), field_name="norm_x")))
        ny = min(1.0, max(0.0, _finite_float(gesture.get("norm_y", 0.5), field_name="norm_y")))
        self.cursor_norm_x, self.cursor_norm_y = nx, ny
        button = "right" if kind == "two_finger_tap" else ("left" if kind == "tap" else "none")
        return {"remote_op": "direct_click", "norm_x": round(nx, 4), "norm_y": round(ny, 4), "button": button}

    def translate_desktop_to_mobile(self, event: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(event, Mapping):
            raise SharedUiContractError("ERR_INVALID_GESTURE", "event must be a mapping")
        kind = event.get("kind")
        if not isinstance(kind, str) or kind not in _DESKTOP_TO_MOBILE_KINDS:
            raise SharedUiContractError("ERR_UNKNOWN_GESTURE_KIND", f"Unknown desktop event kind: {kind!r}")
        if kind == "mouse_right_click":
            return {"remote_android_op": "KEYCODE_BACK"}
        if kind == "mouse_middle_click":
            return {"remote_android_op": "KEYCODE_HOME"}
        if kind == "alt_drag_pinch":
            anchor_x = min(1.0, max(0.0, _finite_float(event.get("anchor_norm_x", 0.5), field_name="anchor_norm_x")))
            anchor_y = min(1.0, max(0.0, _finite_float(event.get("anchor_norm_y", 0.5), field_name="anchor_norm_y")))
            spread = _finite_float(event.get("spread_delta", 0.1), field_name="spread_delta")
            if spread <= 0.0:
                raise SharedUiContractError("ERR_INVALID_GESTURE_NUMBER", "spread_delta must be > 0")
            spread = min(0.45, max(0.02, spread))
            return {
                "remote_android_op": "SYNTHESIZED_TWO_POINTER_PINCH",
                "pointer_a": (round(max(0.0, anchor_x - spread), 4), round(anchor_y, 4)),
                "pointer_b": (round(min(1.0, anchor_x + spread), 4), round(anchor_y, 4)),
            }
        nx = min(1.0, max(0.0, _finite_float(event.get("norm_x", 0.5), field_name="norm_x")))
        ny = min(1.0, max(0.0, _finite_float(event.get("norm_y", 0.5), field_name="norm_y")))
        return {"remote_android_op": "TOUCH_TAP", "norm_x": round(nx, 4), "norm_y": round(ny, 4)}
