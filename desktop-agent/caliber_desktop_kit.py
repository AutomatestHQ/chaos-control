#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
caliber_desktop_kit.py - Caliber Design System v2.1 desktop kit for Linux/Windows/macOS.

Unifies the Desktop Tray, Fleet Mesh switcher, and click-through GuideHUD under
Caliber v2.1 tonal surfaces (#FFFFFF/#F8FAFC/#F1F5F9 light, #0F172A/#162033/#1E293B dark),
#64748B dark borders, #C4162A light / #E11D48 dark primary CTA, 10 motion/UX laws [11]..[20],
and 12 cross-platform 8-state components with release-stripped dev-tuner guards.

Pure Python stdlib, zero external runtime dependencies.
"""

from __future__ import annotations

import copy
import importlib.util
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CALIBER_VERSION = "2.1"
DATA_GEOMETRY = "caliber-v1"
SUPPORTED_PLATFORMS = ("linux", "windows", "macos")
THEME_MODES = ("system", "light", "dark")

# Release safety: dev tuner is disabled and stripped from production payloads.
PRODUCTION_TUNER_ENABLED = False

# Motion & UX law constants [11]..[20].
RUBBER_BAND_CONSTANT = 0.55
MIN_ENTER_SCALE = 0.92
DESKTOP_FITTS_MIN_PX = 36
MAX_PRIMARY_CTA_PER_SURFACE = 1
DOHERTY_ACK_BUDGET_MS = 100
DOHERTY_SETTLE_BUDGET_MS = 380
DISPLAY_LINE_HEIGHT_RATIO = 1.15
BODY_FONT_WEIGHT = 400
TEXT_ALIGN_PROSE = "start"
FONT_VARIANT_NUMERIC = "tabular-nums slashed-zero"
DESTRUCTIVE_SPLIT_TOKEN = "margin-inline-end: auto"
COLD_START_SHELL_MS = 0
COLD_START_FANOUT_RTT_MS = 400

LIGHT_TOKENS: dict[str, str] = {
    "bg_l0_page": "#FFFFFF",
    "bg_l1_card": "#F8FAFC",
    "bg_l2_elevated": "#F1F5F9",
    "border": "#526378",
    "hairline": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "primary_cta": "#C4162A",
    "on_primary_cta": "#FFFFFF",
    "focus_ring": "#00335C",
    "pill_ok_bg": "#D1FAE5",
    "pill_ok_fg": "#065F46",
    "pill_warn_bg": "#FEF3C7",
    "pill_warn_fg": "#92400E",
    "pill_err_bg": "#FFE4E6",
    "pill_err_fg": "#9F1239",
}

DARK_TOKENS: dict[str, str] = {
    "bg_l0_page": "#0F172A",
    "bg_l1_card": "#162033",
    "bg_l2_elevated": "#1E293B",
    "border": "#64748B",
    "hairline": "#293548",
    "text_primary": "#FFFFFF",
    "text_secondary": "#94A3B8",
    "primary_cta": "#E11D48",
    "on_primary_cta": "#FFFFFF",
    "focus_ring": "#FFFFFF",
    "pill_ok_bg": "#162033",
    "pill_ok_fg": "#6EE7B7",
    "pill_warn_bg": "#162033",
    "pill_warn_fg": "#FCD34D",
    "pill_err_bg": "#162033",
    "pill_err_fg": "#FDA4AF",
}

MOTION_LAWS: tuple[dict[str, Any], ...] = (
    {"id": 11, "name": "ConfirmPulse", "nominal_ms": 180, "reduced_ms": 0, "off_main_thread": True},
    {"id": 12, "name": "SharedElementMorph", "nominal_ms": 280, "reduced_ms": 0, "off_main_thread": True},
    {"id": 13, "name": "OpticalIconSwap", "nominal_ms": 140, "reduced_ms": 0, "off_main_thread": True},
    {"id": 14, "name": "RubberBandBoundary", "nominal_ms": 240, "reduced_ms": 0, "off_main_thread": True},
    {"id": 15, "name": "MaskedDirectionalReveal", "nominal_ms": 220, "reduced_ms": 0, "off_main_thread": True},
    {"id": 16, "name": "StagedFocusScrim", "nominal_ms": 200, "reduced_ms": 0, "off_main_thread": True},
    {"id": 17, "name": "FrequencyZeroGate", "nominal_ms": 0, "reduced_ms": 0, "off_main_thread": True},
    {"id": 18, "name": "FittsHitTargetGuard", "nominal_ms": 180, "reduced_ms": 0, "off_main_thread": True},
    {"id": 19, "name": "HicksProgressiveDisclosure", "nominal_ms": 180, "reduced_ms": 0, "off_main_thread": True},
    {"id": 20, "name": "DohertyFlowBudget", "nominal_ms": 180, "reduced_ms": 0, "off_main_thread": True},
)
_MOTION_BY_NAME: dict[str, dict[str, Any]] = {entry["name"]: entry for entry in MOTION_LAWS}

COMPONENT_IDS: tuple[str, ...] = (
    "CaliberSquircleBadge",
    "CaliberActionButton",
    "CaliberCalmPill",
    "CaliberCardSurface",
    "CaliberSharedModalSheet",
    "CaliberSegmentedSwitch",
    "CaliberStatusIndicator",
    "CaliberDisclosurePanel",
    "CaliberToastBanner",
    "CaliberSearchCommandBar",
    "CaliberMetricTile",
    "CaliberEmptyErrorState",
)

COMPONENT_STATES: tuple[str, ...] = (
    "default",
    "hover",
    "focus_visible",
    "active",
    "disabled",
    "loading",
    "empty",
    "error",
)

_COMPONENT_META: dict[str, dict[str, Any]] = {
    "CaliberSquircleBadge": {"law": "OpticalIconSwap", "tabular": True, "split": False, "inner": 6, "pad": 6, "role": "image"},
    "CaliberActionButton": {"law": "ConfirmPulse", "tabular": False, "split": True, "inner": 8, "pad": 10, "role": "button"},
    "CaliberCalmPill": {"law": "FrequencyZeroGate", "tabular": False, "split": False, "inner": 6, "pad": 8, "role": "status"},
    "CaliberCardSurface": {"law": "SharedElementMorph", "tabular": False, "split": False, "inner": 10, "pad": 12, "role": "region"},
    "CaliberSharedModalSheet": {"law": "StagedFocusScrim", "tabular": False, "split": True, "inner": 12, "pad": 16, "role": "dialog"},
    "CaliberSegmentedSwitch": {"law": "OpticalIconSwap", "tabular": False, "split": False, "inner": 8, "pad": 4, "role": "switch"},
    "CaliberStatusIndicator": {"law": "FrequencyZeroGate", "tabular": True, "split": False, "inner": 4, "pad": 6, "role": "status"},
    "CaliberDisclosurePanel": {"law": "MaskedDirectionalReveal", "tabular": False, "split": False, "inner": 8, "pad": 10, "role": "region"},
    "CaliberToastBanner": {"law": "DohertyFlowBudget", "tabular": False, "split": False, "inner": 8, "pad": 10, "role": "alert"},
    "CaliberSearchCommandBar": {"law": "FrequencyZeroGate", "tabular": True, "split": False, "inner": 8, "pad": 8, "role": "searchbox"},
    "CaliberMetricTile": {"law": "FrequencyZeroGate", "tabular": True, "split": False, "inner": 8, "pad": 10, "role": "figure"},
    "CaliberEmptyErrorState": {"law": "HicksProgressiveDisclosure", "tabular": False, "split": False, "inner": 10, "pad": 14, "role": "status"},
}

_STRIPPED_DEV_KEYS = ("dev_tuner", "tuner_panel", "tuner_presets", "tuner_endpoint")


@dataclass(frozen=True)
class DevTunerConfig:
    """Release-stripped dev tuner guard (always disabled in production builds)."""

    production_enabled: bool = PRODUCTION_TUNER_ENABLED

    def assert_release_safe(self) -> None:
        if self.production_enabled:
            raise ValueError("Dev tuner cannot be enabled in production builds")


@dataclass(frozen=True)
class DesktopComponentSpec:
    component_id: str
    state: str
    theme: str
    bg: str
    fg: str
    border: str
    border_width_px: int
    focus_ring: str
    focus_ring_width_px: int
    min_hit_target_px: int
    inner_radius_px: int
    padding_px: int
    outer_radius_px: int
    opacity: float
    scale: float
    duration_ms: int
    primary_motion_law: str
    uses_tabular_nums: bool
    font_variant_numeric: str
    destructive_split_opposite: bool
    max_primary_ctas: int
    text_align: str
    accessibility_role: str
    production_enabled: bool


def relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    if len(h) != 6:
        raise ValueError(f"Expected 6-digit hex color, got {hex_color!r}")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted((relative_luminance(fg), relative_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def rubber_band_boundary(displacement: float, dimension: float) -> float:
    """Exact rubber-band formula: d' = (0.55 * |d| * R) / (|d| + 0.55 * R), sign preserved."""
    if (
        not math.isfinite(displacement)
        or not math.isfinite(dimension)
        or dimension <= 0.0
        or displacement == 0.0
    ):
        return 0.0
    abs_d = abs(displacement)
    scaled_r = RUBBER_BAND_CONSTANT * dimension
    resisted = (scaled_r * abs_d) / (abs_d + scaled_r)
    return math.copysign(resisted, displacement)


def concentric_outer_radius_px(inner_radius_px: int, padding_px: int) -> int:
    if inner_radius_px < 0 or padding_px < 0:
        raise ValueError("Radius and padding must be non-negative")
    return inner_radius_px + padding_px


def resolve_motion_duration_ms(
    law_name: str,
    *,
    high_frequency: bool = False,
    reduced_motion: bool = False,
) -> int:
    law = _MOTION_BY_NAME.get(law_name)
    if law is None:
        raise ValueError(f"Unknown motion law: {law_name!r}")
    if high_frequency or reduced_motion or law_name == "FrequencyZeroGate":
        return 0
    return int(law["nominal_ms"])


def _load_guide_hud() -> Any | None:
    hud_path = Path(__file__).resolve().with_name("guide_hud.py")
    if not hud_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("_caliber_guide_hud", hud_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _normalize_platform(platform: str) -> str:
    clean = str(platform or "linux").strip().lower()
    if clean not in SUPPORTED_PLATFORMS:
        raise ValueError(f"Unsupported desktop platform: {platform!r}")
    return clean


def _normalize_theme_mode(theme_mode: str | None) -> str:
    clean = str(theme_mode or "system").strip().lower()
    return clean if clean in THEME_MODES else "system"


def resolve_desktop_tokens(
    theme_mode: str = "system",
    *,
    os_theme: str | None = None,
) -> dict[str, Any]:
    """Resolve Caliber v2.1 tokens for Tray, Fleet Mesh switcher, and GuideHUD."""
    norm_mode = _normalize_theme_mode(theme_mode)
    if norm_mode == "system":
        clean_os = str(os_theme or "").strip().lower()
        if clean_os in ("light", "dark"):
            resolved = clean_os
        else:
            hud_mod = _load_guide_hud()
            resolved = hud_mod.detect_os_theme() if hud_mod is not None else "dark"
    else:
        resolved = norm_mode
    base = DARK_TOKENS if resolved == "dark" else LIGHT_TOKENS
    return {
        "caliber_version": CALIBER_VERSION,
        "data_geometry": DATA_GEOMETRY,
        "theme_mode": norm_mode,
        "theme": resolved,
        "production_enabled": PRODUCTION_TUNER_ENABLED,
        "scrim_alpha": 0.60 if resolved == "dark" else 0.40,
        **base,
    }


def build_desktop_component_spec(
    component_id: str,
    state: str,
    *,
    theme: str = "dark",
    reduced_motion: bool = False,
) -> DesktopComponentSpec:
    if component_id not in _COMPONENT_META:
        raise ValueError(f"Unknown Caliber component: {component_id!r}")
    if state not in COMPONENT_STATES:
        raise ValueError(f"Unknown component state: {state!r}")
    norm_theme = "light" if str(theme).strip().lower() == "light" else "dark"
    t = LIGHT_TOKENS if norm_theme == "light" else DARK_TOKENS
    meta = _COMPONENT_META[component_id]

    if component_id == "CaliberActionButton":
        bg = t["primary_cta"]
        fg = t["on_primary_cta"]
        border = t["border"] if norm_theme == "dark" else t["primary_cta"]
    elif component_id in ("CaliberCalmPill", "CaliberStatusIndicator"):
        bg = t["pill_ok_bg"]
        fg = t["pill_ok_fg"]
        border = t["border"]
    elif component_id in ("CaliberCardSurface", "CaliberDisclosurePanel", "CaliberMetricTile"):
        bg = t["bg_l1_card"]
        fg = t["text_primary"]
        border = t["border"]
    elif component_id == "CaliberEmptyErrorState":
        bg = t["bg_l1_card"]
        fg = t["text_secondary"]
        border = t["border"]
    else:
        bg = t["bg_l2_elevated"]
        fg = t["text_primary"]
        border = t["border"]

    border_width = 1
    focus_ring_width = 0
    opacity = 1.0
    scale = 1.0

    if state == "hover" and component_id != "CaliberActionButton":
        bg = t["bg_l2_elevated"]
    elif state == "focus_visible":
        focus_ring_width = 2
        border = t["focus_ring"]
        border_width = 2
    elif state == "active":
        if component_id != "CaliberActionButton":
            bg = t["bg_l2_elevated"]
        scale = 0.98
    elif state == "disabled":
        opacity = 0.52
    elif state == "loading":
        opacity = 0.78
    elif state == "empty":
        bg = t["bg_l1_card"]
        fg = t["text_secondary"]
    elif state == "error":
        bg = t["pill_err_bg"]
        fg = t["pill_err_fg"]
        border = t["primary_cta"]

    inner_r = int(meta["inner"])
    pad = int(meta["pad"])
    uses_tab = bool(meta["tabular"])
    law_name = str(meta["law"])

    return DesktopComponentSpec(
        component_id=component_id,
        state=state,
        theme=norm_theme,
        bg=bg,
        fg=fg,
        border=border,
        border_width_px=border_width,
        focus_ring=t["focus_ring"],
        focus_ring_width_px=focus_ring_width,
        min_hit_target_px=DESKTOP_FITTS_MIN_PX,
        inner_radius_px=inner_r,
        padding_px=pad,
        outer_radius_px=concentric_outer_radius_px(inner_r, pad),
        opacity=opacity,
        scale=scale,
        duration_ms=resolve_motion_duration_ms(
            law_name,
            high_frequency=(law_name == "FrequencyZeroGate"),
            reduced_motion=reduced_motion,
        ),
        primary_motion_law=law_name,
        uses_tabular_nums=uses_tab,
        font_variant_numeric=FONT_VARIANT_NUMERIC if uses_tab else "",
        destructive_split_opposite=bool(meta["split"]),
        max_primary_ctas=MAX_PRIMARY_CTA_PER_SURFACE,
        text_align=TEXT_ALIGN_PROSE,
        accessibility_role=str(meta["role"]),
        production_enabled=PRODUCTION_TUNER_ENABLED,
    )


def build_all_desktop_component_specs(
    theme: str = "dark",
    *,
    reduced_motion: bool = False,
) -> tuple[DesktopComponentSpec, ...]:
    return tuple(
        build_desktop_component_spec(cid, st, theme=theme, reduced_motion=reduced_motion)
        for cid in COMPONENT_IDS
        for st in COMPONENT_STATES
    )


def strip_dev_tuner(payload: dict[str, Any], *, release_build: bool = True) -> dict[str, Any]:
    """Return a clean copy with dev-tuner fields stripped in release builds."""
    cleaned = copy.deepcopy(payload)
    if release_build:
        for key in _STRIPPED_DEV_KEYS:
            cleaned.pop(key, None)
        cleaned["production_enabled"] = False
    return cleaned


def build_tray_surface_spec(
    theme_mode: str = "system",
    *,
    platform: str = "linux",
    os_theme: str | None = None,
    reduced_motion: bool = False,
) -> dict[str, Any]:
    plat = _normalize_platform(platform)
    tokens = resolve_desktop_tokens(theme_mode, os_theme=os_theme)
    return strip_dev_tuner(
        {
            "surface": "desktop_tray",
            "platform": plat,
            "caliber_version": CALIBER_VERSION,
            "data_geometry": DATA_GEOMETRY,
            "tokens": tokens,
            "fitts_min_px": DESKTOP_FITTS_MIN_PX,
            "max_primary_ctas": MAX_PRIMARY_CTA_PER_SURFACE,
            "primary_cta_label": "Connect relay",
            "destructive_split_token": DESTRUCTIVE_SPLIT_TOKEN,
            "ack_budget_ms": DOHERTY_ACK_BUDGET_MS,
            "settle_budget_ms": resolve_motion_duration_ms("ConfirmPulse", reduced_motion=reduced_motion),
            "components": list(COMPONENT_IDS),
            "font_variant_numeric": FONT_VARIANT_NUMERIC,
            "production_enabled": PRODUCTION_TUNER_ENABLED,
        },
        release_build=True,
    )


def build_fleet_mesh_switcher_spec(
    devices: list[dict[str, Any]],
    theme_mode: str = "system",
    *,
    platform: str = "linux",
    os_theme: str | None = None,
    reduced_motion: bool = False,
) -> dict[str, Any]:
    plat = _normalize_platform(platform)
    tokens = resolve_desktop_tokens(theme_mode, os_theme=os_theme)
    safe_devices: list[dict[str, Any]] = []
    for dev in list(devices)[:64]:
        if not isinstance(dev, dict):
            continue
        safe_devices.append(
            {
                "id": str(dev.get("id") or "")[:64],
                "label": str(dev.get("label") or "")[:80],
                "spki_pin": str(dev.get("spki_pin") or "")[:64],
                "online": bool(dev.get("online", False)),
                "font_variant_numeric": FONT_VARIANT_NUMERIC,
            }
        )
    return strip_dev_tuner(
        {
            "surface": "fleet_mesh_switcher",
            "platform": plat,
            "caliber_version": CALIBER_VERSION,
            "data_geometry": DATA_GEOMETRY,
            "tokens": tokens,
            "devices": safe_devices,
            "fitts_min_px": DESKTOP_FITTS_MIN_PX,
            "max_primary_ctas": MAX_PRIMARY_CTA_PER_SURFACE,
            "destructive_split_token": DESTRUCTIVE_SPLIT_TOKEN,
            "morph_duration_ms": resolve_motion_duration_ms("SharedElementMorph", reduced_motion=reduced_motion),
            "list_scroll_duration_ms": resolve_motion_duration_ms(
                "FrequencyZeroGate", high_frequency=True, reduced_motion=reduced_motion
            ),
            "ack_budget_ms": DOHERTY_ACK_BUDGET_MS,
            "settle_budget_ms": resolve_motion_duration_ms("SharedElementMorph", reduced_motion=reduced_motion),
            "font_variant_numeric": FONT_VARIANT_NUMERIC,
            "production_enabled": PRODUCTION_TUNER_ENABLED,
        },
        release_build=True,
    )


def build_guide_hud_surface_spec(
    theme_mode: str = "system",
    *,
    platform: str = "linux",
    os_theme: str | None = None,
    reduced_motion: bool = False,
) -> dict[str, Any]:
    plat = _normalize_platform(platform)
    tokens = resolve_desktop_tokens(theme_mode, os_theme=os_theme)
    hud_mod = _load_guide_hud()
    hud_palette = (
        hud_mod.resolve_hud_palette(theme_mode, os_theme=tokens["theme"])
        if hud_mod is not None
        else {
            "theme_mode": tokens["theme_mode"],
            "theme": tokens["theme"],
            "pill_bg": "#0F172A" if tokens["theme"] == "dark" else "#FFFFFF",
            "pill_fg": "#F59E0B" if tokens["theme"] == "dark" else "#181D27",
            "border_color": "#F59E0B",
            "stroke_color": "#C4162A",
            "secondary_stroke": "#526378",
        }
    )
    return strip_dev_tuner(
        {
            "surface": "guide_hud",
            "platform": plat,
            "caliber_version": CALIBER_VERSION,
            "data_geometry": DATA_GEOMETRY,
            "tokens": tokens,
            "hud_palette": hud_palette,
            "click_through": True,
            "focus_stolen": False,
            "fitts_min_px": DESKTOP_FITTS_MIN_PX,
            "max_primary_ctas": MAX_PRIMARY_CTA_PER_SURFACE,
            "ack_budget_ms": DOHERTY_ACK_BUDGET_MS,
            "settle_budget_ms": resolve_motion_duration_ms("StagedFocusScrim", reduced_motion=reduced_motion),
            "annotation_border": tokens["border"],
            "elevated_surface": tokens["bg_l2_elevated"],
            "production_enabled": PRODUCTION_TUNER_ENABLED,
        },
        release_build=True,
    )


def validate_desktop_surface(spec: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if spec.get("production_enabled") is not False:
        errs.append("production_enabled must be False in release desktop surfaces")
    for key in _STRIPPED_DEV_KEYS:
        if key in spec:
            errs.append(f"stripped dev-tuner key leaked: {key}")
    if spec.get("data_geometry") != DATA_GEOMETRY:
        errs.append(f"data_geometry must be {DATA_GEOMETRY!r}")
    if int(spec.get("fitts_min_px", 0)) < DESKTOP_FITTS_MIN_PX:
        errs.append(f"fitts_min_px below desktop floor {DESKTOP_FITTS_MIN_PX}")
    if int(spec.get("max_primary_ctas", 99)) > MAX_PRIMARY_CTA_PER_SURFACE:
        errs.append(f"max_primary_ctas exceeds {MAX_PRIMARY_CTA_PER_SURFACE}")
    if int(spec.get("ack_budget_ms", 999)) > DOHERTY_ACK_BUDGET_MS:
        errs.append(f"ack_budget_ms exceeds {DOHERTY_ACK_BUDGET_MS}")
    if int(spec.get("settle_budget_ms", 999)) > DOHERTY_SETTLE_BUDGET_MS:
        errs.append(f"settle_budget_ms exceeds {DOHERTY_SETTLE_BUDGET_MS}")
    return errs
