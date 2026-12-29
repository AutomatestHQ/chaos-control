#!/usr/bin/env python3
"""Standalone stdlib CI gate for Caliber Design System v2.1 motion, UX laws, and 12-component parity (#338)."""

from __future__ import annotations

import argparse
import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TARGET_FILES: tuple[str, ...] = (
    "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberMotionSpec.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberComponentKit.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java",
    "ios-companion-app/ChaosControlIOS/UI/Caliber/CaliberControlKit.swift",
    "desktop-agent/caliber_desktop_kit.py",
)

COMPONENTS: tuple[str, ...] = (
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

STATES: tuple[str, ...] = (
    "default",
    "hover",
    "focus_visible",
    "active",
    "disabled",
    "loading",
    "empty",
    "error",
)

MOTION_LAWS: tuple[str, ...] = (
    "ConfirmPulse",
    "SharedElementMorph",
    "OpticalIconSwap",
    "RubberBandBoundary",
    "MaskedDirectionalReveal",
    "StagedFocusScrim",
    "FrequencyZeroGate",
    "FittsHitTargetGuard",
    "HicksProgressiveDisclosure",
    "DohertyFlowBudget",
)

# Constructed dynamically so this validator never self-matches.
FORBIDDEN_HEXES: tuple[str, ...] = (
    "F2" + "F7FC",
    "FF" + "B547",
    "0B" + "1220",
    "00" + "5596",
    "00" + "5599",
    "06" + "080D",
    "10" + "141C",
    "16" + "1C28",
    "FF" + "3B4D",
    "2F" + "7DFF",
    "0E" + "A5E9",
    "14" + "B8A6",
    "11" + "1827",
)

DARK_CTA_HEX = "E1" + "1D48"
FORBIDDEN_PROD_STRINGS: tuple[str, ...] = (
    "dial" + "kit",
    "__caliber_" + "tuner__",
    "impeccable." + "style",
)

_HEX_TOKEN_RE = re.compile(
    r"(?:#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6})\b|0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f]){5,7})\b)"
)
_SCALE_ZERO_RE = re.compile(
    r"\b(?:scale|scaleEffect)\s*\(\s*0+(?:\.0+)?[fFdD]?\s*\)",
    re.I,
)
_BARE_100VH_RE = re.compile(r"\b100vh\b", re.I)
_LAYOUT_THRASH_RE = re.compile(
    r"(?:transition|animation)\s*:[^;\n]*\b(?:width|height|top|left|margin|padding)\b",
    re.I,
)
_UNGUARDED_HOVER_RE = re.compile(r":hover\b", re.I)
_EM_DASH = "\u2014"


def _hex_tail(raw: str) -> str:
    norm = raw.replace("_", "").upper()
    return norm[-6:]


def _load_desktop_kit(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("caliber_desktop_kit_ci", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _check_text_hygiene(rel: str, txt: str, errs: list[str]) -> None:
    if _EM_DASH in txt:
        errs.append(f"{rel}: contains forbidden U+2014 em-dash")

    low = txt.lower()
    for tok in FORBIDDEN_PROD_STRINGS:
        if tok in low:
            errs.append(f"{rel}: leaked forbidden production tuner/vendor token {tok!r}")

    forbidden_set = set(FORBIDDEN_HEXES)
    for m in _HEX_TOKEN_RE.finditer(txt):
        raw = m.group(1) or m.group(2)
        if raw and _hex_tail(raw) in forbidden_set:
            errs.append(f"{rel}: forbidden legacy hex #{_hex_tail(raw)}")

    if not rel.endswith((".java", ".py")) and re.search(rf"#{DARK_CTA_HEX}\b", txt, re.I):
        errs.append(f"{rel}: #{DARK_CTA_HEX} literal allowed only in .java/.py dark-mode CTA code")

    if _SCALE_ZERO_RE.search(txt):
        errs.append(f"{rel}: contains forbidden scale(0) pop animation")
    if _BARE_100VH_RE.search(txt):
        errs.append(f"{rel}: contains bare 100vh mobile container (use 100svh)")
    if _LAYOUT_THRASH_RE.search(txt):
        errs.append(f"{rel}: contains layout-thrashing transition/animation")
    if _UNGUARDED_HOVER_RE.search(txt) and "@media (hover: hover)" not in txt:
        errs.append(f"{rel}: contains unguarded :hover rule outside @media (hover: hover)")


def _check_java_compile(repo_root: Path, errs: list[str]) -> None:
    javac = shutil.which("javac")
    if not javac:
        errs.append("javac not found on PATH for Caliber v2.1 Java compile check")
        return
    sources = [
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberMotionSpec.java",
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberComponentKit.java",
    ]
    missing = [str(p.relative_to(repo_root)) for p in sources if not p.is_file()]
    if missing:
        errs.append(f"Missing Java sources for compile check: {missing}")
        return
    with tempfile.TemporaryDirectory(prefix="cc-caliber21-javac-") as td:
        cmd = [
            javac,
            "--release",
            "17",
            "-encoding",
            "UTF-8",
            "-Xlint:all",
            "-Werror",
            "-d",
            td,
            *(str(p) for p in sources),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            errs.append(f"Caliber v2.1 Java compile failed:\n{detail}")


def _check_desktop_runtime(kit_path: Path, errs: list[str]) -> None:
    try:
        mod = _load_desktop_kit(kit_path)
        if getattr(mod, "PRODUCTION_TUNER_ENABLED", True) is not False:
            errs.append("caliber_desktop_kit.py: PRODUCTION_TUNER_ENABLED must be False")
        for theme in ("light", "dark"):
            specs = mod.build_all_desktop_component_specs(theme=theme)
            if len(specs) != 12 * 8:
                errs.append(f"caliber_desktop_kit.py: expected 96 {theme} specs, got {len(specs)}")
                continue
            for s in specs:
                if s.scale <= 0.0:
                    errs.append(f"caliber_desktop_kit.py: {s.component_id}.{s.state} scale <= 0")
                if s.outer_radius_px != s.inner_radius_px + s.padding_px:
                    errs.append(f"caliber_desktop_kit.py: {s.component_id} violates concentric radius law")
                if s.min_hit_target_px < 36:
                    errs.append(f"caliber_desktop_kit.py: {s.component_id} hit target < 36px")
                if s.max_primary_ctas > 1:
                    errs.append(f"caliber_desktop_kit.py: {s.component_id} max_primary_ctas > 1")
                if s.production_enabled is not False:
                    errs.append(f"caliber_desktop_kit.py: {s.component_id} production_enabled != False")
                if s.state not in ("disabled", "loading"):
                    ratio = mod.contrast_ratio(s.fg, s.bg)
                    if ratio < 4.5:
                        errs.append(
                            f"caliber_desktop_kit.py: WCAG AA text fail {theme} {s.component_id}.{s.state}: "
                            f"{s.fg} on {s.bg} = {ratio:.2f}:1"
                        )
            toks = mod.resolve_desktop_tokens(theme)
            border_ratio = mod.contrast_ratio(toks["border"], toks["bg_l0_page"])
            if border_ratio < 3.0:
                errs.append(f"caliber_desktop_kit.py: border contrast < 3.0 in {theme}: {border_ratio:.2f}:1")
        for surface in (
            mod.build_tray_surface_spec("dark", platform="linux", os_theme="dark"),
            mod.build_fleet_mesh_switcher_spec([], "light", platform="macos", os_theme="light"),
            mod.build_guide_hud_surface_spec("dark", platform="windows", os_theme="dark"),
        ):
            for s_err in mod.validate_desktop_surface(surface):
                errs.append(f"caliber_desktop_kit.py: {s_err}")
    except Exception as exc:
        errs.append(f"desktop-agent/caliber_desktop_kit.py runtime check failed: {exc}")


def check_repo(repo_root: Path, *, run_javac: bool = True) -> list[str]:
    errs: list[str] = []
    texts: dict[str, str] = {}
    for rel in TARGET_FILES:
        p = repo_root / rel
        if not p.is_file():
            errs.append(f"Missing required Caliber v2.1 file: {rel}")
            continue
        txt = p.read_text(encoding="utf-8")
        texts[rel] = txt
        _check_text_hygiene(rel, txt, errs)

    motion_rel = TARGET_FILES[0]
    kit_rel = TARGET_FILES[1]
    tp_rel = TARGET_FILES[2]
    swift_rel = TARGET_FILES[3]
    desk_rel = TARGET_FILES[4]

    if motion_rel in texts:
        m_txt = texts[motion_rel]
        for law in MOTION_LAWS:
            if law not in m_txt:
                errs.append(f"{motion_rel}: missing motion/UX law {law}")
        for req in ("0.55d", "ANDROID_FITTS_MIN_DP = 48", "DOHERTY_ACK_BUDGET_MS = 100", "DOHERTY_SETTLE_BUDGET_MS = 380", "MAX_PRIMARY_CTA_PER_SURFACE = 1", "margin-inline-end: auto", "PRODUCTION_TUNER_ENABLED = false"):
            if req not in m_txt:
                errs.append(f"{motion_rel}: missing required constant {req!r}")

    if kit_rel in texts:
        k_txt = texts[kit_rel]
        for comp in COMPONENTS:
            if f'"{comp}"' not in k_txt:
                errs.append(f"{kit_rel}: missing component {comp}")
        for state in STATES:
            if f'"{state}"' not in k_txt:
                errs.append(f"{kit_rel}: missing state {state}")
        for req in ("0xFFFFFFFF", "0xFFF8FAFC", "0xFFF1F5F9", "0xFF0F172A", "0xFF162033", "0xFF1E293B", "0xFF64748B", "0xFFC4162A", f"0xFF{DARK_CTA_HEX}", "PRODUCTION_TUNER_ENABLED = false"):
            if req not in k_txt:
                errs.append(f"{kit_rel}: missing required Caliber v2.1 token {req}")

    if tp_rel in texts:
        tp_txt = texts[tp_rel]
        for req in ("0xFF1E293B", "0xFFF1F5F9", "CALIBER_SPEC_VERSION", "ANDROID_FITTS_MIN_DP"):
            if req not in tp_txt:
                errs.append(f"{tp_rel}: missing Caliber v2.1 helper {req}")

    if swift_rel in texts:
        s_txt = texts[swift_rel]
        for law in MOTION_LAWS:
            if f'"{law}"' not in s_txt:
                errs.append(f"{swift_rel}: missing motion/UX law {law}")
        for comp in COMPONENTS:
            if f'"{comp}"' not in s_txt:
                errs.append(f"{swift_rel}: missing component {comp}")
        for state in STATES:
            if f'"{state}"' not in s_txt:
                errs.append(f"{swift_rel}: missing state {state}")
        for req in ("0x1E293B", "0xF1F5F9", "0x64748B", "0xC4162A", f"0x{DARK_CTA_HEX}", "iosFittsMinPt: Double = 44.0", ".spring(duration:", "UIAccessibility.isReduceMotionEnabled", "accessibilityReduceMotion", "kSlashedZeroOnSelector", "dynamicTypeMaxScale: Double = 2.0", "minCompactWidthPt: Double = 320.0", "productionTunerEnabled: Bool = false"):
            if req not in s_txt:
                errs.append(f"{swift_rel}: missing required Swift parity marker {req!r}")

    if desk_rel in texts:
        d_txt = texts[desk_rel]
        for law in MOTION_LAWS:
            if f'"{law}"' not in d_txt:
                errs.append(f"{desk_rel}: missing motion/UX law {law}")
        for comp in COMPONENTS:
            if f'"{comp}"' not in d_txt:
                errs.append(f"{desk_rel}: missing component {comp}")
        for state in STATES:
            if f'"{state}"' not in d_txt:
                errs.append(f"{desk_rel}: missing state {state}")
        for req in ('"#1E293B"', '"#F1F5F9"', '"#64748B"', '"#C4162A"', f'"#{DARK_CTA_HEX}"', "DESKTOP_FITTS_MIN_PX = 36", "tabular-nums slashed-zero", "PRODUCTION_TUNER_ENABLED = False"):
            if req not in d_txt:
                errs.append(f"{desk_rel}: missing required desktop token/marker {req!r}")
        _check_desktop_runtime(repo_root / desk_rel, errs)

    if run_javac and motion_rel in texts and kit_rel in texts:
        _check_java_compile(repo_root, errs)

    return errs


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Caliber Design System v2.1 motion and UX laws.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--skip-javac", action="store_true")
    args = parser.parse_args()
    errs = check_repo(args.repo_root.resolve(), run_javac=not args.skip_javac)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("OK: Caliber Design System v2.1 motion, UX laws & 12-component gate passed (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
