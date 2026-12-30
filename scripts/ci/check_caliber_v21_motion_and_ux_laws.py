#!/usr/bin/env python3
"""Standalone stdlib CI gate for Caliber Design System v2.1 motion, UX laws, and 12-component parity (#338)."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import math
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
    "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java",
    "desktop-agent/desktop_companion_ui.py",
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

def _load_theme_forbidden_hexes() -> tuple[str, ...]:
    theme_gate = Path(__file__).resolve().with_name("check_caliber_ui_theme.py")
    spec = importlib.util.spec_from_file_location("_caliber_ui_theme_hexes", theme_gate)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {theme_gate}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    hexes = tuple(str(h).upper() for h in mod.FORBIDDEN_HEXES)
    if len(hexes) < 36:
        raise RuntimeError(f"Expected >= 36 legacy hexes from {theme_gate}, got {len(hexes)}")
    return hexes


FORBIDDEN_HEXES: tuple[str, ...] = _load_theme_forbidden_hexes()

DARK_CTA_HEX = "E1" + "1D48"
FORBIDDEN_PROD_STRINGS: tuple[str, ...] = (
    "dial" + "kit",
    "__caliber_" + "tuner__",
    "impeccable." + "style",
)

_HEX_TOKEN_RE = re.compile(
    r"(?:#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{3})\b|0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f]){5,7})\b)"
)
_COLOR_RGB_RE = re.compile(
    r"(?:Color\.(?:argb\(\s*(?:0[xX][0-9A-Fa-f]+|\d+)\s*,\s*|rgb\(\s*)|(?<![A-Za-z0-9_])(?:rgba?)\(\s*)"
    r"(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)(?:\s*,\s*[^)]+)?\s*\)",
    re.S,
)
_ZERO_NUM = r"0+(?:\.0+)?[fFdD]?(?![0-9.])"
_SCALE_CALL_RE = re.compile(r"\bscale(?:[XYZ]|3d|Effect)?\s*\(([^()]*)\)", re.I)
_SCALE_ZERO_ARG_RE = re.compile(rf"(?:^|,)\s*(?:[xyz]\s*:\s*)?{_ZERO_NUM}\s*(?:,|$)", re.I)
_START_SCALE_ZERO_RE = re.compile(rf"\bstart_?[sS]cale\s*[:=]\s*{_ZERO_NUM}")
_BARE_100VH_RE = re.compile(r"\b100vh\b", re.I)
_LAYOUT_PROP = (
    r"(?:width|height|top|left|bottom|right"
    r"|margin(?:-(?:top|right|bottom|left|inline|block|inline-start|inline-end|block-start|block-end))?"
    r"|padding(?:-(?:top|right|bottom|left|inline|block|inline-start|inline-end|block-start|block-end))?"
    r"|flex(?:-(?:basis|grow|shrink))?"
    r"|border(?:-(?:top|right|bottom|left))?-width)"
)
_LAYOUT_THRASH_RE = re.compile(
    rf"(?:transition(?:-property)?|animation)\s*:[^;}}]*\b{_LAYOUT_PROP}\b",
    re.I | re.S,
)
_ANDROID_ANIM_LAYOUT_RE = re.compile(
    r"(?:ObjectAnimator|PropertyValuesHolder)\.of(?:Float|Int|Argb)\s*\([^;]*?[\"']"
    r"(?:width|height|top|left|bottom|right|(?:left|right|top|bottom|start|end)?[mM]argin\w*"
    r"|padding\w*|layout_width|layout_height|minWidth|minHeight|maxWidth|maxHeight|flex\w*|borderWidth)[\"']"
    r"|android:propertyName\s*=\s*[\"']"
    r"(?:width|height|top|left|bottom|right|margin\w*|padding\w*|layout_width|layout_height|flex\w*|borderWidth)[\"']",
    re.S,
)
_HOVER_SEL_RE = re.compile(r"(?<!:):hover(?![A-Za-z0-9_-])", re.I)
_MEDIA_HOVER_RE = re.compile(r"@media\b[^{]*\(\s*hover\s*:\s*hover\s*\)", re.I)
_NOT_MEDIA_HOVER_RE = re.compile(r"\bnot\s+[^,]*\(\s*hover\s*:\s*hover\s*\)", re.I)
_EM_DASH = "\u2014"


def _strip_comments(rel: str, txt: str) -> str:
    """Strip line/block comments while preserving string literals and newlines."""
    is_py = rel.endswith(".py")
    is_swift = rel.endswith(".swift")
    n = len(txt)
    out: list[str] = []
    i = 0
    while i < n:
        ch = txt[i]
        nxt = txt[i + 1] if i + 1 < n else ""
        if is_py and ch == "#":
            while i < n and txt[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if not is_py and ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and txt[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if not is_py and ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                c = txt[i]
                c2 = txt[i + 1] if i + 1 < n else ""
                if is_swift and c == "/" and c2 == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue
        if ch in ('"', "'"):
            triple = txt[i : i + 3]
            if triple in ('"""', "'''") and (is_py or ch == '"'):
                out.append(triple)
                i += 3
                while i < n:
                    if txt[i] == "\\" and i + 1 < n:
                        out.append(txt[i : i + 2])
                        i += 2
                        continue
                    if txt[i : i + 3] == triple:
                        out.append(triple)
                        i += 3
                        break
                    out.append(txt[i])
                    i += 1
                continue
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                if txt[i] == "\\" and i + 1 < n:
                    out.append(txt[i : i + 2])
                    i += 2
                    continue
                out.append(txt[i])
                if txt[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _hex_candidates(raw: str) -> tuple[str, ...]:
    norm = raw.replace("_", "").upper()
    if len(norm) == 3:
        return ("".join(ch * 2 for ch in norm),)
    if len(norm) == 4:
        rgba = "".join(ch * 2 for ch in norm[:3])
        argb = "".join(ch * 2 for ch in norm[1:])
        return (rgba, argb) if argb != rgba else (rgba,)
    if len(norm) == 8:
        return (norm[2:],)
    return (norm,)


def _parse_int_chan(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)


def _has_scale_zero(txt: str) -> bool:
    if _START_SCALE_ZERO_RE.search(txt):
        return True
    for m in _SCALE_CALL_RE.finditer(txt):
        if _SCALE_ZERO_ARG_RE.search(m.group(1)):
            return True
    return False


def _has_unguarded_hover(txt: str) -> bool:
    hover_stack: list[bool] = [False]
    seg_start = 0
    i = 0
    n = len(txt)
    while i < n:
        ch = txt[i]
        if ch == "{":
            header = txt[seg_start:i]
            if _HOVER_SEL_RE.search(header) and not hover_stack[-1]:
                return True
            is_hover_media = bool(
                _MEDIA_HOVER_RE.search(header) and not _NOT_MEDIA_HOVER_RE.search(header)
            )
            hover_stack.append(True if is_hover_media else hover_stack[-1])
            seg_start = i + 1
        elif ch == "}":
            tail = txt[seg_start:i]
            if _HOVER_SEL_RE.search(tail) and not hover_stack[-1]:
                return True
            if len(hover_stack) > 1:
                hover_stack.pop()
            seg_start = i + 1
        elif ch == ";":
            seg = txt[seg_start:i]
            if _HOVER_SEL_RE.search(seg) and not hover_stack[-1]:
                return True
            seg_start = i + 1
        i += 1
    tail = txt[seg_start:]
    return bool(_HOVER_SEL_RE.search(tail) and not hover_stack[-1])


def _load_desktop_kit(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("caliber_desktop_kit_ci", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _check_stdlib_only_imports(py_path: Path, errs: list[str]) -> None:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib:
                    errs.append(f"{py_path.name}: non-stdlib import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            top = node.module.split(".", 1)[0]
            if top not in stdlib:
                errs.append(f"{py_path.name}: non-stdlib import from {node.module!r}")


def _check_text_hygiene(rel: str, raw_txt: str, stripped_txt: str, errs: list[str]) -> None:
    if _EM_DASH in raw_txt:
        errs.append(f"{rel}: contains forbidden U+2014 em-dash")

    low = stripped_txt.lower()
    for tok in FORBIDDEN_PROD_STRINGS:
        if tok in low:
            errs.append(f"{rel}: leaked forbidden production tuner/vendor token {tok!r}")

    forbidden_set = set(FORBIDDEN_HEXES)
    for m in _HEX_TOKEN_RE.finditer(stripped_txt):
        raw = m.group(1) or m.group(2)
        if not raw:
            continue
        for hx in _hex_candidates(raw):
            if hx in forbidden_set:
                errs.append(f"{rel}: forbidden legacy hex #{hx}")
                break

    for m in _COLOR_RGB_RE.finditer(stripped_txt):
        r, g, b = (_parse_int_chan(m.group(i)) for i in (1, 2, 3))
        if all(0 <= c <= 255 for c in (r, g, b)):
            hx = f"{r:02X}{g:02X}{b:02X}"
            if hx in forbidden_set:
                errs.append(f"{rel}: forbidden legacy rgb/argb #{hx}")

    if not rel.endswith((".java", ".py")) and re.search(rf"#{DARK_CTA_HEX}\b", stripped_txt, re.I):
        errs.append(f"{rel}: #{DARK_CTA_HEX} literal allowed only in .java/.py dark-mode CTA code")

    if _has_scale_zero(stripped_txt):
        errs.append(f"{rel}: contains forbidden scale(0) pop animation")
    if _BARE_100VH_RE.search(stripped_txt):
        errs.append(f"{rel}: contains bare 100vh mobile container (use 100svh)")
    if _LAYOUT_THRASH_RE.search(stripped_txt) or _ANDROID_ANIM_LAYOUT_RE.search(stripped_txt):
        errs.append(f"{rel}: contains layout-thrashing transition/animation")
    if _has_unguarded_hover(stripped_txt):
        errs.append(f"{rel}: contains unguarded :hover rule outside @media (hover: hover)")


def _check_java_compile(repo_root: Path, errs: list[str]) -> None:
    javac = shutil.which("javac")
    if not javac:
        errs.append("javac not found on PATH for Caliber v2.1 Java compile check")
        return
    sources = [
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberMotionSpec.java",
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ui/caliber/CaliberComponentKit.java",
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java",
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
        _check_stdlib_only_imports(kit_path, errs)
        mod = _load_desktop_kit(kit_path)
        if getattr(mod, "PRODUCTION_TUNER_ENABLED", True) is not False:
            errs.append("caliber_desktop_kit.py: PRODUCTION_TUNER_ENABLED must be False")

        mod.DevTunerConfig(production_enabled=False).assert_release_safe()
        try:
            mod.DevTunerConfig(production_enabled=True).assert_release_safe()
        except ValueError:
            pass
        else:
            errs.append("caliber_desktop_kit.py: DevTunerConfig(True).assert_release_safe() did not raise")

        for law in mod.MOTION_LAWS:
            if mod.resolve_motion_duration_ms(law["name"], high_frequency=True) != 0:
                errs.append(f"caliber_desktop_kit.py: high_frequency=True did not collapse {law['name']} to 0ms")
            if mod.resolve_motion_duration_ms(law["name"], reduced_motion=True) != 0:
                errs.append(f"caliber_desktop_kit.py: reduced_motion=True did not collapse {law['name']} to 0ms")

        rb_expected = (0.55 * 100.0 * 400.0) / (100.0 + 0.55 * 400.0)
        if not math.isclose(mod.rubber_band_boundary(100.0, 400.0), rb_expected, rel_tol=1e-9):
            errs.append("caliber_desktop_kit.py: rubber_band_boundary(100, 400) mismatch")
        if not math.isclose(mod.rubber_band_boundary(-100.0, 400.0), -rb_expected, rel_tol=1e-9):
            errs.append("caliber_desktop_kit.py: rubber_band_boundary(-100, 400) mismatch")
        for disp, dim in (
            (1e200, 400.0),
            (-1e200, 400.0),
            (100.0, 1e200),
            (sys.float_info.max, sys.float_info.max),
            (float("nan"), 400.0),
            (float("inf"), 400.0),
        ):
            val = mod.rubber_band_boundary(disp, dim)
            if not math.isfinite(val):
                errs.append(f"caliber_desktop_kit.py: rubber_band_boundary({disp}, {dim}) non-finite: {val}")
        if not math.isclose(mod.rubber_band_boundary(1e200, 400.0), 0.55 * 400.0, rel_tol=1e-9):
            errs.append("caliber_desktop_kit.py: rubber_band_boundary(1e200, 400) limit mismatch")

        nested_payload = {
            "caliber_version": mod.CALIBER_VERSION,
            "data_geometry": mod.DATA_GEOMETRY,
            "production_enabled": True,
            "nested": {
                "dev_tuner": {"x": 1},
                "items": [{"tuner_panel": True, "production_enabled": True}],
            },
        }
        stripped = mod.strip_dev_tuner(nested_payload, release_build=True)
        if "dev_tuner" in stripped["nested"] or "tuner_panel" in stripped["nested"]["items"][0]:
            errs.append("caliber_desktop_kit.py: strip_dev_tuner leaked nested dev-tuner key")
        if stripped["production_enabled"] is not False or stripped["nested"]["items"][0]["production_enabled"] is not False:
            errs.append("caliber_desktop_kit.py: strip_dev_tuner failed to clear production_enabled")

        for theme in ("light", "dark"):
            specs = mod.build_all_desktop_component_specs(theme=theme)
            if len(specs) != 12 * 8:
                errs.append(f"caliber_desktop_kit.py: expected 96 {theme} specs, got {len(specs)}")
                continue
            reduced_specs = mod.build_all_desktop_component_specs(theme=theme, reduced_motion=True)
            if any(s.duration_ms != 0 for s in reduced_specs):
                errs.append(f"caliber_desktop_kit.py: reduced_motion=True left non-zero duration in {theme}")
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
            for surf_key in ("bg_l0_page", "bg_l1_card", "bg_l2_elevated"):
                border_ratio = mod.contrast_ratio(toks["border"], toks[surf_key])
                if border_ratio < 3.0:
                    errs.append(
                        f"caliber_desktop_kit.py: border contrast < 3.0 in {theme} on {surf_key}: {border_ratio:.2f}:1"
                    )
                focus_ratio = mod.contrast_ratio(toks["focus_ring"], toks[surf_key])
                if focus_ratio < 7.0:
                    errs.append(
                        f"caliber_desktop_kit.py: focus_ring contrast < 7.0 in {theme} on {surf_key}: {focus_ratio:.2f}:1"
                    )
        for surface in (
            mod.build_tray_surface_spec("dark", platform="linux", os_theme="dark"),
            mod.build_fleet_mesh_switcher_spec([], "light", platform="macos", os_theme="light"),
            mod.build_guide_hud_surface_spec("dark", platform="windows", os_theme="dark"),
        ):
            for s_err in mod.validate_desktop_surface(surface):
                errs.append(f"caliber_desktop_kit.py: {s_err}")
        for reduced_surface in (
            mod.build_tray_surface_spec("dark", platform="linux", os_theme="dark", reduced_motion=True),
            mod.build_fleet_mesh_switcher_spec([], "light", platform="macos", os_theme="light", reduced_motion=True),
            mod.build_guide_hud_surface_spec("dark", platform="windows", os_theme="dark", reduced_motion=True),
        ):
            if reduced_surface.get("settle_budget_ms") != 0:
                errs.append(f"caliber_desktop_kit.py: reduced_motion surface {reduced_surface.get('surface')} settle != 0")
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
        raw_txt = p.read_text(encoding="utf-8")
        stripped_txt = _strip_comments(rel, raw_txt)
        texts[rel] = stripped_txt
        _check_text_hygiene(rel, raw_txt, stripped_txt, errs)

    motion_rel = TARGET_FILES[0]
    kit_rel = TARGET_FILES[1]
    tp_rel = TARGET_FILES[2]
    swift_rel = TARGET_FILES[3]
    desk_rel = TARGET_FILES[4]
    main_rel = TARGET_FILES[5]
    mirror_rel = TARGET_FILES[6]
    desk_ui_rel = TARGET_FILES[7]

    if motion_rel in texts:
        m_txt = texts[motion_rel]
        for law in MOTION_LAWS:
            if law not in m_txt:
                errs.append(f"{motion_rel}: missing motion/UX law {law}")
        for req in (
            "0.55d",
            "ANDROID_FITTS_MIN_DP = 48",
            "IOS_FITTS_MIN_PT = 48",
            "DOHERTY_ACK_BUDGET_MS = 100",
            "DOHERTY_SETTLE_BUDGET_MS = 380",
            "MAX_PRIMARY_CTA_PER_SURFACE = 1",
            "margin-inline-end: auto",
            "PRODUCTION_TUNER_ENABLED = false",
            "startScale >= MIN_ENTER_SCALE",
        ):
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
        for req in (
            'appDisplayName: String = "Chaos Control"',
            "0x1E293B",
            "0xF1F5F9",
            "0x64748B",
            "0xC4162A",
            f"0x{DARK_CTA_HEX}",
            "iosFittsMinPt: Double = 48.0",
            ".spring(duration:",
            "#available(iOS 17.0, macOS 14.0, *)",
            "@MainActor",
            "UIAccessibility.isReduceMotionEnabled",
            "accessibilityReduceMotion",
            "UIFontMetrics(forTextStyle: .body).scaledFont(for:",
            "kSlashedZeroOnSelector",
            "dynamicTypeMaxScale: Double = 2.0",
            "minCompactWidthPt: Double = 320.0",
            ".frame(maxWidth: .infinity",
            ".strokeBorder(",
            ".padding(-3)",
            ".accessibilityAddTraits(",
            "public init(law:",
            "productionTunerEnabled: Bool = false",
        ):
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

    # Live wiring checks: zero dead Caliber kit files in Android activities.
    for live_rel in (main_rel, mirror_rel):
        if live_rel in texts:
            l_txt = texts[live_rel]
            for req in ("CaliberComponentKit.spec(", "CaliberComponentKit.tokens(", "CaliberMotionSpec."):
                if req not in l_txt:
                    errs.append(f"{live_rel}: missing live Caliber invocation {req!r}")

    # Desktop companion UI live wiring and Caliber v2.1 CSS/text hygiene checks.
    if desk_ui_rel in texts:
        du_txt = texts[desk_ui_rel]
        for req in (
            "import caliber_desktop_kit as caliber_kit",
            "caliber_kit.build_desktop_component_spec(",
            "caliber_kit.validate_desktop_surface(",
            "caliber_kit.resolve_motion_duration_ms(",
            "caliber_kit.assert_sc1411_border_contrast(",
            "100svh",
            "prefers-reduced-motion: reduce",
            "FONT_VARIANT_NUMERIC",
            "Advanced ▸",
            "btn-close-overlay",
        ):
            if req not in du_txt:
                errs.append(f"{desk_ui_rel}: missing required Caliber v2.1 marker {req!r}")
        for forbidden_term in ("Open Chaos Terminal", "Open ChaosTerminal", "chaosterm://"):
            if forbidden_term in du_txt:
                errs.append(f"{desk_ui_rel}: forbidden ChaosTerminal launcher marker {forbidden_term!r}")

    if run_javac and motion_rel in texts and kit_rel in texts and tp_rel in texts:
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
