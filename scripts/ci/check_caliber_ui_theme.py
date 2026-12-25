#!/usr/bin/env python3
"""Standalone stdlib CI validator for Caliber Design System v2.0 theme compliance."""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Full Caliber Design System v2.0 forbidden hex blocklist (0% #005596 Sapphire in Chaos*).
FORBIDDEN_HEXES = (
    "005596", "06080D", "10141C", "161C28", "F2F7FF", "FF3B4D", "2F7DFF", "61D4FF",
    "1B5FD6", "0A6FBF", "0060A8", "006EC0", "0162AB", "00E5FF", "474747", "484848",
    "083344", "06B6D4", "0B1220", "07111F", "102A31", "00263F", "AF0505", "FFB547",
    "FFC46B", "7FD8C4", "4CC2FF", "8CC8FF", "7CC4FA", "F5FDFF", "DFF5F4", "0EA5E9",
    "14B8A6", "111827",
)
_HEX_TOKEN_RE = re.compile(r"(?:#|0x[0-9A-Fa-f]{2})([0-9A-Fa-f]{6})\b")


def _rel_lum(hex_str: str) -> float:
    h = hex_str.lstrip("#")[-6:]
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def check_repo(repo_root: Path) -> list[str]:
    errs: list[str] = []
    java_dir = repo_root / "android-app/src/main/java/org/automatest/chaoscontrol"
    java_files = sorted(java_dir.glob("*.java")) if java_dir.is_dir() else []
    targets = [
        *java_files,
        repo_root / "android-app/src/main/res/values/styles.xml",
        repo_root / "android-app/src/main/res/values-night/styles.xml",
        repo_root / "desktop-agent/guide_hud.py",
        repo_root / "docs/brand/bridge-architecture.svg",
        repo_root / "docs/brand/lockup-dark.svg",
    ]
    forbidden_set = set(FORBIDDEN_HEXES)
    for p in targets:
        if not p.is_file():
            errs.append(f"Missing required UI file: {p.relative_to(repo_root)}")
            continue
        txt = p.read_text(encoding="utf-8")
        for m in _HEX_TOKEN_RE.finditer(txt):
            hx = m.group(1).upper()
            if hx in forbidden_set:
                errs.append(f"{p.relative_to(repo_root)}: forbidden hex #{hx}")

    tp_path = java_dir / "ThemePalette.java"
    if tp_path.is_file():
        tp_txt = tp_path.read_text(encoding="utf-8")
        if "import android." in tp_txt:
            errs.append("ThemePalette.java must remain pure-JDK (zero android.* imports)")
        for req in ("0xFFF2F7FC", "0xFF181D27", "0xFF0F172A", "0xFF64748B"):
            if req not in tp_txt:
                errs.append(f"ThemePalette.java missing Caliber v2.0 token {req}")
        if "0xFF0A2239" in tp_txt.upper():
            errs.append("ThemePalette.java must use Obsidian #1E293B instead of #0A2239 for dark ctBtnBg")

    gm_path = java_dir / "ChaosGuideOverlayManager.java"
    if gm_path.is_file():
        gm_txt = gm_path.read_text(encoding="utf-8")
        for req in ("public void refreshTheme()", "labelFillPaint", "labelStrokePaint", "hudPillBg", "hudPillFg"):
            if req not in gm_txt:
                errs.append(f"ChaosGuideOverlayManager.java missing {req!r}")
        if "0xDD0F172A" in gm_txt.upper():
            errs.append("ChaosGuideOverlayManager.java still hardcodes 0xDD0F172A Stop Guide pill")

    gh_path = repo_root / "desktop-agent/guide_hud.py"
    if gh_path.is_file():
        gh_txt = gh_path.read_text(encoding="utf-8")
        if 'HUD_PILL_FG_LIGHT = "#181D27"' not in gh_txt:
            errs.append("guide_hud.py must set HUD_PILL_FG_LIGHT = '#181D27'")

    # DayNight XML checks
    for rel, exp_tp, exp_ts in (
        ("android-app/src/main/res/values/styles.xml", "#181D27", "#475569"),
        ("android-app/src/main/res/values-night/styles.xml", "#F2F5F8", "#94A3B8"),
    ):
        sp = repo_root / rel
        if sp.is_file():
            root = ET.parse(sp).getroot()
            st = root.find("./style[@name='ChaosControlTheme']")
            items = {el.attrib["name"]: (el.text or "").strip() for el in (st.findall("item") if st is not None else [])}
            if items.get("android:textColorPrimary") != exp_tp:
                errs.append(f"{rel}: android:textColorPrimary != {exp_tp}")
            if items.get("android:textColorSecondary") != exp_ts:
                errs.append(f"{rel}: android:textColorSecondary != {exp_ts}")

    # Dark SVG checks: bridge-architecture.svg must use Obsidian slabs (not #00335C), lockup-dark.svg uses #0F172A canvas
    arch_svg = repo_root / "docs/brand/bridge-architecture.svg"
    if arch_svg.is_file():
        arch_txt = arch_svg.read_text(encoding="utf-8")
        for cls in (".card", ".card-core", ".badge-navy"):
            m = re.search(rf"{re.escape(cls)}\s*\{{[^}}]*fill:\s*(#[0-9A-Fa-f]{{6}})", arch_txt)
            if not m or m.group(1).upper() == "#00335C":
                errs.append(f"docs/brand/bridge-architecture.svg: {cls} must use Obsidian elevation fill, not #00335C")
    lockup_svg = repo_root / "docs/brand/lockup-dark.svg"
    if lockup_svg.is_file():
        if 'fill="#0F172A"' not in lockup_svg.read_text(encoding="utf-8"):
            errs.append("docs/brand/lockup-dark.svg must use #0F172A Stealth Obsidian dark canvas")

    # WCAG 2.2 AA text & SC 1.4.11 non-text contrast spot-checks for canonical Caliber v2.0 tokens
    pairs = [
        ("Dark primary", "#FFFFFF", "#0F172A", 4.5),
        ("Dark console", "#F2F5F8", "#0F172A", 4.5),
        ("Dark secondary", "#94A3B8", "#0F172A", 4.5),
        ("Dark border/canvas", "#64748B", "#0F172A", 3.0),
        ("Dark border/card", "#64748B", "#162033", 3.0),
        ("Dark border/elevated", "#64748B", "#1E293B", 3.0),
        ("Light border/canvas", "#526378", "#FFFFFF", 3.0),
        ("Light interactive border/wash", "#64748B", "#F2F7FC", 3.0),
        ("Light primary/canvas", "#181D27", "#FFFFFF", 4.5),
        ("Light primary/wash", "#181D27", "#F2F7FC", 4.5),
        ("Light secondary/wash", "#475569", "#F2F7FC", 4.5),
        ("Light secondaryBtn", "#00335C", "#FFFFFF", 4.5),
        ("Garnet CTA", "#FFFFFF", "#C4162A", 4.5),
    ]
    for label, fg, bg, min_ratio in pairs:
        ratio = _contrast(fg, bg)
        if ratio < min_ratio:
            errs.append(f"WCAG contrast fail for {label}: {fg} on {bg} = {ratio:.2f}:1 < {min_ratio}:1")

    ma_path = java_dir / "MainActivity.java"
    if ma_path.is_file():
        ma_txt = ma_path.read_text(encoding="utf-8")
        if re.search(r"consoleView\.setTextColor\(0xFFE2E8F0\)", ma_txt):
            errs.append("MainActivity.java still hardcodes consoleView.setTextColor(0xFFE2E8F0)")
        if "0xFF0A2239" in ma_txt.upper() or "0xFF334155" in ma_txt.upper():
            errs.append("MainActivity.java retains legacy hardcoded button colors")
        if "ChaosGuideOverlayManager.get(this).refreshTheme()" not in ma_txt:
            errs.append("MainActivity.java missing ChaosGuideOverlayManager.get(this).refreshTheme()")

    return errs


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    errs = check_repo(repo_root)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("OK: Caliber Design System v2.0 UI theme gate passed (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
