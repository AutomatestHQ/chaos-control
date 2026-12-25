#!/usr/bin/env python3
"""Standalone stdlib CI validator for Caliber Design System v2.0 theme compliance."""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Full Caliber Design System v2.0 forbidden hex blocklist (0% #005596 Sapphire in Chaos*).
FORBIDDEN_HEXES = (
    "005596", "005599", "06080D", "10141C", "161C28", "F2F7FF", "FF3B4D", "2F7DFF",
    "61D4FF", "1B5FD6", "0A6FBF", "0060A8", "006EC0", "0162AB", "00E5FF", "474747",
    "484848", "083344", "06B6D4", "0B1220", "07111F", "102A31", "00263F", "AF0505",
    "FFB547", "FFC46B", "7FD8C4", "4CC2FF", "8CC8FF", "7CC4FA", "F5FDFF", "DFF5F4",
    "0EA5E9", "14B8A6", "111827",
)
_HEX_TOKEN_RE = re.compile(
    r"(?:#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{3})\b|0[xX](?:[0-9A-Fa-f]{2})?([0-9A-Fa-f]{6})\b)"
)
_COLOR_RGB_RE = re.compile(
    r"(?:Color\.(?:argb\(\s*(?:0[xX][0-9A-Fa-f]+|\d+)\s*,\s*|rgb\(\s*)|(?<![A-Za-z0-9_])rgb\(\s*)"
    r"(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*\)"
)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)


def _expand_hex(raw: str) -> str:
    h = raw.upper()
    if len(h) == 3:
        return "".join(ch * 2 for ch in h)
    if len(h) == 4:
        return "".join(ch * 2 for ch in h[:3])
    if len(h) == 8:
        return h[2:]
    return h


def _parse_int_chan(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)


def _composite_hex(fg_argb: str, bg_hex: str) -> str:
    h = fg_argb.lstrip("#").upper()
    if len(h) == 8:
        a = int(h[0:2], 16) / 255.0
        fg = [int(h[i : i + 2], 16) for i in (2, 4, 6)]
    else:
        a = 1.0
        fg = [int(h[i : i + 2], 16) for i in (0, 2, 4)]
    bh = bg_hex.lstrip("#")[-6:]
    bg = [int(bh[i : i + 2], 16) for i in (0, 2, 4)]
    comp = [round(a * fg[i] + (1.0 - a) * bg[i]) for i in range(3)]
    return f"#{comp[0]:02X}{comp[1]:02X}{comp[2]:02X}"


def _rel_lum(hex_str: str) -> float:
    h = hex_str.lstrip("#")[-6:]
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _scan_forbidden_colors(txt: str, label: str, forbidden_set: set[str], errs: list[str]) -> None:
    for m in _HEX_TOKEN_RE.finditer(txt):
        raw = m.group(1) or m.group(2)
        if not raw:
            continue
        hx = _expand_hex(raw)
        if hx in forbidden_set:
            errs.append(f"{label}: forbidden hex #{hx}")
    for m in _COLOR_RGB_RE.finditer(txt):
        r, g, b = (_parse_int_chan(m.group(i)) for i in (1, 2, 3))
        if all(0 <= c <= 255 for c in (r, g, b)):
            hx = f"{r:02X}{g:02X}{b:02X}"
            if hx in forbidden_set:
                errs.append(f"{label}: forbidden rgb/argb #{hx}")


def check_repo(repo_root: Path) -> list[str]:
    errs: list[str] = []
    java_dir = repo_root / "android-app/src/main/java"
    java_files = sorted(java_dir.rglob("*.java")) if java_dir.is_dir() else []
    res_dir = repo_root / "android-app/src/main/res"
    xml_files = sorted(
        [
            *(res_dir.glob("drawable/*.xml") if (res_dir / "drawable").is_dir() else []),
            *(res_dir.glob("values*/styles.xml") if res_dir.is_dir() else []),
            *(res_dir.glob("values/strings.xml") if res_dir.is_dir() else []),
        ]
    )
    brand_dir = repo_root / "docs/brand"
    svg_files = sorted(brand_dir.glob("*.svg")) if brand_dir.is_dir() else []
    targets = [
        *java_files,
        *xml_files,
        repo_root / "desktop-agent/guide_hud.py",
        *svg_files,
    ]
    forbidden_set = set(FORBIDDEN_HEXES)
    for p in targets:
        if not p.is_file():
            errs.append(f"Missing required UI file: {p.relative_to(repo_root)}")
            continue
        _scan_forbidden_colors(p.read_text(encoding="utf-8"), str(p.relative_to(repo_root)), forbidden_set, errs)

    pkg_dir = repo_root / "android-app/src/main/java/org/automatest/chaoscontrol"
    tp_path = pkg_dir / "ThemePalette.java"
    if tp_path.is_file():
        tp_txt = tp_path.read_text(encoding="utf-8")
        if "import android." in tp_txt:
            errs.append("ThemePalette.java must remain pure-JDK (zero android.* imports)")
        for req in ("0xFFF2F7FC", "0xFF181D27", "0xFF0F172A", "0xFF64748B"):
            if req.upper() not in tp_txt.upper():
                errs.append(f"ThemePalette.java missing Caliber v2.0 token {req}")
        if re.search(r"0xFF0A2239\b", tp_txt, re.I):
            errs.append("ThemePalette.java must use Obsidian #1E293B instead of #0A2239 for dark ctBtnBg")
        for fn_name in ("dark", "light"):
            fm = re.search(rf"static\s+ThemePalette\s+{fn_name}\(\)\s*\{{[^}}]*?new\s+ThemePalette\s*\((.*?)\);", tp_txt, re.S)
            if not fm:
                errs.append(f"ThemePalette.java: could not parse {fn_name}() palette definition")
                continue
            argb = [h.upper() for h in re.findall(r"0[xX]([0-9A-Fa-f]{8})", fm.group(1))]
            if len(argb) != 25:
                errs.append(f"ThemePalette.java: expected 25 ARGB tokens in {fn_name}(), got {len(argb)}")
                continue
            hexes = [f"#{h[-6:]}" for h in argb]
            (
                bg_page, bg_card, bg_input, bg_console, border,
                text_p, text_s, accent, on_accent,
                ok_bg, ok_fg, warn_bg, warn_fg, err_bg, err_fg,
                console_fg, btn_s_bg, btn_s_st, btn_s_fg,
                ct_bg, ct_st, ct_fg,
                _hud_bg_rgb, hud_fg, hud_st,
            ) = hexes
            # Worst-case alpha-composited HUD pill background (dark over #FFFFFF, light over #000000).
            hud_bg_worst = _composite_hex(argb[22], "#FFFFFF" if fn_name == "dark" else "#000000")
            for label, fg, bg, min_r in (
                (f"{fn_name}.textPrimary/bgPage", text_p, bg_page, 4.5),
                (f"{fn_name}.textPrimary/bgCard", text_p, bg_card, 4.5),
                (f"{fn_name}.textSecondary/bgPage", text_s, bg_page, 4.5),
                (f"{fn_name}.textSecondary/bgCard", text_s, bg_card, 4.5),
                (f"{fn_name}.consoleFg/bgConsole", console_fg, bg_console, 4.5),
                (f"{fn_name}.accentOnPrimary/accent", on_accent, accent, 4.5),
                (f"{fn_name}.pillOk", ok_fg, ok_bg, 4.5),
                (f"{fn_name}.pillWarn", warn_fg, warn_bg, 4.5),
                (f"{fn_name}.pillErr", err_fg, err_bg, 4.5),
                (f"{fn_name}.btnSecondaryFg/Bg", btn_s_fg, btn_s_bg, 4.5),
                (f"{fn_name}.ctBtnFg/Bg", ct_fg, ct_bg, 4.5),
                (f"{fn_name}.hudPillFg/WorstBg", hud_fg, hud_bg_worst, 4.5),
                (f"{fn_name}.border/bgPage", border, bg_page, 3.0),
                (f"{fn_name}.border/bgCard", border, bg_card, 3.0),
                (f"{fn_name}.border/bgInput", border, bg_input, 3.0),
                (f"{fn_name}.border/bgConsole", border, bg_console, 3.0),
                (f"{fn_name}.btnSecondaryStroke/Bg", btn_s_st, btn_s_bg, 3.0),
                (f"{fn_name}.ctBtnStroke/bgPage", ct_st, bg_page, 3.0),
                *(
                    ((f"{fn_name}.ctBtnBg/bgPage", ct_bg, bg_page, 3.0),)
                    if fn_name == "light"
                    else ()
                ),
                (f"{fn_name}.hudLabelStroke/WorstBg", hud_st, hud_bg_worst, 3.0),
            ):
                ratio = _contrast(fg, bg)
                if ratio < min_r:
                    errs.append(f"WCAG contrast fail for {label}: {fg} on {bg} = {ratio:.2f}:1 < {min_r}:1")

    gm_path = pkg_dir / "ChaosGuideOverlayManager.java"
    if gm_path.is_file():
        gm_txt = gm_path.read_text(encoding="utf-8")
        for req in ("public void refreshTheme()", "labelFillPaint", "labelStrokePaint", "hudPillBg", "hudPillFg"):
            if req not in gm_txt:
                errs.append(f"ChaosGuideOverlayManager.java missing {req!r}")
        if re.search(r"0xDD0F172A\b", gm_txt, re.I):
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

    # Dark SVG checks: strip CSS comments, check grouped selectors, inline style/fill (attr-order independent)
    arch_svg = repo_root / "docs/brand/bridge-architecture.svg"
    if arch_svg.is_file():
        arch_txt = _CSS_COMMENT_RE.sub("", arch_svg.read_text(encoding="utf-8"))
        for cls in (".card", ".card-core", ".badge-navy"):
            found_fills: list[str] = []
            for rm in re.finditer(r"([^{}]+)\{([^{}]+)\}", arch_txt):
                sels = [s.strip() for s in rm.group(1).split(",")]
                if cls in sels:
                    for fm in re.finditer(r"fill\s*:\s*([^;\s}]+)", rm.group(2), re.I):
                        found_fills.append(fm.group(1).strip())
            if not found_fills:
                errs.append(f"docs/brand/bridge-architecture.svg: missing fill rule for {cls}")
            else:
                last_fill = found_fills[-1].upper()
                if "00335C" in last_fill or re.search(r"rgb\(\s*0\s*,\s*51\s*,\s*92\s*\)", last_fill, re.I):
                    errs.append(f"docs/brand/bridge-architecture.svg: {cls} must use Obsidian fill, not #00335C")
        for rm in re.finditer(r"<rect\b([^>]*)>", arch_txt, re.I):
            attrs = rm.group(1)
            cm = re.search(r'''class\s*=\s*["']([^"']+)["']''', attrs, re.I)
            if cm and set(cm.group(1).split()) & {"card", "card-core", "badge-navy"}:
                if re.search(r"(?:00335C|rgb\(\s*0\s*,\s*51\s*,\s*92\s*\))", attrs, re.I):
                    errs.append("docs/brand/bridge-architecture.svg: inline #00335C fill on dark card/badge rect")
    lockup_svg = repo_root / "docs/brand/lockup-dark.svg"
    if lockup_svg.is_file():
        lockup_root = ET.fromstring(lockup_svg.read_text(encoding="utf-8"))
        ns_free = lambda el: el.tag.rsplit("}", 1)[-1]
        canvas_ok = any(
            ns_free(el) == "rect"
            and el.attrib.get("width") == "2400"
            and el.attrib.get("height") == "1024"
            and el.attrib.get("fill", "").upper() == "#0F172A"
            for el in lockup_root
        )
        if not canvas_ok:
            errs.append("docs/brand/lockup-dark.svg root canvas rect must be 2400x1024 #0F172A Stealth Obsidian")

    ma_path = pkg_dir / "MainActivity.java"
    if ma_path.is_file():
        ma_txt = ma_path.read_text(encoding="utf-8")
        if re.search(r"(?:consoleView|traceView)\s*\.\s*setTextColor\s*\(\s*0xFFE2E8F0\s*\)", ma_txt, re.I):
            errs.append("MainActivity.java still hardcodes consoleView/traceView setTextColor(0xFFE2E8F0)")
        if re.search(r"0xFF(?:0A2239|334155)\b", ma_txt, re.I):
            errs.append("MainActivity.java retains legacy hardcoded button colors")
        refresh_calls = len(re.findall(r"ChaosGuideOverlayManager\.get\(this\)\.refreshTheme\(", ma_txt))
        if refresh_calls < 3:
            errs.append(f"MainActivity.java expected >=3 refreshTheme() call sites, found {refresh_calls}")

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
