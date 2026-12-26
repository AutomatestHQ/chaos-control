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


def _strip_java_comments_and_strings(src: str) -> str:
    """Single-pass lexer replacing Java comments and string/char literals with neutral tokens."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
        elif src.startswith('"""', i):
            i += 3
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src.startswith('"""', i):
                    i += 3
                    break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
        elif ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                cur = src[i]
                if cur == "\\":
                    i += 2
                    continue
                if cur == quote:
                    i += 1
                    break
                i += 1
            out.append(quote + quote)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_java_method_body(src: str, signature_re: str) -> str | None:
    clean = _strip_java_comments_and_strings(src)
    m = re.search(signature_re, clean)
    if not m:
        return None
    brace = clean.find("{", m.end() - 1)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(clean)):
        ch = clean[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return clean[brace + 1 : idx]
    return None


def _find_java_calls(code: str, call_re: str) -> list[tuple[int, int, list[str]]]:
    calls: list[tuple[int, int, list[str]]] = []
    for m in re.finditer(call_re, code):
        open_idx = m.end() - 1
        depth = 0
        arg_start = open_idx + 1
        args: list[str] = []
        end_idx = -1
        for idx in range(open_idx, len(code)):
            ch = code[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    arg = code[arg_start:idx].strip()
                    if arg or args:
                        args.append(arg)
                    end_idx = idx + 1
                    break
            elif ch == "," and depth == 1:
                args.append(code[arg_start:idx].strip())
                arg_start = idx + 1
        if end_idx != -1:
            calls.append((m.start(), end_idx, args))
    return calls


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps_all = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    wraps_all = False
                    break
        if not wraps_all:
            break
        s = s[1:-1].strip()
    return s


def _is_positive_stroke_width(expr: str) -> bool:
    s = _strip_outer_parens(expr)
    num_m = re.fullmatch(r"(0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?)[lLfFdD]?", s)
    if num_m:
        raw = num_m.group(1)
        val = float(int(raw, 16)) if raw.lower().startswith("0x") else float(raw)
        return val >= 1.0
    dp_calls = _find_java_calls(s, r"\bdp\s*\(")
    if len(dp_calls) == 1 and dp_calls[0][0] == 0 and dp_calls[0][1] == len(s) and len(dp_calls[0][2]) == 1:
        return _is_positive_stroke_width(dp_calls[0][2][0])
    dppx_calls = _find_java_calls(s, r"\bdpPx\s*\(")
    if len(dppx_calls) == 1 and dppx_calls[0][0] == 0 and dppx_calls[0][1] == len(s) and len(dppx_calls[0][2]) == 2:
        return _is_positive_stroke_width(dppx_calls[0][2][1])
    max_calls = _find_java_calls(s, r"\bMath\.max\s*\(")
    if len(max_calls) == 1 and max_calls[0][0] == 0 and max_calls[0][1] == len(s) and len(max_calls[0][2]) == 2:
        return any(_is_positive_stroke_width(a) for a in max_calls[0][2])
    return False


_DISALLOWED_FLOW_RE = re.compile(r"\b(?:else|return|throw|for|while|do|switch|try|catch|break|continue)\b")


def _is_mutated(code: str, ident: str) -> bool:
    esc = re.escape(ident)
    return bool(
        re.search(
            rf"(?:(?<![=!<>])\b{esc}\s*(?:<<=|>>=|>>>=|[+\-*/%&|^]?=(?!=))|\b{esc}\s*(?:\+\+|--)|(?:\+\+|--)\s*{esc}\b)",
            code,
        )
    )


def _enclosing_if_conditions(code: str, pos: int) -> list[str]:
    conds: list[str] = []
    for m in re.finditer(r"\bif\s*\(", code[:pos]):
        open_idx = m.end() - 1
        depth = 0
        close_idx = -1
        for idx in range(open_idx, len(code)):
            if code[idx] == "(":
                depth += 1
            elif code[idx] == ")":
                depth -= 1
                if depth == 0:
                    close_idx = idx
                    break
        if close_idx == -1:
            continue
        cond_text = code[open_idx + 1 : close_idx].strip()
        rest = code[close_idx + 1 :].lstrip()
        rest_off = len(code[close_idx + 1 :]) - len(rest)
        body_start = close_idx + 1 + rest_off
        if rest.startswith("{"):
            bdepth = 0
            body_end = -1
            for idx in range(body_start, len(code)):
                if code[idx] == "{":
                    bdepth += 1
                elif code[idx] == "}":
                    bdepth -= 1
                    if bdepth == 0:
                        body_end = idx + 1
                        break
            if body_end != -1 and body_start < pos < body_end:
                conds.append(cond_text)
        else:
            semi = code.find(";", body_start)
            if semi != -1 and body_start <= pos <= semi:
                conds.append(cond_text)
    return conds


def _all_enclosing_ifs_allow_dark(code: str, pos: int, dark_flag: str) -> bool:
    if _DISALLOWED_FLOW_RE.search(code[:pos]):
        return False
    for cond in _enclosing_if_conditions(code, pos):
        if _strip_outer_parens(cond) not in (dark_flag, "true"):
            return False
    return True


def _resolve_bound_color_expr(code: str, expr: str, call_start: int, dark_flag: str) -> str:
    s = _strip_outer_parens(expr)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s):
        decl = re.search(rf"\b(?:final\s+)?int\s+{re.escape(s)}\s*=\s*([^;]+);", code[:call_start])
        if not decl:
            return s
        if not _all_enclosing_ifs_allow_dark(code, decl.start(), dark_flag):
            return ""
        # Reject any reassignment or compound/inc/dec mutation anywhere after declaration.
        if _is_mutated(code[decl.end() :], s):
            return ""
        return _strip_outer_parens(decl.group(1))
    return s


def _verify_dark_stroke_method(
    body: str | None,
    *,
    target_var: str,
    drawable_var: str,
    dark_flag: str,
) -> str | None:
    """Return bound color RHS if body unconditionally strokes drawable_var in dark mode and attaches it."""
    if not body:
        return None
    stroke_calls = _find_java_calls(body, rf"\b{re.escape(drawable_var)}\.setStroke\s*\(")
    if not stroke_calls:
        return None
    s_start, s_end, s_args = stroke_calls[-1]
    if len(s_args) != 2 or not _is_positive_stroke_width(s_args[0]):
        return None
    if not _all_enclosing_ifs_allow_dark(body, s_start, dark_flag):
        return None
    if _is_mutated(body[s_start:], drawable_var):
        return None
    bg_calls = _find_java_calls(body, rf"\b{re.escape(target_var)}\.setBackground\s*\(")
    if len(bg_calls) != 1:
        return None
    bg_start, _bg_end, bg_args = bg_calls[0]
    if bg_start < s_end or len(bg_args) != 1 or _strip_outer_parens(bg_args[0]) != drawable_var:
        return None
    if _DISALLOWED_FLOW_RE.search(body[:bg_start]) or _enclosing_if_conditions(body, bg_start):
        return None
    return _resolve_bound_color_expr(body, s_args[1], s_start, dark_flag)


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
    palettes: dict[str, dict[str, str]] = {}
    if not tp_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java")
    else:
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
            palettes[fn_name] = {
                "bgPage": bg_page,
                "bgCard": bg_card,
                "border": border,
                "accentPrimary": accent,
                "accentOnPrimary": on_accent,
                "hudPillBgWorst": hud_bg_worst,
                "hudLabelStroke": hud_st,
            }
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
                    (
                        (f"{fn_name}.accentPrimary/bgPage", accent, bg_page, 3.0),
                        (f"{fn_name}.accentPrimary/bgCard", accent, bg_card, 3.0),
                        (f"{fn_name}.accentPrimary/hudPillBgWorst", accent, hud_bg_worst, 3.0),
                        (f"{fn_name}.ctBtnBg/bgPage", ct_bg, bg_page, 3.0),
                    )
                    if fn_name == "light"
                    else ()
                ),
                (f"{fn_name}.hudLabelStroke/WorstBg", hud_st, hud_bg_worst, 3.0),
            ):
                ratio = _contrast(fg, bg)
                if ratio < min_r:
                    errs.append(f"WCAG contrast fail for {label}: {fg} on {bg} = {ratio:.2f}:1 < {min_r}:1")

    gm_path = pkg_dir / "ChaosGuideOverlayManager.java"
    if not gm_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java")
    else:
        gm_txt = gm_path.read_text(encoding="utf-8")
        for req in ("public void refreshTheme()", "labelFillPaint", "labelStrokePaint", "hudPillBg", "hudPillFg"):
            if req not in gm_txt:
                errs.append(f"ChaosGuideOverlayManager.java missing {req!r}")
        if re.search(r"0xDD0F172A\b", gm_txt, re.I):
            errs.append("ChaosGuideOverlayManager.java still hardcodes 0xDD0F172A Stop Guide pill")
        dark_pal = palettes.get("dark")
        if dark_pal and _contrast(dark_pal["accentPrimary"], dark_pal["hudPillBgWorst"]) < 3.0:
            pill_body = _extract_java_method_body(gm_txt, r"void\s+styleStopPill\s*\([^)]*\)\s*\{")
            color_rhs = _verify_dark_stroke_method(
                pill_body, target_var="pill", drawable_var="pillBg", dark_flag="pal.dark"
            )
            uses_dark_stroke = bool(
                color_rhs is not None
                and (
                    color_rhs == "pal.hudLabelStroke"
                    or re.fullmatch(r"pal\.dark\s*\?\s*pal\.hudLabelStroke\s*:\s*.+", color_rhs)
                )
            )
            if not uses_dark_stroke:
                errs.append(
                    "ChaosGuideOverlayManager.styleStopPill() must frame dark Stop Guide pill with "
                    "pal.hudLabelStroke (dark accentPrimary/hudPillBg < 3.0:1)"
                )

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
    if not ma_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java")
    else:
        ma_txt = ma_path.read_text(encoding="utf-8")
        if re.search(r"(?:consoleView|traceView)\s*\.\s*setTextColor\s*\(\s*0xFFE2E8F0\s*\)", ma_txt, re.I):
            errs.append("MainActivity.java still hardcodes consoleView/traceView setTextColor(0xFFE2E8F0)")
        if re.search(r"0xFF(?:0A2239|334155)\b", ma_txt, re.I):
            errs.append("MainActivity.java retains legacy hardcoded button colors")
        refresh_calls = len(re.findall(r"ChaosGuideOverlayManager\.get\(this\)\.refreshTheme\(", ma_txt))
        if refresh_calls < 3:
            errs.append(f"MainActivity.java expected >=3 refreshTheme() call sites, found {refresh_calls}")
        dark_pal = palettes.get("dark")
        if dark_pal and (
            _contrast(dark_pal["accentPrimary"], dark_pal["bgCard"]) < 3.0
            or _contrast(dark_pal["accentPrimary"], dark_pal["bgPage"]) < 3.0
        ):
            btn_body = _extract_java_method_body(ma_txt, r"void\s+stylePrimaryButton\s*\([^)]*\)\s*\{")
            color_rhs = _verify_dark_stroke_method(
                btn_body, target_var="b", drawable_var="gd", dark_flag="p.dark"
            )
            matched_tok: str | None = None
            if color_rhs is not None:
                tok_m = re.fullmatch(r"p\.(border|accentOnPrimary)", color_rhs)
                if tok_m:
                    matched_tok = tok_m.group(1)
                else:
                    tern_m = re.fullmatch(r"p\.dark\s*\?\s*p\.(border|accentOnPrimary)\s*:\s*.+", color_rhs)
                    if tern_m:
                        matched_tok = tern_m.group(1)
            if not matched_tok:
                errs.append(
                    "MainActivity.stylePrimaryButton() must frame dark primary button with "
                    "p.border or p.accentOnPrimary (dark accentPrimary/bgCard|bgPage < 3.0:1)"
                )
            else:
                tok_hex = dark_pal[matched_tok]
                for bg_key in ("bgCard", "bgPage"):
                    ratio = _contrast(tok_hex, dark_pal[bg_key])
                    if ratio < 3.0:
                        errs.append(
                            f"WCAG contrast fail for dark.stylePrimaryButtonStroke/{bg_key}: "
                            f"{tok_hex} on {dark_pal[bg_key]} = {ratio:.2f}:1 < 3.0:1"
                        )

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
