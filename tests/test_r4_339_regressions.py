#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Round-4 #339 and #340 R2 P2 GuideHUD dark secondary_stroke."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.kmp_shared_ui_shell_contract import CALIBER_V2_LIGHT_TOKENS, resolve_caliber_theme_in_place

JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rel_lum(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


class TestR4_339Regressions(unittest.TestCase):
    def test_kmp_light_canvas_uses_calm_white(self) -> None:
        self.assertEqual(CALIBER_V2_LIGHT_TOKENS["canvas"], "#FFFFFF")
        light = resolve_caliber_theme_in_place("light", os_dark=True)
        self.assertEqual(light["tokens"]["canvas"], "#FFFFFF")
        self.assertNotIn("F2F7FC", str(CALIBER_V2_LIGHT_TOKENS).upper())

    def test_guide_hud_wires_caliber_kit_and_dark_secondary_stroke_wcag(self) -> None:
        kit = _load("caliber_desktop_kit_r4_test", "desktop-agent/caliber_desktop_kit.py")
        gh = _load("guide_hud_r4_test", "desktop-agent/guide_hud.py")

        self.assertEqual(gh.HUD_PILL_FG_LIGHT, "#181D27")
        self.assertEqual(gh.CONSENT_BORDER_COLOR, "#F59E0B")
        self.assertEqual(gh.HUD_PILL_BG, kit.DARK_TOKENS["bg_l0_page"])
        self.assertEqual(gh.HUD_PILL_BG_LIGHT, kit.LIGHT_TOKENS["bg_l0_page"])
        self.assertEqual(gh.HUD_SECONDARY_STROKE, kit.LIGHT_TOKENS["border"])
        self.assertEqual(gh.HUD_SECONDARY_STROKE_DARK, kit.DARK_TOKENS["border"])
        self.assertEqual(gh.HUD_SECONDARY_STROKE_DARK, "#64748B")

        dark_pal = gh.resolve_hud_palette("dark")
        light_pal = gh.resolve_hud_palette("light")
        self.assertEqual(dark_pal["border_color"], "#F59E0B")
        self.assertEqual(dark_pal["secondary_stroke"], "#64748B")
        self.assertEqual(light_pal["secondary_stroke"], "#526378")
        self.assertGreaterEqual(_contrast(dark_pal["secondary_stroke"], dark_pal["pill_bg"]), 3.0)
        self.assertGreaterEqual(_contrast(light_pal["secondary_stroke"], light_pal["pill_bg"]), 3.0)

        spec = kit.build_guide_hud_surface_spec("dark", platform="linux", os_theme="dark")
        self.assertEqual(spec["hud_palette"]["secondary_stroke"], "#64748B")
        self.assertEqual(kit.validate_desktop_surface(spec), [])

    def test_codemirror_replace_fallback_policy_and_wiring(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac)
        self.assertIsNotNone(java)
        with tempfile.TemporaryDirectory(prefix="cc-r4-339-java-") as td:
            td_p = Path(td)
            harness = td_p / "Cm5FallbackTest.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;
public final class Cm5FallbackTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    public static void main(String[] args) {
        check(!TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(false, false, true, true, true), "requires replaceAll");
        check(!TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(true, true, true, true, true), "skip when editable target exists");
        check(!TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(true, false, false, true, true), "refuse outside WebView");
        check(!TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(true, false, true, false, false), "refuse inactive WebView");
        check(TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(true, false, true, true, false), "allow WebView + IME");
        check(TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(true, false, true, false, true), "allow WebView + focused input");

        String a11yDiag = TextInsertPolicy.webViewReplaceFallbackDiagnostic(true, true, false);
        check(a11yDiag.contains("key(ctrl+a)") && a11yDiag.contains("key(DEL)"), "a11y diagnostic guides ctrl+a + DEL");
        String nonWvDiag = TextInsertPolicy.webViewReplaceFallbackDiagnostic(true, false, true);
        check(nonWvDiag.contains("refusing blind Ctrl+A/DEL"), "non-WebView refuses blind delete");
        check(TextInsertPolicy.webViewReplaceFallbackDiagnostic(false, true, false).isEmpty(), "empty when !replaceAll");
        System.out.println("CM5_POLICY_OK");
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            comp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir),
                 str(JAVA_DIR / "TextInsertPolicy.java"), str(harness)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr + comp.stdout)
            run = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.Cm5FallbackTest"],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn("CM5_POLICY_OK", run.stdout)

        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        a11y_src = (JAVA_DIR / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        self.assertIn("TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(", bg_src)
        self.assertIn("selectAllAndDeleteAndType(", bg_src)
        self.assertIn("isFocusedInputSensitive(windows)", bg_src)
        self.assertIn("isDeviceLockedSafe(shellCtx)", bg_src)
        self.assertIn("KeyEvent.KEYCODE_DEL", bg_src)
        self.assertIn("TextInsertPolicy.webViewReplaceFallbackDiagnostic(", bg_src)
        self.assertIn("TextInsertPolicy.webViewReplaceFallbackDiagnostic(", a11y_src)
        self.assertIn("ChaosBgUserService.hasWebViewContext(windows)", a11y_src)


if __name__ == "__main__":
    unittest.main()
