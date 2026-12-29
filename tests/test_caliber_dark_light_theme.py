#!/usr/bin/env python3
"""Tests for Caliber v2.0 Phase-2 tokens, Guide HUD light-mode contrast, dark SVGs, CI gate, and GitHubHostBroker fallback."""

from __future__ import annotations

import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rel_lum(hex_str: str) -> float:
    h = hex_str.lstrip("#")[-6:]
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


class _FakePopen:
    def __init__(self, *, stdout: str = "", returncode: int = 0, timeout: bool = False, pid: int = 42424):
        self._stdout = stdout
        self.returncode = returncode
        self._timeout = timeout
        self.pid = pid
        self._timed_out = False
        self.reap_calls = 0
        self.stdout = None
        self.stderr = None

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        if self._timeout and not self._timed_out:
            self._timed_out = True
            raise subprocess.TimeoutExpired(["gh", "auth", "token"], timeout or 3.0)
        if self._timed_out:
            self.reap_calls += 1
        return (self._stdout, "")

    def kill(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


class CaliberDarkLightThemeE2Tests(unittest.TestCase):
    def test_ci_caliber_ui_theme_gate_and_bypass_detection(self) -> None:
        gate = _load("check_caliber_ui_theme_test", "scripts/ci/check_caliber_ui_theme.py")
        self.assertEqual(gate.check_repo(REPO_ROOT), [])

        forbidden = set(gate.FORBIDDEN_HEXES)
        for snippet in (
            "#059",
            "#059F",
            "#FF005596",
            "0x005596",
            "0xFF00_5596",
            "0xFF_00_55_96",
            "Color.rgb(0, 85, 150)",
            "Color.argb(0xFF, 0x00, 0x55, 0x96)",
            "rgb(0, 85, 150)",
        ):
            cur: list[str] = []
            gate._scan_forbidden_colors(snippet, "sample", forbidden, cur)
            self.assertTrue(cur, f"Expected forbidden color catch for {snippet!r}")

        # Negative regressions: removing dark compensating strokes or dropping light accentPrimary fails gate.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel in (
                "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java",
                "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java",
                "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java",
                "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java",
                "android-app/src/main/res/values/styles.xml",
                "android-app/src/main/res/values-night/styles.xml",
                "android-app/src/main/res/values/strings.xml",
                "desktop-agent/guide_hud.py",
                "desktop-agent/desktop_companion_ui.py",
                "desktop-agent/caliber_desktop_kit.py",
                "docs/brand/bridge-architecture.svg",
                "docs/brand/lockup-dark.svg",
            ):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)
            self.assertEqual(gate.check_repo(root), [])

            tp_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java"
            orig_tp = tp_p.read_text(encoding="utf-8")
            # Test compensating-stroke AST fallback when dark accentPrimary drops below 3.0:1 (e.g. legacy #C4162A).
            low_dark_tp = orig_tp.replace(
                "0xFFFFFFFF, 0xFF94A3B8, 0xFFE11D48, 0xFFFFFFFF,",
                "0xFFFFFFFF, 0xFF94A3B8, 0xFFC4162A, 0xFFFFFFFF,",
            )
            self.assertNotEqual(low_dark_tp, orig_tp)
            tp_p.write_text(low_dark_tp, encoding="utf-8")
            ma_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
            orig_ma = ma_p.read_text(encoding="utf-8")
            pb_anchor = "gd.setCornerRadius(dp(10));\n        b.setBackground(gd);\n        b.setTextColor(p.accentOnPrimary);"
            self.assertIn(pb_anchor, orig_ma)
            for bad_ma in (
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", ""),
                orig_ma.replace("if (p.dark) {", "if (!p.dark) {"),
                orig_ma.replace("if (p.dark) {", "if (false) {"),
                orig_ma.replace("Math.max(1, dp(1))", "0"),
                orig_ma.replace("Math.max(1, dp(1))", "dpPx(b.getContext(), 0.1f)"),
                orig_ma.replace(pb_anchor, "gd.setStroke(0, 0);\n        " + pb_anchor),
                orig_ma.replace("if (p.dark) {", "if (p.dark) {} else {"),
                orig_ma.replace("if (p.dark) {", "if (p.dark) { if (!(p.dark)) {").replace(
                    "gd.setStroke(Math.max(1, dp(1)), p.border);",
                    "gd.setStroke(Math.max(1, dp(1)), p.border); }",
                ),
                orig_ma.replace(
                    "gd.setStroke(Math.max(1, dp(1)), p.border);",
                    "gd.setStroke(Math.max(1, dp(1)), p.border);\n            gd = new GradientDrawable();",
                ),
                orig_ma.replace(
                    pb_anchor,
                    pb_anchor + "\n        b.setBackground(null);",
                ),
                orig_ma.replace(
                    "if (p.dark) {\n            gd.setStroke(Math.max(1, dp(1)), p.border);\n        }",
                    'String fake = """\n            gd.setStroke(Math.max(1, dp(1)), p.border);\n            """;',
                ),
                # AST-specific bypasses: unicode escape, drawable aliasing, helper taint, post-attach override,
                # setBackgroundColor override, nested variable shadowing, duplicate overload, getBackground escape,
                # AssignmentTree/CompoundAssignmentTree/UnaryTree LHS escape, Math shadowing, import Math,
                # raw dp(1) without Math.max, unqualified helper call, palParam method call.
                orig_ma.replace("if (p.dark) {", r"\u0069f (!p.dark) {"),
                orig_ma.replace(
                    "gd.setStroke(Math.max(1, dp(1)), p.border);",
                    "gd.setStroke(Math.max(1, dp(1)), p.border);\n            GradientDrawable alias = gd;\n            alias.setStroke(0, 0);",
                ),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        clear(gd);"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        gd.setStroke(0, 0);"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        b.setBackgroundColor(0);"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        ((GradientDrawable) b.getBackground()).setStroke(0, 0);"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        leak(gd).x = 1;"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        arr[leak(gd)] = 1;"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        leak(gd).x += 1;"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        leak(gd).x++;"),
                orig_ma.replace("Math.max(1, dp(1))", "dp(1)"),
                orig_ma.replace(pb_anchor, pb_anchor + "\n        mutatePrimaryButtons();"),
                orig_ma.replace("if (p.dark) {", "p.clearStroke();\n        if (p.dark) {"),
                orig_ma.replace(
                    "if (p.dark) {",
                    "int shadow = p.border;\n        { int shadow = p.accentPrimary; }\n        if (p.dark) {",
                ),
                orig_ma.replace(
                    "private void stylePrimaryButton(Button b, ThemePalette p) {",
                    "private void stylePrimaryButton(android.widget.Button b, ThemePalette p) {}\n    private void stylePrimaryButton(Button b, ThemePalette p) {",
                ),
                orig_ma.replace(
                    "private void stylePrimaryButton(Button b, ThemePalette p) {",
                    "static final class Math { static int max(int a, int b) { return 0; } }\n    private void stylePrimaryButton(Button b, ThemePalette p) {",
                ),
                "import org.automatest.chaoscontrol.Helper.Math;\n" + orig_ma,
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "gd.mutate();"),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "gd.setStroke(Math.max(1, dp(1)), p.border);\n            gd.setAlpha(0);"),
            ):
                ma_p.write_text(bad_ma, encoding="utf-8")
                self.assertTrue(any("stylePrimaryButton" in e for e in gate.check_repo(root)), f"bypass missed: {bad_ma[:80]}")
            tp_p.write_text(orig_tp, encoding="utf-8")
            # JDK 17 local `var` declaration for GradientDrawable parses with getType() == null and passes.
            ma_p.write_text(
                orig_ma.replace(
                    "private void stylePrimaryButton(Button b, ThemePalette p) {\n        GradientDrawable gd = new GradientDrawable();",
                    "private void stylePrimaryButton(Button b, ThemePalette p) {\n        var gd = new GradientDrawable();",
                ),
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])
            # Sibling Math.java in package fails closed.
            sibling_math = root / "android-app/src/main/java/org/automatest/chaoscontrol/Math.java"
            sibling_math.write_text("package org.automatest.chaoscontrol;\npublic final class Math {}\n", encoding="utf-8")
            self.assertTrue(any("Math.java" in e for e in gate.check_repo(root)))
            sibling_math.unlink()
            ma_p.write_text(orig_ma, encoding="utf-8")
            # Post-attach valid token swap updates MAIN_OK to the final rendered token (accentOnPrimary).
            ma_p.write_text(
                orig_ma.replace(
                    pb_anchor,
                    pb_anchor + "\n        gd.setStroke(Math.max(1, dp(1)), p.accentOnPrimary);",
                ),
                encoding="utf-8",
            )
            ast_out, ast_err = gate._run_ast_check(tp_path=None, gm_path=None, ma_path=ma_p)
            self.assertEqual(ast_err, "")
            self.assertEqual(ast_out.get("MAIN_OK"), ["accentOnPrimary"])
            # String literal containing braces/comments inside stylePrimaryButton must not corrupt extraction.
            ma_p.write_text(
                orig_ma.replace(
                    "private void stylePrimaryButton(Button b, ThemePalette p) {",
                    'private void stylePrimaryButton(Button b, ThemePalette p) {\n        String probe = "} // {";',
                ),
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])
            # Removing opaque track drawable, skipping a Switch, passing wrong args, dropping white base,
            # setting showText=true, dropping disabled state, zeroing tint tokens, or adding an unstyled 5th Switch
            # fails Switch AST gate without blaming stylePrimaryButton.
            for bad_sw in (
                orig_ma.replace("sw.setTrackDrawable(trackDrawable);", ""),
                orig_ma.replace("if (pauseSwitch != null) styleSwitch(pauseSwitch, p);", ""),
                orig_ma.replace("if (pauseSwitch != null) styleSwitch(pauseSwitch, p);", "if (pauseSwitch != null) styleSwitch(pauseSwitch, null);"),
                orig_ma.replace("trackDrawable.setColor(0xFFFFFFFF);", ""),
                orig_ma.replace("sw.setShowText(false);", "sw.setShowText(true);"),
                orig_ma.replace("sw.setSplitTrack(false);", ""),
                orig_ma.replace("new int[]{-android.R.attr.state_enabled},", "new int[]{android.R.attr.state_enabled},"),
                orig_ma.replace("p.switchTrackChecked, p.switchTrackUnchecked", "0x00000000, p.switchTrackUnchecked"),
                orig_ma.replace("p.switchThumbChecked, p.switchThumbUnchecked", "p.switchThumbChecked, 0x00000000"),
                orig_ma.replace("0x66", "1"),
                orig_ma.replace("return (argb & 0x00FFFFFF) | ((alpha & 0xFF) << 24);", "return 0;"),
                orig_ma.replace(
                    "trackDrawable.setColor(0xFFFFFFFF);",
                    "trackDrawable.setColor(0xFFFFFFFF);\n        trackDrawable.setColor(0x00000000);",
                ),
                orig_ma.replace(
                    "sw.setTrackTintList(new ColorStateList(",
                    "sw.setTrackTintList(null);\n        sw.setTrackTintList(new ColorStateList(",
                ).replace("p.switchTrackUnchecked}));", "p.switchTrackUnchecked}));\n        sw.setTrackTintList(null);"),
                orig_ma.replace(
                    "if (pauseSwitch != null) styleSwitch(pauseSwitch, p);",
                    "if (pauseSwitch != null) styleSwitch(pauseSwitch, p);\n        Switch extraSw = new Switch(this);",
                ),
                orig_ma.replace(
                    "trackDrawable.setColor(0xFFFFFFFF);",
                    "trackDrawable.setColor(0xFFFFFFFF);\n        (trackDrawable).setColor(0x00000000);",
                ),
            ):
                ma_p.write_text(bad_sw, encoding="utf-8")
                sw_errs = gate.check_repo(root)
                self.assertTrue(
                    any("styleSwitch" in e or "applyThemeInPlace" in e for e in sw_errs),
                    f"Switch AST bypass missed: {bad_sw[:80]} -> {sw_errs}",
                )
                self.assertFalse(
                    any("stylePrimaryButton" in e for e in sw_errs),
                    f"SWITCH_ERR bled into stylePrimaryButton: {sw_errs}",
                )
            # Cycle 2 (#326): typography 3-size scale (14/12.5/11sp), neutral-first framing & dialog ✕ dismiss controls.
            for bad_type_ma in (
                orig_ma.replace('makeText("1. Shizuku VirtualDisplay Engine", 14f, true, true);', 'makeText("1. Shizuku VirtualDisplay Engine", 16f, true, true);'),
                orig_ma.replace("11f, false, false);", "13f, false, false);"),  # a11yHintView ternary w/ semicolon
                orig_ma.replace('makeText("Chaos Control", 24, true, true);', 'makeText("Chaos Control", 26, true, true);'),
                orig_ma.replace("allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);", "allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);"),
                orig_ma.replace("allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);", "allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 12.5f);"),
                orig_ma.replace(
                    "allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);",
                    "float sneakSp = 16f;\n        allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, sneakSp);",
                ),
                orig_ma.replace(
                    'makeText("1. Shizuku VirtualDisplay Engine", 14f, true, true);',
                    'MainActivity.this.makeText("1. Shizuku VirtualDisplay Engine", 28f, true, true);',
                ),
                orig_ma.replace(
                    "tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);",
                    "sp = 28f;\n        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);",
                ),
                orig_ma.replace(
                    'makeText("1. Shizuku VirtualDisplay Engine", 14f, true, true);',
                    'Toast.makeText("1. Shizuku VirtualDisplay Engine", 28f, true, true);',
                ),
            ):
                self.assertNotEqual(bad_type_ma, orig_ma)
                ma_p.write_text(bad_type_ma, encoding="utf-8")
                t_errs = gate.check_repo(root)
                self.assertTrue(any("MainActivity typography gate failed" in e for e in t_errs), f"Typography bypass missed: {t_errs}")
            for bad_frame_ma in (
                orig_ma.replace("DARK_HAIRLINE_BORDER = 0xFF293548;", "DARK_HAIRLINE_BORDER = 0xFFC4162A;"),
                orig_ma.replace("gd.setStroke(dp(1), hairline);", "gd.setStroke(dp(1), p.border);"),
                orig_ma.replace("bg.setStroke(dp(1), hairlineBorder(p));", "bg.setStroke(dp(1), p.accentPrimary);"),
                orig_ma.replace("dialogBg.setStroke(dp(1), p.border);", "dialogBg.setStroke(dp(1), p.accentPrimary);"),
                orig_ma.replace("int hairline = hairlineBorder(p);", "int hairline = hairlineBorder(p);\n        hairline = 0xFFC4162A;"),
                orig_ma.replace(
                    "private static int hairlineBorder(ThemePalette p) {",
                    "static class Leak { void f(GradientDrawable g) { g.setStroke(1, 0xFFC4162A); } }\n    private static int hairlineBorder(ThemePalette p) {",
                ),
                orig_ma.replace(
                    "private void applyThemeInPlace() {\n        ThemePalette p = currentPalette();",
                    "private void applyThemeInPlace() {\n        ThemePalette p = ThemePalette.light();",
                ),
                orig_ma.replace("gd.setStroke(dp(1), hairline);", "gd.setStroke(0, hairline);"),
                orig_ma.replace(
                    "private void applyThemeInPlace() {",
                    "static class Shadow { void applyThemeInPlace() { ThemePalette p = ThemePalette.dark(); new GradientDrawable().setStroke(1, hairlineBorder(p)); } }\n    private void applyThemeInPlace() {",
                ).replace("gd.setStroke(dp(1), hairline);", "").replace("conBg.setStroke(dp(1), hairline);", "").replace("trBg.setStroke(dp(1), hairline);", ""),
            ):
                self.assertNotEqual(bad_frame_ma, orig_ma)
                ma_p.write_text(bad_frame_ma, encoding="utf-8")
                f_errs = gate.check_repo(root)
                self.assertTrue(any("MainActivity neutral framing gate failed" in e for e in f_errs), f"Neutral framing bypass missed: {f_errs}")
            for bad_dismiss_ma in (
                orig_ma.replace('closeBtn.setText("✕");', 'closeBtn.setText("Close");'),
                orig_ma.replace('closeBtn.setText("✕");', 'closeBtn.setText("✕");\n        (closeBtn).setOnClickListener(null);'),
                orig_ma.replace('closeBtn.setContentDescription("Close dialog");', ""),
                orig_ma.replace("int sizePx = dp(48);", "int sizePx = dp(24);"),
                orig_ma.replace("int sizePx = dp(48);", "int sizePx = dp(48);\n        sizePx /= 4;"),
                orig_ma.replace(".setCustomTitle(titleHeader)", ".setTitle(\"Pair\")", 1),
                orig_ma.replace(".setCustomTitle(titleHeader)", ".setCustomTitle(titleHeader).setCustomTitle(null)", 1),
                orig_ma.replace("if (dialogRef[0] != null) dialogRef[0].dismiss();", "", 1),
                orig_ma.replace("if (dialogRef[0] != null) dialogRef[0].dismiss();", "if (false) dialogRef[0].dismiss();", 1),
                orig_ma.replace(
                    "showRenameDeviceDialog(\"\", slot, currentNickname);",
                    "new AlertDialog.Builder(this).show();\n        showRenameDeviceDialog(\"\", slot, currentNickname);",
                ),
                orig_ma.replace(
                    "showRenameDeviceDialog(\"\", slot, currentNickname);",
                    "AlertDialog.Builder b = newThemedDialogBuilder(p);\n        showRenameDeviceDialog(\"\", slot, currentNickname);",
                ),
            ):
                self.assertNotEqual(bad_dismiss_ma, orig_ma)
                ma_p.write_text(bad_dismiss_ma, encoding="utf-8")
                d_errs = gate.check_repo(root)
                self.assertTrue(any("MainActivity dialog dismiss control gate failed" in e for e in d_errs), f"Dismiss bypass missed: {d_errs}")
            # Single primary CTA + calm dark pill AST regressions fail closed on canonical palette.
            for bad_cta in (
                orig_ma.replace('"Shizuku Not Running");\n            styleSecondaryButton(grantShizukuBtn, p);', '"Shizuku Not Running");\n            stylePrimaryButton(grantShizukuBtn, p);'),
                orig_ma.replace('"Grant Shizuku");\n            stylePrimaryButton(grantShizukuBtn, p);', '"Grant Shizuku");\n            styleSecondaryButton(grantShizukuBtn, p);'),
                orig_ma.replace('"Shizuku Bound");\n            styleSecondaryButton(grantShizukuBtn, p);', '"Shizuku Bound");\n            stylePrimaryButton(grantShizukuBtn, p);'),
                orig_ma.replace('"Bind UID 2000");\n            stylePrimaryButton(grantShizukuBtn, p);', '"Bind UID 2000");\n            styleSecondaryButton(grantShizukuBtn, p);'),
                orig_ma.replace('"Stop Agent Relay");\n            styleSecondaryButton(connectToggleBtn, p);', '"Stop Agent Relay");\n            stylePrimaryButton(connectToggleBtn, p);'),
                orig_ma.replace('"Cancel / Stop");\n            styleSecondaryButton(connectToggleBtn, p);', '"Cancel / Stop");\n            stylePrimaryButton(connectToggleBtn, p);'),
                orig_ma.replace('"Start Agent Relay");\n            stylePrimaryButton(connectToggleBtn, p);', '"Start Agent Relay");\n            styleSecondaryButton(connectToggleBtn, p);'),
                orig_ma.replace("styleSecondaryButton(grantShizukuBtn, p);", "// styleSecondaryButton(grantShizukuBtn, p);", 1),
                orig_ma.replace("if (p.dark) {\n            gd.setStroke(Math.max(1, dp(1)), p.border);", "if (!p.dark) {\n            gd.setStroke(Math.max(1, dp(1)), p.border);", 1),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "", 1),
                orig_ma.replace('pill.setText(p.dark ? "● " + safe : safe);', 'pill.setText("● " + safe);'),
                orig_ma.replace('pill.setText(p.dark ? "● " + safe : safe);', 'pill.setText(p.dark ? "● " + safe : "● " + safe);'),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "setStroke(Math.max(1, dp(1)), p.border);", 1),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "gd.setStroke(Math.max(1, dp(1)), p.border);\n            gd.setStroke(0, 0);", 1),
                orig_ma.replace("styleSecondaryButton(grantShizukuBtn, p);", "styleSecondaryButton(connectToggleBtn, p);", 1),
                orig_ma.replace("stylePrimaryButton(grantShizukuBtn, p);", "stylePrimaryButton(grantShizukuBtn, p);\n            stylePrimaryButton(grantShizukuBtn, p);", 1),
                orig_ma.replace("consoleView.setText(mgr.snapshotLogs());", "stylePrimaryButton(grantShizukuBtn, p);\n        consoleView.setText(mgr.snapshotLogs());", 1),
                orig_ma.replace("b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);", ""),
                orig_ma.replace("b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);", "b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);\n        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);"),
                orig_ma.replace("b.setTypeface(Typeface.DEFAULT);", ""),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);", "gd.setStroke(dp(1), p.btnSecondaryStroke);"),
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);", "gd.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);\n        gd.setStroke(0, 0);"),
            ):
                self.assertNotEqual(bad_cta, orig_ma)
                ma_p.write_text(bad_cta, encoding="utf-8")
                self.assertTrue(any("single-primary-CTA/calm-pill" in e for e in gate.check_repo(root)), f"CTA/pill bypass missed: {bad_cta[:80]}")
            ma_p.write_text(orig_ma, encoding="utf-8")

            mr_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java"
            orig_mr = mr_p.read_text(encoding="utf-8")
            mr_p.write_text(orig_mr.replace("titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);", "titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);"), encoding="utf-8")
            self.assertTrue(any("LiveScreenMirrorActivity typography gate failed" in e for e in gate.check_repo(root)))
            mr_p.write_text(orig_mr.replace("canvasBg.setStroke(dp(1), p.border);", "canvasBg.setStroke(dp(1), p.accentPrimary);"), encoding="utf-8")
            self.assertTrue(any("LiveScreenMirrorActivity neutral framing gate failed" in e for e in gate.check_repo(root)))
            for bad_mr_pill in (
                orig_mr.replace("pillBg.setStroke(Math.max(1, dp(1)), p.border);", ""),
                orig_mr.replace("if (p.dark) {\n            pillBg.setStroke(Math.max(1, dp(1)), p.border);\n        }", "pillBg.setStroke(Math.max(1, dp(1)), p.border);"),
                orig_mr.replace("pillBg.setStroke(Math.max(1, dp(1)), p.border);", "pillBg.setStroke(Math.max(1, dp(1)), p.border);\n            pillBg.setStroke(0, 0);"),
                orig_mr.replace('telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);', 'telemetryPill.setText(cleanPill);'),
                orig_mr.replace('telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);', 'telemetryPill.setText(p.dark ? "● " + cleanPill : "● " + cleanPill);'),
                orig_mr.replace('telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : pillLabel);', 'telemetryPill.setText(pillLabel);'),
                orig_mr.replace('telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : pillLabel);', 'telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : "● " + pillLabel);'),
            ):
                self.assertNotEqual(bad_mr_pill, orig_mr)
                mr_p.write_text(bad_mr_pill, encoding="utf-8")
                self.assertTrue(any("LiveScreenMirrorActivity calm pill gate failed" in e for e in gate.check_repo(root)), f"Mirror pill bypass missed: {bad_mr_pill[:80]}")
            mr_p.write_text(orig_mr.replace("private static final int MAX_FRAME_B64_CHARS", "private final float density = 3f;\n    private static final int MAX_FRAME_B64_CHARS"), encoding="utf-8")
            self.assertTrue(any("LiveScreenMirrorActivity typography gate failed" in e for e in gate.check_repo(root)))
            mr_p.write_text(orig_mr, encoding="utf-8")

            gm_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java"
            orig_gm = gm_p.read_text(encoding="utf-8")
            tp_p.write_text(low_dark_tp, encoding="utf-8")
            for bad_gm in (
                orig_gm.replace("pal.dark ? pal.hudLabelStroke : pal.accentPrimary", "pal.accentPrimary"),
                orig_gm.replace(
                    "pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                    "pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), pal.accentPrimary);",
                ),
                orig_gm.replace("Math.max(2, dpPx(pill.getContext(), 1.5f))", "0"),
                orig_gm.replace(
                    "pill.setBackground(pillBg);",
                    "pillBg.setStroke(0, 0);\n        pill.setBackground(pillBg);",
                ),
                orig_gm.replace(
                    "pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                    "strokeColor = pal.accentPrimary;\n        pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                ),
                orig_gm.replace(
                    "pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                    "strokeColor <<= 1;\n        pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                ),
                orig_gm.replace(
                    "pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                    "strokeColor++;\n        pillBg.setStroke(Math.max(2, dpPx(pill.getContext(), 1.5f)), strokeColor);",
                ),
                orig_gm.replace("Math.max(2, dpPx(pill.getContext(), 1.5f))", "dpPx(pill.getContext(), 0.2f)"),
            ):
                gm_p.write_text(bad_gm, encoding="utf-8")
                self.assertTrue(any("styleStopPill" in e for e in gate.check_repo(root)))
            for bad_gm_type in (
                orig_gm.replace("pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);", "pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);"),
                orig_gm.replace("textPaint.setTextSize(11f * density);", "textPaint.setTextSize(13f * density);"),
            ):
                self.assertNotEqual(bad_gm_type, orig_gm)
                gm_p.write_text(bad_gm_type, encoding="utf-8")
                self.assertTrue(any("ChaosGuideOverlayManager typography gate failed" in e for e in gate.check_repo(root)))
            for bad_gm_dismiss in (
                orig_gm.replace('pill.setText("✕ Stop Guide");', 'pill.setText("Stop Guide");'),
                orig_gm.replace('pill.setContentDescription("Close Guide overlay");', ""),
                orig_gm.replace("int minTouchPx = dpPx(appCtx, 40f);", "int minTouchPx = dpPx(appCtx, 28f);"),
                orig_gm.replace("int minTouchPx = dpPx(appCtx, 40f);", "int minTouchPx = dpPx(appCtx, 40f);\n            minTouchPx -= dpPx(appCtx, 39f);"),
                orig_gm.replace('pill.setText("✕ Stop Guide");', 'pill.setText("✕ Stop Guide");\n            if (false) { pill.setText("bad"); }'),
                orig_gm.replace('pill.setText("✕ Stop Guide");', 'pill.setText("✕ Stop Guide");\n            pill.setText("bad", TextView.BufferType.NORMAL);'),
                orig_gm.replace('pill.setText("✕ Stop Guide");', 'pill.setText("✕ Stop Guide");\n            (pill).setOnClickListener(null);'),
                orig_gm.replace("styleStopPill(stopPillView, pal);", "styleStopPill(stopPillView, pal);\n        stopPillView.setOnClickListener(null);"),
                orig_gm.replace("                detachWindowsOnMain();\n                Runnable cb = onUserStopCallback;", "                if (false) detachWindowsOnMain();\n                Runnable cb = onUserStopCallback;"),
                orig_gm.replace("                detachWindowsOnMain();\n                Runnable cb = onUserStopCallback;", "                Runnable cb = onUserStopCallback;"),
            ):
                self.assertNotEqual(bad_gm_dismiss, orig_gm)
                gm_p.write_text(bad_gm_dismiss, encoding="utf-8")
                self.assertTrue(any("ChaosGuideOverlayManager dismiss control gate failed" in e for e in gate.check_repo(root)))
            gm_p.write_text(orig_gm, encoding="utf-8")

            tp_p.write_text(
                orig_tp.replace(
                    "0xFF0F172A, 0xFF475569, 0xFFC4162A, 0xFFFFFFFF,",
                    "0xFF0F172A, 0xFF475569, 0xFFCBD5E1, 0xFFFFFFFF,",
                ),
                encoding="utf-8",
            )
            tp_errs = gate.check_repo(root)
            self.assertTrue(any("light.accentPrimary/bgCard" in e for e in tp_errs))
            self.assertTrue(any("light.accentPrimary/bgPage" in e for e in tp_errs))
            self.assertTrue(any("light.accentPrimary/hudPillBgWorst" in e for e in tp_errs))
            # Dark accent dropping below 3.0:1 and legacy #F2F7FC fail closed.
            tp_p.write_text(
                orig_tp.replace(
                    "0xFFFFFFFF, 0xFF94A3B8, 0xFFE11D48, 0xFFFFFFFF,",
                    "0xFFFFFFFF, 0xFF94A3B8, 0xFFC4162A, 0xFFFFFFFF,",
                ),
                encoding="utf-8",
            )
            dark_errs = gate.check_repo(root)
            self.assertTrue(any("dark.accentPrimary/bgCard" in e for e in dark_errs))
            self.assertTrue(any("dark.accentPrimary/bgPage" in e for e in dark_errs))
            tp_p.write_text(orig_tp.replace("0xFFFFFFFF, 0xFFF8FAFC, 0xFFF8FAFC, 0xFFFFFFFF", "0xFFF2F7FC, 0xFFF8FAFC, 0xFFF8FAFC, 0xFFFFFFFF"), encoding="utf-8")
            self.assertTrue(any("F2F7FC" in e for e in gate.check_repo(root)))
            tp_p.write_text(orig_tp.replace("0xF2FFFFFF, 0xFF0F172A, 0xFF526378,", "0xF2FFFFFF, 0xFF181D27, 0xFF526378,"), encoding="utf-8")
            self.assertTrue(any("light().hudPillFg" in e for e in gate.check_repo(root)))
            tp_p.write_text(orig_tp.replace("0xFF162033, 0xFF6EE7B7,", "0xFF064E3B, 0xFF6EE7B7,"), encoding="utf-8")
            self.assertTrue(any("dark().pillOkBg" in e for e in gate.check_repo(root)))
            st_p = root / "android-app/src/main/res/values/styles.xml"
            orig_st = st_p.read_text(encoding="utf-8")
            st_p.write_text(orig_st.replace('<item name="android:windowBackground">#FFFFFF</item>', '<item name="android:windowBackground">#F2F7FC</item>'), encoding="utf-8")
            self.assertTrue(any("android:windowBackground" in e for e in gate.check_repo(root)))
            st_p.write_text(orig_st, encoding="utf-8")
            tp_p.unlink()
            self.assertTrue(any("ThemePalette.java" in e for e in gate.check_repo(root)))
            tp_p.write_text(
                orig_tp.replace("import java.util.Locale;", "import static android.graphics.Color.*;\nimport java.util.Locale;"),
                encoding="utf-8",
            )
            self.assertTrue(any("android.* imports" in e for e in gate.check_repo(root)))
            tp_p.write_text(orig_tp.replace("0xFF0F172A", "0xFF162033") + "\n// 0xFF0F172A\n", encoding="utf-8")
            self.assertTrue(any("0xFF0F172A" in e for e in gate.check_repo(root)))
            tp_p.write_text(
                orig_tp.replace("0xFF0F172A, 0xFF475569", "0x000F172A, 0xFF475569"),
                encoding="utf-8",
            )
            self.assertTrue(any("must be opaque" in e for e in gate.check_repo(root)))
            tp_p.write_text(
                orig_tp.replace("this.bgCard = bgCard;", "this.bgCard = bgPage;"),
                encoding="utf-8",
            )
            self.assertTrue(any("constructor arg" in e for e in gate.check_repo(root)))
            # Swapping bgPage and border in constructor params AND assignments must fail closed.
            swapped_tp = (
                orig_tp.replace("int bgPage, int bgCard, int bgInput, int bgConsole, int border,", "int border, int bgCard, int bgInput, int bgConsole, int bgPage,")
                .replace("this.bgPage = bgPage;", "this.__TMP__ = border;")
                .replace("this.border = border;", "this.bgPage = bgPage;")
                .replace("this.__TMP__ = border;", "this.border = border;")
            )
            tp_p.write_text(swapped_tp, encoding="utf-8")
            self.assertTrue(any("constructor param" in e for e in gate.check_repo(root)))
            # Dropping `final` from a ThemePalette field must fail closed.
            tp_p.write_text(orig_tp.replace("final int border;", "int border;"), encoding="utf-8")
            self.assertTrue(any("must be final" in e for e in gate.check_repo(root)))
            # Forbidden hex disguised with underscore literal separator must fail closed.
            tp_p.write_text(orig_tp.replace("0xFF1E293B", "0xFF00_5596"), encoding="utf-8")
            self.assertTrue(any("005596" in e for e in gate.check_repo(root)))
            tp_p.write_text(
                orig_tp.replace("return MODE_SYSTEM;", "int x = android.graphics.Color.WHITE;\n        return MODE_SYSTEM;"),
                encoding="utf-8",
            )
            self.assertTrue(any("android.* imports" in e for e in gate.check_repo(root)))
            tp_p.write_text(orig_tp, encoding="utf-8")
            # Duplicate CLI flag fails closed with exit code 2.
            with gate._AST_LOCK:
                helper_dir, java_bin, init_err = gate._ensure_ast_helper_locked()
            self.assertEqual(init_err, "")
            dup = subprocess.run(
                [java_bin, "-cp", str(helper_dir), "CaliberThemeAstCheck", "--main", str(ma_p), "--main", str(ma_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dup.returncode, 2)
            dup_mr = subprocess.run(
                [java_bin, "-cp", str(helper_dir), "CaliberThemeAstCheck", "--mirror", str(mr_p), "--mirror", str(mr_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dup_mr.returncode, 2)
            with mock.patch.object(
                gate, "_read_batch_response", side_effect=subprocess.TimeoutExpired(["java"], 60)
            ):
                self.assertTrue(any("Failed to execute CaliberThemeAstCheck" in e for e in gate.check_repo(root)))
                self.assertIsNone(gate._AST_PROC)
            # Worker restarts cleanly after a batch timeout.
            self.assertEqual(gate.check_repo(root), [])
            with mock.patch.object(gate.shutil, "which", return_value=None):
                gate._cleanup_ast_helper()
                self.assertTrue(any("JDK 17+" in e for e in gate.check_repo(root)))
            # Dark SVG obsidian regressions: #00335C background, spaced rgb(0, 51, 92), CDATA, and inline .bg override fail closed.
            arch_p = root / "docs/brand/bridge-architecture.svg"
            orig_arch = arch_p.read_text(encoding="utf-8")
            arch_p.write_text(orig_arch.replace(".bg { fill: #0F172A; }", ".bg { fill: #00335C; }"), encoding="utf-8")
            self.assertTrue(any(".bg must be #0F172A" in e for e in gate.check_repo(root)))
            arch_p.write_text(orig_arch.replace(".card { fill: #162033;", ".card { fill: rgb(0, 51, 92);"), encoding="utf-8")
            self.assertTrue(any(".card must use Obsidian fill" in e for e in gate.check_repo(root)))
            arch_p.write_text(orig_arch.replace("<style>", "<style><![CDATA[").replace("</style>", "]]></style>"), encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])
            arch_p.write_text(orig_arch.replace('<rect class="bg" width="960"', '<rect class="bg" fill="#FFFFFF" width="960"'), encoding="utf-8")
            self.assertTrue(any("inline .bg fill must be #0F172A" in e for e in gate.check_repo(root)))
            arch_p.write_text(orig_arch, encoding="utf-8")

    def test_theme_palette_e2_fields_and_wcag_contrast(self) -> None:
        tp_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            harness = td_p / "PaletteE2Harness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;
public final class PaletteE2Harness {
    public static void main(String[] args) {
        ThemePalette d = ThemePalette.dark();
        ThemePalette l = ThemePalette.light();
        if (d.accentPrimary != 0xFFE11D48) throw new AssertionError("bad dark accent");
        if (d.pillOkBg != 0xFF162033 || d.pillWarnBg != 0xFF162033 || d.pillErrBg != 0xFF162033) throw new AssertionError("bad dark calm pill surfaces");
        if (l.bgPage != 0xFFFFFFFF || l.bgConsole != 0xFFFFFFFF || l.bgCard != 0xFFF8FAFC || l.border != 0xFF526378 || l.textPrimary != 0xFF0F172A) throw new AssertionError("bad light tokens");
        if (l.hudPillBg != 0xF2FFFFFF || l.hudPillFg != 0xFF0F172A) throw new AssertionError("bad light hud pill");
        if (d.hudPillBg != 0xEE0F172A || d.hudPillFg != 0xFFFFFFFF) throw new AssertionError("bad dark hud pill");
        System.out.printf("DARK=%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X%n",
            d.bgPage & 0xFFFFFF, d.bgCard & 0xFFFFFF, d.consoleFg & 0xFFFFFF, d.bgConsole & 0xFFFFFF,
            d.btnSecondaryFg & 0xFFFFFF, d.btnSecondaryBg & 0xFFFFFF, d.btnSecondaryStroke & 0xFFFFFF,
            d.hudPillFg & 0xFFFFFF, d.hudPillBg & 0xFFFFFF, d.hudLabelStroke & 0xFFFFFF,
            d.switchThumbChecked & 0xFFFFFF, d.switchThumbUnchecked & 0xFFFFFF,
            d.switchTrackChecked & 0xFFFFFF, d.switchTrackUnchecked & 0xFFFFFF);
        System.out.printf("LIGHT=%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X%n",
            l.bgPage & 0xFFFFFF, l.bgCard & 0xFFFFFF, l.consoleFg & 0xFFFFFF, l.bgConsole & 0xFFFFFF,
            l.btnSecondaryFg & 0xFFFFFF, l.btnSecondaryBg & 0xFFFFFF, l.btnSecondaryStroke & 0xFFFFFF,
            l.hudPillFg & 0xFFFFFF, l.hudPillBg & 0xFFFFFF, l.hudLabelStroke & 0xFFFFFF,
            l.switchThumbChecked & 0xFFFFFF, l.switchThumbUnchecked & 0xFFFFFF,
            l.switchTrackChecked & 0xFFFFFF, l.switchTrackUnchecked & 0xFFFFFF);
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            subprocess.run(
                ["javac", "-encoding", "UTF-8", "-d", str(cls_dir), str(tp_java), str(harness)],
                check=True,
                capture_output=True,
                text=True,
            )
            out = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.PaletteE2Harness"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip().splitlines()
            parsed = {line.split("=", 1)[0]: line.split("=", 1)[1].split(",") for line in out}
            for mode in ("DARK", "LIGHT"):
                bg_page, bg_card, c_fg, c_bg, s_fg, s_bg, s_st, h_fg, h_bg, h_st, sw_th_on, sw_th_off, sw_tr_on, sw_tr_off = parsed[mode]
                self.assertGreaterEqual(_contrast(c_fg, c_bg), 4.5, f"{mode} console contrast")
                self.assertGreaterEqual(_contrast(s_fg, s_bg), 4.5, f"{mode} secondary button contrast")
                self.assertGreaterEqual(_contrast(s_st, s_bg), 3.0, f"{mode} secondary button stroke SC 1.4.11")
                self.assertGreaterEqual(_contrast(h_fg, h_bg), 4.5, f"{mode} HUD pill contrast")
                self.assertGreaterEqual(_contrast(h_st, h_bg), 3.0, f"{mode} HUD pill stroke SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_th_on, sw_tr_on), 3.0, f"{mode} switch thumb/track checked SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_tr_on, bg_card), 3.0, f"{mode} switch track checked/card SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_tr_on, bg_page), 3.0, f"{mode} switch track checked/page SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_th_off, sw_tr_off), 3.0, f"{mode} switch thumb/track unchecked SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_tr_off, bg_card), 3.0, f"{mode} switch track unchecked/card SC 1.4.11")
                self.assertGreaterEqual(_contrast(sw_tr_off, bg_page), 3.0, f"{mode} switch track unchecked/page SC 1.4.11")
                if mode == "DARK":
                    self.assertGreaterEqual(_contrast(sw_th_on, bg_card), 3.0, "DARK switch thumb checked/card SC 1.4.11")
                    self.assertGreaterEqual(_contrast(sw_th_off, bg_card), 3.0, "DARK switch thumb unchecked/card SC 1.4.11")

    def test_guide_overlay_manager_backed_pill_refresh_and_dark_svg(self) -> None:
        gm = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java").read_text(encoding="utf-8")
        self.assertIn("public void refreshTheme()", gm)
        self.assertIn("public void refreshTheme(final int nightModeOverride)", gm)
        self.assertIn("styleStopPill(stopPillView, pal);", gm)
        self.assertIn("int strokeColor = pal.dark ? pal.hudLabelStroke : pal.accentPrimary;", gm)
        self.assertIn("canvas.drawRoundRect(labelRect, radius, radius, labelFillPaint);", gm)
        self.assertIn("canvas.drawRoundRect(labelRect, radius, radius, labelStrokePaint);", gm)
        self.assertIn("Float.isFinite(", gm)
        self.assertIn("USER_STOPPED_GUIDE", gm)
        self.assertNotIn("0XDD0F172A", gm.upper())

        gh = _load("guide_hud_e2_test", "desktop-agent/guide_hud.py")
        self.assertEqual(gh.HUD_PILL_FG_LIGHT, "#181D27")
        self.assertGreaterEqual(_contrast(gh.HUD_PILL_FG_LIGHT, gh.HUD_PILL_BG_LIGHT), 16.0)

        arch = (REPO_ROOT / "docs/brand/bridge-architecture.svg").read_text(encoding="utf-8")
        self.assertIn(".bg { fill: #0F172A;", arch)
        self.assertIn(".card { fill: #162033;", arch)
        self.assertIn(".badge-navy { fill: #1E293B;", arch)
        self.assertIn("v4.0.3", arch)
        self.assertIn("code 38", arch)
        lockup = (REPO_ROOT / "docs/brand/lockup-dark.svg").read_text(encoding="utf-8")
        self.assertIn('fill="#0F172A"', lockup)
        self.assertEqual(lockup.upper().count("#00335C"), 1)
        self.assertEqual(arch.upper().count("#00335C"), 1)

    def test_github_broker_gh_auth_token_fallback_sanitized_env_symlink_and_fail_closed(self) -> None:
        gb = _load("github_broker_e2_test", "desktop-agent/github_broker.py")

        if os.name == "posix":
            with tempfile.TemporaryDirectory() as td:
                safe_dir = Path(td) / "safe"
                safe_dir.mkdir(mode=0o755)
                os.chmod(safe_dir, 0o755)
                real_gh = safe_dir / "gh-real"
                real_gh.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
                os.chmod(real_gh, 0o755)
                link_dir = Path(td) / "bin"
                link_dir.mkdir(mode=0o755)
                os.chmod(link_dir, 0o755)
                link_gh = link_dir / "gh"
                os.symlink(real_gh, link_gh)

                broker_sym = gb.GitHubHostBroker()
                with mock.patch.dict(
                    os.environ,
                    {
                        "GH_TOKEN": "   ",
                        "GITHUB_TOKEN": "",
                        "GH_HOST": "evil.example",
                        "LD_PRELOAD": "/tmp/x.so",
                        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
                    },
                    clear=False,
                ), mock.patch.object(gb.shutil, "which", return_value=str(link_gh)), mock.patch.object(
                    gb.subprocess, "Popen", return_value=_FakePopen(stdout="tok_sym_123\n")
                ) as mock_popen:
                    self.assertEqual(broker_sym._resolve_token(), "tok_sym_123")
                    self.assertEqual(broker_sym._resolve_token(), "tok_sym_123")
                    self.assertEqual(mock_popen.call_count, 1)
                    args, kwargs = mock_popen.call_args
                    self.assertEqual(args[0], [str(real_gh.resolve()), "auth", "token", "--hostname", "github.com"])
                    self.assertNotIn("GH_HOST", kwargs["env"])
                    self.assertNotIn("LD_PRELOAD", kwargs["env"])
                    self.assertEqual(kwargs["env"]["GH_PROMPT_DISABLED"], "1")
                    self.assertEqual(kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
                    broker_sym.close()
                    self.assertEqual(broker_sym._cached_gh_token, "")

                os.chmod(real_gh, 0o777)
                broker_bad_mode = gb.GitHubHostBroker()
                with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False), mock.patch.object(
                    gb.shutil, "which", return_value=str(link_gh)
                ), mock.patch.object(gb.subprocess, "Popen") as mock_p_bad:
                    self.assertEqual(broker_bad_mode._resolve_token(), "")
                    mock_p_bad.assert_not_called()
                    self.assertEqual(broker_bad_mode._resolve_token(), "")
                    mock_p_bad.assert_not_called()

                os.chmod(real_gh, 0o644)
                with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False), mock.patch.object(
                    gb.shutil, "which", return_value=str(real_gh)
                ), mock.patch.object(gb.subprocess, "Popen") as mock_p_noexec:
                    self.assertEqual(gb.GitHubHostBroker()._resolve_token(), "")
                    mock_p_noexec.assert_not_called()

        with mock.patch.dict(os.environ, {"GH_TOKEN": "   ", "GITHUB_TOKEN": "env_tok_888"}, clear=False), mock.patch.object(
            gb.subprocess, "Popen"
        ) as mock_p_env:
            self.assertEqual(gb.GitHubHostBroker()._resolve_token(), "env_tok_888")
            mock_p_env.assert_not_called()
        with mock.patch.dict(os.environ, {"GH_TOKEN": "bad tok\n", "GITHUB_TOKEN": ""}, clear=False):
            self.assertEqual(gb.GitHubHostBroker()._resolve_token(), "")

        fake_st = os.stat_result((0o100755, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        fake_dir_st = os.stat_result((0o040755, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        to_proc = _FakePopen(timeout=True, pid=42424)
        broker_to = gb.GitHubHostBroker()
        with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False), mock.patch.object(
            gb.shutil, "which", return_value="/usr/bin/gh"
        ), mock.patch.object(gb.os.path, "realpath", return_value="/usr/bin/gh"), mock.patch.object(
            gb.os.path, "isfile", return_value=True
        ), mock.patch.object(gb.os, "access", return_value=True), mock.patch.object(
            gb.os, "stat", side_effect=lambda p: fake_st if str(p).endswith("gh") else fake_dir_st
        ), mock.patch.object(gb.os, "lstat", return_value=fake_dir_st), mock.patch.object(
            gb.os, "killpg"
        ) as mock_killpg, mock.patch.object(gb.subprocess, "Popen", return_value=to_proc):
            self.assertEqual(broker_to._resolve_token(), "")
            if os.name == "posix":
                mock_killpg.assert_called_once_with(42424, signal.SIGKILL)
            self.assertEqual(to_proc.reap_calls, 1)

        conc_broker = gb.GitHubHostBroker()
        results: list[str] = []
        with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False), mock.patch.object(
            gb.shutil, "which", return_value="/usr/bin/gh"
        ), mock.patch.object(gb.os.path, "realpath", return_value="/usr/bin/gh"), mock.patch.object(
            gb.os.path, "isfile", return_value=True
        ), mock.patch.object(gb.os, "access", return_value=True), mock.patch.object(
            gb.os, "stat", side_effect=lambda p: fake_st if str(p).endswith("gh") else fake_dir_st
        ), mock.patch.object(gb.os, "lstat", return_value=fake_dir_st), mock.patch.object(
            gb.subprocess, "Popen", return_value=_FakePopen(stdout="tok_conc_777\n")
        ) as mock_conc_popen:
            threads = [threading.Thread(target=lambda: results.append(conc_broker._resolve_token())) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results, ["tok_conc_777"] * 8)
            self.assertEqual(mock_conc_popen.call_count, 1)

        broker_401 = gb.GitHubHostBroker(transport=lambda *_a: (401, {"message": "bad"}))
        broker_401._cached_gh_token = "tok_stale"
        broker_401._cached_gh_token_until = 9e18
        with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False):
            status, _ = broker_401._request_json("GET", "/repos/AutomatestHQ/chaos-control")
        self.assertEqual(status, 401)
        self.assertEqual(broker_401._cached_gh_token, "")


if __name__ == "__main__":
    unittest.main()
