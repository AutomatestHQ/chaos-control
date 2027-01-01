#!/usr/bin/env python3
"""Contract tests for Caliber v2.0 mature visual restraint, 3-size type & dismissible overlays (#325)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
ALLOWED_CHROME_SP = {14.0, 12.5, 11.0}


class CaliberV2Restraint325Tests(unittest.TestCase):
    def test_main_activity_chrome_typography_uses_3_size_scale(self) -> None:
        src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")

        total_make_text_sites = len(re.findall(r"(?<![A-Za-z0-9_.])makeText\(", src)) - 1  # exclude def
        make_text_calls = re.findall(
            r"(?<![A-Za-z0-9_.])makeText\(((?:(?!makeText\().)*?),\s*([0-9]+(?:\.[0-9]+)?)f?,\s*(?:true|false)\s*,\s*(?:true|false)\s*\)",
            src,
            flags=re.S,
        )
        self.assertEqual(len(make_text_calls), total_make_text_sites, "Unparsed makeText() call site")
        self.assertGreaterEqual(len(make_text_calls), 24)
        for text_arg, size_str in make_text_calls:
            size = float(size_str)
            if '"Chaos Control"' in text_arg:
                self.assertEqual(size, 24.0, "Display title should stay 24sp")
                continue
            self.assertIn(size, ALLOWED_CHROME_SP, f"Off-scale makeText({size}) for {text_arg.strip()[:60]}")

        set_size_calls = re.findall(r"setTextSize\(\s*(?:TypedValue\.COMPLEX_UNIT_SP\s*,\s*)?([0-9]+(?:\.[0-9]+)?)f?\s*\)", src)
        self.assertGreaterEqual(len(set_size_calls), 10)
        for size_str in set_size_calls:
            self.assertIn(float(size_str), ALLOWED_CHROME_SP, f"Off-scale MainActivity setTextSize({size_str})")

    def test_guide_overlay_typography_and_dismiss_control(self) -> None:
        src = (JAVA_DIR / "ChaosGuideOverlayManager.java").read_text(encoding="utf-8")

        set_size_calls = re.findall(
            r"setTextSize\(\s*(?:TypedValue\.COMPLEX_UNIT_SP\s*,\s*)?([0-9]+(?:\.[0-9]+)?)f?(?:\s*\*\s*density)?\s*\)",
            src,
        )
        self.assertEqual(len(set_size_calls), 2)
        for size_str in set_size_calls:
            self.assertIn(float(size_str), ALLOWED_CHROME_SP, f"Off-scale Guide setTextSize({size_str})")

        for required in (
            'pill.setText("✕ Stop Guide");',
            'pill.setContentDescription("Close Guide overlay");',
            "pill.setSingleLine(true);",
            "pill.setEllipsize(TextUtils.TruncateAt.END);",
            "info.setClassName(Button.class.getName());",
            "dpPx(appCtx, 40f)",
            "pill.setMinHeight(minTouchPx);",
            "pill.setMinimumHeight(minTouchPx);",
            "pill.setMinWidth(minTouchPx);",
            "pill.setMinimumWidth(minTouchPx);",
            "int strokeColor = pal.dark ? pal.hudLabelStroke : pal.accentPrimary;",
        ):
            self.assertIn(required, src)

    def test_main_activity_hairlines_dialogs_and_preserved_boundaries(self) -> None:
        src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")

        # Calm neutral 1dp hairline borders for decorative containers (no banned hexes).
        self.assertIn("DARK_HAIRLINE_BORDER = 0xFF293548;", src)
        self.assertIn("LIGHT_HAIRLINE_BORDER = 0xFFCBD5E1;", src)
        self.assertIn("return p.dark ? DARK_HAIRLINE_BORDER : LIGHT_HAIRLINE_BORDER;", src)
        self.assertEqual(src.count("hairlineBorder(p)"), 2)  # fleet box + applyThemeInPlace
        self.assertNotIn("334155", src.upper())
        self.assertNotIn("005596", src.upper())

        # Every AlertDialog uses newThemedDialogBuilder + buildDialogHeader with explicit ✕ >= 40dp (Pair, Rename, Fleet Updater #438).
        self.assertEqual(src.count("new AlertDialog.Builder("), 1)
        self.assertEqual(src.count("newThemedDialogBuilder(p)"), 3)
        self.assertEqual(src.count("buildDialogHeader("), 4)  # 1 definition + 3 dialog call sites
        self.assertEqual(src.count(".setCustomTitle(titleHeader)"), 3)
        self.assertEqual(src.count("dialogRef[0].dismiss();"), 3)
        for required in (
            'closeBtn.setText("✕");',
            'closeBtn.setContentDescription("Close dialog");',
            "closeBtn.setIncludeFontPadding(false);",
            "header.setPaddingRelative(",
            "titleView.setPaddingRelative(",
            "int sizePx = dp(48);",
            "closeBtn.setMinWidth(sizePx);",
            "closeBtn.setMinimumWidth(sizePx);",
            "closeBtn.setMinHeight(sizePx);",
            "closeBtn.setMinimumHeight(sizePx);",
            "private boolean advancedExpanded = false;",
            "advancedSyncedContainer.setVisibility(View.GONE);",
            "Advanced ▸",
            "styleSwitch(allowMainSwitch, p);",
            'pill.setText(p.dark ? "● " + safe : safe);',
            "gd.setStroke(Math.max(1, dp(1)), p.border);",
            '"Shizuku Bound");\n            styleSecondaryButton(grantShizukuBtn, p);',
            '"Stop Agent Relay");\n            styleSecondaryButton(connectToggleBtn, p);',
            '"Grant Shizuku");\n            stylePrimaryButton(grantShizukuBtn, p);',
            '"Start Agent Relay");\n            stylePrimaryButton(connectToggleBtn, p);',
        ):
            self.assertIn(required, src)


if __name__ == "__main__":
    unittest.main()
