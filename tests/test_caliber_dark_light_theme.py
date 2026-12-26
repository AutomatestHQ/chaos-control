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
                "android-app/src/main/res/values/styles.xml",
                "android-app/src/main/res/values-night/styles.xml",
                "desktop-agent/guide_hud.py",
                "docs/brand/bridge-architecture.svg",
                "docs/brand/lockup-dark.svg",
            ):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)
            self.assertEqual(gate.check_repo(root), [])

            ma_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
            orig_ma = ma_p.read_text(encoding="utf-8")
            for bad_ma in (
                orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", ""),
                orig_ma.replace("if (p.dark) {", "if (!p.dark) {"),
                orig_ma.replace("if (p.dark) {", "if (false) {"),
                orig_ma.replace("Math.max(1, dp(1))", "0"),
                orig_ma.replace("Math.max(1, dp(1))", "dpPx(b.getContext(), 0.1f)"),
                orig_ma.replace("b.setBackground(gd);", "gd.setStroke(0, 0);\n        b.setBackground(gd);"),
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
                    "b.setBackground(gd);",
                    "b.setBackground(gd);\n        b.setBackground(null);",
                ),
                orig_ma.replace(
                    "if (p.dark) {\n            gd.setStroke(Math.max(1, dp(1)), p.border);\n        }",
                    'String fake = """\n            gd.setStroke(Math.max(1, dp(1)), p.border);\n            """;',
                ),
            ):
                ma_p.write_text(bad_ma, encoding="utf-8")
                self.assertTrue(any("stylePrimaryButton" in e for e in gate.check_repo(root)), f"bypass missed: {bad_ma[:80]}")
            # String literal containing braces/comments inside stylePrimaryButton must not corrupt extraction.
            ma_p.write_text(
                orig_ma.replace(
                    "private void stylePrimaryButton(Button b, ThemePalette p) {",
                    'private void stylePrimaryButton(Button b, ThemePalette p) {\n        String probe = "} // {";',
                ),
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])
            ma_p.write_text(orig_ma, encoding="utf-8")

            gm_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java"
            orig_gm = gm_p.read_text(encoding="utf-8")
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
            gm_p.write_text(orig_gm, encoding="utf-8")

            tp_p = root / "android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java"
            orig_tp = tp_p.read_text(encoding="utf-8")
            tp_p.write_text(
                orig_tp.replace(
                    "0xFF181D27, 0xFF475569, 0xFFC4162A, 0xFFFFFFFF,",
                    "0xFF181D27, 0xFF475569, 0xFFCBD5E1, 0xFFFFFFFF,",
                ),
                encoding="utf-8",
            )
            tp_errs = gate.check_repo(root)
            self.assertTrue(any("light.accentPrimary/bgCard" in e for e in tp_errs))
            self.assertTrue(any("light.accentPrimary/bgPage" in e for e in tp_errs))
            self.assertTrue(any("light.accentPrimary/hudPillBgWorst" in e for e in tp_errs))
            tp_p.unlink()
            self.assertTrue(any("ThemePalette.java" in e for e in gate.check_repo(root)))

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
        if (l.bgPage != 0xFFF2F7FC || l.textPrimary != 0xFF181D27) throw new AssertionError("bad light wash/ink");
        if (l.hudPillBg != 0xF2FFFFFF || l.hudPillFg != 0xFF181D27) throw new AssertionError("bad light hud pill");
        if (d.hudPillBg != 0xEE0F172A || d.hudPillFg != 0xFFFFFFFF) throw new AssertionError("bad dark hud pill");
        if (d.ctBtnBg != 0xFF1E293B) throw new AssertionError("dark ctBtnBg must be obsidian #1E293B");
        System.out.printf("DARK=%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X%n",
            d.bgPage & 0xFFFFFF, d.consoleFg & 0xFFFFFF, d.bgConsole & 0xFFFFFF,
            d.btnSecondaryFg & 0xFFFFFF, d.btnSecondaryBg & 0xFFFFFF, d.btnSecondaryStroke & 0xFFFFFF,
            d.ctBtnFg & 0xFFFFFF, d.ctBtnBg & 0xFFFFFF, d.ctBtnStroke & 0xFFFFFF,
            d.hudPillFg & 0xFFFFFF, d.hudPillBg & 0xFFFFFF, d.hudLabelStroke & 0xFFFFFF);
        System.out.printf("LIGHT=%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X,%06X%n",
            l.bgPage & 0xFFFFFF, l.consoleFg & 0xFFFFFF, l.bgConsole & 0xFFFFFF,
            l.btnSecondaryFg & 0xFFFFFF, l.btnSecondaryBg & 0xFFFFFF, l.btnSecondaryStroke & 0xFFFFFF,
            l.ctBtnFg & 0xFFFFFF, l.ctBtnBg & 0xFFFFFF, l.ctBtnStroke & 0xFFFFFF,
            l.hudPillFg & 0xFFFFFF, l.hudPillBg & 0xFFFFFF, l.hudLabelStroke & 0xFFFFFF);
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
                bg_page, c_fg, c_bg, s_fg, s_bg, s_st, ct_fg, ct_bg, ct_st, h_fg, h_bg, h_st = parsed[mode]
                self.assertGreaterEqual(_contrast(c_fg, c_bg), 4.5, f"{mode} console contrast")
                self.assertGreaterEqual(_contrast(s_fg, s_bg), 4.5, f"{mode} secondary button contrast")
                self.assertGreaterEqual(_contrast(s_st, s_bg), 3.0, f"{mode} secondary button stroke SC 1.4.11")
                self.assertGreaterEqual(_contrast(ct_fg, ct_bg), 4.5, f"{mode} CT button contrast")
                if mode == "LIGHT":
                    self.assertGreaterEqual(_contrast(ct_bg, bg_page), 3.0)
                self.assertGreaterEqual(_contrast(ct_st, bg_page), 3.0, f"{mode} CT button outer stroke vs page SC 1.4.11")
                self.assertGreaterEqual(_contrast(h_fg, h_bg), 4.5, f"{mode} HUD pill contrast")
                self.assertGreaterEqual(_contrast(h_st, h_bg), 3.0, f"{mode} HUD pill stroke SC 1.4.11")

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
        self.assertIn(".card { fill: #162033;", arch)
        self.assertIn(".badge-navy { fill: #1E293B;", arch)
        self.assertIn("v4.0.3", arch)
        self.assertIn("code 38", arch)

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
