#!/usr/bin/env python3
"""Cross-platform contract & runtime tests for Caliber Design System v2.1 (#338)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_PKG_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
CALIBER_JAVA_DIR = JAVA_PKG_DIR / "ui/caliber"
SWIFT_PATH = REPO_ROOT / "ios-companion-app/ChaosControlIOS/UI/Caliber/CaliberControlKit.swift"
DESKTOP_KIT_PATH = REPO_ROOT / "desktop-agent/caliber_desktop_kit.py"
CI_GATE_PATH = REPO_ROOT / "scripts/ci/check_caliber_v21_motion_and_ux_laws.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rel_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")[-6:]
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_luminance(fg), _rel_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


class CaliberV21CrossPlatformKitTests(unittest.TestCase):
    def test_android_java_motion_kit_and_theme_palette_runtime(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac required")
        self.assertIsNotNone(java, "java required")
        with tempfile.TemporaryDirectory(prefix="cc-caliber21-test-") as td:
            td_p = Path(td)
            harness = td_p / "CaliberV21Harness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;

import java.util.List;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentId;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentState;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec.LawId;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec.MotionContext;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec.MotionTiming;

public final class CaliberV21Harness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        // All 10 laws [11]..[20].
        check(LawId.values().length == 10, "expected 10 motion/UX laws");
        check(CaliberMotionSpec.PRODUCTION_TUNER_ENABLED == false, "prod tuner must be false");

        MotionTiming pulse = CaliberMotionSpec.confirmPulse(false);
        check(pulse.isValid() && pulse.durationMs > 0 && pulse.durationMs <= 380, "confirmPulse active");
        check(CaliberMotionSpec.confirmPulse(true).durationMs == 0, "confirmPulse reduced");
        check(CaliberMotionSpec.sharedElementMorph(false).isValid(), "sharedElementMorph valid");
        check(CaliberMotionSpec.opticalIconSwap(false).isValid(), "opticalIconSwap valid");
        check(CaliberMotionSpec.maskedDirectionalReveal(false).isValid(), "maskedDirectionalReveal valid");
        check(CaliberMotionSpec.stagedFocusScrim(false).isValid(), "stagedFocusScrim valid");
        check(CaliberMotionSpec.frequencyZeroGate(MotionContext.AUDIT_RECEIPT_SCROLL, false) == 0, "audit scroll 0ms");
        check(CaliberMotionSpec.frequencyZeroGate(MotionContext.FLEET_TO_INSPECTOR, true) == 0, "reduced motion 0ms");

        // Exact RubberBandBoundary formula d' = (0.55 * |d| * R) / (|d| + 0.55 * R).
        double rbPos = CaliberMotionSpec.rubberBandBoundary(100.0, 400.0);
        double expected = (0.55 * 100.0 * 400.0) / (100.0 + 0.55 * 400.0);
        check(Math.abs(rbPos - expected) < 1e-9, "rubberBand positive mismatch");
        check(Math.abs(CaliberMotionSpec.rubberBandBoundary(-100.0, 400.0) + expected) < 1e-9, "rubberBand negative mismatch");
        check(CaliberMotionSpec.rubberBandBoundary(100.0, 0.0) == 0.0, "rubberBand zero dim");

        // Fitts, Hick, Doherty, Cold-Start, 320px/375px guards.
        check(!CaliberMotionSpec.validateFittsTargetDp(47), "47dp must fail");
        check(CaliberMotionSpec.validateFittsTargetDp(48), "48dp must pass");
        check(!CaliberMotionSpec.isDestructiveSeparatedOppositeApprove(true, true, false), "unsplit destructive must fail");
        check(CaliberMotionSpec.isDestructiveSeparatedOppositeApprove(true, true, true), "split destructive must pass");
        check(CaliberMotionSpec.validatePrimaryCtaCount(1), "1 CTA must pass");
        check(!CaliberMotionSpec.validatePrimaryCtaCount(2), "2 CTAs must fail");
        check(CaliberMotionSpec.validateDohertyBudget(100, 380), "100/380 budget pass");
        check(!CaliberMotionSpec.validateDohertyBudget(101, 380), "101ms ack must fail");
        check(!CaliberMotionSpec.validateDohertyBudget(100, 381), "381ms settle must fail");
        check(CaliberMotionSpec.validateColdStartBudget(0, 400), "cold start 0/400 pass");
        check(!CaliberMotionSpec.allowsHorizontalOverflow(320), "320px no overflow");

        // 12 x 8 component matrix in light and dark.
        check(ComponentId.values().length == 12, "expected 12 components");
        check(ComponentState.values().length == 8, "expected 8 states");
        check(CaliberComponentKit.validateStateCoverage(false), "light coverage");
        check(CaliberComponentKit.validateStateCoverage(true), "dark coverage");

        CaliberComponentKit.Tokens dt = CaliberComponentKit.tokens(true);
        CaliberComponentKit.Tokens lt = CaliberComponentKit.tokens(false);
        check(dt.bgL0Page == 0xFF0F172A && dt.bgL1Card == 0xFF162033 && dt.bgL2Elevated == 0xFF1E293B, "dark surfaces");
        check(dt.border == 0xFF64748B && dt.primaryCta == 0xFFE11D48, "dark border & CTA");
        check(lt.bgL0Page == 0xFFFFFFFF && lt.bgL1Card == 0xFFF8FAFC && lt.bgL2Elevated == 0xFFF1F5F9, "light surfaces");
        check(lt.border == 0xFF526378 && lt.primaryCta == 0xFFC4162A, "light border & CTA");

        // ThemePalette Caliber v2.1 helpers.
        check(ThemePalette.dark().elevatedSurface() == 0xFF1E293B, "ThemePalette dark L2");
        check(ThemePalette.light().elevatedSurface() == 0xFFF1F5F9, "ThemePalette light L2");
        check(ThemePalette.primaryCta(true) == 0xFFE11D48, "ThemePalette dark CTA");
        check(ThemePalette.primaryCta(false) == 0xFFC4162A, "ThemePalette light CTA");
        check(ThemePalette.ANDROID_FITTS_MIN_DP == 48, "ThemePalette Fitts 48dp");
        check(ThemePalette.shouldCollapseMotion(true, false), "high-freq collapses");
        check(ThemePalette.shouldCollapseMotion(false, true), "reduced collapses");
        check(!ThemePalette.shouldCollapseMotion(false, false), "normal animates");

        for (boolean dark : new boolean[]{false, true}) {
            List<ComponentSpec> specs = CaliberComponentKit.allSpecs(dark);
            check(specs.size() == 96, "expected 96 specs");
            for (ComponentSpec s : specs) {
                if (s.state != ComponentState.DISABLED && s.state != ComponentState.LOADING) {
                    System.out.printf("PAIR=%s,%s,%s,#%06X,#%06X%n",
                        dark ? "dark" : "light", s.id.symbol, s.state.key,
                        s.fgArgb & 0xFFFFFF, s.bgArgb & 0xFFFFFF);
                }
            }
        }
        System.out.println("JAVA_OK=1");
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            cmd = [
                javac,
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-d",
                str(cls_dir),
                str(CALIBER_JAVA_DIR / "CaliberMotionSpec.java"),
                str(CALIBER_JAVA_DIR / "CaliberComponentKit.java"),
                str(JAVA_PKG_DIR / "ThemePalette.java"),
                str(harness),
            ]
            comp = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            run = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.CaliberV21Harness"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("JAVA_OK=1", run.stdout)
            pair_count = 0
            for line in run.stdout.splitlines():
                if line.startswith("PAIR="):
                    theme, cid, state, fg, bg = line.split("=", 1)[1].split(",")
                    ratio = _contrast_ratio(fg, bg)
                    self.assertGreaterEqual(ratio, 4.5, f"{theme} {cid}.{state}: {fg} on {bg} = {ratio:.2f}:1")
                    pair_count += 1
            self.assertEqual(pair_count, 2 * 12 * 6)

    def test_ios_swift_parity_contract(self) -> None:
        src = SWIFT_PATH.read_text(encoding="utf-8")
        for token in (
            'caliberVersion: String = "2.1"',
            'dataGeometry: String = "caliber-v1"',
            "rubberBandConstant: Double = 0.55",
            "iosFittsMinPt: Double = 44.0",
            "dynamicTypeMaxScale: Double = 2.0",
            "minCompactWidthPt: Double = 320.0",
            "productionTunerEnabled: Bool = false",
            "bgL0PageHex: 0x0F172A",
            "bgL1CardHex: 0x162033",
            "bgL2ElevatedHex: 0x1E293B",
            "borderHex: 0x64748B",
            "bgL0PageHex: 0xFFFFFF",
            "bgL1CardHex: 0xF8FAFC",
            "bgL2ElevatedHex: 0xF1F5F9",
            "primaryCtaHex: 0xC4162A",
            "primaryCtaHex: 0xE11D48",
            "kMonospacedNumbersSelector",
            "kSlashedZeroOnSelector",
            "ViewThatFits",
            ".spring(duration:",
            "UIAccessibility.isReduceMotionEnabled",
            "accessibilityReduceMotion",
        ):
            self.assertIn(token, src)
        self.assertNotIn("\u2014", src)
        self.assertNotIn("#E1" + "1D48", src)

    def test_desktop_kit_runtime_surfaces_and_tuner_strip(self) -> None:
        mod = _load_module("caliber_desktop_kit_test", DESKTOP_KIT_PATH)
        self.assertFalse(mod.PRODUCTION_TUNER_ENABLED)
        with self.assertRaises(ValueError):
            mod.DevTunerConfig(production_enabled=True).assert_release_safe()

        expected_rb = (0.55 * 100.0 * 400.0) / (100.0 + 0.55 * 400.0)
        self.assertAlmostEqual(mod.rubber_band_boundary(100.0, 400.0), expected_rb, places=9)
        self.assertAlmostEqual(mod.rubber_band_boundary(-100.0, 400.0), -expected_rb, places=9)
        self.assertEqual(mod.rubber_band_boundary(50.0, 0.0), 0.0)
        self.assertEqual(mod.resolve_motion_duration_ms("SharedElementMorph", reduced_motion=True), 0)
        self.assertEqual(mod.resolve_motion_duration_ms("SharedElementMorph", high_frequency=True), 0)

        for plat in ("linux", "windows", "macos"):
            for mode in ("light", "dark"):
                tray = mod.build_tray_surface_spec(mode, platform=plat, os_theme=mode)
                mesh = mod.build_fleet_mesh_switcher_spec(
                    [{"id": "d1", "label": "Node 1", "spki_pin": "00112233", "online": True}],
                    mode,
                    platform=plat,
                    os_theme=mode,
                )
                hud = mod.build_guide_hud_surface_spec(mode, platform=plat, os_theme=mode)
                for surf in (tray, mesh, hud):
                    self.assertEqual(mod.validate_desktop_surface(surf), [])
                self.assertEqual(mesh["list_scroll_duration_ms"], 0)
                self.assertTrue(hud["click_through"])
                self.assertFalse(hud["focus_stolen"])

        leaked = {"data_geometry": "caliber-v1", "dev_tuner": {"x": 1}, "production_enabled": True}
        stripped = mod.strip_dev_tuner(leaked, release_build=True)
        self.assertNotIn("dev_tuner", stripped)
        self.assertFalse(stripped["production_enabled"])

    def test_ci_gate_passes_and_fails_closed_on_mutations(self) -> None:
        gate = _load_module("caliber_v21_ci_gate_test", CI_GATE_PATH)
        self.assertEqual(gate.check_repo(REPO_ROOT), [])

        with tempfile.TemporaryDirectory(prefix="cc-caliber21-mut-") as td:
            root = Path(td)
            for rel in gate.TARGET_FILES:
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)
            self.assertEqual(gate.check_repo(root, run_javac=False), [])

            mut_targets = [
                (gate.TARGET_FILES[0], "public static final double RUBBER_BAND_CONSTANT = 0.55d;", "0xFF" + "F2F7FC", "F2F7FC"),
                (gate.TARGET_FILES[0], "0.97d", "scale(0)", "scale(0)"),
                (gate.TARGET_FILES[1], "0xFF1E293B", "0xFF" + "0B1220", "0B1220"),
                (gate.TARGET_FILES[3], "0xE11D48", "#" + "E11D48", "allowed only in .java/.py"),
                (gate.TARGET_FILES[4], '"#1E293B"', '"#' + 'FFB547"', "FFB547"),
                (gate.TARGET_FILES[4], "DESKTOP_FITTS_MIN_PX = 36", "height = 100vh", "100vh"),
                (gate.TARGET_FILES[4], 'TEXT_ALIGN_PROSE = "start"', 'CSS = "a:hover { color: red; }"', ":hover"),
                (gate.TARGET_FILES[4], 'CALIBER_VERSION = "2.1"', 'CALIBER_VERSION = "2.1" \u2014 x', "U+2014"),
                (gate.TARGET_FILES[4], "PRODUCTION_TUNER_ENABLED = False", "PRODUCTION_TUNER_ENABLED = True", "PRODUCTION_TUNER_ENABLED"),
                (gate.TARGET_FILES[4], "Pure Python stdlib", "leaked " + "dial" + "kit", "dial" + "kit"),
            ]
            for rel, needle, repl, expected_substr in mut_targets:
                fp = root / rel
                orig = fp.read_text(encoding="utf-8")
                self.assertIn(needle, orig, f"missing mutation needle in {rel}: {needle}")
                fp.write_text(orig.replace(needle, repl, 1), encoding="utf-8")
                errs = gate.check_repo(root, run_javac=False)
                fp.write_text(orig, encoding="utf-8")
                self.assertTrue(
                    any(expected_substr in e for e in errs),
                    f"Mutation {repl!r} in {rel} did not trigger {expected_substr!r}; got {errs}",
                )


if __name__ == "__main__":
    unittest.main()
