#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit + pure-JDK behavioral tests for:
1. LiveScreenMirrorActivity screenshot allowance (no local FLAG_SECURE while preserving remote
   SECURE_SURFACE_PROTECTED handling + epoch race guard), two-finger viewport pan + focal
   pinch-to-zoom (1x..4x), stray-lift suppression, and exact inverse coordinate mapping.
2. #380 MainActivity applyDevicesSnapshotFromJson / isSelfMobileSnapshotEntry guards preserving
   both secondary (op13) and primary (phone) mobile nicknames against single-mobile overwrites
   and split-identity spoofing.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"


class MirrorScreenshotPanZoomAndNick380Tests(unittest.TestCase):
    def test_01_live_mirror_allows_local_screenshots_and_preserves_remote_flag_secure_handling(self) -> None:
        mirror_src = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")

        # Must NOT block local screenshots on the viewer window.
        self.assertNotIn("addFlags(WindowManager.LayoutParams.FLAG_SECURE)", mirror_src)
        self.assertNotIn("setFlags(WindowManager.LayoutParams.FLAG_SECURE", mirror_src)
        self.assertNotIn("WindowManager.LayoutParams.FLAG_SECURE", mirror_src)

        # Must preserve remote-host SECURE_SURFACE_PROTECTED handling + decode-race epoch guard.
        self.assertIn('"SECURE_SURFACE_PROTECTED".equals(state)', mirror_src)
        self.assertIn("Remote window is FLAG_SECURE protected (0 fps).", mirror_src)
        self.assertIn("secureSurfaceEpoch.incrementAndGet();", mirror_src)
        self.assertIn("secureSurfaceEpoch.get() == frameEpoch", mirror_src)

    def test_02_live_mirror_canvas_container_touch_pan_zoom_and_caliber_reset_wiring(self) -> None:
        mirror_src = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")

        # Touch listener must live on untransformed canvasContainer (zero transform-feedback jitter).
        self.assertIn("canvasContainer.setClipChildren(true);", mirror_src)
        self.assertIn("canvasContainer.setOnTouchListener(this::handleCanvasTouch);", mirror_src)
        self.assertIn("canvasOverlay.setClickable(true);", mirror_src)
        self.assertNotIn("frameView.setOnTouchListener(", mirror_src)
        self.assertIn("scaleDetector.setQuickScaleEnabled(false);", mirror_src)

        # Viewport state, pure-Java static helpers, and Caliber v2.1 1x reset control.
        for token in (
            "MIN_ZOOM_SCALE",
            "MAX_ZOOM_SCALE",
            "private float panX = 0f;",
            "private float panY = 0f;",
            "private boolean multiTouchGestureActive = false;",
            "private float lastTwoFingerX = 0f;",
            "private float lastTwoFingerY = 0f;",
            "static float computeClampedPan(float rawPan, float contentExtent, float viewExtent, float scale)",
            "static float computeFocalPanAfterScale(",
            "static float inverseMapContainerToFrameCoord(",
            'zoomResetBtn = makeToolButton("1x", fittsMinPx, v -> resetViewportZoomAndPan());',
            "zoomResetBtn.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);",
            "b.setMinimumWidth(minHeightPx);",
            "modBar.addView(zoomResetBtn);",
            "MotionEvent.ACTION_POINTER_DOWN",
            "MotionEvent.ACTION_POINTER_UP",
            "frameView.setTranslationX(panX);",
            "frameView.setTranslationY(panY);",
            "MirrorViewportMath.mapContainerPointToNormalized(",
        ):
            self.assertIn(token, mirror_src, f"Missing expected wiring token: {token}")

        # Verify ACTION_POINTER_UP keeps multiTouchGestureActive true and ACTION_UP swallows multi-touch lift.
        ptr_up_idx = mirror_src.index("if (action == MotionEvent.ACTION_POINTER_UP)")
        cancel_idx = mirror_src.index("if (action == MotionEvent.ACTION_CANCEL)", ptr_up_idx)
        ptr_up_block = mirror_src[ptr_up_idx:cancel_idx]
        self.assertIn("multiTouchGestureActive = true;", ptr_up_block)
        self.assertIn("return true;", ptr_up_block)

        up_idx = mirror_src.index("if (action == MotionEvent.ACTION_UP)", cancel_idx)
        guard_idx = mirror_src.index("if (longPressFired)", up_idx)
        up_guard_block = mirror_src[up_idx:guard_idx]
        self.assertIn("if (multiTouchGestureActive || scalingActive)", up_guard_block)
        self.assertIn("multiTouchGestureActive = false;", up_guard_block)
        self.assertIn("return true;", up_guard_block)

    def test_03_jdk_mirror_viewport_math_focal_zoom_pan_clamp_and_inverse_mapping(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        math_java = JAVA_DIR / "MirrorViewportMath.java"
        self.assertTrue(math_java.is_file(), f"Missing {math_java}")

        driver_src = r"""
package org.automatest.chaoscontrol;

public final class MirrorViewportMathDriver {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void checkNear(double actual, double expected, double eps, String msg) {
        if (Math.abs(actual - expected) > eps) {
            throw new AssertionError(msg + ": actual=" + actual + " expected=" + expected);
        }
    }

    public static void main(String[] args) {
        // 1. Scale clamping (1.0x .. 4.0x) + non-finite guard
        checkNear(MirrorViewportMath.clampScale(0.25f), 1.0f, 1e-6, "min clamp");
        checkNear(MirrorViewportMath.clampScale(1.0f), 1.0f, 1e-6, "1x exact");
        checkNear(MirrorViewportMath.clampScale(2.75f), 2.75f, 1e-6, "mid scale");
        checkNear(MirrorViewportMath.clampScale(9.5f), 4.0f, 1e-6, "max clamp");
        checkNear(MirrorViewportMath.clampScale(Float.NaN), 1.0f, 1e-6, "NaN scale");
        checkNear(MirrorViewportMath.clampScale(Float.POSITIVE_INFINITY), 1.0f, 1e-6, "Inf scale");

        // 2. Clamped pan on 1080x1920 portrait canvas displaying 16:9 letterboxed 1080x607.5 frame
        float viewW = 1080f;
        float viewH = 1920f;
        float contentW = 1080f;
        float contentH = 607.5f;
        float contentLeft = 0f;
        float contentTop = (viewH - contentH) * 0.5f; // 656.25f
        float pivotX = viewW * 0.5f; // 540f
        float pivotY = viewH * 0.5f; // 960f

        // At 1.0x, pan always resets to 0f (auto-center).
        checkNear(MirrorViewportMath.computeClampedPan(250f, contentW, viewW, 1.0f), 0f, 1e-6, "1x panX=0");
        checkNear(MirrorViewportMath.computeClampedPan(-250f, contentH, viewH, 1.0f), 0f, 1e-6, "1x panY=0");

        // At 2.0x: horizontal maxPan = (1080*2 - 1080)*0.5 = 540; vertical content*2 = 1215 < 1920 -> maxPanY = 0
        checkNear(MirrorViewportMath.computeClampedPan(999f, contentW, viewW, 2.0f), 540f, 1e-5, "2x clamp +maxX");
        checkNear(MirrorViewportMath.computeClampedPan(-999f, contentW, viewW, 2.0f), -540f, 1e-5, "2x clamp -maxX");
        checkNear(MirrorViewportMath.computeClampedPan(123f, contentH, viewH, 2.0f), 0f, 1e-5, "2x clamp Y fits");

        // At 4.0x: horizontal maxPan = 1620; vertical maxPan = (607.5*4 - 1920)*0.5 = 255
        checkNear(MirrorViewportMath.computeClampedPan(2000f, contentW, viewW, 4.0f), 1620f, 1e-4, "4x clamp +maxX");
        checkNear(MirrorViewportMath.computeClampedPan(500f, contentH, viewH, 4.0f), 255f, 1e-4, "4x clamp +maxY");
        checkNear(MirrorViewportMath.computeClampedPan(-500f, contentH, viewH, 4.0f), -255f, 1e-4, "4x clamp -maxY");
        checkNear(MirrorViewportMath.computeClampedPan(Float.NaN, contentW, viewW, 2.0f), 0f, 1e-6, "NaN pan");

        // 3. Simultaneous two-finger pan + focal pinch invariance (pan delta applied before focal scale)
        float f0X = 720f;
        float f0Y = 850f;
        float dFX = 85f;
        float dFY = -40f;
        float f1X = f0X + dFX;
        float f1Y = f0Y + dFY;
        float s0 = 1.5f;
        float s1 = 2.7f;
        float p0X = 110f;
        float p0Y = -30f;
        float frameUnderF0X = MirrorViewportMath.inverseMapContainerToFrameCoord(f0X, pivotX, p0X, s0);
        float frameUnderF0Y = MirrorViewportMath.inverseMapContainerToFrameCoord(f0Y, pivotY, p0Y, s0);
        // Step A: apply centroid pan delta; Step B: apply focal scale around new centroid F1
        float p1X = MirrorViewportMath.computeFocalPanAfterScale(p0X + dFX, f1X, pivotX, s0, s1);
        float p1Y = MirrorViewportMath.computeFocalPanAfterScale(p0Y + dFY, f1Y, pivotY, s0, s1);
        float frameUnderF1X = MirrorViewportMath.inverseMapContainerToFrameCoord(f1X, pivotX, p1X, s1);
        float frameUnderF1Y = MirrorViewportMath.inverseMapContainerToFrameCoord(f1Y, pivotY, p1Y, s1);
        checkNear(frameUnderF1X, frameUnderF0X, 1e-4, "simultaneous pinch+pan keeps X pinned under centroid");
        checkNear(frameUnderF1Y, frameUnderF0Y, 1e-4, "simultaneous pinch+pan keeps Y pinned under centroid");

        // Clamp after two-finger drag at 4.0x
        float panX = MirrorViewportMath.computeClampedPan(p1X + 140f, contentW, viewW, 4.0f);
        float panY = MirrorViewportMath.computeClampedPan(p1Y - 60f, contentH, viewH, 4.0f);
        check(Math.abs(panX) <= 1620.001f, "panX within bounds after two-finger drag");
        check(Math.abs(panY) <= 255.001f, "panY within bounds after two-finger drag");

        // 4. Exact zoomed+panned inverse mapping round-trip across remote normalized grid [0, 1]^2
        float[][] testConfigs = new float[][]{
            {1.0f, 0f, 0f},
            {2.0f, 320f, 0f},
            {2.5f, -410f, 0f},
            {4.0f, 900f, -180f},
            {4.0f, -1620f, 255f},
        };
        double[] samples = new double[]{0.0, 0.15, 0.5, 0.82, 1.0};
        for (float[] cfg : testConfigs) {
            float sc = cfg[0];
            float px = cfg[1];
            float py = cfg[2];
            for (double nx : samples) {
                for (double ny : samples) {
                    float frameX = contentLeft + (float) (nx * contentW);
                    float frameY = contentTop + (float) (ny * contentH);
                    float containerX = pivotX + (frameX - pivotX) * sc + px;
                    float containerY = pivotY + (frameY - pivotY) * sc + py;
                    double[] mapped = MirrorViewportMath.mapContainerPointToNormalized(
                            containerX, containerY, pivotX, pivotY, px, py, sc,
                            contentLeft, contentTop, contentW, contentH);
                    check(mapped != null, "mapped must be non-null");
                    checkNear(mapped[0], nx, 1e-4, "inverse nx round-trip sc=" + sc);
                    checkNear(mapped[1], ny, 1e-4, "inverse ny round-trip sc=" + sc);
                }
            }
        }

        // 5. Out-of-bounds tap clamping to [0, 1] + non-finite contentLeft/contentTop guard
        double[] oobLow = MirrorViewportMath.mapContainerPointToNormalized(
                -500f, -500f, pivotX, pivotY, 0f, 0f, 1.0f, contentLeft, contentTop, contentW, contentH);
        check(oobLow != null, "oobLow non-null");
        checkNear(oobLow[0], 0.0, 1e-6, "oobLow clamps X to 0");
        checkNear(oobLow[1], 0.0, 1e-6, "oobLow clamps Y to 0");

        double[] oobHigh = MirrorViewportMath.mapContainerPointToNormalized(
                5000f, 5000f, pivotX, pivotY, 0f, 0f, 1.0f, contentLeft, contentTop, contentW, contentH);
        check(oobHigh != null, "oobHigh non-null");
        checkNear(oobHigh[0], 1.0, 1e-6, "oobHigh clamps X to 1");
        checkNear(oobHigh[1], 1.0, 1e-6, "oobHigh clamps Y to 1");

        check(MirrorViewportMath.mapContainerPointToNormalized(
                540f, 960f, pivotX, pivotY, 0f, 0f, 1.0f, Float.NaN, contentTop, contentW, contentH) == null,
                "NaN contentLeft returns null");
        check(MirrorViewportMath.mapContainerPointToNormalized(
                540f, 960f, pivotX, pivotY, 0f, 0f, 1.0f, contentLeft, Float.POSITIVE_INFINITY, contentW, contentH) == null,
                "Inf contentTop returns null");

        // 6. Zooming back out to 1.0x auto-centers pan to (0, 0)
        float resetPanX = MirrorViewportMath.computeClampedPan(
                MirrorViewportMath.computeFocalPanAfterScale(panX, f1X, pivotX, 4.0f, 1.0f),
                contentW, viewW, 1.0f);
        float resetPanY = MirrorViewportMath.computeClampedPan(
                MirrorViewportMath.computeFocalPanAfterScale(panY, f1Y, pivotY, 4.0f, 1.0f),
                contentH, viewH, 1.0f);
        checkNear(resetPanX, 0f, 1e-6, "auto-center X at 1x");
        checkNear(resetPanY, 0f, 1e-6, "auto-center Y at 1x");

        // 7. Zoom button label formatting & degenerate extents/negative scale guards
        check("1x".equals(MirrorViewportMath.formatZoomLabel(1.0f)), "1.0 -> 1x");
        check("1x".equals(MirrorViewportMath.formatZoomLabel(1.05f)), "1.05 -> 1x");
        check("1.1x".equals(MirrorViewportMath.formatZoomLabel(1.06f)), "1.06 -> 1.1x");
        check("1x".equals(MirrorViewportMath.formatZoomLabel(Float.NaN)), "NaN -> 1x");
        check("2.3x".equals(MirrorViewportMath.formatZoomLabel(2.34f)), "2.34 -> 2.3x");
        check("4.0x".equals(MirrorViewportMath.formatZoomLabel(4.0f)), "4.0 -> 4.0x");
        checkNear(MirrorViewportMath.computeClampedPan(100f, 0f, viewW, 2.0f), 0f, 1e-6, "zero contentExtent -> 0");
        checkNear(MirrorViewportMath.computeClampedPan(100f, contentW, 0f, 2.0f), 0f, 1e-6, "zero viewExtent -> 0");
        checkNear(MirrorViewportMath.computeClampedPan(100f, contentW, viewW, -2.0f), 0f, 1e-6, "negative scale -> 0");
        checkNear(MirrorViewportMath.computeFocalPanAfterScale(10f, 200f, 540f, -1.0f, 2.0f), 0f, 1e-6, "negative oldScale -> 0");

        System.out.println("MIRROR_VIEWPORT_MATH_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_mirror_math_") as td:
            root = Path(td)
            src_dir = root / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = root / "classes"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir()
            driver_path = src_dir / "MirrorViewportMathDriver.java"
            driver_path.write_text(driver_src, encoding="utf-8")

            comp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir), str(math_java), str(driver_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")

            run = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.MirrorViewportMathDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("MIRROR_VIEWPORT_MATH_OK", run.stdout)

    def test_04_issue_380_mobile_count_1_fallback_and_self_match_guards(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        main_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        for token in (
            "OwnerPolicy.isSelfMobileSnapshotEntry(",
            "OwnerPolicy.shouldAdoptSingleMobileFallback(",
            'final String localHwModel = (Build.MANUFACTURER + " " + Build.MODEL).trim();',
            "!nick.equalsIgnoreCase(localHwModel)",
            "liveMobileOnline = false;",
            "liveMobileDisconnectedByUser = false;",
        ):
            self.assertIn(token, main_src, f"Missing expected #380 wiring in MainActivity.java: {token}")

        owner_policy_java = JAVA_DIR / "OwnerPolicy.java"
        driver_src = r"""
package org.automatest.chaoscontrol;

public final class SingleMobileFallbackDriver {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    public static void main(String[] args) {
        // 1. Core #380 regression: secondary mobile (op13) polls GET /devices while only 'phone' is online
        //    (mobileCount == 1, devices[] omits subslot_device_id and device_spki_sha256).
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13",
                "sub-op13-001",
                "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
                "OnePlus CPH2655",
                "phone",
                "phone",
                "",
                ""
            ),
            "op13 must NOT be overwritten by phone in mobileCount==1 snapshot"
        );

        // 2. Symmetric reverse of #380: primary mobile ('phone') polls GET /devices while only 'op13' is online.
        //    Must NOT hijack primary 'phone' into 'op13' (with OR without subslot/SPKI)!
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "phone", "sub-phone-001", "11112222", "Samsung SM-S928B",
                "op13", "op13", "", ""
            ),
            "primary phone with subslot/SPKI must NOT be hijacked by sole op13"
        );
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "phone", "", "", "Samsung SM-S928B",
                "op13", "op13", "", ""
            ),
            "primary phone without subslot/SPKI must NOT be hijacked by sole op13"
        );

        // 3. Secondary 'op13' without local subslot/SPKI yet must NOT be overwritten by 'phone'.
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "", "", "OnePlus CPH2655",
                "phone", "phone", "", ""
            ),
            "op13 without subslot must still NOT be overwritten by phone"
        );

        // 4. Explicit subslot disagreement MUST reject.
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "phone", "sub-phone-001", "", "Samsung SM-S928B",
                "op13", "op13", "sub-op13-001", ""
            ),
            "Disagreed subslot_device_id must reject"
        );

        // 5. Explicit SPKI disagreement MUST reject even if subslot matches (no split-identity bypass).
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "sub-op13-001", "aaaa1111", "OnePlus CPH2655",
                "phone", "phone", "sub-op13-001", "bbbb2222"
            ),
            "Disagreed device_spki_sha256 must reject even when subslot matches"
        );

        // 6. Null safety on all arguments.
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(null, null, null, null, null, null, null, null),
            "All-null unconfigured local identity must not throw"
        );
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback("op13", null, null, null, "phone", null, null, null),
            "Null fields with differing nickname must reject without throwing"
        );

        // 7. Hardware-model match on device_id allows adoption only for unpaired local device
        //    (paired same-model phones with local subslot/SPKI or disagreeing entry IDs must reject!).
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "", "", "OnePlus CPH2655",
                "op13-main", "OnePlus CPH2655", "", ""
            ),
            "Exact hardware model match on device_id should allow adoption when local subslot/SPKI unset"
        );
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "sub-op13-001", "aaaa1111", "OnePlus CPH2655",
                "phone", "OnePlus CPH2655", "", ""
            ),
            "Paired same-model phone with configured subslot/SPKI must NOT be overwritten via hardware model"
        );
        check(
            !OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "sub-op13-001", "aaaa1111", "OnePlus CPH2655",
                "phone", "OnePlus CPH2655", "sub-phone-001", "bbbb2222"
            ),
            "Hardware-model match must reject when entry subslot/SPKI disagrees"
        );

        // 8. Positive match via matching subslot_device_id or device_spki_sha256 allows adoption.
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "sub-op13-001", "", "OnePlus CPH2655",
                "op13-renamed", "op13-renamed", "sub-op13-001", ""
            ),
            "Matching subslot_device_id should allow adoption"
        );
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "", "abcd1234", "OnePlus CPH2655",
                "op13-renamed", "op13-renamed", "", "ABCD1234"
            ),
            "Matching device_spki_sha256 (case-insensitive) should allow adoption"
        );

        // 9. Same non-default nickname ('op13' == 'op13') is safe (no overwrite).
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(
                "op13", "", "", "OnePlus CPH2655",
                "op13", "op13", "", ""
            ),
            "Same nickname should be allowed"
        );

        // 10. Completely unconfigured blank local identity may adopt sole mobile without conflicting IDs.
        check(
            OwnerPolicy.shouldAdoptSingleMobileFallback(
                "", "", "", "Samsung SM-S928B",
                "primary-s24", "primary-s24", "", ""
            ),
            "Unconfigured blank local identity may adopt sole mobile"
        );

        // 11. OwnerPolicy.isSelfMobileSnapshotEntry split-identity + SPKI-only + nickname matching
        check(
            !OwnerPolicy.isSelfMobileSnapshotEntry(
                "op13", "sub-op13-001", "aaaa1111",
                "op13", "sub-op13-001", "sub-op13-001", "bbbb2222"
            ),
            "isSelfMobileSnapshotEntry must reject subslot match when SPKI disagrees"
        );
        check(
            OwnerPolicy.isSelfMobileSnapshotEntry(
                "op13", "sub-op13-001", "aaaa1111",
                "op13", "op13", "", "AAAA1111"
            ),
            "isSelfMobileSnapshotEntry must match SPKI-only entry even when local subslot is set"
        );
        check(
            OwnerPolicy.isSelfMobileSnapshotEntry(
                "op13", "sub-op13-001", "aaaa1111",
                "op13", "op13", "", ""
            ),
            "isSelfMobileSnapshotEntry must match same nickname when entry omits subslot/SPKI"
        );
        check(
            !OwnerPolicy.isSelfMobileSnapshotEntry(
                "op13", "sub-op13-001", "aaaa1111",
                "phone", "phone", "", ""
            ),
            "isSelfMobileSnapshotEntry must reject foreign phone entry"
        );

        System.out.println("SINGLE_MOBILE_FALLBACK_380_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_nick_380_") as td:
            root = Path(td)
            src_dir = root / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = root / "classes"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir()
            driver_path = src_dir / "SingleMobileFallbackDriver.java"
            driver_path.write_text(driver_src, encoding="utf-8")

            comp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir), str(owner_policy_java), str(driver_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")

            run = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.SingleMobileFallbackDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("SINGLE_MOBILE_FALLBACK_380_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
