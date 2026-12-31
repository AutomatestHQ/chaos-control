"""PDCA-1 Slice C verification tests (#402 Android-to-Android Mirroring + #404 Caliber v2.1 LiveScreenMirror Revamp)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ANDROID_JAVA_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
DESKTOP_AGENT_DIR = REPO_ROOT / "desktop-agent"

if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

import desktop_stream_backend  # noqa: E402


class TestSliceC402And404(unittest.TestCase):
    def test_01_pure_jdk_mirror_telemetry_and_gesture_state_machines(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        driver_src = r"""
package org.automatest.chaoscontrol;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class SliceCStateMachineDriver {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    public static void main(String[] args) {
        // 1. MirrorViewportMath.formatZoomPercent (100% - 400%)
        check("100%".equals(MirrorViewportMath.formatZoomPercent(1.0f)), "1.0 -> 100%");
        check("150%".equals(MirrorViewportMath.formatZoomPercent(1.5f)), "1.5 -> 150%");
        check("275%".equals(MirrorViewportMath.formatZoomPercent(2.75f)), "2.75 -> 275%");
        check("400%".equals(MirrorViewportMath.formatZoomPercent(4.0f)), "4.0 -> 400%");
        check("400%".equals(MirrorViewportMath.formatZoomPercent(9.0f)), "clamp upper 400%");
        check("100%".equals(MirrorViewportMath.formatZoomPercent(0.2f)), "clamp lower 100%");
        check("100%".equals(MirrorViewportMath.formatZoomPercent(Float.NaN)), "NaN -> 100%");

        // 2. MirrorTelemetryModel: honest 1s sliding-window FPS, 3s stall watchdog, echo RTT, single-source errors
        MirrorTelemetryModel tm = new MirrorTelemetryModel();
        check(tm.statusState() == MirrorTelemetryModel.StatusState.CONNECTING, "initial CONNECTING");
        check(tm.measuredFps(1_000L) == 0, "0 fps while connecting");
        check("--".equals(tm.formatRttLabel()), "unmeasured RTT is --");

        for (int i = 0; i < 12; i++) {
            tm.recordDecodedFrame(10_000L + i * 80L);
        }
        check(tm.statusState() == MirrorTelemetryModel.StatusState.LIVE, "LIVE after decoded frame");
        check(tm.measuredFps(10_900L) == 12, "12 decoded frames inside 1s window");
        check(!tm.isFrameStalled(12_500L), "not stalled at 1.6s");
        check(tm.isFrameStalled(13_900L), "stalled after >=3s without decoded frame");
        check(tm.measuredFps(13_900L) == 0, "stalled frame drops measured FPS to 0");

        tm.recordEchoRttMs(42L);
        check("42ms".equals(tm.formatRttLabel()), "measured echo RTT formatted");
        tm.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
        check(tm.measuredFps(11_000L) == 0, "error resets measured FPS to 0");

        // Single source of error truth: never overlay + toast simultaneously; Retry hidden while Connecting
        MirrorTelemetryModel.ErrorPresentation connNoFrame =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.CONNECTING, false);
        check(connNoFrame.surface == MirrorTelemetryModel.ErrorSurface.CENTER_OVERLAY, "connecting -> center overlay");
        check(!connNoFrame.showOverlayRetry, "Retry hidden while connecting");

        MirrorTelemetryModel.ErrorPresentation errNoFrame =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.ERROR, false);
        check(errNoFrame.surface == MirrorTelemetryModel.ErrorSurface.CENTER_OVERLAY, "error w/o frame -> overlay");
        check(errNoFrame.showOverlayRetry, "error w/o frame shows single Retry");

        MirrorTelemetryModel.ErrorPresentation errWithFrame =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.ERROR, true);
        check(errWithFrame.surface == MirrorTelemetryModel.ErrorSurface.STALE_FRAME_TOAST, "error w/ stale frame -> toast only");
        check(errWithFrame.dimCanvasAndBlockTouch, "stale frame dims canvas & blocks touch");

        MirrorTelemetryModel.ErrorPresentation livePres =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.LIVE, true);
        check(livePres.surface == MirrorTelemetryModel.ErrorSurface.NONE && !livePres.dimCanvasAndBlockTouch, "live -> clean canvas");

        // Zero leaked protocol enums in human status copy
        String liveSummary = MirrorTelemetryModel.humanStatusSummary(MirrorTelemetryModel.StatusState.LIVE, "workstation", false);
        check(!liveSummary.contains("STREAMING_ZERO_BFRAME") && !liveSummary.contains("epoch"), "no leaked protocol enum");

        // Platform-adaptive rail & More sheet
        check(MirrorTelemetryModel.classifyPlatform("android") == MirrorTelemetryModel.PlatformFamily.ANDROID, "android family");
        check(MirrorTelemetryModel.classifyPlatform("linux") == MirrorTelemetryModel.PlatformFamily.DESKTOP, "linux -> desktop");
        List<String> androidRail = MirrorTelemetryModel.primaryRailSlots(MirrorTelemetryModel.PlatformFamily.ANDROID);
        List<String> desktopRail = MirrorTelemetryModel.primaryRailSlots(MirrorTelemetryModel.PlatformFamily.DESKTOP);
        check(androidRail.size() == 5 && desktopRail.size() == 5, "5-item single-row rail");
        check(androidRail.contains("nav") && desktopRail.contains("display"), "platform-adapted 4th slot");

        // 3. MirrorGestureController: Direct Touch + Trackpad full gesture parity
        MirrorGestureController gc = new MirrorGestureController();
        gc.setDesktopTarget(true);
        gc.setTrackpadMode(false);

        // Direct Touch: tap & double-tap -> deferred TAP (0 + 2 = 2 clicks total on double-tap)
        gc.onPrimaryDown(100f, 200f, 1_000L, 40f);
        MirrorGestureController.GestureEvent tap1 = gc.onSingleFingerUp(100f, 200f, 1_040L, false, 40f, 0.25, 0.5, 0.25, 0.5);
        check(tap1.type == MirrorGestureController.ActionType.NONE && gc.hasPendingTap(), "direct tap1 deferred");
        gc.onPrimaryDown(104f, 203f, 1_180L, 40f);
        MirrorGestureController.GestureEvent dbl = gc.onSingleFingerUp(104f, 203f, 1_210L, false, 40f, 0.26, 0.51, 0.26, 0.51);
        check(dbl.type == MirrorGestureController.ActionType.DOUBLE_CLICK && !gc.hasPendingTap(), "direct double-tap -> DOUBLE_CLICK (2 clicks total)");

        // Direct Touch: long-press on Desktop -> RIGHT_CLICK; on Android -> LONG_PRESS
        MirrorGestureController.GestureEvent lpDesk = gc.onLongPress(0.4, 0.6);
        check(lpDesk.type == MirrorGestureController.ActionType.RIGHT_CLICK, "desktop long-press -> RIGHT_CLICK");
        gc.setDesktopTarget(false);
        MirrorGestureController.GestureEvent lpAnd = gc.onLongPress(0.4, 0.6);
        check(lpAnd.type == MirrorGestureController.ActionType.LONG_PRESS, "android long-press -> LONG_PRESS");
        gc.setDesktopTarget(true);

        // Direct Touch: 1-finger drag
        gc.onPrimaryDown(50f, 50f, 2_000L, 40f);
        MirrorGestureController.GestureEvent drag = gc.onSingleFingerUp(200f, 300f, 2_200L, true, 40f, 0.1, 0.1, 0.7, 0.8);
        check(drag.type == MirrorGestureController.ActionType.DRAG && Math.abs(drag.endNormX - 0.7) < 1e-6, "direct drag");

        // Trackpad Mode: throttled ~60 Hz accelerated relative MOVE + double-tap + double-tap-hold-drag + 2F/3F taps + scroll
        gc.setTrackpadMode(true);
        gc.setCursorNormalized(0.5, 0.5);
        MirrorGestureController.GestureEvent mv1 = gc.onTrackpadMove(20f, 10f, 1000f, 1000f, 3_000L, true);
        check(mv1.type == MirrorGestureController.ActionType.MOVE && mv1.normX > 0.5 && mv1.normY > 0.5, "trackpad emits MOVE");
        MirrorGestureController.GestureEvent mvThrottled = gc.onTrackpadMove(5f, 5f, 1000f, 1000f, 3_005L, true);
        check(mvThrottled.type == MirrorGestureController.ActionType.NONE, "trackpad throttled within 16ms");
        MirrorGestureController.GestureEvent mv2 = gc.onTrackpadMove(10f, 0f, 1000f, 1000f, 3_020L, true);
        check(mv2.type == MirrorGestureController.ActionType.MOVE && mv2.normX > mv1.normX, "trackpad emits after >=16ms");

        // Trackpad double-tap-hold-drag (0 phantom clicks before drag)
        gc.onPrimaryDown(300f, 300f, 4_000L, 40f);
        MirrorGestureController.GestureEvent tpTap = gc.onSingleFingerUp(300f, 300f, 4_030L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        check(tpTap.type == MirrorGestureController.ActionType.NONE && gc.hasPendingTap(), "trackpad first tap deferred");
        double dragStartX = gc.cursorNormX();
        gc.onPrimaryDown(302f, 301f, 4_150L, 40f);
        gc.onTrackpadMove(80f, 40f, 1000f, 1000f, 4_200L, true);
        MirrorGestureController.GestureEvent tpDrag = gc.onSingleFingerUp(382f, 341f, 4_260L, true, 40f, 0.5, 0.5, 0.6, 0.6);
        check(tpDrag.type == MirrorGestureController.ActionType.DRAG && !gc.hasPendingTap() && tpDrag.endNormX > dragStartX, "trackpad double-tap-hold-drag");

        // 2-finger tap -> RIGHT_CLICK, 3-finger tap -> MIDDLE_CLICK, 2-finger drag -> SCROLL
        gc.onPointerDown(2, 500f, 500f, 5_000L);
        MirrorGestureController.GestureEvent twoTap = gc.onMultiTouchUp(5_100L, false);
        check(twoTap.type == MirrorGestureController.ActionType.RIGHT_CLICK, "2-finger tap -> RIGHT_CLICK");

        gc.onPointerDown(2, 500f, 500f, 6_000L);
        gc.onPointerDown(3, 500f, 500f, 6_020L);
        MirrorGestureController.GestureEvent threeTap = gc.onMultiTouchUp(6_110L, false);
        check(threeTap.type == MirrorGestureController.ActionType.MIDDLE_CLICK, "3-finger tap -> MIDDLE_CLICK");

        gc.onPointerDown(2, 500f, 500f, 200f, 7_000L);
        check(gc.isParallelTwoFingerScroll(205f, 15f), "small span delta allows parallel scroll");
        check(!gc.isParallelTwoFingerScroll(260f, 15f), "large span delta blocks scroll during pinch");
        MirrorGestureController.GestureEvent scr = gc.onTwoFingerScrollMove(500f, 540f, 0f, 40f, 15f);
        check(scr.type == MirrorGestureController.ActionType.SCROLL && scr.deltaY < 0.0, "2-finger natural scroll");
        // Sub-4px slow scroll deltas accumulate and emit without stalling
        MirrorGestureController.GestureEvent slow1 = gc.onTwoFingerScrollMove(500f, 541f, 0f, 1f, 15f);
        MirrorGestureController.GestureEvent slow2 = gc.onTwoFingerScrollMove(500f, 542f, 0f, 1f, 15f);
        check(slow1.type == MirrorGestureController.ActionType.NONE && slow2.type == MirrorGestureController.ActionType.SCROLL,
                "slow sub-4px 2F scroll accumulates and emits");
        // Reconnecting over a stale frame keeps input blocked
        MirrorTelemetryModel.ErrorPresentation connStale =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.CONNECTING, true);
        check(connStale.dimCanvasAndBlockTouch, "CONNECTING on stale frame keeps touch blocked");

        // 4. OwnerPolicy stream lifecycle metadata exemption (#402)
        OwnerPolicy op = new OwnerPolicy(Arrays.asList("com.example.bank"), true);
        check(OwnerPolicy.isStreamLifecycleMetadataExempt("stream.start"), "stream.start exempt");
        check(OwnerPolicy.isStreamLifecycleMetadataExempt("stream.stop"), "stream.stop exempt");
        check(OwnerPolicy.isStreamLifecycleMetadataExempt("stream.status"), "stream.status exempt");
        check(!OwnerPolicy.isStreamLifecycleMetadataExempt("stream.frame"), "stream.frame NOT exempt");
        check(op.evaluateStep("stream.start", "", Collections.emptySet(), false).allowed,
                "stream.start allowed on empty display even with blockedPackages");
        check(!op.evaluateStep("stream.start", "", Collections.singleton("com.example.bank"), false).allowed,
                "stream.start still denies visible blocked package");
        check(!op.evaluateStep("stream.frame", "", Collections.emptySet(), false).allowed,
                "stream.frame still fails closed on unknown visible packages");

        System.out.println("SLICE_C_JDK_PASS");
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = tmp_path / "classes"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            for fname in (
                "MirrorViewportMath.java",
                "MirrorTelemetryModel.java",
                "MirrorGestureController.java",
                "OwnerPolicy.java",
            ):
                shutil.copy2(ANDROID_JAVA_DIR / fname, src_dir / fname)
            driver_path = src_dir / "SliceCStateMachineDriver.java"
            driver_path.write_text(driver_src, encoding="utf-8")
            sources = [str(p) for p in src_dir.glob("*.java")]
            c = subprocess.run(
                [javac, "--release", "17", "-d", str(cls_dir), *sources],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c.returncode, 0, f"javac failed:\n{c.stderr}")
            r = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.SliceCStateMachineDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"java failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("SLICE_C_JDK_PASS", r.stdout)

    def test_02_desktop_stream_backend_normalizes_android_inputs_end_to_end(self) -> None:
        recorded_argvs: list[list[str]] = []

        class _FakeProc:
            returncode = 0
            stderr = ""

        def _fake_runner(argv, **kwargs):
            recorded_argvs.append(list(argv))
            return _FakeProc()

        inj = desktop_stream_backend.DesktopOsInputInjector(
            platform_name="linux",
            screen_size_fn=lambda: (1920, 1080),
            xdotool_runner=_fake_runner,
        )
        # Force xdotool path so we can assert exact emitted OS input commands deterministically on any runner.
        inj._x11_load_failed = True

        # Trackpad move
        res_move = inj.inject({"action": "move", "norm_x": 0.5, "norm_y": 0.25})
        self.assertTrue(res_move["ok"])
        self.assertIn("mousemove", recorded_argvs[-1])

        # Double tap / double click
        res_dbl = inj.inject({"action": "double_tap", "norm_x": 0.5, "norm_y": 0.5})
        self.assertTrue(res_dbl["ok"])
        self.assertIn("--repeat", recorded_argvs[-1])
        self.assertIn("2", recorded_argvs[-1])

        # Right click (from Android direct-touch long-press or 2-finger tap)
        res_rc = inj.inject({"action": "right_click", "norm_x": 0.3, "norm_y": 0.4})
        self.assertTrue(res_rc["ok"])
        self.assertEqual(recorded_argvs[-1][-2:], ["click", "3"])

        # Middle click (from Android 3-finger tap)
        res_mc = inj.inject({"action": "middle_click", "norm_x": 0.3, "norm_y": 0.4})
        self.assertTrue(res_mc["ok"])
        self.assertEqual(recorded_argvs[-1][-2:], ["click", "2"])

        # Drag using Android norm_x2 / norm_y2 fields (previously dropped!)
        recorded_argvs.clear()
        res_drag = inj.inject({
            "action": "drag",
            "norm_x": 0.1,
            "norm_y": 0.1,
            "norm_x2": 0.9,
            "norm_y2": 0.8,
        })
        self.assertTrue(res_drag["ok"])
        self.assertEqual(len(recorded_argvs), 2)
        self.assertNotEqual(recorded_argvs[0][2:4], recorded_argvs[1][2:4])

        # Key with Android numeric keycode + boolean modifiers AND string modifiers ("ctrl+alt")
        recorded_argvs.clear()
        res_key = inj.inject({
            "action": "key",
            "keycode": "111",
            "ctrl": True,
            "alt": True,
        })
        self.assertTrue(res_key["ok"])
        self.assertIn("Control_L+Alt_L+Escape", recorded_argvs[-1][-1])

        recorded_argvs.clear()
        res_str_mod = inj.inject({
            "action": "hotkey",
            "key": "c",
            "modifiers": "ctrl+shift",
        })
        self.assertTrue(res_str_mod["ok"])
        self.assertIn("Control_L+Shift_L+c", recorded_argvs[-1][-1])

    def test_03_android_host_and_mirror_contract_wiring(self) -> None:
        bg_src = (ANDROID_JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        a11y_src = (ANDROID_JAVA_DIR / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        relay_src = (ANDROID_JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        shizuku_src = (ANDROID_JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        cfg_src = (ANDROID_JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        mirror_src = (ANDROID_JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        main_src = (ANDROID_JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")

        # #402 P1 owner-paired allowMainDisplay default
        self.assertIn("resolveDefaultAllowMainDisplay(hasOwnerTrust)", cfg_src)

        # #402 Display-0 uid-2000 capture + 500ms cached fail-closed FLAG_SECURE + R2 modifiers & finally invalidation
        for tok in (
            "FLAG_SECURE_CACHE_TTL_MS = 500L",
            "captureMainDisplayJpegJson",
            "invalidateFlagSecureCache(",
            "collectStreamKeyModifiers(req)",
            "if (mutatesDisplay)",
            '"double_click".equals(action)',
            '"move".equals(action)',
        ):
            self.assertIn(tok, bg_src)

        # #402 Tier-2 zero-Shizuku A11y stream.* handlers with adaptive backoff & modified-hotkey guard
        for tok in (
            'case "stream.start":',
            'case "stream.stop":',
            'case "stream.status":',
            'case "stream.frame":',
            'case "stream.input":',
            "ChaosBgUserService.hasValidStreamCampaignLease(",
            "boolean hasModifiers =",
            "ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT",
            "ERROR_TAKE_SCREENSHOT_SECURE_WINDOW",
        ):
            self.assertIn(tok, a11y_src)

        # #402 Shizuku structured error_code + target_fps: 0
        for tok in ("SHIZUKU_UNAVAILABLE", "SHIZUKU_PERMISSION_DENIED", '"target_fps", 0'):
            self.assertIn(tok, shizuku_src)

        # #402 scheduleWithFixedDelay + 3-strike backoff + screenWakePolicy wiring
        for tok in (
            "scheduleWithFixedDelay(",
            "MAX_CONSECUTIVE_FATAL_CAPTURE_ERRORS = 3",
            'screenWakePolicy.onSessionStart(',
            'screenWakePolicy.onSessionEnd("stream.stop")',
        ):
            self.assertIn(tok, relay_src)

        # #404 LiveScreenMirrorActivity revamp invariants
        for tok in (
            "zoomPercentBadge",
            "MirrorViewportMath.formatZoomPercent",
            "MirrorTelemetryModel",
            "MirrorGestureController",
            "MirrorCursorOverlayView",
            "onConfigurationChanged(Configuration newConfig)",
            "applyOrientationLayout(",
            "showFilesBottomSheet()",
            "Disconnect mirror session",
            '"screen", androidUseBackgroundDisplay ? "background" : "main"',
        ):
            self.assertIn(tok, mirror_src)
        self.assertNotIn("Stop & Release Control", mirror_src)
        self.assertNotIn("Streaming (\" + state + \", epoch ", mirror_src)

        # #404 MainActivity calm L2 transport pills
        self.assertIn("boolean healthyTransport", main_src)


if __name__ == "__main__":
    unittest.main()
