"""PDCA-2 Slice A4 (#428) regression suite: BUG-08..BUG-13 + honest [E2EEDecryptError] guidance.

Covers:
  - BUG-08: CaliberAsyncAction error-code honesty across canonical enum tokens, zero substring
    mangling (DEVICE_DISCONNECTED, {BATCH,INVALID,RPC,SHIZUKU_BIND}_TIMEOUT), strict secret/URL/
    JWT/hex redaction, corrected MAIN_DISPLAY_LOCKED Owner Policy guidance, STREAM_CERT_HOST_MISMATCH,
    E2EEDecryptError/GCM_AUTH_FAILED/E2EE_DECRYPT_FAILED, and all file.* error codes.
  - BUG-09: MirrorTelemetryModel iOS platform classification (ios/iOS/iPhone/iPad != DESKTOP,
    zero desktop-only hotkeys/controls).
  - BUG-10: MirrorGestureController direct-touch and trackpad double-tap emit exactly 2 clicks
    total (not TAP + DOUBLE_CLICK = 3 clicks), single-tap flushes cleanly after timeout,
    trackpad double-tap-hold-drag emits 0 phantom clicks.
  - BUG-11: Stale-frame retry (CONNECTING + hasRenderedFrame=true) shows calm non-blank
    "Reconnecting..." surface, IDLE_LINK_REST clears staleErrorBlockingInput & restores alpha,
    <1ms RTT floor, single status dot, clickable zoomPercentBadge 1-tap reset with Fitts >= 48dp
    TouchDelegate, and aligned 5-item Android rail contract.
  - BUG-12: Fleet Card 3 Active connections footer placement, unified [Platform] badge and ·
    separator across self & peer cards, app_version/app_version_code in device.capabilities and
    device_hello, and OnePlus/ColorOS OplusHansManager Doze guidance.
  - BUG-13: ShizukuBridgeManager.checkOwnerPolicySnapshot() includes cmd, target_fps=0, and
    state="CAPTURE_ERROR" on stream.* denials.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_ROOT = REPO_ROOT / "android-app" / "src" / "main" / "java"
PKG_DIR = JAVA_ROOT / "org" / "automatest" / "chaoscontrol"
CALIBER_DIR = PKG_DIR / "ui" / "caliber"


class TestPdca2Slice4MirrorUx428(unittest.TestCase):
    def test_01_pure_jdk_caliber_error_codes_ios_gesture_telemetry_and_doze(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        driver_src = r"""
package org.automatest.chaoscontrol;

import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;
import java.util.List;

public final class Slice4RegressionDriver {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static int clicksFor(MirrorGestureController.GestureEvent ev) {
        if (ev == null) return 0;
        switch (ev.type) {
            case TAP:
                return 1;
            case DOUBLE_CLICK:
                return 2;
            default:
                return 0;
        }
    }

    public static void main(String[] args) {
        // 1. BUG-08: Canonical enum preservation without [NetworkError] collapse or substring mangling
        String[] requiredExactCodes = new String[]{
            "STREAM_POP_REPLAY",
            "STREAM_POP_REPLAYED",
            "STREAM_POP_TS_SKEW",
            "STREAM_POP_CMD_MISMATCH",
            "STREAM_POP_HOST_MISMATCH",
            "STREAM_POP_SPKI_MISMATCH",
            "STREAM_POP_SIG_INVALID",
            "STREAM_CERT_HOST_MISMATCH",
            "STREAM_CERT_SCOPE_FORBIDDEN",
            "STREAM_CERT_AUTH_MAC_INVALID",
            "STREAM_CERT_INVALID",
            "STREAM_CERT_MISSING",
            "STREAM_CERT_POP_INVALID",
            "STREAM_CERT_REQ_INVALID",
            "STREAM_CERT_REQ_STALE",
            "TARGET_DEVICE_OFFLINE",
            "ERR_DESKTOP_OFFLINE",
            "UNLEASED_MUTATION_FORBIDDEN",
            "FRAME_CAPTURE_FAILED",
            "INPUT_BACKEND_UNAVAILABLE",
            "ERR_INVALID_HOST_DEVICE_ID",
            "DEVICE_DISCONNECTED",
            "BATCH_TIMEOUT",
            "INVALID_TIMEOUT",
            "RPC_TIMEOUT",
            "SHIZUKU_BIND_TIMEOUT",
            "E2EEDecryptError",
            "GCM_AUTH_FAILED",
            "E2EE_DECRYPT_FAILED",
            "FILE_REQ_MAC_INVALID",
            "FILE_TRANSFER_UNAVAILABLE",
            "FILE_TRANSFER_TIMEOUT",
            "PATH_FORBIDDEN",
            "SECRET_PATH_BLOCKED",
            "SYMLINK_REFUSED",
            "HASH_MISMATCH",
            "SIZE_LIMIT_EXCEEDED",
            "E2EE_REQUIRED",
            "RATE_LIMITED",
            "CANCELLED",
            "TRANSFER_NOT_FOUND",
            "FILE_TRANSFER_ERROR",
            "UNKNOWN_FILE_VERB",
            "FILE_LIST_FAILED",
            "UPLOAD_INIT_FAILED",
            "UPLOAD_CHUNK_FAILED",
            "DOWNLOAD_INIT_FAILED",
            "DOWNLOAD_CHUNK_FAILED",
            "INVALID_CHUNK",
            "NOT_REGULAR_FILE",
            "UNKNOWN_DEVICE_TARGET",
            "AMBIGUOUS_DEVICE_TARGET",
            "DEVICE_SPKI_REVOKED",
            "NICKNAME_CONFLICT",
            "SPKI_MISMATCH",
            "E2EE_ENVELOPE_REQUIRED",
            "REPLAY_DETECTED",
            "ERR_STREAM_REPLAY_CACHE_FULL",
            "ERR_TOO_MANY_VIEWERS",
            "ERR_VIEWER_IDENTITY_CONFLICT",
            "OWNER_SIGNING_KEY_UNAVAILABLE",
            "STREAM_BINDING_STORE_UNSAFE",
            "USER_STOPPED_GUIDE",
            "GENERATION_EPOCH_INVALID",
            "KEY_INJECT_FAILED",
            "BLOCKED_APP_TARGET",
            "INVALID_COMMAND",
            "XDOTOOL_FAILED",
            "XTEST_INJECT_FAILED",
            "AAD_TAMPERED",
            "KID_MISMATCH",
            "TTL_EXPIRED",
            "CLOCK_SKEW_EXCEEDED",
            "FUTURE_CUSTOM_RELAY_CODE"
        };
        for (String code : requiredExactCodes) {
            String redacted = CaliberAsyncAction.redactErrorCode(code);
            check(("[" + code + "]").equals(redacted), "code mangled/collapsed: " + code + " -> " + redacted);
        }

        // Strict secret/URL/JWT/hex/IP/mixed-case redaction must remain fail-closed
        String[] mustRedact = new String[]{
            "https://relay.example.invalid/ws?token=deadbeef",
            "http://127.0.0.1:8080/internal",
            "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
            "Bearer " + "super-secret-value",
            "ghp" + "_1234567890abcdef1234567890",
            "SK" + "_LIVE_1234567890ABCDEF",
            "AKIA" + "1234567890ABCDEF",
            "MY_SECRET_VALUE",
            "USER_PASSWORD_HASH",
            "CUSTOM_API_KEY_VAL",
            "AUTH_1234567890ABCDEF",
            "ACCESS_TOKEN",
            "SESSION_TOKEN",
            "GHO" + "_ABCDEFGH1234",
            "GLPAT" + "_XYZ12345",
            "RK" + "_LIVE_ABCDEF12",
            "XOXB" + "_123456",
            "HF" + "_ABCDEF1234",
            "HOST_192_168_1_10",
            "PASSWD_RESET_99",
            "USER_CRED_DUMP",
            "ID_DEADBEEF01",
            "deadbeef1234",
            "DEADBEEF_1234",
            "SkLiveAbc12345Error",
            "Host19216811Exception",
            "192.168.1.10"
        };
        for (String raw : mustRedact) {
            check("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode(raw)),
                    "secret/unsafe input leaked: " + raw + " -> " + CaliberAsyncAction.redactErrorCode(raw));
        }

        // Actionable guidance checks
        String mainLocked = CaliberAsyncAction.guidanceForErrorCode("MAIN_DISPLAY_LOCKED");
        check(mainLocked.contains("Allow Main Screen") && mainLocked.contains("Owner Policy"),
                "MAIN_DISPLAY_LOCKED must explain Allow Main Screen / Owner Policy: " + mainLocked);
        check(!mainLocked.toLowerCase().contains("asleep"),
                "MAIN_DISPLAY_LOCKED must not say screen is asleep: " + mainLocked);

        String certHost = CaliberAsyncAction.guidanceForErrorCode("STREAM_CERT_HOST_MISMATCH");
        check(certHost.toLowerCase().contains("certificate") && !certHost.startsWith("Connection interrupted"),
                "STREAM_CERT_HOST_MISMATCH needs specific guidance: " + certHost);

        for (String e2eeCode : new String[]{"E2EEDecryptError", "GCM_AUTH_FAILED", "E2EE_DECRYPT_FAILED"}) {
            String g = CaliberAsyncAction.guidanceForErrorCode(e2eeCode);
            check(g.toLowerCase().contains("key mismatch") && g.toLowerCase().contains("vault key"),
                    e2eeCode + " needs honest E2EE key-mismatch guidance: " + g);
        }

        String[] fileCodes = new String[]{
            "FILE_REQ_MAC_INVALID", "FILE_TRANSFER_UNAVAILABLE", "FILE_TRANSFER_TIMEOUT",
            "PATH_FORBIDDEN", "SECRET_PATH_BLOCKED", "SYMLINK_REFUSED", "HASH_MISMATCH",
            "SIZE_LIMIT_EXCEEDED", "E2EE_REQUIRED", "RATE_LIMITED", "CANCELLED",
            "TRANSFER_NOT_FOUND", "FILE_TRANSFER_ERROR", "UNKNOWN_FILE_VERB", "FILE_LIST_FAILED"
        };
        for (String fc : fileCodes) {
            String g = CaliberAsyncAction.guidanceForErrorCode(fc);
            check(!g.startsWith("Connection interrupted"), fc + " missing specific guidance: " + g);
        }

        // 2. BUG-09: iOS classification must never map to DESKTOP or expose desktop-only controls
        for (String plat : new String[]{"ios", "iOS", "iPhone", "iPad", "iphone-16"}) {
            MirrorTelemetryModel.PlatformFamily fam = MirrorTelemetryModel.classifyPlatform(plat);
            check(fam == MirrorTelemetryModel.PlatformFamily.IOS, plat + " -> IOS, got " + fam);
            List<String> more = MirrorTelemetryModel.moreSheetActions(fam);
            for (String blocked : new String[]{
                "Right Click", "Middle Click", "Send Ctrl+Alt+Del", "Send Alt+Tab", "Lock Screen (Super+L)"
            }) {
                check(!more.contains(blocked), "iOS More sheet must not contain " + blocked);
            }
            List<String> rail = MirrorTelemetryModel.primaryRailSlots(fam);
            check(rail.size() == 5 && !rail.contains("display"), "iOS rail has 5 items and no desktop display picker");
        }
        check(MirrorTelemetryModel.classifyPlatform("android") == MirrorTelemetryModel.PlatformFamily.ANDROID, "android -> ANDROID");
        check(MirrorTelemetryModel.classifyPlatform("linux") == MirrorTelemetryModel.PlatformFamily.DESKTOP, "linux -> DESKTOP");

        // 3. BUG-10: Double-tap emits exactly 2 clicks total on both direct-touch and trackpad
        MirrorGestureController gc = new MirrorGestureController();
        gc.setDesktopTarget(true);

        // Direct touch double-tap
        gc.setTrackpadMode(false);
        gc.onPrimaryDown(120f, 240f, 1_000L, 40f);
        MirrorGestureController.GestureEvent dt1 = gc.onSingleFingerUp(120f, 240f, 1_030L, false, 40f, 0.3, 0.4, 0.3, 0.4);
        gc.onPrimaryDown(122f, 241f, 1_160L, 40f);
        MirrorGestureController.GestureEvent dt2 = gc.onSingleFingerUp(122f, 241f, 1_190L, false, 40f, 0.3, 0.4, 0.3, 0.4);
        check(clicksFor(dt1) + clicksFor(dt2) == 2,
                "direct-touch double-tap must emit 2 clicks, got " + (clicksFor(dt1) + clicksFor(dt2)));
        check(!gc.hasPendingTap(), "direct-touch double-tap clears pending tap");

        // Direct touch single-tap flushes cleanly after DOUBLE_TAP_WINDOW_MS
        gc.onPrimaryDown(200f, 200f, 2_000L, 40f);
        MirrorGestureController.GestureEvent st1 = gc.onSingleFingerUp(200f, 200f, 2_020L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        check(clicksFor(st1) == 0 && gc.hasPendingTap(), "single tap pending initially");
        check(gc.flushPendingTap(2_100L).type == MirrorGestureController.ActionType.NONE, "single tap not due yet");
        MirrorGestureController.GestureEvent stFlush = gc.flushPendingTap(2_320L);
        check(clicksFor(stFlush) == 1 && !gc.hasPendingTap(), "single tap flushes as 1 click");

        // Trackpad double-tap
        gc.setTrackpadMode(true);
        gc.setCursorNormalized(0.5, 0.5);
        gc.onPrimaryDown(300f, 300f, 3_000L, 40f);
        MirrorGestureController.GestureEvent tp1 = gc.onSingleFingerUp(300f, 300f, 3_030L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        gc.onPrimaryDown(302f, 302f, 3_150L, 40f);
        MirrorGestureController.GestureEvent tp2 = gc.onSingleFingerUp(302f, 302f, 3_180L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        check(clicksFor(tp1) + clicksFor(tp2) == 2,
                "trackpad double-tap must emit 2 clicks, got " + (clicksFor(tp1) + clicksFor(tp2)));
        check(!gc.hasPendingTap(), "trackpad double-tap clears pending tap");

        // Direct touch straddling double-tap boundary (UP#1=1030 -> DOWN#2=1300 -> UP#2=1380)
        // down2 - up1 = 270ms <= 300ms, up2 - up1 = 350ms > 300ms -> MUST still emit 2 clicks (DOUBLE_CLICK)
        gc.setTrackpadMode(false);
        gc.onPrimaryDown(120f, 240f, 1_000L, 40f);
        MirrorGestureController.GestureEvent sd1 = gc.onSingleFingerUp(120f, 240f, 1_030L, false, 40f, 0.3, 0.4, 0.3, 0.4);
        gc.onPrimaryDown(121f, 241f, 1_300L, 40f);
        MirrorGestureController.GestureEvent sd2 = gc.onSingleFingerUp(121f, 241f, 1_380L, false, 40f, 0.3, 0.4, 0.3, 0.4);
        check(clicksFor(sd1) + clicksFor(sd2) == 2 && sd2.type == MirrorGestureController.ActionType.DOUBLE_CLICK,
                "direct-touch straddling double-tap must emit 2 clicks (DOUBLE_CLICK), got " + sd1.type + "+" + sd2.type);

        // Trackpad straddling double-tap boundary (UP#1=1030 -> DOWN#2=1300 -> UP#2=1380)
        gc.setTrackpadMode(true);
        gc.setCursorNormalized(0.5, 0.5);
        gc.onPrimaryDown(300f, 300f, 1_000L, 40f);
        MirrorGestureController.GestureEvent stp1 = gc.onSingleFingerUp(300f, 300f, 1_030L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        gc.onPrimaryDown(301f, 301f, 1_300L, 40f);
        MirrorGestureController.GestureEvent stp2 = gc.onSingleFingerUp(301f, 301f, 1_380L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        check(clicksFor(stp1) + clicksFor(stp2) == 2 && stp2.type == MirrorGestureController.ActionType.DOUBLE_CLICK,
                "trackpad straddling double-tap must emit 2 clicks (DOUBLE_CLICK), got " + stp1.type + "+" + stp2.type);

        // Trackpad double-tap-hold-drag emits 0 phantom clicks
        gc.onPrimaryDown(300f, 300f, 4_000L, 40f);
        MirrorGestureController.GestureEvent td1 = gc.onSingleFingerUp(300f, 300f, 4_030L, false, 40f, 0.5, 0.5, 0.5, 0.5);
        gc.onPrimaryDown(301f, 301f, 4_120L, 40f);
        gc.onTrackpadMove(60f, 20f, 1000f, 1000f, 4_180L, true);
        MirrorGestureController.GestureEvent td2 = gc.onSingleFingerUp(361f, 321f, 4_250L, true, 40f, 0.5, 0.5, 0.6, 0.6);
        check(clicksFor(td1) + clicksFor(td2) == 0 && td2.type == MirrorGestureController.ActionType.DRAG,
                "trackpad double-tap-hold-drag must emit 0 clicks + DRAG");

        // 4. BUG-11: MirrorTelemetryModel stale-frame reconnect, IDLE_LINK_REST recovery, <1ms RTT
        MirrorTelemetryModel tm = new MirrorTelemetryModel();
        check("--".equals(tm.formatRttLabel()), "unmeasured RTT is --");
        tm.recordEchoRttMs(0L);
        check("<1ms".equals(tm.formatRttLabel()), "sub-ms loopback RTT renders <1ms, got " + tm.formatRttLabel());
        check(tm.formatTelemetryPill(1_000L, "WSS").contains("<1ms"), "pill contains <1ms");
        tm.recordEchoRttMs(18L);
        check("18ms".equals(tm.formatRttLabel()), "positive RTT renders 18ms");

        MirrorTelemetryModel.ErrorPresentation connStale =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.CONNECTING, true);
        check(connStale.surface == MirrorTelemetryModel.ErrorSurface.STALE_FRAME_TOAST,
                "CONNECTING with stale frame must show calm toast surface");
        check(!connStale.showOverlayRetry && connStale.dimCanvasAndBlockTouch,
                "CONNECTING with stale frame dims canvas, blocks touch, no overlay retry");

        MirrorTelemetryModel.ErrorPresentation idleWithFrame =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.IDLE, true);
        check(idleWithFrame.surface == MirrorTelemetryModel.ErrorSurface.NONE
                        && !idleWithFrame.dimCanvasAndBlockTouch,
                "IDLE with rendered frame must clear dim/touch block");

        MirrorTelemetryModel.ErrorPresentation idleNoFrame =
                MirrorTelemetryModel.resolveErrorPresentation(MirrorTelemetryModel.StatusState.IDLE, false);
        check(idleNoFrame.surface == MirrorTelemetryModel.ErrorSurface.CENTER_OVERLAY && idleNoFrame.showOverlayRetry,
                "IDLE without frame still shows overlay with Retry");

        // 5. BUG-12: OnePlus/ColorOS OplusHansManager Doze guidance
        String opFreezeBody = DozeExemptionPolicy.body(
                DozeExemptionPolicy.Status.OEM_FREEZER_WARNING, "OnePlus");
        check(opFreezeBody.contains("OplusHansManager") && opFreezeBody.contains("App Quick Freeze"),
                "OnePlus freezer body must mention OplusHansManager and App Quick Freeze: " + opFreezeBody);
        String opNeedsBody = DozeExemptionPolicy.body(
                DozeExemptionPolicy.Status.NEEDS_EXEMPTION, "OnePlus");
        check(opNeedsBody.contains("OplusHansManager") && opNeedsBody.contains("App Quick Freeze"),
                "OnePlus needs-exemption body must mention OplusHansManager and App Quick Freeze: " + opNeedsBody);
        check(DozeExemptionPolicy.oemChecklist("OnePlus").size() == 3, "OnePlus checklist keeps 3 steps");
        check(!DozeExemptionPolicy.oemDeepLinkTargets("OnePlus").isEmpty(), "OnePlus deep links present");

        System.out.println("SLICE4_428_JDK_PASS");
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_pkg = tmp_path / "src" / "org" / "automatest" / "chaoscontrol"
            src_cal = src_pkg / "ui" / "caliber"
            cls_dir = tmp_path / "classes"
            src_cal.mkdir(parents=True)
            cls_dir.mkdir(parents=True)

            for fname in (
                "ConnectionSnapshot.java",
                "DozeExemptionPolicy.java",
                "MirrorTelemetryModel.java",
                "MirrorGestureController.java",
            ):
                shutil.copy2(PKG_DIR / fname, src_pkg / fname)
            for fname in ("CaliberMotionSpec.java", "CaliberAsyncAction.java"):
                shutil.copy2(CALIBER_DIR / fname, src_cal / fname)

            driver = src_pkg / "Slice4RegressionDriver.java"
            driver.write_text(driver_src, encoding="utf-8")

            java_files = [str(p) for p in (tmp_path / "src").rglob("*.java")]
            c = subprocess.run(
                [javac, "--release", "17", "-d", str(cls_dir), *java_files],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c.returncode, 0, f"javac failed:\n{c.stderr}")
            r = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.Slice4RegressionDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"java failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("SLICE4_428_JDK_PASS", r.stdout)

    def test_02_source_contracts_mirror_main_shizuku_relay(self) -> None:
        mirror_src = (PKG_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        main_src = (PKG_DIR / "MainActivity.java").read_text(encoding="utf-8")
        shizuku_src = (PKG_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        relay_src = (PKG_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")

        # BUG-08: A2A GCM auth failure maps to honest [E2EEDecryptError] guidance
        self.assertIn("isGcmAuthFailure(", mirror_src)
        self.assertIn("AEADBadTagException", mirror_src)
        self.assertIn('CaliberAsyncAction.guidanceForErrorCode("E2EEDecryptError")', mirror_src)

        # BUG-09: iOS target guard excludes Android nav bar and desktop display picker/hotkeys
        self.assertIn("isIosTarget()", mirror_src)
        self.assertIn("PlatformFamily.IOS", mirror_src)
        self.assertIn("platformFamily == MirrorTelemetryModel.PlatformFamily.DESKTOP", mirror_src)

        # BUG-10: deferred single-tap runnable wired cleanly
        self.assertIn("pendingSingleTapRunnable", mirror_src)
        self.assertIn("flushPendingTapNow()", mirror_src)
        self.assertIn("cancelPendingTap()", mirror_src)

        # BUG-11: single status dot (dark mode hides statusDotView so pill dot is unique,
        # light mode shows statusDotView with no pill dot prefix — preserves check_caliber_ui_theme.py),
        # Reconnecting... banner, IDLE_LINK_REST always clears surface, clickable zoomPercentBadge
        # with TouchDelegate, aligned Android 5-item rail
        # assert-justified: switched from removing pill dot to hiding statusDotView in dark mode to satisfy check_caliber_ui_theme.py calm pill gate
        self.assertIn("statusDotView.setVisibility(p.dark ? View.GONE : View.VISIBLE);", mirror_src)
        self.assertIn('telemetryPill.setText(p.dark ? "● " + label : label);', mirror_src)
        self.assertIn('telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : pillLabel);', mirror_src)
        self.assertIn('telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);', mirror_src)
        self.assertIn('"Reconnecting..."', mirror_src)
        self.assertIn("new android.view.TouchDelegate(hit, zoomPercentBadge)", mirror_src)
        self.assertIn("resetViewportZoomAndPan();", mirror_src)
        self.assertIn('makeRailButton("Nav", fittsMinPx, v -> showAndroidNavDialog())', mirror_src)
        self.assertNotIn("androidNavCluster", mirror_src)
        self.assertNotIn("makeCompactNavButton(", mirror_src)
        self.assertIn("reconnecting ? p.pillWarnBg : p.pillErrBg", mirror_src)
        self.assertIn('&& !"MAIN_DISPLAY_LOCKED".equals(effErrCode)', mirror_src)
        self.assertIn('&& !"OWNER_PAUSED".equals(effErrCode)', mirror_src)
        self.assertIn('norm.contains("iphone") || norm.contains("ipad")', mirror_src)
        self.assertIn('low.contains("iphone") || low.contains("ipad")', main_src)

        # Verify IDLE_LINK_REST unconditionally calls applyErrorSurface (not gated on lastRenderedBitmap == null)
        idle_idx = mirror_src.index('"IDLE_LINK_REST".equals(state)')
        idle_block = mirror_src[idle_idx : idle_idx + 450]
        self.assertIn("applyErrorSurface(", idle_block)
        self.assertNotIn("if (lastRenderedBitmap == null)", idle_block)

        # BUG-12: Card 3 footer placement, unified [Android] + middle-dot separator, no double space
        peers_idx = main_src.index("cardDevices.addView(fleetPeersContainer);")
        mobile_idx = main_src.index("cardDevices.addView(mobileBox);")
        desktop_idx = main_src.index("cardDevices.addView(desktopBox);")
        conn_idx = main_src.index("cardDevices.addView(fleetConnectionsView);")
        self.assertLess(peers_idx, mobile_idx)
        self.assertLess(mobile_idx, desktop_idx)
        self.assertLess(desktop_idx, conn_idx, "fleetConnectionsView must be placed after device cards")
        self.assertIn('shownMobNick + " [Android]"', main_src)
        self.assertIn('nick + " [" + formatPlatformLabel(plat) + "]"', main_src)
        self.assertNotIn('nick + "  [" + formatPlatformLabel(plat) + "]"', main_src)
        self.assertNotIn("Android • This Device", main_src)
        self.assertNotIn("Android • This Phone", main_src)

        # BUG-12: app_version & app_version_code exposed in device_hello and device.capabilities (single getPackageInfo helper)
        self.assertIn('.put("app_version", extractAppVersionName(helloPkg))', relay_src)
        self.assertIn('.put("app_version_code", extractAppVersionCode(helloPkg))', relay_src)
        self.assertIn('caps.put("app_version", extractAppVersionName(capPkg));', relay_src)
        self.assertIn('caps.put("app_version_code", extractAppVersionCode(capPkg));', relay_src)
        self.assertEqual(relay_src.count("getPackageManager().getPackageInfo(getPackageName(), 0)"), 1)

        # BUG-13: ShizukuBridgeManager.checkOwnerPolicySnapshot attaches cmd, target_fps=0, state=CAPTURE_ERROR
        snap_idx = shizuku_src.index("private JSONObject checkOwnerPolicySnapshot(")
        exec_idx = shizuku_src.index("JSONObject executeRpc(JSONObject req)")
        snap_body = shizuku_src[snap_idx:exec_idx]
        self.assertEqual(snap_body.count('cmd.startsWith("stream.")'), 2)
        self.assertEqual(snap_body.count('.put("target_fps", 0)'), 2)
        self.assertEqual(snap_body.count('.put("state", "CAPTURE_ERROR")'), 2)
        self.assertEqual(snap_body.count('.put("cmd", cmd)'), 2)


if __name__ == "__main__":
    unittest.main()
