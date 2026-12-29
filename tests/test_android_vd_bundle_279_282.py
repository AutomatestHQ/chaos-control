#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 bytecode + Python parity tests for Android VD bundle (#279, #280, #281, #282)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT, _ROOT / "relay-server"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from security import chaos_crypto as cc  # noqa: E402
import chaos_control_relay as relay  # noqa: E402

JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"


class AndroidVdBundle279To282Tests(unittest.TestCase):
    def test_279_clipboard_set_manifest_and_lease_gate_parity(self) -> None:
        self.assertIn("clipboard.set", cc.SHARED_V3_COMMANDS)
        self.assertIn("clipboard.set", cc.MOBILE_ALLOWED_V3_COMMANDS)
        self.assertIn("clipboard.set", cc.MUTATING_OPS)
        self.assertNotIn("clipboard.set", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertNotIn("clipboard.set", cc.PHASE0_READONLY_OPS)

        self.assertIn("clipboard.set", relay._FALLBACK_ALLOWED_MOBILE_V3)
        self.assertIn("clipboard.set", relay._FALLBACK_MUTATING_OPS)
        self.assertNotIn("clipboard.set", relay._FALLBACK_READONLY_OPS)

        with self.assertRaises(cc.ChaosSecurityError) as p0_ctx:
            cc.validate_phase0_investigate_steps([{"cmd": "clipboard.set", "text": "x"}], slot="mobile")
        self.assertEqual(p0_ctx.exception.code, "PHASE0_MUTATION_FORBIDDEN")
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_step_fallback({"cmd": "clipboard.set", "text": "x"}, 0, slot="mobile")

        # Unleased clipboard.set fails closed in v3 envelope validation.
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "vault", owner_identifier="owner@example.com")
            dev_spki = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])
            env = cc.seal_task_envelope_v3(
                {"task_id": "clip-unleased-1", "steps": [{"cmd": "clipboard.set", "text": "payload"}]},
                vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                seq=1,
            )
            with self.assertRaises(cc.ChaosSecurityError) as ul_ctx:
                cc.open_and_verify_envelope_v3_with_lease(
                    env,
                    vault["owner_pub_spki_b64"],
                    vault["e2ee_master_key"],
                    vault["owner_hash"],
                    cc.BoundedReplayCache(max_entries=16),
                    expected_target_nickname="phone",
                    expected_target_slot="mobile",
                    expected_device_spki_sha256=dev_spki,
                )
            self.assertEqual(ul_ctx.exception.code, "UNLEASED_MUTATION_FORBIDDEN")

    def test_280_android_source_safety_invariants(self) -> None:
        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("PowerManager.SCREEN_DIM_WAKE_LOCK", svc_src)
        self.assertNotIn("dismissKeyguard", svc_src)
        self.assertNotIn("FLAG_DISMISS_KEYGUARD", svc_src)
        self.assertNotIn("PowerManager.ON_AFTER_RELEASE", svc_src)
        self.assertIn("keep_screen_awake_during_session", svc_src)
        self.assertIn("wake_screen_for_active_session_and_restore", svc_src)
        self.assertIn("restoreDisplaySleep", svc_src)
        self.assertIn("screenWakePolicy.onDisconnect()", svc_src)
        self.assertIn("screenWakePolicy.onDestroy()", svc_src)

        act_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("Keep screen awake during active remote session", act_src)
        self.assertIn("setKeepScreenAwakeDuringSession", act_src)
        self.assertIn("Wake sleeping screen for active session & restore sleep", act_src)
        self.assertIn("setWakeScreenForSession", act_src)

        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn('case "clipboard.set":', bg_src)
        self.assertIn("keep_screen_awake_during_session", bg_src)
        self.assertIn("wake_screen_for_active_session_and_restore", bg_src)
        self.assertIn('case "internal.wake_display_panel":', bg_src)
        self.assertIn('case "internal.sleep_display_panel":', bg_src)
        self.assertIn('&& !"internal.sleep_display_panel".equals(cmd)', bg_src)
        self.assertIn('boolean isInternalWake = "internal.wake_display_panel".equals(cmd);', bg_src)
        self.assertIn('else if (!isInternalWake && !ownerPolicy.blockedPackages().isEmpty())', bg_src)
        self.assertIn("System.currentTimeMillis() + 2_500L", bg_src)
        mgr_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn('"internal.sleep_display_panel".equals(cmd)', mgr_src)
        wd_src = (JAVA_DIR / "VirtualDisplayWatchdog.java").read_text(encoding="utf-8")
        self.assertIn('"internal.wake_display_panel"', wd_src)
        self.assertIn('"internal.sleep_display_panel"', wd_src)
        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn('"app.launch".equals(sc) || "launch".equals(sc)', svc_src)
        self.assertIn('"screenshot".equals(sc) || "ui.screenshot".equals(sc)', svc_src)
        self.assertIn("pasteViaClipboardKeyChord", bg_src)

    def test_289_290_android_source_safety_invariants(self) -> None:
        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("KeyEvent.KEYCODE_ESCAPE", bg_src)
        self.assertIn('"DESKTOP_SITE_ITEM_NOT_FOUND"', bg_src)
        self.assertIn('"menu_dismissed"', bg_src)
        self.assertIn('"a11y_clicked"', bg_src)
        self.assertIn('"a11y_fallback_reason"', bg_src)
        self.assertIn('"DISPLAY_EXPIRED_RELAUNCH_REQUIRED"', bg_src)
        self.assertIn("VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(", bg_src)
        self.assertIn('"MISSING_FIELD"', bg_src)
        self.assertIn('"missing_field", "keycode"', bg_src)
        self.assertIn("NoFrameRenderedException", bg_src)
        self.assertIn('"NO_FRAME_RENDERED_YET"', bg_src)
        self.assertIn("optNonNullString", bg_src)
        self.assertIn("List<AccessibilityWindowInfo> orderedWindows = canonicalWindowRoots(windows);", bg_src)
        self.assertIn("for (int i = orderedWindows.size() - 1; i >= 0; i--)", bg_src)
        self.assertIn("menuDismissed = openedMenu && safeDismissChromeMenu(displayId);", bg_src)
        self.assertIn("private boolean safeDismissChromeMenu(int displayId)", bg_src)
        self.assertNotIn("tryA11yClickWithAncestor(", bg_src)
        dismiss_body = bg_src.split("private boolean safeDismissChromeMenu(int displayId)")[1].split("private static boolean isTargetBlockedByOwner(")[0]
        self.assertIn("ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible", dismiss_body)
        self.assertIn("menuObservedBefore", dismiss_body)
        self.assertIn("private static boolean isTargetBlockedByOwner(OwnerPolicy ownerPolicy, String target)", bg_src)
        self.assertIn("rolloverTracker.onBackgroundDeeplinked(displayId,", bg_src)
        self.assertIn('return new A11yClickResult(false, "ACTION_CLICK_RETURNED_FALSE");', bg_src)
        relaunch_body = bg_src.split("private int relaunchLastTargetOnNewBgDisplay(")[1].split("private void removeAndCloseSingleScreen(")[0]
        self.assertIn("TRAMPOLINE_DELIVERED_WARNING", relaunch_body)
        self.assertIn("long genBefore = cancelGen.get();", relaunch_body)
        self.assertIn("ProcResult pr = execProcessResult(", relaunch_body)
        self.assertIn("!pr.timedOut", relaunch_body)
        self.assertIn("pr.exitCode == 0", relaunch_body)
        self.assertNotIn("force_move", relaunch_body)
        self.assertIn("fg0 == null || pkgOnly.equals(fg0)", relaunch_body)
        self.assertIn("Boolean.TRUE.equals(req.opt(\"auto_relaunch\"))", bg_src)

        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("ScreenWakeHoldPolicy.shouldAcquireBatchWakeHold(", svc_src)
        self.assertIn("mapListHasSessionStart(grp.get(\"steps\"))", svc_src)
        self.assertIn("mapListHasSessionStart(grp.get(\"recovery_nav\"))", svc_src)
        self.assertIn('"MISSING_FIELD"', svc_src)
        self.assertIn('"missing_field", "keycode"', svc_src)

        a11y_src = (JAVA_DIR / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        self.assertIn("optNonNullString", a11y_src)
        self.assertIn('"MISSING_FIELD"', a11y_src)
        self.assertIn('"missing_field", "keycode"', a11y_src)
        a11y_key_block = a11y_src.split('case "ui.key":')[1].split("break;")[0]
        self.assertNotIn("select_all", a11y_key_block)

        env_src = (JAVA_DIR / "ChaosEnvelopeVerifier.java").read_text(encoding="utf-8")
        self.assertIn("COMPLETED_CAMPAIGN_REPLAY_CAPACITY = 8192;", env_src)
        self.assertNotIn('"long_press"', env_src.split("ALLOWED_V3_MOBILE_COMMANDS")[1].split(");")[0])
        self.assertNotIn('"replace_text"', env_src.split("ALLOWED_V3_MOBILE_COMMANDS")[1].split(");")[0])
        self.assertIn("MobileCommandHints.mobileCommandHint(", env_src)

        adapter_src = (JAVA_DIR / "ShaftMcpMobileAdapter.java").read_text(encoding="utf-8")
        self.assertIn("MobileCommandHints.mobileCommandHint(", adapter_src)

    def test_java17_real_bytecode_bundle_279_280_281_282(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 javac/java required")

        # Compute Python reference digest for a 55 KB UTF-8 + bidi-isolate payload.
        bidi_payload = "\u2066/* Squarespace CSS */\u2069 " + ("a" * 55_000)
        py_step = {"cmd": "clipboard.set", "text": bidi_payload}
        py_steps_sha = cc.compute_steps_sha256([py_step])
        py_payload_sha = hashlib.sha256(bidi_payload.encode("utf-8")).hexdigest()

        harness = r"""
package org.automatest.chaoscontrol;

import android.content.SharedPreferences;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public final class AndroidVdBundleHarness {
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    static void expectSec(String label, String needle, Runnable r) {
        try {
            r.run();
            throw new AssertionError("Expected SecurityException (" + needle + ") for " + label);
        } catch (SecurityException se) {
            String m = se.getMessage() == null ? "" : se.getMessage();
            if (!m.contains(needle)) {
                throw new AssertionError("Expected '" + needle + "' for " + label + ", got: " + m);
            }
        }
    }

    static Map<String, Object> makeLease(String cid, String stepsSha, int waveIdx, int maxWaves, long nowMs) {
        Map<String, Object> lease = new LinkedHashMap<>();
        lease.put("campaign_id", cid);
        lease.put("plan_digest_sha256", "b".repeat(64));
        lease.put("steps_sha256", stepsSha);
        lease.put("issued_at_ms", nowMs - 1_000L);
        lease.put("expires_at_ms", nowMs + 300_000L);
        lease.put("wave_index", waveIdx);
        lease.put("max_waves", maxWaves);
        lease.put("max_approval_budget", 1);
        lease.put("approvals_consumed", 1);
        lease.put("mid_run_approval_policy", "FORBIDDEN");
        lease.put("post_run_approval_policy", "FORBIDDEN");
        lease.put("unexpected_policy", "SKIP_AND_DEFER_TO_END_REPORT");
        return lease;
    }

    static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> data = new LinkedHashMap<>();
        @Override public String getString(String k, String d) {
            Object v = data.get(k);
            return v instanceof String ? (String) v : d;
        }
        @Override public boolean getBoolean(String k, boolean d) {
            Object v = data.get(k);
            return v instanceof Boolean ? (Boolean) v : d;
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> staged = new LinkedHashMap<>();
                @Override public Editor putString(String k, String v) { staged.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { staged.put(k, v); return this; }
                @Override public void apply() { data.putAll(staged); }
            };
        }
    }

    public static void main(String[] args) throws Exception {
        String expectedPyStepsSha = args[0];
        String expectedPayloadSha = args[1];

        // --- #279: clipboard.set + ui.paste_text (55 KB UTF-8 + U+2066..U+2069) ---
        String bidiPayload = "\u2066/* Squarespace CSS */\u2069 " + "a".repeat(55_000);
        byte[] utf8 = bidiPayload.getBytes(StandardCharsets.UTF_8);
        String javaPayloadSha = SealedConfig.toLowerHex(MessageDigest.getInstance("SHA-256").digest(utf8));
        check(expectedPayloadSha.equals(javaPayloadSha), "UTF-8 bidi SHA-256 parity");

        Map<String, Object> clipStep = new LinkedHashMap<>();
        clipStep.put("cmd", "clipboard.set");
        clipStep.put("text", bidiPayload);
        Map<String, Object> normClip = ShaftMcpMobileAdapter.normalizeStepMap(clipStep);
        check("clipboard.set".equals(normClip.get("cmd")), "clipboard.set allowed");
        check(bidiPayload.equals(normClip.get("text")), "clipboard.set preserves U+2066..U+2069");

        String javaStepsSha = ChaosEnvelopeVerifier.computeCanonicalStepsSha256(
                Collections.singletonMap("steps", Collections.singletonList(clipStep)));
        check(expectedPyStepsSha.equals(javaStepsSha), "Python vs Java canonical steps_sha256 parity on 55KB bidi");

        Map<String, Object> overClip = new LinkedHashMap<>();
        overClip.put("cmd", "clipboard.set");
        overClip.put("text", "z".repeat(ShaftMcpMobileAdapter.MAX_CLIPBOARD_TEXT_LENGTH + 1));
        expectSec("oversized clipboard", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepMap(overClip));

        Map<String, Object> badShaClip = new LinkedHashMap<>();
        badShaClip.put("cmd", "clipboard.set");
        badShaClip.put("text", "ok");
        badShaClip.put("expected_sha256", "not-a-sha");
        expectSec("bad sha256", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepMap(badShaClip));

        Map<String, Object> pasteStep = new LinkedHashMap<>();
        pasteStep.put("cmd", "ui.paste_text");
        pasteStep.put("text", bidiPayload);
        pasteStep.put("select_all_and_paste", Boolean.TRUE);
        Map<String, Object> normPaste = ShaftMcpMobileAdapter.normalizeStepMap(pasteStep);
        check(Boolean.TRUE.equals(normPaste.get("replace_existing")), "select_all_and_paste sets replace_existing");
        check(Boolean.TRUE.equals(normPaste.get("clear_first")), "select_all_and_paste sets clear_first");
        check(Boolean.TRUE.equals(normPaste.get("select_all")), "select_all_and_paste sets select_all");
        check(Boolean.TRUE.equals(normPaste.get("fallback_key_paste")), "fallback_key_paste defaults true");

        // --- #280: ChaosConfigStore default ON + persistence + ScreenWakeHoldPolicy lifecycle ---
        MemPrefs prefs = new MemPrefs();
        ChaosConfigStore store1 = new ChaosConfigStore(prefs);
        check(store1.keepScreenAwakeDuringSession(), "keep_screen_awake_during_session defaults ON");
        store1.setKeepScreenAwakeDuringSession(false);
        check(!store1.keepScreenAwakeDuringSession(), "toggle OFF updates memory");
        ChaosConfigStore store2 = new ChaosConfigStore(prefs);
        check(!store2.keepScreenAwakeDuringSession(), "toggle OFF persists across restart");
        store2.setKeepScreenAwakeDuringSession(true);
        check(new ChaosConfigStore(prefs).keepScreenAwakeDuringSession(), "toggle ON persists across restart");

        final boolean[] awakeUnlocked = new boolean[]{true};
        final int[] acquires = new int[]{0};
        final int[] releases = new int[]{0};
        final long[] lastHoldMs = new long[]{0L};
        ScreenWakeHoldPolicy policy = new ScreenWakeHoldPolicy(new ScreenWakeHoldPolicy.WakeBackend() {
            @Override public boolean isDeviceAwakeAndUnlocked() { return awakeUnlocked[0]; }
            @Override public void acquireScreenHold(long boundedTimeoutMs) { acquires[0]++; lastHoldMs[0] = boundedTimeoutMs; }
            @Override public void releaseScreenHold() { releases[0]++; }
        });

        long t0 = 1_000_000L;
        check(policy.onSessionStart("start_bg", true, t0, 99_999_999L), "acquires when enabled and unlocked");
        check(acquires[0] == 1 && lastHoldMs[0] == ScreenWakeHoldPolicy.MAX_HOLD_CEILING_MS, "clamps to max ceiling");
        check(policy.isHoldActive(t0 + 5_000L), "active before expiry");
        policy.onSessionEnd("stop_bg");
        check(releases[0] == 1 && !policy.isHoldActive(t0 + 6_000L), "released on stop_bg");
        policy.onSessionEnd("stop_bg");
        check(releases[0] == 1, "idempotent release");

        // Setting OFF disables hold
        check(!policy.onSessionStart("start_bg", false, t0, 60_000L), "setting OFF blocks acquire");
        check(acquires[0] == 1, "no acquire when OFF");

        // Device locked/asleep never acquires or unlocks
        awakeUnlocked[0] = false;
        check(!policy.onSessionStart("start_bg", true, t0, 60_000L), "locked device refuses acquire");
        check(acquires[0] == 1, "no acquire when locked");

        // Disconnect / expiry / toggle OFF release cleanly
        awakeUnlocked[0] = true;
        check(policy.onSessionStart("batch", true, t0, 30_000L), "re-acquire for batch");
        check(policy.checkExpiry(t0 + 30_001L), "expires at bounded ceiling");
        check(releases[0] == 2 && !policy.isHoldActive(t0 + 30_001L), "released on expiry");

        check(policy.onSessionStart("batch2", true, t0, 60_000L), "acquire batch2");
        policy.onSettingChanged(false);
        check(releases[0] == 3 && !policy.isHoldActive(t0 + 1_000L), "released when toggled OFF");

        check(policy.onSessionStart("batch3", true, t0, 60_000L), "acquire batch3");
        policy.onDisconnect();
        check(releases[0] == 4 && !policy.isHoldActive(t0 + 1_000L), "released on disconnect");

        // --- #299: Wake sleeping Display 0 for active session and restore prior sleep state ---
        final boolean[] dispAwake = new boolean[]{false};
        final int[] wokeCount = new int[]{0};
        final int[] sleptCount = new int[]{0};
        final int[] holdAcq2 = new int[]{0};
        final int[] holdRel2 = new int[]{0};
        ScreenWakeHoldPolicy wakePolicy = new ScreenWakeHoldPolicy(new ScreenWakeHoldPolicy.WakeBackend() {
            @Override public boolean isDeviceAwakeAndUnlocked() { return dispAwake[0]; }
            @Override public boolean isDisplayAwake() { return dispAwake[0]; }
            @Override public void acquireScreenHold(long ms) { holdAcq2[0]++; }
            @Override public void releaseScreenHold() { holdRel2[0]++; }
            @Override public boolean wakeDisplayAndAcquireHold(long ms) {
                wokeCount[0]++;
                dispAwake[0] = true;
                holdAcq2[0]++;
                return true;
            }
            @Override public void restoreDisplaySleep() {
                sleptCount[0]++;
                dispAwake[0] = false;
            }
        });
        // Scenario A: sleeping + wake OFF -> no wake, no sleep
        check(!wakePolicy.onSessionStart("batch", true, false, t0, 60_000L), "sleeping+OFF refuses wake");
        check(wokeCount[0] == 0 && sleptCount[0] == 0, "sleeping+OFF zero side effects");

        // Scenario B: sleeping + wake ON -> wake -> hold -> restore sleep ONCE on end
        check(wakePolicy.onSessionStart("batch", true, true, t0, 60_000L), "sleeping+ON wakes");
        check(wokeCount[0] == 1 && wakePolicy.wokeDisplayForSession() && dispAwake[0], "woke flagged true");
        check(wakePolicy.onSessionActivity(true, t0 + 1_000L, 60_000L), "activity renews woken hold");
        wakePolicy.onSessionEnd("batch_complete");
        check(sleptCount[0] == 1 && !dispAwake[0] && !wakePolicy.wokeDisplayForSession(), "restores sleep on end");
        wakePolicy.onSessionEnd("batch_complete");
        check(sleptCount[0] == 1, "restore sleep is idempotent");

        // Scenario C: already awake + wake ON -> hold -> NO sleep on end
        dispAwake[0] = true;
        check(wakePolicy.onSessionStart("batch", true, true, t0, 60_000L), "awake+ON holds");
        check(wokeCount[0] == 1 && !wakePolicy.wokeDisplayForSession(), "did not wake already-awake display");
        wakePolicy.onSessionEnd("batch_complete");
        check(sleptCount[0] == 1 && dispAwake[0], "must NOT sleep display user already had awake");

        // Scenario D: disconnect / destroy / TTL expiry all restore sleep
        dispAwake[0] = false;
        check(wakePolicy.onSessionStart("batch", true, true, t0, 5_000L), "wake for disconnect");
        wakePolicy.onDisconnect();
        check(sleptCount[0] == 2 && !dispAwake[0], "disconnect restores sleep");

        check(wakePolicy.onSessionStart("batch", true, true, t0, 5_000L), "wake for destroy");
        wakePolicy.onDestroy();
        check(sleptCount[0] == 3 && !dispAwake[0], "destroy restores sleep");

        check(wakePolicy.onSessionStart("batch", true, true, t0, 5_000L), "wake for expiry");
        check(wakePolicy.checkExpiry(t0 + 5_001L), "expiry fires");
        check(sleptCount[0] == 4 && !dispAwake[0], "expiry restores sleep");

        // --- #281: Chrome VD helpers (inset clamping, desktop site probe, active-tab nav) ---
        int clamped = ChromeVirtualDisplayHelper.clampInsetSafeY(3022, 3120, 115, 0, 35);
        check(clamped == 2970, "edge-to-edge bottom tap y=3022 clamps to 2970, got " + clamped);
        int untouched = ChromeVirtualDisplayHelper.clampInsetSafeY(1500, 3120, 115, 0, 35);
        check(untouched == 1500, "mid-screen tap remains untouched");

        List<Map<String, Object>> nodes = new ArrayList<>();
        Map<String, Object> desktopItem = new LinkedHashMap<>();
        desktopItem.put("id", "com.android.chrome:id/request_desktop_site_id");
        desktopItem.put("text", "Desktop site");
        desktopItem.put("checked", Boolean.TRUE);
        desktopItem.put("bounds", Arrays.asList(700, 1400, 1380, 1520));
        nodes.add(desktopItem);
        check(Boolean.TRUE.equals(ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(nodes)), "detects desktop site ON");
        desktopItem.put("checked", Boolean.FALSE);
        check(Boolean.FALSE.equals(ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(nodes)), "detects desktop site OFF");
        check(ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(Collections.emptyList()) == null, "null when absent");

        int[] fbTab = ChromeVirtualDisplayHelper.fallbackToolbarTarget("tab_switcher", 1440, 3120, 115, 0, 35);
        check(fbTab[1] == 2970, "fallback tab_switcher stays inset-safe at y=2970");

        Map<String, Object> dlReuse = new LinkedHashMap<>();
        dlReuse.put("cmd", "deeplink");
        dlReuse.put("uri", "https://example.org/admin");
        dlReuse.put("in_tab", Boolean.TRUE);
        Map<String, Object> normDl = ShaftMcpMobileAdapter.normalizeStepMap(dlReuse);
        check(Boolean.TRUE.equals(normDl.get("reuse_active_tab")), "in_tab normalizes to reuse_active_tab");

        Map<String, Object> badChromeAct = new LinkedHashMap<>();
        badChromeAct.put("cmd", "deeplink");
        badChromeAct.put("chrome_action", "drop_database");
        expectSec("bad chrome_action", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepMap(badChromeAct));

        Map<String, Object> tapSafe = new LinkedHashMap<>();
        tapSafe.put("cmd", "tap");
        tapSafe.put("x", 1100);
        tapSafe.put("y", 3015);
        tapSafe.put("toolbar_safe", Boolean.TRUE);
        Map<String, Object> normTap = ShaftMcpMobileAdapter.normalizeStepMap(tapSafe);
        check(Boolean.TRUE.equals(normTap.get("inset_safe")), "toolbar_safe sets inset_safe");

        // --- #282: Completed single-wave lease eviction + key chords/repeat/sequence ---
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier("0".repeat(64), "dummy", 64);
        long now = 1_760_000_000_000L;
        String dummySha = "c".repeat(64);
        for (int i = 0; i < 200; i++) {
            Map<String, Object> l = makeLease("single-wave-" + i, dummySha, 0, 1, now);
            verifier.verifyCampaignLeaseOnly(l, dummySha, now);
        }
        check(verifier.activeCampaignCacheSize() == 0, "single-wave leases evicted from active cache");
        check(verifier.completedCampaignReplaySize() == 200, "completed single-wave leases tracked in replay ring");

        // Replay of completed single-wave lease MUST still fail closed!
        expectSec("replay completed single-wave", "APPROVAL_BUDGET_EXCEEDED", () ->
                verifier.verifyCampaignLeaseOnly(makeLease("single-wave-42", dummySha, 0, 1, now), dummySha, now));

        // Steps digest mismatch MUST still fail closed!
        expectSec("steps digest mismatch", "STEPS_DIGEST_MISMATCH", () ->
                verifier.verifyCampaignLeaseOnly(makeLease("single-wave-bad-sha", dummySha, 0, 1, now), "d".repeat(64), now));

        // Multi-wave (max_waves=2): active after wave 0, evicted after wave 1, replay still blocked!
        verifier.verifyCampaignLeaseOnly(makeLease("multi-1", dummySha, 0, 2, now), dummySha, now);
        check(verifier.activeCampaignCacheSize() == 1, "active multi-wave occupies 1 slot");
        verifier.verifyCampaignLeaseOnly(makeLease("multi-1", dummySha, 1, 2, now), dummySha, now);
        check(verifier.activeCampaignCacheSize() == 0, "completed multi-wave evicted on final wave");
        expectSec("replay completed multi-wave", "APPROVAL_BUDGET_EXCEEDED", () ->
                verifier.verifyCampaignLeaseOnly(makeLease("multi-1", dummySha, 0, 2, now), dummySha, now));

        // Unsealed verifyCampaignLeaseOnly MUST reject empty steps_sha256!
        Map<String, Object> emptyShaLease = makeLease("empty-sha-1", "", 0, 1, now);
        expectSec("empty steps_sha256", "STEPS_DIGEST_MISMATCH", () ->
                verifier.verifyCampaignLeaseOnly(emptyShaLease, dummySha, now));

        // Fail-closed replay capacity: filling all 2048 unexpired slots rejects the 2049th instead of silent eviction!
        ChaosEnvelopeVerifier capVerifier = new ChaosEnvelopeVerifier("0".repeat(64), "dummy", 64);
        for (int i = 0; i < ChaosEnvelopeVerifier.COMPLETED_CAMPAIGN_REPLAY_CAPACITY; i++) {
            capVerifier.verifyCampaignLeaseOnly(makeLease("cap-" + i, dummySha, 0, 1, now), dummySha, now);
        }
        expectSec("completed replay capacity full", "APPROVAL_BUDGET_EXCEEDED", () ->
                capVerifier.verifyCampaignLeaseOnly(makeLease("cap-overflow", dummySha, 0, 1, now), dummySha, now));
        // Still rejects replay of entry 0!
        expectSec("cap-0 still blocked", "APPROVAL_BUDGET_EXCEEDED", () ->
                capVerifier.verifyCampaignLeaseOnly(makeLease("cap-0", dummySha, 0, 1, now), dummySha, now));
        // After TTL expiry, old entries prune cleanly and new leases succeed.
        capVerifier.verifyCampaignLeaseOnly(makeLease("cap-after-ttl", dummySha, 0, 1, now + 400_000L), dummySha, now + 400_000L);
        check(capVerifier.completedCampaignReplaySize() == 1, "expired replay entries pruned cleanly");

        // Leading-zero & KEYCODE_-prefixed HOME/BACK canonicalization (Adv R1 P1 #2 + Adv R2 P1 #1)
        check("home".equals(OwnerPolicy.resolvePolicyCommand("key", "03")), "OwnerPolicy canonicalizes 03 -> home");
        check("home".equals(OwnerPolicy.resolvePolicyCommand("key", "KEYCODE_03")), "OwnerPolicy canonicalizes KEYCODE_03 -> home");
        check("back".equals(OwnerPolicy.resolvePolicyCommand("ui.key", "004")), "OwnerPolicy canonicalizes 004 -> back");
        check("back".equals(OwnerPolicy.resolvePolicyCommand("ui.key", "KEYCODE_04")), "OwnerPolicy canonicalizes KEYCODE_04 -> back");
        for (String sneakyHome : new String[]{"03", "003", "0003", "KEYCODE_3", "KEYCODE_03"}) {
            Map<String, Object> sneaky = new LinkedHashMap<>();
            sneaky.put("cmd", "key");
            sneaky.put("keycode", sneakyHome);
            expectSec("leading-zero HOME " + sneakyHome, "HOME_FORBIDDEN_ON_BG_DISPLAY",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(sneaky));
            Map<String, Object> sneakySeq = new LinkedHashMap<>();
            sneakySeq.put("cmd", "key");
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("keycode", sneakyHome);
            sneakySeq.put("sequence", Collections.singletonList(item));
            expectSec("leading-zero HOME in sequence " + sneakyHome, "HOME_FORBIDDEN_ON_BG_DISPLAY",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(sneakySeq));
        }

        // Key modifier chords, select_all, bounded repeat, and sequence
        Map<String, Object> selAll = new LinkedHashMap<>();
        selAll.put("cmd", "key");
        selAll.put("select_all", Boolean.TRUE);
        Map<String, Object> normSel = ShaftMcpMobileAdapter.normalizeStepMap(selAll);
        check("A".equals(normSel.get("keycode")), "select_all maps to A");
        check(Collections.singletonList("CTRL").equals(normSel.get("modifiers")), "select_all maps to CTRL");

        Map<String, Object> repDel = new LinkedHashMap<>();
        repDel.put("cmd", "key");
        repDel.put("keycode", "DEL");
        repDel.put("repeat", 40);
        Map<String, Object> normDel = ShaftMcpMobileAdapter.normalizeStepMap(repDel);
        check(Long.valueOf(40L).equals(normDel.get("repeat")), "repeat 40 preserved");

        Map<String, Object> overRep = new LinkedHashMap<>();
        overRep.put("cmd", "key");
        overRep.put("keycode", "DEL");
        overRep.put("repeat", 65);
        expectSec("repeat > 64", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepMap(overRep));

        Map<String, Object> badMod = new LinkedHashMap<>();
        badMod.put("cmd", "key");
        badMod.put("keycode", "A");
        badMod.put("modifiers", Collections.singletonList("SUPER_EVIL"));
        expectSec("bad modifier", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepMap(badMod));

        Map<String, Object> seqStep = new LinkedHashMap<>();
        seqStep.put("cmd", "ui.key");
        List<Map<String, Object>> seqList = new ArrayList<>();
        Map<String, Object> s1 = new LinkedHashMap<>(); s1.put("select_all", Boolean.TRUE);
        Map<String, Object> s2 = new LinkedHashMap<>(); s2.put("keycode", "DEL"); s2.put("repeat", 2);
        Map<String, Object> s3 = new LinkedHashMap<>(); s3.put("keycode", "PASTE");
        seqList.add(s1); seqList.add(s2); seqList.add(s3);
        seqStep.put("sequence", seqList);
        Map<String, Object> normSeq = ShaftMcpMobileAdapter.normalizeStepMap(seqStep);
        check("key".equals(normSeq.get("cmd")) && normSeq.get("sequence") instanceof List, "key sequence normalized");

        Map<String, Object> homeSeq = new LinkedHashMap<>();
        homeSeq.put("cmd", "key");
        Map<String, Object> badHome = new LinkedHashMap<>(); badHome.put("keycode", "HOME");
        homeSeq.put("sequence", Collections.singletonList(badHome));
        expectSec("HOME in sequence on bg", "HOME_FORBIDDEN_ON_BG_DISPLAY", () -> ShaftMcpMobileAdapter.normalizeStepMap(homeSeq));

        // --- #289 / #290: batch wake hold, replay cap 8192, hints, MISSING_FIELD, rollover, a11y reason ---
        check(!ScreenWakeHoldPolicy.shouldAcquireBatchWakeHold(false),
                "read-only batch must not acquire wake hold");
        check(ScreenWakeHoldPolicy.shouldAcquireBatchWakeHold(true),
                "mutating/session-start batch acquires wake hold");

        VirtualDisplayWatchdog.RolloverTracker rtWake = new VirtualDisplayWatchdog.RolloverTracker();
        rtWake.onDisplayCreated(77);
        rtWake.onIdleExpired(77);
        check(rtWake.evaluateBackgroundAccess("internal.wake_display_panel", -1, false, false, false, false).decision
                        == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "internal.wake_display_panel must bypass expired-display rollover gate");
        check(rtWake.evaluateBackgroundAccess("internal.sleep_display_panel", -1, false, false, false, false).decision
                        == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "internal.sleep_display_panel must bypass expired-display rollover gate");

        Map<String, Object> roWithAutoRelaunch = new LinkedHashMap<>();
        roWithAutoRelaunch.put("cmd", "tree");
        roWithAutoRelaunch.put("auto_relaunch", Boolean.TRUE);
        check(ChaosEnvelopeVerifier.isMutatingStepMap(roWithAutoRelaunch),
                "auto_relaunch=true marks otherwise read-only step as mutating");
        expectSec("auto_relaunch forbidden in INVESTIGATE", "PHASE0_MUTATION_FORBIDDEN",
                () -> ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(roWithAutoRelaunch));
        Map<String, Object> roWithAutoRelaunchStr = new LinkedHashMap<>();
        roWithAutoRelaunchStr.put("cmd", "tree");
        roWithAutoRelaunchStr.put("auto_relaunch", "true");
        check(ChaosEnvelopeVerifier.isMutatingStepMap(roWithAutoRelaunchStr),
                "string auto_relaunch='true' fails closed as mutating");

        check(ChaosEnvelopeVerifier.COMPLETED_CAMPAIGN_REPLAY_CAPACITY == 8192,
                "COMPLETED_CAMPAIGN_REPLAY_CAPACITY must be 8192");

        // Hints on disallowed mobile commands (still strictly rejected with CWE78_CMD_REJECTED)
        Map<String, Object> badLongPress = new LinkedHashMap<>();
        badLongPress.put("cmd", "long_press");
        expectSec("long_press hint adapter", "Use cmd='tap' with long_press_ms in [0, 5000]",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(badLongPress));
        expectSec("long_press rejected code", "CWE78_CMD_REJECTED",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(badLongPress));

        Map<String, Object> badReplace = new LinkedHashMap<>();
        badReplace.put("cmd", "replace_text");
        expectSec("replace_text hint adapter", "Use cmd='type' with replace_existing=true (or ui.replace_text)",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(badReplace));
        expectSec("replace_text rejected code", "CWE78_CMD_REJECTED",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(badReplace));

        expectSec("long_press hint verifier v3", "Use cmd='tap' with long_press_ms in [0, 5000]",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(badLongPress));
        expectSec("replace_text hint verifier v3", "Use cmd='type' with replace_existing=true (or ui.replace_text)",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(badReplace));

        // MISSING_FIELD for key missing keycode (wrong field 'code' or null keycode)
        Map<String, Object> keyWrongField = new LinkedHashMap<>();
        keyWrongField.put("cmd", "key");
        keyWrongField.put("code", "66");
        expectSec("key code field missing keycode", "MISSING_FIELD",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(keyWrongField));
        expectSec("key code field names keycode", "keycode",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(keyWrongField));

        Map<String, Object> keyNullField = new LinkedHashMap<>();
        keyNullField.put("cmd", "key");
        keyNullField.put("keycode", null);
        expectSec("key null keycode", "MISSING_FIELD",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(keyNullField));

        Map<String, Object> keySeqNull = new LinkedHashMap<>();
        keySeqNull.put("cmd", "key");
        Map<String, Object> badSeqItem = new LinkedHashMap<>();
        badSeqItem.put("keycode", null);
        keySeqNull.put("sequence", Collections.singletonList(badSeqItem));
        expectSec("key sequence null keycode", "MISSING_FIELD",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(keySeqNull));

        // --- #296: MobileCommandHints parity, keycode/key fallback, isDesktopSiteMenuVisible ---
        for (String hCmd : Arrays.asList(null, "", "tap", "long_press", "LONG_PRESS", "replace_text", " replace_text ")) {
            String expectedHint = MobileCommandHints.mobileCommandHint(hCmd);
            check(expectedHint.equals(ChaosEnvelopeVerifier.mobileCommandHint(hCmd)),
                    "ChaosEnvelopeVerifier hint parity for " + hCmd);
            check(expectedHint.equals(ShaftMcpMobileAdapter.mobileCommandHint(hCmd)),
                    "ShaftMcpMobileAdapter hint parity for " + hCmd);
        }

        Map<String, Object> keyNullFallback = new LinkedHashMap<>();
        keyNullFallback.put("cmd", "key");
        keyNullFallback.put("keycode", null);
        keyNullFallback.put("key", "ENTER");
        Map<String, Object> normKeyNullFallback = ShaftMcpMobileAdapter.normalizeStepMap(keyNullFallback);
        check("ENTER".equals(normKeyNullFallback.get("keycode")),
                "top-level null keycode falls back to key=ENTER");

        Map<String, Object> keyBlankFallback = new LinkedHashMap<>();
        keyBlankFallback.put("cmd", "key");
        keyBlankFallback.put("keycode", "  ");
        keyBlankFallback.put("key", "BACK");
        Map<String, Object> normKeyBlankFallback = ShaftMcpMobileAdapter.normalizeStepMap(keyBlankFallback);
        check("BACK".equals(normKeyBlankFallback.get("keycode")),
                "top-level blank keycode falls back to key=BACK");

        Map<String, Object> keySeqFallback = new LinkedHashMap<>();
        keySeqFallback.put("cmd", "key");
        Map<String, Object> seqItemNull = new LinkedHashMap<>();
        seqItemNull.put("keycode", null);
        seqItemNull.put("key", "ENTER");
        Map<String, Object> seqItemBlank = new LinkedHashMap<>();
        seqItemBlank.put("keycode", "  ");
        seqItemBlank.put("key", "BACK");
        keySeqFallback.put("sequence", Arrays.asList(seqItemNull, seqItemBlank));
        Map<String, Object> normSeqFallback = ShaftMcpMobileAdapter.normalizeStepMap(keySeqFallback);
        List<?> normSeqItems = (List<?>) normSeqFallback.get("sequence");
        check("ENTER".equals(((Map<?, ?>) normSeqItems.get(0)).get("keycode")),
                "sequence[0] null keycode falls back to key=ENTER");
        check("BACK".equals(((Map<?, ?>) normSeqItems.get(1)).get("keycode")),
                "sequence[1] blank keycode falls back to key=BACK");

        Map<String, Object> desktopNode = new LinkedHashMap<>();
        desktopNode.put("text", "Desktop site");
        desktopNode.put("checked", Boolean.FALSE);
        Map<String, Object> otherNode = new LinkedHashMap<>();
        otherNode.put("text", "Bookmarks");
        check(ChromeVirtualDisplayHelper.isDesktopSiteMenuVisible(Arrays.asList(otherNode, desktopNode)),
                "isDesktopSiteMenuVisible true when Desktop site node present");
        check(!ChromeVirtualDisplayHelper.isDesktopSiteMenuVisible(Collections.singletonList(otherNode)),
                "isDesktopSiteMenuVisible false after menu dismissed");
        check(!ChromeVirtualDisplayHelper.isDesktopSiteMenuVisible(Collections.emptyList()),
                "isDesktopSiteMenuVisible false on empty list");
        check(!ChromeVirtualDisplayHelper.isDesktopSiteMenuVisible(null),
                "isDesktopSiteMenuVisible false on null list");

        // --- Adv R1: strict keycode/key types + Chrome overflow menu visibility ---
        List<Object> badKeyValues = Arrays.<Object>asList(
                Boolean.TRUE,
                Collections.singletonList("ENTER"),
                Collections.singletonMap("a", "b"),
                Double.valueOf(66.5)
        );
        for (String badField : Arrays.asList("keycode", "key")) {
            for (Object badVal : badKeyValues) {
                Map<String, Object> badTop = new LinkedHashMap<>();
                badTop.put("cmd", "key");
                badTop.put(badField, badVal);
                expectSec("top-level non-string/non-int " + badField + "=" + badVal, "PAYLOAD_INVALID",
                        () -> ShaftMcpMobileAdapter.normalizeStepMap(badTop));

                Map<String, Object> badSeq = new LinkedHashMap<>();
                badSeq.put("cmd", "key");
                Map<String, Object> badSeqEntry = new LinkedHashMap<>();
                badSeqEntry.put(badField, badVal);
                badSeq.put("sequence", Collections.singletonList(badSeqEntry));
                expectSec("sequence non-string/non-int " + badField + "=" + badVal, "PAYLOAD_INVALID",
                        () -> ShaftMcpMobileAdapter.normalizeStepMap(badSeq));
            }
        }

        Map<String, Object> intKeyStep = new LinkedHashMap<>();
        intKeyStep.put("cmd", "key");
        intKeyStep.put("keycode", Integer.valueOf(66));
        Map<String, Object> normIntKey = ShaftMcpMobileAdapter.normalizeStepMap(intKeyStep);
        check("66".equals(normIntKey.get("keycode")), "integral keycode=66 normalizes to \"66\"");

        Map<String, Object> menuListNode = new LinkedHashMap<>();
        menuListNode.put("id", "com.android.chrome:id/app_menu_list");
        Map<String, Object> downloadsMenuNode = new LinkedHashMap<>();
        downloadsMenuNode.put("resource_id", "com.android.chrome:id/downloads_menu_id");
        Map<String, Object> desktopRidNode = new LinkedHashMap<>();
        desktopRidNode.put("id", "com.android.chrome:id/request_desktop_site_id");
        check(ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(Collections.singletonList(menuListNode)),
                "isChromeOverflowMenuVisible true for app_menu_list");
        check(ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(Collections.singletonList(downloadsMenuNode)),
                "isChromeOverflowMenuVisible true for downloads_menu_id");
        check(ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(Collections.singletonList(desktopRidNode)),
                "isChromeOverflowMenuVisible true for request_desktop_site");

        Map<String, Object> toolbarMenuBtn = new LinkedHashMap<>();
        toolbarMenuBtn.put("id", "com.android.chrome:id/menu_button");
        Map<String, Object> contextMenuNode = new LinkedHashMap<>();
        contextMenuNode.put("id", "com.android.chrome:id/context_menu_list");
        check(!ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(Collections.singletonList(contextMenuNode)),
                "isChromeOverflowMenuVisible false for non-overflow context_menu_list");
        Map<String, Object> toolbarUrlBar = new LinkedHashMap<>();
        toolbarUrlBar.put("id", "com.android.chrome:id/url_bar");
        Map<String, Object> toolbarTabSwitcher = new LinkedHashMap<>();
        toolbarTabSwitcher.put("id", "com.android.chrome:id/tab_switcher_button");
        List<Map<String, Object>> staticToolbarNodes = Arrays.asList(toolbarMenuBtn, toolbarUrlBar, toolbarTabSwitcher);
        check(!ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(staticToolbarNodes),
                "isChromeOverflowMenuVisible false for static toolbar nodes");
        check(!ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(Collections.emptyList()),
                "isChromeOverflowMenuVisible false on empty list");
        check(!ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(null),
                "isChromeOverflowMenuVisible false on null list");

        // VirtualDisplayWatchdog.RolloverTracker
        VirtualDisplayWatchdog.RolloverTracker rt = new VirtualDisplayWatchdog.RolloverTracker();
        check(rt.evaluateBackgroundAccess("tap", -1, false, false, false, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "initial no-expiry tap allows creation");
        rt.onBackgroundLaunched(42, "com.example.app/.Main");
        check(rt.hasLaunchedOnDisplay(42), "hasLaunchedOnDisplay true for launched display 42");
        check(!rt.hasLaunchedOnDisplay(99), "hasLaunchedOnDisplay false for unlaunched display 99");
        check(rt.evaluateBackgroundAccess("tap", 42, true, true, false, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "active display allows access");
        check(rt.evaluateBackgroundAccess("tap", 99, false, true, false, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED,
                "stale explicit display_id requires relaunch");
        check(rt.evaluateBackgroundAccess("tap", 99, false, true, true, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED,
                "stale explicit display_id with active sibling refuses auto_relaunch hijack");
        rt.onIdleExpired(42);
        check(!rt.hasLaunchedOnDisplay(42), "hasLaunchedOnDisplay cleared on idle expiry");
        VirtualDisplayWatchdog.RolloverTracker.Evaluation expEval =
                rt.evaluateBackgroundAccess("tap", -1, false, false, false, false);
        check(expEval.decision == VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED,
                "idle expiry requires relaunch");
        check(expEval.expiredDisplayId == 42 && "com.example.app/.Main".equals(expEval.lastPackage),
                "idle expiry reports expired_display_id and lastPackage");
        check(rt.evaluateBackgroundAccess("tap", -1, false, false, true, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.AUTO_RELAUNCH,
                "auto_relaunch=true permits relaunch when not blocked");
        check(rt.evaluateBackgroundAccess("tap", -1, false, false, true, true).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED,
                "owner-blocked target blocks auto_relaunch");
        check(rt.evaluateBackgroundAccess("tap", 0, false, false, false, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "main display 0 bypasses bg rollover check");
        rt.onExplicitStop();
        check(rt.evaluateBackgroundAccess("tap", -1, false, false, false, false).decision
                == VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW,
                "explicit stop_bg clears expired marker");
        check(rt.lastLaunchedTarget().isEmpty() && !rt.isIdleExpired() && !rt.hasLaunchedOnDisplay(42),
                "explicit stop_bg clears lastLaunchedTarget, idleExpired, and lastLaunchedDisplayId");

        // onBackgroundDeeplinked updates display + target (and clears stale target when empty)
        rt.onBackgroundLaunched(50, "com.old.app/.Main");
        rt.onIdleExpired(50);
        rt.onBackgroundDeeplinked(51, "com.new.app");
        check(!rt.isIdleExpired() && rt.hasLaunchedOnDisplay(51) && "com.new.app".equals(rt.lastLaunchedTarget()),
                "onBackgroundDeeplinked with target sets display/target and clears idleExpired");
        rt.onIdleExpired(51);
        rt.onBackgroundDeeplinked(52, "");
        check(!rt.isIdleExpired() && rt.hasLaunchedOnDisplay(52) && rt.lastLaunchedTarget().isEmpty(),
                "onBackgroundDeeplinked with empty target clears stale lastLaunchedTarget and idleExpired");

        // RolloverTracker.formatRecoveryMessage provides actionable, sanitized recovery text (#327)
        String msgNormal = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                239, "com.example.app/.Main", false, false, null);
        check(msgNormal.contains("239") && msgNormal.contains("com.example.app/.Main")
                        && msgNormal.contains("cmd='launch'") && msgNormal.contains("auto_relaunch=true"),
                "normal expiry message must name display, package, and recovery options");
        String msgSibling = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                240, "com.example.app/.Main", false, true, "No frame\nrendered");
        check(msgSibling.contains("240") && msgSibling.contains("refusing auto_relaunch")
                        && msgSibling.contains("active display_id") && !msgSibling.contains("\n")
                        && msgSibling.contains("No frame rendered"),
                "sibling active message must warn and sanitize newlines in cause");
        String msgAutoFail = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                241, "", true, false, null);
        check(msgAutoFail.contains("241") && msgAutoFail.contains("auto_relaunch failed")
                        && msgAutoFail.contains("owner policy") && !msgAutoFail.contains("''"),
                "auto_relaunch failure message omits empty package hint and explains policy");
        String msgNoPkg = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                0, "", false, false, null);
        check(!msgNoPkg.contains("auto_relaunch=true") && msgNoPkg.contains("cmd='launch' first.")
                        && !msgNoPkg.contains("display 0"),
                "empty package and non-positive displayId omit auto_relaunch=true and display 0");
        String msgPrecedence = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                242, "com.example.app/.Main", true, true, "\u001B[31mNo frame.\u001B[0m\u202E.");
        check(msgPrecedence.contains("refusing auto_relaunch") && !msgPrecedence.contains("auto_relaunch failed")
                        && !msgPrecedence.contains("\u001B") && !msgPrecedence.contains("\u202E")
                        && !msgPrecedence.contains(".)") && msgPrecedence.contains("(No frame)"),
                "sibling precedence consistent, ANSI/bidi stripped, trailing period trimmed");
        StringBuilder longCause = new StringBuilder();
        for (int i = 0; i < 199; i++) longCause.append('x');
        longCause.append("\uD83D\uDE00tail");
        String msgLong = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                243, "", false, false, longCause.toString());
        check(msgLong.contains("\uD83D\uDE00") && !msgLong.contains("tail"),
                "cause truncation keeps full surrogate pair on code-point boundary");
        check(msgNormal.contains("outside Phase 0 INVESTIGATE"),
                "auto_relaunch hint notes Phase 0 INVESTIGATE restriction");
        String msgAnsiAll = VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                244, "com.example.app/.Main", false, false,
                "\u001B]0;evil title\u0007\u001BPdcs\u001B\\\u009B31merr\u0001\u0002\u0003\uD83Dtext");
        check(!msgAnsiAll.contains("evil title") && !msgAnsiAll.contains("dcs")
                        && !msgAnsiAll.contains("31m") && !msgAnsiAll.contains("\uD83D")
                        && msgAnsiAll.contains("(err text)"),
                "OSC/DCS/C1 ANSI, control runs, and unpaired surrogates sanitized cleanly");

        // classifyA11yFallbackException returns closed non-PII tokens
        check("A11Y_SECURITY_EXCEPTION".equals(
                ShaftMcpMobileAdapter.classifyA11yFallbackException(new SecurityException("secret PII token"))),
                "SecurityException maps to non-PII code");
        check("A11Y_ILLEGAL_STATE".equals(
                ShaftMcpMobileAdapter.classifyA11yFallbackException(new IllegalStateException("secret user text"))),
                "IllegalStateException maps to non-PII code");
        check("A11Y_NULL_POINTER".equals(
                ShaftMcpMobileAdapter.classifyA11yFallbackException(new NullPointerException("node desc"))),
                "NullPointerException maps to non-PII code");
        check("A11Y_RUNTIME_ERROR".equals(
                ShaftMcpMobileAdapter.classifyA11yFallbackException(new RuntimeException("raw msg"))),
                "RuntimeException maps to non-PII code");

        System.out.println("ALL_ANDROID_VD_279_282_JAVA17_OK");
    }
}
"""

        # Reuse exact minimal stubs from scripts/ci/check_android_stubs_compile.py
        sys.path.insert(0, str(_ROOT / "scripts" / "ci"))
        import check_android_stubs_compile as stubs_mod  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="cc-vd-279-282-") as td:
            tmp = Path(td)
            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
            src_paths: list[str] = []
            for rel, content in stubs_mod.STUB_FILES.items():
                fp = stubs_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                src_paths.append(str(fp))
            harness_path = tmp / "AndroidVdBundleHarness.java"
            harness_path.write_text(harness, encoding="utf-8")
            src_paths.append(str(harness_path))
            for name in (
                "SealedConfig.java",
                "SealedPairingDefaults.java",
                "SwipeValidator.java",
                "MobileCommandHints.java",
                "OwnerPolicy.java",
                "ScreenWakeHoldPolicy.java",
                "VirtualDisplayWatchdog.java",
                "ChromeVirtualDisplayHelper.java",
                "ShaftMcpMobileAdapter.java",
                "ChaosEnvelopeVerifier.java",
                "ChaosConfigStore.java",
            ):
                src_paths.append(str(JAVA_DIR / name))

            comp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:-options", "-d", str(out_dir), *src_paths],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")

            run = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.AndroidVdBundleHarness", py_steps_sha, py_payload_sha],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, f"java harness failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("ALL_ANDROID_VD_279_282_JAVA17_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
