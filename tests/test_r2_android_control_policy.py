"""Tests for Round 2 Android control helpers, ui.paste_text parity, display sentinels, and OwnerPolicy wiring."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from security import chaos_crypto as cc
import chaos_control_relay as relay

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_R2_JDK17_HARNESS = r"""
package org.automatest.chaoscontrol;

import java.util.*;

public final class R2HelpersHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void expectSecurity(String label, String needle, Runnable fn) {
        try {
            fn.run();
            throw new AssertionError(label + ": expected SecurityException containing " + needle);
        } catch (SecurityException se) {
            check(String.valueOf(se.getMessage()).contains(needle),
                    label + ": expected '" + needle + "', got " + se.getMessage());
        }
    }

    public static void main(String[] args) throws Exception {
        // 1. AndroidTreeCompact: TreeSignature changes when text changes at equal node count
        AndroidTreeCompact.NodeSnapshot a1 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "title", "Inbox", "", "", 0, 0, 400, 100,
                Arrays.asList("enabled"), false, "none", true, 2);
        AndroidTreeCompact.NodeSnapshot a2 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "title", "Sent", "", "", 0, 0, 400, 100,
                Arrays.asList("enabled"), false, "none", true, 2);
        AndroidTreeCompact.TreeSignature s1 = AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a1));
        AndroidTreeCompact.TreeSignature s2 = AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a2));
        check(s1.nodeCount == s2.nodeCount, "node counts must match");
        check(!s1.matches(s2), "TreeSignature must change when text changes at identical count");
        check(s1.matches(AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a1))), "TreeSignature deterministic");

        // QuietWindowTracker
        check(AndroidTreeCompact.FIRST_CHANGE_MS == 600L, "FIRST_CHANGE_MS");
        check(AndroidTreeCompact.QUIET_MS == 250L, "QUIET_MS");
        check(AndroidTreeCompact.CAP_MS == 2500L, "CAP_MS");
        AndroidTreeCompact.QuietWindowTracker q1 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 1000L);
        check(!q1.update(s1.sha256Hex, 1200L).done, "waiting before first change timeout");
        AndroidTreeCompact.QuietWindowStatus noChg = q1.update(s1.sha256Hex, 1600L);
        check(noChg.done && noChg.settled && !noChg.changed, "no_change_timeout at 600ms");

        AndroidTreeCompact.QuietWindowTracker q2 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 1000L);
        check(!q2.update(s2.sha256Hex, 1100L).done, "change detected, quiet window not yet met");
        check(!q2.update(s2.sha256Hex, 1349L).done, "still within 250ms quiet window");
        AndroidTreeCompact.QuietWindowStatus settled = q2.update(s2.sha256Hex, 1350L);
        check(settled.done && settled.settled && settled.changed, "settled after 250ms quiet window");

        AndroidTreeCompact.QuietWindowTracker q3 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 0L);
        for (int i = 1; i <= 12; i++) {
            AndroidTreeCompact.QuietWindowStatus st = q3.update(i % 2 == 0 ? s1.sha256Hex : s2.sha256Hex, i * 200L);
            if (i * 200L < 2500L) check(!st.done, "flapping must not settle before cap");
        }
        AndroidTreeCompact.QuietWindowStatus capped = q3.update(s2.sha256Hex, 2500L);
        check(capped.done && !capped.settled && "cap_reached".equals(capped.reason), "cap_reached at 2500ms");

        // Occlusion culling (union of two higher-z opaque rects covers 100%)
        AndroidTreeCompact.NodeSnapshot topL = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "tl", "L", "", "", 0, 0, 50, 100, Collections.emptyList(), false, "none", true, 3);
        AndroidTreeCompact.NodeSnapshot topR = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "tr", "R", "", "", 50, 0, 100, 100, Collections.emptyList(), false, "none", true, 2);
        AndroidTreeCompact.NodeSnapshot glass = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "g", "G", "", "", 0, 100, 100, 200, Collections.emptyList(), false, "none", false, 2);
        AndroidTreeCompact.NodeSnapshot hidden = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "h", "H", "", "", 0, 0, 100, 100, Collections.emptyList(), false, "none", true, 1);
        AndroidTreeCompact.NodeSnapshot visibleUnderGlass = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "v", "V", "", "", 0, 100, 100, 200, Collections.emptyList(), false, "none", true, 1);
        List<AndroidTreeCompact.NodeSnapshot> culled = AndroidTreeCompact.cullOccluded(
                Arrays.asList(topL, topR, glass, hidden, visibleUnderGlass));
        check(culled.size() == 4, "hidden node must be culled while transparent-covered node stays");

        // withoutRepeats + transitive sortRowOrder
        List<AndroidTreeCompact.NodeSnapshot> deduped = AndroidTreeCompact.withoutRepeats(Arrays.asList(a1, a1, a2));
        check(deduped.size() == 2, "withoutRepeats deduped duplicate node");
        AndroidTreeCompact.NodeSnapshot r1 = new AndroidTreeCompact.NodeSnapshot("p", "T", "1", "a", "", "", 50, 10, 80, 30, null, false, "none", false, 0);
        AndroidTreeCompact.NodeSnapshot r2 = new AndroidTreeCompact.NodeSnapshot("p", "T", "2", "b", "", "", 10, 10, 40, 30, null, false, "none", false, 0);
        AndroidTreeCompact.NodeSnapshot r3 = new AndroidTreeCompact.NodeSnapshot("p", "T", "3", "c", "", "", 0, 50, 100, 90, null, false, "none", false, 0);
        List<AndroidTreeCompact.NodeSnapshot> sorted = AndroidTreeCompact.sortRowOrder(Arrays.asList(r3, r1, r2));
        check("2".equals(sorted.get(0).id) && "1".equals(sorted.get(1).id) && "3".equals(sorted.get(2).id), "row order top then left");

        // coord_space + hint + tri-state checked
        int[] dp = AndroidTreeCompact.convertBounds(0, 320, 480, 640, 1080, 2400, 320, "dp");
        check(Arrays.equals(dp, new int[]{0, 160, 240, 320}), "dp conversion");
        int[] norm = AndroidTreeCompact.convertBounds(0, 600, 540, 1200, 1080, 2400, 320, "norm1000");
        check(Arrays.equals(norm, new int[]{0, 250, 500, 500}), "norm1000 conversion");
        check("[REDACTED_PASSWORD]".equals(AndroidTreeCompact.extractTextHint("PIN", true)), "hint redacted on password");
        check("mixed".equals(AndroidTreeCompact.triStateCheckedFromCode(AndroidTreeCompact.CHECKED_STATE_PARTIAL, false, true)), "tri-state mixed");
        check("none".equals(AndroidTreeCompact.triStateChecked(false, false)), "tri-state none");
        try {
            AndroidTreeCompact.normalizeCoordSpace("bogus");
            throw new AssertionError("expected IllegalArgumentException for bogus coord_space");
        } catch (IllegalArgumentException expected) {
            // ok
        }

        // 2. TextInsertPolicy
        check(!TextInsertPolicy.canRewrite(true, true), "password rewrite forbidden");
        check(TextInsertPolicy.canRewrite(false, true), "normal editable rewrite allowed");
        check(Arrays.asList("set_text", "paste", "ime").equals(TextInsertPolicy.PLAN_ORDER), "plan order");
        check(Arrays.asList("focus", "insert", "verify", "enter").equals(TextInsertPolicy.VERIFY_STAGES), "verify stages");
        check(Arrays.asList("paste", "set_text", "ime").equals(TextInsertPolicy.planMethods(true, true)), "paste first");

        TextInsertPolicy.InsertOutcome pwOut = TextInsertPolicy.evaluatePostInsert(true, true, false, true, "secret123", "paste");
        check(TextInsertPolicy.UNKNOWN_NO_RETRY.equals(pwOut.outcome) && "[REDACTED_PASSWORD]".equals(pwOut.value), "password outcome");
        TextInsertPolicy.InsertOutcome unvOut = TextInsertPolicy.evaluatePostInsert(true, false, false, false, "", "set_text");
        check(TextInsertPolicy.UNKNOWN_NO_RETRY.equals(unvOut.outcome) && unvOut.committed, "unverified committed UNKNOWN_NO_RETRY");
        check(TextInsertPolicy.redactEcho("4111 1111 1111 1111", false).contains("[REDACTED_PAN]"), "PAN redacted");
        check(TextInsertPolicy.redactEcho("OTP code is 482910", false).contains("[REDACTED_OTP]"), "OTP redacted");
        check(TextInsertPolicy.redactEcho("Bearer abcdefgh12345678", false).contains("[REDACTED_SECRET]"), "Bearer redacted");
        check("Hello world".equals(TextInsertPolicy.redactEcho("Hello world", false)), "plain text preserved");

        // 3. CommandQueueGate: FIFO + expired + expireAll()
        CommandQueueGate gate = new CommandQueueGate();
        CommandQueueGate.Ticket expired = gate.enqueue("old", 100L, 150L);
        check(expired.isRejected() && CommandQueueGate.DEADLINE_EXPIRED.equals(expired.rejectReason), "pre-expired rejected");

        CommandQueueGate.Ticket t1 = gate.enqueue("first", 5000L, 100L);
        CommandQueueGate.Ticket t2 = gate.enqueue("second", 5000L, 100L);
        CommandQueueGate.Ticket t3 = gate.enqueue("third", 5000L, 100L);
        check(gate.awaitTurn(t1, () -> 200L).admitted, "t1 admitted");
        int cancelled = gate.expireAll();
        check(cancelled == 2, "expireAll cancels t2 & t3");
        CommandQueueGate.GateResult gr2 = gate.awaitTurn(t2, () -> 250L);
        check(!gr2.admitted && CommandQueueGate.CANCELLED_STOP_GUIDE.equals(gr2.errorCode), "t2 cancelled Stop Guide");
        CommandQueueGate.GateResult gr3 = gate.awaitTurn(t3, () -> 250L);
        check(!gr3.admitted && CommandQueueGate.CANCELLED_STOP_GUIDE.equals(gr3.errorCode), "t3 cancelled Stop Guide");
        gate.release(t1);

        // Expired head evicted so live follower runs
        CommandQueueGate.Ticket eHead = gate.enqueue("stale_head", 300L, 100L);
        CommandQueueGate.Ticket live = gate.enqueue("live", 5000L, 100L);
        check(gate.awaitTurn(live, () -> 400L).admitted, "live follower admitted after expired head");
        check(CommandQueueGate.DEADLINE_EXPIRED.equals(eHead.rejectReason), "expired head marked DEADLINE_EXPIRED");
        gate.release(live);

        // 4. AppMatcher + SwipeValidator reuse
        Map<String, String> apps = new LinkedHashMap<>();
        apps.put("com.whatsapp", "WhatsApp");
        apps.put("org.mozilla.firefox", "Firefox");
        check("com.whatsapp".equals(AppMatcher.bestMatchPackage("whats app", apps)), "fuzzy WhatsApp match");
        check("org.mozilla.firefox".equals(AppMatcher.bestMatchPackage("firefx", apps)), "typo Firefox match");
        Set<String> dynLaunchers = new HashSet<>(Collections.singletonList("com.example.customhome"));
        check(AppMatcher.isLauncherPackage("COM.EXAMPLE.CUSTOMHOME", dynLaunchers), "dynamic launcher match");
        check(!AppMatcher.isLauncherPackage("com.miui.home", dynLaunchers), "no hardcoded substring match");
        Map<String, Object> shortSwipe = new LinkedHashMap<>();
        shortSwipe.put("x1", 0); shortSwipe.put("y1", 0); shortSwipe.put("x2", 20); shortSwipe.put("y2", 0); shortSwipe.put("duration_ms", 200);
        check(AppMatcher.validateSwipe(shortSwipe, "test") != null, "SwipeValidator rejects short swipe");
        Map<String, Object> validSwipe = new LinkedHashMap<>();
        validSwipe.put("x1", 0); validSwipe.put("y1", 0); validSwipe.put("x2", 300); validSwipe.put("y2", 0); validSwipe.put("duration_ms", 250);
        check(AppMatcher.validateSwipe(validSwipe, "test") == null, "SwipeValidator accepts valid swipe");

        // 5. OwnerPolicy
        OwnerPolicy op = new OwnerPolicy(Collections.singletonList("com.secret.bank"), false);
        check(op.effectiveExcludedPackages(Collections.singletonList("com.other")).contains("com.secret.bank"), "union keeps owner blocked");
        check(!op.effectiveAllowMainDisplay(true), "allowMainDisplay=false supremacy");
        check(!op.evaluateStep("ui.tap", "", Arrays.asList("org.wiki", "com.secret.bank"), false).allowed, "split-screen deny");
        check(op.evaluateStep("home", "", Collections.singletonList("com.secret.bank"), true).allowed, "home escape allowed");
        check(op.evaluateStep("back", "", Collections.singletonList("com.secret.bank"), true).allowed, "back escape allowed");
        check(op.evaluateStep("stop_bg", "", Collections.singletonList("com.secret.bank"), true).allowed, "stop_bg escape allowed");
        check(op.evaluateStep("launch", "org.wikipedia", Collections.singletonList("com.secret.bank"), false).allowed, "non-blocked launch allowed");
        check("OWNER_PAUSED".equals(op.evaluateStep("ui.tap", "", Collections.singletonList("org.wiki"), true).errorCode), "paused deny");
        OwnerPolicy.CommandTrace tr = new OwnerPolicy.CommandTrace(4);
        tr.record("ui.paste_text", true, "", 12L, 123456L);
        tr.record("bad secret with spaces", false, "err!", 5L, 123457L);
        check("[INVALID_TOKEN]".equals(tr.snapshot().get(1).cmd), "CommandTrace rejects non-token PII");

        // 6. ShaftMcpMobileAdapter ui.paste_text normalization
        String normPaste = ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"hello\",\"replace_existing\":true}");
        check(normPaste.contains("\"cmd\":\"ui.paste_text\"") && normPaste.contains("\"clear_first\":true"), "paste normalized");
        expectSecurity("missing text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\"}"));
        expectSecurity("non-string text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":123}"));
        expectSecurity("non-bool replace", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"ok\",\"replace_existing\":\"yes\"}"));
        String tooBig = "x".repeat(ShaftMcpMobileAdapter.MAX_PASTE_TEXT_LENGTH + 1);
        expectSecurity("oversized text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"" + tooBig + "\"}"));

        System.out.println("R2_PURE_JDK17_OK");
    }
}
"""


def _extract_java_set(src: str, name: str) -> set[str]:
    m = re.search(
        rf"(?:public|private)\s+static final Set<String>\s+{re.escape(name)}\s*=.*?Arrays\.asList\((.*?)\)\s*\)\s*\);",
        src,
        flags=re.DOTALL,
    )
    if not m:
        raise AssertionError(f"Missing Java set {name}")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


class PasteTextParityAndGateTests(unittest.TestCase):
    def test_four_way_paste_text_allowlist_and_readonly_exclusion(self) -> None:
        verifier_src = (JAVA_DIR / "ChaosEnvelopeVerifier.java").read_text(encoding="utf-8")
        adapter_src = (JAVA_DIR / "ShaftMcpMobileAdapter.java").read_text(encoding="utf-8")

        self.assertIn("ui.paste_text", cc.MUTATING_OPS)
        self.assertIn("ui.paste_text", cc.SHARED_V3_COMMANDS)
        self.assertNotIn("ui.paste_text", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertNotIn("ui.paste_text", cc.PHASE0_READONLY_OPS)

        self.assertIn("ui.paste_text", relay._FALLBACK_ALLOWED_MOBILE_V3)
        self.assertIn("ui.paste_text", relay._FALLBACK_MUTATING_OPS)
        self.assertNotIn("ui.paste_text", relay._FALLBACK_READONLY_OPS)

        self.assertIn("ui.paste_text", _extract_java_set(verifier_src, "MUTATING_OPS"))
        self.assertIn("ui.paste_text", _extract_java_set(verifier_src, "ALLOWED_V3_MOBILE_COMMANDS"))
        self.assertNotIn("ui.paste_text", _extract_java_set(verifier_src, "PHASE0_READONLY_OPS"))

        self.assertIn("ui.paste_text", _extract_java_set(adapter_src, "MOBILE_ALLOWED_V3_COMMANDS"))
        self.assertNotIn("ui.paste_text", _extract_java_set(adapter_src, "READONLY_RECOVERY_OPS"))

    def test_paste_text_rejected_in_phase0_and_unleased(self) -> None:
        with self.assertRaises(cc.ReadOnlyViolationError) as ctx:
            cc.validate_phase0_investigate_steps([{"cmd": "ui.paste_text", "text": "hello"}], slot="mobile")
        self.assertEqual(ctx.exception.code, "PHASE0_MUTATION_FORBIDDEN")

        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_step_fallback({"cmd": "ui.paste_text", "text": "hello"}, 0, slot="mobile")

        self.assertTrue(relay._is_mutating_rpc_payload({"cmd": "ui.paste_text", "text": "hello"}, slot="mobile"))

        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "vault", owner_identifier="owner@example.com")
            dev_spki = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])
            env = cc.seal_task_envelope_v3(
                {"task_id": "paste-unleased-1", "steps": [{"cmd": "ui.paste_text", "text": "hello"}]},
                vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                seq=1,
            )
            with self.assertRaises(cc.ChaosSecurityError) as unleased_err:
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
            self.assertEqual(unleased_err.exception.code, "UNLEASED_MUTATION_FORBIDDEN")


class AndroidManifestAndRuntimeContractTests(unittest.TestCase):
    def test_manifest_non_exported_a11y_and_qs_tile(self) -> None:
        manifest = ET.parse(REPO_ROOT / "android-app/src/main/AndroidManifest.xml").getroot()
        services = {
            s.attrib.get(f"{ANDROID_NS}name"): s
            for s in manifest.findall("./application/service")
        }
        self.assertIn(".ChaosAccessibilityService", services)
        self.assertIn(".ChaosQuickSettingsTileService", services)

        a11y = services[".ChaosAccessibilityService"]
        self.assertEqual(a11y.attrib.get(f"{ANDROID_NS}exported"), "false")
        self.assertEqual(
            a11y.attrib.get(f"{ANDROID_NS}permission"),
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        )

        tile = services[".ChaosQuickSettingsTileService"]
        self.assertEqual(tile.attrib.get(f"{ANDROID_NS}exported"), "false")
        self.assertEqual(
            tile.attrib.get(f"{ANDROID_NS}permission"),
            "android.permission.BIND_QUICK_SETTINGS_TILE",
        )

        for name, svc in services.items():
            self.assertEqual(svc.attrib.get(f"{ANDROID_NS}exported"), "false", f"{name} must not be exported")

        self.assertEqual(manifest.findall("./application/receiver"), [])

    def test_accessibility_xml_and_service_safety(self) -> None:
        cfg_xml = (REPO_ROOT / "android-app/src/main/res/xml/chaos_accessibility_config.xml").read_text(encoding="utf-8")
        root = ET.fromstring(cfg_xml)
        self.assertEqual(root.attrib.get(f"{ANDROID_NS}isAccessibilityTool"), "false")
        self.assertIn("flagIncludeNotImportantViews", root.attrib.get(f"{ANDROID_NS}accessibilityFlags", ""))
        self.assertNotIn("typeinputmethod", cfg_xml.lower())
        self.assertNotIn("flagRequestFilterKeyEvents", cfg_xml)

        a11y_java = (JAVA_DIR / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        self.assertIn("EXTRA_IS_SENSITIVE", a11y_java)
        self.assertIn("finally {", a11y_java)
        self.assertIn("clearPrimaryClip", a11y_java)
        self.assertIn("ERROR_TAKE_SCREENSHOT_SECURE_WINDOW", a11y_java)
        self.assertIn("ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT", a11y_java)
        self.assertIn("effectivePolicy.evaluateStep", a11y_java)
        self.assertIn("allowMainDisplay", a11y_java)

    def test_config_store_frozen_literal_and_owner_policy_persistence(self) -> None:
        cfg_src = (JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        self.assertIn('"ChaosControl-SealedDefaults-v3.1.1|"', cfg_src)
        self.assertIn("blocked_packages_csv", cfg_src)
        self.assertIn("owner_paused", cfg_src)
        self.assertNotIn("OwnerPolicy", cfg_src)
        shizuku_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("buildOwnerPolicy()", shizuku_src)
        self.assertIn("commandTrace()", shizuku_src)

    def test_bg_service_honest_display_sentinel_paste_and_owner_policy(self) -> None:
        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("DISPLAY_STATE_UNKNOWN = -1;", bg_src)
        self.assertIn("DISPLAY_GROUP_UNKNOWN = -1;", bg_src)
        self.assertIn("return DISPLAY_STATE_UNKNOWN;", bg_src)
        self.assertIn("return DISPLAY_GROUP_UNKNOWN;", bg_src)
        self.assertIn("display_state_known", bg_src)
        self.assertIn("display_group_known", bg_src)
        self.assertIn("QuietWindowTracker", bg_src)
        self.assertIn("require_change", bg_src)
        self.assertIn("baseline_signature", bg_src)
        self.assertIn("STALE_TREE_UNCHANGED", bg_src)
        self.assertIn("keyboard_visible", bg_src)
        self.assertIn("coord_space", bg_src)
        self.assertIn("ACTION_IME_ENTER", bg_src)
        self.assertIn("EXTRA_IS_SENSITIVE", bg_src)
        self.assertIn("clearPrimaryClip()", bg_src)
        self.assertIn("TextInsertPolicy.evaluatePostInsert", bg_src)
        self.assertIn("ERROR_TAKE_SCREENSHOT_SECURE_WINDOW", bg_src)
        self.assertIn("ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT", bg_src)
        self.assertIn("CATEGORY_HOME", bg_src)
        self.assertIn("ownerPolicy.effectiveExcludedPackages", bg_src)
        self.assertIn("ownerPolicy.evaluateStep", bg_src)
        self.assertIn("include_post_state", bg_src)
        self.assertIn("SwipeValidator.parseStrictIntegralLongOrNull", bg_src)

        relay_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("applyOwnerPolicyToStep", relay_src)
        self.assertIn("policy.effectiveExcludedPackages", relay_src)
        self.assertIn("policy.effectiveAllowMainDisplay", relay_src)

        shizuku_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("ChaosAccessibilityService.executeFallbackRpc", shizuku_src)
        self.assertIn("queueGate.expireAll()", shizuku_src)

        main_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("Blocked Packages", main_src)
        self.assertIn("Pause automation", main_src)
        self.assertIn("CommandTrace", main_src)
        self.assertIn("restricted settings", main_src.lower())
        self.assertIn("isIgnoringBatteryOptimizations", main_src)

    def test_pure_jdk17_helpers_have_no_android_or_org_json_imports(self) -> None:
        for fname in (
            "AndroidTreeCompact.java",
            "TextInsertPolicy.java",
            "CommandQueueGate.java",
            "AppMatcher.java",
            "OwnerPolicy.java",
            "SwipeValidator.java",
            "ShaftMcpMobileAdapter.java",
        ):
            src = (JAVA_DIR / fname).read_text(encoding="utf-8")
            self.assertNotIn("import android.", src, f"{fname} must not import android.*")
            self.assertNotIn("import org.json.", src, f"{fname} must not import org.json.*")


class PureJdk17Round2HelpersTests(unittest.TestCase):
    def test_compile_and_run_all_pure_jdk17_helpers(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("javac/java not available")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src/org/automatest/chaoscontrol"
            cls_dir = td_p / "cls"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            harness_file = src_dir / "R2HelpersHarness.java"
            harness_file.write_text(_R2_JDK17_HARNESS, encoding="utf-8")

            sources = [
                str(JAVA_DIR / "AndroidTreeCompact.java"),
                str(JAVA_DIR / "TextInsertPolicy.java"),
                str(JAVA_DIR / "CommandQueueGate.java"),
                str(JAVA_DIR / "AppMatcher.java"),
                str(JAVA_DIR / "OwnerPolicy.java"),
                str(JAVA_DIR / "SwipeValidator.java"),
                str(JAVA_DIR / "ShaftMcpMobileAdapter.java"),
                str(harness_file),
            ]
            c = subprocess.run(
                ["javac", "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir), *sources],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(c.returncode, 0, f"javac failed:\n{c.stderr}\n{c.stdout}")
            r = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.R2HelpersHarness"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}\n{r.stdout}")
            self.assertIn("R2_PURE_JDK17_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
