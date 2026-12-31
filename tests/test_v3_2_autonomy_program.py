#!/usr/bin/env python3
"""
test_v3_2_autonomy_program.py - ChaosControl v3.2.0 Full Autonomy Program Verification Suite.

Covers:
  - Wave 1 (#6): Single-upfront-approval law constants & deferral.
  - Wave 2 (#9): Android v3.2.0 (versionCode=34), warm Shizuku UserService lease + 90s watchdog,
                 trampoline cold-start recovery, forbid_root_back, Display-0 click-through Guide HUD.
  - Wave 3 (#10): Non-focus-stealing desktop Background mode (AT-SPI2/UIA/AX), Wayland Portal 0600
                  restore_token + libei fallback, secret-free readiness in bridge/relay/CLI.
  - Wave 4 (#11): Synced Python + pure-JDK-17 Java allowlists, per-step preconditions, generation_epoch
                  takeover invalidation, idempotent=false UNKNOWN_NO_RETRY, on_fail=skip_and_record,
                  and 3-layer Agent observation (6-clock clocks_ms, changed_nodes, masked SoM).
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
RELAY_DIR = REPO_ROOT / "relay-server"
if str(RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(RELAY_DIR))

from core import campaign_runner  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
from tests._jdk_cache import compile_cached_java  # noqa: E402

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bridge_mod = _load_module("chaos_v32_bridge", REPO_ROOT / "desktop-agent/shaft_mcp_bridge.py")
sealer_cli = _load_module("chaos_v32_cli", REPO_ROOT / "scripts/chaos_control.py")


class Wave2AndroidV32ContractTests(unittest.TestCase):
    def test_01_version_4_0_0_and_code_35_alignment(self) -> None:
        self.assertGreaterEqual(tuple(int(x) for x in APP_VERSION.split(".")), (4, 0, 1))
        self.assertGreaterEqual(APP_VERSION_CODE, 36)

        manifest = ET.parse(REPO_ROOT / "android-app/src/main/AndroidManifest.xml").getroot()
        self.assertEqual(int(manifest.attrib.get(f"{ANDROID_NS}versionCode", "0")), APP_VERSION_CODE)
        self.assertEqual(manifest.attrib.get(f"{ANDROID_NS}versionName", ""), APP_VERSION)

        perms = {p.attrib.get(f"{ANDROID_NS}name", "") for p in manifest.findall("uses-permission")}
        self.assertIn("android.permission.SYSTEM_ALERT_WINDOW", perms)

        build_sh = (REPO_ROOT / "android-app/build-apk.sh").read_text(encoding="utf-8")
        self.assertIn("chaos-control-v${APP_VERSION}.apk", build_sh)
        self.assertIn("core/version.py", build_sh)
        self.assertIn("ast.parse", build_sh)

    def test_02_warm_shizuku_lease_trampoline_recovery_and_guide_hud_contracts(self) -> None:
        shizuku_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ShizukuBridgeManager.java").read_text(encoding="utf-8")
        for token in (
            "BATCH_LEASE_WATCHDOG_MS = 90_000L",
            "beginBatchLease",
            "touchBatchLease",
            "endBatchLease",
            "warm_binder_hit",
            "binder_ms",
            "execution_surface",
            "ChaosGuideOverlayManager",
        ):
            self.assertIn(token, shizuku_java)

        bg_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        for token in (
            "ENGINE_VERSION = 2",
            "Warning: Activity not started, intent has been delivered to currently running top-most instance",
            "trampoline_recovered",
            "forbid_root_back",
            "ROOT_BACK_FORBIDDEN",
            "ui.assert_header",
            "ui.wait_tree_settle",
            "ui.observe_state",
            "clocks_ms",
        ):
            self.assertIn(token, bg_java)

        guide_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java").read_text(encoding="utf-8")
        for token in (
            "FLAG_NOT_TOUCHABLE",
            "FLAG_NOT_FOCUSABLE",
            "overlay_click_through",
            "stop_pill_active",
            "clear_latency_ms",
            "Stop Guide",
        ):
            self.assertIn(token, guide_java)


class Wave3DesktopV32AutonomyTests(unittest.TestCase):
    def test_03_non_focus_stealing_background_actions_and_guide_hud(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for plat, expected_driver in (
                ("linux", "at-spi2+xvfb"),
                ("windows", "uiautomation-dotnet-user-token"),
                ("macos", "axuielement-osascript"),
            ):
                seen_calls: list[tuple[list[str], str]] = []

                def _fake_runner(argv: list[str], *, stdin_text: str | None = None) -> dict[str, Any]:
                    seen_calls.append((list(argv), stdin_text or ""))
                    req = json.loads(stdin_text or "{}")
                    return {
                        "returncode": 0,
                        "stdout": json.dumps({
                            "ok": True,
                            "focus_stolen": False,
                            "click_through": True,
                            "op": req.get("op"),
                        }),
                        "stderr": "",
                    }

                exe = bridge_mod.DesktopBatchExecutor(
                    nickname="workstation",
                    device_spki_sha256="a" * 64,
                    allowed_workspace_roots=[td],
                    platform_name=plat,
                    ui_runner=_fake_runner,
                )
                res = exe.execute_step({
                    "cmd": "desktop.act_background",
                    "action": "invoke",
                    "selector": "#submit-btn",
                    "window_title": "IDE",
                })
                self.assertTrue(res["ok"])
                self.assertEqual(res["execution_surface"], "background")
                self.assertFalse(res["focus_stolen"])
                self.assertEqual(res["driver"], expected_driver)
                self.assertEqual(len(seen_calls), 1)
                self.assertEqual(json.loads(seen_calls[-1][1])["selector"], "#submit-btn")

                g_res = exe.execute_step({
                    "cmd": "desktop.guide_annotate",
                    "label": "Click Run",
                    "annotations": [{"bounds": [10, 20, 100, 60], "label": "Run"}],
                })
                self.assertTrue(g_res["ok"])
                self.assertEqual(g_res["execution_surface"], "guide")
                self.assertTrue(g_res["click_through"])
                self.assertFalse(g_res["focus_stolen"])

                c_res = exe.execute_step({"cmd": "guide.clear"})
                self.assertTrue(c_res["ok"])
                self.assertTrue(c_res["cleared"])

                # Without an available backend runner/binary, never silently return ok: True
                unavail_exe = bridge_mod.DesktopBatchExecutor(
                    nickname="workstation",
                    device_spki_sha256="a" * 64,
                    allowed_workspace_roots=[td],
                    platform_name=plat,
                    which_fn=lambda _b: None,
                )
                miss_res = unavail_exe.execute_step({
                    "cmd": "desktop.act_background",
                    "action": "invoke",
                    "selector": "#submit-btn",
                })
                self.assertFalse(miss_res["ok"])
                self.assertEqual(miss_res["error_code"], "UNSUPPORTED_BACKEND")

    def test_04_wayland_portal_restore_token_0600_and_secret_free_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = bridge_mod.WaylandPortalTokenStore(td)
            self.assertFalse(store.has_token())
            secret_tok = "portal-restore-token-value-do-not-leak"
            store.save_token(secret_tok)
            self.assertTrue(store.has_token())
            mode = stat.S_IMODE(store.path.stat().st_mode)
            self.assertEqual(mode, 0o600)

            probe = bridge_mod.probe_wayland_portal_readiness(store)
            self.assertTrue(probe["restore_token_present"])
            self.assertNotIn(secret_tok, json.dumps(probe))

            adapter = bridge_mod.select_os_ui_adapter("linux", which_fn=lambda b: f"/usr/bin/{b}")
            readiness = adapter.readiness_probe(store)
            self.assertIsInstance(readiness["background_ready"], bool)
            self.assertIsInstance(readiness["guide_ready"], bool)
            self.assertFalse(readiness["requires_elevation"])
            self.assertNotIn(secret_tok, json.dumps(readiness))
            missing_adapter = bridge_mod.select_os_ui_adapter("linux", which_fn=lambda _b: None)
            missing_readiness = missing_adapter.readiness_probe(store)
            self.assertFalse(missing_readiness["background_ready"])
            self.assertFalse(missing_readiness["guide_ready"])
            self.assertIn("gdbus", missing_readiness["missing_deps"])

    def test_05_cli_devices_json_exposes_secret_free_readiness_v3_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            secrets_dir = Path(td) / "secrets"
            vault = cc.generate_owner_vault(secrets_dir)
            reg = DeviceRegistry(vault)
            dev_spki_b64 = vault["owner_pub_spki_b64"]
            reg.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=dev_spki_b64,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sealer_cli.main(["devices", "--secrets-dir", str(secrets_dir), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["version"], APP_VERSION)
            self.assertEqual(payload["active_count"], 1)
            self.assertIn("readiness", payload["devices"][0])
            self.assertIsInstance(payload["devices"][0]["readiness"]["background_ready"], bool)
            self.assertFalse(payload["devices"][0]["readiness"]["requires_elevation"])


class Wave4ProtocolV32AndPureJdk17Tests(unittest.TestCase):
    def test_06_generation_epoch_unknown_no_retry_and_on_fail_skip_and_record(self) -> None:
        self.assertEqual(cc.MAX_UPFRONT_APPROVALS, 1)
        self.assertEqual(cc.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(cc.POST_RUN_APPROVALS_ALLOWED, 0)

        guard = cc.GenerationEpochGuard(initial_epoch=2)
        guard.validate_step({"cmd": "ui.tap", "generation_epoch": 2})
        guard.bump_takeover()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            guard.validate_step({"cmd": "ui.tap", "generation_epoch": 2})
        self.assertEqual(ctx.exception.code, "GENERATION_EPOCH_STALE")

        self.assertEqual(
            cc.resolve_step_retry_policy({"cmd": "ui.tap", "idempotent": False}, transport_uncertain=True),
            cc.UNKNOWN_NO_RETRY,
        )
        self.assertEqual(
            cc.resolve_step_retry_policy({"cmd": "ui.tree", "idempotent": True}, transport_uncertain=True),
            "SAFE_RETRY",
        )

        # Verify on_fail=skip_and_record + idempotent=false UNKNOWN_NO_RETRY in campaign_runner
        groups = [
            {
                "item_id": "item_skip_step",
                "observed_state": {"header": "ActualHeader"},
                "steps": [
                    {
                        "cmd": "ui.assert_header",
                        "preconditions": {"expect_header": "WrongHeader"},
                        "on_fail": "skip_and_record",
                    },
                    {"cmd": "ui.observe_state"},
                ],
            },
            {
                "item_id": "item_uncertain_mutation",
                "steps": [
                    {"cmd": "ui.tap", "x": 100, "y": 200, "idempotent": False},
                ],
            },
        ]

        def fake_exec(step, w, s):
            if step["cmd"] == "ui.tap":
                return {"ok": False, "transport_uncertain": True}
            return {"ok": True, "cmd": step["cmd"]}

        executed, findings, aborted = campaign_runner.execute_item_groups_with_deferral(
            groups,
            step_executor=fake_exec,
            now_ms=1_700_000_000_000,
        )
        self.assertFalse(aborted)
        self.assertEqual(len(executed), 1)
        self.assertEqual(executed[0]["cmd"], "ui.observe_state")
        reasons = [f["reason"] for f in findings]
        self.assertIn("PRECONDITION_MISMATCH:expect_header", reasons)
        self.assertIn(cc.UNKNOWN_NO_RETRY, reasons)
        self.assertTrue(all(f["action"] == "SKIPPED_LEFT_UNTOUCHED" for f in findings))

    def test_07_three_layer_agent_observation_6_clocks_diff_and_masked_som(self) -> None:
        prev = [{"ref": "@n1", "text": "Inbox", "bounds": [0, 0, 100, 40]}]
        curr = [
            {"ref": "@n1", "text": "Inbox", "bounds": [0, 0, 100, 40]},
            {"ref": "@n2", "text": "secret123", "password": True, "bounds": [0, 50, 200, 90]},
        ]
        som = [
            {"ref": "@n1", "package": "com.example.mail", "text": "Inbox"},
            {"ref": "@n3", "package": "com.bitwarden.vault", "text": "MasterVault"},
        ]
        obs = cc.build_three_layer_observation(
            device_state={"display_id": 2, "foreground_package": "com.example.mail"},
            nodes=curr,
            prev_nodes=prev,
            clocks_ms={"dispatch_ms": 4, "binder_ms": 2, "a11y_ms": 18, "capture_ms": 12, "mask_ms": 3},
            exclude_packages={"com.bitwarden.vault"},
            som_boxes=som,
        )
        self.assertEqual(obs["schema"], "chaos-observation/v3.2")
        self.assertEqual(set(obs["clocks_ms"].keys()), {"dispatch_ms", "binder_ms", "a11y_ms", "capture_ms", "mask_ms", "total_ms"})
        self.assertEqual(obs["clocks_ms"]["total_ms"], 39.0)
        self.assertEqual(len(obs["changed_nodes"]), 1)
        self.assertEqual(obs["changed_nodes"][0]["text"], "[REDACTED_PASSWORD]")
        self.assertEqual(obs["som_masked"]["masked_count"], 1)
        self.assertEqual(obs["som_masked"]["boxes"][1]["text"], "[MASKED_PACKAGE]")
        self.assertNotIn("MasterVault", json.dumps(obs))
        self.assertNotIn("secret123", json.dumps(obs))

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_08_pure_jdk17_java_v3_2_allowlist_epoch_retry_and_som_parity(self) -> None:
        java_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
        harness_src = r"""
package org.automatest.chaoscontrol;

import java.util.*;

public final class V32ParityHarness {
    public static void main(String[] args) {
        // 1. Check v3.2 mobile & desktop allowlist parity
        for (String op : Arrays.asList(
                "ui.assert_header", "ui.scroll_until_visible", "ui.if_present_tap",
                "ui.wait_tree_settle", "ui.observe_state", "guide.annotate", "guide.clear")) {
            if (!ChaosEnvelopeVerifier.ALLOWED_V3_MOBILE_COMMANDS.contains(op)) {
                throw new AssertionError("Missing in Verifier mobile allowlist: " + op);
            }
            if (!ShaftMcpMobileAdapter.MOBILE_ALLOWED_V3_COMMANDS.contains(op)) {
                throw new AssertionError("Missing in Adapter mobile allowlist: " + op);
            }
        }
        for (String dOp : Arrays.asList("desktop.act_background", "desktop.guide_annotate", "desktop.readiness")) {
            if (!ChaosEnvelopeVerifier.DESKTOP_ONLY_V3_COMMANDS.contains(dOp)) {
                throw new AssertionError("Missing in Verifier desktop-only allowlist: " + dOp);
            }
            if (!ShaftMcpMobileAdapter.DESKTOP_ONLY_COMMANDS.contains(dOp)) {
                throw new AssertionError("Missing in Adapter desktop-only allowlist: " + dOp);
            }
        }

        // 2. Check generation_epoch stale rejection & UNKNOWN_NO_RETRY
        ChaosEnvelopeVerifier.validateGenerationEpoch(3L, 3L);
        boolean caughtStale = false;
        try {
            ChaosEnvelopeVerifier.validateGenerationEpoch(2L, 3L);
        } catch (SecurityException se) {
            caughtStale = se.getMessage().contains("GENERATION_EPOCH_STALE");
        }
        if (!caughtStale) throw new AssertionError("Expected GENERATION_EPOCH_STALE");
        if (!"UNKNOWN_NO_RETRY".equals(ChaosEnvelopeVerifier.resolveRetryPolicy(false, true))) {
            throw new AssertionError("Expected UNKNOWN_NO_RETRY");
        }

        // 3. Check Macro DSL normalization + changed_nodes + masked SoM
        String normGuide = ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"guide.annotate\",\"label\":\"Tap\"}");
        if (!normGuide.contains("\"execution_surface\":\"guide\"")) {
            throw new AssertionError("Expected guide surface: " + normGuide);
        }
        Map<String, Object> n1 = new LinkedHashMap<>();
        n1.put("ref", "@n1"); n1.put("text", "A");
        Map<String, Object> n2 = new LinkedHashMap<>();
        n2.put("ref", "@n2"); n2.put("text", "B");
        List<Map<String, Object>> diff = ShaftMcpMobileAdapter.computeChangedNodes(
                Collections.singletonList(n1), Arrays.asList(n1, n2));
        if (diff.size() != 1 || !"@n2".equals(diff.get(0).get("ref"))) {
            throw new AssertionError("Unexpected changed_nodes diff: " + diff);
        }

        Map<String, Object> b1 = new LinkedHashMap<>();
        b1.put("ref", "@n1"); b1.put("package", "com.bank.app"); b1.put("text", "PIN");
        List<Map<String, Object>> masked = ShaftMcpMobileAdapter.maskExcludedPackages(
                Collections.singletonList(b1), Collections.singleton("com.bank.app"));
        if (!Boolean.TRUE.equals(masked.get(0).get("masked")) || !"[MASKED_PACKAGE]".equals(masked.get(0).get("text"))) {
            throw new AssertionError("Expected masked box: " + masked);
        }

        // 4. Verify waves[] CWE-78 allowlist, scroll_steps, and Phase 0 enforcement in Java
        Map<String, Object> badWavePayload = new LinkedHashMap<>();
        badWavePayload.put("goal", "bypass");
        Map<String, Object> badGrp = new LinkedHashMap<>();
        badGrp.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "shell")));
        Map<String, Object> badWave = new LinkedHashMap<>();
        badWave.put("item_groups", Collections.singletonList(badGrp));
        badWavePayload.put("waves", Collections.singletonList(badWave));
        boolean caughtBadWave = false;
        try {
            ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(badWavePayload);
        } catch (SecurityException se) {
            caughtBadWave = se.getMessage().contains("CWE78_CMD_REJECTED");
        }
        if (!caughtBadWave) throw new AssertionError("Expected CWE78_CMD_REJECTED on goal+waves[shell]");

        if (!ChaosEnvelopeVerifier.hasAnyMutatingAction(badWavePayload)) {
            throw new AssertionError("Expected hasAnyMutatingAction=true on waves[shell]");
        }
        Map<String, Object> malformedGrp = new LinkedHashMap<>();
        malformedGrp.put("steps", "not-a-list");
        if (!ChaosEnvelopeVerifier.hasAnyMutatingAction(
                Collections.singletonMap("item_groups", Collections.singletonList(malformedGrp)))) {
            throw new AssertionError("Expected hasAnyMutatingAction=true on malformed item_groups.steps");
        }
        Map<String, Object> recMutGrp = new LinkedHashMap<>();
        recMutGrp.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        recMutGrp.put("recovery_nav", Collections.singletonList(Collections.singletonMap("cmd", "tap")));
        if (!ChaosEnvelopeVerifier.hasAnyMutatingAction(
                Collections.singletonMap("item_groups", Collections.singletonList(recMutGrp)))) {
            throw new AssertionError("Expected hasAnyMutatingAction=true on mutating recovery_nav");
        }

        boolean caughtPhase0Waves = false;
        try {
            ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(badWavePayload);
        } catch (SecurityException se) {
            caughtPhase0Waves = se.getMessage().contains("PHASE0_MUTATION_FORBIDDEN");
        }
        if (!caughtPhase0Waves) throw new AssertionError("Expected PHASE0_MUTATION_FORBIDDEN on waves in INVESTIGATE");

        // Valid waves[] with read-only scroll_steps passes Java validation
        Map<String, Object> okWave = new LinkedHashMap<>();
        okWave.put("scroll_steps", Collections.singletonList(Collections.singletonMap("cmd", "ui.observe_state")));
        Map<String, Object> okGrp = new LinkedHashMap<>();
        okGrp.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ui.assert_header")));
        okGrp.put("recovery_nav", Collections.singletonList(Collections.singletonMap("cmd", "ui.observe_state")));
        okWave.put("item_groups", Collections.singletonList(okGrp));
        Map<String, Object> okWaveTask = Collections.singletonMap("waves", Collections.singletonList(okWave));
        ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(okWaveTask);

        // ShaftMcpMobileAdapter.executeItemGroups accepts v3.2 read-only recovery_nav ops
        Map<String, Object> failedGrp = new LinkedHashMap<>();
        failedGrp.put("item_id", "i1");
        failedGrp.put("preconditions", Collections.singletonMap("expect_header", "Expected"));
        failedGrp.put("observed_state", Collections.singletonMap("header", "Actual"));
        failedGrp.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ui.tap")));
        failedGrp.put("recovery_nav", Collections.singletonList(Collections.singletonMap("cmd", "ui.observe_state")));
        List<String> recSeen = new ArrayList<>();
        ShaftMcpMobileAdapter.executeItemGroups(
                Collections.singletonList(failedGrp),
                step -> {
                    recSeen.add(String.valueOf(step.get("cmd")));
                    return Collections.singletonMap("ok", Boolean.TRUE);
                },
                null,
                null,
                0,
                1700000000000L
        );
        if (!recSeen.contains("ui.observe_state")) {
            throw new AssertionError("Expected ui.observe_state recovery_nav execution, saw: " + recSeen);
        }
        System.out.println("PURE_JDK17_V32_PARITY_OK");
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Minimal org.json stub for pure-JDK-17 compilation of ChaosEnvelopeVerifier
            org_json = td_p / "org/json"
            org_json.mkdir(parents=True)
            (org_json / "JSONObject.java").write_text(
                "package org.json; public class JSONObject {"
                " public JSONObject() {} public JSONObject(String s) {}"
                " public boolean has(String k) { return false; }"
                " public int optInt(String k, int d) { return d; }"
                " public long getLong(String k) { return 0L; }"
                " public String getString(String k) { return \"\"; }"
                " public String optString(String k, String d) { return d; }"
                " public JSONObject optJSONObject(String k) { return null; }"
                " public JSONArray optJSONArray(String k) { return null; }"
                " public java.util.Iterator<String> keys() { return java.util.Collections.emptyIterator(); }"
                " public Object opt(String k) { return null; }"
                " }",
                encoding="utf-8",
            )
            (org_json / "JSONArray.java").write_text(
                "package org.json; public class JSONArray {"
                " public int length() { return 0; }"
                " public JSONObject optJSONObject(int i) { return null; }"
                " public Object opt(int i) { return null; }"
                " }",
                encoding="utf-8",
            )
            harness_file = td_p / "V32ParityHarness.java"
            harness_file.write_text(harness_src, encoding="utf-8")
            classes_dir = td_p / "classes"
            classes_dir.mkdir()

            classes_dir = compile_cached_java(
                [
                    org_json / "JSONObject.java",
                    org_json / "JSONArray.java",
                    java_dir / "SealedConfig.java",
                    java_dir / "SwipeValidator.java",
                    java_dir / "MobileCommandHints.java",
                    java_dir / "ChaosEnvelopeVerifier.java",
                    java_dir / "ShaftMcpMobileAdapter.java",
                    harness_file,
                ],
                extra_args=("-encoding", "UTF-8"),
            )
            self.assertTrue((classes_dir / "org/automatest/chaoscontrol/V32ParityHarness.class").is_file())

            r = subprocess.run(
                ["java", "-cp", str(classes_dir), "org.automatest.chaoscontrol.V32ParityHarness"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}")
            self.assertIn("PURE_JDK17_V32_PARITY_OK", r.stdout)

    def test_09_waves_cwe78_bypass_closed_and_android_relay_desktop_hardening(self) -> None:
        # 1. goal + waves[] carrying shell/forbidden key/mutating scroll_steps rejected
        bad_tasks = [
            {"goal": "x", "waves": [{"item_groups": [{"steps": [{"cmd": "shell"}]}]}]},
            {"waves": [{"shell": "id", "item_groups": [{"steps": [{"cmd": "ping"}]}]}]},
            {"waves": [{"scroll_steps": [{"cmd": "tap", "x": 1, "y": 2}], "item_groups": [{"steps": [{"cmd": "ping"}]}]}]},
            {"waves": [{"scroll_steps": [{"cmd": "ping"}, "EVIL"], "item_groups": [{"steps": [{"cmd": "ping"}]}]}]},
            {"item_groups": [{"steps": [{"cmd": "ping"}], "recovery_nav": [{"cmd": "ping"}, 123]}]},
            {"waves": [{"steps": [{"cmd": "ping"}], "item_groups": [{"steps": [{"cmd": "ping"}]}]}]},
            {"waves": [{}]},
        ]
        for bad in bad_tasks:
            with self.assertRaises(cc.ChaosSecurityError):
                cc.validate_task_commands_v3(bad, "desktop")

        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps({"waves": [{"steps": [{"cmd": "ping"}]}]})
        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps({"cmd": "ping", "item_groups": "bad"})
        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps([{"cmd": "ping"}, "bad"])

        # 2. Valid waves[] requires CampaignApprovalLease and seals/opens cleanly
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "secrets")
            dev_spki = "b" * 64
            now_ms = 1_797_610_000_000
            valid_waves_task = {
                "waves": [
                    {
                        "wave_index": 0,
                        "scroll_steps": [{"cmd": "ui.observe_state"}],
                        "item_groups": [
                            {
                                "item_id": "g1",
                                "preconditions": {"expect_header": "Inbox"},
                                "observed_state": {"header": "Inbox"},
                                "steps": [{"cmd": "desktop.act_background", "action": "invoke", "selector": "#ok"}],
                                "recovery_nav": [{"cmd": "ui.observe_state"}],
                            }
                        ],
                    }
                ]
            }
            unleased_env = cc.seal_task_envelope_v3(
                valid_waves_task,
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=True,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            with self.assertRaises(cc.UnleasedMutationError):
                cc.open_and_verify_envelope_v3_with_lease(
                    unleased_env,
                    vault["owner_pub_spki_b64"],
                    vault["e2ee_master_key"],
                    vault["owner_hash"],
                    cc.BoundedReplayCache(),
                    expected_target_nickname="workstation",
                    expected_target_slot="desktop",
                    expected_device_spki_sha256=dev_spki,
                    now_ms=now_ms,
                )

            runner = campaign_runner.CampaignRunner()
            lease = runner.seal_lease(
                valid_waves_task,
                campaign_id="camp-waves-ok",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            leased_env = cc.seal_task_envelope_v3(
                valid_waves_task,
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                campaign_lease=lease,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            exe = bridge_mod.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=dev_spki,
                allowed_workspace_roots=[td],
                platform_name="linux",
                ui_runner=lambda _argv, env_extra=None: {
                    "returncode": 0,
                    "stdout": json.dumps({"ok": True, "focus_stolen": False, "nodes": []}),
                    "stderr": "",
                },
            )
            # Verify desktop waves[] executes via CampaignRunner (max_waves, scroll_steps, epoch_guard)
            w_res = exe.execute_verified_envelope_v3(
                leased_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
                now_ms=now_ms,
            )
            self.assertTrue(w_res["ok"])
            self.assertEqual(w_res["steps_executed"], 1)

            # Out-of-range wave_index fails closed with WAVE_BUDGET_EXCEEDED
            oob_waves_task = {
                "waves": [
                    {
                        "wave_index": 99,
                        "item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}]}],
                    }
                ]
            }
            oob_lease = campaign_runner.CampaignRunner().seal_lease(
                oob_waves_task,
                campaign_id="camp-waves-oob",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                max_waves=1,
                now_ms=now_ms,
            )
            oob_env = cc.seal_task_envelope_v3(
                oob_waves_task,
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                campaign_lease=oob_lease,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            with self.assertRaises(cc.ChaosSecurityError) as oob_ctx:
                exe.execute_verified_envelope_v3(
                    oob_env,
                    owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                    e2ee_key=vault["e2ee_master_key"],
                    expected_owner_hash=vault["owner_hash"],
                    replay_cache=cc.BoundedReplayCache(),
                    now_ms=now_ms,
                )
            self.assertEqual(oob_ctx.exception.code, "WAVE_BUDGET_EXCEEDED")

            # scroll_steps failure is recorded in unexpected_findings
            scroll_fail_plan = {
                "waves": [
                    {
                        "wave_index": 0,
                        "scroll_steps": [{"cmd": "ui.assert_header"}],
                        "steps": [{"cmd": "ping"}],
                    }
                ]
            }
            sf_stop: list[int] = []
            sf_rep = runner.run_preapproved_campaign(
                scroll_fail_plan,
                campaign_runner.CampaignRunner().seal_lease(
                    scroll_fail_plan,
                    campaign_id="camp-scroll-fail",
                    target_slot="desktop",
                    now_ms=now_ms,
                ),
                step_executor=lambda s, w, i: {"ok": False, "error": "SCROLL_FAIL"} if s["cmd"] == "ui.assert_header" else {"ok": True},
                stop_bg_fn=lambda: sf_stop.append(1),
                now_ms=now_ms,
            )
            self.assertEqual(sf_rep["status"], "COMPLETED_WITH_SKIPS")
            self.assertTrue(any("SCROLL_FAIL" in f["reason"] for f in sf_rep["unexpected_findings"]))
            self.assertTrue(
                any(
                    f["item_id"] == "wave_0_scroll" and f["action"] == "SKIPPED_LEFT_UNTOUCHED"
                    for f in sf_rep["unexpected_findings"]
                )
            )
            self.assertEqual(len(sf_rep["executed_actions"]), 0)
            self.assertEqual(len(sf_stop), 1)

            # Malformed numeric / inf / bool campaign_lease fields raise ChaosSecurityError(CAMPAIGN_LEASE_INVALID)
            for bad_field in (
                {"issued_at_ms": "not-a-number"},
                {"expires_at_ms": float("inf")},
                {"max_waves": True},
            ):
                bad_lease_env = dict(leased_env)
                bad_lease_env["campaign_lease"] = {**lease.to_wire_dict(), **bad_field}
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    cc.verify_envelope_v3_signature_only(
                        bad_lease_env,
                        vault["owner_pub_spki_b64"],
                        vault["owner_hash"],
                        now_ms=now_ms,
                    )
                self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

            # Desktop epoch_guard rejects stale generation_epoch in direct RPC, waves[], and recovery_nav
            exe.epoch_guard.bump_takeover()
            with self.assertRaises(cc.ChaosSecurityError) as ectx:
                exe.execute_rpc_checked({"cmd": "ping", "generation_epoch": 1}, phase="INVESTIGATE")
            self.assertEqual(ectx.exception.code, "GENERATION_EPOCH_STALE")

            stale_rec_groups = [
                {
                    "item_id": "g_rec",
                    "preconditions": {"expect_header": "Expected"},
                    "observed_state": {"header": "Actual"},
                    "steps": [{"cmd": "ping"}],
                    "recovery_nav": [{"cmd": "ping", "generation_epoch": 1}],
                }
            ]
            with self.assertRaises(cc.ChaosSecurityError) as rec_ctx:
                campaign_runner.execute_item_groups_with_deferral(
                    stale_rec_groups,
                    step_executor=lambda s, w, i: {"ok": True},
                    now_ms=now_ms,
                    epoch_guard=exe.epoch_guard,
                )
            self.assertEqual(rec_ctx.exception.code, "GENERATION_EPOCH_STALE")

            # CampaignRunner forwards epoch_guard cleanly
            stop_calls = []
            with self.assertRaises(cc.ChaosSecurityError) as rctx:
                runner.run_preapproved_campaign(
                    {"steps": [{"cmd": "ping", "generation_epoch": 1}]},
                    runner.seal_lease(
                        {"steps": [{"cmd": "ping", "generation_epoch": 1}]},
                        campaign_id="camp-epoch-stale",
                        target_slot="desktop",
                        now_ms=now_ms,
                    ),
                    step_executor=lambda s, w, i: {"ok": True},
                    stop_bg_fn=lambda: stop_calls.append(1),
                    now_ms=now_ms,
                    epoch_guard=exe.epoch_guard,
                )
            self.assertEqual(rctx.exception.code, "GENERATION_EPOCH_STALE")
            self.assertEqual(len(stop_calls), 1)

        # 3. Android upgrade/surface/redaction & relay standalone hardening contracts
        shizuku_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn(".version(ChaosBgUserService.ENGINE_VERSION)", shizuku_java)
        self.assertIn('req.optString("screen", "background").trim()', shizuku_java)
        self.assertIn("void clearBatchLeaseState()", shizuku_java)
        bg_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn('"foreground".equals(surface)', bg_java)
        self.assertIn("fg.trim().toLowerCase(Locale.ROOT)", bg_java)
        self.assertIn("isLauncherPackage(fgLow)", bg_java)
        relay_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn('"ui.observe_state".equals(cmd)', relay_java)
        self.assertLess(relay_java.index('if (taskObj.has("waves"))'), relay_java.index("mgr.beginBatchLease();"))
        self.assertIn("mgr.clearBatchLeaseState();", relay_java)

        import chaos_control_relay as relay_mod
        self.assertIn("ui.observe_state", relay_mod._FALLBACK_READONLY_OPS)
        with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
            relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", "waves": [{"steps": [{"cmd": "ping"}]}]})
        self.assertEqual(relay_mod._lease_err_code("CWE78_CMD_REJECTED: bad"), "CWE78_CMD_REJECTED")
        self.assertEqual(relay_mod._lease_err_code("SLOT_CMD_FORBIDDEN: bad"), "SLOT_CMD_FORBIDDEN")

        # Drive waves[] with lease MUST NOT pollute campaign_ledger (F1)
        st_drv = relay_mod.RelayState("a" * 64)
        drv_waves = [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]
        drv_lease = campaign_runner.CampaignRunner().seal_lease(
            {"waves": drv_waves},
            campaign_id="camp-drv-no-pollute",
            target_slot="mobile",
            now_ms=st_drv.now_ms(),
        ).to_wire_dict()
        drv_leased_res = asyncio.run(relay_mod._execute_drive_task_payload(
            st_drv,
            "t-wave-leased",
            {"waves": drv_waves, "campaign_lease": drv_lease},
        ))
        self.assertEqual(drv_leased_res["status"], "error")
        self.assertEqual(drv_leased_res["error_code"], "UNSUPPORTED_CONTAINER")
        self.assertFalse(st_drv.campaign_ledger.has_active_lease("camp-drv-no-pollute", device_id="mobile"))

        drv_res = asyncio.run(relay_mod._execute_drive_task_payload(
            st_drv,
            "t-wave",
            {"waves": [{"steps": [{"cmd": "ping"}]}]},
        ))
        self.assertEqual(drv_res["status"], "error")
        self.assertEqual(drv_res["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        # Standalone fallback (_chaos_crypto=None) blocks short swipe, forbidden key, mixed cmd, and bad approved_items (F5)
        saved_cc = relay_mod._chaos_crypto
        try:
            relay_mod._chaos_crypto = None
            with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
                relay_mod._validate_phase0_relay_payload(
                    {"phase": "INVESTIGATE", "cmd": "ui.swipe", "x1": 10, "y1": 10, "x2": 10, "y2": 10, "duration_ms": 1}
                )
            with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
                relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", "cmd": "ping", "shell": "id"})
            with self.assertRaises(ValueError):
                bad_w = [{"steps": [{"cmd": "shell"}]}]
                relay_mod._verify_plaintext_lease_digests(
                    {"waves": bad_w},
                    {"steps_sha256": relay_mod._canonical_steps_sha256_fallback(bad_w)},
                )
            with self.assertRaises(ValueError):
                ok_s = [{"cmd": "ping"}]
                relay_mod._verify_plaintext_lease_digests(
                    {"steps": ok_s, "approved_items": ["bad"]},
                    {"steps_sha256": relay_mod._canonical_steps_sha256_fallback(ok_s), "plan_digest_sha256": "0" * 64},
                )
        finally:
            relay_mod._chaos_crypto = saved_cc

        # Top-level cmd + forbidden key rejected even when _chaos_crypto is present (F5)
        with self.assertRaises(ValueError):
            ig = [{"steps": [{"cmd": "ping"}]}]
            relay_mod._verify_plaintext_lease_digests(
                {"shell": "id", "cmd": "shell", "item_groups": ig},
                {"steps_sha256": cc.compute_steps_sha256({"item_groups": ig})},
            )

        # CLI refuses mobile waves[] before sealing/burning wave 0 (F10)
        import time as _time
        with tempfile.TemporaryDirectory() as td_cli:
            cli_now = int(_time.time() * 1000)
            vault_cli = cc.generate_owner_vault(Path(td_cli) / "secrets")
            reg_cli = DeviceRegistry(vault_cli)
            reg_cli.enroll_device(slot="mobile", nickname="s26", platform="android", device_spki_b64=vault_cli["owner_pub_spki_b64"])
            w_plan = {"waves": [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]}
            w_lease = campaign_runner.CampaignRunner().seal_lease(
                w_plan, campaign_id="camp-mob-wave", target_nickname="s26", target_slot="mobile",
                target_device_spki_sha256=vault_cli["kid"], owner_kid=vault_cli["kid"], now_ms=cli_now,
            )
            plan_p = Path(td_cli) / "plan.json"
            lease_p = Path(td_cli) / "lease.json"
            plan_p.write_text(json.dumps(w_plan), encoding="utf-8")
            lease_p.write_text(
                json.dumps({
                    "campaign_lease": w_lease.to_wire_dict(),
                    "target": {
                        "slot": "mobile",
                        "nickname": "s26",
                        "spki_sha256": vault_cli["kid"],
                    },
                }),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as cli_err:
                sealer_cli.main([
                    "campaign",
                    "execute",
                    "--secrets-dir", str(Path(td_cli) / "secrets"),
                    "--plan", str(plan_p),
                    "--lease", str(lease_p),
                    "--relay-url", "https://relay.example.com",
                ])
            self.assertIn("UNSUPPORTED_CONTAINER", str(cli_err.exception))

    def test_10_relay_readiness_sanitization_blocks_extended_secrets_and_bounds_depth(self) -> None:
        import chaos_control_relay as relay_mod

        async def _run() -> dict[str, object]:
            st = relay_mod.RelayState("b" * 64)
            srv = await asyncio.start_server(lambda r, w: relay_mod.handle_client(st, r, w), "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                body = json.dumps({
                    "slot": "desktop",
                    "nickname": "workstation",
                    "platform": "linux",
                    "readiness": {
                        "background_ready": True,
                        "restore_token_present": True,
                        "api_key": "SHOULD_DROP",
                        "api-key": "SHOULD_DROP",
                        "access-token": "SHOULD_DROP",
                        "refresh_token": "SHOULD_DROP",
                        "bare_token": "SHOULD_DROP",
                        "authorization": "Bearer SHOULD_DROP",
                        "hmac_sig": "SHOULD_DROP",
                        "note": "Bearer abcdefgh12345678",
                        "bad_float": float("nan"),
                        "huge_int": 10**20,
                        "long_val": "x" * 400,
                        "nested": {"a": {"b": {"c": {"d": {"e": {"too_deep": "dropped"}}}}}},
                    },
                }).encode("utf-8")
                import urllib.request
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/devices/heartbeat",
                    data=body,
                    headers={"Authorization": f"Bearer {'b' * 64}", "Content-Type": "application/json"},
                    method="POST",
                )
                def _send() -> None:
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        resp.read()

                await asyncio.to_thread(_send)
                return st.devices["desktop"]["readiness"]
            finally:
                srv.close()
                await srv.wait_closed()

        sanitized = asyncio.run(_run())
        dumped = json.dumps(sanitized)
        self.assertNotIn("SHOULD_DROP", dumped)
        self.assertNotIn("abcdefgh12345678", dumped)
        self.assertNotIn("too_deep", dumped)
        self.assertTrue(sanitized["restore_token_present"])
        self.assertIsNone(sanitized["bad_float"])
        self.assertIsNone(sanitized["huge_int"])
        self.assertEqual(len(sanitized["long_val"]), 256)

    def test_11_r2_review_regressions(self) -> None:
        import base64
        import re
        import secrets as _secrets
        import time as _time
        import types
        import urllib.error
        import urllib.request
        from unittest import mock
        import chaos_control_relay as relay_mod

        now_ms = int(_time.time() * 1000)

        # F15: swipe_scroll absent from Python & Relay read-only allowlists
        self.assertNotIn("swipe_scroll", cc.PHASE0_READONLY_OPS)
        self.assertNotIn("swipe_scroll", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertNotIn("swipe_scroll", relay_mod._FALLBACK_READONLY_OPS)
        # F6: swipe_scroll absent from Relay _FALLBACK_ALLOWED_MOBILE_V3
        self.assertNotIn("swipe_scroll", relay_mod._FALLBACK_ALLOWED_MOBILE_V3)

        # F16: GenerationEpochGuard rejects bool, float, inf
        eg = cc.GenerationEpochGuard(initial_epoch=2)
        for bad_epoch in (True, 1.5, float("inf")):
            with self.assertRaises(cc.ChaosSecurityError) as eg_ctx:
                eg.validate_step({"cmd": "ping", "generation_epoch": bad_epoch})
            self.assertEqual(eg_ctx.exception.code, "GENERATION_EPOCH_INVALID")

        # F2 (Python): cmd mixed with steps/item_groups/waves (list or explicit None) rejected
        mixed_cases = (
            {"cmd": "ping", "steps": [{"cmd": "ping"}]},
            {"cmd": "ping", "steps": None},
            {"cmd": "ping", "item_groups": [{"steps": [{"cmd": "ping"}]}]},
            {"cmd": "ping", "item_groups": None},
            {"cmd": "ping", "waves": [{"steps": [{"cmd": "ping"}]}]},
            {"cmd": "ping", "waves": None},
        )
        runner = campaign_runner.CampaignRunner()
        for mixed in mixed_cases:
            with self.assertRaises(cc.ChaosSecurityError) as ctx_v:
                cc.validate_task_commands_v3(mixed, "desktop")
            self.assertEqual(ctx_v.exception.code, "PAYLOAD_INVALID")
            with self.assertRaises(cc.ChaosSecurityError) as ctx_s:
                cc.compute_steps_sha256(mixed)
            self.assertEqual(ctx_s.exception.code, "PAYLOAD_INVALID")
            with self.assertRaises(cc.ChaosSecurityError) as ctx_r:
                runner.run_preapproved_campaign(
                    mixed,
                    runner.seal_lease({"steps": [{"cmd": "ping"}]}, campaign_id=f"camp-mix-{_secrets.token_hex(4)}", target_slot="desktop", now_ms=now_ms),
                    step_executor=lambda s, w, i: {"ok": True},
                    stop_bg_fn=lambda: None,
                    now_ms=now_ms,
                )
            self.assertEqual(ctx_r.exception.code, "PAYLOAD_INVALID")

        # F4 (Python + Relay fallback): invalid/overflow swipe coords & duration_ms rejected
        bad_swipes = (
            {"cmd": "ui.swipe", "x1": "NaN", "y1": 0, "x2": 200, "y2": 0, "duration_ms": 250},
            {"cmd": "ui.swipe", "x1": "Infinity", "y1": 0, "x2": 200, "y2": 0, "duration_ms": 250},
            {"cmd": "ui.swipe", "x1": -1e308, "y1": 0, "x2": 1e308, "y2": 0, "duration_ms": 250},
            {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": "Infinity"},
            {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": True},
            {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": 1.5},
        )
        for sw in bad_swipes:
            with self.assertRaises(cc.ReadOnlyViolationError):
                cc.validate_phase0_investigate_steps([sw])

        # F3, F4, F6 (Relay standalone fallback with _chaos_crypto=None)
        saved_cc = relay_mod._chaos_crypto
        try:
            relay_mod._chaos_crypto = None
            with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
                relay_mod._validate_phase0_relay_payload(
                    {"phase": "INVESTIGATE", "cmd": "tap", "steps": [{"cmd": "ping"}]}
                )
            for sw in bad_swipes:
                with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
                    relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", **sw})
            for mixed in mixed_cases:
                with self.assertRaises(ValueError):
                    relay_mod._verify_plaintext_lease_digests(mixed, {"steps_sha256": "0" * 64})
            for bad_doc in (
                {},
                {"steps": "not-a-list"},
                {"steps": []},
                {"item_groups": "not-a-list"},
                {"item_groups": []},
                {"waves": "not-a-list"},
                {"waves": []},
            ):
                with self.assertRaises(ValueError):
                    relay_mod._verify_plaintext_lease_digests(bad_doc, {"steps_sha256": "0" * 64})
            for desk_cmd in ("browser.open", "desktop.act_background", "cli.exec_scoped"):
                with self.assertRaises(ValueError) as d_ctx:
                    relay_mod._verify_plaintext_lease_digests({"cmd": desk_cmd}, {"steps_sha256": "0" * 64})
                self.assertIn("SLOT_CMD_FORBIDDEN", str(d_ctx.exception))
            ok_steps = [{"cmd": "ping"}]
            relay_mod._verify_plaintext_lease_digests(
                {"steps": ok_steps, "approved_items": None},
                {
                    "steps_sha256": relay_mod._canonical_steps_sha256_fallback(ok_steps),
                    "plan_digest_sha256": relay_mod._canonical_steps_sha256_fallback(ok_steps),
                },
            )
            with self.assertRaises(ValueError) as r3_pd_fb:
                relay_mod._verify_plaintext_lease_digests(
                    {"steps": ok_steps, "approved_items": None},
                    {
                        "steps_sha256": relay_mod._canonical_steps_sha256_fallback(ok_steps),
                        "plan_digest_sha256": relay_mod._canonical_steps_sha256_fallback([]),
                    },
                )
            self.assertEqual(relay_mod._lease_err_code(str(r3_pd_fb.exception)), "PLAN_DIGEST_MISMATCH")
        finally:
            relay_mod._chaos_crypto = saved_cc

        # F11: CampaignRunner wave_index validation (inf, 1.5, bool, duplicate)
        for bad_w in (float("inf"), 1.5, True):
            bad_plan = {"waves": [{"wave_index": bad_w, "steps": [{"cmd": "ping"}]}]}
            with self.assertRaises(cc.ChaosSecurityError) as wi_ctx:
                runner.run_preapproved_campaign(
                    bad_plan,
                    runner.seal_lease(bad_plan, campaign_id=f"camp-wi-{_secrets.token_hex(4)}", target_slot="desktop", now_ms=now_ms),
                    step_executor=lambda s, w, i: {"ok": True},
                    stop_bg_fn=lambda: None,
                    now_ms=now_ms,
                )
            self.assertEqual(wi_ctx.exception.code, "CAMPAIGN_LEASE_INVALID")
        dup_plan = {
            "waves": [
                {"wave_index": 0, "steps": [{"cmd": "ping"}]},
                {"wave_index": 0, "steps": [{"cmd": "ping"}]},
            ]
        }
        with self.assertRaises(cc.ChaosSecurityError) as dup_ctx:
            runner.run_preapproved_campaign(
                dup_plan,
                runner.seal_lease(dup_plan, campaign_id="camp-dup-w", target_slot="desktop", now_ms=now_ms),
                step_executor=lambda s, w, i: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=now_ms,
            )
        self.assertEqual(dup_ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        def _raw_seal_v3(
            vault: dict[str, object],
            task_dict: dict[str, object],
            *,
            target_nickname: str,
            target_slot: str,
            target_spki: str,
            steps_sha: str,
            lease_wire: dict[str, object] | None,
            batch_preauthorized: bool = False,
            phase: str | None = "EXECUTE_SILENTLY",
            seq: int = 1,
            session_id: str = "s-r2",
            task_id: str | None = None,
            issued_ms: int | None = None,
            expires_ms: int | None = None,
        ) -> dict[str, object]:
            nonce = _secrets.token_bytes(16)
            iv = _secrets.token_bytes(12)
            nonce_b64 = base64.b64encode(nonce).decode("ascii")
            tid = task_id or f"task-{_secrets.token_hex(6)}"
            iss_ms = now_ms if issued_ms is None else issued_ms
            exp_ms = (now_ms + 60_000) if expires_ms is None else expires_ms
            aad = cc._build_canonical_aad_v3(
                v=cc.ENVELOPE_V3,
                alg=cc.ENVELOPE_ALG,
                kid=str(vault["kid"]).lower(),
                owner_hash=str(vault["owner_hash"]).lower(),
                target_nickname=target_nickname,
                target_slot=target_slot,
                target_device_spki_sha256=target_spki,
                batch_preauthorized=batch_preauthorized,
                steps_sha256=steps_sha,
                session_id=session_id,
                task_id=tid,
                issued_at_ms=iss_ms,
                expires_at_ms=exp_ms,
                seq=seq,
                nonce_b64=nonce_b64,
                phase=phase,
                campaign_lease=lease_wire,
            )
            key = cc._derive_envelope_aes_key_v3(cc._coerce_e2ee_key(vault["e2ee_master_key"]), nonce, target_nickname, tid)
            pt = json.dumps(task_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ct, tag = cc.aes256_gcm_encrypt(key, iv, pt, aad)
            sig = cc.ecdsa_p256_sign(str(vault["signing_priv_pem"]), cc._build_signature_transcript_v3(aad, iv, ct, tag))
            env: dict[str, object] = {
                "version": cc.ENVELOPE_V3_VERSION,
                "v": cc.ENVELOPE_V3,
                "alg": cc.ENVELOPE_ALG,
                "kid": str(vault["kid"]).lower(),
                "owner_hash": str(vault["owner_hash"]).lower(),
                "target_nickname": target_nickname,
                "target_slot": target_slot,
                "target_device_spki_sha256": target_spki,
                "batch_preauthorized": batch_preauthorized,
                "steps_sha256": steps_sha,
                "session_id": session_id,
                "task_id": tid,
                "issued_at_ms": iss_ms,
                "expires_at_ms": exp_ms,
                "seq": seq,
                "nonce_b64": nonce_b64,
                "iv_b64": base64.b64encode(iv).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
                "tag_b64": base64.b64encode(tag).decode("ascii"),
                "sig_b64": base64.b64encode(sig).decode("ascii"),
            }
            if phase is not None:
                env["schema_version"] = cc.CAMPAIGN_SCHEMA_VERSION
                env["phase"] = phase
            if lease_wire is not None:
                env["schema_version"] = cc.CAMPAIGN_SCHEMA_VERSION
                env["campaign_lease"] = lease_wire
            return env

        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "secrets")
            dev_spki = "c" * 64

            # F2 (Python open_and_verify_envelope_v3_with_lease): unleased cmd+steps bypass blocked
            bypass_task = {"cmd": "tap", "x": 1, "y": 2, "steps": [{"cmd": "ping"}]}
            bypass_env = _raw_seal_v3(
                vault,
                bypass_task,
                target_nickname="workstation",
                target_slot="desktop",
                target_spki=dev_spki,
                steps_sha=cc.compute_steps_sha256({"steps": [{"cmd": "ping"}]}),
                lease_wire=None,
                batch_preauthorized=False,
                phase="EXECUTE_SILENTLY",
                seq=1,
            )
            with self.assertRaises(cc.ChaosSecurityError) as bp_ctx:
                cc.open_and_verify_envelope_v3_with_lease(
                    bypass_env,
                    vault["owner_pub_spki_b64"],
                    vault["e2ee_master_key"],
                    vault["owner_hash"],
                    cc.BoundedReplayCache(),
                    expected_target_nickname="workstation",
                    expected_target_slot="desktop",
                    expected_device_spki_sha256=dev_spki,
                    now_ms=now_ms,
                )
            self.assertEqual(bp_ctx.exception.code, "PAYLOAD_INVALID")

            # F10: Desktop waves[] approved_items=None, non-ASCII digest, unconditional stop_bg
            seen_cmds: list[str] = []
            desk_exe = bridge_mod.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=dev_spki,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            orig_exec = desk_exe.execute_step
            desk_exe.execute_step = lambda st: (seen_cmds.append(str(st.get("cmd") or "")), orig_exec(st))[1]  # type: ignore[method-assign]
            w_none_task = {
                "waves": [{"wave_index": 0, "steps": [{"cmd": "ping"}]}],
                "approved_items": None,
                "stop_bg_on_complete": False,
            }
            w_none_lease = runner.seal_lease(
                w_none_task,
                campaign_id="camp-f10-none",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            w_none_env = cc.seal_task_envelope_v3(
                w_none_task,
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                campaign_lease=w_none_lease,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            w_none_res = desk_exe.execute_verified_envelope_v3(
                w_none_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
                now_ms=now_ms,
            )
            self.assertTrue(w_none_res["ok"])
            self.assertTrue(w_none_res["teardown_stop_bg_verified"])
            self.assertIn("stop_bg", seen_cmds)

            seen_cmds.clear()
            ig_task = {"item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}]}], "stop_bg_on_complete": False}
            ig_lease = runner.seal_lease(
                ig_task,
                campaign_id="camp-f10-ig",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            ig_env = cc.seal_task_envelope_v3(
                ig_task,
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                campaign_lease=ig_lease,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            desk_exe.execute_verified_envelope_v3(
                ig_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
                now_ms=now_ms,
            )
            self.assertIn("stop_bg", seen_cmds)

            bad_digest_lease = campaign_runner.CampaignRunner().seal_lease(
                w_none_task,
                campaign_id="camp-f10-bad-dig",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            object.__setattr__(bad_digest_lease, "plan_digest_sha256", "é" * 64)
            with mock.patch.object(cc, "open_and_verify_envelope_v3_with_lease", return_value=(w_none_task, bad_digest_lease)):
                with self.assertRaises(cc.ChaosSecurityError) as bd_ctx:
                    desk_exe.execute_verified_envelope_v3(
                        w_none_env,
                        owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                        e2ee_key=vault["e2ee_master_key"],
                        expected_owner_hash=vault["owner_hash"],
                        replay_cache=cc.BoundedReplayCache(),
                        now_ms=now_ms,
                    )
            self.assertEqual(bd_ctx.exception.code, "PLAN_DIGEST_MISMATCH")

            # F9: CLI desktop campaign execute forwards epoch_guard=executor.epoch_guard
            cli_plan = {"steps": [{"cmd": "ping", "generation_epoch": 1}]}
            cli_lease = runner.seal_lease(
                cli_plan,
                campaign_id="camp-f9-cli",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            plan_p = Path(td) / "f9_plan.json"
            lease_p = Path(td) / "f9_lease.json"
            plan_p.write_text(json.dumps(cli_plan), encoding="utf-8")
            lease_p.write_text(json.dumps({"campaign_lease": cli_lease.to_wire_dict()}), encoding="utf-8")

            class _BumpedExecutor(bridge_mod.DesktopBatchExecutor):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.epoch_guard.bump_takeover()

            fake_daemon = types.SimpleNamespace(_bridge=types.SimpleNamespace(DesktopBatchExecutor=_BumpedExecutor))
            with mock.patch.object(sealer_cli, "_load_desktop_daemon_mod", return_value=fake_daemon):
                with self.assertRaises(cc.ChaosSecurityError) as f9_ctx:
                    sealer_cli.main([
                        "campaign",
                        "execute",
                        "--secrets-dir", str(Path(td) / "secrets"),
                        "--plan", str(plan_p),
                        "--lease", str(lease_p),
                        "--workspace-root", td,
                    ])
            self.assertEqual(f9_ctx.exception.code, "GENERATION_EPOCH_STALE")

            # F1, F2, F4, F5, F14, F15 in pure-JDK-17 Java harness
            if shutil.which("javac") and shutil.which("java"):
                f1_waves = {"waves": [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]}
                f1_ig = {"item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}]}]}
                f1_w_lease = runner.seal_lease(
                    f1_waves, campaign_id="camp-java-f1", target_nickname="phone", target_slot="mobile",
                    target_device_spki_sha256=dev_spki, owner_kid=vault["kid"], now_ms=now_ms,
                )
                f1_ig_lease = campaign_runner.CampaignRunner().seal_lease(
                    f1_ig, campaign_id="camp-java-f1", target_nickname="phone", target_slot="mobile",
                    target_device_spki_sha256=dev_spki, owner_kid=vault["kid"], now_ms=now_ms,
                )
                f1_waves_env = cc.seal_task_envelope_v3(
                    f1_waves, vault, target_nickname="phone", target_slot="mobile",
                    target_device_spki_sha256=dev_spki, campaign_lease=f1_w_lease, seq=1,
                    session_id="s-f1", strict_cmd_check=True, now_ms=now_ms,
                )
                f1_ig_env = cc.seal_task_envelope_v3(
                    f1_ig, vault, target_nickname="phone", target_slot="mobile",
                    target_device_spki_sha256=dev_spki, campaign_lease=f1_ig_lease, seq=1,
                    session_id="s-f1", strict_cmd_check=True, now_ms=now_ms,
                )
                f5_base_lease = f1_ig_lease.to_wire_dict()
                f5_envs = []
                for idx, patch in enumerate((
                    {"max_approval_budget": True},
                    {"max_approval_budget": "garbage"},
                    {"wave_index": 0.9},
                    {"wave_index": None},
                )):
                    bad_lw = {**f5_base_lease, **patch}
                    f5_envs.append(
                        _raw_seal_v3(
                            vault,
                            f1_ig,
                            target_nickname="phone",
                            target_slot="mobile",
                            target_spki=dev_spki,
                            steps_sha=cc.compute_steps_sha256(f1_ig),
                            lease_wire=bad_lw,
                            batch_preauthorized=True,
                            phase="EXECUTE_SILENTLY",
                            seq=20 + idx,
                            session_id=f"s-f5-{idx}",
                        )
                    )
                r3_ttl_envs = []
                for idx, patch in enumerate((
                    {"issued_at_ms": now_ms + 10_000, "expires_at_ms": now_ms + 5_000},
                    {"issued_at_ms": now_ms, "expires_at_ms": now_ms + 900_001},
                )):
                    bad_lw = {**f5_base_lease, **patch}
                    r3_ttl_envs.append(
                        _raw_seal_v3(
                            vault,
                            f1_ig,
                            target_nickname="phone",
                            target_slot="mobile",
                            target_spki=dev_spki,
                            steps_sha=cc.compute_steps_sha256(f1_ig),
                            lease_wire=bad_lw,
                            batch_preauthorized=True,
                            phase="EXECUTE_SILENTLY",
                            seq=30 + idx,
                            session_id=f"s-r3-ttl-{idx}",
                        )
                    )
                r5_lease_envs = [
                    ("TTL_WINDOW_INVALID", _raw_seal_v3(
                        vault, f1_ig, target_nickname="phone", target_slot="mobile", target_spki=dev_spki,
                        steps_sha=cc.compute_steps_sha256(f1_ig), lease_wire=f5_base_lease,
                        batch_preauthorized=True, phase="EXECUTE_SILENTLY", seq=40, session_id="s-r5-0",
                        issued_ms=-5, expires_ms=1000,
                    )),
                    ("TTL_WINDOW_INVALID", _raw_seal_v3(
                        vault, f1_ig, target_nickname="phone", target_slot="mobile", target_spki=dev_spki,
                        steps_sha=cc.compute_steps_sha256(f1_ig),
                        lease_wire={**f5_base_lease, "issued_at_ms": now_ms, "expires_at_ms": now_ms + 30_000},
                        batch_preauthorized=True, phase="EXECUTE_SILENTLY", seq=41, session_id="s-r5-1",
                        issued_ms=now_ms, expires_ms=now_ms + 60_000,
                    )),
                    ("CAMPAIGN_LEASE_INVALID", _raw_seal_v3(
                        vault, f1_ig, target_nickname="phone", target_slot="mobile", target_spki=dev_spki,
                        steps_sha=cc.compute_steps_sha256(f1_ig),
                        lease_wire={k: v for k, v in f5_base_lease.items() if k != "expires_at_ms"},
                        batch_preauthorized=True, phase="EXECUTE_SILENTLY", seq=42, session_id="s-r5-2",
                    )),
                    ("CAMPAIGN_LEASE_INVALID", _raw_seal_v3(
                        vault, f1_ig, target_nickname="phone", target_slot="mobile", target_spki=dev_spki,
                        steps_sha=cc.compute_steps_sha256(f1_ig),
                        lease_wire={**f5_base_lease, "expires_at_ms": str(now_ms + 60_000)},
                        batch_preauthorized=True, phase="EXECUTE_SILENTLY", seq=43, session_id="s-r5-3",
                    )),
                    ("TTL_WINDOW_INVALID", _raw_seal_v3(
                        vault, f1_ig, target_nickname="phone", target_slot="mobile", target_spki=dev_spki,
                        steps_sha=cc.compute_steps_sha256(f1_ig),
                        lease_wire={**f5_base_lease, "issued_at_ms": now_ms + 5_000, "expires_at_ms": now_ms + 65_000},
                        batch_preauthorized=True, phase="EXECUTE_SILENTLY", seq=44, session_id="s-r5-4",
                        issued_ms=now_ms, expires_ms=now_ms + 60_000,
                    )),
                ]

                td_p = Path(td) / "java_r2"
                td_p.mkdir()
                (td_p / "f1_waves.json").write_text(json.dumps(f1_waves_env), encoding="utf-8")
                (td_p / "f1_ig.json").write_text(json.dumps(f1_ig_env), encoding="utf-8")
                for idx, fe in enumerate(f5_envs):
                    (td_p / f"f5_{idx}.json").write_text(json.dumps(fe), encoding="utf-8")
                for idx, te in enumerate(r3_ttl_envs):
                    (td_p / f"r3_ttl_{idx}.json").write_text(json.dumps(te), encoding="utf-8")
                for idx, (exp_code, re_env) in enumerate(r5_lease_envs):
                    (td_p / f"r5_lease_{idx}.json").write_text(json.dumps(re_env), encoding="utf-8")
                    (td_p / f"r5_lease_{idx}.code").write_text(exp_code, encoding="utf-8")

                bg_src = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
                m_launcher = re.search(r"static boolean isLauncherPackage\(String pkg\)\s*\{.*?\n    \}", bg_src, re.S)
                self.assertIsNotNone(m_launcher, "Could not locate isLauncherPackage in ChaosBgUserService.java")
                launcher_method = m_launcher.group(0)

                java_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
                org_json = td_p / "org/json"
                org_json.mkdir(parents=True)
                (org_json / "JSONObject.java").write_text(
                    "package org.json; public class JSONObject {"
                    " public JSONObject() {} public JSONObject(String s) {}"
                    " public boolean has(String k) { return false; }"
                    " public int optInt(String k, int d) { return d; }"
                    " public long getLong(String k) { return 0L; }"
                    " public String getString(String k) { return \"\"; }"
                    " public String optString(String k, String d) { return d; }"
                    " public JSONObject optJSONObject(String k) { return null; }"
                    " public JSONArray optJSONArray(String k) { return null; }"
                    " public java.util.Iterator<String> keys() { return java.util.Collections.emptyIterator(); }"
                    " public Object opt(String k) { return null; }"
                    " }",
                    encoding="utf-8",
                )
                (org_json / "JSONArray.java").write_text(
                    "package org.json; public class JSONArray {"
                    " public int length() { return 0; }"
                    " public JSONObject optJSONObject(int i) { return null; }"
                    " public Object opt(int i) { return null; }"
                    " }",
                    encoding="utf-8",
                )

                harness_src = f"""
package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public final class R2RegressionHarness {{
    {launcher_method}

    private static void expectThrows(String label, String needle, Runnable fn) {{
        try {{
            fn.run();
            throw new AssertionError(label + ": expected SecurityException containing " + needle);
        }} catch (SecurityException se) {{
            String msg = String.valueOf(se.getMessage());
            if (!msg.contains(needle)) {{
                throw new AssertionError(label + ": expected '" + needle + "', got: " + msg);
            }}
        }}
    }}

    public static void main(String[] args) throws Exception {{
        String dir = args[0];
        String ownerHash = args[1];
        String ownerSpki = args[2];
        byte[] e2eeKey = Base64.getDecoder().decode(args[3]);
        String devSpki = args[4];
        long nowMs = Long.parseLong(args[5]);

        // F15: swipe_scroll absent from Java read-only sets
        if (ChaosEnvelopeVerifier.PHASE0_READONLY_OPS.contains("swipe_scroll")) {{
            throw new AssertionError("swipe_scroll in Verifier PHASE0_READONLY_OPS");
        }}
        java.lang.reflect.Field rf = ShaftMcpMobileAdapter.class.getDeclaredField("READONLY_RECOVERY_OPS");
        rf.setAccessible(true);
        if (((Set<?>) rf.get(null)).contains("swipe_scroll")) {{
            throw new AssertionError("swipe_scroll in Adapter READONLY_RECOVERY_OPS");
        }}

        // F1: sealed waves[] throws UNSUPPORTED_CONTAINER without burning wave_index=0 or seq=1
        ChaosEnvelopeVerifier v = new ChaosEnvelopeVerifier(ownerHash, ownerSpki, 64);
        String wavesEnv = Files.readString(Paths.get(dir, "f1_waves.json"), StandardCharsets.UTF_8);
        String igEnv = Files.readString(Paths.get(dir, "f1_ig.json"), StandardCharsets.UTF_8);
        expectThrows("F1 waves[]", "UNSUPPORTED_CONTAINER", () ->
                v.verifyAndOpenV3Json(wavesEnv, e2eeKey, "phone", devSpki, nowMs));
        String opened = v.verifyAndOpenV3Json(igEnv, e2eeKey, "phone", devSpki, nowMs);
        if (!opened.contains("item_groups")) {{
            throw new AssertionError("F1 follow-up item_groups[] failed: " + opened);
        }}

        // F2: cmd mixed with steps/item_groups/waves (list and explicit null)
        for (String cKey : new String[]{{"steps", "item_groups", "waves"}}) {{
            Map<String, Object> mList = new LinkedHashMap<>();
            mList.put("cmd", "ping");
            mList.put(cKey, Collections.singletonList(Collections.singletonMap("cmd", "ping")));
            expectThrows("F2 list " + cKey, "CWE78_CMD_REJECTED", () ->
                    ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(mList));
            Map<String, Object> mNull = new LinkedHashMap<>();
            mNull.put("cmd", "ping");
            mNull.put(cKey, null);
            expectThrows("F2 null " + cKey, "CWE78_CMD_REJECTED", () ->
                    ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(mNull));
            expectThrows("F2 sha null " + cKey, "CWE78_CMD_REJECTED", () ->
                    ChaosEnvelopeVerifier.computeCanonicalStepsSha256(mNull));
        }}

        // F4: swipe NaN, Infinity, overflow delta, bad duration_ms rejected
        List<Map<String, Object>> badSwipes = new ArrayList<>();
        Map<String, Object> s1 = new LinkedHashMap<>(); s1.put("cmd", "ui.swipe"); s1.put("x1", "NaN"); s1.put("y1", 0); s1.put("x2", 200); s1.put("y2", 0); s1.put("duration_ms", 250); badSwipes.add(s1);
        Map<String, Object> s2 = new LinkedHashMap<>(); s2.put("cmd", "ui.swipe"); s2.put("x1", "Infinity"); s2.put("y1", 0); s2.put("x2", 200); s2.put("y2", 0); s2.put("duration_ms", 250); badSwipes.add(s2);
        Map<String, Object> s3 = new LinkedHashMap<>(); s3.put("cmd", "ui.swipe"); s3.put("x1", -1e308); s3.put("y1", 0); s3.put("x2", 1e308); s3.put("y2", 0); s3.put("duration_ms", 250); badSwipes.add(s3);
        Map<String, Object> s4 = new LinkedHashMap<>(); s4.put("cmd", "ui.swipe"); s4.put("x1", 0); s4.put("y1", 0); s4.put("x2", 200); s4.put("y2", 0); s4.put("duration_ms", "Infinity"); badSwipes.add(s4);
        Map<String, Object> s5 = new LinkedHashMap<>(); s5.put("cmd", "ui.swipe"); s5.put("x1", 0); s5.put("y1", 0); s5.put("x2", 200); s5.put("y2", 0); s5.put("duration_ms", Boolean.TRUE); badSwipes.add(s5);
        Map<String, Object> s6 = new LinkedHashMap<>(); s6.put("cmd", "ui.swipe"); s6.put("x1", 0); s6.put("y1", 0); s6.put("x2", 200); s6.put("y2", 0); s6.put("duration_ms", 1.5); badSwipes.add(s6);
        for (int i = 0; i < badSwipes.size(); i++) {{
            Map<String, Object> sw = badSwipes.get(i);
            expectThrows("F4 swipe " + i, "PHASE0_MUTATION_FORBIDDEN", () ->
                    ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(
                            Collections.singletonMap("steps", Collections.singletonList(sw))));
        }}

        // F5: invalid campaign_lease numeric fields throw CAMPAIGN_LEASE_INVALID
        for (int i = 0; i < 4; i++) {{
            String f5Env = Files.readString(Paths.get(dir, "f5_" + i + ".json"), StandardCharsets.UTF_8);
            expectThrows("F5 lease " + i, "CAMPAIGN_LEASE_INVALID", () ->
                    v.verifyAndOpenV3Json(f5Env, e2eeKey, "phone", devSpki, nowMs));
        }}

        // F14: isLauncherPackage matches OEM/AOSP launchers and rejects non-launchers
        for (String lp : new String[]{{"com.miui.home", "com.oppo.home", "com.android.launcher3", "app.lawnchair", "  COM.MIUI.HOME  "}}) {{
            if (!isLauncherPackage(lp)) throw new AssertionError("F14 expected launcher: " + lp);
        }}
        for (String nl : new String[]{{"com.example.app", "", null}}) {{
            if (isLauncherPackage(nl)) throw new AssertionError("F14 unexpected launcher: " + nl);
        }}

        // R3 #1: verifyReadOnlyInvestigationSteps rejects cmd + steps
        Map<String, Object> r3MixedInv = new LinkedHashMap<>();
        r3MixedInv.put("cmd", "ping");
        r3MixedInv.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        expectThrows("R3 #1 inv cmd+steps", "PHASE0_MUTATION_FORBIDDEN", () ->
                ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(r3MixedInv));

        // R3 #2: campaign_lease invalid TTL windows throw TTL_WINDOW_INVALID
        for (int i = 0; i < 2; i++) {{
            String ttlEnv = Files.readString(Paths.get(dir, "r3_ttl_" + i + ".json"), StandardCharsets.UTF_8);
            expectThrows("R3 #2 ttl " + i, "TTL_WINDOW_INVALID", () ->
                    v.verifyAndOpenV3Json(ttlEnv, e2eeKey, "phone", devSpki, nowMs));
        }}
        for (int i = 0; i < 5; i++) {{
            String r5Env = Files.readString(Paths.get(dir, "r5_lease_" + i + ".json"), StandardCharsets.UTF_8);
            String r5Code = Files.readString(Paths.get(dir, "r5_lease_" + i + ".code"), StandardCharsets.UTF_8).trim();
            expectThrows("R5 lease " + i, r5Code, () ->
                    v.verifyAndOpenV3Json(r5Env, e2eeKey, "phone", devSpki, nowMs));
        }}

        // R3 #4: executeItemGroups recovery_nav rejects malformed swipe and accepts finite integral swipe
        Map<String, Object> r3BadRecSwipe = new LinkedHashMap<>();
        r3BadRecSwipe.put("cmd", "ui.swipe");
        r3BadRecSwipe.put("x1", 100.9);
        r3BadRecSwipe.put("x2", 220.1);
        r3BadRecSwipe.put("y1", "NaN");
        r3BadRecSwipe.put("y2", 0);
        r3BadRecSwipe.put("duration_ms", 180.5);
        Map<String, Object> r3GrpBad = new LinkedHashMap<>();
        r3GrpBad.put("item_id", "g_bad_rec");
        r3GrpBad.put("preconditions", Collections.singletonMap("expect_header", "A"));
        r3GrpBad.put("observed_state", Collections.singletonMap("header", "B"));
        r3GrpBad.put("steps", Collections.emptyList());
        r3GrpBad.put("recovery_nav", Collections.singletonList(r3BadRecSwipe));
        expectThrows("R3 #4 bad recovery_nav swipe", "PHASE0_MUTATION_FORBIDDEN", () ->
                ShaftMcpMobileAdapter.executeItemGroups(
                        Collections.singletonList(r3GrpBad),
                        step -> Collections.singletonMap("ok", Boolean.TRUE),
                        null,
                        null,
                        0,
                        nowMs));
        Map<String, Object> r3GoodRecSwipe = new LinkedHashMap<>();
        r3GoodRecSwipe.put("cmd", "ui.swipe");
        r3GoodRecSwipe.put("x1", 100);
        r3GoodRecSwipe.put("y1", 0);
        r3GoodRecSwipe.put("x2", 240);
        r3GoodRecSwipe.put("y2", 0);
        r3GoodRecSwipe.put("duration_ms", 200);
        Map<String, Object> r3GrpGood = new LinkedHashMap<>();
        r3GrpGood.put("item_id", "g_good_rec");
        r3GrpGood.put("preconditions", Collections.singletonMap("expect_header", "A"));
        r3GrpGood.put("observed_state", Collections.singletonMap("header", "B"));
        r3GrpGood.put("steps", Collections.emptyList());
        r3GrpGood.put("recovery_nav", Collections.singletonList(r3GoodRecSwipe));
        List<String> r3RecSeen = new ArrayList<>();
        Map<String, Object> r3GoodRes = ShaftMcpMobileAdapter.executeItemGroups(
                Collections.singletonList(r3GrpGood),
                step -> {{
                    r3RecSeen.add(String.valueOf(step.get("cmd")));
                    return Collections.singletonMap("ok", Boolean.TRUE);
                }},
                null,
                null,
                0,
                nowMs);
        if (!Boolean.TRUE.equals(r3GoodRes.get("ok")) || r3RecSeen.isEmpty()) {{
            throw new AssertionError("R3 #4 valid recovery_nav swipe failed: " + r3GoodRes + " seen=" + r3RecSeen);
        }}

        // R3 #7: reject string duration_ms and non-decimal x1 strings in Java
        List<Map<String, Object>> r3BadSwipes = new ArrayList<>();
        for (Object durVal : new Object[]{{"250", "+250"}}) {{
            Map<String, Object> sw = new LinkedHashMap<>();
            sw.put("cmd", "ui.swipe");
            sw.put("x1", 0); sw.put("y1", 0); sw.put("x2", 500); sw.put("y2", 0);
            sw.put("duration_ms", durVal);
            r3BadSwipes.add(sw);
        }}
        for (String badX : new String[]{{"0x1p10", "200d", "200f"}}) {{
            Map<String, Object> sw = new LinkedHashMap<>();
            sw.put("cmd", "ui.swipe");
            sw.put("x1", badX); sw.put("y1", 0); sw.put("x2", 500); sw.put("y2", 0);
            sw.put("duration_ms", 250);
            r3BadSwipes.add(sw);
        }}
        for (int i = 0; i < r3BadSwipes.size(); i++) {{
            Map<String, Object> sw = r3BadSwipes.get(i);
            expectThrows("R3 #7 swipe " + i, "PHASE0_MUTATION_FORBIDDEN", () ->
                    ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(
                            Collections.singletonMap("steps", Collections.singletonList(sw))));
        }}

        // R3 #9: steps + explicit null item_groups rejected in computeCanonicalStepsSha256
        Map<String, Object> r3MixedNull = new LinkedHashMap<>();
        r3MixedNull.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        r3MixedNull.put("item_groups", null);
        expectThrows("R3 #9 sha steps+item_groups:null", "CWE78_CMD_REJECTED", () ->
                ChaosEnvelopeVerifier.computeCanonicalStepsSha256(r3MixedNull));

        System.out.println("R2_JAVA_REGRESSIONS_OK");
    }}
}}
"""
                harness_file = td_p / "R2RegressionHarness.java"
                harness_file.write_text(harness_src, encoding="utf-8")
                classes_dir = td_p / "classes"
                classes_dir.mkdir()
                classes_dir = compile_cached_java(
                    [
                        org_json / "JSONObject.java",
                        org_json / "JSONArray.java",
                        java_dir / "SealedConfig.java",
                        java_dir / "SwipeValidator.java",
                        java_dir / "UiNodeMatcher.java",
                        java_dir / "MobileCommandHints.java",
                        java_dir / "ChaosEnvelopeVerifier.java",
                        java_dir / "ShaftMcpMobileAdapter.java",
                        harness_file,
                    ],
                    extra_args=("-encoding", "UTF-8"),
                )
                self.assertTrue((classes_dir / "org/automatest/chaoscontrol/R2RegressionHarness.class").is_file())
                e2ee_b64 = base64.b64encode(cc._coerce_e2ee_key(vault["e2ee_master_key"])).decode("ascii")
                r = subprocess.run(
                    [
                        "java", "-cp", str(classes_dir), "org.automatest.chaoscontrol.R2RegressionHarness",
                        str(td_p), vault["owner_hash"], vault["owner_pub_spki_b64"], e2ee_b64, dev_spki, str(now_ms),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}\n{r.stdout}")
                self.assertIn("R2_JAVA_REGRESSIONS_OK", r.stdout)

        # F7, F8, F12, F13 via real local HTTP Relay server
        async def _run_relay_http() -> dict[str, object]:
            st = relay_mod.RelayState("d" * 64)
            srv = await asyncio.start_server(lambda r, w: relay_mod.handle_client(st, r, w), "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]

            def _post(path: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Authorization": f"Bearer {'d' * 64}", "Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as he:
                    return he.code, json.loads(he.read().decode("utf-8"))

            try:
                # F7: /batch item_groups[] preserves CWE78_CMD_REJECTED & SLOT_CMD_FORBIDDEN
                bad_shell = [{"steps": [{"cmd": "shell"}]}]
                bad_desk = [{"steps": [{"cmd": "desktop.act_background"}]}]
                st_shell, b_shell = await asyncio.to_thread(_post, "/batch", {
                    "item_groups": bad_shell,
                    "campaign_lease": {"campaign_id": "c-f7-1", "steps_sha256": cc.compute_steps_sha256({"item_groups": bad_shell})},
                })
                st_desk, b_desk = await asyncio.to_thread(_post, "/batch", {
                    "item_groups": bad_desk,
                    "campaign_lease": {"campaign_id": "c-f7-2", "steps_sha256": cc.compute_steps_sha256({"item_groups": bad_desk})},
                })

                # F8: /batch and Drive waves[] error message avoids telling mobile callers to send sealed waves[]
                ok_waves = [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]
                w_lease = runner.seal_lease({"waves": ok_waves}, campaign_id="camp-f8-w", target_slot="mobile", now_ms=st.now_ms()).to_wire_dict()
                st_w, b_w = await asyncio.to_thread(_post, "/batch", {"waves": ok_waves, "campaign_lease": w_lease})
                drv_w = await relay_mod._execute_drive_task_payload(st, "t-f8", {"waves": ok_waves, "campaign_lease": w_lease})

                # F12: extended _sanitize_readiness checks (benign fields survive; secrets & non-bool restore_token_present dropped)
                st_hb, _ = await asyncio.to_thread(_post, "/devices/heartbeat", {
                    "slot": "desktop",
                    "nickname": "workstation",
                    "platform": "linux",
                    "readiness": {
                        "background_ready": True,
                        "restore_token_present": True,
                        "v_basic_benign": "basic configuration",
                        "passphrase": "DROP_ME",
                        "privkey": "DROP_ME",
                        "sshkey": "DROP_ME",
                        "enckey": "DROP_ME",
                        "sessionkey": "DROP_ME",
                        "tokenhex": "DROP_ME",
                        "tokenb64": "DROP_ME",
                        "tokens": "DROP_ME",
                        "pem": "DROP_ME",
                        "Bearer abcdefgh12345678": "DROP_KEY",
                        "v_basic": "Basic dXNlcjpwYXNz",
                        "v_sk": "sk-abcdefghijkl1234",
                        "v_xoxb": "xoxb-12345678-abc",
                        "v_pem": ("-" * 5) + "BEGIN " + "PRIVATE KEY" + ("-" * 5),
                    },
                })
                sanitized_f12 = dict(st.devices["desktop"]["readiness"])
                prior_rec = dict(st.devices["desktop"])

                # F13: >16 KiB readiness payload returns real HTTP 400 without mutating prior rec
                big_readiness = {f"k{i:02d}": "a" * 256 for i in range(64)}
                st_big, b_big = await asyncio.to_thread(_post, "/devices/heartbeat", {
                    "slot": "desktop",
                    "nickname": "workstation-overwritten",
                    "platform": "macos",
                    "device_id": "bad-dev",
                    "override": True,
                    "readiness": big_readiness,
                })
                rec_after_big = dict(st.devices["desktop"])

                st_hb_str, _ = await asyncio.to_thread(_post, "/devices/heartbeat", {
                    "slot": "desktop",
                    "nickname": "workstation",
                    "platform": "linux",
                    "readiness": {"restore_token_present": "yes"},
                })
                sanitized_str_tok = dict(st.devices["desktop"]["readiness"])

                return {
                    "shell": (st_shell, b_shell),
                    "desk": (st_desk, b_desk),
                    "batch_w": (st_w, b_w),
                    "drv_w": drv_w,
                    "hb_status": st_hb,
                    "hb_str_status": st_hb_str,
                    "sanitized": sanitized_f12,
                    "sanitized_str_tok": sanitized_str_tok,
                    "prior_rec": prior_rec,
                    "rec_after_big": rec_after_big,
                    "big": (st_big, b_big),
                }
            finally:
                srv.close()
                await srv.wait_closed()

        h = asyncio.run(_run_relay_http())
        self.assertEqual(h["shell"][0], 403)
        self.assertEqual(h["shell"][1]["error_code"], "CWE78_CMD_REJECTED")
        self.assertEqual(h["desk"][0], 403)
        self.assertEqual(h["desk"][1]["error_code"], "SLOT_CMD_FORBIDDEN")

        for msg_val in (h["batch_w"][1]["error"], h["drv_w"]["summary"]):
            self.assertNotIn("send sealed ChaosEnvelope v3 or item_groups[]", msg_val)
            self.assertIn("item_groups[]", msg_val)
            self.assertIn("per-wave", msg_val)
        self.assertEqual(h["batch_w"][0], 400)
        self.assertEqual(h["batch_w"][1]["error_code"], "UNSUPPORTED_CONTAINER")
        self.assertEqual(h["drv_w"]["error_code"], "UNSUPPORTED_CONTAINER")

        self.assertEqual(h["hb_status"], 200)
        self.assertEqual(h["hb_str_status"], 200)
        san = h["sanitized"]
        dumped_san = json.dumps(san)
        self.assertTrue(san["background_ready"])
        self.assertTrue(san["restore_token_present"])
        self.assertEqual(san["v_basic_benign"], "basic configuration")
        self.assertEqual(san["v_basic"], "[REDACTED]")
        self.assertNotIn("restore_token_present", h["sanitized_str_tok"])
        self.assertNotIn("DROP_ME", dumped_san)
        self.assertNotIn("DROP_KEY", dumped_san)
        for leak in ("dXNlcjpwYXNz", "sk-abcdefghijkl1234", "xoxb-12345678-abc", ("-" * 5) + "BEGIN"):
            self.assertNotIn(leak, dumped_san)
        self.assertEqual(h["big"][0], 400)
        self.assertIn("16 KiB", h["big"][1]["error"])
        self.assertEqual(h["rec_after_big"], h["prior_rec"])

    def test_12_r3_delta_regressions(self) -> None:
        import base64
        import secrets as _secrets
        import time as _time
        import chaos_control_relay as relay_mod

        now_ms = int(_time.time() * 1000)
        runner = campaign_runner.CampaignRunner()

        # R3 #1: _validate_phase0_relay_payload with _chaos_crypto loaded rejects cmd+steps and desktop op on mobile
        self.assertIsNotNone(relay_mod._chaos_crypto)
        with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
            relay_mod._validate_phase0_relay_payload(
                {"phase": "INVESTIGATE", "cmd": "ping", "steps": [{"cmd": "ping"}]}
            )
        with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
            relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", "cmd": "browser.open"})

        # R3 #3 & #8: Relay _verify_plaintext_lease_digests approved_items=None precedence & non-ASCII digests
        ok_steps = [{"cmd": "ping"}]
        ok_steps_sha = cc.compute_steps_sha256({"steps": ok_steps})
        relay_mod._verify_plaintext_lease_digests(
            {"steps": ok_steps, "approved_items": None},
            {
                "steps_sha256": ok_steps_sha,
                "plan_digest_sha256": cc.compute_plan_digest_sha256(ok_steps),
            },
        )
        with self.assertRaises(ValueError) as r3_pd_empty:
            relay_mod._verify_plaintext_lease_digests(
                {"steps": ok_steps, "approved_items": None},
                {
                    "steps_sha256": ok_steps_sha,
                    "plan_digest_sha256": cc.compute_plan_digest_sha256([]),
                },
            )
        self.assertEqual(relay_mod._lease_err_code(str(r3_pd_empty.exception)), "PLAN_DIGEST_MISMATCH")
        with self.assertRaises(ValueError) as r3_na_steps:
            relay_mod._verify_plaintext_lease_digests(
                {"steps": ok_steps},
                {"steps_sha256": "é" * 64},
            )
        self.assertEqual(relay_mod._lease_err_code(str(r3_na_steps.exception)), "STEPS_DIGEST_MISMATCH")
        with self.assertRaises(ValueError) as r3_na_plan:
            relay_mod._verify_plaintext_lease_digests(
                {"steps": ok_steps, "approved_items": ok_steps},
                {"steps_sha256": ok_steps_sha, "plan_digest_sha256": "é" * 64},
            )
        self.assertEqual(relay_mod._lease_err_code(str(r3_na_plan.exception)), "PLAN_DIGEST_MISMATCH")

        # R3 #5: Desktop waves[] & item_groups[] report teardown_stop_bg_verified=False when stop_bg returns {ok: False}
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "secrets")
            dev_spki = "e" * 64
            for label, task_dict in (
                ("waves", {"waves": [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]}),
                ("item_groups", {"item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}]}]}),
            ):
                desk_exe = bridge_mod.DesktopBatchExecutor(
                    nickname="workstation",
                    device_spki_sha256=dev_spki,
                    allowed_workspace_roots=[td],
                    platform_name="linux",
                )
                orig_exec = desk_exe.execute_step
                desk_exe.execute_step = (  # type: ignore[method-assign]
                    lambda st, _o=orig_exec: {"ok": False} if str(st.get("cmd") or "") == "stop_bg" else _o(st)
                )
                lease = runner.seal_lease(
                    task_dict,
                    campaign_id=f"camp-r3-stop-{label}",
                    target_nickname="workstation",
                    target_slot="desktop",
                    target_device_spki_sha256=dev_spki,
                    owner_kid=vault["kid"],
                    now_ms=now_ms,
                )
                env = cc.seal_task_envelope_v3(
                    task_dict,
                    vault,
                    target_nickname="workstation",
                    target_slot="desktop",
                    target_device_spki_sha256=dev_spki,
                    campaign_lease=lease,
                    strict_cmd_check=True,
                    now_ms=now_ms,
                )
                res = desk_exe.execute_verified_envelope_v3(
                    env,
                    owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                    e2ee_key=vault["e2ee_master_key"],
                    expected_owner_hash=vault["owner_hash"],
                    replay_cache=cc.BoundedReplayCache(),
                    now_ms=now_ms,
                )
                self.assertFalse(res["teardown_stop_bg_verified"], f"{label} should report stop_bg failure")

            # R3 #6: unleased non-INVESTIGATE top-level valid scroll swipe accepted
            scroll_task = {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 500, "y2": 0, "duration_ms": 300}
            nonce = _secrets.token_bytes(16)
            iv = _secrets.token_bytes(12)
            nonce_b64 = base64.b64encode(nonce).decode("ascii")
            tid = f"task-r3-scroll-{_secrets.token_hex(4)}"
            exp_ms = now_ms + 60_000
            aad = cc._build_canonical_aad_v3(
                v=cc.ENVELOPE_V3,
                alg=cc.ENVELOPE_ALG,
                kid=str(vault["kid"]).lower(),
                owner_hash=str(vault["owner_hash"]).lower(),
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                steps_sha256=cc.compute_steps_sha256(scroll_task),
                session_id="s-r3-scroll",
                task_id=tid,
                issued_at_ms=now_ms,
                expires_at_ms=exp_ms,
                seq=1,
                nonce_b64=nonce_b64,
                phase="EXECUTE_SILENTLY",
                campaign_lease=None,
            )
            key = cc._derive_envelope_aes_key_v3(cc._coerce_e2ee_key(vault["e2ee_master_key"]), nonce, "workstation", tid)
            pt = json.dumps(scroll_task, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ct, tag = cc.aes256_gcm_encrypt(key, iv, pt, aad)
            sig = cc.ecdsa_p256_sign(str(vault["signing_priv_pem"]), cc._build_signature_transcript_v3(aad, iv, ct, tag))
            scroll_env = {
                "version": cc.ENVELOPE_V3_VERSION,
                "v": cc.ENVELOPE_V3,
                "alg": cc.ENVELOPE_ALG,
                "kid": str(vault["kid"]).lower(),
                "owner_hash": str(vault["owner_hash"]).lower(),
                "target_nickname": "workstation",
                "target_slot": "desktop",
                "target_device_spki_sha256": dev_spki,
                "batch_preauthorized": False,
                "steps_sha256": cc.compute_steps_sha256(scroll_task),
                "session_id": "s-r3-scroll",
                "task_id": tid,
                "issued_at_ms": now_ms,
                "expires_at_ms": exp_ms,
                "seq": 1,
                "nonce_b64": nonce_b64,
                "iv_b64": base64.b64encode(iv).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
                "tag_b64": base64.b64encode(tag).decode("ascii"),
                "sig_b64": base64.b64encode(sig).decode("ascii"),
                "schema_version": cc.CAMPAIGN_SCHEMA_VERSION,
                "phase": "EXECUTE_SILENTLY",
            }
            opened_scroll, scroll_lease = cc.open_and_verify_envelope_v3_with_lease(
                scroll_env,
                vault["owner_pub_spki_b64"],
                vault["e2ee_master_key"],
                vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="workstation",
                expected_target_slot="desktop",
                expected_device_spki_sha256=dev_spki,
                now_ms=now_ms,
            )
            self.assertIsNone(scroll_lease)
            self.assertEqual(opened_scroll["cmd"], "ui.swipe")

        # R3 #7: string duration_ms rejected in Python and Relay fallback
        saved_cc = relay_mod._chaos_crypto
        try:
            relay_mod._chaos_crypto = None
            for bad_dur in ("250", "+250"):
                sw = {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 500, "y2": 0, "duration_ms": bad_dur}
                with self.assertRaises(cc.ReadOnlyViolationError):
                    cc.validate_phase0_investigate_steps([sw])
                with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
                    relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", **sw})
        finally:
            relay_mod._chaos_crypto = saved_cc

        # R3 #9: {"steps": [{"cmd": "ping"}], "item_groups": None} rejected in compute_steps_sha256 and CampaignRunner
        mixed_null_ig = {"steps": [{"cmd": "ping"}], "item_groups": None}
        with self.assertRaises(cc.ChaosSecurityError) as r3_cs_ctx:
            cc.compute_steps_sha256(mixed_null_ig)
        self.assertEqual(r3_cs_ctx.exception.code, "PAYLOAD_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as r3_cr_ctx:
            runner.run_preapproved_campaign(
                mixed_null_ig,
                runner.seal_lease({"steps": [{"cmd": "ping"}]}, campaign_id="camp-r3-mix", target_slot="desktop", now_ms=now_ms),
                step_executor=lambda s, w, i: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=now_ms,
            )
        self.assertEqual(r3_cr_ctx.exception.code, "PAYLOAD_INVALID")

        # R3 #10: CampaignRunner rejects out-of-order [1, 0] and "1_0" wave_index
        for label, bad_waves in (
            ("out_of_order", [{"wave_index": 1, "steps": [{"cmd": "ping"}]}, {"wave_index": 0, "steps": [{"cmd": "ping"}]}]),
            ("underscore", [{"wave_index": "1_0", "steps": [{"cmd": "ping"}]}]),
        ):
            bad_plan = {"waves": bad_waves}
            with self.assertRaises(cc.ChaosSecurityError) as r3_wi_ctx:
                runner.run_preapproved_campaign(
                    bad_plan,
                    runner.seal_lease(bad_plan, campaign_id=f"camp-r3-{label}", target_slot="desktop", now_ms=now_ms),
                    step_executor=lambda s, w, i: {"ok": True},
                    stop_bg_fn=lambda: None,
                    now_ms=now_ms,
                )
            self.assertEqual(r3_wi_ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        # R3 #12: check_single_approval_law._extract_python_frozenset rejects arbitrary 1-arg calls
        sal_mod = _load_module("chaos_v32_check_sal", REPO_ROOT / "scripts/ci/check_single_approval_law.py")
        with self.assertRaises(ValueError):
            sal_mod._extract_python_frozenset('X = evil(["a"])\n', "X")
        with self.assertRaises(ValueError):
            sal_mod._extract_python_frozenset('X = frozenset(["a", 123])\n', "X")
        self.assertEqual(sal_mod._extract_python_frozenset('X = frozenset({"a", "b"})\n', "X"), {"a", "b"})

    def test_13_android_v32_opcodes_stop_guide_and_worker_deprecation(self) -> None:
        import re

        # 1. Issue #15: cloudflare-worker/ deprecation (deploy.sh, ESM 410, README.md)
        deploy_res = subprocess.run(
            ["bash", str(REPO_ROOT / "cloudflare-worker/deploy.sh")],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(deploy_res.returncode, 0)
        self.assertIn("deprecated", deploy_res.stderr.lower())
        self.assertIn("relay-server/", deploy_res.stderr)

        node_bin = shutil.which("node")
        if node_bin:
            worker_uri = (REPO_ROOT / "cloudflare-worker/src/index.mjs").resolve().as_uri()
            node_script = (
                f"import mod, {{ ChaosControlRoom }} from {json.dumps(worker_uri)};\n"
                "const checks = [\n"
                "  ['default:/ws', () => mod.fetch(new Request('https://example.invalid/ws'))],\n"
                "  ['default:/rpc', () => mod.fetch(new Request('https://example.invalid/rpc'))],\n"
                "  ['default:/health', () => mod.fetch(new Request('https://example.invalid/health'))],\n"
                "  ['default:/', () => mod.fetch(new Request('https://example.invalid/'))],\n"
                "  ['room:/ws', () => new ChaosControlRoom().fetch(new Request('https://example.invalid/ws'))],\n"
                "];\n"
                "for (const [label, call] of checks) {\n"
                "  const res = await call();\n"
                "  if (res.status !== 410) throw new Error(`${label}: status=${res.status}`);\n"
                "  if (res.headers.get('Cache-Control') !== 'no-store') throw new Error(`${label}: cache=${res.headers.get('Cache-Control')}`);\n"
                "  if (res.headers.get('X-Content-Type-Options') !== 'nosniff') throw new Error(`${label}: xcto=${res.headers.get('X-Content-Type-Options')}`);\n"
                "  const body = await res.json();\n"
                "  if (body.error_code !== 'DEPRECATED_RELAY') throw new Error(`${label}: code=${body.error_code}`);\n"
                "}\n"
                "console.log('WORKER_410_OK');\n"
            )
            node_res = subprocess.run(
                [node_bin, "--input-type=module", "-e", node_script],
                capture_output=True,
                text=True,
            )
            self.assertEqual(node_res.returncode, 0, f"node worker check failed:\n{node_res.stderr}\n{node_res.stdout}")
            self.assertIn("WORKER_410_OK", node_res.stdout)

        readme_lines = [
            line for line in (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
            if "cloudflare-worker/" in line
        ]
        self.assertTrue(
            any("deprecated" in line.lower() and "relay-server/" in line for line in readme_lines),
            f"Expected README.md cloudflare-worker/ deprecation pointing to relay-server/, got: {readme_lines}",
        )
        wrangler_comment_text = "\n".join(
            line for line in (REPO_ROOT / "cloudflare-worker/wrangler.toml").read_text(encoding="utf-8").splitlines()
            if line.lstrip().startswith("#")
        )
        self.assertTrue(
            "deprecated" in wrangler_comment_text.lower() and "relay-server/" in wrangler_comment_text,
            f"Expected wrangler.toml deprecation comment referencing relay-server/, got: {wrangler_comment_text!r}",
        )

        # 2 & 3. Source wiring assertions for ChaosBgUserService, ShizukuBridgeManager, ChaosRelayService
        java_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
        bg_src = (java_dir / "ChaosBgUserService.java").read_text(encoding="utf-8")
        shizuku_src = (java_dir / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        relay_src = (java_dir / "ChaosRelayService.java").read_text(encoding="utf-8")
        guide_src = (java_dir / "ChaosGuideOverlayManager.java").read_text(encoding="utf-8")

        self.assertIn('case "ui.scroll_until_visible"', bg_src)
        self.assertIn('case "ui.if_present_tap"', bg_src)

        m_collect = re.search(r"private static void collectCompactNodes\(.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_collect)
        for token in (
            "String inheritedPkg",
            "rawPkg.isEmpty() ? safeTrim(inheritedPkg) : rawPkg",
            'item.put("package", pkg)',
            'item.put("resource_id", resId)',
            'item.put("enabled", false)',
            'flags.put("enabled")',
            "collectCompactNodes(child, pkg,",
        ):
            self.assertIn(token, m_collect.group(0))

        m_observe = re.search(r'case "ui\.observe_state":.*?(?=\n            case "|\n            default:)', bg_src, re.S)
        self.assertIsNotNone(m_observe)
        for token in (
            "buildCompactTree(displayId,",
            "fgOut",
            "redactSensitiveNodes",
            "computeChangedNodes",
            "maskExcludedOrUnknownPackages",
            "excludedPkgs.contains(safeTrim(fgPkg))",
            '"[MASKED_PACKAGE]"',
            '"[UNKNOWN_PACKAGE]"',
            '.put("foreground_package", reportedFg)',
        ):
            self.assertIn(token, m_observe.group(0))
        self.assertNotIn("queryForegroundPackageOnDisplay", m_observe.group(0))

        m_mask_fn = re.search(r"private static List<Map<String, Object>> maskExcludedOrUnknownPackages\(.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_mask_fn)
        self.assertIn("ShaftMcpMobileAdapter.maskExcludedPackages(", m_mask_fn.group(0))

        m_scroll = re.search(r'case "ui\.scroll_until_visible":.*?(?=\n            case "|\n            default:)', bg_src, re.S)
        self.assertIsNotNone(m_scroll)
        scroll_src = m_scroll.group(0)
        for token in (
            "startCancelGen = cancelGen.get()",
            "cancelGen.get() != startCancelGen",
            "sleepUntilCancelled(startCancelGen, settleMs)",
            "scrollCancelledResult(",
            '"INVALID_SELECTOR"',
        ):
            self.assertIn(token, scroll_src)
        resolve_pos = scroll_src.find("resolveTargetDisplayId(req)")
        self.assertGreater(resolve_pos, -1)
        self.assertLess(scroll_src.find("Invalid scroll direction"), resolve_pos)
        self.assertLess(scroll_src.find("cancelGen.get() != startCancelGen"), resolve_pos)
        self.assertGreaterEqual(scroll_src.count('if (matched != null)'), 2)
        self.assertGreaterEqual(scroll_src.count("cancelGen.get() != startCancelGen"), 5)

        m_if_tap = re.search(r'case "ui\.if_present_tap":.*?(?=\n            case "|\n            default:)', bg_src, re.S)
        self.assertIsNotNone(m_if_tap)
        self.assertIn('"INVALID_SELECTOR"', m_if_tap.group(0))
        m_stop_bg_case = re.search(r'case "stop_bg":\s*case "release":.*?(?=\n            case "|\n            default:)', bg_src, re.S)
        self.assertIsNotNone(m_stop_bg_case)
        self.assertIn("cancelGen.incrementAndGet()", m_stop_bg_case.group(0))
        m_sleep_cancel_bg = re.search(r"private boolean sleepUntilCancelled\(long startCancelGen, long ms\)\s*\{.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_sleep_cancel_bg)
        for token in ("System.nanoTime()", "Thread.currentThread().interrupt();"):
            self.assertIn(token, m_sleep_cancel_bg.group(0))

        self.assertRegex(shizuku_src, r"ChaosGuideOverlayManager\.get\([^)]*\)\.setOnUserStopCallback\(")
        self.assertRegex(relay_src, r"ChaosGuideOverlayManager\.get\([^)]*\)\.setOnUserStopCallback\(")

        m_stop = re.search(r"void onUserStopGuide\(\)\s*\{.*?\n    \}", shizuku_src, re.S)
        self.assertIsNotNone(m_stop)
        for token in ("bumpTakeover()", "clearBatchLeaseState()", "stopCleanupExec.execute(", "isStopCleanupCurrent(stopEpoch)"):
            self.assertIn(token, m_stop.group(0))
        m_bump = re.search(r"long bumpTakeover\(\)\s*\{.*?\n    \}", shizuku_src, re.S)
        self.assertIsNotNone(m_bump)
        self.assertIn("generationEpoch.incrementAndGet()", m_bump.group(0))

        m_gate = re.search(r"private long enforceEpochOrStopGate\(JSONObject req, boolean isTeardown\)\s*\{.*?\n    \}", shizuku_src, re.S)
        self.assertIsNotNone(m_gate)
        self.assertNotIn("!req.isNull(", m_gate.group(0))
        self.assertIn('req.isNull("generation_epoch") ? null : req.opt("generation_epoch")', m_gate.group(0))

        m_exec_rpc = re.search(r"JSONObject executeRpc\(JSONObject req\)\s*\{.*?\n    \}", shizuku_src, re.S)
        self.assertIsNotNone(m_exec_rpc)
        exec_rpc_src = m_exec_rpc.group(0)
        await_pos = exec_rpc_src.find("awaitService(")
        recheck_pos = exec_rpc_src.find("generationEpoch.get() != entryEpoch")
        re_gate_pos = exec_rpc_src.find("enforceEpochOrStopGate(req, false)")
        self.assertGreater(await_pos, -1)
        self.assertGreater(recheck_pos, await_pos)
        self.assertGreater(re_gate_pos, recheck_pos)
        self.assertIn("isTeardownCmd(cmd, surface)", exec_rpc_src)
        self.assertIn("if (!isTeardown && !userStopRequested.get())", exec_rpc_src)
        self.assertIn("() -> !isBatchCancelled(entryEpoch)", exec_rpc_src)
        exec_json_pos = exec_rpc_src.find("svc.executeJson(")
        post_cancel_pos = exec_rpc_src.find("if (!isTeardown && isBatchCancelled(entryEpoch))")
        self.assertGreater(exec_json_pos, -1)
        self.assertGreater(post_cancel_pos, exec_json_pos)
        self.assertIn("isStopCleanupCurrent(stopEpoch) || (generationEpoch.get() > entryEpoch && !batchLeaseWarm)", exec_rpc_src[post_cancel_pos:])
        self.assertIn("stopBgBlocking();", exec_rpc_src[post_cancel_pos:])

        m_annotate = re.search(r"JSONObject annotate\(JSONObject req, BooleanSupplier isStillActive\)\s*\{.*?\n    \}", guide_src, re.S)
        self.assertIsNotNone(m_annotate)
        ann_src = m_annotate.group(0)
        guard_pos = ann_src.find("isStillActive != null && !isStillActive.getAsBoolean()")
        attach_pos = ann_src.find("ensureWindowsAttached(")
        self.assertGreater(guard_pos, -1)
        self.assertGreater(attach_pos, guard_pos)
        self.assertIn('"USER_STOPPED_GUIDE"', ann_src)

        m_single_rpc = re.search(r"private JSONObject executeSingleNormalizedRpc\(.*?\n    \}", relay_src, re.S)
        self.assertIsNotNone(m_single_rpc)
        self.assertIn("if (!isTeardown && mgr.isBatchCancelled(entryEpoch))", m_single_rpc.group(0))
        self.assertIn("ensureStopBgSafe(mgr);", m_single_rpc.group(0))

        self.assertIn("isBatchCancelled(startEpoch)", relay_src)
        self.assertIn("USER_STOPPED_GUIDE", relay_src)
        self.assertNotIn("buildUserStoppedGuideResult(mgr, new JSONArray()", relay_src)
        m_exec_batch = re.search(r"private JSONObject executeVerifiedBatchSteps\(.*?\n    \}", relay_src, re.S)
        self.assertIsNotNone(m_exec_batch)
        batch_src = m_exec_batch.group(0)
        begin_gen_pos = batch_src.find("mgr.beginBatchGeneration(requiredEpoch)")
        self.assertGreater(begin_gen_pos, -1)
        preflight_src = batch_src[:begin_gen_pos]
        for token in (
            'taskObj.has("item_groups")',
            "validateGroupMapEpochs(mgr, grp)",
            'taskObj.getJSONArray("steps")',
            "validateTaskEpochIfPresent(mgr, rawStep)",
            "UNLEASED_MUTATION_FORBIDDEN",
        ):
            self.assertIn(token, preflight_src)
        self.assertIn("mgr.appendLog(\"Failed to record group step result:", batch_src)
        self.assertRegex(
            batch_src,
            r'if \(se\.getMessage\(\) != null && se\.getMessage\(\)\.startsWith\("USER_STOPPED_GUIDE"\)\) \{\s*cancelled = true;\s*\} else \{\s*throw se;\s*\}',
        )
        try_pos = batch_src.find("try {")
        lease_pos = batch_src.find("mgr.beginBatchLease();")
        finally_pos = batch_src.rfind("} finally {")
        self.assertGreater(try_pos, -1)
        self.assertGreater(lease_pos, try_pos)
        self.assertGreater(finally_pos, lease_pos)
        self.assertIn("mgr.clearBatchLeaseState();", batch_src[finally_pos:])
        self.assertGreaterEqual(
            batch_src.count("buildUserStoppedGuideResult(mgr, snapshotJsonArray(groupStepResults)"),
            2,
        )
        self.assertIn("buildUserStoppedGuideResult(mgr, results, v3Preauthorized, stopBgVerified)", batch_src)
        m_stop_safe = re.search(r"private boolean ensureStopBgSafe\(ShizukuBridgeManager mgr\)\s*\{.*?\n    \}", relay_src, re.S)
        self.assertIsNotNone(m_stop_safe)
        self.assertIn('resp != null && resp.optBoolean("ok", false)', m_stop_safe.group(0))
        self.assertIn("mgr.clearBatchLeaseState();", m_stop_safe.group(0))

        # 2, 3 & 4. Pure-JDK-17 behavioral tests for ChaosBgUserService, ShizukuBridgeManager,
        # ChaosRelayService.sleepCancellable, ShaftMcpMobileAdapter, and ChaosEnvelopeVerifier
        if shutil.which("javac") and shutil.which("java"):
            bg_patterns = (
                ("maskExcludedOrUnknownPackages", r"private static List<Map<String, Object>> maskExcludedOrUnknownPackages\(.*?\n    \}"),
                ("optStrictString", r"static String optStrictString\(JSONObject req, String key\)\s*\{.*?\n    \}"),
                ("extractExcludedPackages", r"static Set<String> extractExcludedPackages\(JSONObject req\)\s*\{.*?\n    \}"),
                ("jsonArrayToNodeMaps", r"static List<Map<String, Object>> jsonArrayToNodeMaps\(JSONArray arr\)\s*\{.*?\n    \}"),
                ("hasSelector", r"static boolean hasSelector\(.*?\)\s*\{.*?\n    \}"),
                ("findMatchingNode_6", r"static Map<String, Object> findMatchingNode\(\s*List<Map<String, Object>> nodes,\s*String text,\s*String target,\s*String contentDesc,\s*String resourceId,\s*String nodeRef\)\s*\{.*?\n    \}"),
                ("findMatchingNode_7", r"static Map<String, Object> findMatchingNode\(\s*List<Map<String, Object>> nodes,\s*String text,\s*String target,\s*String contentDesc,\s*String resourceId,\s*String nodeRef,\s*boolean forTap\)\s*\{.*?\n    \}"),
                ("computeScrollSwipe", r"static int\[\] computeScrollSwipe\(.*?\n    \}"),
                ("computeAxisSpan", r"private static int\[\] computeAxisSpan\(int dim\)\s*\{.*?\n    \}"),
                ("extractCenterFromBounds", r"static int\[\] extractCenterFromBounds\(Map<String, Object> node\)\s*\{.*?\n    \}"),
                ("safeTrim", r"private static String safeTrim\(String s\)\s*\{.*?\n    \}"),
                ("nodeStr", r"private static String nodeStr\(Map<String, Object> node, String key\)\s*\{.*?\n    \}"),
                ("firstNonEmpty", r"private static String firstNonEmpty\(String\.\.\. vals\)\s*\{.*?\n    \}"),
            )
            extracted_bg: list[str] = []
            for label, pat in bg_patterns:
                m = re.search(pat, bg_src, re.S)
                self.assertIsNotNone(m, f"Could not locate {label} in ChaosBgUserService.java")
                extracted_bg.append(m.group(0))

            shizuku_patterns = (
                ("bumpTakeover", r"long bumpTakeover\(\)\s*\{.*?\n    \}"),
                ("beginBatchGeneration", r"long beginBatchGeneration\(Long requiredEpoch\)\s*\{.*?\n    \}"),
                ("isBatchCancelled", r"boolean isBatchCancelled\(long startEpoch\)\s*\{.*?\n    \}"),
                ("isTeardownCmd", r"static boolean isTeardownCmd\(String cmd, String surface\)\s*\{.*?\n    \}"),
                ("isStopCleanupCurrent", r"private boolean isStopCleanupCurrent\(long stopEpoch\)\s*\{.*?\n    \}"),
                ("enforceEpochOrStopGate", r"private long enforceEpochOrStopGate\(JSONObject req, boolean isTeardown\)\s*\{.*?\n    \}"),
                ("parseStrictGenerationEpoch", r"static long parseStrictGenerationEpoch\(Object raw\)\s*\{.*?\n    \}"),
            )
            extracted_shizuku: list[str] = []
            for label, pat in shizuku_patterns:
                m = re.search(pat, shizuku_src, re.S)
                self.assertIsNotNone(m, f"Could not locate {label} in ShizukuBridgeManager.java")
                extracted_shizuku.append(m.group(0))

            m_sleep_cancellable = re.search(
                r"private static boolean sleepCancellable\(ShizukuBridgeManager mgr, long startEpoch, long ms\)\s*\{.*?\n    \}",
                relay_src,
                re.S,
            )
            self.assertIsNotNone(m_sleep_cancellable, "Could not locate sleepCancellable in ChaosRelayService.java")

            harness_template = r"""
package org.automatest.chaoscontrol;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONArray;
import org.json.JSONObject;

public final class V32Issue16Harness {
    __BG_HELPERS__

    static final class ShizukuBridgeManager {
        private final Object takeoverLock = new Object();
        private final AtomicLong generationEpoch = new AtomicLong(1L);
        private final AtomicLong userStopCancelSeq = new AtomicLong(0L);
        private final AtomicBoolean userStopRequested = new AtomicBoolean(false);

        __SHIZUKU_HELPERS__
    }

    __RELAY_SLEEP_HELPER__

    private static void expectSecurityErr(String label, String needle, Runnable fn) {
        try {
            fn.run();
            throw new AssertionError(label + ": expected SecurityException containing " + needle);
        } catch (SecurityException se) {
            String msg = String.valueOf(se.getMessage());
            if (!msg.contains(needle)) {
                throw new AssertionError(label + ": expected '" + needle + "', got: " + msg);
            }
        }
    }

    private static void expectIllegalArg(String label, String needle, Runnable fn) {
        try {
            fn.run();
            throw new AssertionError(label + ": expected IllegalArgumentException containing " + needle);
        } catch (IllegalArgumentException iae) {
            String msg = String.valueOf(iae.getMessage());
            if (!msg.contains(needle)) {
                throw new AssertionError(label + ": expected '" + needle + "', got: " + msg);
            }
        }
    }

    public static void main(String[] args) {
        // optStrictString + extractExcludedPackages (fail-closed)
        if (!"".equals(optStrictString(null, "text"))
                || !"".equals(optStrictString(new JSONObject(), "text"))
                || !"".equals(optStrictString(new JSONObject().put("text", JSONObject.NULL), "text"))
                || !"Hello".equals(optStrictString(new JSONObject().put("text", "Hello"), "text"))) {
            throw new AssertionError("optStrictString valid/null cases failed");
        }
        for (Object badSel : new Object[]{123, Boolean.TRUE, new JSONArray()}) {
            expectIllegalArg("optStrictString(" + badSel + ")", "INVALID_SELECTOR",
                    () -> optStrictString(new JSONObject().put("text", badSel), "text"));
        }
        if (!extractExcludedPackages(null).isEmpty()
                || !extractExcludedPackages(new JSONObject()).isEmpty()
                || !extractExcludedPackages(new JSONObject().put("exclude_packages", JSONObject.NULL)).isEmpty()) {
            throw new AssertionError("extractExcludedPackages empty/null cases failed");
        }
        Set<String> parsedExcl = extractExcludedPackages(
                new JSONObject().put("exclude_packages", new JSONArray().put("com.bank.vault").put(" com.other ")));
        if (!parsedExcl.equals(new LinkedHashSet<>(Arrays.asList("com.bank.vault", "com.other")))) {
            throw new AssertionError("extractExcludedPackages unexpected: " + parsedExcl);
        }
        for (JSONObject badReq : Arrays.asList(
                new JSONObject().put("exclude_packages", "com.bank.vault"),
                new JSONObject().put("exclude_packages", new JSONArray().put(JSONObject.NULL)),
                new JSONObject().put("exclude_packages", new JSONArray().put(42)),
                new JSONObject().put("exclude_packages", new JSONArray().put("   ")))) {
            expectIllegalArg("extractExcludedPackages bad input", "EXCLUDE_PACKAGES_INVALID",
                    () -> extractExcludedPackages(badReq));
        }

        // jsonArrayToNodeMaps
        if (!jsonArrayToNodeMaps(null).isEmpty()) {
            throw new AssertionError("jsonArrayToNodeMaps(null) should be empty");
        }
        List<Map<String, Object>> parsed = jsonArrayToNodeMaps(
                new JSONArray("[{\"ref\":\"@n1\",\"text\":\"Hello\"}]"));
        if (parsed.size() != 1 || !"Hello".equals(parsed.get(0).get("text"))) {
            throw new AssertionError("jsonArrayToNodeMaps unexpected: " + parsed);
        }

        // hasSelector
        if (hasSelector(null, "", "   ", "\t", null)) {
            throw new AssertionError("hasSelector should reject blank selectors");
        }
        for (int i = 0; i < 5; i++) {
            String[] sel = new String[]{"", "", "", "", ""};
            sel[i] = "x";
            if (!hasSelector(sel[0], sel[1], sel[2], sel[3], sel[4])) {
                throw new AssertionError("hasSelector should accept arg index " + i);
            }
        }

        // findMatchingNode: masked skip, password text/desc skip, AND semantics, qualified resource_id, forTap
        Map<String, Object> maskedNode = new LinkedHashMap<>();
        maskedNode.put("ref", "@m1");
        maskedNode.put("masked", Boolean.TRUE);
        maskedNode.put("text", "Submit");
        maskedNode.put("resource_id", "com.example.app:id/btn_submit");

        Map<String, Object> pwNode = new LinkedHashMap<>();
        pwNode.put("ref", "@p1");
        pwNode.put("password", Boolean.TRUE);
        pwNode.put("text", "TopSecret99");
        pwNode.put("content_desc", "SecretDesc");
        pwNode.put("resource_id", "com.example.app:id/pw_field");

        Map<String, Object> okNode = new LinkedHashMap<>();
        okNode.put("ref", "@n2");
        okNode.put("text", "Submit Form");
        okNode.put("desc", "Primary action");
        okNode.put("resource_id", "com.example.app:id/btn_submit");

        Map<String, Object> shortIdNode = new LinkedHashMap<>();
        shortIdNode.put("ref", "@n3");
        shortIdNode.put("text", "Cancel");
        shortIdNode.put("id", "btn_cancel");

        Map<String, Object> qualifiedCancelNode = new LinkedHashMap<>();
        qualifiedCancelNode.put("ref", "@n4");
        qualifiedCancelNode.put("text", "Cancel Qualified");
        qualifiedCancelNode.put("resource_id", "com.example.app:id/btn_cancel");

        Map<String, Object> disabledNode = new LinkedHashMap<>();
        disabledNode.put("ref", "@d1");
        disabledNode.put("text", "DisabledBtn");
        disabledNode.put("resource_id", "com.example.app:id/btn_disabled");
        disabledNode.put("enabled", Boolean.FALSE);

        List<Map<String, Object>> nodes = Arrays.asList(maskedNode, pwNode, okNode, shortIdNode, disabledNode);
        Map<String, Object> hitFull = findMatchingNode(nodes, "submit", null, "primary", "com.example.app:id/btn_submit", null);
        if (hitFull != okNode) {
            throw new AssertionError("Expected okNode for full resource_id (skipping maskedNode), got: " + hitFull);
        }
        Map<String, Object> hitShort = findMatchingNode(nodes, "submit", null, null, "btn_submit", null);
        if (hitShort != okNode) {
            throw new AssertionError("Expected okNode for short resource_id, got: " + hitShort);
        }
        if (findMatchingNode(nodes, null, null, null, "com.example.app:id/btn_cancel", null) != null) {
            throw new AssertionError("Qualified selector must not match short-only id node (cross-package hijack)");
        }
        if (findMatchingNode(nodes, null, null, null, "btn_cancel", null) != shortIdNode) {
            throw new AssertionError("Short selector should still match short-only id node");
        }
        List<Map<String, Object>> nodesWithQualified = Arrays.asList(shortIdNode, qualifiedCancelNode);
        if (findMatchingNode(nodesWithQualified, null, null, null, "com.example.app:id/btn_cancel", null) != qualifiedCancelNode) {
            throw new AssertionError("Qualified selector should match exact resource_id");
        }
        if (findMatchingNode(nodesWithQualified, null, null, null, "com.other.app:id/btn_cancel", null) != null) {
            throw new AssertionError("Qualified selector must reject mismatched package");
        }
        if (findMatchingNode(nodes, "TopSecret99", null, null, null, null) != null) {
            throw new AssertionError("Password text must not match");
        }
        if (findMatchingNode(nodes, null, null, "SecretDesc", null, null) != null) {
            throw new AssertionError("Password content_desc must not match");
        }
        if (findMatchingNode(nodes, null, "TopSecret99", null, null, null) != null) {
            throw new AssertionError("Password text must not match via target");
        }
        if (findMatchingNode(nodes, "Submit", null, null, "com.example.app:id/wrong_id", null) != null) {
            throw new AssertionError("AND semantics violated for mismatched resource_id");
        }
        if (findMatchingNode(nodes, null, null, null, "com.example.app:id/pw_field", null, false) != pwNode) {
            throw new AssertionError("forTap=false should still locate password node by resource_id");
        }
        if (findMatchingNode(nodes, null, null, null, "com.example.app:id/pw_field", null, true) != null) {
            throw new AssertionError("forTap=true must skip password node");
        }
        if (findMatchingNode(nodes, "DisabledBtn", null, null, null, null, false) != disabledNode) {
            throw new AssertionError("forTap=false should still locate disabled node");
        }
        if (findMatchingNode(nodes, "DisabledBtn", null, null, null, null, true) != null) {
            throw new AssertionError("forTap=true must skip disabled node");
        }

        // computeScrollSwipe: 1080x2340 >= 120px & >= 180ms; 100x100 clamped in [1, 98]; dim <= 2 throws
        for (int[] dims : new int[][]{{1080, 2340}, {100, 100}}) {
            for (String dir : new String[]{"down", "up", "left", "right"}) {
                int[] sw = computeScrollSwipe(dims[0], dims[1], dir, 50);
                int dist = Math.abs(sw[2] - sw[0]) + Math.abs(sw[3] - sw[1]);
                if (dims[0] == 1080 && dist < 120) {
                    throw new AssertionError("Short swipe for " + dir + " " + dims[0] + "x" + dims[1] + ": dist=" + dist);
                }
                if (dims[0] == 100) {
                    for (int idx = 0; idx < 4; idx++) {
                        if (sw[idx] < 1 || sw[idx] > 98) {
                            throw new AssertionError("100x100 coord out of [1, 98]: " + Arrays.toString(sw));
                        }
                    }
                }
                if (sw[4] < 180) {
                    throw new AssertionError("Short duration for " + dir + ": " + sw[4]);
                }
                if ("down".equals(dir) && !(sw[1] > sw[3])) throw new AssertionError("down direction inverted");
                if ("up".equals(dir) && !(sw[1] < sw[3])) throw new AssertionError("up direction inverted");
                if ("right".equals(dir) && !(sw[0] > sw[2])) throw new AssertionError("right direction inverted");
                if ("left".equals(dir) && !(sw[0] < sw[2])) throw new AssertionError("left direction inverted");
            }
        }
        expectIllegalArg("computeScrollSwipe(bad dir)", "Invalid scroll direction",
                () -> computeScrollSwipe(1080, 2340, "diagonal", 300));
        expectIllegalArg("computeScrollSwipe(w=3)", "too small",
                () -> computeScrollSwipe(3, 100, "down", 200));
        expectIllegalArg("computeScrollSwipe(h=3)", "too small",
                () -> computeScrollSwipe(100, 3, "left", 200));
        expectIllegalArg("computeScrollSwipe(w=2)", "too small",
                () -> computeScrollSwipe(2, 100, "down", 200));
        expectIllegalArg("computeScrollSwipe(h=1)", "too small",
                () -> computeScrollSwipe(100, 1, "left", 200));
        int[] sw4 = computeScrollSwipe(4, 4, "down", 200);
        if (sw4[1] == sw4[3]) {
            throw new AssertionError("4x4 swipe produced zero delta: " + Arrays.toString(sw4));
        }

        // extractCenterFromBounds: valid 4-number list bounds; reject invalid/degenerate/negative/overflow bounds
        Map<String, Object> validBounds = Collections.singletonMap("bounds", Arrays.asList(10, 20, 110, 80));
        int[] c = extractCenterFromBounds(validBounds);
        if (c == null || c[0] != 60 || c[1] != 50) {
            throw new AssertionError("Unexpected center: " + Arrays.toString(c));
        }
        Map<String, Object> validFloatBounds = Collections.singletonMap("bounds", Arrays.asList(10.0, 20.0, 110.0, 80.0));
        int[] cf = extractCenterFromBounds(validFloatBounds);
        if (cf == null || cf[0] != 60 || cf[1] != 50) {
            throw new AssertionError("Unexpected float center: " + Arrays.toString(cf));
        }
        int[] cMax = extractCenterFromBounds(Collections.singletonMap("bounds", Arrays.asList(Integer.MAX_VALUE - 10, 0, Integer.MAX_VALUE, 10)));
        if (cMax == null || cMax[0] != Integer.MAX_VALUE - 5 || cMax[1] != 5) {
            throw new AssertionError("Unexpected near-max center: " + Arrays.toString(cMax));
        }
        if (extractCenterFromBounds(null) != null) throw new AssertionError("null node should return null");
        for (Object bad : Arrays.asList(
                "[10,20][110,80]",
                Arrays.asList(10, 20, 110),
                Arrays.asList(10, "20", 110, 80),
                Arrays.asList(Double.NaN, 20.0, 110.0, 80.0),
                Arrays.asList(10.0, 20.0, Double.POSITIVE_INFINITY, 80.0),
                Arrays.asList(10, 20, 10, 80),
                Arrays.asList(10, 20, 110, 20),
                Arrays.asList(110, 20, 10, 80),
                Arrays.asList(-10, 20, 110, 80),
                Arrays.asList(0, -1, 100, 100),
                Arrays.asList(0, 0, (long) Integer.MAX_VALUE + 1L, 100),
                Arrays.asList(1e20, 0, 2e20, 100))) {
            if (extractCenterFromBounds(Collections.singletonMap("bounds", bad)) != null) {
                throw new AssertionError("Invalid/degenerate/overflow bounds should return null: " + bad);
            }
        }

        // ShaftMcpMobileAdapter redaction (incl content_desc) + computeChangedNodes + maskExcludedOrUnknownPackages pipeline
        String prevJson = "[{\"ref\":\"@n1\",\"package\":\"com.example.app\",\"text\":\"Home\"}]";
        String currJson = "["
                + "{\"ref\":\"@n1\",\"package\":\"com.example.app\",\"text\":\"Home\"},"
                + "{\"ref\":\"@n2\",\"package\":\"com.example.app\",\"password\":true,\"text\":\"SuperSecretPw99\",\"content_desc\":\"SecretCd99\"},"
                + "{\"ref\":\"@n3\",\"package\":\"com.bank.vault\",\"text\":\"VaultSecret42\"},"
                + "{\"ref\":\"@n4\",\"text\":\"MysteryPkgSecret77\"}"
                + "]";
        Set<String> excluded = Collections.singleton("com.bank.vault");
        String currRedacted = ShaftMcpMobileAdapter.redactSensitiveNodes(currJson);
        if (currRedacted.contains("SuperSecretPw99") || currRedacted.contains("SecretCd99")) {
            throw new AssertionError("redactSensitiveNodes leaked password text or content_desc: " + currRedacted);
        }
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> parsedRedacted = (List<Map<String, Object>>) ShaftMcpMobileAdapter.MiniJson.parse(currRedacted);
        if (!"[REDACTED_PASSWORD]".equals(parsedRedacted.get(1).get("content_desc"))) {
            throw new AssertionError("Expected content_desc redacted, got: " + parsedRedacted.get(1));
        }
        List<Map<String, Object>> prevSafe = maskExcludedOrUnknownPackages(
                jsonArrayToNodeMaps(new JSONArray(ShaftMcpMobileAdapter.redactSensitiveNodes(prevJson))), excluded);
        List<Map<String, Object>> currSafe = maskExcludedOrUnknownPackages(
                jsonArrayToNodeMaps(new JSONArray(currRedacted)), excluded);
        List<Map<String, Object>> changed = ShaftMcpMobileAdapter.computeChangedNodes(prevSafe, currSafe);
        String changedStr = String.valueOf(changed);
        String maskedStr = String.valueOf(currSafe);
        if (changed.size() != 3 || changedStr.contains("SuperSecretPw99") || changedStr.contains("SecretCd99")
                || changedStr.contains("VaultSecret42") || changedStr.contains("MysteryPkgSecret77")) {
            throw new AssertionError("changed_nodes leaked secret or wrong count: " + changedStr);
        }
        if (!changedStr.contains("[REDACTED_PASSWORD]") || !changedStr.contains("[MASKED_PACKAGE]")
                || !changedStr.contains("[UNKNOWN_PACKAGE]")) {
            throw new AssertionError("changed_nodes missing redaction markers: " + changedStr);
        }
        if (maskedStr.contains("SuperSecretPw99") || maskedStr.contains("SecretCd99")
                || maskedStr.contains("VaultSecret42") || maskedStr.contains("MysteryPkgSecret77")) {
            throw new AssertionError("som_masked leaked secret: " + maskedStr);
        }

        // maskExcludedPackages & maskExcludedOrUnknownPackages: null element + non-string package
        Map<String, Object> nonStrPkg = new LinkedHashMap<>();
        nonStrPkg.put("ref", "@ns1");
        nonStrPkg.put("package", Integer.valueOf(12345));
        nonStrPkg.put("text", "NonStrPkgSecret99");
        List<Map<String, Object>> withNullAndNonStr = Arrays.asList(null, nonStrPkg);
        List<Map<String, Object>> directMasked = ShaftMcpMobileAdapter.maskExcludedPackages(withNullAndNonStr, Collections.singleton("12345"));
        if (directMasked.size() != 1 || Boolean.TRUE.equals(directMasked.get(0).get("masked"))) {
            throw new AssertionError("maskExcludedPackages failed null skip or non-string package handling: " + directMasked);
        }
        List<Map<String, Object>> wrappedMasked = maskExcludedOrUnknownPackages(withNullAndNonStr, excluded);
        String wrappedStr = String.valueOf(wrappedMasked);
        if (wrappedMasked.size() != 1 || wrappedStr.contains("NonStrPkgSecret99")
                || !"[UNKNOWN_PACKAGE]".equals(wrappedMasked.get(0).get("package"))
                || !Boolean.TRUE.equals(wrappedMasked.get(0).get("masked"))) {
            throw new AssertionError("maskExcludedOrUnknownPackages leaked non-string package node: " + wrappedStr);
        }

        // MiniJson.parse BigInteger > Long.MAX_VALUE and < Long.MIN_VALUE + negative exponents
        String overLong = "9223372036854775808";
        String underLong = "-9223372036854775809";
        Object parsedOver = ShaftMcpMobileAdapter.MiniJson.parse(overLong);
        Object parsedUnder = ShaftMcpMobileAdapter.MiniJson.parse(underLong);
        if (!(parsedOver instanceof BigInteger) || !parsedOver.equals(new BigInteger(overLong))) {
            throw new AssertionError("MiniJson.parse did not return BigInteger for > Long.MAX_VALUE: " + parsedOver);
        }
        if (!(parsedUnder instanceof BigInteger) || !parsedUnder.equals(new BigInteger(underLong))) {
            throw new AssertionError("MiniJson.parse did not return BigInteger for < Long.MIN_VALUE: " + parsedUnder);
        }
        Object parsedNegExp = ShaftMcpMobileAdapter.MiniJson.parse("1e-5");
        if (!(parsedNegExp instanceof Double) || Math.abs(((Double) parsedNegExp) - 1e-5d) > 1e-12d) {
            throw new AssertionError("MiniJson.parse failed on 1e-5: " + parsedNegExp);
        }
        Object parsedNegExpUpper = ShaftMcpMobileAdapter.MiniJson.parse("-2.5E-10");
        if (!(parsedNegExpUpper instanceof Double) || Math.abs(((Double) parsedNegExpUpper) - (-2.5e-10d)) > 1e-20d) {
            throw new AssertionError("MiniJson.parse failed on -2.5E-10: " + parsedNegExpUpper);
        }

        // VerifierJson.parse BigInteger > Long.MAX_VALUE and < Long.MIN_VALUE
        try {
            Class<?> vj = null;
            for (Class<?> cls : ChaosEnvelopeVerifier.class.getDeclaredClasses()) {
                if ("VerifierJson".equals(cls.getSimpleName())) {
                    vj = cls;
                    break;
                }
            }
            if (vj == null) throw new AssertionError("VerifierJson class not found");
            java.lang.reflect.Method parseM = vj.getDeclaredMethod("parse", String.class);
            parseM.setAccessible(true);
            Object vOver = parseM.invoke(null, overLong);
            Object vUnder = parseM.invoke(null, underLong);
            if (!(vOver instanceof BigInteger) || !vOver.equals(new BigInteger(overLong))) {
                throw new AssertionError("VerifierJson.parse did not return BigInteger for > Long.MAX_VALUE: " + vOver);
            }
            if (!(vUnder instanceof BigInteger) || !vUnder.equals(new BigInteger(underLong))) {
                throw new AssertionError("VerifierJson.parse did not return BigInteger for < Long.MIN_VALUE: " + vUnder);
            }
        } catch (ReflectiveOperationException roe) {
            throw new AssertionError("Failed to reflect VerifierJson.parse", roe);
        }

        // ShizukuBridgeManager: parseStrictGenerationEpoch, isTeardownCmd, bumpTakeover, beginBatchGeneration,
        // isStopCleanupCurrent, enforceEpochOrStopGate
        if (ShizukuBridgeManager.parseStrictGenerationEpoch(2) != 2L
                || ShizukuBridgeManager.parseStrictGenerationEpoch(3L) != 3L
                || ShizukuBridgeManager.parseStrictGenerationEpoch(new BigDecimal("4.0")) != 4L
                || ShizukuBridgeManager.parseStrictGenerationEpoch(BigInteger.valueOf(5L)) != 5L) {
            throw new AssertionError("parseStrictGenerationEpoch failed on valid integer inputs");
        }
        for (Object badEpoch : new Object[]{
                Boolean.TRUE,
                1.5d,
                1.5f,
                "2",
                null,
                new BigDecimal("1.5"),
                BigInteger.valueOf(Long.MAX_VALUE).add(BigInteger.ONE)}) {
            expectSecurityErr("parseStrictGenerationEpoch(" + badEpoch + ")", "GENERATION_EPOCH_INVALID",
                    () -> ShizukuBridgeManager.parseStrictGenerationEpoch(badEpoch));
        }
        if (!ShizukuBridgeManager.isTeardownCmd("stop_bg", "")
                || !ShizukuBridgeManager.isTeardownCmd("release", "")
                || !ShizukuBridgeManager.isTeardownCmd("guide.clear", "")
                || !ShizukuBridgeManager.isTeardownCmd("clear", "guide")
                || ShizukuBridgeManager.isTeardownCmd("clear", "background")
                || ShizukuBridgeManager.isTeardownCmd("guide.annotate", "guide")) {
            throw new AssertionError("isTeardownCmd mismatch");
        }
        ShizukuBridgeManager mgr = new ShizukuBridgeManager();
        if (mgr.beginBatchGeneration(null) != 1L) {
            throw new AssertionError("Expected initial epoch 1");
        }
        long stopE1 = mgr.bumpTakeover();
        if (stopE1 != 2L || !mgr.isStopCleanupCurrent(stopE1) || mgr.isStopCleanupCurrent(stopE1 - 1L)) {
            throw new AssertionError("isStopCleanupCurrent failed after bumpTakeover");
        }
        expectSecurityErr("beginBatchGeneration(null) after stop", "USER_STOPPED_GUIDE",
                () -> mgr.beginBatchGeneration(null));
        expectSecurityErr("beginBatchGeneration(stale)", "GENERATION_EPOCH_STALE",
                () -> mgr.beginBatchGeneration(stopE1 - 1L));
        expectSecurityErr("beginBatchGeneration(future while stopped)", "USER_STOPPED_GUIDE",
                () -> mgr.beginBatchGeneration(stopE1 + 1L));
        if (!mgr.isStopCleanupCurrent(stopE1)) {
            throw new AssertionError("Failed future beginBatchGeneration must not clear stop flag");
        }
        expectSecurityErr("enforceEpochOrStopGate(null epoch)", "GENERATION_EPOCH_INVALID",
                () -> mgr.enforceEpochOrStopGate(new JSONObject().put("generation_epoch", JSONObject.NULL), false));
        expectSecurityErr("enforceEpochOrStopGate(no epoch after stop)", "USER_STOPPED_GUIDE",
                () -> mgr.enforceEpochOrStopGate(new JSONObject(), false));
        expectSecurityErr("enforceEpochOrStopGate(stale epoch)", "GENERATION_EPOCH_STALE",
                () -> mgr.enforceEpochOrStopGate(new JSONObject().put("generation_epoch", stopE1 - 1L), false));
        if (mgr.enforceEpochOrStopGate(new JSONObject(), true) != stopE1) {
            throw new AssertionError("enforceEpochOrStopGate should allow teardown during stop");
        }
        long stopE2 = mgr.bumpTakeover();
        if (mgr.isStopCleanupCurrent(stopE1) || !mgr.isStopCleanupCurrent(stopE2)) {
            throw new AssertionError("isStopCleanupCurrent failed on superseded stop epoch");
        }
        if (mgr.beginBatchGeneration(stopE2) != stopE2 || mgr.isStopCleanupCurrent(stopE2)) {
            throw new AssertionError("beginBatchGeneration(fresh) should clear stop flag");
        }
        if (mgr.enforceEpochOrStopGate(new JSONObject().put("generation_epoch", stopE2), false) != stopE2) {
            throw new AssertionError("enforceEpochOrStopGate should allow fresh epoch");
        }

        // ChaosRelayService.sleepCancellable: normal, cancelled, interrupted (restores flag)
        if (sleepCancellable(mgr, stopE2, 20L)) {
            throw new AssertionError("sleepCancellable should return false when not cancelled");
        }
        mgr.bumpTakeover();
        if (!sleepCancellable(mgr, stopE2, 5000L)) {
            throw new AssertionError("sleepCancellable should abort when batch cancelled");
        }
        long activeEpoch = mgr.beginBatchGeneration(mgr.generationEpoch.get());
        Thread.currentThread().interrupt();
        try {
            expectSecurityErr("sleepCancellable(interrupted)", "USER_STOPPED_GUIDE",
                    () -> sleepCancellable(mgr, activeEpoch, 5000L));
            if (!Thread.currentThread().isInterrupted()) {
                throw new AssertionError("sleepCancellable must restore interrupt flag");
            }
        } finally {
            Thread.interrupted();
        }

        // ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap explicit-null mixing & nested null rejections
        Map<String, Object> mixStepsNullIg = new LinkedHashMap<>();
        mixStepsNullIg.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        mixStepsNullIg.put("item_groups", null);
        expectSecurityErr("steps+item_groups:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(mixStepsNullIg));

        Map<String, Object> mixCmdNullWaves = new LinkedHashMap<>();
        mixCmdNullWaves.put("cmd", "ping");
        mixCmdNullWaves.put("waves", null);
        expectSecurityErr("cmd+waves:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(mixCmdNullWaves));

        Map<String, Object> wScrollNull = new LinkedHashMap<>();
        wScrollNull.put("scroll_steps", null);
        wScrollNull.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        expectSecurityErr("waves[0].scroll_steps:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("waves", Collections.singletonList(wScrollNull))));

        Map<String, Object> wIgNull = new LinkedHashMap<>();
        wIgNull.put("item_groups", null);
        expectSecurityErr("waves[0].item_groups:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("waves", Collections.singletonList(wIgNull))));

        Map<String, Object> wStepsNull = new LinkedHashMap<>();
        wStepsNull.put("steps", null);
        expectSecurityErr("waves[0].steps:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("waves", Collections.singletonList(wStepsNull))));

        Map<String, Object> wMixIgNullSteps = new LinkedHashMap<>();
        wMixIgNullSteps.put("item_groups", null);
        wMixIgNullSteps.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        expectSecurityErr("waves[0].item_groups:null+steps", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("waves", Collections.singletonList(wMixIgNullSteps))));

        Map<String, Object> igRecNavNull = new LinkedHashMap<>();
        igRecNavNull.put("steps", Collections.singletonList(Collections.singletonMap("cmd", "ping")));
        igRecNavNull.put("recovery_nav", null);
        expectSecurityErr("item_groups[0].recovery_nav:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("item_groups", Collections.singletonList(igRecNavNull))));
        expectSecurityErr("waves[0].item_groups[0].recovery_nav:null", "CWE78_CMD_REJECTED",
                () -> ChaosEnvelopeVerifier.validateAllowlistedV3MobileMap(
                        Collections.singletonMap("waves", Collections.singletonList(
                                Collections.singletonMap("item_groups", Collections.singletonList(igRecNavNull))))));

        System.out.println("V32_ISSUE16_HARNESS_OK");
    }
}
"""
            harness_src = (
                harness_template
                .replace("__BG_HELPERS__", "\n\n    ".join(extracted_bg))
                .replace("__SHIZUKU_HELPERS__", "\n\n        ".join(extracted_shizuku))
                .replace("__RELAY_SLEEP_HELPER__", m_sleep_cancellable.group(0))
            )
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                org_json = td_p / "org/json"
                org_json.mkdir(parents=True)
                (org_json / "JSONObject.java").write_text(
                    "package org.json; import java.util.*;"
                    " public class JSONObject {"
                    " public static final Object NULL = new Object();"
                    " private final Map<String, Object> fields = new LinkedHashMap<>();"
                    " public JSONObject() {} public JSONObject(String s) {}"
                    " public JSONObject put(String k, Object v) { fields.put(k, v); return this; }"
                    " public boolean has(String k) { return fields.containsKey(k); }"
                    " public boolean isNull(String k) { Object v = fields.get(k); return v == null || v == NULL; }"
                    " public Object opt(String k) { return fields.get(k); }"
                    " public int optInt(String k, int d) { Object v = fields.get(k); return v instanceof Number ? ((Number) v).intValue() : d; }"
                    " public long getLong(String k) { return fields.get(k) instanceof Number ? ((Number) fields.get(k)).longValue() : 0L; }"
                    " public String getString(String k) { Object v = fields.get(k); return v instanceof String ? (String) v : \"\"; }"
                    " public String optString(String k, String d) { Object v = fields.get(k); return v instanceof String ? (String) v : d; }"
                    " public JSONObject optJSONObject(String k) { Object v = fields.get(k); return v instanceof JSONObject ? (JSONObject) v : null; }"
                    " public JSONArray optJSONArray(String k) { Object v = fields.get(k); return v instanceof JSONArray ? (JSONArray) v : null; }"
                    " public Iterator<String> keys() { return fields.keySet().iterator(); }"
                    " }",
                    encoding="utf-8",
                )
                (org_json / "JSONArray.java").write_text(
                    "package org.json; import java.util.*;"
                    " public class JSONArray {"
                    " private final String raw;"
                    " private final List<Object> items = new ArrayList<>();"
                    " public JSONArray() { this.raw = \"[]\"; }"
                    " public JSONArray(String s) { this.raw = s == null ? \"[]\" : s; }"
                    " public JSONArray put(Object v) { items.add(v); return this; }"
                    " public int length() { return items.size(); }"
                    " public boolean isNull(int i) { Object v = opt(i); return v == null || v == JSONObject.NULL; }"
                    " public JSONObject optJSONObject(int i) { Object v = opt(i); return v instanceof JSONObject ? (JSONObject) v : null; }"
                    " public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }"
                    " @Override public String toString() { return raw; }"
                    " }",
                    encoding="utf-8",
                )
                harness_file = td_p / "V32Issue16Harness.java"
                harness_file.write_text(harness_src, encoding="utf-8")
                classes_dir = td_p / "classes"
                classes_dir.mkdir()
                classes_dir = compile_cached_java(
                    [
                        org_json / "JSONObject.java",
                        org_json / "JSONArray.java",
                        java_dir / "SealedConfig.java",
                        java_dir / "SwipeValidator.java",
                        java_dir / "UiNodeMatcher.java",
                        java_dir / "MobileCommandHints.java",
                        java_dir / "ChaosEnvelopeVerifier.java",
                        java_dir / "ShaftMcpMobileAdapter.java",
                        harness_file,
                    ],
                    extra_args=("-encoding", "UTF-8"),
                )
                self.assertTrue((classes_dir / "org/automatest/chaoscontrol/V32Issue16Harness.class").is_file())
                r = subprocess.run(
                    ["java", "-cp", str(classes_dir), "org.automatest.chaoscontrol.V32Issue16Harness"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}\n{r.stdout}")
                self.assertIn("V32_ISSUE16_HARNESS_OK", r.stdout)


class Cycle1BugfixTests(unittest.TestCase):
    def test_readiness_discovers_user_local_shaft_cli_and_stays_honest(self) -> None:
        import os
        import stat
        import sys
        import tempfile
        import unittest.mock as mock

        desktop_dir = str(REPO_ROOT / "desktop-agent")
        if desktop_dir not in sys.path:
            sys.path.insert(0, desktop_dir)
        import shaft_mcp_bridge as smb

        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            local_bin = fake_home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            cli_bin = local_bin / "shaft-cli"
            cli_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            cli_bin.chmod(cli_bin.stat().st_mode | stat.S_IXUSR)

            # Non-executable shaft-mcp must NOT count as installed
            mcp_bin = local_bin / "shaft-mcp"
            mcp_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mcp_bin.chmod(0o600)

            with (
                mock.patch.dict(os.environ, {"CHAOS_SHAFT_CLI_PATH": "", "PIPX_BIN_DIR": "", "UV_TOOL_BIN_DIR": "", "PATH": "/usr/bin:/bin"}),
                mock.patch.object(Path, "home", return_value=fake_home),
            ):
                disc = smb.discover_shaft_runtime(which_fn=lambda _n: None, home=fake_home)
                self.assertTrue(disc["shaft_cli_installed"])
                self.assertFalse(disc["shaft_mcp_installed"])
                self.assertTrue(disc["browser_engine_ready"])
                self.assertIn("user_local_bin", disc["probe_sources"])

                mgr = smb.BrowserSessionManager()
                self.assertEqual(mgr._resolve_shaft_cli(), str(cli_bin))

                adapter = smb.LinuxAtSpiAdapter(which_fn=lambda _n: None)
                with mock.patch.object(adapter, "_probe_live_runtime_ready", return_value=True):
                    rd = adapter.readiness_probe(smb.WaylandPortalTokenStore(fake_home / "portal.json"))
                self.assertTrue(rd["shaft_cli_installed"])
                self.assertTrue(rd["browser_engine_ready"])
                self.assertTrue(rd["browser_background_ready"])
                self.assertFalse(rd["ui_background_ready"])
                self.assertFalse(rd["background_ready"])
                self.assertNotIn(str(fake_home), json.dumps(rd["probe_sources"]))

    def test_scoped_cli_truncation_metadata_and_flat_steps_skip_and_record(self) -> None:
        import sys
        import tempfile

        desktop_dir = str(REPO_ROOT / "desktop-agent")
        if desktop_dir not in sys.path:
            sys.path.insert(0, desktop_dir)
        import shaft_mcp_bridge as smb

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ok_py = td_p / "ok.py"
            ok_py.write_text("print('ok')\n", encoding="utf-8")
            long_py = td_p / "long.py"
            secret_tok = "ghp_" + ("A" * 30)
            long_py.write_text(
                f"import sys\nsys.stdout.write('x' * 16370 + '{secret_tok}' + 'y' * 500)\nsys.stderr.write('e' * 17000)\n",
                encoding="utf-8",
            )
            fail_py = td_p / "fail.py"
            fail_py.write_text("import sys\nsys.stderr.write('boom')\nsys.exit(2)\n", encoding="utf-8")

            runner = smb.ScopedCliRunner([td])
            short_res = runner.run_scoped({
                "cmd": "cli.exec_scoped",
                "argv": [sys.executable, str(ok_py)],
            })
            self.assertTrue(short_res["ok"])
            self.assertFalse(short_res["stdout_truncated"])
            self.assertFalse(short_res["stderr_truncated"])
            self.assertEqual(short_res["stdout_total_chars"], 3)
            self.assertEqual(short_res["stdout_total_bytes"], 3)

            long_res = runner.run_scoped({
                "cmd": "cli.exec_scoped",
                "argv": [sys.executable, str(long_py)],
            })
            self.assertTrue(long_res["stdout_truncated"])
            self.assertTrue(long_res["stderr_truncated"])
            self.assertEqual(long_res["stderr_total_chars"], 17000)
            self.assertEqual(long_res["stderr_total_bytes"], 17000)
            self.assertNotIn("ghp_", long_res["stdout"])
            self.assertGreater(long_res["stdout_total_chars"], 16384)

            # Flat steps[] honors on_fail=skip_and_record, fails without it, and still raises ChaosSecurityError
            import hashlib
            import time

            vault = cc.generate_owner_vault(td_p / "secrets", owner_identifier="owner@example.com")
            _, desk_spki_der = cc.generate_p256_keypair()
            desk_spki = hashlib.sha256(desk_spki_der).hexdigest()
            owner_hash = vault["owner_hash"]
            e2ee_key = vault["e2ee_master_key"]
            now_ms = int(time.time() * 1000)

            def _run_flat(steps: list[dict[str, Any]], seq: int) -> dict[str, Any]:
                task = {"task_id": f"flat-{seq}", "steps": steps}
                env = cc.seal_task_envelope_v3(
                    task,
                    vault,
                    target_nickname="workstation",
                    target_slot="desktop",
                    target_device_spki_sha256=desk_spki,
                    batch_preauthorized=True,
                    task_id=f"flat-{seq}",
                    seq=seq,
                    ttl_ms=60_000,
                )
                ex = smb.DesktopBatchExecutor(
                    nickname="workstation",
                    device_spki_sha256=desk_spki,
                    allowed_workspace_roots=[td],
                    mock_backend=True,
                )
                return ex.execute_verified_envelope_v3(
                    env,
                    owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                    e2ee_key=e2ee_key,
                    expected_owner_hash=owner_hash,
                    replay_cache=cc.BoundedReplayCache(),
                    now_ms=now_ms,
                )

            skip_rep = _run_flat([
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(fail_py)], "on_fail": "skip_and_record"},
                {"cmd": "ping"},
            ], 1)
            self.assertTrue(skip_rep["ok"])
            self.assertEqual(skip_rep["status"], "COMPLETED_WITH_SKIPS")
            self.assertEqual(skip_rep["steps_executed"], 2)
            self.assertEqual(len(skip_rep["unexpected_findings"]), 1)
            self.assertEqual(skip_rep["unexpected_findings"][0]["action"], "SKIPPED_LEFT_UNTOUCHED")
            self.assertIn("boom", skip_rep["unexpected_findings"][0]["reason"])

            fail_rep = _run_flat([
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(fail_py)]},
                {"cmd": "ping"},
            ], 2)
            self.assertFalse(fail_rep["ok"])
            self.assertEqual(fail_rep["status"], "error")
            self.assertEqual(fail_rep["unexpected_findings"], [])

            with self.assertRaises(cc.ChaosSecurityError):
                _run_flat([
                    {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(ok_py)], "cwd": "/etc", "on_fail": "skip_and_record"},
                ], 3)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_java_display_group0_and_force_move_helpers(self) -> None:
        import re
        import tempfile

        bg_src = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("DISPLAY_GROUP_0_ASLEEP", bg_src)
        self.assertIn("DisplayGroup0AsleepException", bg_src)
        self.assertIn("ACTIVE_ON_MAIN_DISPLAY", bg_src)
        self.assertIn("UIA_QUERY_UNAVAILABLE", bg_src)
        self.assertIn("if (w.getType() != AccessibilityWindowInfo.TYPE_APPLICATION)", bg_src)
        self.assertIn("boolean launchErrored = out.contains(\"Error:\") || out.contains(\"Error type\") || out.contains(\"Exception\");", bg_src)
        self.assertIn("pulseIfManaged(displayId);\n                int maxShort", bg_src)

        m_grp = re.search(r"static String checkDisplayGroup0Awake\(.*?\n    \}", bg_src, re.S)
        m_fm = re.search(r"static boolean shouldAttemptForceMoveRecovery\(.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_grp)
        self.assertIsNotNone(m_fm)
        harness = (
            "public class BgHelperHarness {\n"
            "  private static final int DISPLAY_STATE_ON = 2;\n"
            f"  {m_grp.group(0)}\n"
            f"  {m_fm.group(0)}\n"
            "  static void eq(Object a, Object b, String m) { if (!java.util.Objects.equals(a,b)) throw new AssertionError(m + \": \" + a + \" != \" + b); }\n"
            "  public static void main(String[] args) {\n"
            "    eq(checkDisplayGroup0Awake(0, 1), \"DISPLAY_GROUP_0_ASLEEP\", \"grp0 asleep\");\n"
            "    eq(checkDisplayGroup0Awake(0, 2), null, \"grp0 awake\");\n"
            "    eq(checkDisplayGroup0Awake(3, 1), null, \"grp3 isolated\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, true, false, false, false), true, \"NoDisplay missing window\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, true, false, false, true), false, \"refuse fg on main\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, true, true, false, true), false, \"refuse warning fg on main\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, true, false, true, false), false, \"window present\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, false, true, false, false), true, \"warning without forceMove\");\n"
            "    eq(shouldAttemptForceMoveRecovery(2, false, false, false, false), false, \"no forceMove no warning\");\n"
            "    eq(shouldAttemptForceMoveRecovery(0, true, true, false, false), false, \"main display excluded\");\n"
            "    System.out.println(\"BG_HELPER_HARNESS_OK\");\n"
            "  }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            hf = Path(td) / "BgHelperHarness.java"
            hf.write_text(harness, encoding="utf-8")
            classes_dir = compile_cached_java([hf], extra_args=("-encoding", "UTF-8"))
            self.assertTrue((classes_dir / "BgHelperHarness.class").is_file())
            r = subprocess.run(["java", "-cp", str(classes_dir), "BgHelperHarness"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn("BG_HELPER_HARNESS_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
