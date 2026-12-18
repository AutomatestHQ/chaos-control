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
                  and 3-layer Gemini observation (6-clock clocks_ms, changed_nodes, masked SoM).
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
    def test_01_version_3_2_0_and_code_34_alignment(self) -> None:
        self.assertEqual(APP_VERSION, "3.2.0")
        self.assertEqual(APP_VERSION_CODE, 34)

        manifest = ET.parse(REPO_ROOT / "android-app/src/main/AndroidManifest.xml").getroot()
        self.assertEqual(int(manifest.attrib.get(f"{ANDROID_NS}versionCode", "0")), 34)
        self.assertEqual(manifest.attrib.get(f"{ANDROID_NS}versionName", ""), "3.2.0")

        perms = {p.attrib.get(f"{ANDROID_NS}name", "") for p in manifest.findall("uses-permission")}
        self.assertIn("android.permission.SYSTEM_ALERT_WINDOW", perms)

        build_sh = (REPO_ROOT / "android-app/build-apk.sh").read_text(encoding="utf-8")
        self.assertIn("chaos-control-v3.2.0.apk", build_sh)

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
                exe = bridge_mod.DesktopBatchExecutor(
                    nickname="rog",
                    device_spki_sha256="a" * 64,
                    allowed_workspace_roots=[td],
                    platform_name=plat,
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

            adapter = bridge_mod.select_os_ui_adapter("linux")
            readiness = adapter.readiness_probe(store)
            self.assertTrue(readiness["background_ready"])
            self.assertTrue(readiness["guide_ready"])
            self.assertFalse(readiness["requires_elevation"])
            self.assertNotIn(secret_tok, json.dumps(readiness))

    def test_05_cli_devices_json_exposes_secret_free_readiness_v3_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            secrets_dir = Path(td) / "secrets"
            vault = cc.generate_owner_vault(secrets_dir)
            reg = DeviceRegistry(vault)
            dev_spki_b64 = vault["owner_pub_spki_b64"]
            reg.enroll_device(
                slot="desktop",
                nickname="rog",
                platform="linux",
                device_spki_b64=dev_spki_b64,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sealer_cli.main(["devices", "--secrets-dir", str(secrets_dir), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["version"], "3.2")
            self.assertEqual(payload["active_count"], 1)
            self.assertIn("readiness", payload["devices"][0])
            self.assertTrue(payload["devices"][0]["readiness"]["background_ready"])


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

    def test_07_three_layer_gemini_observation_6_clocks_diff_and_masked_som(self) -> None:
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

            cmd_compile = [
                "javac",
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-d",
                str(classes_dir),
                str(org_json / "JSONObject.java"),
                str(org_json / "JSONArray.java"),
                str(java_dir / "SealedConfig.java"),
                str(java_dir / "ChaosEnvelopeVerifier.java"),
                str(java_dir / "ShaftMcpMobileAdapter.java"),
                str(harness_file),
            ]
            c = subprocess.run(cmd_compile, capture_output=True, text=True)
            self.assertEqual(c.returncode, 0, f"javac failed:\n{c.stderr}")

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
            {"waves": [{"steps": [{"cmd": "ping"}], "item_groups": [{"steps": [{"cmd": "ping"}]}]}]},
            {"waves": [{}]},
        ]
        for bad in bad_tasks:
            with self.assertRaises(cc.ChaosSecurityError):
                cc.validate_task_commands_v3(bad, "desktop")

        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps({"waves": [{"steps": [{"cmd": "ping"}]}]})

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
                target_nickname="rog",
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
                    expected_target_nickname="rog",
                    expected_target_slot="desktop",
                    expected_device_spki_sha256=dev_spki,
                    now_ms=now_ms,
                )

            runner = campaign_runner.CampaignRunner()
            lease = runner.seal_lease(
                valid_waves_task,
                campaign_id="camp-waves-ok",
                target_nickname="rog",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                owner_kid=vault["kid"],
                now_ms=now_ms,
            )
            leased_env = cc.seal_task_envelope_v3(
                valid_waves_task,
                vault,
                target_nickname="rog",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                campaign_lease=lease,
                strict_cmd_check=True,
                now_ms=now_ms,
            )
            exe = bridge_mod.DesktopBatchExecutor(
                nickname="rog",
                device_spki_sha256=dev_spki,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            # Verify desktop waves[] actually executes and honors epoch_guard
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

            # Malformed numeric campaign_lease raises ChaosSecurityError(ENVELOPE_MALFORMED)
            bad_lease_env = dict(leased_env)
            bad_lease_env["campaign_lease"] = {**lease.to_wire_dict(), "issued_at_ms": "not-a-number"}
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_envelope_v3_signature_only(
                    bad_lease_env,
                    vault["owner_pub_spki_b64"],
                    vault["owner_hash"],
                    now_ms=now_ms,
                )
            self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

            # Desktop epoch_guard rejects stale generation_epoch after bump_takeover()
            exe.epoch_guard.bump_takeover()
            with self.assertRaises(cc.ChaosSecurityError) as ectx:
                exe.execute_rpc_checked({"cmd": "ping", "generation_epoch": 1}, phase="INVESTIGATE")
            self.assertEqual(ectx.exception.code, "GENERATION_EPOCH_STALE")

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
        bg_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn('"foreground".equals(surface)', bg_java)
        self.assertIn("fg.toLowerCase(Locale.ROOT)", bg_java)
        relay_java = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn('"ui.observe_state".equals(cmd)', relay_java)
        self.assertIn("mgr.beginBatchLease();", relay_java)

        import chaos_control_relay as relay_mod
        self.assertIn("ui.observe_state", relay_mod._FALLBACK_READONLY_OPS)
        with self.assertRaises(relay_mod.Phase0MutationForbiddenError):
            relay_mod._validate_phase0_relay_payload({"phase": "INVESTIGATE", "waves": [{"steps": [{"cmd": "ping"}]}]})
        drv_res = asyncio.run(relay_mod._execute_drive_task_payload(
            relay_mod.RelayState("a" * 64),
            "t-wave",
            {"waves": [{"steps": [{"cmd": "ping"}]}]},
        ))
        self.assertEqual(drv_res["status"], "error")
        self.assertEqual(drv_res["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

    def test_10_relay_readiness_sanitization_blocks_extended_secrets_and_bounds_depth(self) -> None:
        import chaos_control_relay as relay_mod

        async def _run() -> dict[str, object]:
            st = relay_mod.RelayState("b" * 64)
            srv = await asyncio.start_server(lambda r, w: relay_mod.handle_client(st, r, w), "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                body = json.dumps({
                    "slot": "desktop",
                    "nickname": "rog",
                    "platform": "linux",
                    "readiness": {
                        "background_ready": True,
                        "api_key": "SHOULD_DROP",
                        "access_token": "SHOULD_DROP",
                        "refresh_token": "SHOULD_DROP",
                        "authorization": "Bearer SHOULD_DROP",
                        "hmac_sig": "SHOULD_DROP",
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
        self.assertNotIn("too_deep", dumped)
        self.assertEqual(len(sanitized["long_val"]), 256)


if __name__ == "__main__":
    unittest.main()
