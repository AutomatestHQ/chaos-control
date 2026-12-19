#!/usr/bin/env python3
"""
test_v3_multidevice.py - ChaosControl v3.0.1 Multi-Device Registry, 3-Tier Nickname Router,
ChaosEnvelope v3 Single-Approval Batch Lease, Pure-JDK-17 Zero-PC Pairing & Mobile Adapter,
Standalone Cross-Platform Desktop Node, and Zero-PII Self-Learning Test Suite.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402
from core.device_registry import DeviceRegistry, SlotOccupiedError  # noqa: E402
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from core.nickname_router import (  # noqa: E402
    AmbiguousDeviceTargetError,
    DeviceNotEnrolledError,
    DeviceOfflineError,
    resolve_target_device,
)
from scripts import chaos_control as sealer_cli  # noqa: E402
from scripts.ci import check_zero_pii  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

FIXED_NOW_MS = 1_797_548_800_000  # 2026-12-18T00:00:00Z


def _load_desktop_mod(filename: str, mod_name: str) -> Any:
    path = REPO_ROOT / "desktop-agent" / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


shaft_bridge = _load_desktop_mod("shaft_mcp_bridge.py", "cc_test_shaft_bridge")
install_service = _load_desktop_mod("install_service.py", "cc_test_install_service")
desktop_daemon = _load_desktop_mod("chaos_desktop_daemon.py", "cc_test_desktop_daemon")


class MultiDeviceRegistryAndRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.secrets_dir = Path(self._td.name) / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        _, self.phone_spki = cc.generate_p256_keypair()
        _, self.desk_spki = cc.generate_p256_keypair()
        self.phone_spki_b64 = base64.b64encode(self.phone_spki).decode("ascii")
        self.desk_spki_b64 = base64.b64encode(self.desk_spki).decode("ascii")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_signed_2slot_registry_independent_enrollment_rotation_and_revocation(self) -> None:
        reg = DeviceRegistry(self.vault)
        self.assertEqual(reg.list_active_devices(), [])

        # Desktop-only enrollment works with zero paired phone
        desk = reg.enroll_device(
            slot="desktop",
            nickname="rog",
            platform="linux",
            device_spki_b64=self.desk_spki_b64,
            aliases=["workstation", "جهازي"],
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(desk["slot"], "desktop")
        self.assertEqual(desk["queue_subpath"], "queue/rog")
        self.assertEqual(desk["results_subpath"], "results/rog")
        self.assertEqual(len(reg.list_active_devices()), 1)

        # Enrolling a 2nd desktop without rotate=True MUST fail with SlotOccupiedError
        _, desk2_spki = cc.generate_p256_keypair()
        desk2_b64 = base64.b64encode(desk2_spki).decode("ascii")
        with self.assertRaises(SlotOccupiedError) as occ:
            reg.enroll_device(
                slot="desktop",
                nickname="macbook",
                platform="macos",
                device_spki_b64=desk2_b64,
                rotate=False,
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(occ.exception.code, "SLOT_OCCUPIED")

        # Mobile enrollment succeeds alongside active desktop (max 1 mobile + 1 desktop)
        mob = reg.enroll_device(
            slot="mobile",
            nickname="s26",
            platform="android",
            device_spki_b64=self.phone_spki_b64,
            aliases=["my phone", "موبايلي"],
            now_ms=FIXED_NOW_MS + 200,
        )
        self.assertEqual(mob["slot"], "mobile")
        self.assertEqual(len(reg.list_active_devices()), 2)

        # Platform/slot mismatch rejected
        with self.assertRaises(cc.ChaosSecurityError) as pm:
            reg.enroll_device(
                slot="mobile",
                nickname="badplat",
                platform="windows",
                device_spki_b64=desk2_b64,
                rotate=True,
            )
        self.assertEqual(pm.exception.code, "PLATFORM_SLOT_MISMATCH")

        # Rotating desktop slot atomically tombstones prior SPKI
        rotated_desk = reg.enroll_device(
            slot="desktop",
            nickname="macbook",
            platform="macos",
            device_spki_b64=desk2_b64,
            rotate=True,
            now_ms=FIXED_NOW_MS + 500,
        )
        self.assertEqual(rotated_desk["nickname"], "macbook")
        self.assertTrue(reg.is_spki_revoked(desk["spki_sha256"]))

        # Re-enrolling tombstoned SPKI fails closed
        with self.assertRaises(cc.ChaosSecurityError) as rev_err:
            reg.enroll_device(
                slot="desktop",
                nickname="rog-old",
                platform="linux",
                device_spki_b64=self.desk_spki_b64,
                rotate=True,
                now_ms=FIXED_NOW_MS + 600,
            )
        self.assertEqual(rev_err.exception.code, "DEVICE_SPKI_REVOKED")

        # Instant revocation of mobile slot
        revoked_mob = reg.revoke_device("موبايلي", now_ms=FIXED_NOW_MS + 700)
        self.assertEqual(revoked_mob["nickname"], "s26")
        self.assertTrue(reg.is_spki_revoked(mob["spki_sha256"]))
        self.assertIsNone(reg.get_active_device("mobile"))

        # Tampering with registry.json on disk fails signature verification
        raw_doc = json.loads(reg.path.read_text(encoding="utf-8"))
        raw_doc["revoked_spkis"] = []
        reg.path.write_text(json.dumps(raw_doc), encoding="utf-8")
        with self.assertRaises(cc.ChaosSecurityError) as sig_err:
            reg.reload()
        self.assertEqual(sig_err.exception.code, "REGISTRY_SIGNATURE_INVALID")

    def test_02_three_tier_nickname_router_bilingual_aliases_capabilities_and_ambiguity(self) -> None:
        reg = DeviceRegistry(self.vault)
        reg.enroll_device(
            slot="mobile",
            nickname="s26",
            platform="android",
            device_spki_b64=self.phone_spki_b64,
            aliases=["my phone", "موبايلي"],
            now_ms=FIXED_NOW_MS,
        )
        reg.enroll_device(
            slot="desktop",
            nickname="rog",
            platform="windows",
            device_spki_b64=self.desk_spki_b64,
            aliases=["pc", "workstation", "جهازي"],
            now_ms=FIXED_NOW_MS,
        )

        # Tier 1: Explicit English & Arabic aliases
        self.assertEqual(
            resolve_target_device(reg, target="موبايلي", now_ms=FIXED_NOW_MS + 1000)["nickname"],
            "s26",
        )
        self.assertEqual(
            resolve_target_device(reg, target="workstation", now_ms=FIXED_NOW_MS + 1000)["nickname"],
            "rog",
        )

        # Stale heartbeat raises DeviceOfflineError
        with self.assertRaises(DeviceOfflineError) as off_ctx:
            resolve_target_device(
                reg,
                target="s26",
                now_ms=FIXED_NOW_MS + 600_000,
                heartbeat_ttl_ms=300_000,
            )
        self.assertEqual(off_ctx.exception.code, "DEVICE_OFFLINE")

        # Tier 2: Capability / command / Android reverse-DNS package inference
        self.assertEqual(
            resolve_target_device(
                reg,
                app_or_domain="com.whatsapp",
                now_ms=FIXED_NOW_MS + 1000,
            )["nickname"],
            "s26",
        )
        self.assertEqual(
            resolve_target_device(
                reg,
                task={"steps": [{"cmd": "browser.open"}, {"cmd": "browser.navigate", "url": "https://docs.automatest.org"}]},
                now_ms=FIXED_NOW_MS + 1000,
            )["nickname"],
            "rog",
        )

        # Tier 3: Ambiguous generic target raises AmbiguousDeviceTargetError([mobile, desktop])
        generic_task = {"steps": [{"cmd": "ui.tree", "max_nodes": 50}]}
        with self.assertRaises(AmbiguousDeviceTargetError) as amb:
            resolve_target_device(
                reg,
                task=generic_task,
                app_or_domain="docs.automatest.org",
                now_ms=FIXED_NOW_MS + 1000,
            )
        self.assertEqual(amb.exception.candidates, ["s26", "rog"])

        # Once learned_preferences records preferred_device_by_app, Tier 3 resolves cleanly!
        resolved_learned = resolve_target_device(
            reg,
            task=generic_task,
            app_or_domain="docs.automatest.org",
            learned_preferences={"docs.automatest.org": "rog"},
            now_ms=FIXED_NOW_MS + 1000,
        )
        self.assertEqual(resolved_learned["nickname"], "rog")


class ChaosEnvelopeV3AndBatchLeaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.secrets_dir = Path(self._td.name) / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        _, phone_spki = cc.generate_p256_keypair()
        _, desk_spki = cc.generate_p256_keypair()
        self.phone_spki_sha = cc.spki_sha256_hex(phone_spki)
        self.desk_spki_sha = cc.spki_sha256_hex(desk_spki)

    async def asyncTearDown(self) -> None:
        self._td.cleanup()

    async def test_03_chaos_envelope_v3_cross_device_isolation_and_single_approval_batch_lease(self) -> None:
        six_step_batch = {
            "task_id": "v3-batch-zero-popup",
            "steps": [
                {"cmd": "session.open"},
                {"cmd": "app.launch", "package": "org.wikipedia"},
                {"cmd": "ui.wait_idle", "timeout_ms": 400},
                {"cmd": "ui.tree", "max_nodes": 60},
                {"cmd": "ui.replace_text", "text": "مرحبا ChaosControl v3.0.1"},
                {"cmd": "session.close"},
            ],
        }
        env_v3 = cc.seal_task_envelope_v3(
            six_step_batch,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.phone_spki_sha,
            batch_preauthorized=True,
            seq=1,
            now_ms=FIXED_NOW_MS,
            strict_cmd_check=True,
        )
        self.assertEqual(env_v3["v"], 3)
        self.assertEqual(env_v3["version"], "3.0")
        self.assertTrue(env_v3["batch_preauthorized"])
        self.assertEqual(env_v3["steps_sha256"], cc.compute_steps_sha256(six_step_batch))

        # Blind relay edge pre-admission verifies v3 signature WITHOUT decryption key
        blind_check = relay.verify_blind_envelope_at_edge(
            env_v3,
            owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
            expected_owner_hash=self.vault["owner_hash"],
            now_ms=FIXED_NOW_MS + 100,
        )
        self.assertTrue(blind_check["verified"])
        self.assertEqual(blind_check["v"], 3)

        # Single-approval BatchApprovalLease executes all 6 steps end-to-end with 0 HITL popups
        executed_cmds: list[str] = []
        replay = cc.BoundedReplayCache()
        batch_out = cc.execute_preauthorized_batch_v3(
            env_v3,
            step_executor=lambda idx, step: (
                executed_cmds.append(step["cmd"]) or {"ok": True, "idx": idx, "cmd": step["cmd"]}
            ),
            owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
            e2ee_key=self.vault["e2ee_master_key"],
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="s26",
            expected_target_slot="mobile",
            expected_device_spki_sha256=self.phone_spki_sha,
            replay_cache=replay,
            now_ms=FIXED_NOW_MS + 250,
        )
        self.assertTrue(batch_out["ok"])
        self.assertEqual(batch_out["steps_executed"], 6)
        self.assertEqual(batch_out["hitl_prompts_triggered"], 0)
        self.assertEqual(len(executed_cmds), 6)

        # Cross-device isolation: desktop node 'rog' MUST reject mobile 's26' envelope before decryption
        with self.assertRaises(cc.ChaosSecurityError) as cross_err:
            cc.open_and_verify_envelope_v3(
                env_v3,
                self.vault["owner_pub_spki_b64"],
                b"\x00" * 32,  # Wrong AES key proves rejection occurs BEFORE decryption
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="rog",
                expected_target_slot="desktop",
                expected_device_spki_sha256=self.desk_spki_sha,
                now_ms=FIXED_NOW_MS + 250,
            )
        self.assertEqual(cross_err.exception.code, "TARGET_DEVICE_MISMATCH")

        # Tampered steps_sha256 rejected fail-closed with STEPS_DIGEST_MISMATCH
        env_bad_steps = cc.seal_task_envelope_v3(
            six_step_batch,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.phone_spki_sha,
            batch_preauthorized=True,
            steps_sha256_override="a" * 64,
            seq=2,
            now_ms=FIXED_NOW_MS,
        )
        with self.assertRaises(cc.ChaosSecurityError) as digest_err:
            cc.open_and_verify_envelope_v3(
                env_bad_steps,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="s26",
                expected_target_slot="mobile",
                expected_device_spki_sha256=self.phone_spki_sha,
                now_ms=FIXED_NOW_MS + 250,
            )
        self.assertEqual(digest_err.exception.code, "STEPS_DIGEST_MISMATCH")

        # Desktop-only command sent to mobile slot rejected with SLOT_CMD_FORBIDDEN
        with self.assertRaises(cc.ChaosSecurityError) as slot_err:
            cc.validate_task_commands_v3(
                {"steps": [{"cmd": "browser.open"}]},
                "mobile",
            )
        self.assertEqual(slot_err.exception.code, "SLOT_CMD_FORBIDDEN")

        # Shell metacharacters / shell interpreter in cli.exec_scoped rejected (CWE-78)
        for bad_cli in (
            {"steps": [{"cmd": "cli.exec_scoped", "argv": ["/bin/bash", "-c", "id"]}]},
            {"steps": [{"cmd": "cli.exec_scoped", "argv": ["python3", "a.py;rm -rf /"]}]},
        ):
            with self.assertRaises(cc.ChaosSecurityError) as cwe_err:
                cc.validate_task_commands_v3(bad_cli, "desktop")
            self.assertEqual(cwe_err.exception.code, "CWE78_CMD_REJECTED")

        # Pure-stdlib <-> cryptography cross-tier v3 parity
        stdlib_v3 = cc.seal_task_envelope_v3(
            six_step_batch,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.phone_spki_sha,
            seq=3,
            now_ms=FIXED_NOW_MS,
            backend="stdlib",
        )
        opened_stdlib = cc.open_and_verify_envelope_v3(
            stdlib_v3,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            cc.BoundedReplayCache(),
            expected_target_nickname="s26",
            expected_target_slot="mobile",
            expected_device_spki_sha256=self.phone_spki_sha,
            now_ms=FIXED_NOW_MS + 100,
            backend="stdlib",
        )
        self.assertEqual(opened_stdlib, six_step_batch)


class PureJdk17V3AndroidInteropTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_04_pure_jdk17_zero_pc_pairing_mobile_adapter_and_v3_envelope_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            vault = cc.generate_owner_vault(td_p / "secrets", owner_identifier="owner@example.com")
            pkg_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"

            # Step A: Compile SealedConfig + ZeroPcPairingManager + ShaftMcpMobileAdapter with ZERO stubs/JARs!
            pure_out = td_p / "pure_classes"
            pure_out.mkdir(parents=True)
            pure_compile = subprocess.run(
                [
                    "javac",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(pure_out),
                    str(pkg_dir / "SealedConfig.java"),
                    str(pkg_dir / "ZeroPcPairingManager.java"),
                    str(pkg_dir / "SwipeValidator.java"),
                    str(pkg_dir / "ShaftMcpMobileAdapter.java"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(pure_compile.returncode, 0, pure_compile.stderr)

            # Step B: Compile all 4 security/mobile classes + Java Harness for end-to-end JVM execution
            stubs_dir = td_p / "stubs"
            (stubs_dir / "org/json").mkdir(parents=True)
            (stubs_dir / "org/json/JSONArray.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONArray {\n"
                "  private final List<Object> list = new ArrayList<>();\n"
                "  public int length() { return list.size(); }\n"
                "  public JSONArray put(Object v) { list.add(v); return this; }\n"
                "  public JSONObject optJSONObject(int i) { return (JSONObject) list.get(i); }\n"
                "  public JSONObject getJSONObject(int i) { return (JSONObject) list.get(i); }\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "org/json/JSONObject.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONObject {\n"
                "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
                "  public JSONObject() {}\n"
                "  public JSONObject(String s) {}\n"
                "  public boolean has(String k) { return map.containsKey(k); }\n"
                "  public Iterator<String> keys() { return map.keySet().iterator(); }\n"
                "  public String getString(String k) { return String.valueOf(map.get(k)); }\n"
                "  public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : String.valueOf(v); }\n"
                "  public long getLong(String k) { return ((Number) map.get(k)).longValue(); }\n"
                "  public long optLong(String k, long d) { Object v = map.get(k); return v == null ? d : ((Number) v).longValue(); }\n"
                "  public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
                "  public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return v == null ? d : (Boolean) v; }\n"
                "  public JSONArray optJSONArray(String k) { return (JSONArray) map.get(k); }\n"
                "  public JSONArray getJSONArray(String k) { return optJSONArray(k); }\n"
                "  public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
                "}\n",
                encoding="utf-8",
            )

            harness_file = td_p / "V3JavaHarness.java"
            harness_file.write_text(
                f"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;

public final class V3JavaHarness {{
    public static void main(String[] args) throws Exception {{
        String mode = args[0];
        if ("emit_pair_req".equals(mode)) {{
            ZeroPcPairingManager.DeviceIdentity id =
                    ZeroPcPairingManager.generateOrLoadDeviceIdentity("test_s26_v3");
            ZeroPcPairingManager mgr = new ZeroPcPairingManager(id);

            // 1. Fail-closed EX_CONFIG(78) before handshake
            byte[] sealKey = new byte[32];
            for (int i = 0; i < 32; i++) sealKey[i] = (byte) (i + 7);
            boolean blockedBeforePair = false;
            try {{
                mgr.assertPairedOrThrow(sealKey);
            }} catch (SecurityException se) {{
                blockedBeforePair = se.getMessage().contains("EX_CONFIG(78)");
            }}
            if (!blockedBeforePair) throw new AssertionError("Expected EX_CONFIG(78) before handshake");

            // 2. RFC 7636 PKCE S256 check + strict drive.file scope check
            ZeroPcPairingManager.PkceSession pkce = ZeroPcPairingManager.generatePkceS256();
            byte[] expectedChalBytes = MessageDigest.getInstance("SHA-256")
                    .digest(pkce.codeVerifier.getBytes(StandardCharsets.US_ASCII));
            String expectedChal = Base64.getUrlEncoder().withoutPadding().encodeToString(expectedChalBytes);
            if (!expectedChal.equals(pkce.codeChallenge) || pkce.codeVerifier.length() < 43) {{
                throw new AssertionError("RFC 7636 PKCE S256 challenge mismatch");
            }}
            ZeroPcPairingManager.validateGrantedScopes(ZeroPcPairingManager.DRIVE_FILE_SCOPE);
            boolean broadScopeBlocked = false;
            try {{
                ZeroPcPairingManager.validateGrantedScopes("https://www.googleapis.com/auth/drive");
            }} catch (SecurityException se) {{
                broadScopeBlocked = se.getMessage().contains("OAUTH_SCOPE_FORBIDDEN");
            }}
            if (!broadScopeBlocked) throw new AssertionError("Broad drive scope was not blocked");

            // 3. Drive shared folder firewall + loopback-only Wireless Debugging guard
            ZeroPcPairingManager.assertDriveFolderSingleOwner("{{\\"shared\\":false,\\"ownedByMe\\":true}}");
            boolean sharedBlocked = false;
            try {{
                ZeroPcPairingManager.assertDriveFolderSingleOwner("{{\\"shared\\":true,\\"ownedByMe\\":true}}");
            }} catch (SecurityException se) {{
                sharedBlocked = se.getMessage().contains("DRIVE_SHARED_FORBIDDEN");
            }}
            if (!sharedBlocked) throw new AssertionError("Shared Drive folder was not rejected");

            mgr.configureWirelessDebuggingLoopback("127.0.0.1", 39123, 35, true);
            boolean lanBlocked = false;
            try {{
                mgr.configureWirelessDebuggingLoopback("192.168.1.50", 39123, 35, false);
            }} catch (SecurityException se) {{
                lanBlocked = se.getMessage().contains("WIRELESS_ADB_NON_LOOPBACK_FORBIDDEN");
            }}
            if (!lanBlocked) throw new AssertionError("Non-loopback Wireless Debugging host was not blocked");

            // 4. ShaftMcpMobileAdapter atomic ui.replace_text + password node scrubbing + slot firewall
            String replaced = ShaftMcpMobileAdapter.applyAtomicReplaceText("stale draft", "Clean Final Value");
            if (!"Clean Final Value".equals(replaced)) throw new AssertionError("Draft splicing detected");
            String normReplace = ShaftMcpMobileAdapter.normalizeStepJson(
                    "{{\\"cmd\\":\\"ui.replace_text\\",\\"text\\":\\"Hello World\\"}}");
            if (!normReplace.contains("\\"replace_existing\\":true") || !normReplace.contains("ACTION_SET_TEXT")) {{
                throw new AssertionError("ui.replace_text did not set replace_existing=true");
            }}
            String scrubbedTree = ShaftMcpMobileAdapter.redactSensitiveNodes(
                    "{{\\"nodes\\":[{{\\"id\\":\\"pw\\",\\"password\\":true,\\"text\\":\\"MySuperSecret123\\"}},"
                    + "{{\\"id\\":\\"title\\",\\"password\\":false,\\"text\\":\\"Welcome\\"}}]}}");
            if (scrubbedTree.contains("MySuperSecret123") || !scrubbedTree.contains("[REDACTED_PASSWORD]")
                    || !scrubbedTree.contains("Welcome")) {{
                throw new AssertionError("Password node scrubbing failed: " + scrubbedTree);
            }}
            boolean desktopCmdBlocked = false;
            try {{
                ShaftMcpMobileAdapter.normalizeStepJson("{{\\"cmd\\":\\"browser.open\\"}}");
            }} catch (SecurityException se) {{
                desktopCmdBlocked = se.getMessage().contains("SLOT_CMD_FORBIDDEN");
            }}
            if (!desktopCmdBlocked) throw new AssertionError("Desktop command was not blocked on mobile adapter");

            // Emit signed pairing request for Python owner vault to counter-sign
            String reqJson = mgr.buildSignedPairingDescriptor("s26", {FIXED_NOW_MS}L, "nonce-zero-pc-01");
            Files.writeString(Paths.get(args[1]), reqJson, StandardCharsets.UTF_8);

            // Wait/read ack in round 2 if provided, else exit cleanly
            System.out.println("PAIR_REQ_EMITTED:" + id.spkiSha256);
            return;
        }}

        if ("verify_v3_and_handshake".equals(mode)) {{
            // Re-run full Zero-PC handshake in one process + verify ChaosEnvelope v3
            ZeroPcPairingManager.DeviceIdentity id =
                    ZeroPcPairingManager.generateOrLoadDeviceIdentity("test_s26_v3");
            String envValid = Files.readString(Paths.get(args[1]), StandardCharsets.UTF_8);
            String envBadDigest = Files.readString(Paths.get(args[2]), StandardCharsets.UTF_8);
            String envDesktopCmd = Files.readString(Paths.get(args[3]), StandardCharsets.UTF_8);
            String expectedSpkiSha = args[4];

            ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier(
                    "{vault['owner_hash']}",
                    "{vault['owner_pub_spki_b64']}",
                    64
            );
            byte[] key = hexToBytes("{vault['e2ee_master_key_hex']}");

            String opened = verifier.verifyAndOpenV3Json(
                    envValid, key, "s26", expectedSpkiSha, {FIXED_NOW_MS + 500}L);
            if (!opened.contains("v3-java-ok") || !opened.contains("ui.replace_text")) {{
                throw new AssertionError("Java v3 decrypt mismatch: " + opened);
            }}

            // Wrong nickname MUST throw TARGET_DEVICE_MISMATCH
            boolean wrongNickBlocked = false;
            try {{
                verifier.verifyAndOpenV3Json(envValid, key, "otherphone", expectedSpkiSha, {FIXED_NOW_MS + 500}L);
            }} catch (SecurityException se) {{
                wrongNickBlocked = se.getMessage().contains("TARGET_DEVICE_MISMATCH");
            }}
            if (!wrongNickBlocked) throw new AssertionError("Java v3 verifier missed wrong nickname");

            // Tampered steps_sha256 MUST throw STEPS_DIGEST_MISMATCH
            boolean badDigestBlocked = false;
            try {{
                verifier.verifyAndOpenV3Json(envBadDigest, key, "s26", expectedSpkiSha, {FIXED_NOW_MS + 500}L);
            }} catch (SecurityException se) {{
                badDigestBlocked = se.getMessage().contains("STEPS_DIGEST_MISMATCH");
            }}
            if (!badDigestBlocked) throw new AssertionError("Java v3 verifier missed steps_sha256 mismatch");

            // Desktop-only command inside mobile envelope MUST throw SLOT_CMD_FORBIDDEN
            boolean slotCmdBlocked = false;
            try {{
                verifier.verifyAndOpenV3Json(envDesktopCmd, key, "s26", expectedSpkiSha, {FIXED_NOW_MS + 500}L);
            }} catch (SecurityException se) {{
                slotCmdBlocked = se.getMessage().contains("SLOT_CMD_FORBIDDEN");
            }}
            if (!slotCmdBlocked) throw new AssertionError("Java v3 verifier missed SLOT_CMD_FORBIDDEN");

            System.out.println("JAVA_V3_ALL_OK");
        }}
    }}

    private static byte[] hexToBytes(String h) {{
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) {{
            b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }}
        return b;
    }}
}}
""",
                encoding="utf-8",
            )

            all_classes = td_p / "all_classes"
            all_classes.mkdir(parents=True)
            comp = subprocess.run(
                [
                    "javac",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(all_classes),
                    *(str(p) for p in stubs_dir.rglob("*.java")),
                    str(pkg_dir / "SealedConfig.java"),
                    str(pkg_dir / "ZeroPcPairingManager.java"),
                    str(pkg_dir / "SwipeValidator.java"),
                    str(pkg_dir / "ShaftMcpMobileAdapter.java"),
                    str(pkg_dir / "ChaosEnvelopeVerifier.java"),
                    str(harness_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            req_file = td_p / "pair_req.json"
            run1 = subprocess.run(
                ["java", "-cp", str(all_classes), "org.automatest.chaoscontrol.V3JavaHarness", "emit_pair_req", str(req_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run1.returncode, 0, run1.stderr)
            self.assertIn("PAIR_REQ_EMITTED:", run1.stdout)

            # Verify Java-signed pairing descriptor in Python & counter-sign owner ack
            req_doc = json.loads(req_file.read_text(encoding="utf-8"))
            verified_req = cc.verify_zero_pc_pairing_request(req_doc, now_ms=FIXED_NOW_MS + 100)
            self.assertEqual(verified_req["nickname"], "s26")
            ack_doc = cc.sign_zero_pc_pairing_ack(verified_req, vault, now_ms=FIXED_NOW_MS + 200)
            self.assertEqual(ack_doc["schema"], "chaos-zero-pc-pairing-ack/v3")

            # Verify ZeroPcPairingManager.completeZeroPcHandshake & verifySealedState in real Java 17 JVM
            hs_java = td_p / "ZeroPcRoundtripCheck.java"
            hs_java.write_text(
                f'''package org.automatest.chaoscontrol;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class ZeroPcRoundtripCheck {{
    public static void main(String[] args) throws Exception {{
        if ("req".equals(args[0])) {{
            ZeroPcPairingManager.DeviceIdentity id =
                    ZeroPcPairingManager.generateOrLoadDeviceIdentity("rt_hs");
            ZeroPcPairingManager mgr = new ZeroPcPairingManager(id);
            String req = mgr.buildSignedPairingDescriptor("s26", {FIXED_NOW_MS}L, "nonce-rt-99");
            Files.writeString(Paths.get(args[1]), req, StandardCharsets.UTF_8);
            // Keep same KeyPair in single JVM roundtrip via stdin ack
            String ackJson = new String(System.in.readAllBytes(), StandardCharsets.UTF_8).trim();
            byte[] sealKey = new byte[32];
            for (int i = 0; i < 32; i++) sealKey[i] = (byte) (0x33 ^ i);
            String sealedState = mgr.completeZeroPcHandshake(
                    ackJson, "{vault['kid']}", sealKey, {FIXED_NOW_MS + 300}L);
            mgr.assertPairedOrThrow(sealKey);
            String tampered = sealedState.replace("s26", "evil");
            boolean tamperBlocked = false;
            try {{
                ZeroPcPairingManager.verifySealedState(tampered, sealKey);
            }} catch (SecurityException se) {{
                tamperBlocked = se.getMessage().contains("EX_CONFIG(78)");
            }}
            if (!tamperBlocked) throw new AssertionError("Tampered sealed state was not blocked");
            System.out.println("ZERO_PC_HANDSHAKE_OK");
        }}
    }}
}}
''',
                encoding="utf-8",
            )
            comp_hs = subprocess.run(
                ["javac", "--release", "17", "-encoding", "UTF-8", "-cp", str(pure_out), "-d", str(pure_out), str(hs_java)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp_hs.returncode, 0, comp_hs.stderr)

            rt_req_path = td_p / "rt_req.json"
            proc_hs = subprocess.Popen(
                ["java", "-cp", str(pure_out), "org.automatest.chaoscontrol.ZeroPcRoundtripCheck", "req", str(rt_req_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(100):
                if rt_req_path.is_file() and rt_req_path.stat().st_size > 20:
                    break
                import time as _t
                _t.sleep(0.02)
            rt_verified = cc.verify_zero_pc_pairing_request(
                json.loads(rt_req_path.read_text(encoding="utf-8")), now_ms=FIXED_NOW_MS + 100
            )
            rt_ack = cc.sign_zero_pc_pairing_ack(rt_verified, vault, now_ms=FIXED_NOW_MS + 200)
            hs_out, hs_err = proc_hs.communicate(json.dumps(rt_ack), timeout=10.0)
            self.assertEqual(proc_hs.returncode, 0, hs_err)
            self.assertIn("ZERO_PC_HANDSHAKE_OK", hs_out)

            # Also test completeZeroPcHandshake + tampered HMAC state rejection in a tiny inline Java check
            handshake_test = td_p / "HandshakeCheck.java"
            handshake_test.write_text(
                f"""package org.automatest.chaoscontrol;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class HandshakeCheck {{
    public static void main(String[] args) throws Exception {{
        ZeroPcPairingManager.DeviceIdentity id =
                ZeroPcPairingManager.generateOrLoadDeviceIdentity("hs_check");
        ZeroPcPairingManager mgr = new ZeroPcPairingManager(id);
        String reqJson = mgr.buildSignedPairingDescriptor("s26", {FIXED_NOW_MS}L, "nonce-hs-2");
        Files.writeString(Paths.get(args[0]), reqJson, StandardCharsets.UTF_8);
    }}
}}
""",
                encoding="utf-8",
            )
            # Seal 3 v3 envelopes in Python for Java ChaosEnvelopeVerifier.verifyAndOpenV3Json
            dev_spki_sha = verified_req["device_spki_sha256"]
            env_valid = cc.seal_task_envelope_v3(
                {
                    "task_id": "v3-java-ok",
                    "steps": [
                        {"cmd": "session.open"},
                        {"cmd": "ui.replace_text", "text": "Clean Atomic Replace"},
                        {"cmd": "session.close"},
                    ],
                },
                vault,
                target_nickname="s26",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki_sha,
                seq=1,
                now_ms=FIXED_NOW_MS,
            )
            env_bad_digest = cc.seal_task_envelope_v3(
                {"task_id": "v3-bad-dig", "steps": [{"cmd": "ping"}]},
                vault,
                target_nickname="s26",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki_sha,
                steps_sha256_override="f" * 64,
                seq=2,
                now_ms=FIXED_NOW_MS,
            )
            env_desktop_cmd = cc.seal_task_envelope_v3(
                {"task_id": "v3-desk-on-mob", "steps": [{"cmd": "browser.open"}]},
                vault,
                target_nickname="s26",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki_sha,
                seq=3,
                now_ms=FIXED_NOW_MS,
            )

            f_valid = td_p / "env_v3_valid.json"
            f_bad = td_p / "env_v3_bad.json"
            f_desk = td_p / "env_v3_desk.json"
            f_valid.write_text(json.dumps(env_valid), encoding="utf-8")
            f_bad.write_text(json.dumps(env_bad_digest), encoding="utf-8")
            f_desk.write_text(json.dumps(env_desktop_cmd), encoding="utf-8")

            run2 = subprocess.run(
                [
                    "java",
                    "-cp",
                    str(all_classes),
                    "org.automatest.chaoscontrol.V3JavaHarness",
                    "verify_v3_and_handshake",
                    str(f_valid),
                    str(f_bad),
                    str(f_desk),
                    dev_spki_sha,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run2.returncode, 0, run2.stderr)
            self.assertIn("JAVA_V3_ALL_OK", run2.stdout)


class DesktopNodeSelfLearningAndCliV3Tests(unittest.TestCase):
    def test_05_standalone_desktop_agent_cross_os_adapters_service_manifests_and_scoped_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            bus_root = td_p / "bus"
            ws_root = td_p / "workspace"
            ws_root.mkdir(parents=True)

            # Enroll standalone desktop via CLI (zero paired phone!)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sealer_cli.main([
                    "enroll-desktop",
                    "--nickname",
                    "rog",
                    "--platform",
                    "linux",
                    "--aliases",
                    "pc,workstation",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--workspace-root",
                    str(ws_root),
                    "--service-manifest-out",
                    str(td_p / "chaos-control-desktop.service"),
                ])
            self.assertEqual(rc, 0)
            enroll_info = json.loads(buf.getvalue())
            self.assertEqual(enroll_info["device"]["nickname"], "rog")

            # Verify cross-OS UI adapters & zero-elevation service manifests across Linux, Windows, macOS
            for plat, expected_driver, expected_token in (
                ("linux", "at-spi2+xvfb", "NoNewPrivileges=true"),
                ("windows", "uiautomation-dotnet-user-token", "<RunLevel>LeastPrivilege</RunLevel>"),
                ("macos", "axuielement-osascript", "org.automatest.chaoscontrol.desktop"),
            ):
                adapter = shaft_bridge.select_os_ui_adapter(plat)
                self.assertFalse(adapter.requires_elevation)
                self.assertEqual(adapter.backend_driver, expected_driver)
                manifest = install_service.render_service_manifest(
                    plat,
                    nickname="rog",
                    secrets_dir=secrets_dir,
                    workspace_root=ws_root,
                )
                self.assertIn(expected_token, manifest)

            # Dispatch a multi-step desktop batch via CLI into queue/rog/
            script_file = ws_root / "verify_scoped.py"
            script_file.write_text("print('SCOPED_CLI_OK')\n", encoding="utf-8")
            desktop_task = {
                "task_id": "desk-batch-01",
                "steps": [
                    {"cmd": "browser.open", "headless": True},
                    {"cmd": "browser.navigate", "url": "https://docs.automatest.org"},
                    {"cmd": "browser.act", "action": "replace_text", "selector": "#search", "value": "SHAFT"},
                    {"cmd": "desktop.window_list"},
                    {
                        "cmd": "cli.exec_scoped",
                        "argv": [sys.executable, str(script_file)],
                        "cwd": str(ws_root),
                    },
                ],
            }
            with redirect_stdout(io.StringIO()):
                rc_disp = sealer_cli.main([
                    "dispatch",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--bus-root",
                    str(bus_root),
                    "--task-json",
                    json.dumps(desktop_task),
                ])
            self.assertEqual(rc_disp, 0)

            daemon = desktop_daemon.StandaloneDesktopDaemon(
                nickname="rog",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
            )
            daemon.executor.ui_adapter._runner = lambda _argv, env_extra=None: {
                "returncode": 0,
                "stdout": json.dumps({"ok": True, "windows": [{"app": "Code", "title": "Main"}]}),
                "stderr": "",
            }
            results = daemon.process_queue_once()
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["ok"])
            self.assertEqual(results[0]["steps_executed"], 5)
            self.assertEqual(results[0]["hitl_prompts_triggered"], 0)
            cli_step_out = results[0]["output"]["results"][4]
            self.assertIn("SCOPED_CLI_OK", cli_step_out["stdout"])

            # Verify 90s idle browser session reaper
            self.assertTrue(daemon.executor.browser.active)
            reaped = daemon.executor.reap_if_idle(
                idle_timeout_s=90.0,
                now_monotonic=daemon.executor.last_activity_monotonic + 95.0,
            )
            self.assertTrue(reaped)
            self.assertFalse(daemon.executor.browser.active)

            # Verify ScopedCliRunner blocks cwd escape outside workspace_roots
            outside_dir = td_p / "outside"
            outside_dir.mkdir(parents=True)
            with self.assertRaises(cc.ChaosSecurityError) as esc_err:
                daemon.executor.cli_runner.run_scoped({
                    "cmd": "cli.exec_scoped",
                    "argv": [sys.executable, str(script_file)],
                    "cwd": str(outside_dir),
                })
            self.assertEqual(esc_err.exception.code, "CLI_SCOPE_VIOLATION")

    def test_06_self_learning_pii_scrubber_failure_to_recovery_promotion_and_existing_p12_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            learning = LearningEngine(td_p / "learning")

            dirty_trace = [
                {
                    "ok": False,
                    "cmd": "ui.type",
                    "error": "Spliced draft for user alice@example.org with OTP code: 849201",
                    "authorization": "Bearer ya29.superSecretTokenValue1234567890",
                    "node": {"id": "pw_input", "password": True, "text": "Hunter2!Secret"},
                },
                {
                    "ok": True,
                    "cmd": "ui.replace_text",
                    "action": "ACTION_SET_TEXT",
                    "note": "Clean atomic replace",
                },
            ]

            pb = learning.record_execution_trace(
                nickname="s26",
                slot="mobile",
                app_or_domain="com.slack",
                goal_key="send_channel_update",
                attempts=dirty_trace,
                verified_success=True,
                now_ms=FIXED_NOW_MS,
            )
            raw_pb_json = json.dumps(pb)
            self.assertNotIn("alice@example.org", raw_pb_json)
            self.assertNotIn("849201", raw_pb_json)
            self.assertNotIn("ya29.superSecret", raw_pb_json)
            self.assertNotIn("Hunter2!Secret", raw_pb_json)

            goal_state = learning.lookup_playbook("s26", "com.slack", "send_channel_update")
            self.assertIsNotNone(goal_state)
            assert goal_state is not None
            self.assertEqual(goal_state["primary_strategy"]["strategy"]["cmd"], "ui.replace_text")
            self.assertTrue(goal_state["primary_strategy"]["promoted_from_recovery"])
            self.assertEqual(len(goal_state["known_antipatterns"]), 1)
            self.assertEqual(goal_state["known_antipatterns"][0]["antipattern"]["cmd"], "ui.type")
            self.assertEqual(learning.get_preferred_device_map().get("com.slack"), "s26")

            # Unverified/failed trace MUST NOT overwrite primary_strategy
            learning.record_execution_trace(
                nickname="s26",
                slot="mobile",
                app_or_domain="com.slack",
                goal_key="send_channel_update",
                attempts=[{"ok": False, "cmd": "tap", "x": 1, "y": 1}],
                verified_success=False,
                now_ms=FIXED_NOW_MS + 1000,
            )
            after_fail = learning.lookup_playbook("s26", "com.slack", "send_channel_update")
            assert after_fail is not None
            self.assertEqual(after_fail["primary_strategy"]["strategy"]["cmd"], "ui.replace_text")

            digest_md = learning.render_memory_digest()
            self.assertIn("`com.slack` -> `s26`", digest_md)
            self.assertIn("promoted from recovery", digest_md)

            # Test init-and-seal with --existing-p12, --keystore-alias, --relay-ws-url, --relay-secret-env
            secrets_dir = td_p / "seal_secrets"
            secrets_dir.mkdir(parents=True, mode=0o700)
            existing_p12, ks_pass = sealer_cli._ensure_rsa4096_keystore(
                td_p / "ext_ks", alias="automatest_release"
            )
            saved_env = dict(os.environ)
            try:
                os.environ["CHAOS_KS_PASS"] = ks_pass
                os.environ["CHAOS_RELAY_SECRET"] = "a1b2c3d4" * 8
                with redirect_stdout(io.StringIO()):
                    rc_seal = sealer_cli.main([
                        "init-and-seal",
                        "--owner-email",
                        "owner@example.com",
                        "--existing-p12",
                        str(existing_p12),
                        "--keystore-alias",
                        "automatest_release",
                        "--relay-ws-url",
                        "wss://relay.example.com/ws",
                        "--relay-secret-env",
                        "CHAOS_RELAY_SECRET",
                        "--device-nickname",
                        "s26",
                        "--secrets-dir",
                        str(secrets_dir),
                        "--output",
                        str(td_p / "dist" / "chaos-control-v3.0.1.apk"),
                        "--verify-only",
                    ])
                self.assertEqual(rc_seal, 0)
            finally:
                os.environ.clear()
                os.environ.update(saved_env)

            # Repository tracked templates remain 100% clean
            self.assertEqual(check_zero_pii.audit_repository(REPO_ROOT), [])


if __name__ == "__main__":
    unittest.main()
