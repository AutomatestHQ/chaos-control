#!/usr/bin/env python3
"""#77 dual-slot QR pairing, --status-json, and --simulate-mobile-peer."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests._jdk_cache import compile_cached_java

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import encode_dual_slot_qr_payload, validate_dual_slot_qr_payload


class PairingMeshStatusJsonTests(unittest.TestCase):
    def test_dual_slot_qr_roundtrip_and_secret_rejection(self) -> None:
        mobile = base64.b64encode(b"m" * 65).decode("ascii")
        work = base64.b64encode(b"w" * 32).decode("ascii")
        payload = encode_dual_slot_qr_payload(
            mobile_spki_b64=mobile,
            workstation_spki_b64=work,
            mobile_nickname="pixel",
            workstation_nickname="workstation",
        )
        self.assertEqual(payload["schema"], "chaos-dual-slot-qr/v4")
        self.assertEqual(payload["max_approvals"], 1)
        validated = validate_dual_slot_qr_payload(payload)
        self.assertEqual(validated["mobile_spki_sha256"], payload["mobile_spki_sha256"])
        leaked = dict(payload)
        leaked["udid"] = "nope"
        with self.assertRaises(Exception):
            validate_dual_slot_qr_payload(leaked)

    def test_status_json_and_simulate_mobile_peer(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"),
                "--status-json",
                "--simulate-mobile-peer",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertTrue(report["within_500ms"])
        self.assertTrue(report["simulate_mobile_peer"])
        self.assertIsInstance(report["daemon_live"], bool)
        self.assertIsInstance(report["shaft_mcp_loopback_healthy"], bool)
        self.assertIsInstance(report["drive_queue_bus"], bool)
        self.assertFalse(report["credential_fields_present"])
        self.assertTrue(str(report.get("version", "")))
        self.assertIsInstance(report.get("android_version_code"), int)
        self.assertGreater(int(report["android_version_code"]), 0)
        self.assertTrue(str(report.get("version_source", "")))
        blob = json.dumps(report).lower()
        self.assertNotIn("private key", blob)
        self.assertNotIn("relay_secret", blob)

    def test_java_dual_slot_helpers(self) -> None:
        mobile = base64.b64encode(b"m" * 65).decode("ascii")
        work = base64.b64encode(b"w" * 32).decode("ascii")
        harness = f"""
public class DualSlotHarness {{
    public static void main(String[] args) {{
        java.util.Map<String, Object> payload = org.automatest.chaoscontrol.ZeroPcPairingManager.encodeDualSlotQrPayload(
            "{mobile}", "{work}", "pixel", "workstation");
        java.util.Map<String, Object> checked = org.automatest.chaoscontrol.ZeroPcPairingManager.validateDualSlotQrPayload(payload);
        if (!"chaos-dual-slot-qr/v4".equals(checked.get("schema"))) throw new RuntimeException("schema");
        if (!Integer.valueOf(1).equals(checked.get("max_approvals"))) throw new RuntimeException("approvals");
        System.out.println("DUAL_SLOT_OK");
    }}
}}
"""
        java_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "DualSlotHarness.java"
            src.write_text(harness, encoding="utf-8")
            out = compile_cached_java([
                str(java_dir / "SealedConfig.java"),
                str(java_dir / "SwipeValidator.java"),
                str(java_dir / "MobileCommandHints.java"),
                str(java_dir / "ShaftMcpMobileAdapter.java"),
                str(java_dir / "ZeroPcPairingManager.java"),
                str(src),
            ])
            proc = subprocess.run(
                ["java", "-cp", str(out), "DualSlotHarness"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertIn("DUAL_SLOT_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
