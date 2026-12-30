#!/usr/bin/env python3
"""
Epic #356 WS2 tests: Multi-Mobile Registry, Nickname Router, Campaign Runner & CLI Secondary Mobile Sealing.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.audit_log import CampaignAuditLog
from core.campaign_runner import CampaignRunner
from core.device_registry import (
    DeviceRegistry,
    FLEET_REGISTRY_SCHEMA,
    normalize_nickname_with_notice,
)
from core.nickname_router import AmbiguousDeviceTargetError, resolve_target_device
from core.session_lock import session_lock_id
from core.state_store import SESSION_LOCKS
from scripts import chaos_control as cli
from security import chaos_crypto as cc

FIXED_NOW_MS = 1_760_000_000_000
RELAY_URL = "https://relay.example.com"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _b64_spki(spki_der: bytes) -> str:
    return base64.b64encode(spki_der).decode("ascii")


def _make_pairing_request(nickname: str) -> tuple[dict, str, str]:
    priv_pem, spki_der = cc.generate_p256_keypair()
    spki_b64 = _b64_spki(spki_der)
    spki_sha = cc.spki_sha256_hex(spki_der)
    nonce = base64.b64encode(b"0123456789abcdef").decode("ascii")
    issued_at_ms = int(round(time.time() * 1000))
    payload = {
        "challenge_nonce": nonce,
        "device_spki_b64": spki_b64,
        "device_spki_sha256": spki_sha,
        "issued_at_ms": issued_at_ms,
        "nickname": nickname.strip().lower(),
        "platform": "android",
        "schema": "chaos-zero-pc-pairing-request/v3",
        "slot": "mobile",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_der = cc.ecdsa_p256_sign(priv_pem, cc.ZERO_PC_PAIR_REQ_PREFIX + canonical)
    payload["device_sig_b64"] = base64.b64encode(sig_der).decode("ascii")
    return payload, spki_b64, spki_sha


class MultiMobileRegistryAndRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.secrets_dir = self.root / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        _, phone_spki = cc.generate_p256_keypair()
        _, oneplus_spki = cc.generate_p256_keypair()
        _, desktop_spki = cc.generate_p256_keypair()
        self.phone_spki_b64 = _b64_spki(phone_spki)
        self.phone_spki_sha = cc.spki_sha256_hex(phone_spki)
        self.oneplus_spki_b64 = _b64_spki(oneplus_spki)
        self.oneplus_spki_sha = cc.spki_sha256_hex(oneplus_spki)
        self.desktop_spki_b64 = _b64_spki(desktop_spki)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_nickname_normalization_notice_and_validation(self) -> None:
        clean, notice = normalize_nickname_with_notice("OnePlus13")
        self.assertEqual(clean, "oneplus13")
        self.assertIsNotNone(notice)
        self.assertIn("OnePlus13", notice)
        self.assertIn("oneplus13", notice)

        clean_same, notice_same = normalize_nickname_with_notice("oneplus13")
        self.assertEqual(clean_same, "oneplus13")
        self.assertIsNone(notice_same)

        with self.assertRaises(cc.ChaosSecurityError) as err:
            normalize_nickname_with_notice("bad nickname!")
        self.assertEqual(err.exception.code, "NICKNAME_INVALID")

    def test_02_register_named_device_preserves_primary_and_enforces_spki_conflict(self) -> None:
        reg = DeviceRegistry(self.vault)
        primary = reg.enroll_device(
            slot="mobile",
            nickname="phone",
            platform="android",
            device_spki_b64=self.phone_spki_b64,
            now_ms=FIXED_NOW_MS,
        )
        # Duplicate SPKI across phones MUST fail closed with SPKI_CONFLICT
        with self.assertRaises(cc.ChaosSecurityError) as dup_spki:
            reg.register_named_device(
                slot="mobile",
                nickname="OnePlus13",
                platform="android",
                device_spki_b64=self.phone_spki_b64,
                now_ms=FIXED_NOW_MS + 10,
            )
        self.assertEqual(dup_spki.exception.code, "SPKI_CONFLICT")

        # Reserved bare slot names MUST fail closed
        for reserved in ("mobile", "desktop"):
            with self.assertRaises(cc.ChaosSecurityError) as res_err:
                reg.register_named_device(
                    slot="mobile",
                    nickname=reserved,
                    platform="android",
                    device_spki_b64=self.oneplus_spki_b64,
                    now_ms=FIXED_NOW_MS + 10,
                )
            self.assertEqual(res_err.exception.code, "NICKNAME_RESERVED")

        # Active primary nickname collision MUST fail closed
        with self.assertRaises(cc.ChaosSecurityError) as col_err:
            reg.register_named_device(
                slot="mobile",
                nickname="phone",
                platform="android",
                device_spki_b64=self.oneplus_spki_b64,
                now_ms=FIXED_NOW_MS + 10,
            )
        self.assertEqual(col_err.exception.code, "NICKNAME_CONFLICT")

        secondary = reg.register_named_device(
            slot="mobile",
            nickname="OnePlus13",
            platform="android",
            device_spki_b64=self.oneplus_spki_b64,
            now_ms=FIXED_NOW_MS + 20,
        )
        self.assertEqual(secondary["nickname"], "oneplus13")
        self.assertEqual(secondary["subslot_device_id"], "oneplus13")

        # Primary slot MUST remain completely untouched
        reg_doc = reg.to_dict()
        self.assertEqual(reg_doc["slots"]["mobile"]["nickname"], "phone")
        self.assertEqual(reg_doc["slots"]["mobile"]["spki_sha256"], primary["spki_sha256"])

        mobile_devs = reg.list_active_devices_for_slot("mobile")
        self.assertEqual([d["nickname"] for d in mobile_devs], ["phone", "oneplus13"])
        self.assertTrue(mobile_devs[0]["is_primary"])
        self.assertFalse(mobile_devs[1]["is_primary"])
        self.assertNotEqual(mobile_devs[0]["device_spki_sha256"], mobile_devs[1]["device_spki_sha256"])
        self.assertNotEqual(mobile_devs[0]["subslot_device_id"], mobile_devs[1]["subslot_device_id"])

        found_spki = reg.find_device_by_spki(self.oneplus_spki_sha)
        self.assertIsNotNone(found_spki)
        self.assertEqual(found_spki["nickname"], "oneplus13")
        found_sub = reg.find_device_by_subslot_id("oneplus13")
        self.assertIsNotNone(found_sub)
        self.assertEqual(found_sub["device_spki_sha256"], self.oneplus_spki_sha)
        self.assertIsNone(reg.find_device_by_spki("0" * 64))
        self.assertIsNone(reg.find_device_by_subslot_id("nonexistent"))

    def test_03_router_backward_compat_ambiguity_and_exact_nickname(self) -> None:
        reg = DeviceRegistry(self.vault)
        reg.enroll_device(
            slot="mobile",
            nickname="phone",
            platform="android",
            device_spki_b64=self.phone_spki_b64,
            now_ms=FIXED_NOW_MS,
        )
        # Single mobile: bare slot, alias, and untargeted route transparently
        self.assertEqual(
            resolve_target_device(reg, target="mobile", now_ms=FIXED_NOW_MS + 100)["nickname"],
            "phone",
        )
        self.assertEqual(
            resolve_target_device(reg, target="android", now_ms=FIXED_NOW_MS + 100)["nickname"],
            "phone",
        )
        self.assertEqual(
            resolve_target_device(reg, target=None, task={"steps": [{"cmd": "ui.tree"}]}, now_ms=FIXED_NOW_MS + 100)["nickname"],
            "phone",
        )

        # Enroll second named mobile device
        reg.register_named_device(
            slot="mobile",
            nickname="oneplus13",
            platform="android",
            device_spki_b64=self.oneplus_spki_b64,
            now_ms=FIXED_NOW_MS + 50,
        )

        # Bare slot, default alias, and untargeted mobile/generic requests FAIL CLOSED
        for ambiguous_target in (None, "mobile", "android"):
            with self.assertRaises(AmbiguousDeviceTargetError) as amb:
                resolve_target_device(
                    reg,
                    target=ambiguous_target,
                    task={"steps": [{"cmd": "start_bg"}]},
                    now_ms=FIXED_NOW_MS + 100,
                )
            self.assertEqual(amb.exception.code, "AMBIGUOUS_DEVICE_TARGET")
            self.assertEqual(amb.exception.candidates, ["phone", "oneplus13"])

        # Exact primary nickname `phone` routes deterministically to primary!
        self.assertEqual(
            resolve_target_device(reg, target="phone", now_ms=FIXED_NOW_MS + 100)["spki_sha256"],
            self.phone_spki_sha,
        )
        # Mixed-case `OnePlus13` routes deterministically to `oneplus13`!
        self.assertEqual(
            resolve_target_device(reg, target="OnePlus13", now_ms=FIXED_NOW_MS + 100)["spki_sha256"],
            self.oneplus_spki_sha,
        )
        # Optional target_spki_sha256 & target_device_id lookups
        self.assertEqual(
            resolve_target_device(reg, target_spki_sha256=self.oneplus_spki_sha, now_ms=FIXED_NOW_MS + 100)["nickname"],
            "oneplus13",
        )
        self.assertEqual(
            resolve_target_device(reg, target_device_id="oneplus13", now_ms=FIXED_NOW_MS + 100)["nickname"],
            "oneplus13",
        )
        with self.assertRaises(cc.ChaosSecurityError) as mismatch:
            resolve_target_device(
                reg,
                target="phone",
                target_spki_sha256=self.oneplus_spki_sha,
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(mismatch.exception.code, "TARGET_DEVICE_MISMATCH")

    def test_04_campaign_runner_target_isolation_audit_and_single_approval_law(self) -> None:
        reg = DeviceRegistry(self.vault)
        reg.enroll_device(
            slot="mobile",
            nickname="phone",
            platform="android",
            device_spki_b64=self.phone_spki_b64,
            now_ms=FIXED_NOW_MS,
        )
        reg.register_named_device(
            slot="mobile",
            nickname="oneplus13",
            platform="android",
            device_spki_b64=self.oneplus_spki_b64,
            now_ms=FIXED_NOW_MS,
        )
        runner = CampaignRunner()
        plan = {
            "campaign_id": "camp-multi-1",
            "item_groups": [
                {
                    "item_id": "item_ok",
                    "preconditions": {"expect_package": "com.example.app"},
                    "observed_state": {"package": "com.example.app"},
                    "steps": [{"cmd": "ui.tree"}],
                },
                {
                    "item_id": "item_drift",
                    "preconditions": {"expect_package": "com.example.expected"},
                    "observed_state": {"package": "com.example.other"},
                    "steps": [{"cmd": "ui.tree"}],
                },
            ],
        }

        # Empty target_nickname with 2+ mobiles fails closed with AMBIGUOUS_DEVICE_TARGET
        with self.assertRaises(AmbiguousDeviceTargetError) as amb:
            runner.seal_lease(
                plan,
                target_slot="mobile",
                target_nickname="",
                registry=reg,
                now_ms=FIXED_NOW_MS,
            )
        self.assertEqual(amb.exception.code, "AMBIGUOUS_DEVICE_TARGET")

        # Valid lease bound to `oneplus13`
        lease = runner.seal_lease(
            plan,
            target_slot="mobile",
            target_nickname="oneplus13",
            owner_kid=self.vault["kid"],
            registry=reg,
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(lease.target_nickname, "oneplus13")
        self.assertEqual(lease.target_device_spki_sha256, self.oneplus_spki_sha)

        # Mismatched plan["target_nickname"] fails closed with TARGET_NICKNAME_MISMATCH
        mismatched_plan = {**plan, "target_nickname": "phone"}
        with self.assertRaises(cc.ChaosSecurityError) as mis:
            runner.run_preapproved_campaign(
                mismatched_plan,
                lease,
                step_executor=lambda _s, _w, _i: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=FIXED_NOW_MS + 100,
                registry=reg,
            )
        self.assertEqual(mis.exception.code, "TARGET_NICKNAME_MISMATCH")

        # Concurrent mobile session isolation via distinct session_lock_id
        lock_phone = session_lock_id("mobile", "phone")
        lock_oneplus = session_lock_id("mobile", "oneplus13")
        self.assertNotEqual(lock_phone, lock_oneplus)

        audit_path = self.root / "campaign-audit.jsonl"
        audit_log = CampaignAuditLog(audit_path)
        stop_bg_calls = 0

        def _stop_bg() -> None:
            nonlocal stop_bg_calls
            stop_bg_calls += 1

        SESSION_LOCKS.acquire(lock_phone, device_id="phone")
        try:
            report = runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda _s, _w, _i: {"ok": True},
                stop_bg_fn=_stop_bg,
                now_ms=FIXED_NOW_MS + 100,
                audit_log=audit_log,
                registry=reg,
            )
        finally:
            SESSION_LOCKS.release(lock_phone)

        self.assertTrue(report["ok"])
        self.assertEqual(report["approvals_before_execution"], 1)
        self.assertEqual(report["approvals_during_execution"], 0)
        self.assertEqual(report["approvals_after_execution"], 0)
        self.assertTrue(report["teardown_stop_bg_verified"])
        self.assertEqual(stop_bg_calls, 1)
        self.assertEqual(len(report["unexpected_findings"]), 1)
        self.assertEqual(report["unexpected_findings"][0]["action"], "SKIPPED_LEFT_UNTOUCHED")

        events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        by_event = {e["event"]: e for e in events if e["event"] in ("run_start", "run_end")}
        self.assertEqual(by_event["run_start"]["data"]["target_nickname"], "oneplus13")
        self.assertEqual(by_event["run_end"]["data"]["target_nickname"], "oneplus13")


class MultiMobileCliEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.secrets_dir = self.root / "secrets"
        self.bus_root = self.root / "bus"
        self.dist_dir = self.root / "dist"
        self.dist_dir.mkdir(parents=True, exist_ok=True)
        self.bus_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.bus_root, 0o700)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_05_cli_secondary_sealing_routing_campaign_revoke_export_and_doctor(self) -> None:
        # 1. Initialize primary mobile `phone`
        rc, _, _ = _run_cli([
            "init-and-seal",
            "--owner-email", "owner@example.com",
            "--relay-url", RELAY_URL,
            "--device-nickname", "phone",
            "--secrets-dir", str(self.secrets_dir),
            "--output", str(self.dist_dir / "phone.apk"),
            "--verify-only",
        ])
        self.assertEqual(rc, 0)
        primary_vault_path = self.secrets_dir / "mobile_pairing_vault_v2.json"
        primary_vault_before = primary_vault_path.read_bytes()
        primary_vault_doc = json.loads(primary_vault_before.decode("utf-8"))
        owner_vault = cc.generate_owner_vault(self.secrets_dir)
        reg_before = DeviceRegistry(owner_vault).to_dict()
        primary_mobile_before = reg_before["slots"]["mobile"]

        # 2. Seal secondary mobile with mixed-case nickname `OnePlus13` (--verify-only)
        rc, out, _ = _run_cli([
            "seal-secondary-mobile",
            "--nickname", "OnePlus13",
            "--relay-url", RELAY_URL,
            "--secrets-dir", str(self.secrets_dir),
            "--output", str(self.dist_dir / "oneplus13.apk"),
            "--verify-only",
        ])
        self.assertEqual(rc, 0)
        self.assertIn("Normalized device nickname 'OnePlus13' -> 'oneplus13'", out)
        seal_json = json.loads(out[out.index("{"):])
        self.assertEqual(seal_json["device_nickname"], "oneplus13")
        self.assertEqual(seal_json["subslot_device_id"], "oneplus13")
        self.assertEqual(seal_json["queue_subpath"], "queue/oneplus13")

        # Primary slot & mobile_pairing_vault_v2.json MUST remain byte-for-byte untouched
        self.assertEqual(primary_vault_path.read_bytes(), primary_vault_before)
        reg_after = DeviceRegistry(owner_vault).to_dict()
        self.assertEqual(reg_after["slots"]["mobile"], primary_mobile_before)
        self.assertIn("oneplus13", reg_after["named_devices"])

        # Per-device vault exists with 0600 perms and distinct SPKI + distinct E2EE key
        oneplus_vault_path = self.secrets_dir / "mobile_pairing_vault_oneplus13.json"
        self.assertTrue(oneplus_vault_path.is_file())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(oneplus_vault_path.stat().st_mode), 0o600)
        oneplus_vault_doc = json.loads(oneplus_vault_path.read_text(encoding="utf-8"))
        self.assertEqual(oneplus_vault_doc["device_nickname"], "oneplus13")
        self.assertEqual(oneplus_vault_doc["subslot_device_id"], "oneplus13")
        self.assertNotEqual(oneplus_vault_doc["device_spki_sha256"], primary_vault_doc["device_spki_sha256"])
        self.assertNotEqual(oneplus_vault_doc["e2ee_master_key_hex"], primary_vault_doc["e2ee_master_key_hex"])
        self.assertIn("relay_ws_url", oneplus_vault_doc)
        self.assertIn("relay_http_url", oneplus_vault_doc)
        self.assertIn("relay_secret_hex", oneplus_vault_doc)

        # Also test init-and-seal --secondary-mobile --named-device Pixel9 --verify-only leaves primary untouched
        rc, out_p9, _ = _run_cli([
            "init-and-seal",
            "--owner-email", "owner@example.com",
            "--relay-url", RELAY_URL,
            "--secondary-mobile",
            "--named-device", "Pixel9",
            "--secrets-dir", str(self.secrets_dir),
            "--output", str(self.dist_dir / "pixel9.apk"),
            "--verify-only",
        ])
        self.assertEqual(rc, 0)
        self.assertIn("pixel9", out_p9)
        self.assertEqual(primary_vault_path.read_bytes(), primary_vault_before)

        # Also test pair-phone --secondary-mobile preserves primary untouched
        req_doc, _, _ = _make_pairing_request("TabS10")
        req_path = self.root / "tabs10-req.json"
        req_path.write_text(json.dumps(req_doc), encoding="utf-8")
        rc, _, _ = _run_cli([
            "pair-phone",
            "--request-file", str(req_path),
            "--secondary-mobile",
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(primary_vault_path.read_bytes(), primary_vault_before)

        # 3. `devices` text header omits `/2 slots`, JSON shows role + subslot + status
        rc, dev_text, _ = _run_cli(["devices", "--secrets-dir", str(self.secrets_dir)])
        self.assertEqual(rc, 0)
        self.assertNotIn("/2 slots", dev_text)
        self.assertIn("role=primary", dev_text)
        self.assertIn("role=named", dev_text)
        self.assertIn("oneplus13", dev_text)

        rc, dev_json_raw, _ = _run_cli(["devices", "--json", "--secrets-dir", str(self.secrets_dir)])
        self.assertEqual(rc, 0)
        dev_json = json.loads(dev_json_raw)
        by_nick = {d["nickname"]: d for d in dev_json["devices"]}
        self.assertEqual(by_nick["phone"]["role"], "primary")
        self.assertEqual(by_nick["oneplus13"]["role"], "named")
        self.assertEqual(by_nick["oneplus13"]["subslot_device_id"], "oneplus13")
        self.assertEqual(by_nick["oneplus13"]["status"], "active")

        # 4. `dispatch` routing: explicit oneplus13, mixed-case OnePlus13, exact phone, untargeted fails closed
        rc, _, _ = _run_cli([
            "dispatch",
            "--target", "oneplus13",
            "--task-json", '{"steps":[{"cmd":"ui.tree"}]}',
            "--skip-heartbeat-check",
            "--bus-root", str(self.bus_root),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        oneplus_queue = list((self.bus_root / "queue" / "oneplus13").glob("*.json"))
        self.assertEqual(len(oneplus_queue), 1)
        env_oneplus = json.loads(oneplus_queue[0].read_text(encoding="utf-8"))
        # Decrypts with oneplus13's per-device key, NOT primary phone's key
        opened = cc.open_and_verify_envelope_v3(
            env_oneplus,
            owner_vault["owner_pub_spki_b64"],
            bytes.fromhex(oneplus_vault_doc["e2ee_master_key_hex"]),
            owner_vault["owner_hash"],
            cc.BoundedReplayCache(),
            expected_target_nickname="oneplus13",
            expected_target_slot="mobile",
            expected_device_spki_sha256=oneplus_vault_doc["device_spki_sha256"],
        )
        self.assertEqual(opened["steps"][0]["cmd"], "ui.tree")
        with self.assertRaises(cc.ChaosSecurityError):
            cc.open_and_verify_envelope_v3(
                env_oneplus,
                owner_vault["owner_pub_spki_b64"],
                bytes.fromhex(primary_vault_doc["e2ee_master_key_hex"]),
                owner_vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="oneplus13",
                expected_target_slot="mobile",
                expected_device_spki_sha256=oneplus_vault_doc["device_spki_sha256"],
            )

        rc, _, err_mixed = _run_cli([
            "dispatch",
            "--target", "OnePlus13",
            "--task-json", '{"steps":[{"cmd":"ui.tree"}]}',
            "--skip-heartbeat-check",
            "--bus-root", str(self.bus_root),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        self.assertIn("oneplus13", err_mixed)

        with self.assertRaises(AmbiguousDeviceTargetError) as amb_disp:
            _run_cli([
                "dispatch",
                "--task-json", '{"steps":[{"cmd":"ui.tree"}]}',
                "--skip-heartbeat-check",
                "--bus-root", str(self.bus_root),
                "--secrets-dir", str(self.secrets_dir),
            ])
        self.assertEqual(amb_disp.exception.code, "AMBIGUOUS_DEVICE_TARGET")

        rc, _, _ = _run_cli([
            "dispatch",
            "--target", "phone",
            "--task-json", '{"steps":[{"cmd":"ui.tree"}]}',
            "--skip-heartbeat-check",
            "--bus-root", str(self.bus_root),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(len(list((self.bus_root / "queue" / "phone").glob("*.json"))), 1)

        # 5. `campaign investigate|seal-lease|execute` uses queue/<nick> (NOT queue/mobile/<nick>)
        spec_path = self.root / "inv-spec.json"
        spec_path.write_text(json.dumps({"steps": [{"cmd": "ui.tree"}]}), encoding="utf-8")
        snap_path = self.root / "snap.json"
        rc, _, _ = _run_cli([
            "campaign", "investigate",
            "--target", "oneplus13",
            "--spec", str(spec_path),
            "--output", str(snap_path),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)

        plan_path = self.root / "plan.json"
        plan_path.write_text(json.dumps({
            "campaign_id": "camp-oneplus-cli",
            "target_nickname": "oneplus13",
            "item_groups": [{"item_id": "g1", "preconditions": {}, "steps": [{"cmd": "ui.tree"}]}],
        }), encoding="utf-8")
        lease_path = self.root / "lease.json"
        rc, _, _ = _run_cli([
            "campaign", "seal-lease",
            "--snapshot", str(snap_path),
            "--plan", str(plan_path),
            "--output", str(lease_path),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)

        rc, exe_out, _ = _run_cli([
            "campaign", "execute",
            "--lease", str(lease_path),
            "--plan", str(plan_path),
            "--bus-root", str(self.bus_root),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        exe_json = json.loads(exe_out)
        queued_path = Path(exe_json["queued_path"])
        self.assertEqual(queued_path.parent, self.bus_root / "queue" / "oneplus13")
        self.assertNotIn("queue/mobile/", str(queued_path))

        # 6. `export-vault-bundle` preserves named_devices with ZERO secrets
        bundle_path = self.root / "vault-bundle.json"
        rc, _, _ = _run_cli([
            "export-vault-bundle",
            "--output", str(bundle_path),
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        bundle_text = bundle_path.read_text(encoding="utf-8")
        self.assertNotIn(oneplus_vault_doc["e2ee_master_key_hex"], bundle_text)
        self.assertNotIn(oneplus_vault_doc["relay_secret_hex"], bundle_text)
        self.assertNotIn("BEGIN " + "PRIVATE KEY", bundle_text)
        bundle_doc = json.loads(bundle_text)
        exported_reg = json.loads(bundle_doc["files"]["registry.json"])
        self.assertIn("oneplus13", exported_reg["named_devices"])
        meta_nicks = [m["device_nickname"] for m in bundle_doc["named_mobile_vault_metadata"]]
        self.assertIn("oneplus13", meta_nicks)

        # 7. `doctor` passes on v4 multi-mobile registry with named_devices
        DeviceRegistry(owner_vault).upgrade_to_v4()
        v4_reg = DeviceRegistry(owner_vault).to_dict()
        self.assertEqual(v4_reg["schema"], FLEET_REGISTRY_SCHEMA)
        rc, doc_out, _ = _run_cli([
            "doctor",
            "--secrets-dir", str(self.secrets_dir),
            "--bus-root", str(self.bus_root),
            "--skip-systemd",
            "--json",
        ])
        doc_json = json.loads(doc_out)
        checks = {c["name"]: c for c in doc_json["checks"]}
        self.assertEqual(checks["spki_and_vault"]["status"], "pass", checks["spki_and_vault"])
        self.assertIn("mobile:oneplus13", checks["spki_and_vault"]["detail"])
        self.assertIn("mobile:phone", checks["spki_and_vault"]["detail"])

        # 8. `revoke --nickname oneplus13` leaves primary `phone` active and untouched
        rc, rev_out, _ = _run_cli([
            "revoke",
            "--nickname", "oneplus13",
            "--secrets-dir", str(self.secrets_dir),
        ])
        self.assertEqual(rc, 0)
        rev_json = json.loads(rev_out)
        self.assertEqual(rev_json["revoked_nickname"], "oneplus13")
        reg_post_rev = DeviceRegistry(owner_vault)
        self.assertIsNone(reg_post_rev.get_active_device("oneplus13"))
        self.assertIsNotNone(reg_post_rev.get_active_device("phone"))
        self.assertTrue(reg_post_rev.is_spki_revoked(oneplus_vault_doc["device_spki_sha256"]))
        self.assertFalse(reg_post_rev.is_spki_revoked(primary_vault_doc["device_spki_sha256"]))


if __name__ == "__main__":
    unittest.main()
