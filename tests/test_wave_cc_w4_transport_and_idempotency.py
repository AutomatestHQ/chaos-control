"""Tests for Wave CC-W4 (#188): split-brain RPC timeout fix, SPKI diagnostics, Drive claiming, seq watermark, gzip cap, JDK CommandQueueGate LRU."""

from __future__ import annotations

import asyncio
import base64
import gzip
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
RELAY_DIR = REPO_ROOT / "relay-server"
if str(RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(RELAY_DIR))

from security import chaos_crypto as cc
import chaos_control_relay as relay


class TestWaveCcW4CryptoAndSeqWatermark(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.vault = cc.generate_owner_vault(self.root / "secrets")
        self.spki = "1" * 64
        self.replay_cache = cc.BoundedReplayCache(max_entries=32)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_target_device_mismatch_sets_mismatch_field_and_spki_canonical_routing(self) -> None:
        env = cc.seal_task_envelope_v3(
            {"steps": [{"cmd": "ping"}]},
            vault=self.vault,
            target_nickname="s25",
            target_slot="mobile",
            target_device_spki_sha256=self.spki,
            seq=1,
            now_ms=1_700_000_000_000,
        )

        # Nickname mismatch reports mismatch_field="nickname"
        with self.assertRaises(cc.ChaosSecurityError) as ctx_nick:
            cc.open_and_verify_envelope_v3_with_lease(
                env,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                self.replay_cache,
                expected_target_nickname="phone",
                expected_target_slot="mobile",
                expected_device_spki_sha256=self.spki,
                now_ms=1_700_000_001_000,
            )
        self.assertEqual(ctx_nick.exception.code, "TARGET_DEVICE_MISMATCH")
        self.assertEqual(ctx_nick.exception.mismatch_field, "nickname")

        # Slot mismatch reports mismatch_field="slot"
        with self.assertRaises(cc.ChaosSecurityError) as ctx_slot:
            cc.open_and_verify_envelope_v3_with_lease(
                env,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                self.replay_cache,
                expected_target_nickname="s25",
                expected_target_slot="desktop",
                expected_device_spki_sha256=self.spki,
                now_ms=1_700_000_001_000,
            )
        self.assertEqual(ctx_slot.exception.code, "TARGET_DEVICE_MISMATCH")
        self.assertEqual(ctx_slot.exception.mismatch_field, "slot")

        # SPKI mismatch reports mismatch_field="spki"
        with self.assertRaises(cc.ChaosSecurityError) as ctx_spki:
            cc.open_and_verify_envelope_v3_with_lease(
                env,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                self.replay_cache,
                expected_target_nickname="s25",
                expected_target_slot="mobile",
                expected_device_spki_sha256="2" * 64,
                now_ms=1_700_000_001_000,
            )
        self.assertEqual(ctx_spki.exception.code, "TARGET_DEVICE_MISMATCH")
        self.assertEqual(ctx_spki.exception.mismatch_field, "spki")

        # Opt-in spki_canonical_routing=True succeeds when SPKI + slot match despite nickname rename
        opened, _lease = cc.open_and_verify_envelope_v3_with_lease(
            env,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            self.replay_cache,
            expected_target_nickname="phone",
            expected_target_slot="mobile",
            expected_device_spki_sha256=self.spki,
            now_ms=1_700_000_001_000,
            spki_canonical_routing=True,
        )
        self.assertEqual(opened["steps"][0]["cmd"], "ping")

    def test_device_seq_watermark_store_and_gzip_zip_bomb_guard(self) -> None:
        store = cc.DeviceSeqWatermarkStore(self.root / "seq_watermarks.json")
        self.assertEqual(store.get_last_seq(self.vault["owner_hash"], self.spki), 0)
        self.assertEqual(store.next_seq(self.vault["owner_hash"], self.spki), 1)
        self.assertEqual(store.next_seq(self.vault["owner_hash"], self.spki), 2)
        self.assertEqual(store.record_observed_seq(self.vault["owner_hash"], self.spki, 10), 10)
        self.assertEqual(store.record_observed_seq(self.vault["owner_hash"], self.spki, 5), 10)
        self.assertEqual(store.next_seq(self.vault["owner_hash"], self.spki), 11)
        if os.name == "posix":
            mode = os.stat(self.root / "seq_watermarks.json").st_mode & 0o777
            self.assertEqual(mode, 0o600)

        small = base64.b64encode(gzip.compress(b'{"nodes":[]}')).decode("ascii")
        self.assertEqual(cc.decompress_axtree_payload_b64(small), b'{"nodes":[]}')

        bomb = base64.b64encode(gzip.compress(b"A" * (cc.MAX_AXTREE_DECOMPRESSED_BYTES + 1024))).decode("ascii")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.decompress_axtree_payload_b64(bomb)
        self.assertEqual(ctx.exception.code, "PAYLOAD_TOO_LARGE")


class TestWaveCcW4RelayDriveClaimAndHeartbeat(unittest.TestCase):
    def test_drive_eligibility_filters_by_slot_and_spki(self) -> None:
        mob_spki = "a" * 64
        desk_spki = "b" * 64
        f_mob = {
            "id": "f1",
            "name": "task-1.json",
            "appProperties": {"target_slot": "mobile", "target_device_spki_sha256": mob_spki},
        }
        self.assertTrue(
            relay._is_eligible_drive_file(
                f_mob,
                {},
                mobile_online=True,
                desktop_online=True,
                online_spkis_by_slot={"mobile": mob_spki, "desktop": desk_spki},
            )
        )
        self.assertFalse(
            relay._is_eligible_drive_file(
                f_mob,
                {},
                mobile_online=True,
                desktop_online=True,
                online_spkis_by_slot={"mobile": "c" * 64, "desktop": desk_spki},
            )
        )

    def test_rpc_sealed_envelope_honors_max_blind_batch_timeout(self) -> None:
        parsed = relay._parse_blind_batch_timeout_s(
            {"batch_timeout_ms": 180_000},
            {"v": 3, "batch_timeout_ms": 180_000},
            default_s=15.0,
            max_s=relay.MAX_BLIND_BATCH_TIMEOUT_S,
        )
        self.assertEqual(parsed, 180.0)
        clamped = relay._parse_blind_batch_timeout_s(
            {"batch_timeout_ms": 999_000},
            {"v": 3},
            default_s=15.0,
            max_s=relay.MAX_BLIND_BATCH_TIMEOUT_S,
        )
        self.assertEqual(clamped, relay.MAX_BLIND_BATCH_TIMEOUT_S)

    def test_send_slot_action_extends_deadline_on_progress_heartbeat(self) -> None:
        async def _run() -> dict:
            state = relay.RelayState("a" * 64)

            class _FakeWriter:
                def write(self, data: bytes) -> None:
                    self.last = data

                async def drain(self) -> None:
                    return None

                def close(self) -> None:
                    return None

            writer = _FakeWriter()
            state.phone_writer = writer
            state.devices["mobile"]["disconnected_by_user"] = False

            wait_calls = 0

            async def _fake_wait_for(aw, timeout):
                nonlocal wait_calls
                wait_calls += 1
                req_id = next(iter(state.pending.keys()))
                if wait_calls == 1:
                    # Simulate heartbeat arriving right before first window ends
                    state._pending_heartbeats[req_id] = state.now_ms() + 100
                    aw.close() if hasattr(aw, "close") else None
                    raise asyncio.TimeoutError()
                fut = state.pending[req_id]
                if not fut.done():
                    fut.set_result({"ok": True, "steps_executed": 5})
                return await aw

            async def _fake_send_ws(*_args, **_kwargs) -> None:
                return None

            with (
                mock.patch.object(relay, "_send_ws_frame_locked", side_effect=_fake_send_ws),
                mock.patch.object(relay.asyncio, "wait_for", side_effect=_fake_wait_for),
            ):
                res = await relay.send_slot_action(
                    state,
                    "mobile",
                    {"cmd": "ping", "batch_timeout_ms": 180_000},
                    timeout_s=15.0,
                    max_timeout_s=relay.MAX_BLIND_BATCH_TIMEOUT_S,
                )
            self.assertEqual(wait_calls, 2)
            return res

        res = asyncio.run(_run())
        self.assertTrue(res.get("ok"), msg=f"Expected heartbeat extension to succeed, got {res}")
        self.assertEqual(res.get("steps_executed"), 5)


class TestWaveCcW4CommandQueueGateJdk(unittest.TestCase):
    def test_command_queue_gate_idempotency_lru_and_task_status(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK not available")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out_dir = td_p / "classes"
            out_dir.mkdir()
            gate_src = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol" / "CommandQueueGate.java"
            harness = td_p / "GateIdempotencyCheck.java"
            harness.write_text(
                """
package org.automatest.chaoscontrol;

public final class GateIdempotencyCheck {
    public static void main(String[] args) {
        CommandQueueGate gate = new CommandQueueGate();
        long t0 = 1_700_000_000_000L;
        if (!"unknown".equals(gate.getTaskStatus("t1", t0).status)) {
            throw new AssertionError("Expected unknown before start");
        }
        gate.markTaskInFlight("t1", "abc");
        if (!"in_flight".equals(gate.getTaskStatus("t1", t0).status)) {
            throw new AssertionError("Expected in_flight");
        }
        gate.recordIdempotentReceipt("t1", "abc", "{\\"ok\\":true,\\"steps\\":5}", t0);
        CommandQueueGate.IdempotentReceipt rec = gate.lookupIdempotentReceipt("t1", "abc", t0 + 1000L);
        if (rec == null || !rec.receiptJson.contains("\\"steps\\":5")) {
            throw new AssertionError("Expected cached idempotent receipt");
        }
        if (!"completed".equals(gate.getTaskStatus("t1", t0 + 1000L).status)) {
            throw new AssertionError("Expected completed status");
        }
        if (gate.lookupIdempotentReceipt("t1", "abc", t0 + CommandQueueGate.IDEMPOTENCY_TTL_MS + 1L) != null) {
            throw new AssertionError("Expected 24h TTL eviction");
        }
        for (int i = 0; i < 70; i++) {
            gate.recordIdempotentReceipt("task-" + i, "sha-" + i, "{}", t0 + i);
        }
        if (gate.lookupIdempotentReceipt("task-0", "sha-0", t0 + 100) != null) {
            throw new AssertionError("Expected LRU eviction of oldest entry");
        }
        if (gate.lookupIdempotentReceipt("task-69", "sha-69", t0 + 100) == null) {
            throw new AssertionError("Expected newest entry retained");
        }
        System.out.println("GATE_IDEMPOTENCY_OK");
    }
}
""",
                encoding="utf-8",
            )
            c = subprocess.run([javac, "-d", str(out_dir), str(gate_src), str(harness)], capture_output=True, text=True, check=False)
            self.assertEqual(c.returncode, 0, msg=c.stdout + c.stderr)
            r = subprocess.run([java, "-cp", str(out_dir), "org.automatest.chaoscontrol.GateIdempotencyCheck"], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("GATE_IDEMPOTENCY_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
