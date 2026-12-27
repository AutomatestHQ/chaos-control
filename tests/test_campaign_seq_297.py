#!/usr/bin/env python3
"""Regression tests for Issue #297: monotonic campaign envelope seq & --seq/--session-id."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import CampaignRunner  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from scripts import chaos_control as ctl  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

FIXED_NOW_S = 1_797_610_000.123
FIXED_NOW_MS = int(round(FIXED_NOW_S * 1000))


class CampaignSeq297Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.secrets_dir = self.td / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        self.registry = DeviceRegistry(self.vault)
        _, mob_spki = cc.generate_p256_keypair()
        self.mob_spki_b64 = base64.b64encode(mob_spki).decode("ascii")
        self.mob_entry = self.registry.enroll_device(
            slot="mobile",
            nickname="s26",
            platform="android",
            device_spki_b64=self.mob_spki_b64,
        )
        self.mob_spki_sha = str(self.mob_entry["spki_sha256"])

        self.spec_path = self.td / "spec.json"
        self.spec_path.write_text(
            json.dumps({"steps": [{"cmd": "ping"}, {"cmd": "screenshot"}]}),
            encoding="utf-8",
        )
        self.plan_dict: dict[str, Any] = {
            "campaign_id": "camp-seq-297",
            "steps": [{"cmd": "ping"}, {"cmd": "screenshot"}],
        }
        self.plan_path = self.td / "plan.json"
        self.plan_path.write_text(json.dumps(self.plan_dict), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_cli(self, argv: list[str]) -> dict[str, Any]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ctl.main(argv)
        self.assertEqual(rc, 0, f"CLI failed ({rc}) for {argv}: {buf.getvalue()}")
        return json.loads(buf.getvalue())

    def _verify_env(self, env: dict[str, Any], replay: cc.BoundedReplayCache, *, now_ms: int) -> dict[str, Any]:
        opened, _lease = cc.open_and_verify_envelope_v3_with_lease(
            env,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            expected_target_nickname="s26",
            expected_target_slot="mobile",
            expected_device_spki_sha256=self.mob_spki_sha,
            now_ms=now_ms,
        )
        return opened

    def test_consecutive_seal_lease_same_ms_monotonic_and_replay_safe(self) -> None:
        snap_path = self.td / "snap.json"
        with mock.patch("time.time", return_value=FIXED_NOW_S):
            self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--output", str(snap_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            out1 = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(self.plan_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            out2 = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(self.plan_path),
                "--secrets-dir", str(self.secrets_dir),
            ])

        env1 = out1["envelope_v3"]
        env2 = out2["envelope_v3"]
        self.assertGreaterEqual(env1["seq"], FIXED_NOW_MS)
        self.assertGreater(env1["seq"], 1)
        self.assertGreater(env2["seq"], env1["seq"])

        replay = cc.BoundedReplayCache()
        self._verify_env(env1, replay, now_ms=FIXED_NOW_MS)
        self._verify_env(env2, replay, now_ms=FIXED_NOW_MS)

    def test_consecutive_investigate_monotonic_and_replay_safe(self) -> None:
        with mock.patch("time.time", return_value=FIXED_NOW_S):
            snap1 = self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            snap2 = self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--secrets-dir", str(self.secrets_dir),
            ])

        env1 = snap1["envelope_v3"]
        env2 = snap2["envelope_v3"]
        self.assertGreaterEqual(env1["seq"], FIXED_NOW_MS)
        self.assertGreater(env2["seq"], env1["seq"])

        replay = cc.BoundedReplayCache()
        self._verify_env(env1, replay, now_ms=FIXED_NOW_MS)
        self._verify_env(env2, replay, now_ms=FIXED_NOW_MS)

    def test_explicit_seq_and_session_id_no_regression(self) -> None:
        snap_path = self.td / "snap.json"
        explicit_seq = FIXED_NOW_MS + 50_000
        with mock.patch("time.time", return_value=FIXED_NOW_S):
            self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--output", str(snap_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            out1 = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(self.plan_path),
                "--seq", str(explicit_seq),
                "--session-id", "sess-alpha",
                "--secrets-dir", str(self.secrets_dir),
            ])
            out2 = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(self.plan_path),
                "--session-id", "sess-alpha",
                "--secrets-dir", str(self.secrets_dir),
            ])

        self.assertEqual(out1["envelope_v3"]["seq"], explicit_seq)
        self.assertEqual(out1["envelope_v3"]["session_id"], "sess-alpha")
        self.assertEqual(out2["envelope_v3"]["session_id"], "sess-alpha")
        self.assertGreater(out2["envelope_v3"]["seq"], explicit_seq)

    def test_negative_seq_rejected(self) -> None:
        snap_path = self.td / "snap.json"
        with mock.patch("time.time", return_value=FIXED_NOW_S):
            self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--output", str(snap_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            with self.assertRaises((ValueError, cc.ChaosSecurityError)):
                ctl.main([
                    "campaign", "seal-lease",
                    "--snapshot", str(snap_path),
                    "--plan", str(self.plan_path),
                    "--seq", "-1",
                    "--secrets-dir", str(self.secrets_dir),
                ])

    def test_symlink_state_or_lock_refused_and_mode_0600(self) -> None:
        seq = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="default",
            now_ms=FIXED_NOW_MS,
        )
        self.assertGreaterEqual(seq, FIXED_NOW_MS)
        state_path = self.secrets_dir / "campaign_seq.json"
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(state_path.lstat().st_mode), 0o600)

        decoy = self.td / "decoy.json"
        decoy.write_text('{"last_seq": 0}\n', encoding="utf-8")

        # Symlinked campaign_seq.json must fail closed
        state_path.unlink()
        state_path.symlink_to(decoy)
        with self.assertRaises((PermissionError, ValueError, OSError)):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )
        state_path.unlink()

        # Symlinked .campaign_seq.lock must fail closed
        lock_path = self.secrets_dir / ".campaign_seq.lock"
        if lock_path.exists():
            lock_path.unlink()
        lock_path.symlink_to(decoy)
        with self.assertRaises((PermissionError, ValueError, OSError)):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )

    def test_corrupt_or_nondict_state_recovers_cleanly(self) -> None:
        state_path = self.secrets_dir / "campaign_seq.json"
        for bad in ("{not-json", '["a", "list"]', "12345", "null"):
            state_path.write_text(bad, encoding="utf-8")
            seq = ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )
            self.assertGreaterEqual(seq, FIXED_NOW_MS)
            parsed = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed["last_seq"], seq)

    def test_mobile_execute_fallback_seals_monotonic_seq(self) -> None:
        runner = CampaignRunner()
        bus_root = self.td / "bus"
        lease_path = self.td / "lease_only.json"

        with mock.patch("time.time", return_value=FIXED_NOW_S):
            lease = runner.seal_lease(
                self.plan_dict,
                campaign_id="camp-seq-297",
                target_nickname="s26",
                target_slot="mobile",
                target_device_spki_sha256=self.mob_spki_sha,
                owner_kid=str(self.vault["kid"]),
            )
            lease_path.write_text(
                json.dumps({
                    "campaign_lease": lease.to_wire_dict(),
                    "target": {
                        "nickname": "s26",
                        "slot": "mobile",
                        "spki_sha256": self.mob_spki_sha,
                    },
                }),
                encoding="utf-8",
            )
            res1 = self._run_cli([
                "campaign", "execute",
                "--lease", str(lease_path),
                "--plan", str(self.plan_path),
                "--bus-root", str(bus_root),
                "--secrets-dir", str(self.secrets_dir),
            ])
            res2 = self._run_cli([
                "campaign", "execute",
                "--lease", str(lease_path),
                "--plan", str(self.plan_path),
                "--bus-root", str(bus_root),
                "--secrets-dir", str(self.secrets_dir),
            ])

        env1 = json.loads(Path(res1["queued_path"]).read_text(encoding="utf-8"))
        env2 = json.loads(Path(res2["queued_path"]).read_text(encoding="utf-8"))
        self.assertGreater(env1["seq"], 1)
        self.assertGreaterEqual(env1["seq"], FIXED_NOW_MS)
        self.assertGreater(env2["seq"], env1["seq"])

        replay = cc.BoundedReplayCache()
        self._verify_env(env1, replay, now_ms=FIXED_NOW_MS)
        self._verify_env(env2, replay, now_ms=FIXED_NOW_MS)


if __name__ == "__main__":
    unittest.main()
