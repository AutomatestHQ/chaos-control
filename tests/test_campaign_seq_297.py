#!/usr/bin/env python3
"""Regression tests for Issue #297: monotonic campaign envelope seq & --seq/--session-id."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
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
from tests._jdk_cache import compile_cached_java  # noqa: E402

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

    def test_long_max_bound_and_poisoned_state(self) -> None:
        max_seq = (1 << 63) - 1
        over_max = 1 << 63
        snap_path = self.td / "snap.json"

        with self.assertRaises(ValueError):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                explicit_seq=over_max,
                now_ms=FIXED_NOW_MS,
            )

        with mock.patch("time.time", return_value=FIXED_NOW_S):
            self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--output", str(snap_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            with self.assertRaises(ValueError):
                ctl.main([
                    "campaign", "seal-lease",
                    "--snapshot", str(snap_path),
                    "--plan", str(self.plan_path),
                    "--seq", str(over_max),
                    "--secrets-dir", str(self.secrets_dir),
                ])

        state_path = self.secrets_dir / "campaign_seq.json"
        # Poisoned out-of-range ints must be ignored and not wedge auto-seq
        state_path.write_text(
            json.dumps({"version": 1, "last_seq": over_max, "sessions": {"bad": over_max}}),
            encoding="utf-8",
        )
        recovered = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="default",
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(recovered, FIXED_NOW_MS)

        # Counter already at Long.MAX_VALUE must fail closed with OverflowError
        state_path.write_text(
            json.dumps({"version": 1, "last_seq": max_seq, "sessions": {}}),
            encoding="utf-8",
        )
        with self.assertRaises(OverflowError):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )

    def test_explicit_zero_and_lower_than_key_last_preserve_floor(self) -> None:
        s1 = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-floor",
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(s1, FIXED_NOW_MS)

        s_zero = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-floor",
            explicit_seq=0,
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(s_zero, 0)

        s_low = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-floor",
            explicit_seq=s1 - 10,
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(s_low, s1 - 10)

        s_next = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-floor",
            now_ms=FIXED_NOW_MS,
        )
        self.assertGreater(s_next, s1)

    def test_investigate_explicit_seq_and_session_id(self) -> None:
        explicit_seq = FIXED_NOW_MS + 12_345
        with mock.patch("time.time", return_value=FIXED_NOW_S):
            snap = self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--seq", str(explicit_seq),
                "--session-id", "sess-inv",
                "--secrets-dir", str(self.secrets_dir),
            ])
        self.assertEqual(snap["envelope_v3"]["seq"], explicit_seq)
        self.assertEqual(snap["envelope_v3"]["session_id"], "sess-inv")

    def test_session_id_validation_and_whitespace_fallback(self) -> None:
        # Direct helper checks: whitespace CLI falls back to payload session_id; non-string raises ValueError
        self.assertEqual(
            ctl._resolve_campaign_session_id("   ", {"session_id": "plan-sess-42"}),
            "plan-sess-42",
        )
        self.assertEqual(ctl._resolve_campaign_session_id("   ", {}), "default")
        for bad_sid in (True, 123, ["a"]):
            with self.assertRaises(ValueError):
                ctl._resolve_campaign_session_id("", {"session_id": bad_sid})
        with self.assertRaises(ValueError):
            ctl._resolve_campaign_session_id("x" * 129, {})

        snap_path = self.td / "snap.json"
        plan_with_sid = dict(self.plan_dict, session_id="plan-sess-42")
        plan_sid_path = self.td / "plan_sid.json"
        plan_sid_path.write_text(json.dumps(plan_with_sid), encoding="utf-8")

        with mock.patch("time.time", return_value=FIXED_NOW_S):
            self._run_cli([
                "campaign", "investigate",
                "--target", "s26",
                "--spec", str(self.spec_path),
                "--output", str(snap_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            # core.task_file secret-key firewall must still reject session_id inside plan JSON
            with self.assertRaises(ValueError):
                self._run_cli([
                    "campaign", "seal-lease",
                    "--snapshot", str(snap_path),
                    "--plan", str(plan_sid_path),
                    "--secrets-dir", str(self.secrets_dir),
                ])
            # Whitespace --session-id on clean plan normalizes safely to 'default'
            sealed = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(self.plan_path),
                "--session-id", "   ",
                "--secrets-dir", str(self.secrets_dir),
            ])
        self.assertEqual(sealed["envelope_v3"]["session_id"], "default")

        # Mobile execute fallback respects CLI --session-id
        runner = CampaignRunner()
        bus_root = self.td / "bus_sid"
        lease_path = self.td / "lease_sid.json"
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
            res = self._run_cli([
                "campaign", "execute",
                "--lease", str(lease_path),
                "--plan", str(self.plan_path),
                "--bus-root", str(bus_root),
                "--session-id", "exec-sess-42",
                "--secrets-dir", str(self.secrets_dir),
            ])
        env = json.loads(Path(res["queued_path"]).read_text(encoding="utf-8"))
        self.assertEqual(env["session_id"], "exec-sess-42")
        for bad_sid in (True, 123, ["a"]):
            bad_plan_path = self.td / "bad_plan.json"
            bad_plan_path.write_text(
                json.dumps(dict(self.plan_dict, session_id=bad_sid)),
                encoding="utf-8",
            )
            with mock.patch("time.time", return_value=FIXED_NOW_S):
                with self.assertRaises(ValueError):
                    ctl.main([
                        "campaign", "seal-lease",
                        "--snapshot", str(snap_path),
                        "--plan", str(bad_plan_path),
                        "--secrets-dir", str(self.secrets_dir),
                    ])

        # Overlong session_id (> 128 chars) must raise ValueError
        overlong = "s" * 129
        with self.assertRaises(ValueError):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id=overlong,
                now_ms=FIXED_NOW_MS,
            )
        with self.assertRaises(ValueError):
            ctl._resolve_campaign_session_id(overlong, {})

    def test_1024_unique_128_char_non_ascii_sessions_bounded(self) -> None:
        state_path = self.secrets_dir / "campaign_seq.json"
        prefix = "\u0645" * 120  # 2 UTF-8 bytes per char; 128 chars total with 8-digit suffix
        with mock.patch("os.fsync"):
            last_seq = 0
            for i in range(1024):
                sid = f"{prefix}{i:08d}"
                self.assertEqual(len(sid), 128)
                last_seq = ctl._next_campaign_seq(
                    self.secrets_dir,
                    target_nickname="s26",
                    session_id=sid,
                    now_ms=FIXED_NOW_MS,
                )
            self.assertLess(state_path.stat().st_size, ctl._CAMPAIGN_SEQ_READ_LIMIT)
            seq_1025 = ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id=f"{prefix}00001024",
                now_ms=FIXED_NOW_MS,
            )
        self.assertGreater(seq_1025, last_seq)
        self.assertLess(state_path.stat().st_size, ctl._CAMPAIGN_SEQ_READ_LIMIT)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "POSIX mkfifo required")
    def test_fifo_lock_refused_cleanly(self) -> None:
        lock_path = self.secrets_dir / ".campaign_seq.lock"
        if os.path.lexists(lock_path):
            lock_path.unlink()
        os.mkfifo(lock_path, 0o600)
        with self.assertRaises(PermissionError):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )

    def test_concurrent_next_campaign_seq_unique(self) -> None:
        def _worker(tid: int) -> list[int]:
            return [
                ctl._next_campaign_seq(
                    self.secrets_dir,
                    target_nickname="s26",
                    session_id=f"thr-{tid % 2}",
                    now_ms=FIXED_NOW_MS,
                )
                for _ in range(5)
            ]

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(8)))
        seqs = [val for batch in results for val in batch]
        self.assertEqual(len(seqs), 40)
        self.assertEqual(len(set(seqs)), 40)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_java_verifier_accepts_consecutive_cli_seal_lease_envelopes(self) -> None:
        snap_path = self.td / "snap_java.json"
        plan1_path = self.td / "plan_java_1.json"
        plan2_path = self.td / "plan_java_2.json"
        plan1_path.write_text(
            json.dumps({"campaign_id": "camp-seq-java-1", "steps": [{"cmd": "ping"}, {"cmd": "screenshot"}]}),
            encoding="utf-8",
        )
        plan2_path.write_text(
            json.dumps({"campaign_id": "camp-seq-java-2", "steps": [{"cmd": "ping"}, {"cmd": "screenshot"}]}),
            encoding="utf-8",
        )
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
                "--plan", str(plan1_path),
                "--secrets-dir", str(self.secrets_dir),
            ])
            out2 = self._run_cli([
                "campaign", "seal-lease",
                "--snapshot", str(snap_path),
                "--plan", str(plan2_path),
                "--secrets-dir", str(self.secrets_dir),
            ])

        env1 = out1["envelope_v3"]
        env2 = out2["envelope_v3"]
        self.assertGreater(env2["seq"], env1["seq"])

        stubs_dir = self.td / "java_stubs"
        (stubs_dir / "org/json").mkdir(parents=True)
        (stubs_dir / "org/json/JSONArray.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONArray {\n"
            "  private final List<Object> list = new ArrayList<>();\n"
            "  public int length() { return list.size(); }\n"
            "  public JSONArray put(Object v) { list.add(v); return this; }\n"
            "  public JSONObject optJSONObject(int i) {\n"
            "    Object v = (i >= 0 && i < list.size()) ? list.get(i) : null;\n"
            "    return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
            "  }\n"
            "  public JSONObject getJSONObject(int i) { return optJSONObject(i); }\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_dir / "org/json/JSONObject.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
            "  public JSONObject() {}\n"
            "  public JSONObject(String s) { parse(s.trim()); }\n"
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
            "  private void parse(String s) {\n"
            "    int[] i = new int[]{1}; ws(s, i);\n"
            "    while (i[0] < s.length() && s.charAt(i[0]) != '}') {\n"
            "      String k = str(s, i); ws(s, i); i[0]++; Object v = val(s, i); map.put(k, v); ws(s, i);\n"
            "      if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; ws(s, i); }\n"
            "    }\n"
            "  }\n"
            "  private static Object val(String s, int[] i) {\n"
            "    ws(s, i); char c = s.charAt(i[0]);\n"
            "    if (c == '\"') return str(s, i);\n"
            "    if (c == '{') {\n"
            "      int st = i[0], d = 0; boolean q = false;\n"
            "      while (i[0] < s.length()) {\n"
            "        char x = s.charAt(i[0]++);\n"
            "        if (x == '\"') q = !q;\n"
            "        else if (!q && x == '{') d++;\n"
            "        else if (!q && x == '}') { d--; if (d == 0) break; }\n"
            "        else if (q && x == '\\\\') i[0]++;\n"
            "      }\n"
            "      return new JSONObject(s.substring(st, i[0]));\n"
            "    }\n"
            "    if (c == '[') {\n"
            "      i[0]++; JSONArray a = new JSONArray(); ws(s, i);\n"
            "      while (s.charAt(i[0]) != ']') { a.put(val(s, i)); ws(s, i); if (s.charAt(i[0]) == ',') { i[0]++; ws(s, i); } }\n"
            "      i[0]++; return a;\n"
            "    }\n"
            "    int st = i[0]; while (i[0] < s.length() && \",}]\".indexOf(s.charAt(i[0])) < 0) i[0]++;\n"
            "    String t = s.substring(st, i[0]).trim();\n"
            "    if (\"true\".equals(t)) return Boolean.TRUE; if (\"false\".equals(t)) return Boolean.FALSE;\n"
            "    return Long.parseLong(t);\n"
            "  }\n"
            "  private static String str(String s, int[] i) {\n"
            "    ws(s, i); i[0]++; StringBuilder b = new StringBuilder();\n"
            "    while (i[0] < s.length()) {\n"
            "      char c = s.charAt(i[0]++);\n"
            "      if (c == '\"') return b.toString();\n"
            "      if (c == '\\\\') b.append(s.charAt(i[0]++)); else b.append(c);\n"
            "    }\n"
            "    throw new RuntimeException();\n"
            "  }\n"
            "  private static void ws(String s, int[] i) { while (i[0] < s.length() && Character.isWhitespace(s.charAt(i[0]))) i[0]++; }\n"
            "}\n",
            encoding="utf-8",
        )

        env1_file = self.td / "env1.json"
        env2_file = self.td / "env2.json"
        env1_file.write_text(json.dumps(env1), encoding="utf-8")
        env2_file.write_text(json.dumps(env2), encoding="utf-8")

        harness_java = self.td / "SeqRoundtripHarness.java"
        harness_java.write_text(
            f"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class SeqRoundtripHarness {{
    public static void main(String[] args) throws Exception {{
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier(
            "{self.vault['owner_hash']}",
            "{self.vault['owner_pub_spki_b64']}",
            64
        );
        byte[] key = hexToBytes("{self.vault['e2ee_master_key_hex']}");
        String env1Json = Files.readString(Paths.get(args[0]), StandardCharsets.UTF_8);
        String env2Json = Files.readString(Paths.get(args[1]), StandardCharsets.UTF_8);

        String open1 = verifier.verifyAndOpenV3Json(
            env1Json, key, "s26", "{self.mob_spki_sha}", {FIXED_NOW_MS + 500}L
        );
        String open2 = verifier.verifyAndOpenV3Json(
            env2Json, key, "s26", "{self.mob_spki_sha}", {FIXED_NOW_MS + 500}L
        );
        if (!open1.contains("camp-seq-java-1") || !open2.contains("camp-seq-java-2")) {{
            throw new AssertionError("Decrypted campaign_id mismatch");
        }}
        System.out.println("JAVA_SEQ_ROUNDTRIP_OK");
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

        repo_pkg = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
        classes_dir = compile_cached_java(
            [
                *sorted(stubs_dir.rglob("*.java")),
                repo_pkg / "SealedConfig.java",
                repo_pkg / "SwipeValidator.java",
                repo_pkg / "MobileCommandHints.java",
                repo_pkg / "ChaosEnvelopeVerifier.java",
                harness_java,
            ],
            extra_args=("-encoding", "UTF-8"),
        )
        run_proc = subprocess.run(
            [
                "java",
                "-cp",
                str(classes_dir),
                "org.automatest.chaoscontrol.SeqRoundtripHarness",
                str(env1_file),
                str(env2_file),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_proc.returncode, 0, run_proc.stderr)
        self.assertIn("JAVA_SEQ_ROUNDTRIP_OK", run_proc.stdout)

    def test_dir_fd_refuses_symlinked_secrets_dir_and_fifo_state(self) -> None:
        if os.name != "posix" or not hasattr(os, "mkfifo"):
            self.skipTest("POSIX symlink/FIFO test")

        # Symlinked secrets_dir refused via O_DIRECTORY | O_NOFOLLOW
        real_dir = self.td / "real_sec"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.td / "sym_sec"
        sym_dir.symlink_to(real_dir)
        with self.assertRaises(PermissionError):
            ctl._next_campaign_seq(
                sym_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )

        # FIFO at campaign_seq.json refused via anchored dir_fd open
        fifo_dir = self.td / "fifo_state_sec"
        fifo_dir.mkdir(mode=0o700)
        os.mkfifo(fifo_dir / "campaign_seq.json", 0o600)
        with self.assertRaises(PermissionError):
            ctl._next_campaign_seq(
                fifo_dir,
                target_nickname="s26",
                session_id="default",
                now_ms=FIXED_NOW_MS,
            )

    def test_explicit_max_seq_does_not_wedge_other_sessions_and_execute_seq_flag(self) -> None:
        max_seq = (1 << 63) - 1
        s_max = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-pinned-max",
            explicit_seq=max_seq,
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(s_max, max_seq)
        # Same session fails closed on auto-seq
        with self.assertRaises(OverflowError):
            ctl._next_campaign_seq(
                self.secrets_dir,
                target_nickname="s26",
                session_id="sess-pinned-max",
                now_ms=FIXED_NOW_MS,
            )
        # Independent session still auto-allocates cleanly
        s_other = ctl._next_campaign_seq(
            self.secrets_dir,
            target_nickname="s26",
            session_id="sess-other",
            now_ms=FIXED_NOW_MS,
        )
        self.assertGreaterEqual(s_other, FIXED_NOW_MS)
        self.assertLess(s_other, max_seq)

        # campaign execute --seq explicit override on mobile fallback
        runner = CampaignRunner()
        bus_root = self.td / "bus_exec_seq"
        lease_path = self.td / "lease_exec_seq.json"
        explicit_exec_seq = FIXED_NOW_MS + 99_999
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
            res = self._run_cli([
                "campaign", "execute",
                "--lease", str(lease_path),
                "--plan", str(self.plan_path),
                "--bus-root", str(bus_root),
                "--seq", str(explicit_exec_seq),
                "--session-id", "exec-explicit-sess",
                "--secrets-dir", str(self.secrets_dir),
            ])
        env = json.loads(Path(res["queued_path"]).read_text(encoding="utf-8"))
        self.assertEqual(env["seq"], explicit_exec_seq)
        self.assertEqual(env["session_id"], "exec-explicit-sess")


if __name__ == "__main__":
    unittest.main()
