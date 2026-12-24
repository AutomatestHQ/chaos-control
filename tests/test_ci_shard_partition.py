#!/usr/bin/env python3
"""#79 CI velocity: sharded runner partitions every module exactly once and fails closed."""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER = REPO_ROOT / "scripts" / "ci" / "run_unittest_parallel.py"


def _load():
    spec = importlib.util.spec_from_file_location("run_unittest_parallel", RUNNER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["run_unittest_parallel"] = mod
    spec.loader.exec_module(mod)
    return mod


rup = _load()


class CiShardPartitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.modules = rup._modules(REPO_ROOT / "tests")
        self.durations = rup.load_durations()
        self.units = rup.build_units(self.modules, self.durations)

    def test_every_unit_in_exactly_one_shard(self) -> None:
        for n in range(1, 7):
            shards = rup.shard_units(self.units, n)
            flat = [u for s in shards for u in s]
            self.assertEqual(sorted(flat, key=lambda u: u.label), sorted(self.units, key=lambda u: u.label))
            self.assertEqual(len(flat), len(set(flat)))
            self.assertEqual({u.module for u in flat}, set(self.modules))

    def test_partition_is_deterministic(self) -> None:
        a = rup.shard_units(self.units, 4)
        b = rup.shard_units(list(reversed(self.units)), 4)
        self.assertEqual([[u.label for u in s] for s in a], [[u.label for u in s] for s in b])

    def test_split_entries_name_real_test_methods(self) -> None:
        for mod, names in self.durations["split"].items():
            path = REPO_ROOT / (mod.replace(".", "/") + ".py")
            self.assertTrue(path.is_file(), mod)
            src = path.read_text(encoding="utf-8")
            for name in names:
                self.assertRegex(src, rf"def {re.escape(name)}\(", f"{mod}.{name}")

    def test_each_module_has_one_rest_unit(self) -> None:
        for mod in self.modules:
            rest = [u for u in self.units if u.module == mod and not u.only]
            self.assertEqual(len(rest), 1, mod)

    def test_stale_split_entry_fails_closed(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUNNER), "--child", "tests.test_ci_shard_partition", "--only", "test_does_not_exist"],
            capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=60,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertIn("STALE_SPLIT_ENTRY", proc.stderr)

    def test_bad_shard_spec_rejected(self) -> None:
        for spec in ("0/4", "5/4", "1/0"):
            with self.assertRaises(Exception):
                rup._parse_shard(spec)

    def test_workflow_runs_four_shards_and_keeps_required_check_names(self) -> None:
        wf = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("--shard ${{ matrix.shard }}/4", wf)
        self.assertIn("shard: [1, 2, 3, 4]", wf)
        self.assertIn("name: CWE-798 Zero-PII, Py ${{ matrix.python-version }}, Relay, Zero-Trust & API 35 APK Tests", wf)
        self.assertIn("timeout-minutes", wf)

    def test_parallel_units_isolate_session_lock_overlay_and_hud_state(self) -> None:
        captured_envs: list[dict[str, str]] = []

        def fake_run(_cmd, **kwargs):
            captured_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(_cmd, 0, stdout="Ran 1 test in 0.001s\n\nOK\n", stderr="")

        with mock.patch.dict(
            os.environ,
            {
                "CHAOS_SESSION_LOCK_DIR": "/tmp/shared-locks",
                "CHAOS_CONTROL_OVERLAY_DIR": "/tmp/shared-overlay",
                "CHAOS_CONTROL_HUD_STATUS_FILE": "/tmp/shared-hud.json",
            },
            clear=False,
        ), mock.patch.object(rup.subprocess, "run", side_effect=fake_run):
            _, rc1, _ = rup._run_unit(rup.Unit("tests.test_a"), 1)
            _, rc2, _ = rup._run_unit(rup.Unit("tests.test_b"), 1)

        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(len(captured_envs), 2)
        for key, forbidden in (
            ("CHAOS_SESSION_LOCK_DIR", "/tmp/shared-locks"),
            ("CHAOS_CONTROL_OVERLAY_DIR", "/tmp/shared-overlay"),
            ("CHAOS_CONTROL_HUD_STATUS_FILE", "/tmp/shared-hud.json"),
        ):
            self.assertNotEqual(captured_envs[0][key], forbidden)
            self.assertNotEqual(captured_envs[1][key], forbidden)
            self.assertNotEqual(captured_envs[0][key], captured_envs[1][key])


if __name__ == "__main__":
    unittest.main()
