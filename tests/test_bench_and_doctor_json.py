#!/usr/bin/env python3
"""#88 bench --json and doctor readiness booleans."""

from __future__ import annotations

import json
import subprocess
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class BenchAndDoctorJsonTests(unittest.TestCase):
    def test_ci_synthetic_bench_under_five_seconds(self) -> None:
        started = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "chaos_control.py"), "bench", "--ci-synthetic", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(REPO_ROOT),
        )
        elapsed = time.perf_counter() - started
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertLess(elapsed, 5.0)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertFalse(report["network"])
        self.assertFalse(report["api_keys"])
        self.assertEqual(report["metrics"]["hud_exclusion_pixel_leak_count"], 0)
        self.assertFalse(report["gates"]["gpu_woken"])
        self.assertTrue(report["ci_synthetic"])

    def test_default_bench_measures_capture_or_fails_closed(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "chaos_control.py"), "bench", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            cwd=str(REPO_ROOT),
        )
        report = json.loads(proc.stdout)
        self.assertFalse(report["ci_synthetic"])
        self.assertNotEqual(
            report["metrics"]["capture_1080p_ms"],
            {"p50": 1.5, "p95": 2.0, "p99": 2.0},
        )
        if report["ok"]:
            self.assertEqual(proc.returncode, 0)
            self.assertGreater(report["metrics"]["capture_1080p_ms"]["p50"], 0)
            self.assertEqual(report["metrics"]["hud_exclusion_pixel_leak_count"], 0)
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(report.get("error_code"), {"CAPTURE_UNAVAILABLE", "HUD_EXCLUSION_UNVERIFIED"})

    def test_doctor_json_readiness_booleans(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "chaos_control.py"),
                "doctor",
                "--json",
                "--skip-systemd",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=str(REPO_ROOT),
        )
        report = json.loads(proc.stdout)
        readiness = report["readiness"]
        for key in (
            "hud_capture_exclusion",
            "input_origin_discrimination",
            "wayland_portal_stream_ready",
            "audio_vad_ready",
            "gpu_vram_budget_ok",
            "spdx_worker_policy_ok",
        ):
            self.assertIn(key, readiness)
            self.assertIsInstance(readiness[key], bool)
        blob = proc.stdout.lower()
        self.assertNotIn("begin private", blob)


if __name__ == "__main__":
    unittest.main()
