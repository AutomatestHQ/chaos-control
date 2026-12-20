#!/usr/bin/env python3
"""#117 desktop.gpu_readiness telemetry and CPU-only VRAM sizer."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))


def _load():
    spec = importlib.util.spec_from_file_location("gpu_readiness", REPO_ROOT / "desktop-agent" / "gpu_readiness.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gpu = _load()


class GpuReadinessTests(unittest.TestCase):
    def test_readiness_never_wakes_gpu_and_sizer_gates(self) -> None:
        ready = gpu.gpu_readiness(telemetry={
            "vram_used_mib": 1200,
            "gpu_temp_c": 55,
            "resident_services": ["llama-coder:18080"],
        })
        self.assertTrue(ready["phase0_readonly"])
        self.assertFalse(ready["mutating"])
        self.assertFalse(ready["gpu_compute_woken"])
        self.assertEqual(ready["vram_budget_mib"], 4740)
        self.assertEqual(ready["thermal_state"], "OK")
        fit = gpu.size_local_model(weights_mib=2560, kv_cache_mib=200, threads=7, telemetry={
            "vram_used_mib": 100,
            "gpu_temp_c": 50,
        })
        self.assertTrue(fit["allowed"])
        self.assertTrue(fit["cpu_only_estimator"])
        paused = gpu.size_local_model(weights_mib=100, kv_cache_mib=10, telemetry={
            "vram_used_mib": 100,
            "gpu_temp_c": 90,
        })
        self.assertFalse(paused["allowed"])
        self.assertEqual(paused["thermal_state"], "PAUSE_THERMAL")
        aborted = gpu.gpu_readiness(telemetry={"vram_used_mib": 10, "gpu_temp_c": 95})
        self.assertEqual(aborted["thermal_state"], "ABORT_THERMAL")


if __name__ == "__main__":
    unittest.main()
