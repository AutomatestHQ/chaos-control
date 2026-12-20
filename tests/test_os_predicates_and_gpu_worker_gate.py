#!/usr/bin/env python3
"""#86 OsPredicate verifier and VRAM-gated local worker bridge."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))

from core.os_predicates import evaluate_predicate, verify_action_witness


def _load_workers():
    spec = importlib.util.spec_from_file_location("local_gpu_workers", REPO_ROOT / "desktop-agent" / "local_gpu_workers.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


workers = _load_workers()


class OsPredicateGpuGateTests(unittest.TestCase):
    def test_os_predicate_zero_cuda(self) -> None:
        row = evaluate_predicate("FocusChanged", {"focus_owner": "a"}, {"focus_owner": "b"})
        self.assertTrue(row["changed"])
        self.assertFalse(row["cuda"])
        self.assertEqual(row["vram_mib"], 0)
        witnessed = verify_action_witness({"focus_owner": "a"}, {"focus_owner": "a"})
        self.assertFalse(witnessed["ok"])

    def test_license_origin_vram_thermal_fail_closed(self) -> None:
        rejected = workers.evaluate_worker_request(
            model_id="SteelmanLabs/Dexter-1-0.8B",
            license_id="OmAI-1.0",
            telemetry={"vram_used_mib": 0, "gpu_temp_c": 40},
        )
        self.assertEqual(rejected["error_code"], "SPDX_BLOCKED")
        remote = workers.evaluate_worker_request(
            model_id="SteelmanLabs/Dexter-1-0.8B",
            license_id="Apache-2.0",
            trust_remote_code=True,
            telemetry={"vram_used_mib": 0, "gpu_temp_c": 40},
        )
        self.assertEqual(remote["error_code"], "TRUST_REMOTE_CODE_FORBIDDEN")
        with self.assertRaises(PermissionError):
            workers.evaluate_worker_request(
                model_id="SteelmanLabs/Dexter-1-0.8B",
                license_id="Apache-2.0",
                headers={"Origin": "https://evil.example"},
                telemetry={"vram_used_mib": 0, "gpu_temp_c": 40},
            )
        hot = workers.evaluate_worker_request(
            model_id="Qwen/Qwen3-VL-2B-Instruct",
            license_id="Apache-2.0",
            telemetry={"vram_used_mib": 100, "gpu_temp_c": 91},
        )
        self.assertEqual(hot["error_code"], "PAUSE_THERMAL")
        abort = workers.evaluate_worker_request(
            model_id="Qwen/Qwen3-VL-2B-Instruct",
            license_id="Apache-2.0",
            telemetry={"vram_used_mib": 100, "gpu_temp_c": 96},
        )
        self.assertEqual(abort["error_code"], "ABORT_THERMAL")
        over = workers.evaluate_worker_request(
            model_id="SteelmanLabs/Dexter-1-0.8B",
            license_id="Apache-2.0",
            telemetry={"vram_used_mib": 2000, "gpu_temp_c": 40},
        )
        self.assertEqual(over["error_code"], "VRAM_BUDGET_EXCEEDED")
        ok = workers.evaluate_worker_request(
            model_id="Qwen/Qwen3-VL-2B-Instruct",
            license_id="Apache-2.0",
            telemetry={"vram_used_mib": 100, "gpu_temp_c": 40},
        )
        self.assertTrue(ok["ok"])
        self.assertFalse(ok["gpu_compute_woken"])
        self.assertFalse(ok["dispatch"])
        with tempfile.TemporaryDirectory() as td:
            sock = Path(td) / "gpu.sock"
            sock.write_text("x", encoding="utf-8")
            os.chmod(sock, 0o666)
            with self.assertRaises(PermissionError):
                workers.assert_ipc_secure(sock)


if __name__ == "__main__":
    unittest.main()
