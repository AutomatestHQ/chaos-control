# SPDX-License-Identifier: MIT
"""Unit tests for core.fgs_shared_gpu_and_cu132_governor (Wave FGS-CTL-E1)."""

from __future__ import annotations

import unittest

from core.fgs_shared_gpu_and_cu132_governor import (
    APP_VERSION,
    APP_VERSION_CODE,
    LLAMA_MIB,
    MAX_APPROVALS,
    parse_cuda_version,
    plan,
)


class TestFgsSharedGpuAndCu132Governor(unittest.TestCase):
    def test_low_vram_and_abi_mismatch_blocks_v3_and_uses_cpu_onnx(self) -> None:
        p = plan(768)
        self.assertTrue(p["block_v3"])
        self.assertTrue(p["abi"])
        self.assertEqual(p["backend"], "cpu_onnx_v2.3.1")
        self.assertEqual(p["cap"], 0.0799)
        self.assertEqual(p["max_approvals"], MAX_APPROVALS)
        self.assertEqual(p["llama_mib"], LLAMA_MIB)
        self.assertEqual(p["app_version"], APP_VERSION)
        self.assertEqual(p["version_code"], APP_VERSION_CODE)

    def test_abi_mismatch_alone_still_falls_back_to_cpu_onnx(self) -> None:
        p = plan(2048, total=6144, tc="13.2", nc="12.8")
        self.assertTrue(p["block_v3"])
        self.assertTrue(p["abi"])
        self.assertEqual(p["backend"], "cpu_onnx_v2.3.1")
        self.assertEqual(p["reason"], "cuda_abi_mismatch")

    def test_sufficient_vram_and_matching_cuda_abi_allows_gpu_v3(self) -> None:
        p = plan(2048, total=6144, tc="12.8", nc="12.8")
        self.assertFalse(p["block_v3"])
        self.assertFalse(p["abi"])
        self.assertEqual(p["backend"], "gpu_v3.0")
        self.assertEqual(p["cap"], 0.5)
        self.assertEqual(p["reason"], "gpu_ready")

    def test_rejects_malformed_inputs_and_approval_overflow(self) -> None:
        self.assertEqual(parse_cuda_version("13.2.1"), (13, 2, 1))
        for bad in ("", "13", "13.2;rm", "13.2\u200b"):
            with self.assertRaises(ValueError):
                parse_cuda_version(bad)

        with self.assertRaises(ValueError):
            plan(7000, total=6144)
        with self.assertRaises(ValueError):
            plan(512, total=0)
        with self.assertRaises(ValueError):
            plan(float("nan"))
        with self.assertRaises(ValueError):
            plan(True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            plan(768, approvals_requested=2)


if __name__ == "__main__":
    unittest.main()
