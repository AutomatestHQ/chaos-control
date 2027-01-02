# SPDX-License-Identifier: MIT
"""Unit tests for dory2_looped_runtime_and_vram_fence (DRY-CTL-E1)."""
from __future__ import annotations

import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

from core import dory2_looped_runtime_and_vram_fence as fence


class TestDory2LoopedRuntimeFence(unittest.TestCase):
    def test_valid_sibling_launch_within_4740_vram_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = pathlib.Path(td) / "llama-server-dory2"
            bin_p.write_text("#!/bin/sh\n", encoding="utf-8")
            res = fence.validate_looped_runtime_launch(
                binary_path=str(bin_p),
                allowed_runtime_roots=[td],
                bind_host="127.0.0.1",
                weights_mib=2612.0,
                kv_mib=426.3,
                gdp_state_mib=18.3,
                gpu_temp_c=74,
                loops=2,
                conditioning_max_loops=4,
                kv_mode="last_loop",
            )
            self.assertTrue(res["ok"])
            self.assertEqual((res["app_version"], res["app_version_code"], res["max_approvals"]), ("4.0.3", 38, 1))
            self.assertLessEqual(res["total_vram_mib"], 4740)

    def test_blocks_bf16_vram_overflow_non_loopback_kv_injection_and_per_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = pathlib.Path(td) / "llama-server-dory2"
            bin_p.write_text("#!/bin/sh\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="0.0.0.0",
                    weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                )
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                    weights_mib=7861.7, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                )
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                    weights_mib=2612.0, kv_mib=554.6, gdp_state_mib=44.6, gpu_temp_c=70,
                    loops=4, conditioning_max_loops=4, kv_mode="per_loop",
                )
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                    weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=1, conditioning_max_loops=4, kv_mode="last_loop,evil=1",
                )
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                    weights_mib=float("nan"), kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                )

    def test_hopper_triton_371_fla_tilelang_guard_and_symlink_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = pathlib.Path(td) / "llama-server-dory2"
            bin_p.write_text("#!/bin/sh\n", encoding="utf-8")
            ok = fence.validate_looped_runtime_launch(
                binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=91,
                loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                gpu_arch="hopper", triton_version=(3, 7, 1), env={},
            )
            self.assertEqual((ok["FLA_TILELANG"], ok["thermal_action"]), ("0", "pause"))
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                    weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                    gpu_arch="hopper", triton_version=(3, 7, 1), env={"FLA_TILELANG": "1"},
                )
            if os.name == "posix":
                sym_p = pathlib.Path(td) / "sym-llama"
                sym_p.symlink_to(bin_p)
                with self.assertRaises(ValueError):
                    fence.validate_looped_runtime_launch(
                        binary_path=str(sym_p), allowed_runtime_roots=[td], bind_host="127.0.0.1",
                        weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                        loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                    )
                # External symlink dir pointing into allowed_runtime_roots must be rejected.
                with tempfile.TemporaryDirectory() as ext_td:
                    ext_link = pathlib.Path(ext_td) / "into_root"
                    ext_link.symlink_to(td)
                    with self.assertRaises(ValueError):
                        fence.validate_looped_runtime_launch(
                            binary_path=str(ext_link / "llama-server-dory2"),
                            allowed_runtime_roots=[td],
                            bind_host="127.0.0.1",
                            weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                            loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                        )
                # Raw '..' traversal (including <symlink>/..) must be rejected before abspath.
                with self.assertRaises(ValueError):
                    fence.validate_looped_runtime_launch(
                        binary_path=os.path.join(td, "sub", "..", "llama-server-dory2"),
                        allowed_runtime_roots=[td],
                        bind_host="127.0.0.1",
                        weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                        loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                    )
                # POSIX FIFO binary must be rejected non-blockingly.
                fifo_bin = pathlib.Path(td) / "fifo-llama"
                os.mkfifo(fifo_bin)
                with self.assertRaises(ValueError):
                    fence.validate_looped_runtime_launch(
                        binary_path=str(fifo_bin),
                        allowed_runtime_roots=[td],
                        bind_host="127.0.0.1",
                        weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                        loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                    )
            # Mocked Windows FILE_ATTRIBUTE_REPARSE_POINT must be rejected.
            fake_st = mock.MagicMock()
            fake_st.st_mode = stat.S_IFREG | 0o600
            fake_st.st_file_attributes = fence._FILE_ATTRIBUTE_REPARSE_POINT
            with mock.patch("os.lstat", return_value=fake_st):
                with self.assertRaises(ValueError):
                    fence.validate_looped_runtime_launch(
                        binary_path=str(bin_p),
                        allowed_runtime_roots=[td],
                        bind_host="127.0.0.1",
                        weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                        loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                    )
            # Bare str allowed_runtime_roots must be rejected.
            with self.assertRaises(ValueError):
                fence.validate_looped_runtime_launch(
                    binary_path=str(bin_p), allowed_runtime_roots=td,  # type: ignore[arg-type]
                    bind_host="127.0.0.1",
                    weights_mib=2612.0, kv_mib=222.0, gdp_state_mib=18.3, gpu_temp_c=70,
                    loops=2, conditioning_max_loops=4, kv_mode="last_loop",
                )

    def test_openmdw_provenance_verifier(self) -> None:
        good = fence.verify_openmdw_provenance(
            license_id="OpenMDW-1.1",
            sha256_hex="a" * 64,
            dataset_refs=["permissive/open-corpus"],
        )
        self.assertTrue(good["ok"])

        bad = fence.verify_openmdw_provenance(
            license_id="CC-BY-NC-4.0",
            sha256_hex="not-a-sha",
            dataset_refs=["nvidia/nemotron-post-training-v3"],
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(len(bad["reasons"]), 3)

        bad_str_ds = fence.verify_openmdw_provenance(
            license_id="OpenMDW-1.1",
            sha256_hex="a" * 64,
            dataset_refs="nvidia/nemotron-post-training-v3",  # type: ignore[arg-type]
        )
        self.assertFalse(bad_str_ds["ok"])
        self.assertIn("INVALID_DATASET_REFS", bad_str_ds["reasons"])


if __name__ == "__main__":
    unittest.main()
