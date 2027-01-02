# SPDX-License-Identifier: MIT
"""Unit tests for ChaosControl v4.1 LastKV vLLM overlay and VRAM guard (LKV-CTL-E1)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from core import lastkv_vllm_overlay_and_vram_admission_guard as guard


class TestLastKvWorkstationGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = guard.load_denylist_policy()

    def test_admits_compact_clean_loopback_runtime(self) -> None:
        for host in ("127.0.0.1", "localhost", "::1"):
            res = guard.evaluate_lastkv_workstation_admission(
                bind_host=host,
                argv=["llama-server", "--ctx-size", "32768"],
                site_packages_markers=[],
                gpu_weights_mib=2400.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=320.0,
                model_id="Qwen/Qwen3-4B-Instruct",
                spdx_license="Apache-2.0",
            )
            self.assertTrue(res["admitted"], f"expected admit for {host}, got {res['reasons']}")
            self.assertEqual(
                (res["app_version"], res["app_version_code"], res["max_approvals"]),
                ("4.0.3", 38, 1),
            )
            self.assertEqual(res["thermal_state"], "run")

    def test_blocks_oversized_gpu_vram_and_cpu_ple_ram(self) -> None:
        model_slug = "/".join(["ZefanCai", "LastKV-Qwen4-Preview"])
        res = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["vllm", "serve", model_slug],
            site_packages_markers=[],
            gpu_weights_mib=20480.0,
            cpu_ngram_ple_mib=41984.0,
            donor_kv_mib=512.0,
            spdx_license="Apache-2.0",
        )
        self.assertFalse(res["admitted"])
        self.assertTrue(any("VRAM_BUDGET_EXCEEDED" in r for r in res["reasons"]))
        self.assertTrue(any("CPU_PLE_NGRAM_RAM_EXCEEDED" in r for r in res["reasons"]))

    def test_vram_exact_boundary_prevents_rounding_bypass(self) -> None:
        exact = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=4000.0,
            cpu_ngram_ple_mib=24576.0,
            donor_kv_mib=296.0,
            tile_scratch_mib=64.0,
            cuda_context_mib=380.0,
        )
        self.assertTrue(exact["admitted"])
        self.assertEqual(exact["total_vram_mib"], 4740.0)

        over_eps = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=4000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=296.004,
            tile_scratch_mib=64.0,
            cuda_context_mib=380.0,
        )
        self.assertFalse(over_eps["admitted"])
        self.assertTrue(any("VRAM_BUDGET_EXCEEDED" in r for r in over_eps["reasons"]))

    def test_blocks_vllm_monkey_patch_and_remote_code_flag_from_json_denylist(self) -> None:
        blocked_cli = next(c for c in sorted(self.policy.blocked_cli_commands) if "-" in c)
        blocked_flag = next(f for f in sorted(self.policy.blocked_flags) if f.startswith("--") and "-" in f[2:])
        res = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=[blocked_cli, "--apply", blocked_flag],
            site_packages_markers=["kv_cache_layout.py.orig_before_lastkv", ".lastkv_patch_manifest.json"],
            gpu_weights_mib=1200.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=128.0,
        )
        self.assertFalse(res["admitted"])
        self.assertIn("LASTKV_PATCH_VLLM_CLI_BLOCKED", res["reasons"])
        self.assertIn("TRUST_REMOTE_CODE_BLOCKED", res["reasons"])
        self.assertEqual(sum("TAMPERED_SITE_PACKAGES_DETECTED" in r for r in res["reasons"]), 2)

    def test_blocks_obfuscated_argv_encoding_and_control_chars(self) -> None:
        blocked_flag = next(f for f in sorted(self.policy.blocked_flags) if f.startswith("--") and "-" in f[2:])
        blocked_cli = next(c for c in sorted(self.policy.blocked_cli_commands) if "-" in c)

        # Path-prefixed CLI + uppercase flag + value suffix
        res_upper = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=[f"/usr/local/bin/{blocked_cli}.exe", f"{blocked_flag.upper()}=true"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
        )
        self.assertFalse(res_upper["admitted"])
        self.assertIn("LASTKV_PATCH_VLLM_CLI_BLOCKED", res_upper["reasons"])
        self.assertIn("TRUST_REMOTE_CODE_BLOCKED", res_upper["reasons"])

        # Percent-encoded flag
        encoded_flag = "%2d%2d" + blocked_flag[2:]
        res_pct = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["vllm", encoded_flag],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
        )
        self.assertFalse(res_pct["admitted"])
        self.assertIn("TRUST_REMOTE_CODE_BLOCKED", res_pct["reasons"])

        # >6 rounds of nested percent-encoding rejected fail-closed
        nested = "x"
        for _ in range(8):
            nested = nested.replace("%", "%25").replace("x", "%78")
        res_depth = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server", nested],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
        )
        self.assertFalse(res_depth["admitted"])
        self.assertIn("EXCESSIVE_ENCODING_DEPTH_BLOCKED", res_depth["reasons"])

        # Unicode Cf / U+034F / Cc injection in argv & markers
        for bad_tok in ("srv\u034f", "srv\u200b", "srv\x07", "srv%00"):
            res_cf = guard.evaluate_lastkv_workstation_admission(
                bind_host="127.0.0.1",
                argv=[bad_tok],
                site_packages_markers=[bad_tok],
                gpu_weights_mib=1000.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=100.0,
            )
            self.assertFalse(res_cf["admitted"])
            self.assertIn("OBFUSCATED_ARGV_ENTRY_BLOCKED", res_cf["reasons"])
            self.assertIn("OBFUSCATED_SITE_PACKAGES_MARKER", res_cf["reasons"])

    def test_blocks_fp8_on_sm86_and_non_loopback(self) -> None:
        res = guard.evaluate_lastkv_workstation_admission(
            bind_host="0.0.0.0",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1500.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_sm="sm_86",
            kv_dtype="fp8",
        )
        self.assertFalse(res["admitted"])
        self.assertTrue(any("NON_LOOPBACK_BIND_FORBIDDEN" in r for r in res["reasons"]))
        self.assertTrue(any("UNSUPPORTED_KV_DTYPE_ON_SM86" in r for r in res["reasons"]))

    def test_blocks_noncanonical_hosts_unknown_dtype_and_bad_sm(self) -> None:
        for bad_host in ("0177.0.0.1", "127.1", " 127.0.0.1", "127.0.0.1\n", "169.254.169.254", "::"):
            res = guard.evaluate_lastkv_workstation_admission(
                bind_host=bad_host,
                argv=["server"],
                site_packages_markers=[],
                gpu_weights_mib=1000.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=100.0,
            )
            self.assertFalse(res["admitted"])
            self.assertTrue(any("NON_LOOPBACK_BIND_FORBIDDEN" in r for r in res["reasons"]))

        res_bad_sm = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_sm="sm_bad",
            kv_dtype="custom_quant",
        )
        self.assertFalse(res_bad_sm["admitted"])
        self.assertTrue(any("INVALID_GPU_SM" in r for r in res_bad_sm["reasons"]))
        self.assertTrue(any("UNSUPPORTED_KV_DTYPE" in r for r in res_bad_sm["reasons"]))

        # sm_90 allows fp8, still blocks nvfp4
        res_sm90_fp8 = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_sm="sm_90",
            kv_dtype="fp8",
        )
        self.assertTrue(res_sm90_fp8["admitted"])

        res_sm90_fp4 = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_sm="sm_90",
            kv_dtype="nvfp4",
        )
        self.assertFalse(res_sm90_fp4["admitted"])
        self.assertTrue(any("UNSUPPORTED_KV_DTYPE_ON_SM" in r for r in res_sm90_fp4["reasons"]))

    def test_thermal_pause_abort_and_approval_cap(self) -> None:
        res_pause = guard.evaluate_lastkv_workstation_admission(
            bind_host="localhost",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_temp_c=91.0,
            approvals_requested=1,
        )
        self.assertTrue(res_pause["admitted"])
        self.assertEqual(res_pause["thermal_state"], "pause")

        res_abort = guard.evaluate_lastkv_workstation_admission(
            bind_host="localhost",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            gpu_temp_c=96.0,
            approvals_requested=2,
        )
        self.assertFalse(res_abort["admitted"])
        self.assertIn("APPROVAL_BUDGET_EXCEEDED", res_abort["reasons"])
        self.assertIn("THERMAL_ABORT:96.0C", res_abort["reasons"])

    def test_rejects_nan_inf_negative_and_bool_numeric_bypass(self) -> None:
        res_nan = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["server"],
            site_packages_markers=[],
            gpu_weights_mib=float("nan"),
            cpu_ngram_ple_mib=float("inf"),
            donor_kv_mib=-500.0,
            gpu_temp_c=float("nan"),
            approvals_requested=True,  # type: ignore[arg-type]
        )
        self.assertFalse(res_nan["admitted"])
        self.assertIn("INVALID_APPROVALS_REQUESTED", res_nan["reasons"])
        self.assertIn("INVALID_NUMERIC_INPUT:gpu_weights_mib", res_nan["reasons"])
        self.assertIn("INVALID_NUMERIC_INPUT:donor_kv_mib", res_nan["reasons"])
        self.assertIn("INVALID_NUMERIC_INPUT:cpu_ngram_ple_mib", res_nan["reasons"])
        self.assertIn("INVALID_NUMERIC_INPUT:gpu_temp_c", res_nan["reasons"])
        self.assertIsNone(res_nan["total_vram_mib"])
        self.assertEqual(res_nan["thermal_state"], "unknown")

    def test_blocks_quarantined_models_and_spdx_licenses_with_delimiters(self) -> None:
        blocked_model = sorted(self.policy.blocked_models)[0]
        res_m = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv=["vllm", "serve", blocked_model.upper()],
            site_packages_markers=[],
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
            model_id=blocked_model,
        )
        self.assertFalse(res_m["admitted"])
        self.assertTrue(any("BLOCKED_MODEL_QUARANTINED" in r for r in res_m["reasons"]))

        # Non-alnum SPDX delimiters, space-separated license names, and empty/obfuscated licenses
        blocked_lic = sorted(self.policy.blocked_licenses)[0]
        for lic_expr in (
            f"MIT/{blocked_lic}",
            f"MIT; {blocked_lic.upper()}",
            f"MIT OR ({blocked_lic.replace('-', '_')})",
            "MiniMax H3 Community License Agreement",
            "MIT+GPLv3",
            "",
            "MIT\u034f",
        ):
            res_l = guard.evaluate_lastkv_workstation_admission(
                bind_host="127.0.0.1",
                argv=["server"],
                site_packages_markers=[],
                gpu_weights_mib=1000.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=100.0,
                spdx_license=lic_expr,
            )
            self.assertFalse(res_l["admitted"], f"expected block for license {lic_expr!r}")

        # Permissive licenses including LGPL-2.1-only must NOT false-positive
        for ok_lic in ("MIT", "Apache-2.0", "BSD-3-Clause", "LGPL-2.1-only"):
            res_ok = guard.evaluate_lastkv_workstation_admission(
                bind_host="127.0.0.1",
                argv=["server"],
                site_packages_markers=[],
                gpu_weights_mib=1000.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=100.0,
                spdx_license=ok_lic,
            )
            self.assertTrue(res_ok["admitted"], f"unexpected block for {ok_lic}: {res_ok['reasons']}")

    def test_denylist_json_fail_closed_on_missing_tampered_symlink_or_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Missing file
            missing = root / "missing.json"
            res_missing = guard.evaluate_lastkv_workstation_admission(
                bind_host="127.0.0.1",
                argv=["server"],
                site_packages_markers=[],
                gpu_weights_mib=1000.0,
                cpu_ngram_ple_mib=0.0,
                donor_kv_mib=100.0,
                denylist_path=missing,
                denylist_allowed_root=root,
            )
            self.assertFalse(res_missing["admitted"])
            self.assertTrue(any("DENYLIST_POLICY_FAILED_CLOSED" in r for r in res_missing["reasons"]))

            # 2. Tampered digest
            valid_payload = json.loads(guard.DEFAULT_DENYLIST_PATH.read_text(encoding="utf-8"))
            custom = root / "custom.json"
            custom.write_text(json.dumps(valid_payload), encoding="utf-8")
            wrong_sha = "0" * 64
            with self.assertRaises(guard.DenylistPolicyError) as ctx:
                guard.load_denylist_policy(
                    denylist_path=custom,
                    allowed_root=root,
                    expected_sha256=wrong_sha,
                )
            self.assertEqual(ctx.exception.code, "POLICY_DIGEST_MISMATCH")

            # 3. CRLF normalization preserves exact digest match
            crlf_file = root / "crlf.json"
            lf_bytes = guard.DEFAULT_DENYLIST_PATH.read_bytes().replace(b"\r\n", b"\n")
            crlf_file.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))
            loaded_crlf = guard.load_denylist_policy(
                denylist_path=crlf_file,
                allowed_root=root,
                expected_sha256=hashlib.sha256(lf_bytes).hexdigest(),
            )
            self.assertEqual(loaded_crlf.sha256, guard.DEFAULT_DENYLIST_SHA256)

            # 4. Duplicate JSON keys rejected
            dup_file = root / "dup.json"
            dup_file.write_text(
                '{"blocked_flags":["a"],"BLOCKED_FLAGS":["b"],"denylist":["c"],"blocked_models":["d"],"blocked_licenses":["e"]}',
                encoding="utf-8",
            )
            with self.assertRaises(guard.DenylistPolicyError) as ctx_dup:
                guard.load_denylist_policy(denylist_path=dup_file, allowed_root=root)
            self.assertEqual(ctx_dup.exception.code, "POLICY_DUPLICATE_KEY")

            # 5. Schema mismatch (empty list / extra key)
            bad_schema = root / "bad_schema.json"
            bad_schema.write_text(
                json.dumps({"blocked_flags": [], "denylist": ["a"], "blocked_models": ["b"], "blocked_licenses": ["c"]}),
                encoding="utf-8",
            )
            with self.assertRaises(guard.DenylistPolicyError):
                guard.load_denylist_policy(denylist_path=bad_schema, allowed_root=root)

            # 6. Raw '..' path traversal rejected
            with self.assertRaises(guard.DenylistPolicyError) as ctx_trav:
                guard.load_denylist_policy(
                    denylist_path=root / "sub" / ".." / "custom.json",
                    allowed_root=root,
                )
            self.assertEqual(ctx_trav.exception.code, "POLICY_PATH_TRAVERSAL")

            # 7. Symlink rejected
            if os.name == "posix":
                sym = root / "link.json"
                sym.symlink_to(custom)
                with self.assertRaises(guard.DenylistPolicyError):
                    guard.load_denylist_policy(denylist_path=sym, allowed_root=root)

    def test_rejects_string_passed_as_argv_or_markers(self) -> None:
        res = guard.evaluate_lastkv_workstation_admission(
            bind_host="127.0.0.1",
            argv="llama-server",  # type: ignore[arg-type]
            site_packages_markers=".lastkv_patch_manifest.json",  # type: ignore[arg-type]
            gpu_weights_mib=1000.0,
            cpu_ngram_ple_mib=0.0,
            donor_kv_mib=100.0,
        )
        self.assertFalse(res["admitted"])
        self.assertIn("INVALID_ARGV", res["reasons"])
        self.assertIn("INVALID_SITE_PACKAGES_MARKERS", res["reasons"])


if __name__ == "__main__":
    unittest.main()
