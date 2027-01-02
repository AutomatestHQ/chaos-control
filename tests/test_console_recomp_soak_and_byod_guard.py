# SPDX-License-Identifier: MIT
"""Unit tests for core.console_recomp_soak_and_byod_guard."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from unittest import mock

from core.console_recomp_soak_and_byod_guard import (
    HOST_THERMAL_MAX_C,
    HOST_VRAM_CEILING_MIB,
    MAX_APPROVALS,
    PHASE0_APPROVALS_REQUIRED,
    plan_pid_safe_soak_teardown,
    scrub_and_gate_recomp_queue_payload,
    validate_single_file_patch_target,
)


class TestConsoleRecompSoakAndByodGuard(unittest.TestCase):
    def test_constants(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(PHASE0_APPROVALS_REQUIRED, 0)
        self.assertEqual(HOST_VRAM_CEILING_MIB, 4740)
        self.assertEqual(HOST_THERMAL_MAX_C, 90.0)

    def test_pid_safe_teardown_filters_zombies_and_rejects_bad_bounds(self) -> None:
        plan = plan_pid_safe_soak_teardown(
            4200,
            [
                {"pid": 4201, "pgid": 4200, "state": "S"},
                {"pid": 4202, "pgid": 4200, "state": "Z"},
                {"pid": 9999, "pgid": 9998, "state": "R"},
            ],
            vram_mib=3200,
            thermal_c=72.5,
        )
        self.assertTrue(plan["kill_pgid_before_wait"])
        self.assertFalse(plan["shell"])
        self.assertEqual(plan["live_target_pids"], [4201])
        self.assertEqual(plan["skipped_zombie_pids"], [4202])
        self.assertTrue(plan["host_safe"])

        with self.assertRaises(ValueError):
            plan_pid_safe_soak_teardown(True, [])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            plan_pid_safe_soak_teardown(4200, [], thermal_c=float("nan"))

    def test_single_file_patch_target_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Simulate a parent dir named "runner" (like GitHub Actions /home/runner) to verify zero false positives.
            ci_like = os.path.join(td, "runner", "work")
            root = os.path.join(ci_like, "runtime")
            os.makedirs(root)
            target = os.path.join(root, "patch_target.cpp")
            with open(target, "w", encoding="utf-8") as f:
                f.write("// ok\n")
            with open(target + ".orig", "w", encoding="utf-8") as f:
                f.write("// orig\n")

            ok_res = validate_single_file_patch_target(target, root)
            self.assertTrue(ok_res["ok"], ok_res)

            if os.name == "posix":
                # Symlink escape rejected.
                outside = os.path.join(td, "outside.cpp")
                with open(outside, "w", encoding="utf-8") as f:
                    f.write("// outside\n")
                link = os.path.join(root, "escape.cpp")
                os.symlink(outside, link)
                sym_res = validate_single_file_patch_target(link, root, require_backup=False)
                self.assertFalse(sym_res["ok"])
                self.assertIn("symlink_target_rejected", sym_res["errors"])
                self.assertIn("target_outside_allowed_root", sym_res["errors"])

                # Intermediate symlink directory escape rejected.
                outside_dir = os.path.join(td, "out_dir")
                os.makedirs(outside_dir)
                out_child = os.path.join(outside_dir, "child.cpp")
                with open(out_child, "w", encoding="utf-8") as f:
                    f.write("// child\n")
                dir_link = os.path.join(root, "sub_link")
                os.symlink(outside_dir, dir_link)
                inter_res = validate_single_file_patch_target(
                    os.path.join(dir_link, "child.cpp"), root, require_backup=False
                )
                self.assertFalse(inter_res["ok"])
                self.assertIn("symlink_target_rejected", inter_res["errors"])
                self.assertFalse(inter_res["nofollow_ok"])

                # Allowed root accessed via symlink alias still detects internal symlink dir.
                root_alias = os.path.join(td, "root_alias")
                os.symlink(root, root_alias)
                alias_inter = validate_single_file_patch_target(
                    os.path.join(root_alias, "sub_link", "child.cpp"), root_alias, require_backup=False
                )
                self.assertFalse(alias_inter["ok"])
                self.assertIn("symlink_target_rejected", alias_inter["errors"])

                # POSIX FIFO rejected non-blockingly.
                fifo_path = os.path.join(root, "fifo_target.cpp")
                os.mkfifo(fifo_path)
                fifo_res = validate_single_file_patch_target(fifo_path, root, require_backup=False)
                self.assertFalse(fifo_res["ok"])
                self.assertFalse(fifo_res["nofollow_ok"])

            # Mocked Windows reparse point rejected.
            fake_st = mock.MagicMock()
            fake_st.st_mode = stat.S_IFREG | 0o600
            fake_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            with mock.patch("os.lstat", return_value=fake_st):
                rep_res = validate_single_file_patch_target(target, root, require_backup=False)
                self.assertFalse(rep_res["ok"])
                self.assertIn("symlink_target_rejected", rep_res["errors"])

            # Header and generated runner/ paths blocked.
            hdr = os.path.join(root, "types.hpp")
            with open(hdr, "w", encoding="utf-8") as f:
                f.write("// hdr\n")
            hdr_res = validate_single_file_patch_target(hdr, root, require_backup=False)
            self.assertIn("header_file_patch_blocked", hdr_res["errors"])

            runner_dir = os.path.join(root, "runner")
            os.makedirs(runner_dir)
            rfile = os.path.join(runner_dir, "gen.cpp")
            with open(rfile, "w", encoding="utf-8") as f:
                f.write("// gen\n")
            run_res = validate_single_file_patch_target(rfile, root, require_backup=False)
            self.assertIn("generated_runner_path_blocked", run_res["errors"])

            # Raw '..' traversal (including <symlink>/.. into runner/) must be rejected before abspath.
            dotdot_res = validate_single_file_patch_target(
                os.path.join(root, "runner", "..", "patch_target.cpp"), root, require_backup=False
            )
            self.assertFalse(dotdot_res["ok"])
            self.assertFalse(dotdot_res["nofollow_ok"])
            if os.name == "posix":
                sym_runner = os.path.join(root, "sub_to_runner")
                os.symlink(runner_dir, sym_runner)
                collapse_res = validate_single_file_patch_target(
                    os.path.join(sym_runner, "..", "runner", "gen.cpp"), root, require_backup=False
                )
                self.assertFalse(collapse_res["ok"])
                self.assertIn("generated_runner_path_blocked", collapse_res["errors"])
                self.assertFalse(collapse_res["nofollow_ok"])

    def test_scrub_and_gate_queue_payload(self) -> None:
        sample_tok = "ghp_" + ("Ab12" * 5)
        pat_tok = "github_pat_" + ("Xy90" * 6)
        res = scrub_and_gate_recomp_queue_payload(
            {
                "note": f"contact user@example.org with {sample_tok} and Bearer tok_secret_12345678",
                "nested": {"owner@example.com": (pat_tok,)},
                "attachments": ["bios_dump.bios", "disc.iso", "log.txt"],
                "samples": [b"prefix\x7fELF"],
            }
        )
        self.assertFalse(res["allowed"])
        self.assertGreaterEqual(res["redaction_count"], 5)
        self.assertNotIn("user@example.org", res["scrubbed_payload"]["note"])
        self.assertNotIn(sample_tok, res["scrubbed_payload"]["note"])
        self.assertNotIn("tok_secret_12345678", res["scrubbed_payload"]["note"])
        self.assertIn("[REDACTED_EMAIL]", res["scrubbed_payload"]["nested"])
        self.assertEqual(res["scrubbed_payload"]["nested"]["[REDACTED_EMAIL]"], ["[REDACTED_TOKEN]"])
        self.assertIn("blocked_attachment_ext:bios_dump.bios", res["reasons"])
        self.assertIn("blocked_attachment_ext:disc.iso", res["reasons"])
        self.assertIn("blocked_magic:ELF", res["reasons"])

        # Bare string attachments/samples must fail closed instead of iterating char-by-char.
        bad_types = scrub_and_gate_recomp_queue_payload({"attachments": "disc.iso", "samples": "ELF"})
        self.assertFalse(bad_types["allowed"])
        self.assertIn("blocked_invalid_attachments_type", bad_types["reasons"])
        self.assertIn("blocked_invalid_samples_type", bad_types["reasons"])


if __name__ == "__main__":
    unittest.main()
