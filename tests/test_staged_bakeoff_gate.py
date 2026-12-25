"""Unit tests for core/staged_bakeoff_gate.py."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from core.staged_bakeoff_gate import (
    IdempotentJobLedger,
    MAX_APPROVALS,
    classify_virtual_display_secure_transition,
    compile_two_gate_bakeoff_plan,
    preview_blast_radius,
)


class TestStagedBakeoffGate(unittest.TestCase):
    def test_single_approval_law_enforced(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        plan = compile_two_gate_bakeoff_plan(
            "vxd-camp-01",
            ("beat_map", "style_bakeoff", "keyframes", "render"),
            max_list_cost_cents=250,
            requested_human_gates=1,
        )
        self.assertEqual(plan.approvals_required, 1)
        self.assertEqual(plan.mid_run_approvals, 0)
        self.assertEqual(plan.post_run_approvals, 0)

        with self.assertRaisesRegex(ValueError, "SINGLE_APPROVAL_LAW_VIOLATION"):
            compile_two_gate_bakeoff_plan("vxd-camp-02", ("beat_map",), max_list_cost_cents=100, requested_human_gates=4)

        with self.assertRaisesRegex(ValueError, "MID_OR_POST_RUN_INTERRUPT_FORBIDDEN"):
            compile_two_gate_bakeoff_plan("vxd-camp-03", ("beat_map",), max_list_cost_cents=100, mid_run_gates=1)

    def test_rejects_bool_or_nonpositive_budget_cents_and_string_stages(self) -> None:
        # P2-1: reject bool, non-positive, > int64 max, and str/bytes requested_stages
        for bad in (True, 0, -50, 1 << 63):
            with self.assertRaises(ValueError):
                compile_two_gate_bakeoff_plan("vxd-camp-04", ("beat_map",), max_list_cost_cents=bad)  # type: ignore[arg-type]
        for bad_stages in ("beat_map", b"beat_map"):
            with self.assertRaisesRegex(ValueError, "REQUESTED_STAGES_MUST_BE_SEQUENCE"):
                compile_two_gate_bakeoff_plan("vxd-camp-05", bad_stages, max_list_cost_cents=100)  # type: ignore[arg-type]

    def test_idempotent_job_ledger_0600_blocks_duplicate_and_over_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lpath = Path(td) / "ledger.json"
            ledger = IdempotentJobLedger(lpath, max_list_cost_cents=300)
            ledger_peer = IdempotentJobLedger(lpath, max_list_cost_cents=300)

            first = ledger.authorize_submission(" beat-01-clip ", " pred_abc123 ", 180)
            self.assertTrue(first["allowed"])
            self.assertEqual(first["prediction_id"], "pred_abc123")
            mode = stat.S_IMODE(lpath.stat().st_mode)
            self.assertEqual(mode, 0o600)

            # P1-4: second instance reloads under lock and sees peer's inflight job & spend
            dup = ledger_peer.authorize_submission("beat-01-clip", "pred_retry999", 180)
            self.assertFalse(dup["allowed"])
            self.assertEqual(dup["reason"], "DUPLICATE_INFLIGHT_JOB_BLOCKED")
            self.assertEqual(dup["existing_prediction_id"], "pred_abc123")

            over = ledger_peer.authorize_submission("beat-02-clip", "pred_def456", 150)
            self.assertFalse(over["allowed"])
            self.assertEqual(over["reason"], "BUDGET_CAP_EXCEEDED")

            # P2-2: mark_terminal requires str status
            with self.assertRaisesRegex(ValueError, "EXPECTED_TERMINAL_STATUS"):
                ledger.mark_terminal("beat-01-clip", 123)  # type: ignore[arg-type]

            ledger.mark_terminal("beat-01-clip", "failed")
            retry_after_terminal = ledger_peer.authorize_submission("beat-01-clip", "pred_retry_ok", 100)
            self.assertTrue(retry_after_terminal["allowed"])
            self.assertEqual(retry_after_terminal["spent_cents"], 280)

            # P2-1: cost cap enforced on ledger init and submission
            with self.assertRaises(ValueError):
                IdempotentJobLedger(lpath, max_list_cost_cents=1 << 63)
            with self.assertRaises(ValueError):
                ledger.authorize_submission("beat-03", "pred_big", 1 << 63)

            if os.name == "posix":
                link = Path(td) / "ledger_link.json"
                link.symlink_to(lpath)
                with self.assertRaisesRegex(ValueError, "LEDGER_SYMLINK_FORBIDDEN"):
                    IdempotentJobLedger(link, max_list_cost_cents=300)
                for bad_mode in (0o644, 0o700, 0o400):
                    os.chmod(lpath, bad_mode)
                    with self.assertRaisesRegex(ValueError, "LEDGER_PERMISSIONS_TOO_LOOSE"):
                        IdempotentJobLedger(lpath, max_list_cost_cents=300)
                os.chmod(lpath, 0o600)

                # P1-4 (CC-206-R2): symlinked ancestor dir fails closed in _locked()
                real_dir = Path(td) / "real_dir"
                real_dir.mkdir(mode=0o700)
                sym_parent = Path(td) / "sym_parent"
                sym_parent.symlink_to(real_dir)
                sym_ledger = IdempotentJobLedger(sym_parent / "nested" / "ledger.json", max_list_cost_cents=300)
                with self.assertRaisesRegex(ValueError, "LEDGER_PARENT_INVALID"):
                    sym_ledger.authorize_submission("k1", "p1", 10)

            # P2-2: corrupt job entries rejected on load
            bad_ledger = Path(td) / "corrupt.json"
            bad_ledger.write_text(
                json.dumps({"spent_cents": 10, "jobs": {"k": {"prediction_id": "p", "status": "ok", "cost_cents": True}}}),
                encoding="utf-8",
            )
            os.chmod(bad_ledger, 0o600)
            with self.assertRaisesRegex(ValueError, "LEDGER_CORRUPT"):
                IdempotentJobLedger(bad_ledger, max_list_cost_cents=300)

    def test_preview_blast_radius_tracks_cd_git_c_wrappers_and_destructive_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "repo"
            (ws / "sub").mkdir(parents=True)
            clean = preview_blast_radius(
                [["cd", "-L", "sub"], ["git", "status", "-s"]],
                ws,
            )
            self.assertTrue(clean["ok"])

            # P2-2: reject str/bytes step
            with self.assertRaisesRegex(ValueError, "ARGV_STEP_MUST_BE_SEQUENCE"):
                preview_blast_radius(["git status"], ws)  # type: ignore[list-item]

            risky = preview_blast_radius(
                [["git", "-C", "../outside", "reset", "--hard"]],
                ws,
            )
            self.assertFalse(risky["ok"])
            self.assertIn("STEP_0_ESCAPES_WORKSPACE", risky["risk_flags"])
            self.assertIn("STEP_0_DESTRUCTIVE_GIT", risky["risk_flags"])

            attached = preview_blast_radius(
                [["git", "-C../outside", "status"], ["cd"]],
                ws,
            )
            self.assertFalse(attached["ok"])
            self.assertIn("STEP_0_ESCAPES_WORKSPACE", attached["risk_flags"])
            self.assertIn("STEP_1_ESCAPES_WORKSPACE", attached["risk_flags"])

            # P0-3 + P0-1 (CC-206-R2): exec wrappers, max_hops fail-closed, env -S/-iS/-iC, sudo -D/-R/--user, shell --command=
            deep_wrap = ["env"] * 20 + ["git", "reset", "--hard"]
            wrapped = preview_blast_radius(
                [
                    ["env", "-C", "../outside", "git", "status"],
                    ["env", "GIT_DIR=/tmp/evil", "git", "status"],
                    ["timeout", "10", "nice", "-n", "5", "git", "reset", "--hard"],
                    ["sudo", "sh", "-c", "rm -rf /"],
                    ["bash", "-lc", "echo hi"],
                    ["bash", "--command=rm -rf /"],
                    deep_wrap,
                    ["env", "-iS", "sh -c evil"],
                    ["env", "-Ssh -c evil"],
                    ["env", "-iC", "../outside", "git", "status"],
                    ["sudo", "-D../outside", "git", "status"],
                    ["sudo", "--chroot", "../outside", "git", "status"],
                    ["sudo", "--user", "root", "git", "reset", "--hard"],
                ],
                ws,
            )
            self.assertFalse(wrapped["ok"])
            self.assertIn("STEP_0_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_1_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_2_DESTRUCTIVE_GIT", wrapped["risk_flags"])
            self.assertIn("STEP_3_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_4_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_5_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_6_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_6_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_7_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_8_SHELL_LAUNCHER", wrapped["risk_flags"])
            self.assertIn("STEP_9_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_10_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_11_ESCAPES_WORKSPACE", wrapped["risk_flags"])
            self.assertIn("STEP_12_DESTRUCTIVE_GIT", wrapped["risk_flags"])

            # P0-4 + P0-2 (CC-206-R2) + P2-1: cd - followed by relative cd stays unknown, git global opts/config/env
            cd_and_cfg = preview_blast_radius(
                [
                    ["cd", "-"],
                    ["cd", "sub"],
                    ["git", "-C", "~/outside", "status"],
                    ["git", "-c", "core.worktree=../outside", "status"],
                    ["git", "-c", "alias.boom=!rm -rf /", "boom"],
                    ["git", "-c", "core.sshCommand=evil", "fetch"],
                    ["git", "-c", "core.fsmonitor=evil", "status"],
                    ["git", "--git-dir=", "status"],
                    ["git", "--namespace", "ns", "reset", "--hard"],
                    ["git", "--exec-path", "/tmp/evil", "status"],
                    ["git", "--config-env", "core.pager=MYPAGER", "status"],
                    ["git", "-c", "core.hooksPath=/tmp/hooks", "commit"],
                    ["git", "-c", "core.pager=evil", "log"],
                    ["git", "-c", "core.editor=evil", "commit"],
                    ["git", "-c", "diff.external=evil", "diff"],
                    ["git", "-c", "include.path=/tmp/x", "status"],
                    ["git", "-c", "includeIf.gitdir:/.path=/tmp/x", "status"],
                    ["git", "-c", "credential.https://example.com.helper=!evil", "fetch"],
                    ["env", "GIT_SSH_COMMAND=evil", "git", "fetch"],
                    ["env", "GIT_CONFIG_PARAMETERS='core.pager=evil'", "git", "status"],
                    ["env", "GIT_INDEX_FILE=/tmp/idx", "git", "status"],
                    ["env", "GIT_OBJECT_DIRECTORY=/tmp/obj", "git", "status"],
                    ["env", f"GIT_ALTERNATE_OBJECT_DIRECTORIES={ws}/sub{os.pathsep}/tmp/alt", "git", "status"],
                ],
                ws,
            )
            self.assertFalse(cd_and_cfg["ok"])
            self.assertIn("STEP_0_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_1_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_2_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_3_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_4_UNSAFE_GIT_CONFIG", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_4_DESTRUCTIVE_GIT", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_5_UNSAFE_GIT_CONFIG", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_6_UNSAFE_GIT_CONFIG", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_7_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])
            self.assertIn("STEP_8_DESTRUCTIVE_GIT", cd_and_cfg["risk_flags"])
            for s_idx in range(9, 20):
                self.assertIn(f"STEP_{s_idx}_UNSAFE_GIT_CONFIG", cd_and_cfg["risk_flags"])
            for s_idx in (20, 21, 22):
                self.assertIn(f"STEP_{s_idx}_ESCAPES_WORKSPACE", cd_and_cfg["risk_flags"])

            # P1-3 + P1-1 (CC-206-R2): expanded destructive git flags, push -d, and post-'--' +/: refspecs
            destructive_cases = [
                ["git", "push", "--force-with-lease=refs/heads/main", "origin", "main"],
                ["git", "push", "--force-if-includes", "origin", "main"],
                ["git", "push", "--delete", "origin", "feat"],
                ["git", "branch", "--delete", "feat"],
                ["git", "push", "-fu", "origin", "main"],
                ["git", "branch", "-Df", "feat"],
                ["git", "push", "origin", "+main:main"],
                ["git", "push", "origin", ":old-branch"],
                ["git", "push", "-d", "origin", "feat"],
                ["git", "push", "origin", "--", "+main:main"],
                ["git", "push", "origin", "--", ":old-branch"],
            ]
            d_res = preview_blast_radius(destructive_cases, ws)
            self.assertFalse(d_res["ok"])
            for idx in range(len(destructive_cases)):
                self.assertIn(f"STEP_{idx}_DESTRUCTIVE_GIT", d_res["risk_flags"])

    def test_virtual_display_flag_secure_transition_never_wakes_display_zero(self) -> None:
        hit = classify_virtual_display_secure_transition(
            [
                {"cmd": "tree", "status": "OK", "node_count": 42},
                {"cmd": "screenshot", "error_code": "SECURE_SURFACE_PROTECTED", "main_display_state": 2},
            ]
        )
        self.assertTrue(hit["secure_transition_detected"])
        self.assertEqual(hit["step_index"], 1)
        self.assertFalse(hit["wake_main_display"])

        # P2-3: non-empty error_code must NOT mask SECURE_SURFACE_PROTECTED in status
        masked = classify_virtual_display_secure_transition(
            [{"error_code": "CAPTURE_ERR", "status": "SECURE_SURFACE_PROTECTED"}]
        )
        self.assertTrue(masked["secure_transition_detected"])
        self.assertFalse(masked["wake_main_display"])

        ok = classify_virtual_display_secure_transition([{"cmd": "tree", "status": "OK"}])
        self.assertFalse(ok["secure_transition_detected"])


if __name__ == "__main__":
    unittest.main()
