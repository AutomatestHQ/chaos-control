"""Unit tests for core/staged_bakeoff_gate.py."""
from __future__ import annotations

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

    def test_rejects_bool_or_nonpositive_budget_cents(self) -> None:
        for bad in (True, 0, -50):
            with self.assertRaises(ValueError):
                compile_two_gate_bakeoff_plan("vxd-camp-04", ("beat_map",), max_list_cost_cents=bad)  # type: ignore[arg-type]

    def test_idempotent_job_ledger_0600_blocks_duplicate_and_over_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lpath = Path(td) / "ledger.json"
            ledger = IdempotentJobLedger(lpath, max_list_cost_cents=300)

            first = ledger.authorize_submission("beat-01-clip", "pred_abc123", 180)
            self.assertTrue(first["allowed"])
            mode = stat.S_IMODE(lpath.stat().st_mode)
            self.assertEqual(mode, 0o600)

            dup = ledger.authorize_submission("beat-01-clip", "pred_retry999", 180)
            self.assertFalse(dup["allowed"])
            self.assertEqual(dup["reason"], "DUPLICATE_INFLIGHT_JOB_BLOCKED")
            self.assertEqual(dup["existing_prediction_id"], "pred_abc123")

            over = ledger.authorize_submission("beat-02-clip", "pred_def456", 150)
            self.assertFalse(over["allowed"])
            self.assertEqual(over["reason"], "BUDGET_CAP_EXCEEDED")

            ledger.mark_terminal("beat-01-clip", "failed")
            retry_after_terminal = ledger.authorize_submission("beat-01-clip", "pred_retry_ok", 100)
            self.assertTrue(retry_after_terminal["allowed"])
            self.assertEqual(retry_after_terminal["spent_cents"], 280)

            if os.name == "posix":
                link = Path(td) / "ledger_link.json"
                link.symlink_to(lpath)
                with self.assertRaisesRegex(ValueError, "LEDGER_SYMLINK_FORBIDDEN"):
                    IdempotentJobLedger(link, max_list_cost_cents=300)
                os.chmod(lpath, 0o644)
                with self.assertRaisesRegex(ValueError, "LEDGER_PERMISSIONS_TOO_LOOSE"):
                    IdempotentJobLedger(lpath, max_list_cost_cents=300)

    def test_preview_blast_radius_tracks_cd_and_git_c(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "repo"
            (ws / "sub").mkdir(parents=True)
            clean = preview_blast_radius(
                [["cd", "sub"], ["git", "status", "-s"]],
                ws,
            )
            self.assertTrue(clean["ok"])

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

        ok = classify_virtual_display_secure_transition([{"cmd": "tree", "status": "OK"}])
        self.assertFalse(ok["secure_transition_detected"])


if __name__ == "__main__":
    unittest.main()
