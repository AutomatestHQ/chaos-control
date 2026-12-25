"""Unit tests for core.icm_stage_gate_guard (ADR-003 / ADR-005)."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from core.icm_stage_gate_guard import (
    ARCHIVE_HASH_MISMATCH,
    CASE_FOLD_COLLISION_DETECTED,
    DO_NOT_LOAD_VIOLATION,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    RESTRUCTURE_BACKUP_REQUIRED,
    SKIPPED_LEFT_UNTOUCHED,
    STAGE_CHECK_FAILED_HALT,
    STAGE_TOKEN_BUDGET_EXCEEDED,
    STAGE_WRITE_SCOPE_VIOLATION,
    SYMLINK_FORBIDDEN,
    IcmGateError,
    StageSpec,
    TwoGateExecutionPlan,
    archive_copy_verify,
    assert_restructure_backup_receipt,
    compile_two_gate_plan,
    detect_case_fold_collisions,
    evaluate_stage_sequence,
    validate_stage_load_and_write,
    verify_archive_parity,
    write_private_receipt,
)

_STAGE_CTX = """# Stage Context
## Inputs
- Working: plan.md
- Reference: rules.md
## Do NOT load
- secrets/**
- .env
- .secrets/**
- *.key
## Write Scope
- stages/{stage_id}/out/
## Outputs
- result.json
## Check
- check.md first line pass/fail
"""


class IcmStageGateGuardTests(unittest.TestCase):
    def _mk_stage(self, root: Path, stage_id: str, check: str | None = None, extra: str = "") -> Path:
        sd = root / "stages" / stage_id
        sd.mkdir(parents=True, exist_ok=True)
        (sd / "CONTEXT.md").write_text(_STAGE_CTX.format(stage_id=stage_id) + extra, encoding="utf-8")
        if check is not None:
            (sd / "check.md").write_text(check, encoding="utf-8")
        return sd

    def test_single_approval_plan_and_pass_sequence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._mk_stage(root, "01_plan", "pass\nall good\n")
            self._mk_stage(root, "02_run", "pass\nverified\n")
            plan = compile_two_gate_plan(root)
            self.assertEqual(plan.max_approvals, MAX_APPROVALS)
            self.assertEqual(plan.max_approvals, 1)
            self.assertEqual(plan.mid_run_approvals_allowed, MID_RUN_APPROVALS_ALLOWED)
            self.assertEqual(plan.post_run_approvals_allowed, POST_RUN_APPROVALS_ALLOWED)
            self.assertEqual(len(plan.plan_digest_sha256), 64)
            outcomes = evaluate_stage_sequence(plan)
            self.assertEqual([o.status for o in outcomes], ["PASS", "PASS"])
            if os.name == "posix":
                mode = stat.S_IMODE(Path(outcomes[0].receipt_path).stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_forged_plan_float_digest_cross_workspace_and_context_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            root1 = Path(td1)
            root2 = Path(td2)
            self._mk_stage(root1, "01_plan", "pass\n")
            self._mk_stage(root2, "01_plan", "pass\n")
            plan = compile_two_gate_plan(root1)

            forged_count = TwoGateExecutionPlan(workspace_root=str(root1), max_approvals=2)
            forged_float = TwoGateExecutionPlan(workspace_root=str(root1), max_approvals=1.0)  # type: ignore[arg-type]
            forged_digest = TwoGateExecutionPlan(
                workspace_root=str(root1),
                stages=plan.stages,
                plan_digest_sha256="0" * 64,
            )
            cross_ws = TwoGateExecutionPlan(
                workspace_root=str(root2),
                stages=plan.stages,
                plan_digest_sha256=plan.plan_digest_sha256,
            )
            for bad_plan in (forged_count, forged_float, forged_digest, cross_ws):
                with self.assertRaises(IcmGateError) as ctx:
                    evaluate_stage_sequence(bad_plan)
                self.assertEqual(ctx.exception.code, STAGE_CHECK_FAILED_HALT)

            # Mutating CONTEXT.md after compile must fail closed
            (root1 / "stages" / "01_plan" / "CONTEXT.md").write_text(
                _STAGE_CTX.format(stage_id="01_plan") + "\ntampered\n", encoding="utf-8"
            )
            with self.assertRaises(IcmGateError) as ctx_mod:
                evaluate_stage_sequence(plan)
            self.assertEqual(ctx_mod.exception.code, STAGE_CHECK_FAILED_HALT)

            # Forged spec with matching real context_sha256 + recomputed digest but stripped do_not_load
            from dataclasses import replace
            from core.icm_stage_gate_guard import _compute_plan_digest

            plan2 = compile_two_gate_plan(root2)
            tampered_spec = replace(plan2.stages[0], do_not_load_globs=())
            rehashed = _compute_plan_digest(str(root2.resolve()), (tampered_spec,))
            forged_spec_plan = TwoGateExecutionPlan(
                workspace_root=str(root2.resolve()),
                stages=(tampered_spec,),
                plan_digest_sha256=rehashed,
            )
            with self.assertRaises(IcmGateError) as ctx_spec:
                evaluate_stage_sequence(forged_spec_plan)
            self.assertEqual(ctx_spec.exception.code, STAGE_CHECK_FAILED_HALT)

    def test_fail_verdict_halts_downstream_and_handles_negated_recoverable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._mk_stage(root, "01_plan", "fail: missing locator\n")
            self._mk_stage(root, "02_branch", "pass\n", extra="\nNote: recoverable branch\n")
            self._mk_stage(root, "03_nonrec", "pass\n", extra="\nNote: non-recoverable and not recoverable\n")
            plan = compile_two_gate_plan(root)
            outcomes = evaluate_stage_sequence(plan)
            self.assertEqual(outcomes[0].status, STAGE_CHECK_FAILED_HALT)
            self.assertEqual(outcomes[0].reason, "missing locator")
            self.assertEqual(outcomes[1].status, SKIPPED_LEFT_UNTOUCHED)
            self.assertEqual(outcomes[2].status, STAGE_CHECK_FAILED_HALT)

    def test_enforces_dotfile_do_not_load_write_scope_empty_scope_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._mk_stage(root, "01_plan", "pass\n")
            plan = compile_two_gate_plan(root)
            spec = plan.stages[0]
            for forbidden in ("SECRETS/token.txt", ".env", ".secrets/api.json", ".env::$DATA", ".env."):
                with self.assertRaises(IcmGateError) as ctx1:
                    validate_stage_load_and_write(spec, loaded_paths=(forbidden,))
                self.assertEqual(ctx1.exception.code, DO_NOT_LOAD_VIOLATION)
            glob_edge_spec = StageSpec(
                stage_id="01_glob",
                context_path="stages/01_glob/CONTEXT.md",
                estimated_tokens=10,
                do_not_load_globs=("secrets/", "**/keys/*"),
                write_scope_prefixes=("stages/01_glob/out/",),
            )
            for forbidden in ("secrets/token.txt", "keys/id.pem"):
                with self.assertRaises(IcmGateError) as ctx_g:
                    validate_stage_load_and_write(glob_edge_spec, loaded_paths=(forbidden,))
                self.assertEqual(ctx_g.exception.code, DO_NOT_LOAD_VIOLATION)
            with self.assertRaises(IcmGateError) as ctx2:
                validate_stage_load_and_write(spec, written_paths=("stages/02_other/out/x.json",))
            self.assertEqual(ctx2.exception.code, STAGE_WRITE_SCOPE_VIOLATION)
            with self.assertRaises(IcmGateError) as ctx_trav:
                validate_stage_load_and_write(spec, written_paths=("stages/01_plan/out/../../02_other/x.json",))
            self.assertEqual(ctx_trav.exception.code, STAGE_WRITE_SCOPE_VIOLATION)

            empty_scope_spec = StageSpec(
                stage_id="01_empty",
                context_path="stages/01_empty/CONTEXT.md",
                estimated_tokens=10,
                do_not_load_globs=(),
                write_scope_prefixes=(),
            )
            with self.assertRaises(IcmGateError) as ctx_empty:
                validate_stage_load_and_write(empty_scope_spec, written_paths=("stages/01_empty/out.txt",))
            self.assertEqual(ctx_empty.exception.code, STAGE_WRITE_SCOPE_VIOLATION)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._mk_stage(root, "01_big", "pass\n", extra="a" * 33_000)
            with self.assertRaises(IcmGateError) as ctx3:
                compile_two_gate_plan(root)
            self.assertEqual(ctx3.exception.code, STAGE_TOKEN_BUDGET_EXCEEDED)

    def test_restructure_backup_case_fold_symlink_and_binary_archive_parity(self) -> None:
        with self.assertRaises(IcmGateError) as bctx:
            assert_restructure_backup_receipt({})
        self.assertEqual(bctx.exception.code, RESTRUCTURE_BACKUP_REQUIRED)
        assert_restructure_backup_receipt({"clean_git_tree": True, "head_sha": "abc123"})
        for bad_receipt in (
            {"clean_git_tree": True, "head_sha": "abc123\n"},
            {"clean_git_tree": True, "head_sha": "abcd"},
            {"backup_verified": True, "backup_sha256": "not-hex"},
        ):
            with self.assertRaises(IcmGateError):
                assert_restructure_backup_receipt(bad_receipt)

        hits = detect_case_fold_collisions(["stages/01_a/./CONTEXT.md", "stages//01_a/context.md"])
        self.assertTrue(hits)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._mk_stage(root, "01_case", "pass\n")
            (root / "stages" / "01_case" / "context.md").write_text("dup", encoding="utf-8")
            with self.assertRaises(IcmGateError) as cctx:
                compile_two_gate_plan(root)
            self.assertEqual(cctx.exception.code, CASE_FOLD_COLLISION_DETECTED)

        if os.name == "posix":
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                self._mk_stage(root, "01_link", "pass\n")
                outside = root / "ext.txt"
                outside.write_text("x", encoding="utf-8")
                os.symlink(outside, root / "stages" / "01_link" / "escape.md")
                with self.assertRaises(IcmGateError) as sctx:
                    compile_two_gate_plan(root)
                self.assertEqual(sctx.exception.code, SYMLINK_FORBIDDEN)

            with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as ext:
                root = Path(td)
                os.symlink(ext, root / "link_dir")
                with self.assertRaises(IcmGateError) as pctx:
                    write_private_receipt(root, "link_dir/new_sub/gate_receipt.json", "{}")
                self.assertEqual(pctx.exception.code, SYMLINK_FORBIDDEN)
                self.assertFalse((Path(ext) / "new_sub").exists())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "old.bin").write_bytes(b"\x00\xfflegacy\x80note")
            digest = archive_copy_verify(root, "old.bin", "_archive/old.bin")
            self.assertEqual(len(digest), 64)
            with self.assertRaises(IcmGateError) as actx:
                verify_archive_parity(digest, "0" * 64, "old.bin")
            self.assertEqual(actx.exception.code, ARCHIVE_HASH_MISMATCH)


if __name__ == "__main__":
    unittest.main()
