"""Unit tests for core.forge_undo_and_swarm_guard ([FRG-CTL-E1])."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from core.forge_undo_and_swarm_guard import (
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    ForgeGuardError,
    capture_workspace_undo_snapshot,
    issue_forge_batch_lease,
    restore_workspace_undo_snapshot,
    scrub_byok_and_tokens_linear,
    validate_swarm_worktree_plan,
    verify_forge_batch_operation,
    verify_plan_mode_readonly_step,
    write_interrupt_checkpoint_safe,
)


class ForgeUndoAndSwarmGuardTest(unittest.TestCase):
    def test_single_approval_lease_and_headless_yes_rejection(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

        with self.assertRaises(ForgeGuardError) as ctx:
            verify_forge_batch_operation(
                None,
                changed_files=["core/a.py"],
                diff_bytes=100,
                headless_yes=True,
            )
        self.assertEqual(ctx.exception.code, "HEADLESS_YES_WITHOUT_LEASE_FORBIDDEN")

        lease = issue_forge_batch_lease(
            allowed_path_prefixes=["core", "tests"],
            max_changed_files=2,
            max_diff_bytes=4096,
            swarm_max_workers=3,
            ttl_seconds=300,
            epoch_nonce="nonce-001",
            now_epoch=1000,
        )
        self.assertEqual(lease.approvals_consumed, 1)

        with self.assertRaises(ForgeGuardError) as ctx2:
            verify_forge_batch_operation(
                lease,
                changed_files=["core/a.py"],
                diff_bytes=100,
                requires_mid_run_prompt=True,
                now_epoch=1050,
            )
        self.assertEqual(ctx2.exception.code, "MID_RUN_APPROVAL_FORBIDDEN")

        res = verify_forge_batch_operation(
            lease,
            changed_files=["core/a.py", "tests/test_a.py"],
            diff_bytes=2048,
            requested_workers=2,
            headless_yes=True,
            now_epoch=1100,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["approvals_consumed"], 1)

        with self.assertRaises(ForgeGuardError) as ctx3:
            verify_forge_batch_operation(
                lease,
                changed_files=["scripts/evil.sh"],
                diff_bytes=100,
                now_epoch=1100,
            )
        self.assertEqual(ctx3.exception.code, "PATH_PREFIX_VIOLATION")

        # Bool cannot masquerade as int=1
        with self.assertRaises(ForgeGuardError) as ctx4:
            issue_forge_batch_lease(
                allowed_path_prefixes=["core"],
                max_changed_files=True,  # type: ignore[arg-type]
                max_diff_bytes=100,
                epoch_nonce="n2",
                now_epoch=1000,
            )
        self.assertEqual(ctx4.exception.code, "INVALID_LEASE")

    def test_secret_safe_bash_undo_snapshot_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            state = Path(tmp) / "state"
            ws.mkdir()
            (ws / "keep.txt").write_text("original\n", encoding="utf-8")
            (ws / "to_delete.txt").write_text("will be deleted\n", encoding="utf-8")
            (ws / ".env").write_text("API_KEY=do_not_archive\n", encoding="utf-8")
            (ws / "server.key").write_text("PRIVATE\n", encoding="utf-8")
            (ws / "big.bin").write_bytes(b"x" * 2048)
            sym = ws / "link.txt"
            sym.symlink_to(ws / "keep.txt")

            manifest = capture_workspace_undo_snapshot(
                ws, state, "snap1", max_blob_bytes=1024
            )
            self.assertIn("keep.txt", manifest["files"])
            self.assertIn("to_delete.txt", manifest["files"])
            self.assertIn(".env", manifest["excluded_secrets"])
            self.assertIn("server.key", manifest["excluded_secrets"])
            self.assertIn("big.bin", manifest["excluded_oversize"])
            self.assertIn("link.txt", manifest["excluded_symlinks"])

            mpath = state / "snapshot-snap1.json"
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(mpath).st_mode), 0o600)

            # Simulate bash mutations: modify, delete, create
            (ws / "keep.txt").write_text("mutated by bash\n", encoding="utf-8")
            (ws / "to_delete.txt").unlink()
            (ws / "bash_created.txt").write_text("new file\n", encoding="utf-8")

            report = restore_workspace_undo_snapshot(ws, state, "snap1")
            self.assertEqual(report["created_removed"], 1)
            self.assertEqual(report["modified_restored"], 1)
            self.assertEqual(report["deleted_restored"], 1)
            self.assertEqual((ws / "keep.txt").read_text(encoding="utf-8"), "original\n")
            self.assertEqual(
                (ws / "to_delete.txt").read_text(encoding="utf-8"), "will be deleted\n"
            )
            self.assertFalse((ws / "bash_created.txt").exists())
            self.assertTrue((ws / ".env").exists())

    def test_undo_rejects_traversal_manifest_corrupt_blob_and_nested_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            state = ws / ".undo-store"
            (ws / "a.txt").write_text("hello\n", encoding="utf-8")
            manifest = capture_workspace_undo_snapshot(ws, state, "nested1")
            self.assertEqual(sorted(manifest["files"].keys()), ["a.txt"])
            restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertTrue((state / "snapshot-nested1.json").is_file())

            # Tamper blob bytes to verify integrity check
            sha = manifest["files"]["a.txt"]["sha256"]
            (state / "blobs" / sha).write_bytes(b"corrupted")
            (ws / "a.txt").unlink()
            with self.assertRaises(ForgeGuardError) as ctx_corrupt:
                restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertEqual(ctx_corrupt.exception.code, "UNDO_BLOB_CORRUPT")

            # Tamper manifest with traversal path
            mpath = state / "snapshot-nested1.json"
            bad_manifest = dict(manifest)
            bad_manifest["files"] = {"../escape.txt": {"sha256": hashlib.sha256(b"x").hexdigest(), "size": 1}}
            mpath.write_text(json.dumps(bad_manifest), encoding="utf-8")
            with self.assertRaises(ForgeGuardError) as ctx_trav:
                restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertEqual(ctx_trav.exception.code, "INVALID_PATH_PREFIX")

    def test_plan_mode_purity_blocks_mcp_and_mutating_shell(self) -> None:
        self.assertTrue(verify_plan_mode_readonly_step("read_file", plan_mode=True)["allowed"])

        # Built-in bash/exec fail closed in plan mode
        with self.assertRaises(ForgeGuardError) as ctx:
            verify_plan_mode_readonly_step("bash", plan_mode=True, command="rm -rf /tmp/x")
        self.assertEqual(ctx.exception.code, "PLAN_MODE_MUTATION_FORBIDDEN")

        with self.assertRaises(ForgeGuardError) as ctx_bash:
            verify_plan_mode_readonly_step("bash", plan_mode=True, command="echo ok")
        self.assertEqual(ctx_bash.exception.code, "PLAN_MODE_MUTATION_FORBIDDEN")

        # Bypass vectors via command arg on any tool
        for bad_cmd in (
            "git -C /repo push origin main",
            "git branch new-branch",
            "git diff --output=/tmp/p",
            "env rm -f /tmp/x",
            "echo $(id)",
            "python3 -c \"open('x','w').write('y')\"",
            "find . -delete",
        ):
            with self.assertRaises(ForgeGuardError, msg=bad_cmd):
                verify_plan_mode_readonly_step("read_file", plan_mode=True, command=bad_cmd)

        # Read-only git commands pass classifier
        self.assertTrue(
            verify_plan_mode_readonly_step("read_file", plan_mode=True, command="git -C /repo status")["allowed"]
        )
        self.assertTrue(
            verify_plan_mode_readonly_step("read_file", plan_mode=True, command="git branch --list")["allowed"]
        )

        # Unallowlisted MCP tool blocked (closes forge-cli agent.py:150,264 bypass)
        with self.assertRaises(ForgeGuardError) as ctx2:
            verify_plan_mode_readonly_step("mcp__github__create_pr", plan_mode=True)
        self.assertEqual(ctx2.exception.code, "PLAN_MODE_MUTATION_FORBIDDEN")

        # Allowlisted read-only MCP tool allowed
        res = verify_plan_mode_readonly_step(
            "mcp__github__get_issue",
            plan_mode=True,
            allowed_readonly_mcp_tools=("mcp__github__get_issue",),
        )
        self.assertTrue(res["allowed"])

    def test_swarm_worktree_escape_collision_symlink_and_disk_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt_root = Path(tmp) / "worktrees"
            wt_root.mkdir()
            (wt_root / "w1").mkdir()
            (wt_root / "w2").mkdir()

            ok = validate_swarm_worktree_plan(
                wt_root,
                [
                    {"id": "w1", "branch": "b1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]},
                    {"id": "w2", "branch": "b2", "worktree_path": str(wt_root / "w2"), "scope_prefixes": ["tests"]},
                ],
                max_workers=2,
                free_bytes_override=10 * 1024**3,
                total_bytes_override=100 * 1024**3,
                free_inodes_override=50_000,
            )
            self.assertTrue(ok["ok"])

            # Escape root
            with self.assertRaises(ForgeGuardError) as ctx1:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(Path(tmp) / "outside"), "scope_prefixes": ["a"]}],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx1.exception.code, "SWARM_WORKTREE_ESCAPE_FORBIDDEN")

            # Scope collision
            with self.assertRaises(ForgeGuardError) as ctx2:
                validate_swarm_worktree_plan(
                    wt_root,
                    [
                        {"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]},
                        {"id": "w2", "worktree_path": str(wt_root / "w2"), "scope_prefixes": ["core/sub"]},
                    ],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx2.exception.code, "SWARM_SCOPE_COLLISION_FORBIDDEN")

            # Duplicate worktree path
            with self.assertRaises(ForgeGuardError) as ctx_wt:
                validate_swarm_worktree_plan(
                    wt_root,
                    [
                        {"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["a"]},
                        {"id": "w2", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["b"]},
                    ],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx_wt.exception.code, "SWARM_WORKTREE_COLLISION_FORBIDDEN")

            # Branch collision
            with self.assertRaises(ForgeGuardError) as ctx_br:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "branch": "taken", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["a"]}],
                    max_workers=2,
                    existing_branches=("taken",),
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx_br.exception.code, "SWARM_BRANCH_COLLISION_FORBIDDEN")

            # Disk floor breached (bytes and inodes)
            with self.assertRaises(ForgeGuardError) as ctx3:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    min_free_bytes=5 * 1024**3,
                    free_bytes_override=1 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx3.exception.code, "SWARM_DISK_FLOOR_BREACHED")

            with self.assertRaises(ForgeGuardError) as ctx_inodes:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    min_free_inodes=10_000,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                    free_inodes_override=100,
                )
            self.assertEqual(ctx_inodes.exception.code, "SWARM_DISK_FLOOR_BREACHED")

    def test_interrupt_checkpoint_scrubs_byok_and_jwt_and_sets_0600(self) -> None:
        fake_ant = "sk-" + "ant-" + "ABCDEFGHIJ123456"
        fake_or = "sk-" + "or-" + "v1-99887766554433"
        fake_jwt = "eyJ" + "a" * 16 + "." + "b" * 16 + "." + "c" * 16
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----\nFAKEBODY\n-----END " + "PRIVATE KEY-----"
        raw = (
            f"keys: {fake_ant} {fake_or} jwt={fake_jwt} "
            f"Bearer baretoken_123456 x-api-key: synthetic_header_val {fake_pem}"
        )

        scrubbed = scrub_byok_and_tokens_linear(raw)
        self.assertNotIn(fake_ant, scrubbed)
        self.assertNotIn(fake_or, scrubbed)
        self.assertNotIn(fake_jwt, scrubbed)
        self.assertNotIn("baretoken_123456", scrubbed)
        self.assertNotIn("synthetic_header_val", scrubbed)
        self.assertNotIn("FAKEBODY", scrubbed)

        with tempfile.TemporaryDirectory() as tmp:
            ckpt = write_interrupt_checkpoint_safe(
                tmp,
                session_id="sess-01",
                reason="SIGINT",
                turn_watermark=7,
                undo_snapshot_id="snap1",
                revoked_epoch=3,
                summary_text=raw,
            )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(ckpt).st_mode), 0o600)
            data = json.loads(ckpt.read_text(encoding="utf-8"))
            self.assertEqual(data["reason"], "SIGINT")
            self.assertEqual(data["turn_watermark"], 7)
            self.assertNotIn(fake_ant, data["summary"])
            self.assertNotIn(fake_jwt, data["summary"])
            self.assertNotIn("FAKEBODY", data["summary"])

            with self.assertRaises(ForgeGuardError) as ctx_id:
                write_interrupt_checkpoint_safe(
                    tmp,
                    session_id="sess-02",
                    reason="SIGINT",
                    turn_watermark=1,
                    undo_snapshot_id="../bad",
                    revoked_epoch=0,
                    summary_text="ok",
                )
            self.assertEqual(ctx_id.exception.code, "INVALID_SNAPSHOT_ID")


if __name__ == "__main__":
    unittest.main()
