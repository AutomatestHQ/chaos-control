"""Unit tests for core.forge_undo_and_swarm_guard ([FRG-CTL-E1])."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from core.forge_undo_and_swarm_guard import (
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    ForgeBatchDiffAndSwarmLease,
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

        # Tampered digest, future issuance, wildcard '.', and non-int/inf epochs rejected
        tampered = ForgeBatchDiffAndSwarmLease(**{**lease.__dict__, "lease_digest": "0" * 64})
        with self.assertRaises(ForgeGuardError) as ctx_tampered:
            verify_forge_batch_operation(tampered, changed_files=["core/a.py"], diff_bytes=1, now_epoch=1100)
        self.assertEqual(ctx_tampered.exception.code, "LEASE_DIGEST_MISMATCH")

        with self.assertRaises(ForgeGuardError) as ctx_future:
            verify_forge_batch_operation(lease, changed_files=["core/a.py"], diff_bytes=1, now_epoch=999)
        self.assertEqual(ctx_future.exception.code, "LEASE_NOT_YET_VALID")

        with self.assertRaises(ForgeGuardError) as ctx_dot:
            issue_forge_batch_lease(
                allowed_path_prefixes=["."],
                max_changed_files=1,
                max_diff_bytes=100,
                epoch_nonce="n-dot",
                now_epoch=1000,
            )
        self.assertEqual(ctx_dot.exception.code, "INVALID_PATH_PREFIX")

        with self.assertRaises(ForgeGuardError) as ctx_bool:
            issue_forge_batch_lease(
                allowed_path_prefixes=["core"],
                max_changed_files=True,  # type: ignore[arg-type]
                max_diff_bytes=100,
                epoch_nonce="n2",
                now_epoch=1000,
            )
        self.assertEqual(ctx_bool.exception.code, "INVALID_LEASE")

        inf_lease = ForgeBatchDiffAndSwarmLease(**{**lease.__dict__, "expires_at_epoch": float("inf")})  # type: ignore[arg-type]
        with self.assertRaises(ForgeGuardError) as ctx_inf:
            verify_forge_batch_operation(inf_lease, changed_files=["core/a.py"], diff_bytes=1, now_epoch=1100)
        self.assertEqual(ctx_inf.exception.code, "INVALID_LEASE")

    def test_secret_safe_bash_undo_snapshot_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            state = Path(tmp) / "state"
            ws.mkdir()
            (ws / "keep.txt").write_text("original\n", encoding="utf-8")
            (ws / "to_delete.txt").write_text("will be deleted\n", encoding="utf-8")
            (ws / ".env").write_text("API_KEY=do_not_archive\n", encoding="utf-8")
            (ws / "server.key").write_text("PRIVATE\n", encoding="utf-8")
            (ws / ".ssh").mkdir()
            (ws / ".ssh" / "config").write_text("Host x\n", encoding="utf-8")
            (ws / "big.bin").write_bytes(b"x" * 2048)
            sym = ws / "link.txt"
            sym.symlink_to(ws / "keep.txt")
            # Regular .git pointer file (worktree/submodule) must not be archived or deleted
            (ws / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
            # Hardlink pointing to outside file must not be snapshotted
            outside = Path(tmp) / "outside_secret.txt"
            outside.write_text("secret\n", encoding="utf-8")
            os.link(outside, ws / "hardlink.txt")

            manifest = capture_workspace_undo_snapshot(
                ws, state, "snap1", max_blob_bytes=1024
            )
            self.assertIn("keep.txt", manifest["files"])
            self.assertIn("to_delete.txt", manifest["files"])
            self.assertNotIn(".git", manifest["files"])
            self.assertIn(".env", manifest["excluded_secrets"])
            self.assertIn("server.key", manifest["excluded_secrets"])
            self.assertIn(".ssh/config", manifest["excluded_secrets"])
            self.assertIn("big.bin", manifest["excluded_oversize"])
            self.assertIn("link.txt", manifest["excluded_symlinks"])
            self.assertIn("hardlink.txt", manifest["excluded_hardlinks"])

            mpath = state / "snapshot-snap1.json"
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(mpath).st_mode), 0o600)
                os.chmod(ws / "keep.txt", 0o777)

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
            self.assertTrue((ws / ".git").exists())

            if os.name == "posix":
                orig_mode = manifest["files"]["keep.txt"]["mode"]
                os.chmod(ws / "keep.txt", 0o755)
                rep_mode = restore_workspace_undo_snapshot(ws, state, "snap1")
                self.assertEqual(rep_mode["modified_restored"], 1)
                self.assertEqual(stat.S_IMODE(os.lstat(ws / "keep.txt").st_mode), orig_mode)

    def test_undo_two_phase_preflight_preserves_files_on_bad_manifest_and_nested_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            state = ws / ".undo-store"
            (ws / "a.txt").write_text("hello\n", encoding="utf-8")

            # state_dir == workspace_root rejected
            with self.assertRaises(ForgeGuardError) as ctx_eq:
                capture_workspace_undo_snapshot(ws, ws, "bad-eq")
            self.assertEqual(ctx_eq.exception.code, "INVALID_STATE_DIR")

            manifest = capture_workspace_undo_snapshot(ws, state, "nested1")
            self.assertEqual(sorted(manifest["files"].keys()), ["a.txt"])
            restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertTrue((state / "snapshot-nested1.json").is_file())

            # Create post-snapshot file; corrupt blob MUST fail BEFORE deleting post_file.txt!
            post_file = ws / "post_file.txt"
            post_file.write_text("must survive failed restore\n", encoding="utf-8")
            sha = manifest["files"]["a.txt"]["sha256"]
            (state / "blobs" / sha).write_bytes(b"corrupted")
            (ws / "a.txt").unlink()
            with self.assertRaises(ForgeGuardError) as ctx_corrupt:
                restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertEqual(ctx_corrupt.exception.code, "UNDO_BLOB_CORRUPT")
            self.assertTrue(post_file.exists())

            # Traversal, secret, non-canonical duplicate, and file/dir collision manifests MUST fail before delete
            mpath = state / "snapshot-nested1.json"
            for bad_files, exp_code in (
                ({"../escape.txt": {"sha256": hashlib.sha256(b"x").hexdigest(), "size": 1}}, "INVALID_PATH_PREFIX"),
                ({".env": {"sha256": hashlib.sha256(b"x").hexdigest(), "size": 1}}, "INVALID_MANIFEST"),
                (
                    {
                        "a.txt": {"sha256": sha, "size": 6},
                        "./a.txt": {"sha256": sha, "size": 6},
                    },
                    "INVALID_MANIFEST",
                ),
                (
                    {
                        "sub": {"sha256": sha, "size": 6},
                        "sub/child.txt": {"sha256": sha, "size": 6},
                    },
                    "INVALID_MANIFEST",
                ),
            ):
                bad_manifest = dict(manifest)
                bad_manifest["files"] = bad_files
                mpath.write_text(json.dumps(bad_manifest), encoding="utf-8")
                with self.assertRaises(ForgeGuardError) as ctx_bad:
                    restore_workspace_undo_snapshot(ws, state, "nested1")
                self.assertEqual(ctx_bad.exception.code, exp_code)
                self.assertTrue(post_file.exists())

            # Non-canonical single key "./a.txt" must NOT delete a.txt during restore
            canon_manifest = dict(manifest)
            canon_manifest["files"] = {"./a.txt": {"sha256": sha, "size": 6, "mode": manifest["files"]["a.txt"]["mode"]}}
            (state / "blobs" / sha).write_bytes(b"hello\n")
            (ws / "a.txt").write_text("hello\n", encoding="utf-8")
            post_file.unlink()
            mpath.write_text(json.dumps(canon_manifest), encoding="utf-8")
            restore_workspace_undo_snapshot(ws, state, "nested1")
            self.assertTrue((ws / "a.txt").exists())

    def test_plan_mode_purity_blocks_mcp_and_mutating_shell(self) -> None:
        self.assertTrue(verify_plan_mode_readonly_step("read_file", plan_mode=True)["allowed"])

        # Empty / whitespace / non-bool plan_mode fail closed
        for bad_tool in ("", "   "):
            with self.assertRaises(ForgeGuardError):
                verify_plan_mode_readonly_step(bad_tool, plan_mode=True)
        with self.assertRaises(ForgeGuardError):
            verify_plan_mode_readonly_step("read_file", plan_mode=0)  # type: ignore[arg-type]

        # Built-in bash/exec fail closed in plan mode
        for cmd in ("rm -rf /tmp/x", "echo ok"):
            with self.assertRaises(ForgeGuardError) as ctx:
                verify_plan_mode_readonly_step("bash", plan_mode=True, command=cmd)
            self.assertEqual(ctx.exception.code, "PLAN_MODE_MUTATION_FORBIDDEN")

        # Strict allowlist blocks all Review #1 and Review #2 bypasses
        for bad_cmd in (
            "echo ok#; id",
            "echo ok# && id",
            "echo ok# > /dev/null",
            "git diff a#b --output=/dev/null",
            "git grep -iOtrue pattern",
            'git grep --open-f="sh -c id" APP_VERSION',
            "git grep -if /etc/hostname pattern",
            "echo ok &&",
            "echo ok |",
            "echo $API_KEY",
            "git diff $OPTS",
            "git -C /tmp/untrusted status",
            "echo ok\nrm -rf /tmp/x",
            "echo ok & rm -rf /tmp/x",
            "echo pwned 1>/tmp/evil",
            "echo pwned 2>/tmp/evil",
            "echo pwned <> /tmp/evil",
            "GIT_EXTERNAL_DIFF=/tmp/evil git diff",
            "timeout 5 rm -rf /tmp/x",
            "nice -n 10 rm -rf /tmp/x",
            "env -i rm -rf /tmp/x",
            "command -p rm -rf /tmp/x",
            'git -c core.fsmonitor="id" status',
            "git --exec-path=/tmp/evil status",
            "git log --output=/tmp/evil",
            "git show --output=/tmp/evil HEAD",
            "git diff --ext-diff",
            "git branch -l -Df main",
            "git branch -v --set-upstream-to=origin/main",
            "git tag -a -mmsg v1",
            "git -C /repo push origin main",
            "git branch new-branch",
            'eval "rm -rf /tmp/x"',
            "source /tmp/evil.sh",
            ". /tmp/evil.sh",
            "stdbuf -o0 rm -rf /tmp/x",
            "rg --pre bash foo .",
            "find . -fprint /tmp/evil",
            "sed -e 1w/tmp/evil file",
            'python3.12 -c "open(\'x\',\'w\').write(\'y\')"',
            'node -e "require(\'fs\').rmSync(\'x\')"',
            'awk "BEGIN { system(\'rm -rf /\') }"',
            "echo $(id)",
        ):
            with self.assertRaises(ForgeGuardError, msg=bad_cmd):
                verify_plan_mode_readonly_step("read_file", plan_mode=True, command=bad_cmd)

        # Read-only allowlisted commands pass (git -C only within trusted_git_root)
        for ok_cmd in (
            "git -C /repo status",
            "git branch --list",
            "git tag --list",
            "echo ok && git log",
        ):
            self.assertTrue(
                verify_plan_mode_readonly_step(
                    "read_file",
                    plan_mode=True,
                    command=ok_cmd,
                    trusted_git_root="/repo",
                )["allowed"],
                msg=ok_cmd,
            )

        with self.assertRaises(ForgeGuardError) as ctx2:
            verify_plan_mode_readonly_step("mcp__github__create_pr", plan_mode=True)
        self.assertEqual(ctx2.exception.code, "PLAN_MODE_MUTATION_FORBIDDEN")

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
            sym_to_root = Path(tmp) / "sym_to_root"
            sym_to_root.symlink_to(wt_root)

            ok = validate_swarm_worktree_plan(
                wt_root,
                [
                    {"id": "w1", "branch": "refs/heads/b1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]},
                    {"id": "w2", "branch": "b2", "worktree_path": str(wt_root / "w2"), "scope_prefixes": ["tests"]},
                ],
                max_workers=2,
                free_bytes_override=10 * 1024**3,
                total_bytes_override=100 * 1024**3,
                free_inodes_override=50_000,
            )
            self.assertTrue(ok["ok"])

            # Symlink outside root resolving into root blocked
            with self.assertRaises(ForgeGuardError) as ctx_sym:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(sym_to_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx_sym.exception.code, "SWARM_SYMLINK_FORBIDDEN")

            # Escape, scope collision, worktree collision, branch ref/DF collision, NaN ratio, partial override
            with self.assertRaises(ForgeGuardError) as ctx1:
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(Path(tmp) / "outside"), "scope_prefixes": ["a"]}],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            self.assertEqual(ctx1.exception.code, "SWARM_WORKTREE_ESCAPE_FORBIDDEN")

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

            for branch, existing in (
                ("refs/heads/main", ("main",)),
                ("REFS/HEADS/main", ("main",)),
                ("feat/a/sub", ("feat/a",)),
                ("feat/a.lock", ()),
                ("a//b", ()),
            ):
                with self.assertRaises(ForgeGuardError, msg=branch) as ctx_br:
                    validate_swarm_worktree_plan(
                        wt_root,
                        [{"id": "w1", "branch": branch, "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["a"]}],
                        max_workers=2,
                        existing_branches=existing,
                        free_bytes_override=10 * 1024**3,
                        total_bytes_override=100 * 1024**3,
                    )
                self.assertEqual(ctx_br.exception.code, "SWARM_BRANCH_COLLISION_FORBIDDEN")

            with self.assertRaises(ForgeGuardError):
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": None, "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )

            with self.assertRaises(ForgeGuardError):
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    min_free_ratio=float("nan"),
                    free_bytes_override=10 * 1024**3,
                    total_bytes_override=100 * 1024**3,
                )
            with self.assertRaises(ForgeGuardError):
                validate_swarm_worktree_plan(
                    wt_root,
                    [{"id": "w1", "worktree_path": str(wt_root / "w1"), "scope_prefixes": ["core"]}],
                    max_workers=2,
                    free_bytes_override=10 * 1024**3,
                )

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
        fake_overlap = "-----BEGIN X-----BEGIN " + "PRIVATE KEY-----\nOVERLAPSECRET\n-----END " + "PRIVATE KEY-----"
        fake_pgp = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nPGPBODY\n-----END " + "PGP PRIVATE KEY BLOCK-----"
        fake_pat = "github_" + "pat_" + "1234567890abcdef"
        fake_asia = "ASIA" + "1234567890ABCDEF"
        raw = (
            f"keys: MY_{fake_ant} {fake_or} {fake_pat} {fake_asia} jwt={fake_jwt} "
            f"Authorization: Token tok_secret_123456 Authorization: Bearer abc:def$123456 "
            f'Bearer baretoken_123456 Authorization: Basic Zm9vOmJhcg== {{"x-api-key": "quoted_val_1234"}} '
            f"{fake_pem} {fake_overlap} {fake_pgp}"
        )

        scrubbed = scrub_byok_and_tokens_linear(raw)
        for secret in (
            fake_ant,
            fake_or,
            fake_pat,
            fake_asia,
            fake_jwt,
            "tok_secret_123456",
            "abc:def$123456",
            "baretoken_123456",
            "Zm9vOmJhcg==",
            "quoted_val_1234",
            "FAKEBODY",
            "OVERLAPSECRET",
            "PGPBODY",
        ):
            self.assertNotIn(secret, scrubbed)

        # Ensure O(n) PEM scrubber handles repeated unclosed headers without stall
        t0 = time.monotonic()
        scrub_byok_and_tokens_linear("-----BEGIN " * 16000)
        self.assertLess(time.monotonic() - t0, 1.0)

        with tempfile.TemporaryDirectory() as tmp:
            ckpt = write_interrupt_checkpoint_safe(
                tmp,
                session_id="sess-01",
                reason="USER_TAKEOVER_EPOCH_REVOKED",
                turn_watermark=7,
                undo_snapshot_id="snap1",
                revoked_epoch=3,
                summary_text=raw,
            )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(ckpt).st_mode), 0o600)
            data = json.loads(ckpt.read_text(encoding="utf-8"))
            self.assertEqual(data["reason"], "USER_TAKEOVER_EPOCH_REVOKED")
            self.assertEqual(data["turn_watermark"], 7)
            self.assertNotIn(fake_ant, data["summary"])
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
