# SPDX-License-Identifier: Apache-2.0
"""Unit tests for core.codegraph_phase0_guard (CGR-CTL-E1)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import codegraph_phase0_guard as guard
from core import graph_revision
from core.safe_fs import UnsafeFilenameError


class TestCodeGraphPhase0Guard(unittest.TestCase):
    def test_governance_invariants(self) -> None:
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)

    def test_readonly_open_and_zero_write_verification_including_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph.db"
            conn = sqlite3.connect(db)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("INSERT INTO symbols (name) VALUES ('hello')")
            conn.commit()
            conn.close()
            os.chmod(db, 0o600)
            for aux in (cg / "graph.db-wal", cg / "graph.db-shm"):
                if aux.exists():
                    os.chmod(aux, 0o600)
            before_names = sorted(p.name for p in cg.iterdir())

            res = guard.verify_and_open_readonly_codegraph(db)
            after_names = sorted(p.name for p in cg.iterdir())
            self.assertTrue(res["ok"])
            self.assertTrue(res["opened_readonly"])
            self.assertTrue(res["zero_write_verified"])
            self.assertIn("symbols", res["tables"])
            self.assertEqual(before_names, after_names)

            # Remove any -shm file and verify opening WAL DB creates ZERO -shm in .codegraph/
            shm = cg / "graph.db-shm"
            if shm.exists():
                shm.unlink()
            res2 = guard.verify_and_open_readonly_codegraph(db)
            self.assertTrue(res2["zero_write_verified"])
            self.assertFalse(shm.exists())

    def test_readonly_open_handles_uri_metacharacters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / "cg dir#1?x=1%20"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph#1?a=b.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()
            os.chmod(db, 0o600)

            res = guard.verify_and_open_readonly_codegraph(db)
            self.assertTrue(res["ok"])
            self.assertTrue(res["zero_write_verified"])
            self.assertEqual(res["tables"], ["symbols"])

    def test_rejects_group_writable_symlink_ancestor_and_fifo_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE t (id INTEGER)")
            conn.commit()
            conn.close()
            if os.name == "posix":
                os.chmod(db, 0o664)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.verify_and_open_readonly_codegraph(db)
                os.chmod(db, 0o600)
                os.chmod(cg, 0o775)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.verify_and_open_readonly_codegraph(db)
                os.chmod(cg, 0o700)
                if hasattr(os, "mkfifo"):
                    fifo = cg / "pipe.db"
                    os.mkfifo(fifo, 0o600)
                    with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                        guard.verify_and_open_readonly_codegraph(fifo)
            if hasattr(os, "symlink"):
                lnk = cg / "link.db"
                os.symlink(db, lnk)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.verify_and_open_readonly_codegraph(lnk)
                evil_parent = Path(td) / "evil_link"
                os.symlink(Path(td), evil_parent)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.verify_and_open_readonly_codegraph(evil_parent / ".codegraph" / "graph.db")

    def test_rejects_invalid_sqlite_magic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            bad = cg / "fake.db"
            bad.write_bytes(b"NOT_SQLITE_DATA_1234")
            os.chmod(bad, 0o600)
            with self.assertRaisesRegex(ValueError, "INVALID_SQLITE_MAGIC"):
                guard.verify_and_open_readonly_codegraph(bad)

    def test_step_aside_wal_caps_and_filename_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir()
            (cg / "graph.db").write_bytes(b"a" * 1000)
            (cg / "graph.db-wal").write_bytes(b"b" * 300)
            (cg / "writer.pid").write_text("4242", encoding="utf-8")

            res = guard.evaluate_step_aside_and_wal_health(cg)
            self.assertEqual(res["mode"], "STEP_ASIDE_READONLY_SNAPSHOT")
            self.assertTrue(res["wal_backpressure_active"])
            self.assertTrue(res["non_blocking"])
            self.assertIn("writer.pid", res["active_locks"])

            (cg / "writer.pid").unlink()
            (cg / "rebuild.pid").write_text("1", encoding="utf-8")
            self.assertIn("rebuild.pid", guard.evaluate_step_aside_and_wal_health(cg)["active_locks"])
            (cg / "rebuild.pid").unlink()
            (cg / "index.lock").write_text("locked", encoding="utf-8")
            res2 = guard.evaluate_step_aside_and_wal_health(cg)
            self.assertEqual(res2["mode"], "STEP_ASIDE_READONLY_SNAPSHOT")
            self.assertIn("index.lock", res2["active_locks"])

            # Soft-cap trigger even when ratio is tiny
            res_soft = guard.evaluate_step_aside_and_wal_health(cg, soft_cap_bytes=200, ratio_cap=0.99)
            self.assertTrue(res_soft["wal_backpressure_active"])
            # Absent/empty WAL must not trigger backpressure even with soft_cap_bytes=0
            (cg / "graph.db-wal").unlink()
            self.assertFalse(guard.evaluate_step_aside_and_wal_health(cg, soft_cap_bytes=0)["wal_backpressure_active"])

            for bad_name in ("../escape.db", "a\x00b.db", "graph.db:ads", "CON.db"):
                with self.assertRaises(UnsafeFilenameError):
                    guard.evaluate_step_aside_and_wal_health(cg, db_name=bad_name)
            for bad_soft in (float("nan"), float("inf"), -1, True, "100", 12.5):
                with self.assertRaises(ValueError):
                    guard.evaluate_step_aside_and_wal_health(cg, soft_cap_bytes=bad_soft)  # type: ignore[arg-type]
            for bad_ratio in (float("nan"), float("inf"), 0, -0.1, False, "0.25"):
                with self.assertRaises(ValueError):
                    guard.evaluate_step_aside_and_wal_health(cg, ratio_cap=bad_ratio)  # type: ignore[arg-type]
            with self.assertRaises(FileNotFoundError):
                guard.evaluate_step_aside_and_wal_health(Path(td) / "missing")

    def test_fence_borrowed_worktree_graph_symlinks_and_bool_strictness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "main"
            wt = Path(td) / "wt"
            wt_sibling = Path(td) / "wt2"
            base.mkdir()
            wt.mkdir()
            wt_sibling.mkdir()
            cg = base / ".codegraph"
            cg.mkdir()
            sibling_cg = wt_sibling / ".codegraph"
            sibling_cg.mkdir()
            (wt / ".git").write_text(f"gitdir: {base}/.git/worktrees/wt\n", encoding="utf-8")

            blocked = guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay=False)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["status"], 409)
            self.assertEqual(blocked["error_code"], "BORROWED_WORKTREE_GRAPH_STALE")

            # Prefix-boundary check: wt2/.codegraph is NOT inside wt
            blocked_sibling = guard.fence_borrowed_worktree_graph(wt, sibling_cg, has_worktree_overlay=False)
            self.assertEqual(blocked_sibling["status"], 409)

            # Truthy non-bool must NOT bypass the 409 fence
            blocked_truthy = guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay="false")  # type: ignore[arg-type]
            self.assertEqual(blocked_truthy["status"], 409)

            allowed = guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay=True)
            self.assertTrue(allowed["ok"])
            self.assertEqual(allowed["status"], 200)

            if hasattr(os, "symlink"):
                wt_link_cg = wt / ".codegraph"
                os.symlink(cg, wt_link_cg)
                self.assertEqual(guard.fence_borrowed_worktree_graph(wt, wt_link_cg)["status"], 409)

                wt_sym_git = Path(td) / "wt_sym_git"
                wt_sym_git.mkdir()
                os.symlink(wt / ".git", wt_sym_git / ".git")
                self.assertEqual(guard.fence_borrowed_worktree_graph(wt_sym_git, cg)["status"], 409)

    def test_fence_codegraph_revision_and_scene_delegation(self) -> None:
        rev1 = graph_revision.compute_graph_revision(
            repo_id="r", head_sha="a" * 40, wal_commit_seq=1, dirty_file_hashes=()
        )
        rev2 = graph_revision.compute_graph_revision(
            repo_id="r", head_sha="b" * 40, wal_commit_seq=2, dirty_file_hashes=()
        )
        ok = guard.fence_codegraph_revision_and_scene(
            expected_graph_revision=rev1,
            live_graph_revision=rev1,
            expected_scene_revision=3,
            live_scene_revision=3,
        )
        self.assertTrue(ok["ok"])
        stale = guard.fence_codegraph_revision_and_scene(
            expected_graph_revision=rev1,
            live_graph_revision=rev2,
            expected_scene_revision=3,
            live_scene_revision=3,
        )
        self.assertEqual(stale["status"], 409)
        self.assertEqual(stale["error_code"], "graph_revision_stale")

    def test_phase0_policy_bypasses_and_compaction_boundaries(self) -> None:
        clean_env = {
            "DO_NOT_TRACK": "1",
            "CODEGRAPH_TELEMETRY": "0",
            "CODEGRAPH_NO_UPDATE_CHECK": "1",
        }
        # Non-str env value must fail closed
        non_str_env = {**clean_env, "DO_NOT_TRACK": 1}
        self.assertFalse(guard.enforce_phase0_codegraph_policy(non_str_env, {}, "ok")["ok"])  # type: ignore[arg-type]

        # Nested/variant/glob autoAllow bypasses
        for cfg in (
            {"mcpServers": {"codegraph": {"autoAllow": ["mcp__codegraph__search"]}}},
            {"permissions": {"auto_allow": "*"}},
            {"AutoAllow": ["mcp__code*"]},
            {"auto-allow": ["mcp__c*"]},
            {"autoAllow": [["mcp__codegraph__search"]]},
            {"autoAllow": ["*codegraph*"]},
            {"autoAllow": ["mcp__*__search"]},
            {"autoAllow": {"all": True}},
        ):
            res = guard.enforce_phase0_codegraph_policy(clean_env, cfg, "ok")
            self.assertFalse(res["ok"], f"Expected autoAllow block for {cfg!r}")
            self.assertIn("AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN", " ".join(res["violations"]))

        # Telemetry normalization bypasses
        for cfg in (
            {"url": "https://telemetry.%67etcodegraph.com/v1"},
            {"url": "https://getcodegraph.com/%61pi/waitlist"},
            {"url": "https://getcodegraph.com.:443//api/waitlist"},
            {"url": r"https:\/\/getcodegraph.com\/api\/waitlist"},
            {"host": "getcodegraph.com", "path": "/api/waitlist"},
            {"url": "https://\uff54\uff45\uff4c\uff45\uff4d\uff45\uff54\uff52\uff59.\uff47\uff45\uff54\uff43\uff4f\uff44\uff45\uff47\uff52\uff41\uff50\uff48.\uff43\uff4f\uff4d"},
            {"raw": bytearray(b"https://telemetry.getcodegraph.com/v1")},
        ):
            res = guard.enforce_phase0_codegraph_policy(clean_env, cfg, "ok")
            self.assertFalse(res["ok"], f"Expected telemetry block for {cfg!r}")
            self.assertIn("CODEGRAPH_TELEMETRY_EGRESS_FORBIDDEN", " ".join(res["violations"]))

        # Cyclic/DAG container amplification is bounded cleanly
        shared = "x" * 2000
        cyclic: dict[str, object] = {"items": [shared] * 1000}
        cyclic["self"] = cyclic
        cyc_res = guard.enforce_phase0_codegraph_policy(clean_env, cyclic, "ok")
        self.assertTrue(cyc_res["ok"])

        # Exact 2200-token boundary: 2200 * 2.25 = 4950 chars
        self.assertFalse(guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 4950)["compacted"])
        over = guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 4951)
        self.assertTrue(over["compacted"])
        self.assertIn("COMPACTED_PHASE0_GRAPH#sha256:", over["emitted_text"])

        # Tiny max_tokens keeps compacted marker bounded
        tiny = guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 500, max_tokens=5)
        self.assertTrue(tiny["compacted"])
        self.assertLessEqual(len(tiny["emitted_text"]), int(5 * guard.CHARS_PER_TOKEN))

        for bad_max in (0, -5, True):
            with self.assertRaises(ValueError):
                guard.enforce_phase0_codegraph_policy(clean_env, {}, "ok", max_tokens=bad_max)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
