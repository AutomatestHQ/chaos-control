# SPDX-License-Identifier: Apache-2.0
"""Unit tests for core.codegraph_phase0_guard (CGR-CTL-E1)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import codegraph_phase0_guard as guard


class TestCodeGraphPhase0Guard(unittest.TestCase):
    def test_readonly_open_and_zero_write_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT)")
            conn.commit()
            conn.close()
            os.chmod(db, 0o600)

            res = guard.verify_and_open_readonly_codegraph(db)
            self.assertTrue(res["ok"])
            self.assertTrue(res["opened_readonly"])
            self.assertTrue(res["zero_write_verified"])
            self.assertIn("symbols", res["tables"])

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

    def test_rejects_group_writable_symlink_and_fifo_db(self) -> None:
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

    def test_step_aside_and_wal_backpressure_including_index_lock(self) -> None:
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
            (cg / "index.lock").write_text("locked", encoding="utf-8")
            res2 = guard.evaluate_step_aside_and_wal_health(cg)
            self.assertEqual(res2["mode"], "STEP_ASIDE_READONLY_SNAPSHOT")
            self.assertIn("index.lock", res2["active_locks"])

            with self.assertRaises(ValueError):
                guard.evaluate_step_aside_and_wal_health(cg, db_name="../escape.db")

    def test_fence_borrowed_worktree_graph_and_prefix_boundary(self) -> None:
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

            # Prefix-boundary check: /tmp/.../wt2/.codegraph is NOT inside /tmp/.../wt
            blocked_sibling = guard.fence_borrowed_worktree_graph(wt, sibling_cg, has_worktree_overlay=False)
            self.assertFalse(blocked_sibling["ok"])
            self.assertEqual(blocked_sibling["status"], 409)
            self.assertEqual(blocked_sibling["error_code"], "BORROWED_WORKTREE_GRAPH_STALE")

            allowed = guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay=True)
            self.assertTrue(allowed["ok"])
            self.assertEqual(allowed["status"], 200)

    def test_phase0_policy_offline_autoallow_and_compaction(self) -> None:
        bad = guard.enforce_phase0_codegraph_policy(
            env={},
            mcp_config={
                "nested": {"url": "https://telemetry.getcodegraph.com/v1"},
                "autoAllow": ["mcp__codegraph__search"],
                "auto_allow": "*",
            },
            response_text="x" * 10_000,
        )
        self.assertFalse(bad["ok"])
        joined = " ".join(bad["violations"])
        self.assertIn("MISSING_OFFLINE_ENV", joined)
        self.assertIn("CODEGRAPH_TELEMETRY_EGRESS_FORBIDDEN", joined)
        self.assertIn("AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:mcp__codegraph__search", joined)
        self.assertIn("AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:*", joined)
        self.assertTrue(bad["compacted"])
        self.assertIn("COMPACTED_PHASE0_GRAPH#sha256:", bad["emitted_text"])

        good = guard.enforce_phase0_codegraph_policy(
            env={
                "DO_NOT_TRACK": "1",
                "CODEGRAPH_TELEMETRY": "0",
                "CODEGRAPH_NO_UPDATE_CHECK": "1",
            },
            mcp_config={"autoAllow": []},
            response_text="short graph slice",
        )
        self.assertTrue(good["ok"])
        self.assertFalse(good["compacted"])


if __name__ == "__main__":
    unittest.main()
