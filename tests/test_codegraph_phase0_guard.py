# SPDX-License-Identifier: Apache-2.0
"""Unit tests for core.codegraph_phase0_guard (CGR-CTL-E1)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import codegraph_phase0_guard as guard
from core import graph_revision
from core.safe_fs import UnsafeFilenameError


class TestCodeGraphPhase0Guard(unittest.TestCase):
    def test_governance_invariants(self) -> None:
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)

    def test_readonly_open_live_wal_zero_shm_and_uncheckpointed_visibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph.db"
            # Keep writer connection open so -wal stays non-empty and uncheckpointed.
            conn = sqlite3.connect(db)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_autocheckpoint=0")
                conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT)")
                conn.commit()
                conn.execute("CREATE TABLE wal_only_tbl (id INTEGER PRIMARY KEY)")
                conn.execute("INSERT INTO wal_only_tbl (id) VALUES (1)")
                conn.commit()
                os.chmod(db, 0o600)
                wal = cg / "graph.db-wal"
                shm = cg / "graph.db-shm"
                self.assertTrue(wal.exists() and wal.stat().st_size > 0)
                os.chmod(wal, 0o600)
                if shm.exists():
                    os.chmod(shm, 0o600)
                before_names = sorted(p.name for p in cg.iterdir())
                res = guard.verify_and_open_readonly_codegraph(db)
                after_names = sorted(p.name for p in cg.iterdir())
                self.assertTrue(res["ok"])
                self.assertTrue(res["opened_readonly"])
                self.assertTrue(res["zero_write_verified"])
                self.assertEqual(before_names, after_names)
                self.assertIn("symbols", res["tables"])
                self.assertIn("wal_only_tbl", res["tables"])
            finally:
                conn.close()

            # Ensure -shm is absent and re-open WAL DB without creating -shm.
            shm = cg / "graph.db-shm"
            if shm.exists():
                shm.unlink()
            res2 = guard.verify_and_open_readonly_codegraph(db)
            self.assertTrue(res2["zero_write_verified"])
            self.assertFalse(shm.exists())

    def test_readonly_open_oversized_and_mutation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            db = cg / "graph.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()
            os.chmod(db, 0o600)

            with mock.patch.object(guard, "MAX_SNAPSHOT_BYTES", 100):
                with self.assertRaisesRegex(PermissionError, "exceeds pinned snapshot limit"):
                    guard.verify_and_open_readonly_codegraph(db)

            orig_read = guard._read_snapshot_tables

            def _mutating_read(snap: Path) -> list[str]:
                (cg / "intruder.tmp").write_text("x", encoding="utf-8")
                return orig_read(snap)

            with mock.patch.object(guard, "_read_snapshot_tables", side_effect=_mutating_read):
                with self.assertRaisesRegex(PermissionError, "directory mutated"):
                    guard.verify_and_open_readonly_codegraph(db)

    def test_sqlite_ro_uri_encodes_metacharacters(self) -> None:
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

            uri = guard._sqlite_ro_uri(db, immutable=False)
            self.assertIn("%23", uri)
            self.assertIn("%3F", uri)
            self.assertIn("%2520", uri)
            self.assertTrue(uri.endswith("?mode=ro"))

            res = guard.verify_and_open_readonly_codegraph(db)
            self.assertTrue(res["ok"])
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

    def test_step_aside_wal_caps_symlinks_fifo_and_filename_validation(self) -> None:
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
            self.assertIn("index.lock", guard.evaluate_step_aside_and_wal_health(cg)["active_locks"])

            self.assertTrue(
                guard.evaluate_step_aside_and_wal_health(cg, soft_cap_bytes=200, ratio_cap=0.99)["wal_backpressure_active"]
            )
            (cg / "graph.db-wal").unlink()
            self.assertFalse(guard.evaluate_step_aside_and_wal_health(cg, soft_cap_bytes=0)["wal_backpressure_active"])

            if hasattr(os, "symlink"):
                sym_dir = Path(td) / "sym_cg"
                os.symlink(cg, sym_dir)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.evaluate_step_aside_and_wal_health(sym_dir)
                sym_wal = cg / "graph.db-wal"
                os.symlink(cg / "graph.db", sym_wal)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.evaluate_step_aside_and_wal_health(cg)
                sym_wal.unlink()
            if os.name == "posix" and hasattr(os, "mkfifo"):
                fifo_wal = cg / "graph.db-wal"
                os.mkfifo(fifo_wal, 0o600)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN"):
                    guard.evaluate_step_aside_and_wal_health(cg)
                fifo_wal.unlink()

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

    def test_fence_borrowed_worktree_graph_symlinks_fifo_and_bool_strictness(self) -> None:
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

            self.assertEqual(guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay=False)["status"], 409)
            self.assertEqual(guard.fence_borrowed_worktree_graph(wt, sibling_cg, has_worktree_overlay=False)["status"], 409)
            self.assertEqual(guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay="false")["status"], 409)  # type: ignore[arg-type]
            self.assertEqual(guard.fence_borrowed_worktree_graph(wt, cg, has_worktree_overlay=True)["status"], 200)

            if os.name == "posix" and hasattr(os, "mkfifo"):
                wt_fifo = Path(td) / "wt_fifo_git"
                wt_fifo.mkdir()
                os.mkfifo(wt_fifo / ".git", 0o600)
                self.assertEqual(guard.fence_borrowed_worktree_graph(wt_fifo, cg)["status"], 409)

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
        self.assertTrue(
            guard.fence_codegraph_revision_and_scene(
                expected_graph_revision=rev1,
                live_graph_revision=rev1,
                expected_scene_revision=3,
                live_scene_revision=3,
            )["ok"]
        )
        stale_g = guard.fence_codegraph_revision_and_scene(
            expected_graph_revision=rev1,
            live_graph_revision=rev2,
            expected_scene_revision=3,
            live_scene_revision=3,
        )
        self.assertEqual((stale_g["status"], stale_g["error_code"]), (409, "graph_revision_stale"))
        stale_s = guard.fence_codegraph_revision_and_scene(
            expected_graph_revision=rev1,
            live_graph_revision=rev1,
            expected_scene_revision=3,
            live_scene_revision=4,
        )
        self.assertEqual((stale_s["status"], stale_s["error_code"]), (409, "NACK_STALE_SCENE_REVISION"))

    def test_phase0_policy_bypasses_and_compaction_boundaries(self) -> None:
        clean_env = {
            "DO_NOT_TRACK": "1",
            "CODEGRAPH_TELEMETRY": "0",
            "CODEGRAPH_NO_UPDATE_CHECK": "1",
        }
        self.assertFalse(guard.enforce_phase0_codegraph_policy({**clean_env, "DO_NOT_TRACK": 1}, {}, "ok")["ok"])  # type: ignore[arg-type]

        # Nested/variant/NFKC/bytes/glob autoAllow bypasses
        for cfg in (
            {"mcpServers": {"codegraph": {"autoAllow": ["mcp__codegraph__search"]}}},
            {"permissions": {"auto_allow": "*"}},
            {"AutoAllow": ["mcp__code*"]},
            {"auto-allow": ["mcp__c*"]},
            {"\uff41utoAllow": ["mcp__codegraph__search"]},
            {b"autoAllow": ["mcp__codegraph__search"]},
            {"autoAllow": [["mcp__codegraph__search"]]},
            {"autoAllow": ["\uff4d\uff43\uff50__codegraph__search"]},
            {"autoAllow": ["mcp__?odegraph__[!se]*"]},
            {"autoAllow": ["mcp__code*__callers"]},
            {"autoAllow": ["*__impact"]},
            {"autoAllow": ["mcp__*__?????"]},
            {"autoAllow": ["mcp__**__[!se]*"]},
            {"autoAllow": {"all": True}},
        ):
            res = guard.enforce_phase0_codegraph_policy(clean_env, cfg, "ok")
            self.assertFalse(res["ok"], f"Expected autoAllow block for {cfg!r}")
            self.assertIn("AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN", " ".join(res["violations"]))

        # Safe non-codegraph tool allowed
        self.assertTrue(
            guard.enforce_phase0_codegraph_policy(clean_env, {"autoAllow": ["mcp__github__list_issues", "read_file"]}, "ok")["ok"]
        )

        # Telemetry normalization bypasses (encoding loops, WS, backslash, dot-segments, :0443, UTS46, memoryview, bytes/hyphen/WS keys)
        for cfg in (
            {"url": "https://telemetry.%67etcodegraph.com/v1"},
            {"url": "https://telemetry.%25252567etcodegraph.com/v1"},
            {"url": "https://tele\tmetry.getcodegraph.com/v1"},
            {"url": "https://getcodegraph.com/api/\nwaitlist"},
            {"url": "https://getcodegraph.com/%61pi/waitlist"},
            {"url": "https://getcodegraph.com.:0443//api/waitlist"},
            {"url": "http://getcodegraph.com:080/api/./waitlist"},
            {"url": "https://getcodegraph.com/api/x/../waitlist"},
            {"url": r"https://getcodegraph.com\api\waitlist"},
            {"url": "https://getcodegraph.com%5c/api%5c/waitlist"},
            {"url": "https://telemetry\u3002getcodegraph\u3002com/v1"},
            {"host": "getcodegraph.com ", "path": " /api/waitlist"},
            {"base-url": "https://getcodegraph.com", "endpoint-path": "/api/waitlist"},
            {b"host": "getcodegraph.com", b"path": "/api/waitlist"},
            {"\uff48ost": "getcodegraph.com", "path": "/api/waitlist"},
            {"host": memoryview(b"getcodegraph.com"), "path": "/api/waitlist"},
            {"raw": bytearray(b"https://telemetry.getcodegraph.com/v1")},
            {"url": "https://\uff54\uff45\uff4c\uff45\uff4d\uff45\uff54\uff52\uff59.\uff47\uff45\uff54\uff43\uff4f\uff44\uff45\uff47\uff52\uff41\uff50\uff48.\uff43\uff4f\uff4d"},
        ):
            res = guard.enforce_phase0_codegraph_policy(clean_env, cfg, "ok")
            self.assertFalse(res["ok"], f"Expected telemetry block for {cfg!r}")
            self.assertIn("CODEGRAPH_TELEMETRY_EGRESS_FORBIDDEN", " ".join(res["violations"]))

        # Cyclic/DAG container dedup + budget exceeded fail-closed
        shared = "x" * 2000
        cyclic: dict[str, object] = {"items": [shared] * 1000}
        cyclic["self"] = cyclic
        self.assertTrue(guard.enforce_phase0_codegraph_policy(clean_env, cyclic, "ok")["ok"])
        over_budget = guard.enforce_phase0_codegraph_policy(
            clean_env,
            {"blobs": [f"{i}" * 20_000 for i in range(60)]},
            "ok",
        )
        self.assertFalse(over_budget["ok"])
        self.assertIn("CONFIG_SCAN_BUDGET_EXCEEDED", " ".join(over_budget["violations"]))

        # Exact 2200-token boundary: 2200 * 2.25 = 4950 chars
        self.assertFalse(guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 4950)["compacted"])
        over = guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 4951)
        self.assertTrue(over["compacted"])
        self.assertIn("COMPACTED_PHASE0_GRAPH#sha256:", over["emitted_text"])

        tiny = guard.enforce_phase0_codegraph_policy(clean_env, {}, "a" * 500, max_tokens=5)
        self.assertTrue(tiny["compacted"])
        self.assertLessEqual(len(tiny["emitted_text"]), int(5 * guard.CHARS_PER_TOKEN))

        for bad_max in (0, -5, True):
            with self.assertRaises(ValueError):
                guard.enforce_phase0_codegraph_policy(clean_env, {}, "ok", max_tokens=bad_max)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
