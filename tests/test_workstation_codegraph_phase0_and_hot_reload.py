#!/usr/bin/env python3
"""#112 workstation codegraph Phase 0 serving and mtime hot-reload."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.codegraph_serve import CodeGraphRegistry
from security import chaos_crypto as cc


class CodeGraphPhase0Tests(unittest.TestCase):
    def test_explore_is_phase0_and_registry_hot_reloads(self) -> None:
        self.assertIn("codegraph.explore", cc.DESKTOP_READONLY_EXTRA_OPS)
        self.assertNotIn("codegraph.explore", cc.MUTATING_OPS)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "graph.sqlite"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE symbols (name TEXT, path TEXT, line INTEGER)")
            conn.execute("INSERT INTO symbols VALUES ('Alpha', 'a.py', 3)")
            conn.commit()
            conn.close()
            registry_path = root / "codegraph-registry.json"
            registry = CodeGraphRegistry(registry_path)
            registry.write_registry({"repos": {"repo-a": {"sqlite_path": str(db)}}})
            self.assertEqual(registry_path.stat().st_mode & 0o777, 0o600)
            first = registry.explore("alp")
            self.assertTrue(first["phase0_readonly"])
            self.assertFalse(first["mutating"])
            self.assertEqual(first["hits"][0]["name"], "Alpha")

            conn = sqlite3.connect(db)
            conn.execute("INSERT INTO symbols VALUES ('Alpine', 'b.py', 9)")
            conn.commit()
            conn.close()
            time.sleep(0.01)
            os.utime(registry_path, None)
            # Force reload by rewriting registry mtime through write_registry.
            registry.write_registry({"repos": {"repo-a": {"sqlite_path": str(db)}}})
            second = registry.explore("alp")
            names = {hit["name"] for hit in second["hits"]}
            self.assertIn("Alpine", names)


if __name__ == "__main__":
    unittest.main()
