#!/usr/bin/env python3
"""#156 declared reads/writes state-slice guard."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.state_slice_guard import enforce_declared_write, project_reads


class StateSliceGuardTests(unittest.TestCase):
    def test_undeclared_write_rejected(self) -> None:
        step = {"cmd": "ping", "reads": ["a"], "writes": ["b"]}
        with self.assertRaises(ValueError) as ctx:
            enforce_declared_write(step, {"a": 1, "b": 2}, {"a": 1, "b": 3, "c": 9})
        self.assertIn("UNDECLARED_STATE_WRITE", str(ctx.exception))

    def test_declared_write_allowed(self) -> None:
        step = {"cmd": "ping", "reads": ["a"], "writes": ["b"]}
        out = enforce_declared_write(step, {"a": 1, "b": 2}, {"a": 1, "b": 3})
        self.assertTrue(out["enforced"])
        self.assertEqual(project_reads(step, {"a": 1, "b": 2, "c": 3}), {"a": 1})

    def test_schema_rejects_non_list(self) -> None:
        with self.assertRaises(ValueError):
            enforce_declared_write({"writes": "b"}, {}, {"b": 1})


if __name__ == "__main__":
    unittest.main()
