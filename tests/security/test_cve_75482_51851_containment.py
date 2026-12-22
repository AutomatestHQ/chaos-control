#!/usr/bin/env python3
"""#157 trajectory path-traversal containment."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.safe_fs import read_contained_regular_file


class TrajectoryContainmentTests(unittest.TestCase):
    def test_rejects_traversal_symlink_nul_and_encoded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ok.json").write_text('{"ok": true}', encoding="utf-8")
            outside = root.parent / "outside-secret.json"
            outside.write_text('{"secret": true}', encoding="utf-8")
            self.addCleanup(lambda: outside.unlink(missing_ok=True))
            self.assertEqual(
                read_contained_regular_file("ok.json", root, require_json=True),
                b'{"ok": true}',
            )
            for bad in ("../outside-secret.json", "%2e%2e/outside-secret.json", "ok.json\x00.txt"):
                with self.assertRaises(ValueError):
                    read_contained_regular_file(bad, root)
            link = root / "link.json"
            os.symlink(outside, link)
            with self.assertRaises(ValueError):
                read_contained_regular_file(link, root)


if __name__ == "__main__":
    unittest.main()
