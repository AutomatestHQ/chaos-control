#!/usr/bin/env python3
"""#145 exact-match focus-free patch applier."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location(
        "atomic_patch_applier", REPO_ROOT / "desktop-agent" / "atomic_patch_applier.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


patcher = _load()


class AtomicPatchApplierTests(unittest.TestCase):
    def test_exact_single_match_and_ambiguous_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "src.py"
            path.write_bytes(b"alpha\r\nbeta\r\n")
            ok = patcher.apply_exact_patch(path, "beta", "gamma")
            self.assertTrue(ok["ok"], ok)
            self.assertFalse(ok["focus_disrupted"])
            self.assertIn(b"\r\n", path.read_bytes())
            path.write_text("one\none\n", encoding="utf-8")
            amb = patcher.apply_exact_patch(path, "one", "two")
            self.assertEqual(amb["error_code"], "PATCH_AMBIGUOUS")
            fuzzy = patcher.apply_exact_patch(path, "one", "two", fuzzy_threshold=0.8)
            self.assertEqual(fuzzy["error_code"], "PATCH_FUZZY_FORBIDDEN")
