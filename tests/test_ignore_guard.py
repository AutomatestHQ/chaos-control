#!/usr/bin/env python3
"""#145 realpath ignore guard."""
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
        "ignore_guard", REPO_ROOT / "desktop-agent" / "ignore_guard.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load()


class IgnoreGuardTests(unittest.TestCase):
    def test_symlink_escape_and_ignore_denied(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            outside = Path(td) / "outside"
            root.mkdir()
            outside.mkdir()
            secret = outside / "secret.txt"
            secret.write_text("nope", encoding="utf-8")
            link = root / "escape"
            link.symlink_to(secret)
            escaped = guard.confine_realpath(root, link)
            self.assertFalse(escaped["ok"])
            (root / ".env").write_text("x", encoding="utf-8")
            ignored = guard.confine_realpath(root, root / ".env")
            self.assertFalse(ignored["ok"])
            ok_file = root / "readme.txt"
            ok_file.write_text("ok", encoding="utf-8")
            allowed = guard.confine_realpath(root, ok_file)
            self.assertTrue(allowed["ok"], allowed)
