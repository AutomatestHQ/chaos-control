#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Focused unit tests for #277: zero-TOCTOU fd-based file.read error mapping."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT, _ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core import safe_fs  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
import shaft_mcp_bridge as smb  # noqa: E402


class FileReadToctou277Tests(unittest.TestCase):
    def _make_bridge(self, root: Path) -> smb.DesktopBatchExecutor:
        bridge = smb.DesktopBatchExecutor(
            nickname="test",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[root],
            mock_backend=True,
        )
        bridge._batch_preauthorized = True
        return bridge

    def test_missing_file_maps_to_file_not_found_without_lexists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            bridge = self._make_bridge(root)
            with mock.patch("os.path.lexists", side_effect=AssertionError("lexists TOCTOU forbidden")):
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    bridge._execute_step_uncached({"cmd": "file.read", "path": "does-not-exist.txt"})
            self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")

    def test_symlink_swap_race_maps_to_file_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            secret = root / "target.txt"
            secret.write_text("hello", encoding="utf-8")
            link = root / "race.txt"
            os.symlink(secret, link)
            bridge = self._make_bridge(root)

            # Simulate symlink swapped in AFTER confine_realpath returned the confined path.
            fake_confined = {"ok": True, "path": str(link), "relative": "race.txt"}
            with (
                mock.patch("ignore_guard.confine_realpath", return_value=fake_confined),
                mock.patch("os.path.lexists", side_effect=AssertionError("lexists TOCTOU forbidden")),
            ):
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    bridge._execute_step_uncached({"cmd": "file.read", "path": "race.txt"})
            self.assertEqual(ctx.exception.code, "FILE_UNREADABLE")

    def test_regular_file_and_oversized_file_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ok_file = root / "note.txt"
            ok_file.write_text("clean content", encoding="utf-8")
            big_file = root / "big.txt"
            big_file.write_bytes(b"a" * 70_000)
            bridge = self._make_bridge(root)

            res = bridge._execute_step_uncached({"cmd": "file.read", "path": "note.txt"})
            self.assertTrue(res["ok"])
            self.assertEqual(res["text"], "clean content")

            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                bridge._execute_step_uncached({"cmd": "file.read", "path": "big.txt"})
            self.assertEqual(ctx.exception.code, "FILE_UNREADABLE")

    def test_safe_fs_read_regular_file_missing_ok_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "absent.txt"
            self.assertIsNone(safe_fs.read_regular_file(missing))
            with self.assertRaises(FileNotFoundError):
                safe_fs.read_regular_file(missing, missing_ok=False)


if __name__ == "__main__":
    unittest.main()
