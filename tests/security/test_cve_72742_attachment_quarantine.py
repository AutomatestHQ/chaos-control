#!/usr/bin/env python3
"""#158 multimodal path quarantine and dynamic tool-source ban."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.attachment_handle_quarantine import (
    reject_dynamic_tool_source,
    resolve_attachment_handle,
    sanitize_multimodal_field,
)


class AttachmentQuarantineTests(unittest.TestCase):
    def test_rejects_host_path_strings(self) -> None:
        for value in ("/etc/passwd", "~/.ssh/id_ed25519", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                sanitize_multimodal_field(value, field="image")

    def test_handle_reads_only_staging_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "shot.png").write_bytes(b"png")
            data = resolve_attachment_handle(
                {"handle": "att-1", "name": "shot.png"},
                staging_root=root,
            )
            self.assertEqual(data, b"png")
            with self.assertRaises(ValueError):
                resolve_attachment_handle(
                    {"handle": "att-1", "name": "../shot.png"},
                    staging_root=root,
                )

    def test_rejects_dynamic_tool_source(self) -> None:
        with self.assertRaises(ValueError):
            reject_dynamic_tool_source({"run_tool_from_source": "print(1)"})


if __name__ == "__main__":
    unittest.main()
