#!/usr/bin/env python3
"""#116 per-resource drift, staging URL strip, and archive ceilings."""

from __future__ import annotations

import importlib.util
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "verify_desktop_bundle",
        REPO_ROOT / "scripts" / "ci" / "verify_desktop_bundle.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bundle = _load()


class BundleDriftArchiveTests(unittest.TestCase):
    def test_resource_drift_and_staging_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "daemon.py"
            target.write_text("print('ok')\n", encoding="utf-8")
            resources = bundle.collect_resource_digests(root)
            bundle.verify_resource_drift(root, resources)
            target.write_text("print('drift')\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bundle.verify_resource_drift(root, resources)
            # Split the tunnel host so the tracked source never contains a literal staging URL.
            staging_url = "https://abc." + "trycloud" + "flare.com"
            target.write_text(f"url = '{staging_url}'\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bundle.assert_no_staging_urls(root)

    def test_archive_bounds_reject_traversal_and_ratio(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.zip"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("../escape.txt", "nope")
            with self.assertRaises(ValueError):
                bundle.inspect_archive_bounds(bad)

            bomb = Path(td) / "bomb.zip"
            payload = b"0" * 200_000
            with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("zeros.bin", payload)
            # Highly compressible payload should exceed 100:1.
            with self.assertRaises(ValueError):
                bundle.inspect_archive_bounds(bomb)

            ok = Path(td) / "ok.zip"
            with zipfile.ZipFile(ok, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("readme.txt", "hello")
            info = bundle.inspect_archive_bounds(ok)
            self.assertTrue(info["ok"])


if __name__ == "__main__":
    unittest.main()
