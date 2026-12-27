#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ChaosControl commit-derived CalVer versioning & resolver."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import version, version_resolver  # noqa: E402
from scripts.release import cc_version  # noqa: E402


class TestCcCalverVersioning(unittest.TestCase):
    def test_bijective_android_version_code(self) -> None:
        self.assertEqual(version_resolver.version_to_android_code("4.20261227.0"), 400_360_000)
        self.assertGreater(400_360_000, version.APP_VERSION_CODE)
        self.assertLessEqual(400_360_000, version_resolver.MAX_ANDROID_VERSION_CODE)
        self.assertEqual(version_resolver.android_code_to_version(400_360_000), "4.20261227.0")
        self.assertEqual(version_resolver.android_code_to_version(400_360_017), "4.20261227.17")

        # Reject invalid/non-canonical/bool/pre-epoch inputs.
        with self.assertRaises(ValueError):
            version_resolver.version_to_android_code("4.20251231.0")
        with self.assertRaises(ValueError):
            version_resolver.version_to_android_code("4.20261227.01")
        with self.assertRaises(ValueError):
            version_resolver.version_to_android_code("4.20261227.1000")
        with self.assertRaises(ValueError):
            version_resolver.android_code_to_version(True)  # type: ignore[arg-type]
        self.assertFalse(version_resolver.is_valid_version("vv4.20261227.0"))
        self.assertFalse(version_resolver.is_valid_version("4.20260230.0"))
        self.assertFalse(version_resolver.is_valid_version("4.20261227.01"))
        self.assertTrue(version_resolver.is_valid_version("v4.0.3"))

    def test_five_tier_resolver_and_symlink_rejection(self) -> None:
        r_env = version_resolver.resolve_runtime_version(
            env={version_resolver.ENV_DERIVED_VERSION: "v4.20261227.5"},
            repo_root=None,
        )
        self.assertEqual(r_env["version"], "4.20261227.5")
        self.assertEqual(r_env["source"], "env")

        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / "RELEASE_META.json"
            meta.write_text(json.dumps({"version": "4.20261227.9", "commit_sha": "abcdef1"}), encoding="utf-8")
            r_meta = version_resolver.resolve_runtime_version(env={}, repo_root=None, release_meta_path=meta)
            self.assertEqual(r_meta["version"], "4.20261227.9")
            self.assertEqual(r_meta["source"], "release_meta")

            r_env_meta = version_resolver.resolve_runtime_version(
                env={version_resolver.ENV_RELEASE_META_PATH: str(meta)},
                repo_root=None,
            )
            self.assertEqual(r_env_meta["version"], "4.20261227.9")
            self.assertEqual(r_env_meta["source"], "release_meta")

            sym = Path(td) / "sym.json"
            sym.symlink_to(meta)
            r_sym = version_resolver.resolve_runtime_version(env={}, repo_root=None, release_meta_path=sym)
            self.assertEqual(r_sym["source"], "fallback")
            self.assertEqual(r_sym["version"], version.APP_VERSION)

    def test_real_git_derivation_and_sha_parity(self) -> None:
        now_future = datetime(2027, 1, 1, tzinfo=timezone.utc)
        meta = version_resolver.derive_from_git(REPO_ROOT, now_utc=now_future)
        self.assertTrue(version_resolver.is_valid_version(meta["version"]))
        self.assertEqual(meta["android_version_code"], version_resolver.version_to_android_code(meta["version"]))
        self.assertTrue(version_resolver.is_up_to_date_with_release_target(meta["commit_sha"], meta["commit_sha"][:7]))
        self.assertFalse(version_resolver.is_up_to_date_with_release_target(meta["commit_sha"], "deadbeef"))

        with self.assertRaises(ValueError):
            version_resolver.derive_from_git(REPO_ROOT, now_utc=datetime(2027, 1, 1))

    def test_cc_version_cli_write_verify_and_symlink_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta_path = Path(td) / "RELEASE_META.json"
            rc = cc_version.main(["--repo-root", str(REPO_ROOT), "--write-release-meta", str(meta_path)])
            self.assertEqual(rc, 0)
            self.assertEqual(cc_version.main(["--verify-release-meta", str(meta_path)]), 0)

            sym = Path(td) / "sym_meta.json"
            sym.symlink_to(meta_path)
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(sym)]), 0)
            self.assertNotEqual(cc_version.main(["--repo-root", str(REPO_ROOT), "--write-release-meta", str(sym)]), 0)

            # Verify bump_version.py --derive-from-git CLI runs cleanly.
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "release" / "bump_version.py"), "--derive-from-git"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertTrue(version_resolver.is_valid_version(parsed["version"]))

    def test_protocol_versions_isolated(self) -> None:
        manifest = json.loads((REPO_ROOT / "core" / "protocol_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("schema_version"), "4.1")
        self.assertEqual(version.APP_VERSION, "4.0.3")
        self.assertEqual(version.APP_VERSION_CODE, 38)


if __name__ == "__main__":
    unittest.main()
