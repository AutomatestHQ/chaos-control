#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ChaosControl commit-derived CalVer versioning & resolver."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts" / "release") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts" / "release"))

import bump_version  # noqa: E402
from core import version, version_resolver  # noqa: E402
from scripts.release import cc_version  # noqa: E402


def _git_commit(repo: Path, filename: str, content: str, iso_utc: str, message: str) -> str:
    (repo / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", filename], cwd=str(repo), check=True, capture_output=True)
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    env["GIT_AUTHOR_DATE"] = iso_utc
    env["GIT_COMMITTER_DATE"] = iso_utc
    subprocess.run(["git", "commit", "-m", message], cwd=str(repo), env=env, check=True, capture_output=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()


def _init_temp_git_repo(root: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), check=True)


class TestCcCalverVersioning(unittest.TestCase):
    def test_bijective_android_version_code(self) -> None:
        self.assertEqual(version_resolver.version_to_android_code("4.20261227.0"), 400_360_000)
        self.assertGreater(400_360_000, version.APP_VERSION_CODE)
        self.assertLessEqual(400_360_000, version_resolver.MAX_ANDROID_VERSION_CODE)
        self.assertEqual(version_resolver.android_code_to_version(400_360_000), "4.20261227.0")
        self.assertEqual(version_resolver.android_code_to_version(400_360_017), "4.20261227.17")

        # Reject invalid/non-canonical/bool/pre-epoch/overflow inputs.
        with self.assertRaises(ValueError):
            version_resolver.version_to_android_code("4.20251231.0")
        self.assertEqual(
            version_resolver.android_code_to_version(version_resolver.version_to_android_code("4.22991016.0")),
            "4.22991016.0",
        )
        with self.assertRaises(ValueError):
            version_resolver.version_to_android_code("4.22991017.0")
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
            self.assertEqual(r_meta["commit_sha"], "abcdef1")

            r_env_meta = version_resolver.resolve_runtime_version(
                env={version_resolver.ENV_RELEASE_META_PATH: str(meta)},
                repo_root=None,
            )
            self.assertEqual(r_env_meta["version"], "4.20261227.9")
            self.assertEqual(r_env_meta["source"], "release_meta")

            # Mismatched android_version_code in RELEASE_META.json must fall back safely.
            bad_meta = Path(td) / "BAD_META.json"
            bad_meta.write_text(
                json.dumps({"version": "4.20261227.9", "android_version_code": 999}),
                encoding="utf-8",
            )
            r_bad = version_resolver.resolve_runtime_version(env={}, repo_root=None, release_meta_path=bad_meta)
            self.assertEqual(r_bad["source"], "fallback")

            sym = Path(td) / "sym.json"
            sym.symlink_to(meta)
            r_sym = version_resolver.resolve_runtime_version(env={}, repo_root=None, release_meta_path=sym)
            self.assertEqual(r_sym["source"], "fallback")
            self.assertEqual(r_sym["version"], version.APP_VERSION)

    def test_hermetic_git_derivation_clock_skew_and_shallow_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _init_temp_git_repo(repo)
            _git_commit(repo, "a.txt", "1\n", "2026-12-27T01:00:00Z", "first same-day")
            # Insert an ancestor with an earlier UTC day timestamp (clock skew / FF branch).
            _git_commit(repo, "b.txt", "2\n", "2026-12-26T23:00:00Z", "skewed prior-day")
            head_sha = _git_commit(repo, "c.txt", "3\n", "2026-12-27T02:00:00Z", "second same-day")

            now_future = datetime(2027, 1, 1, tzinfo=timezone.utc)
            meta = version_resolver.derive_from_git(repo, now_utc=now_future)
            # Both 2026-12-27 commits must be counted despite the interleaved 2026-12-26 ancestor.
            self.assertEqual(meta["version"], "4.20261227.1")
            self.assertEqual(meta["android_version_code"], 400_360_001)
            self.assertEqual(meta["commit_sha"], head_sha)
            self.assertTrue(version_resolver.is_up_to_date_with_release_target(head_sha, head_sha[:7]))
            self.assertFalse(version_resolver.is_up_to_date_with_release_target(head_sha, "deadbeef"))

            with self.assertRaises(ValueError):
                version_resolver.derive_from_git(repo, now_utc=datetime(2027, 1, 1))

            # Shallow clone must fail closed.
            shallow = Path(td) / "shallow"
            subprocess.run(
                ["git", "clone", "--depth=1", f"file://{repo}", str(shallow)],
                check=True,
                capture_output=True,
            )
            with self.assertRaises(RuntimeError):
                version_resolver.derive_from_git(shallow, now_utc=now_future)

    def test_cc_version_cli_write_verify_and_symlink_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _init_temp_git_repo(repo)
            _git_commit(repo, "README.md", "hi\n", "2026-01-02T12:00:00Z", "init")

            meta_path = Path(td) / "RELEASE_META.json"
            rc = cc_version.main(["--repo-root", str(repo), "--write-release-meta", str(meta_path)])
            self.assertEqual(rc, 0)
            self.assertEqual(cc_version.main(["--verify-release-meta", str(meta_path)]), 0)
            self.assertEqual(cc_version.main(["--repo-root", str(repo), "--check"]), 0)

            # Missing commit_sha or release_tag must fail verification.
            incomplete = Path(td) / "incomplete.json"
            incomplete.write_text(
                json.dumps({"version": "4.20260102.0", "android_version_code": 400_001_000}),
                encoding="utf-8",
            )
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(incomplete)]), 0)

            # Non-canonical leading 'v' in version must fail verification.
            prefixed = Path(td) / "prefixed.json"
            prefixed.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "version": "v4.20260102.0",
                        "release_tag": "v4.20260102.0",
                        "commit_sha": "abcdef1",
                        "android_version_code": 400_001_000,
                    }
                ),
                encoding="utf-8",
            )
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(prefixed)]), 0)

            # Unstripped/uppercase commit_sha or missing schema_version must fail verification.
            dirty_sha = Path(td) / "dirty_sha.json"
            dirty_sha.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "version": "4.20260102.0",
                        "release_tag": "v4.20260102.0",
                        "commit_sha": "  ABCDEF1\n",
                        "android_version_code": 400_001_000,
                    }
                ),
                encoding="utf-8",
            )
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(dirty_sha)]), 0)

            no_schema = Path(td) / "no_schema.json"
            no_schema.write_text(
                json.dumps(
                    {
                        "version": "4.20260102.0",
                        "release_tag": "v4.20260102.0",
                        "commit_sha": "abcdef1",
                        "android_version_code": 400_001_000,
                    }
                ),
                encoding="utf-8",
            )
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(no_schema)]), 0)

            # NUL-byte path in resolve_runtime_version must fall back cleanly instead of raising ValueError.
            r_nul = version_resolver.resolve_runtime_version(
                env={version_resolver.ENV_RELEASE_META_PATH: "/tmp/bad\x00meta.json"},
                repo_root=None,
            )
            self.assertEqual(r_nul["source"], "fallback")

            sym = Path(td) / "sym_meta.json"
            sym.symlink_to(meta_path)
            self.assertNotEqual(cc_version.main(["--verify-release-meta", str(sym)]), 0)
            self.assertNotEqual(cc_version.main(["--repo-root", str(repo), "--write-release-meta", str(sym)]), 0)

            # Verify bump_version.py --derive-from-git CLI runs cleanly against hermetic repo.
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "release" / "bump_version.py"),
                    "--root",
                    str(repo),
                    "--derive-from-git",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["version"], "4.20260102.0")

            # Conflicting --derive-from-git + --bump must exit non-zero.
            conflict = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "release" / "bump_version.py"),
                    "--root",
                    str(repo),
                    "--derive-from-git",
                    "--bump",
                    "patch",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(conflict.returncode, 0)

    def test_calver_git_tags_do_not_break_semver_parity_or_bump(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "core").mkdir(parents=True)
            (root / "android-app" / "src" / "main").mkdir(parents=True)
            (root / "core" / "version.py").write_text(
                'APP_VERSION = "4.0.3"\n'
                "APP_VERSION_CODE = 38\n"
                "RELEASE_HISTORY: tuple[tuple[str, int], ...] = (\n"
                '    ("3.2.0", 34),\n'
                '    ("4.0.0", 35),\n'
                '    ("4.0.1", 36),\n'
                '    ("4.0.2", 37),\n'
                ")\n",
                encoding="utf-8",
            )
            (root / "android-app" / "src" / "main" / "AndroidManifest.xml").write_text(
                '<manifest android:versionCode="38" android:versionName="4.0.3"></manifest>\n',
                encoding="utf-8",
            )
            _init_temp_git_repo(root)
            subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "tag", "v4.0.2"], cwd=str(root), check=True)
            subprocess.run(["git", "tag", "v4.20261227.0"], cwd=str(root), check=True)

            self.assertEqual(bump_version.check_version_parity(root, require_unreleased=True, check_git_tags=True), [])
            self.assertFalse(bump_version._is_calver_version("4.20261227.1000"))
            self.assertTrue(bump_version._is_calver_version("4.20261227.999"))
            bumped = bump_version.bump_release_version(root, bump="patch")
            self.assertEqual(bumped["app_version"], "4.0.4")
            self.assertEqual(bumped["app_version_code"], 39)

    def test_protocol_versions_isolated(self) -> None:
        manifest = json.loads((REPO_ROOT / "core" / "protocol_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("schema_version"), "4.1")
        self.assertIsNotNone(version_resolver.LEGACY_SEMVER_RE.fullmatch(version.APP_VERSION))
        self.assertIsNone(version_resolver.COMMIT_VERSION_RE.fullmatch(version.APP_VERSION))
        self.assertNotEqual(version.APP_VERSION, manifest.get("schema_version"))
        self.assertGreater(version.APP_VERSION_CODE, 0)
        self.assertLess(version.APP_VERSION_CODE, version_resolver.version_to_android_code("4.20260101.0"))


if __name__ == "__main__":
    unittest.main()
