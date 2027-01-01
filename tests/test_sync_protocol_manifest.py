#!/usr/bin/env python3
"""Tests for --desktop-only mode in sync_protocol_manifest.py and stale android-app/ warnings (#96, #103)."""

from __future__ import annotations

import importlib.util
import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


spm = _load_mod("sync_protocol_manifest", "scripts/codegen/sync_protocol_manifest.py")
verify_bundle = _load_mod("verify_desktop_bundle_spm", "scripts/ci/verify_desktop_bundle.py")


def _copy_desktop_subset(dst: Path) -> None:
    for rel in (
        "core/protocol_manifest.json",
        spm.TOOL_REGISTRY_REL,
        spm.CRYPTO_REL,
        spm.RISK_GATE_REL,
        spm.RELAY_REL,
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _replace_once(path: Path, old: str, new: str) -> None:
    src = path.read_text(encoding="utf-8")
    if src.count(old) != 1:
        raise AssertionError(f"Expected exactly 1 match for {old!r} in {path}, got {src.count(old)}")
    path.write_text(src.replace(old, new, 1), encoding="utf-8")


def _run_spm(args: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = spm.main(args)
    return rc, out.getvalue(), err.getvalue()


class SyncProtocolManifestDesktopOnlyTests(unittest.TestCase):
    def test_01_missing_android_app_passes_desktop_only_and_fails_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_desktop_subset(root)
            rc_desk, out_desk, err_desk = _run_spm(["--repo-root", str(root), "--check", "--desktop-only"])
            self.assertEqual(rc_desk, 0, msg=err_desk)
            self.assertIn("[PASS]", out_desk)

            rc_def, _, err_def = _run_spm(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_def, 1)
            self.assertIn(spm.JAVA_VERIFIER_REL, err_def)

    def test_02_stale_java_verifier_ignored_by_desktop_only_and_rejected_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_desktop_subset(root)
            java_path = root / spm.JAVA_VERIFIER_REL
            java_path.parent.mkdir(parents=True, exist_ok=True)
            java_path.write_text("public class ChaosEnvelopeVerifier { /* stale pre-v4 */ }\n", encoding="utf-8")

            rc_desk, _, err_desk = _run_spm(["--repo-root", str(root), "--check", "--desktop-only"])
            self.assertEqual(rc_desk, 0, msg=err_desk)

            rc_def, _, err_def = _run_spm(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_def, 1)
            self.assertIn(spm.JAVA_VERIFIER_REL, err_def)

    def test_03_desktop_only_rejects_drift_in_all_four_python_targets(self) -> None:
        mutations = (
            (spm.RISK_GATE_REL, '_READONLY_CMDS: frozenset[str] = frozenset({\n    "browser.dom",\n', '_READONLY_CMDS: frozenset[str] = frozenset({\n    "browser.dom",\n    "drifted.risk_cmd",\n'),
            (spm.CRYPTO_REL, 'MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n', 'MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n    "drifted.crypto_cmd",\n'),
            (spm.RELAY_REL, '_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n', '_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n    "drifted.relay_cmd",\n'),
            (
                spm.TOOL_REGISTRY_REL,
                '        "ping",\n        "Query node engine status, version, SDK/platform, and active background session info.",\n        slot="shared", phase0_readonly=True,',
                '        "ping",\n        "Query node engine status, version, SDK/platform, and active background session info.",\n        slot="shared", phase0_readonly=False,',
            ),
        )
        for rel, old, new in mutations:
            with self.subTest(target=rel):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    _copy_desktop_subset(root)
                    _replace_once(root / rel, old, new)
                    rc, _, err = _run_spm(["--repo-root", str(root), "--check", "--desktop-only"])
                    self.assertEqual(rc, 1, msg=f"Expected drift rejection for {rel}")
                    self.assertIn(rel, err)

    def test_04_write_desktop_only_repairs_python_and_skips_stale_java_with_info(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_desktop_subset(root)
            _replace_once(root / spm.RISK_GATE_REL, '_READONLY_CMDS: frozenset[str] = frozenset({\n    "browser.dom",\n', '_READONLY_CMDS: frozenset[str] = frozenset({\n    "browser.dom",\n    "drifted.risk_cmd",\n')
            _replace_once(root / spm.CRYPTO_REL, 'MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n', 'MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n    "drifted.crypto_cmd",\n')
            _replace_once(root / spm.RELAY_REL, '_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n', '_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({\n    "app.deeplink",\n    "drifted.relay_cmd",\n')

            java_path = root / spm.JAVA_VERIFIER_REL
            java_path.parent.mkdir(parents=True, exist_ok=True)
            stale_java_bytes = b"public class ChaosEnvelopeVerifier { /* stale byte-exact */ }\n"
            java_path.write_bytes(stale_java_bytes)

            rc_w, out_w, err_w = _run_spm(["--repo-root", str(root), "--write", "--desktop-only"])
            self.assertEqual(rc_w, 0, msg=err_w)
            self.assertIn("[PASS] Synced", out_w)
            self.assertIn("[INFO]", err_w)
            self.assertIn(spm.JAVA_VERIFIER_REL, err_w)
            self.assertEqual(java_path.read_bytes(), stale_java_bytes)

            rc_c, _, err_c = _run_spm(["--repo-root", str(root), "--check", "--desktop-only"])
            self.assertEqual(rc_c, 0, msg=err_c)

            rc_def, _, err_def = _run_spm(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_def, 1)
            self.assertIn(spm.JAVA_VERIFIER_REL, err_def)

    def test_05_real_desktop_bundle_passes_desktop_only_and_fails_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td) / "bundle"
            verify_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)

            rc_desk, _, err_desk = _run_spm(["--repo-root", str(bundle_dir), "--check", "--desktop-only"])
            self.assertEqual(rc_desk, 0, msg=err_desk)

            rc_def, _, err_def = _run_spm(["--repo-root", str(bundle_dir), "--check"])
            self.assertEqual(rc_def, 1)
            self.assertIn(spm.JAVA_VERIFIER_REL, err_def)

    def test_06_upgrade_desktop_stale_android_app_warnings_and_silence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bundle_dir = tmp / "bundle"
            verify_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)
            upgrader = bundle_dir / "upgrade-desktop.sh"
            fake_home = tmp / "home"
            fake_home.mkdir()
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
            env["CHAOS_SKIP_SYSTEMCTL"] = "1"

            def _run_upgrade(src: Path, dest: Path, bin_dir: Path, *, verify_only: bool = False):
                cmd = [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(src),
                    "--dest",
                    str(dest),
                    "--bin-dir",
                    str(bin_dir),
                ]
                if verify_only:
                    cmd.append("--verify-only")
                return subprocess.run(cmd, env=env, capture_output=True, text=True)

            # (a) Real directory, (b) live dir symlink, (c) dangling symlink with space in $DEST
            for kind in ("dir", "symlink", "dangling"):
                with self.subTest(kind=kind):
                    dest = tmp / f"install dest {kind}"
                    bin_dir = tmp / f"bin_{kind}"
                    dest.mkdir(parents=True)
                    android_entry = dest / "android-app"
                    ext_target = tmp / f"ext_android_{kind}"
                    dangling_target = tmp / f"missing_android_{kind}"

                    if kind == "dir":
                        android_entry.mkdir()
                        (android_entry / "sentinel.txt").write_text("KEEP_DIR", encoding="utf-8")
                    elif kind == "symlink":
                        ext_target.mkdir()
                        (ext_target / "sentinel.txt").write_text("KEEP_SYMLINK", encoding="utf-8")
                        android_entry.symlink_to(ext_target)
                    else:
                        android_entry.symlink_to(dangling_target)

                    # --verify-only stays silent on stale $DEST/android-app
                    p_ver = _run_upgrade(bundle_dir, dest, bin_dir, verify_only=True)
                    self.assertEqual(p_ver.returncode, 0, msg=p_ver.stderr)
                    self.assertNotIn("android-app", p_ver.stderr)

                    p = _run_upgrade(bundle_dir, dest, bin_dir)
                    self.assertEqual(p.returncode, 0, msg=p.stderr)
                    self.assertIn("[WARN]", p.stderr)
                    if kind == "dir":
                        self.assertIn("directory", p.stderr)
                        self.assertEqual((android_entry / "sentinel.txt").read_text(encoding="utf-8"), "KEEP_DIR")
                    elif kind == "symlink":
                        self.assertIn("symlink", p.stderr)
                        self.assertNotIn("dangling symlink", p.stderr)
                        self.assertTrue(android_entry.is_symlink())
                        self.assertEqual(Path(os.readlink(android_entry)), ext_target)
                        self.assertEqual((ext_target / "sentinel.txt").read_text(encoding="utf-8"), "KEEP_SYMLINK")
                    else:
                        self.assertIn("dangling symlink", p.stderr)
                        self.assertTrue(android_entry.is_symlink())
                        self.assertEqual(Path(os.readlink(android_entry)), dangling_target)

                    m = re.search(r'Run: (python3 ".*?" --check --desktop-only)', p.stderr)
                    self.assertIsNotNone(m, msg=f"Missing runnable quoted hint in stderr: {p.stderr!r}")
                    assert m is not None
                    p_hint = subprocess.run(["bash", "-c", m.group(1)], env=env, capture_output=True, text=True)
                    self.assertEqual(p_hint.returncode, 0, msg=f"Hint failed: {m.group(1)}\n{p_hint.stderr}")

            # (d) Clean $DEST and full source checkout containing android-app/ stay silent
            clean_dest = tmp / "clean dest"
            clean_bin = tmp / "clean_bin"
            p_clean = _run_upgrade(bundle_dir, clean_dest, clean_bin)
            self.assertEqual(p_clean.returncode, 0, msg=p_clean.stderr)
            self.assertNotIn("[WARN]", p_clean.stderr)
            self.assertNotIn("android-app", p_clean.stderr)

            src_with_android = tmp / "full_src"
            shutil.copytree(bundle_dir, src_with_android)
            (src_with_android / "android-app").mkdir()
            (src_with_android / "android-app" / "placeholder.txt").write_text("android", encoding="utf-8")
            full_dest = tmp / "full dest"
            (full_dest / "android-app").mkdir(parents=True)
            full_bin = tmp / "full_bin"
            p_full = subprocess.run(
                [
                    "bash",
                    str(src_with_android / "upgrade-desktop.sh"),
                    "--source-dir",
                    str(src_with_android),
                    "--dest",
                    str(full_dest),
                    "--bin-dir",
                    str(full_bin),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_full.returncode, 0, msg=p_full.stderr)
            self.assertNotIn("[WARN]", p_full.stderr)
            self.assertNotIn("android-app", p_full.stderr)


if __name__ == "__main__":
    unittest.main()
