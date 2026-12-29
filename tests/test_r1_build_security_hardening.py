#!/usr/bin/env python3
"""Focused Round 1 hardening tests for build, container, bundle parity, service manifests, safe_fs, and UAs."""

from __future__ import annotations

import ast
import base64
import errno
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import chaos_control as cc_cli  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


install_service = _load_mod("r1_install_service", "desktop-agent/install_service.py")
verify_bundle = _load_mod("r1_verify_bundle", "scripts/ci/verify_desktop_bundle.py")
agent_client = _load_mod("r1_agent_client", "agent-client/chaos_control_client.py")
desktop_daemon = _load_mod("r1_desktop_daemon", "desktop-agent/chaos_desktop_daemon.py")
relay_mod = _load_mod("r1_relay_server", "relay-server/chaos_control_relay.py")
drive_env_script = _load_mod("r1_drive_env", "relay-server/scripts/print_render_drive_env.py")


class BuildApkHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.build_script = REPO_ROOT / "android-app" / "build-apk.sh"

    def test_help_unknown_flag_and_no_hardcoded_version(self) -> None:
        text = self.build_script.read_text(encoding="utf-8")
        self.assertNotIn("v3.2.0", text)
        self.assertNotIn("sort -V | tail -1", text)
        self.assertIn("ast.parse", text)
        self.assertIn('PINNED_BUILD_TOOLS_VERSION="35.0.0"', text)
        self.assertIn('PINNED_PLATFORM_VERSION="android-35"', text)

        p_help = subprocess.run(["bash", str(self.build_script), "--help"], capture_output=True, text=True)
        self.assertEqual(p_help.returncode, 0)
        self.assertIn("--verify-only", p_help.stdout)

        p_bad = subprocess.run(["bash", str(self.build_script), "--bogus"], capture_output=True, text=True)
        self.assertEqual(p_bad.returncode, 2)
        self.assertIn("Unknown option", p_bad.stderr)

    def test_missing_pinned_sdk_gives_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env["ANDROID_SDK_ROOT"] = td
            env.pop("ANDROID_BUILD_TOOLS_DIR", None)
            env.pop("ANDROID_PLATFORM_JAR", None)
            p = subprocess.run(["bash", str(self.build_script), "--verify-only"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertIn("build-tools/35.0.0", p.stderr)
            self.assertIn("ANDROID_BUILD_TOOLS_DIR", p.stderr)

    def _make_stub_build_fixture(
        self,
        root: Path,
        *,
        app_version_src: str = 'APP_VERSION = "3.2.0"\n',
        tamper_api_jar: bool = False,
        extra_manifest_line: str = "",
        dup_manifest: bool = False,
        malformed_manifest: bool = False,
        symlink_manifest: bool = False,
        symlink_version: bool = False,
        symlink_api_jar: bool = False,
        fifo_api_jar: bool = False,
        include_zipalign_in_bt: bool = True,
    ) -> dict[str, Path]:
        app_dir = root / "android-app"
        core_dir = root / "core"
        aidl_dir = app_dir / "src" / "main" / "aidl" / "org" / "automatest" / "chaoscontrol"
        res_dir = app_dir / "src" / "main" / "res"
        java_dir = app_dir / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        bt_dir = root / "bt"
        path_bin = root / "bin"
        libs_dir = root / "shizuku-libs"
        log_dir = root / "logs"
        for d in (app_dir, core_dir, aidl_dir, res_dir, java_dir, bt_dir, path_bin, libs_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        shutil.copy2(self.build_script, app_dir / "build-apk.sh")
        (aidl_dir / "IChaosBgService.aidl").write_text("interface IChaosBgService {}\n", encoding="utf-8")
        (app_dir / "src" / "main" / "AndroidManifest.xml").write_text(
            '<manifest package="org.automatest.chaoscontrol"/>\n', encoding="utf-8"
        )
        (java_dir / "Stub.java").write_text("class Stub {}\n", encoding="utf-8")
        plat_jar = root / "android.jar"
        plat_jar.write_bytes(b"android-jar-stub")

        version_file = core_dir / "version.py"
        if symlink_version:
            real_v = root / "real_version.py"
            real_v.write_text(app_version_src, encoding="utf-8")
            version_file.symlink_to(real_v)
        else:
            version_file.write_text(app_version_src, encoding="utf-8")

        jar_names = ("shizuku-aidl.jar", "shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar")
        manifest_lines: list[str] = []
        for name in jar_names:
            payload = f"stub-jar:{name}".encode("utf-8")
            digest = hashlib.sha256(payload).hexdigest()
            jar_p = libs_dir / name
            if tamper_api_jar and name == "shizuku-api.jar":
                jar_p.write_bytes(payload[:-1] + bytes([payload[-1] ^ 0x01]))
            elif symlink_api_jar and name == "shizuku-api.jar":
                real_jar = root / "real-shizuku-api.jar"
                real_jar.write_bytes(payload)
                jar_p.symlink_to(real_jar)
            elif fifo_api_jar and name == "shizuku-api.jar":
                os.mkfifo(jar_p)
            else:
                jar_p.write_bytes(payload)
            manifest_lines.append(f"{digest}  {name}")
        if dup_manifest:
            manifest_lines.append(manifest_lines[0])
        if extra_manifest_line:
            manifest_lines.append(extra_manifest_line)
        if malformed_manifest:
            manifest_lines.append("not-a-valid-sha-line")
        manifest_text = "\n".join(manifest_lines) + "\n"
        manifest_p = app_dir / "shizuku-13.1.5.sha256"
        if symlink_manifest:
            real_m = root / "real.sha256"
            real_m.write_text(manifest_text, encoding="utf-8")
            manifest_p.symlink_to(real_m)
        else:
            manifest_p.write_text(manifest_text, encoding="utf-8")

        def _write_exec(path: Path, body: str) -> None:
            path.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
            path.chmod(0o755)

        _write_exec(bt_dir / "aidl", "import sys; sys.exit(0)")
        _write_exec(
            bt_dir / "aapt2",
            "import pathlib, sys, zipfile\n"
            "args = sys.argv[1:]\n"
            "if args and args[0] == 'compile':\n"
            "    out = args[args.index('-o') + 1]\n"
            "    pathlib.Path(out).write_bytes(b'res')\n"
            "elif args and args[0] == 'link':\n"
            "    out = args[args.index('-o') + 1]\n"
            "    with zipfile.ZipFile(out, 'w') as zf:\n"
            "        zf.writestr(zipfile.ZipInfo('AndroidManifest.xml', (2024, 1, 1, 0, 0, 0)), b'xml')\n",
        )
        _write_exec(
            path_bin / "javac",
            f"import json, pathlib, stat, sys\n"
            f"args = sys.argv[1:]\n"
            f"cp = args[args.index('-cp') + 1]\n"
            f"out_dir = pathlib.Path(args[args.index('-d') + 1])\n"
            f"vdir = pathlib.Path({str(app_dir / 'build' / 'verified-shizuku')!r})\n"
            f"vmode = stat.S_IMODE(vdir.stat().st_mode)\n"
            f"jmodes = {{p.name: stat.S_IMODE(p.stat().st_mode) for p in vdir.glob('*.jar')}}\n"
            f"pathlib.Path({str(log_dir / 'javac.json')!r}).write_text(json.dumps({{'cp': cp, 'vmode': vmode, 'jmodes': jmodes}}))\n"
            f"(out_dir / 'Stub.class').write_bytes(b'cls')\n",
        )
        _write_exec(
            bt_dir / "d8",
            f"import json, pathlib, sys\n"
            f"args = sys.argv[1:]\n"
            f"out_dir = pathlib.Path(args[args.index('--output') + 1])\n"
            f"pathlib.Path({str(log_dir / 'd8.json')!r}).write_text(json.dumps({{'args': args}}))\n"
            f"(out_dir / 'classes.dex').write_bytes(b'dex\\n039\\x00stub')\n",
        )
        zipalign_stub = (
            "import shutil, sys\n"
            "args = sys.argv[1:]\n"
            "if '-c' in args:\n"
            "    sys.exit(0)\n"
            "shutil.copy2(args[-2], args[-1])\n"
        )
        if include_zipalign_in_bt:
            _write_exec(bt_dir / "zipalign", zipalign_stub)
        else:
            _write_exec(path_bin / "zipalign", zipalign_stub)
        apksigner_stub = (
            f"import pathlib, sys\n"
            f"pathlib.Path({str(log_dir / 'apksigner.called')!r}).write_text('yes')\n"
            f"sys.exit(99)\n"
        )
        _write_exec(bt_dir / "apksigner", apksigner_stub)
        _write_exec(path_bin / "apksigner", apksigner_stub)
        return {
            "script": app_dir / "build-apk.sh",
            "build_dir": app_dir / "build",
            "bt_dir": bt_dir,
            "path_bin": path_bin,
            "plat_jar": plat_jar,
            "libs_dir": libs_dir,
            "log_dir": log_dir,
        }

    def _run_stub_build(self, fx: dict[str, Path], *, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.pop("SIGNING_P12_PATH", None)
        env.pop("SIGNING_KS_PASS", None)
        env.pop("ZIPALIGN_BIN", None)
        env.pop("APKSIGNER_BIN", None)
        env.pop("SOURCE_DATE_EPOCH", None)
        env["ANDROID_BUILD_TOOLS_DIR"] = str(fx["bt_dir"])
        env["ANDROID_PLATFORM_JAR"] = str(fx["plat_jar"])
        env["SHIZUKU_LIBS_DIR"] = str(fx["libs_dir"])
        env["PATH"] = f"{fx['path_bin']}:{env.get('PATH', '')}"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["bash", str(fx["script"]), "--verify-only"], env=env, capture_output=True, text=True)

    def test_shizuku_one_byte_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = self._make_stub_build_fixture(Path(td), tamper_api_jar=True)
            p = self._run_stub_build(fx)
            self.assertEqual(p.returncode, 1)
            self.assertIn("SHA-256 mismatch for shizuku-api.jar", p.stderr)
            self.assertIn("[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=", p.stderr)
            self.assertFalse((fx["build_dir"] / "verified-shizuku" / "shizuku-api.jar").exists())

    def test_shizuku_manifest_rejects_bad_entries_and_symlinks(self) -> None:
        eloop_msg = os.strerror(errno.ELOOP)
        for name, kwargs, expected_errs in (
            ("dup", {"dup_manifest": True}, ("Duplicate entry in SHA-256 manifest: shizuku-aidl.jar",)),
            ("extra", {"extra_manifest_line": f"{'a' * 64}  extra.jar"}, ("Unexpected entry in SHA-256 manifest: extra.jar",)),
            ("malformed", {"malformed_manifest": True}, ("Malformed SHA-256 manifest line",)),
            ("symlink_manifest", {"symlink_manifest": True}, ("Cannot read SHA-256 manifest", eloop_msg)),
            ("symlink_jar", {"symlink_api_jar": True}, ("Cannot stage Shizuku JAR", eloop_msg)),
            ("fifo_jar", {"fifo_api_jar": True}, ("Cannot stage Shizuku JAR", "Not a regular file")),
            ("symlink_version", {"symlink_version": True}, ("Cannot read version file", eloop_msg)),
            ("traversal_version", {"app_version_src": 'APP_VERSION = "../evil"\n'}, ("Invalid APP_VERSION value: '../evil'",)),
            ("bad_ast_version", {"app_version_src": "APP_VERSION = 1 + 1\n"}, ("APP_VERSION must be a string literal",)),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                fx = self._make_stub_build_fixture(Path(td), **kwargs)
                p = self._run_stub_build(fx)
                self.assertEqual(p.returncode, 1, msg=p.stderr)
                for expected in expected_errs:
                    self.assertIn(expected, p.stderr)

    def test_f4_build_dir_symlink_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            outside = tmp / "outside"
            outside.mkdir()
            sentinel = outside / "keep.txt"
            sentinel.write_text("keep", encoding="utf-8")
            fx = self._make_stub_build_fixture(tmp)
            fx["build_dir"].symlink_to(outside)
            p = self._run_stub_build(fx)
            self.assertEqual(p.returncode, 1, msg=p.stderr)
            self.assertIn("Refusing symlinked build directory", p.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = self._make_stub_build_fixture(tmp)
            fx["build_dir"].write_text("not-a-dir", encoding="utf-8")
            p = self._run_stub_build(fx)
            self.assertEqual(p.returncode, 1, msg=p.stderr)
            self.assertIn("Refusing non-directory build path", p.stderr)
            self.assertEqual(fx["build_dir"].read_text(encoding="utf-8"), "not-a-dir")

    def test_verify_only_happy_path_verified_staging_epoch_and_path_warn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = self._make_stub_build_fixture(Path(td), include_zipalign_in_bt=False)
            p = self._run_stub_build(fx, extra_env={"SOURCE_DATE_EPOCH": "1700000000"})
            self.assertEqual(p.returncode, 0, msg=p.stderr)
            for step in ("[0/6]", "[1/6]", "[2/6]", "[3/6]", "[4/6]", "[5/6]", "Verify-only build succeeded"):
                self.assertIn(step, p.stdout)
            self.assertIn("[WARN] Falling back to zipalign on PATH:", p.stderr)
            self.assertFalse((fx["log_dir"] / "apksigner.called").exists())

            verified_dir = fx["build_dir"] / "verified-shizuku"
            javac_log = json.loads((fx["log_dir"] / "javac.json").read_text(encoding="utf-8"))
            self.assertEqual(javac_log["vmode"], 0o700)
            self.assertEqual(len(javac_log["jmodes"]), 4)
            self.assertTrue(all(m == 0o400 for m in javac_log["jmodes"].values()))
            self.assertIn(str(verified_dir), javac_log["cp"])
            self.assertNotIn(str(fx["libs_dir"]), javac_log["cp"])

            d8_log = json.loads((fx["log_dir"] / "d8.json").read_text(encoding="utf-8"))
            d8_jars = [a for a in d8_log["args"] if a.endswith(".jar") and "android.jar" not in a]
            self.assertEqual(len(d8_jars), 4)
            self.assertTrue(all(a.startswith(str(verified_dir) + os.sep) for a in d8_jars))
            self.assertTrue(all(str(fx["libs_dir"]) not in a for a in d8_jars))

            with zipfile.ZipFile(fx["build_dir"] / "aligned.apk", "r") as zf:
                zi = zf.getinfo("classes.dex")
                self.assertEqual(zi.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(zi.date_time, (2023, 11, 14, 22, 13, 20))

        for bad_epoch in ("abc", "-1", "12.5", "+10"):
            with self.subTest(bad_epoch=bad_epoch), tempfile.TemporaryDirectory() as td:
                fx = self._make_stub_build_fixture(Path(td))
                p = self._run_stub_build(fx, extra_env={"SOURCE_DATE_EPOCH": bad_epoch})
                self.assertEqual(p.returncode, 1)
                self.assertIn("SOURCE_DATE_EPOCH", p.stderr)

        for raw_epoch, expected_dt in (
            ("100", (1980, 1, 1, 0, 0, 0)),
            ("9999999999", (2107, 12, 31, 23, 59, 58)),
        ):
            with self.subTest(clamped_epoch=raw_epoch), tempfile.TemporaryDirectory() as td:
                fx = self._make_stub_build_fixture(Path(td))
                p = self._run_stub_build(fx, extra_env={"SOURCE_DATE_EPOCH": raw_epoch})
                self.assertEqual(p.returncode, 0, msg=p.stderr)
                with zipfile.ZipFile(fx["build_dir"] / "aligned.apk", "r") as zf:
                    self.assertEqual(zf.getinfo("classes.dex").date_time, expected_dt)

        with tempfile.TemporaryDirectory() as td:
            fx = self._make_stub_build_fixture(Path(td))
            p = self._run_stub_build(fx, extra_env={"ZIPALIGN_BIN": str(fx["bt_dir"] / "zipalign")})
            self.assertEqual(p.returncode, 0, msg=p.stderr)
            self.assertIn("[WARN] Using overridden ZIPALIGN_BIN=", p.stderr)

    def test_sdk_ge35_autodiscovery_and_no_override_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = self._make_stub_build_fixture(root)
            sdk = root / "sdk"
            bt37 = sdk / "build-tools" / "37.0.0"
            plat37 = sdk / "platforms" / "android-37.2"
            bt37.mkdir(parents=True)
            plat37.mkdir(parents=True)
            for tool in ("aidl", "aapt2", "d8", "zipalign", "apksigner"):
                shutil.copy2(fx["bt_dir"] / tool, bt37 / tool)
            (plat37 / "android.jar").write_bytes(b"android-jar-37")

            env = dict(os.environ)
            env.pop("ANDROID_BUILD_TOOLS_DIR", None)
            env.pop("ANDROID_PLATFORM_JAR", None)
            env.pop("ZIPALIGN_BIN", None)
            env.pop("APKSIGNER_BIN", None)
            env["ANDROID_SDK_ROOT"] = str(sdk)
            env["SHIZUKU_LIBS_DIR"] = str(fx["libs_dir"])
            env["PATH"] = f"{fx['path_bin']}:{env.get('PATH', '')}"

            p_auto = subprocess.run(["bash", str(fx["script"]), "--verify-only"], env=env, capture_output=True, text=True)
            self.assertEqual(p_auto.returncode, 0, msg=p_auto.stderr)
            self.assertNotIn("[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=", p_auto.stderr)
            self.assertNotIn("[WARN] Using overridden ANDROID_PLATFORM_JAR=", p_auto.stderr)
            javac_log = json.loads((fx["log_dir"] / "javac.json").read_text(encoding="utf-8"))
            self.assertIn("compile-stubs-classes", javac_log["cp"])
            d8_log = json.loads((fx["log_dir"] / "d8.json").read_text(encoding="utf-8"))
            self.assertFalse(any("compile-stubs" in a for a in d8_log["args"]))

            env["ANDROID_BUILD_TOOLS_DIR"] = str(bt37)
            env["ANDROID_PLATFORM_JAR"] = str(plat37 / "android.jar")
            p_ovr = subprocess.run(["bash", str(fx["script"]), "--verify-only"], env=env, capture_output=True, text=True)
            self.assertEqual(p_ovr.returncode, 0, msg=p_ovr.stderr)
            self.assertNotIn("[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=", p_ovr.stderr)
            self.assertNotIn("[WARN] Using overridden ANDROID_PLATFORM_JAR=", p_ovr.stderr)

    def test_canonical_signing_autoload_perms_symlink_and_jdk25_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = self._make_stub_build_fixture(root)
            calls_path = fx["log_dir"] / "apksigner_calls.jsonl"
            apksigner_spy = (
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, signal, stat, sys, time\n"
                "args = sys.argv[1:]\n"
                "ks_mode = None\n"
                "ks_arg = ''\n"
                "if '--ks' in args:\n"
                "    ks_arg = args[args.index('--ks') + 1]\n"
                "    try:\n"
                "        ks_mode = stat.S_IMODE(os.stat(ks_arg).st_mode)\n"
                "    except OSError:\n"
                "        ks_mode = None\n"
                f"with open({str(calls_path)!r}, 'a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps({'args': args, 'ks_arg': ks_arg, 'ks_mode': ks_mode, 'has_pass': bool(os.environ.get('SIGNING_KS_PASS'))}) + '\\n')\n"
                "if os.environ.get('FAKE_APKSIGNER_FAIL') == '1':\n"
                "    sys.exit(7)\n"
                "if os.environ.get('FAKE_APKSIGNER_SIGTERM') == '1':\n"
                "    os.kill(os.getppid(), signal.SIGTERM)\n"
                "    time.sleep(0.5)\n"
                "if '--out' in args:\n"
                "    pathlib.Path(args[args.index('--out') + 1]).write_bytes(b'signed-apk')\n"
            )
            (fx["bt_dir"] / "apksigner").write_text(apksigner_spy, encoding="utf-8")
            (fx["bt_dir"] / "apksigner").chmod(0o755)
            java_stub = fx["path_bin"] / "java"
            java_stub.write_text("#!/bin/sh\necho 'openjdk version \"25.0.5\"' >&2\n", encoding="utf-8")
            java_stub.chmod(0o755)

            xdg = root / "xdg"
            sec_dir = xdg / "chaos-control" / ".secrets"
            sec_dir.mkdir(parents=True, mode=0o700)
            sec_dir.chmod(0o700)
            p12 = sec_dir / "chaos-control-release-signing.p12"
            meta = sec_dir / "chaos-control-release-signing.json"
            secret_val = "s3cr3t-never-print-value"
            p12.write_bytes(b"p12-stub")
            p12.chmod(0o600)
            meta.write_text(json.dumps({"keystore_password": secret_val, "key_alias": "cc-test"}), encoding="utf-8")
            meta.chmod(0o600)

            base_env = dict(os.environ)
            base_env.pop("SIGNING_P12_PATH", None)
            base_env.pop("SIGNING_KS_PASS", None)
            base_env.pop("SIGNING_KS_ALIAS", None)
            base_env.pop("JAVA_HOME", None)
            base_env["XDG_CONFIG_HOME"] = str(xdg)
            base_env["ANDROID_BUILD_TOOLS_DIR"] = str(fx["bt_dir"])
            base_env["ANDROID_PLATFORM_JAR"] = str(fx["plat_jar"])
            base_env["SHIZUKU_LIBS_DIR"] = str(fx["libs_dir"])
            base_env["PATH"] = f"{fx['path_bin']}:{base_env.get('PATH', '')}"

            p_ok = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
            self.assertNotIn(secret_val, p_ok.stdout)
            self.assertNotIn(secret_val, p_ok.stderr)
            calls = [json.loads(ln) for ln in calls_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]["args"][0], "-J-enable-native-access=ALL-UNNAMED")
            self.assertIn("sign", calls[0]["args"])
            self.assertIn("cc-test", calls[0]["args"])
            self.assertTrue(calls[0]["has_pass"])
            self.assertTrue(calls[0]["ks_arg"].startswith(str(fx["build_dir"]) + os.sep))
            self.assertEqual(calls[0]["ks_mode"], 0o400)
            self.assertFalse(Path(calls[0]["ks_arg"]).exists())
            self.assertEqual(list(fx["build_dir"].glob(".signing-p12-*.p12")), [])
            self.assertEqual(calls[1]["args"][0], "-J-enable-native-access=ALL-UNNAMED")
            self.assertIn("verify", calls[1]["args"])
            self.assertIn("--min-sdk-version", calls[1]["args"])
            self.assertFalse(calls[1]["has_pass"])

            # apksigner CalledProcessError propagates nonzero exit and still unlinks staged p12.
            env_fail = dict(base_env)
            env_fail["FAKE_APKSIGNER_FAIL"] = "1"
            p_fail = subprocess.run(["bash", str(fx["script"])], env=env_fail, capture_output=True, text=True)
            self.assertEqual(p_fail.returncode, 7)
            self.assertEqual(list(fx["build_dir"].glob(".signing-p12-*.p12")), [])

            # SIGTERM during apksigner triggers finally unlink of staged p12.
            env_term = dict(base_env)
            env_term["FAKE_APKSIGNER_SIGTERM"] = "1"
            p_term = subprocess.run(["bash", str(fx["script"])], env=env_term, capture_output=True, text=True)
            self.assertEqual(p_term.returncode, 143)
            self.assertEqual(list(fx["build_dir"].glob(".signing-p12-*.p12")), [])

            # Half-set env (either var alone, or alias alone) and bad explicit alias must fail closed.
            for env_patch, expected_err in (
                ({"SIGNING_P12_PATH": str(p12)}, "SIGNING_KS_PASS is required"),
                ({"SIGNING_KS_PASS": "explicit-pass"}, "SIGNING_P12_PATH is required"),
                ({"SIGNING_KS_ALIAS": "stale-alias"}, "SIGNING_KS_ALIAS requires explicit"),
                ({"SIGNING_P12_PATH": str(p12), "SIGNING_KS_PASS": "explicit-pass", "SIGNING_KS_ALIAS": "--evil"}, "Invalid SIGNING_KS_ALIAS"),
                ({"SIGNING_P12_PATH": str(p12), "SIGNING_KS_PASS": "explicit-pass", "SIGNING_KS_ALIAS": "a\nb"}, "Invalid SIGNING_KS_ALIAS"),
            ):
                env_bad = dict(base_env)
                env_bad.update(env_patch)
                p_bad = subprocess.run(["bash", str(fx["script"])], env=env_bad, capture_output=True, text=True)
                self.assertNotEqual(p_bad.returncode, 0)
                self.assertIn(expected_err, p_bad.stderr)
                self.assertNotIn(secret_val, p_bad.stderr)

            # Relative XDG_CONFIG_HOME is ignored and relative HOME is rejected cleanly.
            for bad_home in (None, "relative-home"):
                env_rel = dict(base_env)
                env_rel["XDG_CONFIG_HOME"] = "relative-xdg"
                if bad_home is None:
                    env_rel.pop("HOME", None)
                else:
                    env_rel["HOME"] = bad_home
                p_rel = subprocess.run(["bash", str(fx["script"])], env=env_rel, capture_output=True, text=True)
                self.assertNotEqual(p_rel.returncode, 0)
                self.assertIn("no absolute XDG_CONFIG_HOME or HOME available", p_rel.stderr)
                self.assertNotIn("unbound variable", p_rel.stderr)

            # Insecure 0775 parent_dir, 0775 ancestor xdg, 0755 sec_dir, and 0644 file permissions fail closed.
            sec_dir.parent.chmod(0o775)
            p_pperm = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_pperm.returncode, 0)
            self.assertIn("Insecure writable permissions", p_pperm.stderr)
            sec_dir.parent.chmod(0o755)

            xdg.chmod(0o775)
            p_aperm = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_aperm.returncode, 0)
            self.assertIn("Insecure writable permissions", p_aperm.stderr)
            xdg.chmod(0o755)

            sec_dir.chmod(0o755)
            p_dperm = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_dperm.returncode, 0)
            self.assertIn("Insecure permissions", p_dperm.stderr)
            sec_dir.chmod(0o700)

            meta.chmod(0o644)
            p_perm = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_perm.returncode, 0)
            self.assertIn("Insecure permissions", p_perm.stderr)
            self.assertNotIn(secret_val, p_perm.stderr)
            meta.chmod(0o600)

            # Duplicate JSON key, NaN, conflicting key_alias+alias, ctl chars in pwd/alias, and dash-prefixed alias fail closed.
            for bad_meta, expected_err in (
                ('{"keystore_password": "a", "keystore_password": "b"}', "Duplicate JSON key"),
                ('{"keystore_password": "a", "x": NaN}', "Non-finite JSON constant"),
                (json.dumps({"keystore_password": secret_val, "key_alias": "a", "alias": "b"}), "Conflicting key_alias and alias"),
                (json.dumps({"keystore_password": "a\x00b", "key_alias": "cc-test"}), "Missing or invalid keystore_password"),
                (json.dumps({"keystore_password": secret_val, "key_alias": "cc\ntest"}), "Invalid key_alias"),
                (json.dumps({"keystore_password": secret_val, "key_alias": "--evil"}), "Invalid key_alias"),
            ):
                meta.write_text(bad_meta, encoding="utf-8")
                meta.chmod(0o600)
                p_meta = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
                self.assertNotEqual(p_meta.returncode, 0)
                self.assertIn(expected_err, p_meta.stderr)
                self.assertNotIn(secret_val, p_meta.stderr)
            meta.write_text(json.dumps({"keystore_password": secret_val, "key_alias": "cc-test"}), encoding="utf-8")
            meta.chmod(0o600)

            # $JAVA_HOME/bin/java takes precedence over PATH java.
            calls_path.unlink()
            jh_dir = root / "jdk25" / "bin"
            jh_dir.mkdir(parents=True)
            jh_java = jh_dir / "java"
            jh_java.write_text("#!/bin/sh\necho 'openjdk version \"25.0.5\"' >&2\n", encoding="utf-8")
            jh_java.chmod(0o755)
            java_stub.write_text("#!/bin/sh\necho 'Picked up JAVA_TOOL_OPTIONS: -Xmx1g' >&2\necho 'openjdk version \"17.0.12\"' >&2\n", encoding="utf-8")
            java_stub.chmod(0o755)
            env_jh = dict(base_env)
            env_jh["JAVA_HOME"] = str(root / "jdk25")
            p_jh = subprocess.run(["bash", str(fx["script"])], env=env_jh, capture_output=True, text=True)
            self.assertEqual(p_jh.returncode, 0, msg=p_jh.stderr)
            jh_calls = [json.loads(ln) for ln in calls_path.read_text(encoding="utf-8").splitlines()]
            self.assertIn("-J-enable-native-access=ALL-UNNAMED", jh_calls[0]["args"])

            calls_path.unlink()
            p_jdk17 = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertEqual(p_jdk17.returncode, 0, msg=p_jdk17.stderr)
            jdk17_calls = [json.loads(ln) for ln in calls_path.read_text(encoding="utf-8").splitlines()]
            self.assertNotIn("-J-enable-native-access=ALL-UNNAMED", jdk17_calls[0]["args"])
            self.assertNotIn("-J-enable-native-access=ALL-UNNAMED", jdk17_calls[1]["args"])

            # java OSError (absolute JAVA_HOME binary with broken shebang) and mocked TimeoutExpired safely return 0.
            bad_jh = root / "bad_jdk" / "bin"
            bad_jh.mkdir(parents=True)
            bad_jh_java = bad_jh / "java"
            bad_jh_java.write_text("#!/nonexistent/interp\n", encoding="utf-8")
            bad_jh_java.chmod(0o755)
            env_badjava = dict(base_env)
            env_badjava["JAVA_HOME"] = str(root / "bad_jdk")
            calls_path.unlink()
            p_badjava = subprocess.run(["bash", str(fx["script"])], env=env_badjava, capture_output=True, text=True)
            self.assertEqual(p_badjava.returncode, 0, msg=p_badjava.stderr)
            badjava_calls = [json.loads(ln) for ln in calls_path.read_text(encoding="utf-8").splitlines()]
            self.assertNotIn("-J-enable-native-access=ALL-UNNAMED", badjava_calls[0]["args"])

            script_src = fx["script"].read_text(encoding="utf-8")
            self.assertLess(script_src.index("if detect_jdk_major() >= 24:"), script_src.index("staged_build_dfd, staged_leaf_name, ks_path = _stage_verified_p12"))
            self.assertLess(script_src.index("prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)"), script_src.index("staged_build_dfd, staged_leaf_name, ks_path = _stage_verified_p12"))
            fn_match = re.search(r"(def detect_jdk_major\(\) -> int:\n(?:    .*\n|\n)+)", script_src)
            assert fn_match is not None
            ns: dict[str, object] = {"os": os, "re": re, "Path": Path, "subprocess": subprocess}
            exec(fn_match.group(1), ns)
            det = ns["detect_jdk_major"]
            with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("java", 15)):
                self.assertEqual(det(), 0)
            with mock.patch.object(subprocess, "run", side_effect=OSError("boom")):
                self.assertEqual(det(), 0)

            # Symlinked metadata with missing p12 must surface meta error (not missing p12).
            real_meta = root / "real_meta.json"
            shutil.move(str(meta), str(real_meta))
            meta.symlink_to(real_meta)
            real_p12_tmp = root / "real_p12_tmp.p12"
            shutil.move(str(p12), str(real_p12_tmp))
            p_sym_miss = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_sym_miss.returncode, 0)
            self.assertIn("Canonical signing auto-load failed", p_sym_miss.stderr)
            self.assertIn(os.strerror(errno.ELOOP), p_sym_miss.stderr)
            self.assertNotIn(str(p12), p_sym_miss.stderr)
            shutil.move(str(real_p12_tmp), str(p12))

            p_sym = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_sym.returncode, 0)
            self.assertIn("Canonical signing auto-load failed", p_sym.stderr)
            self.assertNotIn("not found", p_sym.stderr)
            self.assertNotIn(secret_val, p_sym.stderr)
            meta.unlink()
            shutil.move(str(real_meta), str(meta))

            real_p12 = root / "real_p12.p12"
            shutil.move(str(p12), str(real_p12))
            p12.symlink_to(real_p12)
            p_sym_p12 = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_sym_p12.returncode, 0)
            self.assertIn("Canonical signing auto-load failed", p_sym_p12.stderr)
            self.assertNotIn("not found", p_sym_p12.stderr)
            p12.unlink()
            shutil.move(str(real_p12), str(p12))

            real_sec_dir = root / "real_sec_dir"
            shutil.move(str(sec_dir), str(real_sec_dir))
            sec_dir.symlink_to(real_sec_dir)
            p_sym_dir = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_sym_dir.returncode, 0)
            self.assertIn("Canonical signing auto-load failed", p_sym_dir.stderr)
            self.assertNotIn("not found", p_sym_dir.stderr)
            sec_dir.unlink()
            sec_dir.write_text("not-a-dir", encoding="utf-8")
            p_ndir = subprocess.run(["bash", str(fx["script"])], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(p_ndir.returncode, 0)
            self.assertIn("Canonical signing auto-load failed", p_ndir.stderr)
            self.assertNotIn("not found", p_ndir.stderr)
            sec_dir.unlink()
            shutil.move(str(real_sec_dir), str(sec_dir))

            # Spoofed build-tools symlink (35.0.0 -> 34.0.0) triggers override warning.
            old_bt = root / "build-tools" / "34.0.0"
            spoof_bt = root / "spoof" / "build-tools" / "35.0.0"
            old_bt.mkdir(parents=True)
            spoof_bt.parent.mkdir(parents=True)
            for tool in ("aidl", "aapt2", "d8", "zipalign", "apksigner"):
                shutil.copy2(fx["bt_dir"] / tool, old_bt / tool)
            spoof_bt.symlink_to(old_bt)
            env_spoof = dict(base_env)
            env_spoof["ANDROID_BUILD_TOOLS_DIR"] = str(spoof_bt)
            p_spoof = subprocess.run(["bash", str(fx["script"]), "--verify-only"], env=env_spoof, capture_output=True, text=True)
            self.assertEqual(p_spoof.returncode, 0, msg=p_spoof.stderr)
            self.assertIn("[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=", p_spoof.stderr)


class RelayContainerTests(unittest.TestCase):
    def test_dockerfile_and_dockerignore_hardened(self) -> None:
        dockerfile = REPO_ROOT / "relay-server" / "Dockerfile"
        dockerignore = REPO_ROOT / "relay-server" / ".dockerignore"
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(dockerignore.is_file())

        df = dockerfile.read_text(encoding="utf-8")
        self.assertIn("USER chaos", df)
        self.assertIn("EXPOSE 10000", df)
        self.assertIn("HEALTHCHECK", df)
        self.assertIn("/healthz", df)
        copy_lines = [ln.strip() for ln in df.splitlines() if ln.strip().upper().startswith("COPY ")]
        self.assertEqual(copy_lines, ["COPY requirements.txt chaos_control_relay.py ./"])
        self.assertNotIn("chown -R chaos:chaos /app", df)
        self.assertIn("chmod 0555 /app", df)
        self.assertIn("chmod 0444 /app/requirements.txt /app/chaos_control_relay.py", df)
        self.assertIsNone(re.search(r"(^|[\s/'\"])\.env\b", df, flags=re.MULTILINE))
        for forbidden in ("security/", "core/"):
            self.assertNotIn(forbidden, df)

        di = dockerignore.read_text(encoding="utf-8").splitlines()
        for pat in ("__pycache__/", ".env", "*.pem", "*.key", "tests/", "scripts/"):
            self.assertIn(pat, di)


class BundleParityAndUpgraderTests(unittest.TestCase):
    def test_bundle_dirs_and_payload_dirs_match_and_no_exec_eval(self) -> None:
        expected = ("scripts", "core", "security", "desktop-agent", "relay-server", "docs", "agent-client", "skills")
        self.assertEqual(verify_bundle.BUNDLE_DIRS, expected)

        upgrader_text = (REPO_ROOT / "upgrade-desktop.sh").read_text(encoding="utf-8")
        self.assertNotIn("exec(", upgrader_text)
        self.assertNotIn("eval(", upgrader_text)
        self.assertIn("ast.parse", upgrader_text)

        tree_blocks: list[tuple[str, ...]] = []
        lines = upgrader_text.splitlines()
        i = 0
        while i < len(lines):
            if lines[i].startswith("PAYLOAD_DIRS = ("):
                block = [lines[i]]
                while i + 1 < len(lines) and not lines[i].strip().endswith(")"):
                    i += 1
                    block.append(lines[i])
                rhs = "\n".join(block).split("=", 1)[1].strip()
                tree_blocks.append(ast.literal_eval(rhs))
            i += 1
        self.assertEqual(len(tree_blocks), 2)
        self.assertEqual(tree_blocks[0], expected)
        self.assertEqual(tree_blocks[1], expected)

    def test_upgrader_rejects_bad_version_and_symlink(self) -> None:
        upgrader = REPO_ROOT / "upgrade-desktop.sh"
        req_files = (
            "chaos-control",
            "scripts/chaos_control.py",
            "core/device_registry.py",
            "core/version.py",
            "security/chaos_crypto.py",
            "desktop-agent/chaos_desktop_daemon.py",
            "desktop-agent/install_service.py",
            "desktop-agent/desktop_stream_backend.py",
            "desktop-agent/desktop_companion_ui.py",
        )
        eloop_msg = os.strerror(errno.ELOOP)
        for case, version_src, use_symlink, expected_errs in (
            ("traversal", 'APP_VERSION = "../evil"\n', False, ("Invalid APP_VERSION value in core/version.py: '../evil'",)),
            ("bad_ast", "APP_VERSION = 1 + 1\n", False, ("APP_VERSION in core/version.py must be a string literal",)),
            ("symlink", 'APP_VERSION = "3.2.0"\n', True, ("Cannot read core/version.py:", eloop_msg)),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                src = Path(td) / "bundle"
                manifest_rels = list(req_files)
                for rel in req_files:
                    p = src / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if rel == "core/version.py" and use_symlink:
                        real = src / "core" / "real_version.py"
                        real.write_text(version_src, encoding="utf-8")
                        manifest_rels.append("core/real_version.py")
                        p.symlink_to(real)
                    elif rel == "core/version.py":
                        p.write_text(version_src, encoding="utf-8")
                    else:
                        p.write_text("# stub\n", encoding="utf-8")
                lines = []
                for rel in manifest_rels:
                    digest = hashlib.sha256((src / rel).read_bytes()).hexdigest()
                    lines.append(f"{digest}  {rel}")
                (src / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(upgrader), "--source-dir", str(src), "--verify-only"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 1, msg=proc.stderr)
                for expected in expected_errs:
                    self.assertIn(expected, proc.stderr)
                if use_symlink:
                    self.assertNotIn("Path escapes source directory", proc.stderr)


class InstallServiceValidationTests(unittest.TestCase):
    def test_rejects_injection_chars_and_bad_relay_urls_all_platforms(self) -> None:
        bad_urls = [
            "https://relay.example.com\nExecStartPost=/bin/evil",
            "https://relay.example.com\r",
            "https://relay.example.com\x00",
            "https://relay.example.com\n",
            "https://relay.example.com\t",
            'https://relay.example.com/"x',
            "https://relay.example.com/'x",
            "https://relay.example.com/a\\b",
            "https://relay.example.com/%s",
            "https://relay.example.com/$HOME",
            "https://user:pass@relay.example.com",
            "ftp://relay.example.com",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://",
        ]
        for plat in ("linux", "windows", "macos"):
            for url in bad_urls:
                with self.subTest(plat=plat, url=url):
                    with self.assertRaises(ValueError):
                        install_service.render_service_manifest(
                            plat,
                            nickname="dev1",
                            secrets_dir="/tmp/sec",
                            workspace_root="/tmp/ws",
                            relay_url=url,
                        )

        for bad_path in ("/tmp/a\nb", "/tmp/a\rb", "/tmp/a\x00b", "/tmp/a\tb"):
            for plat in ("linux", "windows", "macos"):
                with self.subTest(plat=plat, bad_path=bad_path):
                    with self.assertRaises(ValueError):
                        install_service.render_service_manifest(
                            plat,
                            nickname="dev1",
                            secrets_dir=bad_path,
                            workspace_root="/tmp/ws",
                        )

        for bad_linux in ('/tmp/a"b', "/tmp/a\\b", "/tmp/a%b", "/tmp/a$HOME"):
            with self.subTest(bad_linux=bad_linux):
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux",
                        nickname="dev1",
                        secrets_dir=bad_linux,
                        workspace_root="/tmp/ws",
                    )

        with self.assertRaises(ValueError):
            install_service.render_service_manifest(
                "windows",
                nickname="dev1",
                secrets_dir='/tmp/a"b',
                workspace_root="/tmp/ws",
            )

        with self.assertRaises(ValueError):
            install_service.render_service_manifest(
                "windows",
                nickname="dev1",
                secrets_dir="/tmp/sec",
                workspace_root="/tmp/ws\\",
            )

        for empty_val in ("", "   "):
            with self.subTest(empty_val=empty_val):
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux", nickname="dev1", secrets_dir=empty_val, workspace_root="/tmp/ws"
                    )
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux", nickname="dev1", secrets_dir="/tmp/sec", workspace_root=empty_val
                    )
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux",
                        nickname="dev1",
                        secrets_dir="/tmp/sec",
                        workspace_root="/tmp/ws",
                        python_executable=empty_val,
                    )
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux",
                        nickname="dev1",
                        secrets_dir="/tmp/sec",
                        workspace_root="/tmp/ws",
                        daemon_script=empty_val,
                    )

        for bad_url in (
            "https://relay.example.com:0",
            "https://relay.example.com:",
            "https://relay.example.com/?a=1",
            "https://relay.example.com/?",
            "https://relay.example.com/#frag",
            "https://relay.example.com/#",
        ):
            with self.subTest(extra_bad_url=bad_url):
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux",
                        nickname="dev1",
                        secrets_dir="/tmp/sec",
                        workspace_root="/tmp/ws",
                        relay_url=bad_url,
                    )

        for bad_ctrl in ("/tmp/a\x85b", "/tmp/a\x9bb", "/tmp/a\u2028b", "/tmp/a\u2029b"):
            with self.subTest(bad_ctrl=repr(bad_ctrl)):
                with self.assertRaises(ValueError):
                    install_service.render_service_manifest(
                        "linux",
                        nickname="dev1",
                        secrets_dir=bad_ctrl,
                        workspace_root="/tmp/ws",
                    )


class SafeFsCliAndAgentClientTests(unittest.TestCase):
    def _init_vault(self, root: Path) -> Path:
        sec_dir = root / "secrets"
        cc.generate_owner_vault(sec_dir, owner_identifier="owner@example.com")
        return sec_dir

    def test_chaos_control_read_text_safe_and_load_task_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            real = tmp / "real.json"
            real.write_text('{"steps":[{"cmd":"ping"}]}', encoding="utf-8")
            link = tmp / "link.json"
            link.symlink_to(real)
            fifo = tmp / "pipe.json"
            os.mkfifo(fifo)
            big = tmp / "big.json"
            big.write_bytes(b" " * (262_144 + 10))
            bad_key = tmp / "bad_key.json"
            bad_key.write_text(json.dumps({"steps": [{"cmd": "ping", "api_key": "x"}]}), encoding="utf-8")
            bypass_key = tmp / "bypass.json"
            bypass_key.write_text(json.dumps({"steps": [{"cmd": "ping", "confirm_risky": True}]}), encoding="utf-8")

            with self.assertRaises(ValueError):
                cc_cli._read_text_safe(link, label="test")
            with self.assertRaises(ValueError):
                cc_cli._read_text_safe(fifo, label="test")
            with self.assertRaises(ValueError):
                cc_cli._read_text_safe(big, label="test")

            sec_dir = self._init_vault(tmp)
            for path in (link, fifo, big, bad_key, bypass_key):
                with self.subTest(task_path=path.name):
                    with self.assertRaises((FileNotFoundError, ValueError)):
                        cc_cli.main([
                            "seal-task",
                            "--secrets-dir",
                            str(sec_dir),
                            "--task-file",
                            str(path),
                        ])

    def test_agent_client_safe_fs_screenshot_mode_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            real_vault = tmp / "real_vault.json"
            real_vault.write_text(
                json.dumps({"relay_http_url": "https://relay.example.com", "relay_secret_hex": "a" * 64}),
                encoding="utf-8",
            )
            link_vault = tmp / "link_vault.json"
            link_vault.symlink_to(real_vault)
            big_vault = tmp / "big_vault.json"
            big_vault.write_bytes(b" " * (65_536 + 10))

            with self.assertRaises(ValueError):
                agent_client._load_config(str(link_vault))
            with self.assertRaises(ValueError):
                agent_client._load_config(str(big_vault))

            spec_bad = tmp / "spec_bad.json"
            spec_bad.write_text(json.dumps({"steps": [{"cmd": "ping", "confirm_risky": True}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "investigate-readonly", "--spec", str(spec_bad)])

            link_bundle = tmp / "link_bundle.json"
            link_bundle.symlink_to(real_vault)
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(link_bundle)])

            link_lease = tmp / "link_lease.json"
            link_lease.symlink_to(real_vault)
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "--campaign-lease", str(link_lease), "ping"])

            with mock.patch.object(agent_client, "_cc", None), mock.patch.object(
                agent_client, "_http_json", side_effect=AssertionError("HTTP must not be called")
            ):
                empty_lease = tmp / "empty_lease.json"
                empty_lease.write_text("{}", encoding="utf-8")
                for argv in (
                    ["--vault", str(real_vault), "investigate-readonly", "--spec", str(real_vault)],
                    ["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(real_vault)],
                    ["--vault", str(real_vault), "--campaign-lease", str(empty_lease), "tap", "1", "2"],
                    ["--vault", str(real_vault), "--campaign-lease", str(empty_lease), "ping"],
                ):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = agent_client.main(argv)
                    self.assertEqual(rc, 1)
                    self.assertEqual(json.loads(buf.getvalue())["error_code"], "SECURITY_MODULE_UNAVAILABLE")

                for cmd_args in (
                    ["tap", "1", "2"],
                    ["launch", "com.example.app"],
                    ["swipe", "1", "2", "3", "4"],
                    ["type", "hi"],
                    ["deeplink", "https://example.com"],
                    ["key", "ENTER"],
                ):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = agent_client.main(["--vault", str(real_vault), *cmd_args])
                    self.assertEqual(rc, 1)
                    self.assertEqual(json.loads(buf.getvalue())["error_code"], "SECURITY_MODULE_UNAVAILABLE")

            bad_lease = tmp / "bad_lease.json"
            bad_lease.write_text(json.dumps({"issued_at_ms": "not-an-int"}), encoding="utf-8")
            with mock.patch.object(
                agent_client, "_http_json", side_effect=AssertionError("HTTP must not be called")
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = agent_client.main(["--vault", str(real_vault), "--campaign-lease", str(bad_lease), "tap", "1", "2"])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(buf.getvalue())["error_code"], "CAMPAIGN_LEASE_INVALID")

            # F7: list-root investigate-readonly spec succeeds while scanning secrets/bypass
            list_spec = tmp / "list_spec.json"
            list_spec.write_text(json.dumps([{"cmd": "ping"}]), encoding="utf-8")
            with mock.patch.object(agent_client, "_http_json", return_value={"ok": True}) as mock_http:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = agent_client.main(["--vault", str(real_vault), "investigate-readonly", "--spec", str(list_spec)])
                self.assertEqual(rc, 0)
                self.assertEqual(mock_http.call_args.kwargs["payload"]["steps"], [{"cmd": "ping"}])

            # FIFO rejection on agent_client
            fifo_p = tmp / "pipe.json"
            os.mkfifo(fifo_p)
            with self.assertRaises(ValueError):
                agent_client._load_config(str(fifo_p))
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "investigate-readonly", "--spec", str(fifo_p)])
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(fifo_p)])
            with self.assertRaises(ValueError):
                agent_client.main(["--vault", str(real_vault), "--campaign-lease", str(fifo_p), "ping"])

            # F3: execute-approved-campaign bundle scans
            for name, text in (
                ("confirm_risky", json.dumps({"campaign_lease": {"confirm_risky": True}, "steps": [{"cmd": "ping"}]})),
                ("api_key", json.dumps({"campaign_lease": {}, "steps": [{"cmd": "ping", "api_key": "secret"}]})),
                ("dup_keys", '{"campaign_lease": {}, "steps": [], "steps": []}'),
                ("nan", '{"campaign_lease": {}, "x": NaN}'),
            ):
                bf = tmp / f"bundle_{name}.json"
                bf.write_text(text, encoding="utf-8")
                with self.subTest(bundle=name), self.assertRaises(ValueError):
                    agent_client.main(["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(bf)])

            # envelope_v3 containing session_id must NOT trigger secret key scan
            now_ms = int(time.time() * 1000)
            ok_lease = cc.CampaignApprovalLease(
                campaign_id="c1",
                plan_digest_sha256="a" * 64,
                steps_sha256="b" * 64,
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 60_000,
            ).to_wire_dict()
            ok_bundle = tmp / "bundle_ok_env.json"
            ok_bundle.write_text(
                json.dumps({
                    "campaign_lease": ok_lease,
                    "envelope_v3": {"session_id": "sess-123"},
                    "steps": [{"cmd": "ping"}],
                }),
                encoding="utf-8",
            )
            with mock.patch.object(agent_client, "_http_json", return_value={"ok": True}):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = agent_client.main(["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(ok_bundle)])
                self.assertEqual(rc, 0)

            # Verify screenshot output creates missing parent dir with 0700 and file with 0600
            shot_dir = tmp / "shots_new"
            shot_out = shot_dir / "shot.jpg"
            jpeg_bytes = b"\xff\xd8\xff\xe0test"
            with mock.patch.object(
                agent_client,
                "_http_json",
                return_value={"ok": True, "jpeg_base64": base64.b64encode(jpeg_bytes).decode("ascii")},
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = agent_client.main(["--vault", str(real_vault), "screenshot", "--output", str(shot_out)])
            self.assertEqual(rc, 0)
            self.assertEqual(shot_out.read_bytes(), jpeg_bytes)
            self.assertEqual(stat.S_IMODE(shot_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(shot_out.stat().st_mode), 0o600)

    def test_f3_f9_chaos_control_strict_json_ks_symlink_pins_and_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sec_dir = self._init_vault(tmp)

            # F3: campaign execute/seal-lease reject bypass, api_key, dup keys, NaN
            for name, text in (
                ("confirm_risky", json.dumps({"campaign_lease": {"confirm_risky": True}, "plan": {"steps": []}})),
                ("api_key", json.dumps({"campaign_lease": {}, "plan": {"steps": [{"cmd": "ping", "api_key": "x"}]}})),
                ("dup_keys", '{"campaign_lease": {}, "plan": {}, "plan": {}}'),
                ("nan", '{"campaign_lease": {}, "x": NaN}'),
            ):
                bf = tmp / f"cc_bundle_{name}.json"
                bf.write_text(text, encoding="utf-8")
                with self.subTest(cc_bundle=name), self.assertRaises(ValueError):
                    cc_cli.main(["campaign", "execute", "--secrets-dir", str(sec_dir), "--plan-bundle", str(bf)])

            ok_plan = tmp / "ok_plan.json"
            ok_plan.write_text(json.dumps({"steps": [{"cmd": "ping"}]}), encoding="utf-8")
            for name, text in (
                ("confirm_risky", json.dumps({"confirm_risky": True})),
                ("dup_keys", '{"a": 1, "a": 2}'),
                ("nan", '{"x": NaN}'),
            ):
                bad_f = tmp / f"cc_meta_{name}.json"
                bad_f.write_text(text, encoding="utf-8")
                with self.subTest(cc_snap=name), self.assertRaises(ValueError):
                    cc_cli.main(["campaign", "seal-lease", "--secrets-dir", str(sec_dir), "--snapshot", str(bad_f), "--plan", str(ok_plan)])
                with self.subTest(cc_lease=name), self.assertRaises(ValueError):
                    cc_cli.main(["campaign", "execute", "--secrets-dir", str(sec_dir), "--lease", str(bad_f), "--plan", str(ok_plan)])

            # F9: ks_path symlink chmod refusal
            ks_target = tmp / "target.p12"
            ks_target.write_bytes(b"dummy")
            ks_target.chmod(0o644)
            ks_sec = tmp / "ks_sec"
            ks_sec.mkdir()
            (ks_sec / "android_release_keystore.p12").symlink_to(ks_target)
            with self.assertRaises(OSError):
                cc_cli._ensure_rsa4096_keystore(ks_sec)
            self.assertEqual(stat.S_IMODE(ks_target.stat().st_mode), 0o644)

            # F9: non-dict relay_spki_pins.json handled cleanly
            pins_sec = tmp / "pins_sec"
            pins_sec.mkdir()
            (pins_sec / "relay_spki_pins.json").write_text("[]", encoding="utf-8")
            curr_pin, next_pin = cc_cli._resolve_relay_spki_pins(pins_sec, None, None)
            self.assertRegex(curr_pin, r"^[0-9a-f]{64}$")
            self.assertRegex(next_pin, r"^[0-9a-f]{64}$")

            # F9: broken symlink in doctor reports non-regular/symlink refusal, not Missing
            doc_sec = self._init_vault(tmp / "doc_case")
            (doc_sec / "registry.json").write_text("{}", encoding="utf-8")
            priv_p = doc_sec / "owner_signing_key.pem"
            priv_p.unlink()
            priv_p.symlink_to(tmp / "does_not_exist.pem")
            check, _ = cc_cli._doctor_check_spki_and_vault(doc_sec)
            self.assertEqual(check["status"], "fail")
            self.assertIn("symlink", check["detail"].lower())
            self.assertNotIn("Missing", check["detail"])

    def test_f1_bundle_root_secret_and_max_steps_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sec_dir = self._init_vault(tmp)
            vault = cc.generate_owner_vault(sec_dir)
            real_vault = tmp / "real_vault.json"
            real_vault.write_text(
                json.dumps({"relay_http_url": "https://relay.example.com", "relay_secret_hex": "a" * 64}),
                encoding="utf-8",
            )
            plan = {"steps": [{"cmd": "ping"}]}
            steps_sha = cc.compute_steps_sha256(plan)
            now_ms = int(time.time() * 1000)
            ok_lease = cc.CampaignApprovalLease(
                campaign_id="c1",
                plan_digest_sha256="a" * 64,
                steps_sha256=steps_sha,
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 60_000,
            ).to_wire_dict()

            bad_bundles = (
                ("root_api_key", {"campaign_lease": ok_lease, "api_key": "secret", "plan": plan}),
                ("root_max_steps", {"campaign_lease": ok_lease, "max_steps": 9999, "plan": plan}),
                (
                    "env_api_key",
                    {"campaign_lease": ok_lease, "envelope_v3": {"session_id": "s1", "api_key": "x"}, "plan": plan},
                ),
                (
                    "env_priv_pem",
                    {
                        "campaign_lease": ok_lease,
                        "envelope_v3": {"session_id": "s1", "signing_priv_pem": "PEM"},
                        "plan": plan,
                    },
                ),
                (
                    "env_max_steps",
                    {"campaign_lease": ok_lease, "envelope_v3": {"session_id": "s1", "max_steps": 9999}, "plan": plan},
                ),
                (
                    "env_session_dict_secret",
                    {"campaign_lease": ok_lease, "envelope_v3": {"session_id": {"api_key": "x"}}, "plan": plan},
                ),
            )
            for name, doc in bad_bundles:
                bf = tmp / f"f1_{name}.json"
                bf.write_text(json.dumps(doc), encoding="utf-8")
                with self.subTest(client="chaos_control", case=name), self.assertRaises(ValueError):
                    cc_cli.main(["campaign", "execute", "--secrets-dir", str(sec_dir), "--plan-bundle", str(bf)])
                with self.subTest(client="agent_client", case=name), self.assertRaises(ValueError):
                    agent_client.main(
                        ["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(bf)]
                    )

            ok_plan = tmp / "ok_plan.json"
            ok_plan.write_text(json.dumps(plan), encoding="utf-8")
            for name, doc in (
                ("lease_root_api_key", {"campaign_lease": ok_lease, "api_key": "secret"}),
                ("lease_root_max_steps", {"campaign_lease": ok_lease, "max_steps": 9999}),
            ):
                lf = tmp / f"f1_{name}.json"
                lf.write_text(json.dumps(doc), encoding="utf-8")
                with self.subTest(client="chaos_control_lease", case=name), self.assertRaises(ValueError):
                    cc_cli.main([
                        "campaign",
                        "execute",
                        "--secrets-dir",
                        str(sec_dir),
                        "--lease",
                        str(lf),
                        "--plan",
                        str(ok_plan),
                    ])
                with self.subTest(client="agent_client_lease", case=name), self.assertRaises(ValueError):
                    agent_client.main(
                        ["--vault", str(real_vault), "--campaign-lease", str(lf), "ping"]
                    )

            # Falsy "plan": {} must NOT silently fall back to bundle root
            falsy_plan_bundle = tmp / "f1_falsy_plan.json"
            falsy_plan_bundle.write_text(
                json.dumps({"campaign_lease": ok_lease, "steps": plan["steps"], "plan": {}}),
                encoding="utf-8",
            )
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc_cli.main([
                    "campaign",
                    "execute",
                    "--secrets-dir",
                    str(sec_dir),
                    "--plan-bundle",
                    str(falsy_plan_bundle),
                ])
            self.assertEqual(ctx.exception.code, "STEPS_DIGEST_MISMATCH")

            # Legitimate signed envelope_v3 (including string session_id) must pass scan_bundle_payload
            env_v3 = cc.seal_task_envelope_v3(
                plan,
                vault,
                target_nickname="desk1",
                target_slot="desktop",
                target_device_spki_sha256="c" * 64,
                session_id="sess-legit-01",
                campaign_lease=ok_lease,
                ttl_ms=30_000,
                now_ms=now_ms,
            )
            good_bundle = tmp / "f1_good_env.json"
            good_bundle.write_text(
                json.dumps({"campaign_lease": ok_lease, "envelope_v3": env_v3, "steps": plan["steps"]}),
                encoding="utf-8",
            )
            with mock.patch.object(agent_client, "_http_json", return_value={"ok": True}):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = agent_client.main(
                        ["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(good_bundle)]
                    )
                self.assertEqual(rc, 0)

    def test_f3_strict_json_rejects_dups_and_nan(self) -> None:
        bad_payloads = (
            ("dup_keys", '{"a": 1, "a": 2}'),
            ("nan", '{"x": NaN}'),
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sec_dir = self._init_vault(tmp)
            vault = cc.generate_owner_vault(sec_dir)
            cc_cli.DeviceRegistry(vault)
            valid_lock = (sec_dir / "owner_identity_lock.json").read_text(encoding="utf-8")
            valid_reg = (sec_dir / "registry.json").read_text(encoding="utf-8")
            valid_pins = json.dumps({
                "relay_spki_pin_sha256": "a" * 64,
                "relay_next_spki_pin_sha256": "b" * 64,
            })

            for case, raw in bad_payloads:
                req_f = tmp / f"pair_{case}.json"
                req_f.write_text(raw, encoding="utf-8")
                with self.subTest(site="cmd_pair_phone", case=case), self.assertRaises(ValueError):
                    cc_cli.main([
                        "pair-phone",
                        "--secrets-dir",
                        str(sec_dir),
                        "--request-file",
                        str(req_f),
                    ])

                pins_dir = tmp / f"pins_{case}"
                pins_dir.mkdir()
                (pins_dir / "relay_spki_pins.json").write_text(raw, encoding="utf-8")
                with self.subTest(site="_resolve_relay_spki_pins", case=case), self.assertRaises(ValueError):
                    cc_cli._resolve_relay_spki_pins(pins_dir, None, None)

                (sec_dir / "registry.json").write_text(raw, encoding="utf-8")
                with self.subTest(site="export_vault_bundle", case=case), self.assertRaises(ValueError):
                    cc_cli.export_vault_bundle(sec_dir, vault=vault)
                (sec_dir / "registry.json").write_text(valid_reg, encoding="utf-8")

                expected_tok = "Duplicate JSON key" if case == "dup_keys" else "Non-finite JSON constant"
                for fname, restore in (
                    ("owner_identity_lock.json", valid_lock),
                    ("registry.json", valid_reg),
                    ("relay_spki_pins.json", valid_pins),
                ):
                    target = sec_dir / fname
                    target.write_text(raw, encoding="utf-8")
                    with self.subTest(site=f"doctor_{fname}", case=case):
                        check, _ = cc_cli._doctor_check_spki_and_vault(sec_dir)
                        self.assertEqual(check["status"], "fail")
                        self.assertIn(expected_tok, check["detail"])
                    target.write_text(restore, encoding="utf-8")


class PrintRenderDriveEnvTests(unittest.TestCase):
    def test_pure_stdlib_safe_fs_and_unmasked_warning(self) -> None:
        script_path = REPO_ROOT / "relay-server" / "scripts" / "print_render_drive_env.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith(("core", "security")))
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(node.module.startswith(("core", "security")))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "rclone.conf"
            cfg.write_text(
                '[gdrive]\ntype = drive\nclient_id = cid1234567890123456789012\n'
                'client_secret = csec1234567890123456789012\n'
                'token = {"refresh_token":"rtok1234567890123456789012"}\n',
                encoding="utf-8",
            )
            link = tmp / "link.conf"
            link.symlink_to(cfg)
            fifo = tmp / "fifo.conf"
            os.mkfifo(fifo)
            big = tmp / "big.conf"
            big.write_bytes(b"a" * (1_048_576 + 1))

            for bad in (link, fifo, big):
                with self.subTest(bad=bad.name):
                    with self.assertRaises(ValueError):
                        drive_env_script.extract_drive_env_from_rclone(bad)

            out_u, err_u = io.StringIO(), io.StringIO()
            with redirect_stdout(out_u), redirect_stderr(err_u):
                rc = drive_env_script.main(["--config", str(cfg)])
            self.assertEqual(rc, 0)
            self.assertIn("WARNING: Printing unmasked OAuth credentials to stdout", err_u.getvalue())
            self.assertIn("cid1234567890123456789012", out_u.getvalue())

            out_m, err_m = io.StringIO(), io.StringIO()
            with redirect_stdout(out_m), redirect_stderr(err_m):
                rc = drive_env_script.main(["--config", str(cfg), "--masked"])
            self.assertEqual(rc, 0)
            self.assertNotIn("WARNING: Printing unmasked OAuth credentials to stdout", err_m.getvalue())
            self.assertNotIn("cid1234567890123456789012", out_m.getvalue())


class UserAgentHonestyTests(unittest.TestCase):
    def test_no_crawler_impersonation_constant_anywhere(self) -> None:
        forbidden = "GOOGLE_" + "AGENT_UA"
        crawler_str = "Google-" + "Agent"
        hits: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.suffix in (".png", ".jpg", ".jpeg", ".jar", ".apk", ".dex", ".class", ".zip", ".pyc"):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if forbidden in text or crawler_str in text:
                hits.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual(hits, [])

    def test_user_agent_rejects_crlf_ctrl_non_ascii_and_overlong(self) -> None:
        bad_uas = (
            "Chaos/1.0\r\nX-Inject: 1",
            "Chaos/1.0\n",
            "Chaos/1.0\r",
            "Chaos/1.0\x01",
            "Chaos/1.0\x7f",
            "Chaos/1.0\u00e9",
            "A" * 257,
        )
        for mod_name, mod in (
            ("chaos_control", cc_cli),
            ("chaos_desktop_daemon", desktop_daemon),
            ("chaos_control_client", agent_client),
            ("chaos_control_relay", relay_mod),
        ):
            for bad_ua in bad_uas:
                with self.subTest(mod=mod_name, bad_ua=repr(bad_ua)):
                    with mock.patch.dict(os.environ, {"CHAOS_CONTROL_USER_AGENT": bad_ua}):
                        with self.assertRaises(ValueError):
                            mod._resolve_user_agent("Default/1.0")
            with self.subTest(mod=mod_name, bad_ua="'Chaos/1.0\\x00'"):
                with mock.patch.object(os.environ, "get", return_value="Chaos/1.0\x00"):
                    with self.assertRaises(ValueError):
                        mod._resolve_user_agent("Default/1.0")
            with mock.patch.dict(os.environ, {"CHAOS_CONTROL_USER_AGENT": "CustomAgent/2.0"}):
                self.assertEqual(mod._resolve_user_agent("Default/1.0"), "CustomAgent/2.0")


class AgentClientHardeningTests(unittest.TestCase):
    def test_cli_coord_parity_rejects_invalid_values(self) -> None:
        for bad_val, space in (
            (True, "px"),
            (False, "dp"),
            (True, "norm1000"),
            (float("nan"), "px"),
            (float("inf"), "dp"),
            (float("-inf"), "norm1000"),
            (-1, "px"),
            (-0.01, "dp"),
            (2_147_483_648, "px"),
            (2_147_483_647.5, "dp"),
            (10**400, "px"),
            (12.5, "px"),
            (-0.1, "norm1000"),
            (1000.1, "norm1000"),
            (10, "bogus"),
        ):
            with self.subTest(val=bad_val, space=space), self.assertRaises(ValueError):
                agent_client._coerce_cli_coord(bad_val, space, "x")
        self.assertEqual(agent_client._coerce_cli_coord(0, "px", "x"), 0)
        self.assertEqual(agent_client._coerce_cli_coord(2_147_483_647, "px", "x"), 2_147_483_647)
        self.assertEqual(agent_client._coerce_cli_coord(12.5, "dp", "x"), 12.5)
        self.assertEqual(agent_client._coerce_cli_coord(12.0, "dp", "x"), 12)
        self.assertEqual(agent_client._coerce_cli_coord(500.5, "norm1000", "x"), 500.5)

    def test_execute_campaign_lease_checks_suffix_expiry_and_screenshot_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vault_p = tmp / "vault.json"
            vault_p.write_text(
                json.dumps({"relay_http_url": "https://relay.example.com", "relay_secret_hex": "a" * 64}),
                encoding="utf-8",
            )
            bad_ext = tmp / "bundle.txt"
            bad_ext.write_text("{}", encoding="utf-8")
            bad_ext_buf = io.StringIO()
            with redirect_stdout(bad_ext_buf):
                rc_bad_ext = agent_client.main(
                    ["--vault", str(vault_p), "execute-approved-campaign", "--plan-bundle", str(bad_ext)]
                )
            self.assertEqual(rc_bad_ext, 1)
            bad_ext_doc = json.loads(bad_ext_buf.getvalue())
            self.assertFalse(bad_ext_doc["ok"])
            self.assertEqual(bad_ext_doc["error_code"], "INVALID_PLAN_BUNDLE")
            self.assertIn(".json", bad_ext_doc["error"])

            now_ms = int(time.time() * 1000)
            valid_lease = cc.CampaignApprovalLease(
                campaign_id="c-exp",
                plan_digest_sha256="a" * 64,
                steps_sha256="b" * 64,
                issued_at_ms=now_ms - 10_000,
                expires_at_ms=now_ms - 1,
            ).to_wire_dict()
            no_steps_sha = {k: v for k, v in valid_lease.items() if k != "steps_sha256"}
            no_steps_sha["expires_at_ms"] = now_ms + 60_000
            bad_hex_steps_sha = {**valid_lease, "steps_sha256": "z" * 64, "expires_at_ms": now_ms + 60_000}
            for label, lease_doc in (
                ("malformed", {"issued_at_ms": "nope"}),
                ("missing_steps_sha", no_steps_sha),
                ("non_hex_steps_sha", bad_hex_steps_sha),
                ("expired", valid_lease),
            ):
                bf = tmp / f"{label}.json"
                bf.write_text(json.dumps({"campaign_lease": lease_doc, "steps": [{"cmd": "ping"}]}), encoding="utf-8")
                buf = io.StringIO()
                with (
                    self.subTest(case=label),
                    mock.patch.object(agent_client, "_http_json", side_effect=AssertionError("must not send")),
                    redirect_stdout(buf),
                ):
                    rc = agent_client.main(["--vault", str(vault_p), "execute-approved-campaign", "--plan-bundle", str(bf)])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(buf.getvalue())["error_code"], "CAMPAIGN_LEASE_INVALID")

            # Screenshot passes parent_mode=0o700 even when parent exists and rejects bad/oversized base64
            existing_dir = tmp / "existing_shots"
            existing_dir.mkdir(mode=0o755)
            out_file = existing_dir / "shot.jpg"
            jpeg = b"\xff\xd8\xff\xe0ok"
            with (
                mock.patch.object(
                    agent_client,
                    "_http_json",
                    return_value={"ok": True, "jpeg_base64": base64.b64encode(jpeg).decode("ascii")},
                ),
                mock.patch.object(agent_client, "atomic_write_regular_file") as mock_write,
                redirect_stdout(io.StringIO()),
            ):
                rc = agent_client.main(["--vault", str(vault_p), "screenshot", "--output", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertEqual(mock_write.call_args.kwargs["parent_mode"], 0o700)

            for bad_b64 in ("!!!not-base64!!!", "A" * (agent_client.MAX_SCREENSHOT_B64_CHARS + 4)):
                with (
                    self.subTest(bad_b64_len=len(bad_b64)),
                    mock.patch.object(agent_client, "_http_json", return_value={"ok": True, "jpeg_base64": bad_b64}),
                    self.assertRaises(ValueError),
                ):
                    agent_client.main(["--vault", str(vault_p), "screenshot", "--output", str(out_file)])

    def test_http_json_ipv4_first_prefer_ipv6_and_sni(self) -> None:
        import http.server
        import socket

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                body = json.dumps({"ok": False, "error": "denied"}).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        import threading

        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res_ok = agent_client._http_json("GET", f"http://127.0.0.1:{port}/health?x=1", "sec")
            self.assertEqual(res_ok, {"ok": True, "path": "/health?x=1"})
            res_err = agent_client._http_json("POST", f"http://127.0.0.1:{port}/rpc", "sec", payload={"cmd": "ping"})
            self.assertEqual(res_err, {"ok": False, "error": "denied"})
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

        attempts: list[int] = []
        sni_seen: list[str | None] = []
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443)),
        ]

        class _FakeSock:
            def __init__(self, af: int, *_a: object) -> None:
                self.af = af

            def settimeout(self, _t: float) -> None:
                return

            def connect(self, _sa: object) -> None:
                attempts.append(self.af)
                if self.af == socket.AF_INET6:
                    time.sleep(0.05)
                    raise OSError("IPv6 blackholed")

            def close(self) -> None:
                return

        class _FakeResp:
            status = 200

            def read(self, amt: int | None = None) -> bytes:
                return b'{"ok":true}'

        class _FakeCtx:
            def wrap_socket(self, sock: _FakeSock, *, server_hostname: str | None = None) -> _FakeSock:
                sni_seen.append(server_hostname)
                return sock

        class _FakeHTTPSConn:
            def __init__(self, *_a: object, **_kw: object) -> None:
                self.sock: object = None

            def request(self, *_a: object, **_kw: object) -> None:
                return

            def getresponse(self) -> _FakeResp:
                return _FakeResp()

            def close(self) -> None:
                return

        with (
            mock.patch.object(socket, "getaddrinfo", return_value=fake_infos),
            mock.patch.object(socket, "socket", side_effect=_FakeSock),
            mock.patch.object(agent_client.ssl, "create_default_context", return_value=_FakeCtx()),
            mock.patch.object(agent_client.http.client, "HTTPSConnection", _FakeHTTPSConn),
            mock.patch.dict(os.environ, {"CHAOS_PREFER_IPV6": ""}),
        ):
            t0 = time.monotonic()
            out = agent_client._http_json("GET", "https://relay.example.com/health", "sec")
            elapsed = time.monotonic() - t0
        self.assertEqual(out, {"ok": True})
        self.assertLess(elapsed, 1.0)
        self.assertEqual(attempts, [socket.AF_INET])
        self.assertEqual(sni_seen, ["relay.example.com"])

        attempts.clear()
        sni_seen.clear()
        with (
            mock.patch.object(socket, "getaddrinfo", return_value=fake_infos),
            mock.patch.object(socket, "socket", side_effect=_FakeSock),
            mock.patch.object(agent_client.ssl, "create_default_context", return_value=_FakeCtx()),
            mock.patch.object(agent_client.http.client, "HTTPSConnection", _FakeHTTPSConn),
            mock.patch.dict(os.environ, {"CHAOS_PREFER_IPV6": "1"}),
        ):
            out6 = agent_client._http_json("GET", "https://relay.example.com/health", "sec")
        self.assertEqual(out6, {"ok": True})
        self.assertEqual(attempts, [socket.AF_INET6, socket.AF_INET])
        self.assertEqual(sni_seen, ["relay.example.com"])

        class _OversizedResp:
            status = 200

            def read(self, amt: int | None = None) -> bytes:
                size = amt if amt is not None else agent_client.MAX_HTTP_RESPONSE_BYTES + 1
                return b"x" * size

        class _OversizedHTTPSConn(_FakeHTTPSConn):
            def getresponse(self) -> _OversizedResp:  # type: ignore[override]
                return _OversizedResp()

        with (
            mock.patch.object(socket, "getaddrinfo", return_value=fake_infos),
            mock.patch.object(socket, "socket", side_effect=_FakeSock),
            mock.patch.object(agent_client.ssl, "create_default_context", return_value=_FakeCtx()),
            mock.patch.object(agent_client.http.client, "HTTPSConnection", _OversizedHTTPSConn),
            mock.patch.dict(os.environ, {"CHAOS_PREFER_IPV6": ""}),
            self.assertRaises(ValueError),
        ):
            agent_client._http_json("GET", "https://relay.example.com/health", "sec")

        # NB#11: pure-Python fallback warning guarded by lock emits once across concurrent threads
        stderr_buf = io.StringIO()
        barrier = threading.Barrier(4)

        def _warn_worker() -> None:
            barrier.wait()
            cc._emit_pure_python_fallback_warning("test-race")

        with (
            mock.patch.object(cc, "_PURE_PYTHON_FALLBACK_WARNED", False),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            workers = [threading.Thread(target=_warn_worker) for _ in range(4)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=2.0)
        lines = [ln for ln in stderr_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["event"], "crypto_backend_fallback")


if __name__ == "__main__":
    unittest.main()
