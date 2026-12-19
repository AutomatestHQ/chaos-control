#!/usr/bin/env python3
"""Focused Round 1 hardening tests for build, container, bundle parity, service manifests, safe_fs, and UAs."""

from __future__ import annotations

import ast
import base64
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
import unittest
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
gemini_client = _load_mod("r1_gemini_client", "gemini-client/chaos_control_client.py")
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

    def test_shizuku_one_byte_tamper_rejected(self) -> None:
        src_libs = Path(os.environ.get("SHIZUKU_LIBS_DIR") or "/tmp/shizuku-libs")
        sdk_root = Path(os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or "/tmp/android-sdk")
        bt_candidates = sorted(p for p in (sdk_root / "build-tools").glob("*") if (p / "aapt2").is_file() and (p / "d8").is_file() and (p / "aidl").is_file())
        plat_candidates = sorted((sdk_root / "platforms").glob("android-*/android.jar"))
        if not (src_libs.is_dir() and bt_candidates and plat_candidates):
            self.skipTest("Local Shizuku libs or Android SDK override unavailable")
        sdk_bt = bt_candidates[-1]
        sdk_plat = plat_candidates[-1]
        with tempfile.TemporaryDirectory() as td:
            tampered_libs = Path(td) / "shizuku-libs"
            shutil.copytree(src_libs, tampered_libs)
            target_jar = tampered_libs / "shizuku-api.jar"
            data = bytearray(target_jar.read_bytes())
            data[-1] ^= 0x01
            target_jar.write_bytes(bytes(data))

            env = dict(os.environ)
            env["ANDROID_BUILD_TOOLS_DIR"] = str(sdk_bt)
            env["ANDROID_PLATFORM_JAR"] = str(sdk_plat)
            env["SHIZUKU_LIBS_DIR"] = str(tampered_libs)
            p = subprocess.run(["bash", str(self.build_script), "--verify-only"], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertIn("SHA-256 mismatch for shizuku-api.jar", p.stderr)
            self.assertIn("[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=", p.stderr)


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
        self.assertIsNone(re.search(r"(^|[\s/'\"])\.env\b", df, flags=re.MULTILINE))
        for forbidden in ("security/", "core/"):
            self.assertNotIn(forbidden, df)

        di = dockerignore.read_text(encoding="utf-8").splitlines()
        for pat in ("__pycache__/", ".env", "*.pem", "*.key", "tests/", "scripts/"):
            self.assertIn(pat, di)


class BundleParityAndUpgraderTests(unittest.TestCase):
    def test_bundle_dirs_and_payload_dirs_match_and_no_exec_eval(self) -> None:
        expected = ("scripts", "core", "security", "desktop-agent", "relay-server", "docs", "gemini-client", "skills")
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


class SafeFsCliAndGeminiClientTests(unittest.TestCase):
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

    def test_gemini_client_safe_fs_screenshot_mode_and_fail_closed(self) -> None:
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
                gemini_client._load_config(str(link_vault))
            with self.assertRaises(ValueError):
                gemini_client._load_config(str(big_vault))

            spec_bad = tmp / "spec_bad.json"
            spec_bad.write_text(json.dumps({"steps": [{"cmd": "ping", "confirm_risky": True}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                gemini_client.main(["--vault", str(real_vault), "investigate-readonly", "--spec", str(spec_bad)])

            link_bundle = tmp / "link_bundle.json"
            link_bundle.symlink_to(real_vault)
            with self.assertRaises(ValueError):
                gemini_client.main(["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(link_bundle)])

            link_lease = tmp / "link_lease.json"
            link_lease.symlink_to(real_vault)
            with self.assertRaises(ValueError):
                gemini_client.main(["--vault", str(real_vault), "--campaign-lease", str(link_lease), "ping"])

            with mock.patch.object(gemini_client, "_cc", None):
                for argv in (
                    ["--vault", str(real_vault), "investigate-readonly", "--spec", str(real_vault)],
                    ["--vault", str(real_vault), "execute-approved-campaign", "--plan-bundle", str(real_vault)],
                ):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = gemini_client.main(argv)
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
                        rc = gemini_client.main(["--vault", str(real_vault), *cmd_args])
                    self.assertEqual(rc, 1)
                    self.assertEqual(json.loads(buf.getvalue())["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

            # Verify screenshot output is written with mode 0600
            shot_out = tmp / "shot.jpg"
            jpeg_bytes = b"\xff\xd8\xff\xe0test"
            with mock.patch.object(
                gemini_client,
                "_http_json",
                return_value={"ok": True, "jpeg_base64": base64.b64encode(jpeg_bytes).decode("ascii")},
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = gemini_client.main(["--vault", str(real_vault), "screenshot", "--output", str(shot_out)])
            self.assertEqual(rc, 0)
            self.assertEqual(shot_out.read_bytes(), jpeg_bytes)
            self.assertEqual(stat.S_IMODE(shot_out.stat().st_mode), 0o600)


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


if __name__ == "__main__":
    unittest.main()
