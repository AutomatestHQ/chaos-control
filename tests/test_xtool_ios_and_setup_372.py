#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression & E2E tests for #372: systemd EnvironmentFile/KillMode, xtool iOS package, ios_companion fallback, install_and_sign, and README parity."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


install_service = _load_module("cc_372_install_service", "desktop-agent/install_service.py")
ios_companion = _load_module("cc_372_ios_companion", "desktop-agent/ios_companion.py")
cc_version = _load_module("cc_372_cc_version", "scripts/release/cc_version.py")
check_ios_xtool = _load_module("cc_372_check_ios_xtool", "scripts/ci/check_ios_xtool_package.py")
install_and_sign = _load_module("cc_372_install_and_sign", "scripts/install_and_sign.py")


class TestSystemdEnvironmentFileAndKillModeFix(unittest.TestCase):
    def test_environment_file_unquoted_and_rejects_whitespace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / "workstation_relay.env"
            env_path.write_text("CHAOS_CONTROL_SECRET=" + ("a" * 64) + "\n", encoding="utf-8")
            rendered = install_service.render_local_relay_service_manifest(
                env_file=env_path,
                port=10042,
                python_executable=sys.executable,
            )
            resolved_env = str(env_path.resolve())
            self.assertIn(f"EnvironmentFile={resolved_env}\n", rendered)
            self.assertNotIn('EnvironmentFile="', rendered)

            spaced_env = Path(td) / "dir with space" / "relay.env"
            with self.assertRaises(ValueError):
                install_service.render_local_relay_service_manifest(
                    env_file=spaced_env,
                    port=10042,
                )

    def test_tunnel_unit_emits_kill_mode_process(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rendered = install_service.render_tunnel_service_manifest(
                secrets_dir=td,
                port=10042,
                mode="quick",
                python_executable=sys.executable,
            )
            self.assertIn("\nKillMode=process\n", rendered)

    def test_systemd_analyze_syntax_clean_when_available(self) -> None:
        systemd_analyze = shutil.which("systemd-analyze")
        if not systemd_analyze:
            self.skipTest("systemd-analyze not installed on host")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            env_path = td_path / "workstation_relay.env"
            env_path.write_text("CHAOS_CONTROL_SECRET=" + ("b" * 64) + "\n", encoding="utf-8")
            relay_unit = td_path / "chaos-control-relay.service"
            tunnel_unit = td_path / "chaos-control-tunnel.service"
            relay_unit.write_text(
                install_service.render_local_relay_service_manifest(
                    env_file=env_path,
                    port=10042,
                    python_executable=sys.executable,
                ),
                encoding="utf-8",
            )
            tunnel_unit.write_text(
                install_service.render_tunnel_service_manifest(
                    secrets_dir=td_path,
                    port=10042,
                    python_executable=sys.executable,
                    cloudflared_bin="/bin/true",
                ),
                encoding="utf-8",
            )
            for unit_file in (relay_unit, tunnel_unit):
                proc = subprocess.run(
                    [systemd_analyze, "verify", str(unit_file)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                combined = f"{proc.stdout}\n{proc.stderr}"
                # Ensure zero EnvironmentFile / KillMode / syntax parse errors.
                self.assertNotIn("EnvironmentFile", combined, combined)
                self.assertNotIn("KillMode", combined, combined)
                self.assertNotIn("Failed to parse", combined, combined)
                self.assertNotIn("Invalid argument", combined, combined)


class TestIosCompanionXtoolDiscovery(unittest.TestCase):
    def test_parse_xtool_devices_and_redact_pii(self) -> None:
        sample = (
            "Waiting for devices to be connected...\n"
            "Auth warning for alice@example.com token=secret123 bearer xyz999\n"
            "Alice's iPhone 16 Pro [usb]: 00008130-0011223344556677\n"
            "Work iPad [network]: 00008130-AABBCCDDEEFF0011\n"
            "Duplicate Device [usb]: 00008130-0011223344556677\n"
            "Bad Line [usb]: short\n"
        )
        parsed = ios_companion._parse_xtool_devices(sample)
        self.assertEqual(
            parsed,
            [
                {"udid": "00008130-0011223344556677", "transport": "usb"},
                {"udid": "00008130-AABBCCDDEEFF0011", "transport": "wifi"},
            ],
        )
        serialized = json.dumps(parsed)
        self.assertNotIn("Alice", serialized)
        self.assertNotIn("example.com", serialized)
        self.assertNotIn("secret123", serialized)
        self.assertNotIn("xyz999", serialized)

        redacted = ios_companion._redact_xtool_text("apple_id=owner@example.org bearer tok12345")
        self.assertNotIn("owner@example.org", redacted)
        self.assertNotIn("tok12345", redacted)
        self.assertIn("[redacted]", redacted)

    def test_default_discover_falls_back_to_xtool_no_wait(self) -> None:
        calls: list[list[str]] = []

        def fake_which(name: str) -> str | None:
            return "/usr/local/bin/xtool" if name == "xtool" else None

        def fake_run(cmd: list[str], **kwargs):
            calls.append(list(cmd))
            self.assertFalse(kwargs.get("shell", False))
            self.assertEqual(kwargs.get("stdin"), subprocess.DEVNULL)
            return SimpleNamespace(
                returncode=0,
                stdout="Owner Phone [usb]: 00008130-1122334455667788\nLab iPad [network]: 00008130-8877665544332211\n",
                stderr="",
            )

        with mock.patch.object(ios_companion.shutil, "which", side_effect=fake_which), mock.patch.object(
            ios_companion.subprocess, "run", side_effect=fake_run
        ):
            found = ios_companion.default_discover_ios_devices(timeout_s=3.0)

        self.assertEqual(calls, [["/usr/local/bin/xtool", "devices", "--no-wait"]])
        self.assertEqual(
            found,
            [
                {"udid": "00008130-1122334455667788", "transport": "usb"},
                {"udid": "00008130-8877665544332211", "transport": "wifi"},
            ],
        )


class TestIosXtoolPackageAndCalVerStamping(unittest.TestCase):
    def test_repo_ios_xtool_gate_passes(self) -> None:
        errs = check_ios_xtool.audit_ios_xtool_package(REPO_ROOT)
        self.assertEqual(errs, [], errs)

    def test_stamp_ios_info_plist_calver_and_guards(self) -> None:
        src_plist = REPO_ROOT / "ios-app" / "Support" / "Info.xtool.plist"
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "Info.xtool.plist"
            shutil.copy2(src_plist, dst)
            res = cc_version.stamp_ios_info_plist(dst, version="4.20261230.7")
            self.assertEqual(res["version"], "4.20261230.7")
            self.assertEqual(res["cf_bundle_version"], "400363007")
            loaded = plistlib.loads(dst.read_bytes())
            self.assertEqual(loaded["CFBundleShortVersionString"], "4.20261230.7")
            self.assertEqual(loaded["CFBundleVersion"], "400363007")
            self.assertEqual(loaded["DTPlatformName"], "iphoneos")
            self.assertNotIn("CFBundleExecutable", loaded)

            # Reject Xcode macros
            bad_macro = Path(td) / "bad_macro.plist"
            loaded["NSCameraUsageDescription"] = "$(PRODUCT_NAME)"
            bad_macro.write_bytes(plistlib.dumps(loaded))
            with self.assertRaises(ValueError):
                cc_version.stamp_ios_info_plist(bad_macro, version="4.20261230.7")

            # Reject CFBundleExecutable
            bad_exec = Path(td) / "bad_exec.plist"
            loaded["NSCameraUsageDescription"] = "Scan QR"
            loaded["CFBundleExecutable"] = "ChaosControlApp"
            bad_exec.write_bytes(plistlib.dumps(loaded))
            with self.assertRaises(ValueError):
                cc_version.stamp_ios_info_plist(bad_exec, version="4.20261230.7")


class TestCrossPlatformInstallAndSignAndReadmeParity(unittest.TestCase):
    def test_prereq_guidance_linux_macos_windows(self) -> None:
        no_tools = lambda _name: None

        linux_p = install_and_sign.detect_prerequisites(
            "linux", is_wsl=False, keystore_path=Path("/nonexistent/ks.p12"), which_fn=no_tools, env={}
        )
        self.assertTrue(any("JDK 21" in g for g in linux_p["guidance"]["apk"]))
        self.assertTrue(any("PKCS#12" in g for g in linux_p["guidance"]["apk"]))
        self.assertTrue(any("xtool" in g for g in linux_p["guidance"]["ipa"]))
        self.assertTrue(any("usbmuxd" in g for g in linux_p["guidance"]["ipa"]))

        mac_p = install_and_sign.detect_prerequisites(
            "macos", is_wsl=False, keystore_path=Path("/nonexistent/ks.p12"), which_fn=no_tools, env={}
        )
        self.assertTrue(any("brew install" in g for g in mac_p["guidance"]["ipa"]))
        self.assertTrue(any("xcode-select" in g for g in mac_p["guidance"]["ipa"]))

        win_p = install_and_sign.detect_prerequisites(
            "windows", is_wsl=False, keystore_path=Path("/nonexistent/ks.p12"), which_fn=no_tools, env={}
        )
        self.assertTrue(any("winget" in g for g in win_p["guidance"]["apk"]))
        self.assertTrue(any("usbipd-win" in g for g in win_p["guidance"]["ipa"]))

    def test_all_five_modes_non_interactive_dry_run_and_menu(self) -> None:
        for mode in ("companion", "apk", "ipa", "companion-apk", "all"):
            plan = install_and_sign.build_execution_plan(
                mode,
                target_platform="linux",
                is_wsl=False,
                repo_root=REPO_ROOT,
            )
            comps = [s["component"] for s in plan]
            if mode == "companion":
                self.assertEqual(comps, ["companion"])
            elif mode == "apk":
                self.assertEqual(comps, ["apk"])
            elif mode == "ipa":
                self.assertEqual(comps, ["ipa"])
            elif mode == "companion-apk":
                self.assertEqual(comps, ["companion", "apk"])
            else:
                self.assertEqual(comps, ["companion", "apk", "ipa"])

        # Interactive menu choice mapping 1..5
        for choice, expected in (("1", "companion"), ("2", "apk"), ("3", "ipa"), ("4", "companion-apk"), ("5", "all")):
            self.assertEqual(install_and_sign._prompt_menu_choice(input_fn=lambda _p, c=choice: c), expected)

    def test_sha256_manifest_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "chaos-control-v4.20261230.0-ios-unsigned.ipa"
            payload = b"PK\x03\x04fake-ipa-bytes"
            ipa.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            ok, got = install_and_sign.verify_file_sha256_against_manifest(
                ipa, f"{digest}  {ipa.name}\n"
            )
            self.assertTrue(ok)
            self.assertEqual(got, digest)

            bad_ok, bad_msg = install_and_sign.verify_file_sha256_against_manifest(
                ipa, f"{'0' * 64}  {ipa.name}\n"
            )
            self.assertFalse(bad_ok)
            self.assertIn("SHA-256 mismatch", bad_msg)

            dup_ok, dup_msg = install_and_sign.verify_file_sha256_against_manifest(
                ipa, f"{digest}  {ipa.name}\n{digest}  sub\\{ipa.name}\n"
            )
            self.assertFalse(dup_ok)
            self.assertIn("Duplicate", dup_msg)

    def test_r1_security_hardening_guards(self) -> None:
        # Reject malicious repo slugs and non-allowlisted download hosts
        for bad_repo in ("../etc", "owner/repo/extra", "owner/repo?x=1", "owner/.."):
            with self.assertRaises(ValueError):
                install_and_sign._validate_github_repo(bad_repo)
        with self.assertRaises(ValueError):
            install_and_sign._validate_https_allowed_url("http://github.com/a/b")
        with self.assertRaises(ValueError):
            install_and_sign._validate_https_allowed_url("https://evil.example.com/a.ipa")
        with self.assertRaises(ValueError):
            install_and_sign._validate_https_allowed_url("https://github.com:8443/a.ipa")

        # Pinned tag uses /releases/tag/<tag>
        pinned_plan = install_and_sign.build_execution_plan(
            "ipa", target_platform="linux", is_wsl=False, repo_root=REPO_ROOT, release_tag="v4.20261230.4"
        )
        self.assertTrue(pinned_plan[0]["release_source"].endswith("/releases/tag/v4.20261230.4"))

        # release-daily.yml publish-release sets GH_REPO for non-checkout job
        rel_wf = (REPO_ROOT / ".github" / "workflows" / "release-daily.yml").read_text(encoding="utf-8")
        self.assertIn("GH_REPO: ${{ github.repository }}", rel_wf)

        # WSL2 checks BOTH usbmuxd/zip/unzip AND usbipd-win guidance
        wsl_p = install_and_sign.detect_prerequisites(
            "linux", is_wsl=True, keystore_path=Path("/nonexistent/ks.p12"), which_fn=lambda _n: None, env={}
        )
        self.assertTrue(any("usbmuxd" in g for g in wsl_p["guidance"]["ipa"]))
        self.assertTrue(any("usbipd-win" in g for g in wsl_p["guidance"]["ipa"]))

        # Live non-interactive APK mode refuses missing required args instead of using placeholders
        rc_apk = install_and_sign.main(["--non-interactive", "--mode", "apk"])
        self.assertEqual(rc_apk, 2)

        # Live IPA execution without xtool returns structured rc=127 instead of FileNotFoundError
        rc_ipa = install_and_sign.main(
            ["--non-interactive", "--mode", "ipa", "--platform", "windows", "--json"],
            which_fn=lambda _n: None,
        )
        self.assertEqual(rc_ipa, 1)

        # Double-v prefix rejected by cc_version.stamp_ios_info_plist
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "Info.xtool.plist"
            shutil.copy2(REPO_ROOT / "ios-app" / "Support" / "Info.xtool.plist", dst)
            with self.assertRaises(ValueError):
                cc_version.stamp_ios_info_plist(dst, version="vv4.20261230.7")

    def test_cli_e2e_dry_run_and_wrapper_parity(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "install_and_sign.py"),
                "--non-interactive",
                "--dry-run",
                "--mode",
                "all",
                "--platform",
                "windows",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["mode"], "all")
        self.assertEqual(data["platform"], "windows")
        self.assertEqual([s["component"] for s in data["plan"]], ["companion", "apk", "ipa"])

        # Shell wrapper E2E dry-run on Linux
        if shutil.which("bash"):
            sh_proc = subprocess.run(
                [
                    "bash",
                    str(REPO_ROOT / "scripts" / "install_companion_and_mobile.sh"),
                    "--non-interactive",
                    "--dry-run",
                    "--mode",
                    "ipa",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(sh_proc.returncode, 0, sh_proc.stderr)
            sh_data = json.loads(sh_proc.stdout)
            self.assertEqual(sh_data["mode"], "ipa")

    def test_readme_quickstart_single_line_and_agentic_prompt_parity(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Chaos Control", readme)
        self.assertIn("python3 scripts/install_and_sign.py", readme)
        self.assertIn("py -3 scripts/install_and_sign.py", readme)
        self.assertIn("scripts/install_companion_and_mobile.sh", readme)
        self.assertIn("install_companion_and_mobile.ps1", readme)
        self.assertIn("Single-line baby-steps agentic prompt", readme)
        self.assertIn("Xcode.xip", readme)
        self.assertTrue((REPO_ROOT / "scripts" / "install_and_sign.py").is_file())
        self.assertTrue((REPO_ROOT / "scripts" / "install_companion_and_mobile.sh").is_file())
        self.assertTrue((REPO_ROOT / "scripts" / "install_companion_and_mobile.ps1").is_file())


if __name__ == "__main__":
    unittest.main()
