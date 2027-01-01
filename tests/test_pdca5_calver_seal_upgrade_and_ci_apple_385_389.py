#!/usr/bin/env python3
"""Real E2E suite for #385 (CalVer Sealed APK, CycloneDX SBOM & Daemon Upgrade Rollback) & #389 (Apple CI Isolation).

Runs end-to-end workspaces strictly outside /tmp/ (respecting bwrap --tmpfs /tmp):
  1. Single blessed sealing path (fail-closed raw build-apk.sh) -> init-and-seal ->
     apksigner verify --min-sdk-version 24 -> DEX class descriptor & zero-placeholder inspect ->
     CalVer badging & deterministic DEX reproducibility (0 drift) + live bwrap --tmpfs /tmp proof.
  2. Desktop daemon pre/post-upgrade self-check against a real HTTP relay /devices server:
     pre-upgrade CalVer bump guard, failed heartbeat -> automatic atomic rollback (0 drift),
     and healthy active heartbeat -> clean upgrade via upgrade-desktop.sh.
  3. Reproducible SHA-256 checksums + CycloneDX 1.5 SBOM on CalVer release builds (0 drift).
  4. Caliber v2.1 Settings/About CalVer versionName (versionCode) JVM E2E (14/12.5/11sp).
  5. #389 Apple CI isolation (.github/workflows/ci.yml vs ci-apple.yml), release-daily.yml,
     and README.md Shields badge verification.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import version_resolver  # noqa: E402
from scripts import chaos_control as cc_cli  # noqa: E402
from scripts.release import build_v4_release_assets as release_builder  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


update_supervisor = _load_mod("pdca5_update_supervisor", "desktop-agent/update_supervisor.py")
offline_sealer = _load_mod("pdca5_offline_drive_sealer", "agent-client/offline_drive_sealer.py")


def _outside_tmp_root() -> Path:
    """Return a writable directory strictly outside /tmp/ (respecting bwrap --tmpfs /tmp)."""
    cand = Path.home() / ".cache" / "chaos-control-pdca5-e2e"
    cand.mkdir(parents=True, exist_ok=True)
    resolved = cand.resolve()
    assert not str(resolved).startswith("/tmp/"), f"Workspace must be outside /tmp/: {resolved}"
    return resolved


def _bwrap_live() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        proc = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--", "true"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def _write_minimal_desktop_bundle(
    dest_dir: Path,
    *,
    calver: str,
    sentinel_tag: str,
    commit_sha: str,
) -> None:
    """Create a real, self-contained verified desktop bundle directory outside /tmp/."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel in (
        "chaos-control",
        "upgrade-desktop.sh",
        "scripts/chaos_control.py",
        "core/version.py",
        "core/version_resolver.py",
        "core/safe_fs.py",
        "core/device_registry.py",
        "security/chaos_crypto.py",
        "security/jws_bundle.py",
        "desktop-agent/chaos_desktop_daemon.py",
        "desktop-agent/install_service.py",
        "desktop-agent/desktop_stream_backend.py",
        "desktop-agent/desktop_companion_ui.py",
        "desktop-agent/update_supervisor.py",
    ):
        src = REPO_ROOT / rel
        dst = dest_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    (dest_dir / "core" / "sentinel_release.txt").write_text(f"{sentinel_tag}\n", encoding="utf-8")
    code = version_resolver.version_to_android_code(calver)
    meta = {
        "schema_version": 1,
        "version": calver,
        "release_tag": f"v{calver}",
        "commit_sha": commit_sha,
        "android_version_code": code,
        "derived_from": "git_first_parent_utc",
    }
    (dest_dir / "RELEASE_META.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines: list[str] = []
    for cur_root, dirnames, filenames in os.walk(dest_dir):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if fn == "SHA256SUMS.txt" or fn.endswith((".pyc", ".pyo")):
                continue
            fp = Path(cur_root) / fn
            rel_posix = fp.relative_to(dest_dir).as_posix()
            lines.append(f"{_sha256_bytes(fp.read_bytes())}  {rel_posix}")
    lines.sort(key=lambda ln: ln.split("  ", 1)[1])
    (dest_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestPdca5CalverSealUpgradeAndCiAppleE2E(unittest.TestCase):
    def test_01_fail_closed_raw_build_apk_and_e2e_seal_apksigner_dex_calver_outside_tmp(self) -> None:
        base = _outside_tmp_root()
        with tempfile.TemporaryDirectory(prefix="seal-e2e-", dir=base) as ws_str:
            ws = Path(ws_str).resolve()
            self.assertFalse(str(ws).startswith("/tmp/"))

            # 1. Fail-closed test: direct raw build-apk.sh without --verify-only on unsealed android-app MUST fail.
            scratch_repo = ws / "raw-check"
            scratch_android = scratch_repo / "android-app"
            shutil.copytree(REPO_ROOT / "android-app", scratch_android)
            (scratch_repo / "core").mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "core" / "version.py", scratch_repo / "core" / "version.py")
            shutil.copy2(REPO_ROOT / "core" / "version_resolver.py", scratch_repo / "core" / "version_resolver.py")
            shutil.copy2(REPO_ROOT / "core" / "safe_fs.py", scratch_repo / "core" / "safe_fs.py")

            toolchain = cc_cli._discover_android_toolchain()
            if toolchain is None:
                # Even without full SDK, build-apk.sh fail-closed guard on unblessed raw invocation can be
                # verified with minimal stubbed tool paths so CI without SDK still verifies fail-closed refusal.
                bt_stub = ws / "bt-stub"
                bt_stub.mkdir()
                for tool in ("aidl", "aapt2", "d8", "zipalign", "apksigner"):
                    tp = bt_stub / tool
                    tp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    tp.chmod(0o755)
                plat_stub = ws / "android.jar"
                plat_stub.write_bytes(b"stub")
                shiz_stub = ws / "shizuku-stub"
                shiz_stub.mkdir()
                lines = []
                for jname in ("shizuku-aidl.jar", "shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar"):
                    data = f"stub:{jname}".encode("utf-8")
                    (shiz_stub / jname).write_bytes(data)
                    lines.append(f"{_sha256_bytes(data)}  {jname}")
                (scratch_android / "shizuku-13.1.5.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
                raw_env = dict(os.environ)
                raw_env["ANDROID_BUILD_TOOLS_DIR"] = str(bt_stub)
                raw_env["ANDROID_PLATFORM_JAR"] = str(plat_stub)
                raw_env["SHIZUKU_LIBS_DIR"] = str(shiz_stub)
                raw_env.pop("CHAOS_SEALED_BY_INIT_AND_SEAL", None)
                p_raw = subprocess.run(
                    ["bash", str(scratch_android / "build-apk.sh")],
                    cwd=str(scratch_android),
                    env=raw_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_raw.returncode, 0)
                self.assertIn("init-and-seal", p_raw.stderr)
                # Even with spoofed env flag, unsealed SealedConfig.java MUST fail closed!
                spoof_env = dict(raw_env)
                spoof_env["CHAOS_SEALED_BY_INIT_AND_SEAL"] = "1"
                p_spoof = subprocess.run(
                    ["bash", str(scratch_android / "build-apk.sh")],
                    cwd=str(scratch_android),
                    env=spoof_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_spoof.returncode, 0)
                self.assertIn("SEALED_MODE = true", p_spoof.stderr)
                self.skipTest("Android API 35 SDK / Shizuku JARs not available on this runner for full APK E2E")

            # Full real Android API 35 SDK + Shizuku JARs available: run complete E2E outside /tmp/!
            shizuku_outside_tmp = ws / "shizuku-libs"
            shutil.copytree(Path(toolchain["SHIZUKU_LIBS_DIR"]), shizuku_outside_tmp)
            tmp_outside = ws / "tmp-scratch"
            tmp_outside.mkdir(mode=0o700)

            raw_env = dict(os.environ)
            raw_env.update(toolchain)
            raw_env["SHIZUKU_LIBS_DIR"] = str(shizuku_outside_tmp)
            raw_env["TMPDIR"] = str(tmp_outside)
            raw_env.pop("CHAOS_SEALED_BY_INIT_AND_SEAL", None)
            p_raw = subprocess.run(
                ["bash", str(scratch_android / "build-apk.sh")],
                cwd=str(scratch_android),
                env=raw_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_raw.returncode, 0, "Raw unblessed build-apk.sh must fail closed")
            self.assertIn("init-and-seal", p_raw.stderr)

            spoof_env = dict(raw_env)
            spoof_env["CHAOS_SEALED_BY_INIT_AND_SEAL"] = "1"
            p_spoof = subprocess.run(
                ["bash", str(scratch_android / "build-apk.sh")],
                cwd=str(scratch_android),
                env=spoof_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_spoof.returncode, 0, "Spoofed env on unsealed tree must fail closed")
            self.assertIn("SEALED_MODE = true", p_spoof.stderr)

            # 2. Run blessed scripts/chaos_control.py init-and-seal twice deterministically outside /tmp/
            secrets_dir = ws / "secrets"
            out_dir_1 = ws / "out-1"
            out_dir_2 = ws / "out-2"
            apk_1 = out_dir_1 / "chaos-control-sealed.apk"
            apk_2 = out_dir_2 / "chaos-control-sealed.apk"

            derived = version_resolver.derive_from_git(REPO_ROOT)
            expected_calver = str(derived["version"])
            expected_code = int(derived["android_version_code"])

            seal_env = dict(os.environ)
            seal_env.update(toolchain)
            seal_env["SHIZUKU_LIBS_DIR"] = str(shizuku_outside_tmp)
            seal_env["TMPDIR"] = str(tmp_outside)
            seal_env["XDG_CONFIG_HOME"] = str(ws / "xdg-empty")
            seal_env["SOURCE_DATE_EPOCH"] = "1767130000"
            seal_env["CHAOS_RELAY_SECRET"] = "a1b2c3d4" * 8
            seal_env["CHAOS_KS_PASS"] = "pdca5-ephemeral-test-passphrase"

            for target_apk in (apk_1, apk_2):
                cmd = [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "chaos_control.py"),
                    "init-and-seal",
                    "--owner-email",
                    "owner@example.com",
                    "--relay-url",
                    "https://relay.example.com",
                    "--relay-secret-env",
                    "CHAOS_RELAY_SECRET",
                    "--relay-spki-pin",
                    "1" * 64,
                    "--relay-next-spki-pin",
                    "2" * 64,
                    "--secrets-dir",
                    str(secrets_dir),
                    "--setup-card-path",
                    str(ws / "agent-setup-card.md"),
                    "--output",
                    str(target_apk),
                ]
                proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=seal_env, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"init-and-seal failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
                self.assertTrue(target_apk.is_file(), f"Missing sealed APK: {target_apk}")
                self.assertFalse(Path(str(target_apk) + ".idsig").exists(), "Stray .idsig file must not exist")

            # 3. Verify sealed APK via CLI `verify-apk` (apksigner --min-sdk-version 24 + DEX descriptors + CalVer)
            verify_cmd = [
                sys.executable,
                str(REPO_ROOT / "scripts" / "chaos_control.py"),
                "verify-apk",
                "--apk",
                str(apk_1),
                "--expected-version",
                expected_calver,
                "--expected-version-code",
                str(expected_code),
                "--json",
            ]
            v_proc = subprocess.run(verify_cmd, cwd=str(REPO_ROOT), env=seal_env, capture_output=True, text=True, check=False)
            self.assertEqual(v_proc.returncode, 0, f"verify-apk failed:\n{v_proc.stdout}\n{v_proc.stderr}")
            receipt = json.loads(v_proc.stdout)
            self.assertTrue(receipt["ok"])
            self.assertEqual(receipt["apksigner_min_sdk"], 24)
            self.assertEqual(receipt["signature_schemes"], ["v2", "v3"])
            self.assertEqual(receipt["version_name"], expected_calver)
            self.assertEqual(receipt["version_code"], expected_code)
            self.assertEqual(receipt["placeholder_leaks"], [])
            self.assertIn("Lorg/automatest/chaoscontrol/AboutVersionFormatter;", receipt["verified_descriptors"])
            self.assertIn("Lorg/automatest/chaoscontrol/SealedConfig;", receipt["verified_descriptors"])

            # 4. Zero-drift deterministic DEX verification across run 1 & run 2
            with zipfile.ZipFile(apk_1, "r") as z1, zipfile.ZipFile(apk_2, "r") as z2:
                dex_names_1 = sorted(n for n in z1.namelist() if re.fullmatch(r"classes\d*\.dex", n))
                dex_names_2 = sorted(n for n in z2.namelist() if re.fullmatch(r"classes\d*\.dex", n))
                self.assertEqual(dex_names_1, dex_names_2)
                self.assertGreater(len(dex_names_1), 0)
                for dn in dex_names_1:
                    self.assertEqual(z1.getinfo(dn).compress_type, zipfile.ZIP_STORED)
                    self.assertEqual(
                        _sha256_bytes(z1.read(dn)),
                        _sha256_bytes(z2.read(dn)),
                        f"Deterministic DEX drift detected in {dn}",
                    )

            # 5. Offline checksum manifest verification (passes with allow_apk=True, refuses with allow_apk=False)
            sum_ok = offline_sealer.verify_sealed_bundle_checksums(out_dir_1, allow_apk=True)
            self.assertTrue(sum_ok["ok"])
            self.assertEqual(sum_ok["digests"][apk_1.name], receipt["apk_sha256"])
            with self.assertRaises(ValueError):
                offline_sealer.verify_sealed_bundle_checksums(out_dir_1, allow_apk=False)

            # 6. Negative fail-closed checks: 1-byte tampered APK & symlinked APK rejected by verify_sealed_apk
            tampered_apk = ws / "tampered.apk"
            raw_apk = bytearray(apk_1.read_bytes())
            raw_apk[len(raw_apk) // 2] ^= 0x01
            tampered_apk.write_bytes(bytes(raw_apk))
            with self.assertRaises(RuntimeError):
                cc_cli.verify_sealed_apk(tampered_apk)
            sym_apk = ws / "symlink.apk"
            sym_apk.symlink_to(apk_1)
            with self.assertRaises(ValueError):
                cc_cli.verify_sealed_apk(sym_apk)

            # 7. Real bwrap --tmpfs /tmp verification outside /tmp/
            if _bwrap_live():
                bwrap_cmd = [
                    "bwrap",
                    "--unshare-user",
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                    "--bind",
                    str(ws),
                    str(ws),
                    "--",
                    *verify_cmd,
                ]
                bp = subprocess.run(bwrap_cmd, cwd=str(REPO_ROOT), env=seal_env, capture_output=True, text=True, check=False)
                self.assertEqual(bp.returncode, 0, f"bwrap --tmpfs /tmp verify-apk failed:\n{bp.stdout}\n{bp.stderr}")
                b_receipt = json.loads(bp.stdout)
                self.assertEqual(b_receipt["apk_sha256"], receipt["apk_sha256"])

    def test_02_desktop_daemon_pre_post_upgrade_self_check_live_relay_and_rollback_outside_tmp(self) -> None:
        base = _outside_tmp_root()
        relay_secret = secrets.token_hex(16)
        relay_state: dict[str, Any] = {
            "online": False,
            "age_ms": 1_000,
            "version": "4.20261229.0",
            "omit_version": False,
            "omit_last_seen": False,
            "redirect": False,
        }
        state_lock = threading.Lock()

        class _RelayHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path != "/devices":
                    self.send_response(404)
                    self.end_headers()
                    return
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {relay_secret}":
                    self.send_response(401)
                    self.end_headers()
                    return
                now_ms = int(time.time() * 1000)
                with state_lock:
                    if relay_state.get("redirect"):
                        self.send_response(302)
                        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                        self.end_headers()
                        return
                    online = bool(relay_state["online"])
                    age_ms = int(relay_state["age_ms"])
                    ver = str(relay_state["version"])
                    omit_ver = bool(relay_state.get("omit_version"))
                    omit_ls = bool(relay_state.get("omit_last_seen"))
                dev_entry: dict[str, Any] = {
                    "slot": "desktop",
                    "nickname": "workstation-1",
                    "online": online,
                }
                if not omit_ls:
                    dev_entry["last_seen_ms"] = now_ms - age_ms
                if not omit_ver:
                    dev_entry["version"] = ver
                body = json.dumps({
                    "ok": True,
                    "server_time_ms": now_ms,
                    "devices": [dev_entry],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _RelayHandler)
        port = server.server_address[1]
        relay_url = f"http://127.0.0.1:{port}"
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        try:
            with tempfile.TemporaryDirectory(prefix="daemon-upg-e2e-", dir=base) as ws_str:
                ws = Path(ws_str).resolve()
                self.assertFalse(str(ws).startswith("/tmp/"))

                active_dir = ws / "active-install"
                bin_dir = ws / "bin"
                staged_downgrade = ws / "staged-downgrade"
                staged_same = ws / "staged-same"
                staged_next = ws / "staged-next"

                _write_minimal_desktop_bundle(
                    active_dir, calver="4.20261229.0", sentinel_tag="OLD_V0", commit_sha="a" * 40
                )
                # Seed local non-payload venv/, .secrets/, and local state inside active_dir (must survive swap & rollback!)
                (active_dir / "venv" / "bin").mkdir(parents=True)
                (active_dir / "venv" / "bin" / "sentinel-venv").write_text("KEEP_VENV\n", encoding="utf-8")
                (active_dir / ".secrets").mkdir(mode=0o700)
                (active_dir / ".secrets" / "owner.sentinel").write_text("KEEP_SECRET\n", encoding="utf-8")
                (active_dir / "local_state.json").write_text('{"keep":true}\n', encoding="utf-8")

                _write_minimal_desktop_bundle(
                    staged_downgrade, calver="4.20261228.5", sentinel_tag="DOWNGRADE", commit_sha="b" * 40
                )
                _write_minimal_desktop_bundle(
                    staged_same, calver="4.20261229.0", sentinel_tag="SAME_V0", commit_sha="a" * 40
                )
                _write_minimal_desktop_bundle(
                    staged_next, calver="4.20261230.5", sentinel_tag="NEW_V5", commit_sha="c" * 40
                )

                # Negative: unverified extra file in staged bundle MUST fail closed before swap
                staged_extra = ws / "staged-extra"
                shutil.copytree(staged_next, staged_extra)
                (staged_extra / "core" / "injected_unverified.py").write_text("x = 1\n", encoding="utf-8")
                res_extra = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_extra,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertFalse(res_extra["ok"])
                self.assertEqual(res_extra["error_code"], "PRE_UPGRADE_CHECK_FAILED")

                # Negative: HTTP 302 redirect, missing version, missing last_seen_ms must all fail closed
                with state_lock:
                    relay_state.update({"redirect": True})
                self.assertEqual(
                    update_supervisor.probe_relay_heartbeat_health(
                        relay_url, relay_secret=relay_secret, expected_nickname="workstation-1", expected_version="4.20261230.5"
                    )["error_code"],
                    "RELAY_REDIRECT_FORBIDDEN",
                )
                with state_lock:
                    relay_state.update({"redirect": False, "online": True, "omit_version": True, "omit_last_seen": False})
                self.assertEqual(
                    update_supervisor.probe_relay_heartbeat_health(
                        relay_url, relay_secret=relay_secret, expected_nickname="workstation-1", expected_version="4.20261230.5"
                    )["error_code"],
                    "DAEMON_VERSION_MISSING",
                )
                with state_lock:
                    relay_state.update({"omit_version": False, "omit_last_seen": True})
                self.assertEqual(
                    update_supervisor.probe_relay_heartbeat_health(
                        relay_url, relay_secret=relay_secret, expected_nickname="workstation-1", expected_version="4.20261230.5"
                    )["error_code"],
                    "DESKTOP_HEARTBEAT_TIMESTAMP_MISSING",
                )
                with state_lock:
                    relay_state.update({"omit_last_seen": False, "version": "4.20261229.0", "age_ms": 1_000})
                self.assertEqual(
                    update_supervisor.probe_relay_heartbeat_health(
                        relay_url, relay_secret=relay_secret, expected_nickname="workstation-1", expected_version="4.20261230.5"
                    )["error_code"],
                    "DAEMON_VERSION_MISMATCH",
                )
                self.assertEqual(
                    update_supervisor.probe_relay_heartbeat_health(
                        relay_url,
                        relay_secret=relay_secret,
                        expected_nickname="workstation-1",
                        expected_version="4.20261229.0",
                        min_heartbeat_ms=int(time.time() * 1000) + 60_000,
                    )["error_code"],
                    "DESKTOP_HEARTBEAT_PRE_SWAP_STALE",
                )

                # A. Pre-upgrade rejects downgrade & equal CalVer without touching active_dir
                res_down = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_downgrade,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertFalse(res_down["ok"])
                self.assertEqual(res_down["error_code"], "CALVER_DOWNGRADE_REJECTED")
                self.assertFalse(res_down["rolled_back"])
                self.assertEqual((active_dir / "core" / "sentinel_release.txt").read_text(encoding="utf-8").strip(), "OLD_V0")

                res_same = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_same,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertFalse(res_same["ok"])
                self.assertEqual(res_same["error_code"], "CALVER_BUMP_REQUIRED")
                self.assertEqual((active_dir / "core" / "sentinel_release.txt").read_text(encoding="utf-8").strip(), "OLD_V0")

                # B. Post-upgrade failure (offline desktop heartbeat) -> automatic atomic rollback with 0 drift!
                with state_lock:
                    relay_state.update({"online": False, "age_ms": 1_000, "version": "4.20261230.5"})
                res_rb_offline = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_next,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertFalse(res_rb_offline["ok"])
                self.assertEqual(res_rb_offline["error_code"], "DESKTOP_HEARTBEAT_OFFLINE")
                self.assertTrue(res_rb_offline["rolled_back"])
                self.assertEqual(res_rb_offline["restored_version"], "4.20261229.0")
                self.assertEqual((active_dir / "core" / "sentinel_release.txt").read_text(encoding="utf-8").strip(), "OLD_V0")
                self.assertEqual(
                    json.loads((active_dir / "RELEASE_META.json").read_text(encoding="utf-8"))["version"],
                    "4.20261229.0",
                )

                # C. Post-upgrade failure (stale heartbeat > 45s) -> automatic rollback!
                with state_lock:
                    relay_state.update({"online": True, "age_ms": 90_000, "version": "4.20261230.5"})
                res_rb_stale = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_next,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertFalse(res_rb_stale["ok"])
                self.assertEqual(res_rb_stale["error_code"], "DESKTOP_HEARTBEAT_STALE")
                self.assertTrue(res_rb_stale["rolled_back"])
                self.assertEqual(res_rb_stale["restored_version"], "4.20261229.0")
                self.assertEqual((active_dir / "core" / "sentinel_release.txt").read_text(encoding="utf-8").strip(), "OLD_V0")
                # Preserved local venv, .secrets, and state MUST survive automatic rollback intact!
                self.assertEqual((active_dir / "venv" / "bin" / "sentinel-venv").read_text(encoding="utf-8").strip(), "KEEP_VENV")
                self.assertEqual((active_dir / ".secrets" / "owner.sentinel").read_text(encoding="utf-8").strip(), "KEEP_SECRET")
                self.assertEqual((active_dir / "local_state.json").read_text(encoding="utf-8").strip(), '{"keep":true}')

                # C2. Restart callback transitions relay ONLY after swap; fresh post-swap heartbeat passes & preserves venv/.secrets!
                with state_lock:
                    relay_state.update({"online": True, "age_ms": 500, "version": "4.20261229.0"})
                restarted_versions: list[str] = []

                def _on_restart(_active: Path, new_ver: str) -> dict[str, Any]:
                    restarted_versions.append(new_ver)
                    with state_lock:
                        relay_state.update({"online": True, "age_ms": 0, "version": new_ver})
                    return {"ok": True}

                res_restart_ok = update_supervisor.run_daemon_upgrade_with_self_check(
                    active_dir=active_dir,
                    staged_bundle_dir=staged_next,
                    restart_callback=_on_restart,
                    relay_url=relay_url,
                    relay_secret=relay_secret,
                    expected_nickname="workstation-1",
                    require_calver_bump=True,
                )
                self.assertTrue(res_restart_ok["ok"], res_restart_ok)
                self.assertEqual(restarted_versions, ["4.20261230.5"])
                self.assertEqual((active_dir / "venv" / "bin" / "sentinel-venv").read_text(encoding="utf-8").strip(), "KEEP_VENV")
                self.assertEqual((active_dir / ".secrets" / "owner.sentinel").read_text(encoding="utf-8").strip(), "KEEP_SECRET")
                self.assertEqual((active_dir / "local_state.json").read_text(encoding="utf-8").strip(), '{"keep":true}')

                # D. Post-upgrade healthy active relay heartbeat -> upgrade commits via upgrade-desktop.sh (v4.20261230.5 -> v4.20261230.6)!
                staged_v6 = ws / "staged-v6"
                _write_minimal_desktop_bundle(
                    staged_v6, calver="4.20261230.6", sentinel_tag="NEW_V6", commit_sha="d" * 40
                )
                with state_lock:
                    relay_state.update({"online": True, "age_ms": 2_000, "version": "4.20261230.6"})
                fake_home = ws / "fake-home"
                fake_home.mkdir(exist_ok=True)
                upg_env = dict(os.environ)
                upg_env["HOME"] = str(fake_home)
                upg_env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
                upg_env["CHAOS_SKIP_SYSTEMCTL"] = "1"
                upg_env["CHAOS_TEST_FORBID_LIVE_SYSTEMD"] = "1"
                upg_env["CHAOS_RELAY_SECRET"] = relay_secret
                upg_env["CHAOS_SKIP_VENV"] = "1"
                upg_env["TMPDIR"] = str(ws)
                upg_cmd = [
                    "bash",
                    str(staged_v6 / "upgrade-desktop.sh"),
                    "--source-dir",
                    str(staged_v6),
                    "--dest",
                    str(active_dir),
                    "--bin-dir",
                    str(bin_dir),
                    "--self-check-relay-url",
                    relay_url,
                    "--expected-nickname",
                    "workstation-1",
                    "--require-calver-bump",
                ]
                if _bwrap_live():
                    upg_cmd = [
                        "bwrap",
                        "--unshare-user",
                        "--ro-bind",
                        "/",
                        "/",
                        "--dev",
                        "/dev",
                        "--tmpfs",
                        "/tmp",
                        "--bind",
                        str(ws),
                        str(ws),
                        "--",
                        *upg_cmd,
                    ]
                p_upg = subprocess.run(upg_cmd, env=upg_env, capture_output=True, text=True, check=False)
                self.assertEqual(p_upg.returncode, 0, f"upgrade-desktop.sh self-check failed:\n{p_upg.stdout}\n{p_upg.stderr}")
                self.assertEqual((active_dir / "core" / "sentinel_release.txt").read_text(encoding="utf-8").strip(), "NEW_V6")
                self.assertEqual(
                    json.loads((active_dir / "RELEASE_META.json").read_text(encoding="utf-8"))["version"],
                    "4.20261230.6",
                )
                self.assertEqual((active_dir / "venv" / "bin" / "sentinel-venv").read_text(encoding="utf-8").strip(), "KEEP_VENV")
                self.assertEqual((active_dir / ".secrets" / "owner.sentinel").read_text(encoding="utf-8").strip(), "KEEP_SECRET")
                self.assertTrue((bin_dir / "chaos-control").is_symlink())
        finally:
            server.shutdown()
            server.server_close()
            srv_thread.join(timeout=2.0)

    def test_03_reproducible_cyclonedx_sbom_and_sha256sums_outside_tmp(self) -> None:
        base = _outside_tmp_root()
        derived = version_resolver.derive_from_git(REPO_ROOT)
        calver = str(derived["version"])
        with tempfile.TemporaryDirectory(prefix="sbom-e2e-", dir=base) as ws_str:
            ws = Path(ws_str).resolve()
            out_a = ws / "rel-a"
            out_b = ws / "rel-b"
            res_a = release_builder.build_release_assets(REPO_ROOT, out_a, version=calver, epoch=1767130000)
            res_b = release_builder.build_release_assets(REPO_ROOT, out_b, version=calver, epoch=1767130000)

            sbom_a = Path(res_a["sbom"]).read_bytes()
            sbom_b = Path(res_b["sbom"]).read_bytes()
            self.assertEqual(sbom_a, sbom_b, "CycloneDX SBOM is not byte-reproducible")

            sums_a = Path(res_a["sha256sums"]).read_bytes()
            sums_b = Path(res_b["sha256sums"]).read_bytes()
            self.assertEqual(sums_a, sums_b, "SHA256SUMS.txt is not byte-reproducible")

            doc = json.loads(sbom_a.decode("utf-8"))
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.5")
            self.assertTrue(doc["serialNumber"].startswith("urn:uuid:"))
            self.assertEqual(doc["metadata"]["timestamp"], "2025-12-30T21:26:40Z")
            self.assertEqual(doc["metadata"]["component"]["version"], calver)
            refs = {c["bom-ref"] for c in doc["components"]}
            for shiz in ("shizuku-aidl", "shizuku-api", "shizuku-provider", "shizuku-shared"):
                self.assertIn(f"pkg:maven/dev.rikka.shizuku/{shiz}@13.1.5", refs)
            for arc in res_a["archives"]:
                self.assertIn(f"artifact:{arc}", refs)
            # Cross-check SBOM artifact SHA-256 digests against actual tarballs on disk
            for comp in doc["components"]:
                ref = str(comp.get("bom-ref") or "")
                if ref.startswith("artifact:"):
                    fname = ref.split("artifact:", 1)[1]
                    self.assertEqual(
                        comp["hashes"][0]["content"],
                        _sha256_bytes((out_a / fname).read_bytes()),
                        f"SBOM digest mismatch for {fname}",
                    )
            self.assertEqual(json.loads((out_a / "RELEASE_META.json").read_text(encoding="utf-8"))["version"], calver)

            # Public release directory must contain zero .apk files and pass allow_apk=False checksum verification
            self.assertEqual(list(out_a.glob("*.apk")), [])
            verified = offline_sealer.verify_sealed_bundle_checksums(out_a, allow_apk=False)
            self.assertTrue(verified["ok"])
            self.assertIn(f"chaos-control-v{calver}.cdx.json", verified["digests"])

    def test_04_caliber_v21_settings_about_calver_display_jvm_e2e(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac)
        self.assertIsNotNone(java)

        about_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/AboutVersionFormatter.java"
        main_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
        self.assertTrue(about_java.is_file())
        main_src = main_java.read_text(encoding="utf-8")

        for marker in (
            'makeText("About & Build Version", 14f, true, true)',
            "AboutVersionFormatter.formatVersionBadge(",
            "12.5f,\n                true,\n                true);",
            "AboutVersionFormatter.formatSealingSummary(",
            "11f,\n                false,\n                false);",
            "pkgInfo.getLongVersionCode()",
            "aboutVersionView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO)",
        ):
            self.assertIn(marker, main_src, f"MainActivity missing Caliber About marker: {marker}")

        harness = r'''
import org.automatest.chaoscontrol.AboutVersionFormatter;

public final class AboutVersionHarness {
    private static void check(boolean c, String m) {
        if (!c) throw new AssertionError("FAIL: " + m);
    }
    public static void main(String[] args) {
        check(Float.compare(AboutVersionFormatter.TITLE_SP, 14f) == 0, "TITLE_SP must be 14f");
        check(Float.compare(AboutVersionFormatter.BODY_SP, 12.5f) == 0, "BODY_SP must be 12.5f");
        check(Float.compare(AboutVersionFormatter.META_SP, 11f) == 0, "META_SP must be 11f");
        check("4.20261230.5 (400363005)".equals(
                AboutVersionFormatter.formatVersionBadge("4.20261230.5", 400363005L)), "CalVer badge format");
        check("4.20261230.5 (400363005)".equals(
                AboutVersionFormatter.formatVersionBadge("v4.20261230.5", 400363005L)), "strips leading v");
        check("unknown (0)".equals(AboutVersionFormatter.formatVersionBadge(null, -1L)), "safe fallback");
        check(AboutVersionFormatter.isCalVer("4.20261230.0"), "valid CalVer");
        check(!AboutVersionFormatter.isCalVer("4.0.3"), "SemVer is not CalVer");
        check(!AboutVersionFormatter.isCalVer("4.20260230.0"), "invalid calendar date rejected");
        check(!AboutVersionFormatter.isCalVer("4.20261230.1000"), "index > 999 rejected");
        check(AboutVersionFormatter.formatSealingSummary(true, "phone").contains("Sealed Release"), "sealed summary");
        check(AboutVersionFormatter.formatSealingSummary(false, "phone").contains("Unsealed Template"), "unsealed summary");
        System.out.println("PDCA5_ABOUT_JVM_PASS");
    }
}
'''
        base = _outside_tmp_root()
        with tempfile.TemporaryDirectory(prefix="about-jvm-", dir=base) as td:
            td_p = Path(td)
            h_file = td_p / "AboutVersionHarness.java"
            h_file.write_text(harness, encoding="utf-8")
            cp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:all", "-Werror", "-d", str(td_p), str(about_java), str(h_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, f"javac failed:\n{cp.stderr}")
            rp = subprocess.run(
                [java, "-cp", str(td_p), "AboutVersionHarness"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rp.returncode, 0, f"java failed:\n{rp.stderr}")
            self.assertIn("PDCA5_ABOUT_JVM_PASS", rp.stdout)

    def test_05_issue_389_ci_apple_isolation_readme_badge_and_release_tag_gates(self) -> None:
        ci_yml = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ci_apple_yml = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        rel_yml = (REPO_ROOT / ".github/workflows/release-daily.yml").read_text(encoding="utf-8")
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

        # 1. Core ci.yml has zero macOS runners and zero Apple jobs, while preserving required checks
        self.assertNotIn("runs-on: macos-", ci_yml)
        for apple_job in ("hud-proof-macos:", "ios-simulator-contract:", "ios-xtool-ipa:"):
            self.assertNotIn(apple_job, ci_yml)
            self.assertIn(apple_job, ci_apple_yml)
        self.assertIn("CWE-798 Zero-PII, Py ${{ matrix.python-version }}, Relay, Zero-Trust & API 35 APK Tests", ci_yml)
        self.assertIn("hud-proof-wayland:", ci_yml)
        self.assertIn("hud-proof-win32:", ci_yml)
        self.assertIn("merge-readiness:", ci_yml)

        # 2. ci-apple.yml runs nightly (schedule + workflow_dispatch only), with 40-char SHA pins & persist-credentials: false
        self.assertNotIn("pull_request:", ci_apple_yml)
        self.assertNotIn("push:", ci_apple_yml)
        self.assertIn("schedule:", ci_apple_yml)
        self.assertIn("workflow_dispatch:", ci_apple_yml)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_apple_yml)
        self.assertNotIn("runs-on: macos-latest", ci_apple_yml)
        apple_uses = re.findall(r"^\s*uses:\s*([^\s#]+)", ci_apple_yml, flags=re.M)
        self.assertGreaterEqual(len(apple_uses), 5)
        for target in apple_uses:
            self.assertRegex(target, r"^[^@]+@[0-9a-f]{40}$", f"Unpinned action in ci-apple.yml: {target}")
        self.assertEqual(
            len(re.findall(r"uses:\s*actions/checkout@", ci_apple_yml)),
            len(re.findall(r"persist-credentials:\s*false", ci_apple_yml)),
        )

        # 3. release-daily.yml triggers on CalVer tags, rejects raw APKs, validates CycloneDX SBOM
        self.assertIn("tags:", rel_yml)
        self.assertIn("*.cdx.json", rel_yml)
        self.assertIn("RAW_APKS=(*.apk *.idsig)", rel_yml)
        self.assertIn("CycloneDX", rel_yml)

        # 4. README.md Shields badge matches Caliber v2.1 obsidian-first flat-square format on core ci.yml
        self.assertIn(
            "https://img.shields.io/github/actions/workflow/status/AutomatestHQ/chaos-control/ci.yml?branch=main&style=flat-square&labelColor=0F172A&label=ci",
            readme,
        )


if __name__ == "__main__":
    unittest.main()
