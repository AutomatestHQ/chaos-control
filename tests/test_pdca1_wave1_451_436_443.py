#!/usr/bin/env python3
"""Regression & E2E tests for PDCA-1 Wave 1 (#451, #436, #443)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(REPO_ROOT), str(REPO_ROOT / "desktop-agent"), str(REPO_ROOT / "relay-server")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from core.device_registry import DeviceRegistry, SlotOccupiedError  # noqa: E402
from core import ondevice_tinyasr_dictation_and_vad_guard as tinyasr  # noqa: E402
from core import version_resolver  # noqa: E402
from core import voice_persona_bundle_and_worker_guard as voice_guard  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
from scripts import chaos_control as cli_mod  # noqa: E402
from scripts import chaos_control_tunnel as tunnel_mod  # noqa: E402
from scripts import fleet_doctor  # noqa: E402
from scripts.release import build_v4_release_assets as release_builder  # noqa: E402
import chaos_control_relay as relay_mod  # noqa: E402
import chaos_desktop_daemon as daemon_mod  # noqa: E402
import install_service as install_svc  # noqa: E402
import shaft_mcp_bridge as mcp_bridge  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_ws_frame(opcode: int, payload: bytes, *, masked: bool = True) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", n))
    if not masked:
        return bytes(header) + payload
    mask_key = b"\x21\x43\x65\x87"
    masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask_key + masked_payload


async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    opcode = hdr[0] & 0x0F
    is_masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=5.0))[0]
    elif length == 127:
        length = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=5.0))[0]
    mask = await asyncio.wait_for(reader.readexactly(4), timeout=5.0) if is_masked else b""
    data = await asyncio.wait_for(reader.readexactly(length), timeout=5.0) if length else b""
    if is_masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


async def _ws_read_json(reader: asyncio.StreamReader) -> dict[str, Any]:
    while True:
        opcode, data = await _ws_read_frame(reader)
        if opcode == 0x1:
            return json.loads(data.decode("utf-8"))
        if opcode == 0x8:
            raise ConnectionError("WebSocket closed")


async def _ws_sync_ping(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, marker: bytes) -> None:
    writer.write(_make_ws_frame(0x9, marker, masked=True))
    await writer.drain()
    while True:
        opcode, data = await _ws_read_frame(reader)
        if opcode == 0xA and data == marker:
            return


async def _ws_connect(
    port: int,
    *,
    secret: str,
    slot: str,
    nickname: str,
    device_id: str = "",
    app_version: str | None = None,
    app_version_code: int | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET /ws?slot={slot}&nickname={nickname} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    assert b" 101 " in head.splitlines()[0], head

    chal = await _ws_read_json(reader)
    sig = hmac.new(secret.encode("utf-8"), str(chal["nonce"]).encode("utf-8"), hashlib.sha256).hexdigest()
    auth_msg: dict[str, Any] = {
        "type": "auth",
        "hmac": sig,
        "slot": slot,
        "platform": "android" if slot == "mobile" else "linux",
        "nickname": nickname,
        "protocol": 1,
        "sealed": False,
    }
    if device_id:
        auth_msg["device_id"] = device_id
    if app_version is not None:
        auth_msg["app_version"] = app_version
    if app_version_code is not None:
        auth_msg["app_version_code"] = app_version_code
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()
    authed = await _ws_read_json(reader)
    assert authed.get("type") == "authed", authed
    return reader, writer, authed


class TestIssue451ReleaseSystemdAndReuseKey(unittest.TestCase):
    def test_01_release_daily_yml_run_scripts_pass_bash_n(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "release-daily.yml"
        lines = wf_path.read_text(encoding="utf-8").splitlines()
        scripts: list[str] = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.lstrip().startswith("run: |"):
                run_indent = len(line) - len(line.lstrip())
                i += 1
                block_lines: list[str] = []
                block_indent: int | None = None
                while i < len(lines):
                    cur = lines[i]
                    if cur.strip() == "":
                        block_lines.append("")
                        i += 1
                        continue
                    cur_indent = len(cur) - len(cur.lstrip())
                    if cur_indent <= run_indent:
                        break
                    if block_indent is None:
                        block_indent = cur_indent
                    block_lines.append(cur[block_indent:] if len(cur) >= block_indent else cur.lstrip())
                    i += 1
                scripts.append("\n".join(block_lines) + "\n")
                continue
            i += 1
        self.assertGreaterEqual(len(scripts), 4)
        for idx, script in enumerate(scripts):
            proc = subprocess.run(
                ["bash", "-n"],
                input=script,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"release-daily.yml run block {idx} failed bash -n:\n{proc.stderr}")

    def test_02_build_v4_release_assets_defaults_to_calver_and_zero_apks(self) -> None:
        expected_meta = version_resolver.derive_from_git(REPO_ROOT)
        expected_ver = expected_meta["version"]
        with tempfile.TemporaryDirectory(prefix="cc_451_calver_") as td:
            out_dir = Path(td) / "out"
            res = release_builder.build_release_assets(REPO_ROOT, out_dir)
            self.assertEqual(res["version"], expected_ver)
            meta = json.loads((out_dir / "RELEASE_META.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["version"], expected_ver)
            for arc in res["archives"]:
                self.assertIn(f"-v{expected_ver}.tar.gz", arc)
            self.assertEqual(Path(res["sbom"]).name, f"chaos-control-v{expected_ver}.cdx.json")
            self.assertFalse(any(p.suffix.lower() in (".apk", ".idsig") for p in out_dir.iterdir()))

    def test_03_relay_systemd_service_explicitly_enabled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc_451_systemd_") as td:
            fake_home = Path(td)
            unit_dir = fake_home / ".config" / "systemd" / "user"
            secrets_dir = fake_home / ".chaos-control" / "secrets"
            unit_dir.mkdir(parents=True)
            secrets_dir.mkdir(parents=True, mode=0o700)

            seen_cmds: list[list[str]] = []

            def _fake_sc(cmd: list[str]):
                seen_cmds.append(list(cmd))
                return mock.Mock(returncode=0)

            with mock.patch.dict(os.environ, {"CHAOS_SKIP_SYSTEMCTL": "0"}):
                res = install_svc.write_workstation_relay_services(
                    secrets_dir=secrets_dir,
                    relay_secret=secrets.token_hex(24),
                    port=10042,
                    unit_dir=unit_dir,
                    enable_service=True,
                    run_systemctl=True,
                    systemctl_runner=_fake_sc,
                )
            self.assertTrue(res["ok"])
            self.assertTrue(res["relay_service_enabled"])
            self.assertIn(["systemctl", "--user", "enable", "chaos-control-relay.service"], seen_cmds)

            seen_cmds2: list[list[str]] = []
            with mock.patch.dict(os.environ, {"CHAOS_SKIP_SYSTEMCTL": "0"}):
                en = install_svc.enable_workstation_relay_service(
                    home_dir=fake_home,
                    run_systemctl=True,
                    systemctl_runner=lambda cmd: (seen_cmds2.append(list(cmd)), mock.Mock(returncode=0))[1],
                )
            self.assertTrue(en["enabled"])
            self.assertIn(["systemctl", "--user", "enable", "chaos-control-relay.service"], seen_cmds2)

            # Verify upgrade-desktop.sh passes bash -n and calls --enable-relay-unit
            upg_path = REPO_ROOT / "upgrade-desktop.sh"
            proc = subprocess.run(["bash", "-n", str(upg_path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("--enable-relay-unit", upg_path.read_text(encoding="utf-8"))

    def test_04_secondary_device_reuse_device_key_vs_rotate_and_fail_closed_default(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc_451_d22a_") as td:
            root = Path(td)
            sec_dir = root / "secrets"
            out_dir = root / "dist"
            sec_dir.mkdir(mode=0o700)
            out_dir.mkdir()

            # Enroll primary + initial secondary named device op13
            vault = cc.generate_owner_vault(sec_dir, owner_identifier="owner@example.com")
            reg = DeviceRegistry(vault)
            reg.enroll_device(
                slot="mobile",
                nickname="phone",
                platform="android",
                device_spki_b64=vault["device_ecdh_pub_spki_b64"],
            )
            first = cli_mod._seal_secondary_mobile_device(
                secrets_dir=sec_dir,
                owner_email="owner@example.com",
                raw_nickname="op13",
                platform="android",
                relay_url="https://relay.example.invalid",
                output_path=out_dir / "chaos-control-op13-v1.apk",
                verify_only=True,
            )
            self.assertTrue(first["ok"])
            orig_spki = first["device_spki_sha256"]
            reg_path = sec_dir / "registry.json"
            lock_path = sec_dir / "owner_identity_lock.json"
            reg_sha_before = _sha256_file(reg_path)
            lock_sha_before = _sha256_file(lock_path) if lock_path.is_file() else None
            orig_vault_doc = json.loads((sec_dir / "mobile_pairing_vault_op13.json").read_text(encoding="utf-8"))

            # 1. Default (no --reuse-device-key / no --rotate) MUST fail closed with SLOT_OCCUPIED
            with self.assertRaises(SlotOccupiedError):
                cli_mod._seal_secondary_mobile_device(
                    secrets_dir=sec_dir,
                    owner_email="owner@example.com",
                    raw_nickname="op13",
                    platform="android",
                    relay_url="https://relay.example.invalid",
                    output_path=out_dir / "chaos-control-op13-v2.apk",
                    verify_only=True,
                )

            # 2. Mutual exclusion error in CLI parser AND helper
            parser = cli_mod.build_parser()
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as sysexc:
                    parser.parse_args([
                        "init-and-seal",
                        "--owner-email",
                        "owner@example.com",
                        "--named-device",
                        "op13",
                        "--reuse-device-key",
                        "--rotate",
                    ])
            self.assertEqual(sysexc.exception.code, 2)
            with self.assertRaises(cc.ChaosSecurityError) as ce:
                cli_mod._seal_secondary_mobile_device(
                    secrets_dir=sec_dir,
                    owner_email="owner@example.com",
                    raw_nickname="op13",
                    platform="android",
                    relay_url="https://relay.example.invalid",
                    verify_only=True,
                    reuse_device_key=True,
                    rotate=True,
                )
            self.assertEqual(ce.exception.code, "CONFLICTING_FLAGS")

            # Bump ccb1_seq to verify --reuse-device-key preserves monotonic ccb1_seq
            vault_op13_path = sec_dir / "mobile_pairing_vault_op13.json"
            orig_vault_doc["ccb1_seq"] = 7
            vault_op13_path.write_text(json.dumps(orig_vault_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            # 3. --reuse-device-key preserves SPKI, E2EE key, ccb1_seq, and leaves registry.json byte-unchanged
            reused = cli_mod._seal_secondary_mobile_device(
                secrets_dir=sec_dir,
                owner_email="owner@example.com",
                raw_nickname="op13",
                platform="android",
                relay_url="https://relay.example.invalid",
                output_path=out_dir / "chaos-control-op13-v2.apk",
                verify_only=True,
                reuse_device_key=True,
            )
            self.assertTrue(reused["ok"])
            self.assertTrue(reused["reused_device_key"])
            self.assertEqual(reused["device_spki_sha256"], orig_spki)
            self.assertEqual(_sha256_file(reg_path), reg_sha_before)
            if lock_sha_before is not None:
                self.assertEqual(_sha256_file(lock_path), lock_sha_before)
            reused_vault_doc = json.loads(vault_op13_path.read_text(encoding="utf-8"))
            self.assertEqual(reused_vault_doc["e2ee_master_key_hex"], orig_vault_doc["e2ee_master_key_hex"])
            if orig_vault_doc.get("ccb1_beacon"):
                self.assertEqual(reused_vault_doc.get("ccb1_seq"), 7)

            # Corrupt vault under --reuse-device-key MUST fail closed (never silently regenerate E2EE key)
            saved_vault_bytes = vault_op13_path.read_bytes()
            vault_op13_path.write_text("{corrupt json", encoding="utf-8")
            with self.assertRaises(cc.ChaosSecurityError) as corrupt_e:
                cli_mod._seal_secondary_mobile_device(
                    secrets_dir=sec_dir,
                    owner_email="owner@example.com",
                    raw_nickname="op13",
                    platform="android",
                    relay_url="https://relay.example.invalid",
                    output_path=out_dir / "chaos-control-op13-v2b.apk",
                    verify_only=True,
                    reuse_device_key=True,
                )
            self.assertEqual(corrupt_e.exception.code, "VAULT_UNREADABLE")
            vault_op13_path.write_bytes(saved_vault_bytes)

            # 4. --reuse-device-key rejects missing / mismatched / revoked device
            reg_ro = DeviceRegistry(vault)
            orig_spki_b64 = str(reg_ro._data["named_devices"]["op13"]["device_spki_b64"])
            with self.assertRaises(cc.ChaosSecurityError) as miss_e:
                reg_ro.verify_reusable_named_device(slot="mobile", nickname="ghostdev", platform="android")
            self.assertEqual(miss_e.exception.code, "DEVICE_NOT_FOUND")
            with self.assertRaises(cc.ChaosSecurityError) as plat_e:
                reg_ro.verify_reusable_named_device(slot="mobile", nickname="op13", platform="ios")
            self.assertEqual(plat_e.exception.code, "PLATFORM_MISMATCH")

            # 5. --rotate generates fresh SPKI, tombstones old SPKI in revoked_spkis, and appends rotated_out
            rotated = cli_mod._seal_secondary_mobile_device(
                secrets_dir=sec_dir,
                owner_email="owner@example.com",
                raw_nickname="op13",
                platform="android",
                relay_url="https://relay.example.invalid",
                output_path=out_dir / "chaos-control-op13-v3.apk",
                verify_only=True,
                rotate=True,
            )
            self.assertTrue(rotated["ok"])
            self.assertNotEqual(rotated["device_spki_sha256"], orig_spki)
            reg_after = DeviceRegistry(vault)
            self.assertIn(orig_spki, reg_after.revoked_spkis)
            history = reg_after._data.get("history", [])
            self.assertTrue(any(h.get("event") == "rotated_out" and h.get("spki_sha256") == orig_spki for h in history))

            # Verify --reuse-device-key explicitly raises DEVICE_SPKI_REVOKED when matching b64+sha is revoked
            reg_after._data["named_devices"]["op13"]["device_spki_b64"] = orig_spki_b64
            reg_after._data["named_devices"]["op13"]["spki_sha256"] = orig_spki
            with self.assertRaises(cc.ChaosSecurityError) as rev_e:
                reg_after.verify_reusable_named_device(slot="mobile", nickname="op13", platform="android")
            self.assertEqual(rev_e.exception.code, "DEVICE_SPKI_REVOKED")


class TestIssue436FleetDoctor(unittest.TestCase):
    def test_01_healthy_fleet(self) -> None:
        now_ms = 1_770_000_000_000
        devices_payload = {
            "relay_version": "4.20261231.17",
            "devices": [
                {
                    "slot": "mobile",
                    "nickname": "phone",
                    "device_id": "dev-android-111111111111",
                    "readiness": {"shizuku_ready": True, "a11y_ready": True, "allow_main_display": True},
                }
            ],
            "fleet": {
                "peers": [
                    {
                        "device_id": "dev-android-111111111111",
                        "slot": "mobile",
                        "nickname": "phone",
                        "platform": "android",
                        "online": True,
                        "ws_connected": True,
                        "disconnected_by_user": False,
                        "app_version": "4.20261231.17",
                        "app_version_code": 400364017,
                        "last_seen_ms": now_ms - 5_000,
                        "capabilities": ["android-ui", "file.list", "file.upload.init", "file.download.init"],
                    },
                    {
                        "device_id": "dev-linux-222222222222",
                        "slot": "desktop",
                        "nickname": "rog",
                        "platform": "linux",
                        "online": True,
                        "ws_connected": True,
                        "disconnected_by_user": False,
                        "app_version": "4.20261231.17",
                        "app_version_code": 400364017,
                        "last_seen_ms": now_ms - 3_000,
                        "capabilities": ["desktop-ui", "file.list", "file.upload.init", "file.download.init"],
                    },
                ]
            },
        }
        report = fleet_doctor.run_fleet_doctor(
            devices_payload=devices_payload,
            now_ms=now_ms,
            process_list_fn=lambda: [
                {"pid": 1234, "exe": "cloudflared", "tunnel": True, "mode": "quick", "target_port": 10000, "chaos_control_match": True},
                {"pid": 1501, "exe": "cloudflared", "tunnel": True, "mode": "quick", "target_port": 8443, "chaos_control_match": False},
                {"pid": 1893, "exe": "cloudflared", "tunnel": True, "mode": "quick", "target_port": 9444, "chaos_control_match": False},
            ],
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["finding_codes"], [])
        self.assertEqual(report["cloudflared_process_count"], 1)

    def test_02_stale_apk_missing_file_caps_shizuku_main_display_freeze_and_duplicate_tunnel(self) -> None:
        now_ms = 1_770_000_000_000
        devices_payload = {
            "relay_version": "4.20261231.17",
            "devices": [
                {
                    "slot": "mobile",
                    "nickname": "phone",
                    "device_id": "dev-android-111111111111",
                    "readiness": {
                        "shizuku_ready": False,
                        "a11y_ready": False,
                        "allow_main_display": False,
                    },
                }
            ],
            "fleet": {
                "peers": [
                    {
                        "device_id": "dev-android-111111111111",
                        "slot": "mobile",
                        "nickname": "phone",
                        "platform": "android",
                        "online": True,
                        "ws_connected": True,
                        "disconnected_by_user": False,
                        "app_version": "4.20261230.1",
                        "last_seen_ms": now_ms - 2_000,
                        "capabilities": ["android-ui"],
                    },
                    {
                        "device_id": "dev-android-333333333333",
                        "slot": "mobile",
                        "nickname": "op13",
                        "platform": "android",
                        "online": False,
                        "ws_connected": False,
                        "disconnected_by_user": False,
                        "app_version": "4.20261231.17",
                        "last_seen_ms": now_ms - 600_000,
                        "capabilities": ["android-ui", "file.list", "file.upload.init", "file.download.init"],
                    },
                ]
            },
        }
        report = fleet_doctor.run_fleet_doctor(
            devices_payload=devices_payload,
            now_ms=now_ms,
            process_list_fn=lambda: [
                {"pid": 1111, "exe": "cloudflared", "tunnel": True, "mode": "named"},
                {"pid": 2222, "exe": "cloudflared", "tunnel": True, "mode": "quick"},
            ],
        )
        self.assertFalse(report["ok"])
        codes = set(report["finding_codes"])
        self.assertIn("VERSION_SKEW", codes)
        self.assertIn("MISSING_FILE_CAPABILITIES", codes)
        self.assertIn("SHIZUKU_UNAVAILABLE", codes)
        self.assertIn("A11Y_UNAVAILABLE", codes)
        self.assertIn("MAIN_DISPLAY_LOCKED", codes)
        self.assertIn("OEM_FREEZE_DETECTED", codes)
        self.assertIn("DUPLICATE_CLOUDFLARED_DETECTED", codes)

    def test_03_secret_free_scrubbing_and_cli_entrypoints(self) -> None:
        fake_secret = "a" * 64
        short_hex = "b" * 32
        scrubbed = fleet_doctor.scrub_secret_text(f"Authorization: Bearer {fake_secret} {short_hex} secret=topsecretval")
        self.assertNotIn(fake_secret, scrubbed)
        self.assertNotIn(short_hex, scrubbed)
        self.assertNotIn("topsecretval", scrubbed)
        self.assertIn("[REDACTED]", scrubbed)

        # Refuse Bearer secret over non-loopback plaintext HTTP
        with self.assertRaisesRegex(ValueError, "plaintext HTTP"):
            fleet_doctor._default_http_get_json("http://relay.example.invalid/devices", "s" * 32)

        # Malformed last_seen_ms and oversized/unreadable workstation_relay.env do not crash
        with tempfile.TemporaryDirectory(prefix="cc_436_env_") as td:
            sec = Path(td)
            (sec / "workstation_relay.env").write_bytes(b"X" * 32_768)
            rep = fleet_doctor.run_fleet_doctor(
                secrets_dir=sec,
                devices_payload={
                    "relay_version": "4.20261231.17",
                    "fleet": {
                        "peers": [
                            {
                                "device_id": "dev-android-badts",
                                "slot": "mobile",
                                "nickname": "phone",
                                "online": True,
                                "ws_connected": True,
                                "app_version": "4.20261231.17",
                                "last_seen_ms": "not-a-number",
                                "capabilities": ["file.list", "file.upload.init", "file.download.init"],
                            }
                        ]
                    },
                },
                skip_process_check=True,
            )
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["peers"][0]["last_seen_ms"], 0)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fleet_doctor.main(["--skip-relay", "--skip-process-check", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["schema"], fleet_doctor.SCHEMA_VERSION)
        self.assertTrue(parsed["read_only"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = cli_mod.main(["doctor", "--fleet", "--skip-relay", "--skip-process-check", "--json"])
        self.assertEqual(rc2, 0)
        parsed2 = json.loads(buf2.getvalue())
        self.assertEqual(parsed2["schema"], fleet_doctor.SCHEMA_VERSION)


class TestIssue443RsiDedupeDesktopCalVerAndR2Nits(unittest.TestCase):
    def test_01_relay_rotated_peer_dedupe_active_mobile_selection_and_desktop_app_version(self) -> None:
        secret = secrets.token_hex(32)

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="cc_443_relay_") as td:
                state = relay_mod.RelayState(
                    secret,
                    devices_state_path=Path(td) / "devices.json",
                    load_persisted_state=False,
                )
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                try:
                    # 1. Seed stale rotated prior device_id for ("mobile", "op13")
                    state.fleet_peers["dev-android-old000000001"] = {
                        "device_id": "dev-android-old000000001",
                        "slot": "mobile",
                        "nickname": "op13",
                        "platform": "android",
                        "form_factor": "mobile",
                        "last_seen_ms": state.now_ms() - 5_000,
                        "disconnected_by_user": False,
                        "capabilities": ["android-ui"],
                    }
                    # Connect rotated live op13 with new device_id
                    r1, w1, _ = await _ws_connect(
                        port,
                        secret=secret,
                        slot="mobile",
                        nickname="op13",
                        device_id="dev-android-new000000002",
                        app_version="4.20261231.17",
                        app_version_code=400364017,
                    )
                    # Connect phone (S26U) as second live mobile peer
                    r2, w2, _ = await _ws_connect(
                        port,
                        secret=secret,
                        slot="mobile",
                        nickname="phone",
                        device_id="dev-android-s26u00000003",
                        app_version="4.20261231.17",
                        app_version_code=400364017,
                    )
                    # Connect desktop peer rog emitting app_version & app_version_code
                    exp_ver, exp_code = daemon_mod._resolve_daemon_app_version()
                    r3, w3, _ = await _ws_connect(
                        port,
                        secret=secret,
                        slot="desktop",
                        nickname="rog",
                        device_id="dev-linux-rog000000004",
                        app_version=exp_ver,
                        app_version_code=exp_code,
                    )
                    fleet = state.snapshot_fleet()
                    op13_peers = [p for p in fleet["peers"] if p["nickname"] == "op13"]
                    self.assertEqual(len(op13_peers), 1, f"Stale rotated op13 duplicate remained: {op13_peers}")
                    self.assertEqual(op13_peers[0]["device_id"], "dev-android-new000000002")
                    self.assertTrue(op13_peers[0]["ws_connected"])

                    desk_peers = [p for p in fleet["peers"] if p["slot"] == "desktop"]
                    self.assertEqual(len(desk_peers), 1)
                    self.assertEqual(desk_peers[0].get("app_version"), exp_ver)
                    self.assertEqual(desk_peers[0].get("app_version_code"), exp_code)

                    # Seed stale readiness & older version on primary (op13) before dropping it offline
                    state.devices["mobile"]["app_version"] = "4.20261229.1"
                    state.devices["mobile"]["readiness"] = {"shizuku_ready": False, "allow_main_display": False}

                    # Close op13 cleanly (RFC 6455 close frame) and sync via ping barrier on phone socket
                    w1.write(_make_ws_frame(0x8, b"", masked=True))
                    await w1.drain()
                    w1.close()
                    await w1.wait_closed()
                    await _ws_sync_ping(r2, w2, b"sync-after-op13-close")
                    for _ in range(20):
                        if "op13" not in state._active_mobile_writer_map():
                            break
                        await _ws_sync_ping(r2, w2, b"sync-drain")
                    legacy_mob = [d for d in state.snapshot_devices() if d["slot"] == "mobile"][0]
                    self.assertEqual(legacy_mob["nickname"], "phone")
                    self.assertTrue(legacy_mob["online"])
                    # Fallback active mobile MUST NOT inherit offline primary's stale version or readiness
                    self.assertEqual(legacy_mob.get("app_version"), "4.20261231.17")
                    self.assertNotIn("shizuku_ready", legacy_mob.get("readiness") or {})
                    fleet_after = state.snapshot_fleet()
                    self.assertEqual(fleet_after["slots"]["mobile"], "dev-android-s26u00000003")

                    # R1 security check: mismatched-SPKI self-signed PoP MUST NOT evict offline SPKI-pinned peer
                    victim_spki = "1" * 64
                    attacker_spki = "2" * 64
                    state.fleet_peers["dev-android-pinned111111"] = {
                        "device_id": "dev-android-pinned111111",
                        "slot": "mobile",
                        "nickname": "pinned-peer",
                        "spki_sha256": victim_spki,
                        "last_seen_ms": 1,
                    }
                    pruned_mismatch = relay_mod._prune_stale_rotated_peers_locked(
                        state,
                        "dev-android-attacker2222",
                        slot="mobile",
                        nickname="pinned-peer",
                        pop_verified=True,
                        spki_sha256=attacker_spki,
                    )
                    self.assertEqual(pruned_mismatch, 0)
                    self.assertIn("dev-android-pinned111111", state.fleet_peers)
                    pruned_same = relay_mod._prune_stale_rotated_peers_locked(
                        state,
                        "dev-android-reconnected1",
                        slot="mobile",
                        nickname="pinned-peer",
                        pop_verified=True,
                        spki_sha256=victim_spki,
                    )
                    self.assertEqual(pruned_same, 1)
                    self.assertNotIn("dev-android-pinned111111", state.fleet_peers)

                    # R1 heartbeat check: stale peer device_id with same nickname MUST NOT clobber primary desktop slot
                    state.devices["desktop"]["device_id"] = "dev-linux-rog000000004"
                    state.devices["desktop"]["nickname"] = "rog"
                    state.devices["desktop"]["app_version"] = "4.20261231.17"
                    state.devices["desktop"]["disconnected_by_user"] = True
                    state.fleet_peers["dev-linux-oldrog000000"] = {
                        "device_id": "dev-linux-oldrog000000",
                        "slot": "desktop",
                        "nickname": "rog",
                        "disconnected_by_user": False,
                        "last_seen_ms": 1,
                    }
                    hb_r, hb_w = await asyncio.open_connection("127.0.0.1", port)
                    hb_body = json.dumps({
                        "device_id": "dev-linux-oldrog000000",
                        "slot": "desktop",
                        "nickname": "rog",
                        "app_version": "4.20261229.1",
                    }).encode("utf-8")
                    hb_w.write(
                        f"POST /devices/heartbeat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {secret}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(hb_body)}\r\nConnection: close\r\n\r\n".encode("ascii") + hb_body
                    )
                    await hb_w.drain()
                    await asyncio.wait_for(hb_r.read(), timeout=5.0)
                    hb_w.close()
                    with contextlib.suppress(OSError, ConnectionError):
                        await hb_w.wait_closed()
                    self.assertTrue(state.devices["desktop"]["disconnected_by_user"])
                    self.assertEqual(state.devices["desktop"]["app_version"], "4.20261231.17")

                    w2.close()
                    w3.close()
                    with contextlib.suppress(OSError, ConnectionError):
                        await w2.wait_closed()
                        await w3.wait_closed()
                finally:
                    state._shutting_down = True
                    server.close()
                    await server.wait_closed()
                    for t in list(state._bg_tasks):
                        t.cancel()

        asyncio.run(_run())

    def test_02_r2_nits_407_tinyasr_guard(self) -> None:
        # Non-str entries in excluded_packages fail closed
        self.assertTrue(tinyasr._is_excluded_package("com.example.notes", [None]))
        self.assertTrue(tinyasr._is_excluded_package("com.example.notes", [123]))
        self.assertFalse(tinyasr._is_excluded_package("com.example.notes", ["com.other.app"]))

        # Huge int does not raise OverflowError
        self.assertIsNone(tinyasr._finite_unit_prob(10**400))
        sel = tinyasr.select_mobile_litert_or_rust_pack(10**400, 30.0, True)
        self.assertFalse(sel["allowed"])
        sel2 = tinyasr.select_mobile_litert_or_rust_pack(1024, 10**400, True)
        self.assertEqual(sel2["runtime"], "cpu_int4_fallback")

        # _BCP47_RE rejects excessively long repeated subtag chains
        long_tag = "en" + ("-abcd" * 50)
        self.assertIsNone(tinyasr._BCP47_RE.fullmatch(long_tag))
        self.assertIsNotNone(tinyasr._BCP47_RE.fullmatch("zh-hans-cn"))
        self.assertIsNotNone(tinyasr._BCP47_RE.fullmatch("ar-eg"))

    def test_03_r2_nits_424_tunnel_atspi_and_fdopen(self) -> None:
        # 1. try_adopt_running_tunnel passes token_file through to cmdline validator
        with tempfile.TemporaryDirectory(prefix="cc_443_tun_") as td:
            sec = Path(td)
            tok_a = sec / "token_a"
            tok_b = sec / "token_b"
            tok_a.write_text("tok\n", encoding="utf-8")
            tok_b.write_text("tok\n", encoding="utf-8")
            tunnel_mod._save_tunnel_state(
                sec,
                pid=424242,
                url="https://relay.example.com",
                port=10000,
                mode="named",
            )
            cmd_a = ["cloudflared", "tunnel", "--no-autoupdate", "run", "--token-file", str(tok_a.resolve())]
            self.assertIsNotNone(
                tunnel_mod.try_adopt_running_tunnel(
                    secrets_dir=sec,
                    local_port=10000,
                    mode="named",
                    named_https_url="https://relay.example.com",
                    token_file=tok_a,
                    pid_alive_fn=lambda _p: True,
                    proc_cmdline_fn=lambda _p: cmd_a,
                    health_check_fn=lambda _u, _port: True,
                )
            )
            self.assertIsNone(
                tunnel_mod.try_adopt_running_tunnel(
                    secrets_dir=sec,
                    local_port=10000,
                    mode="named",
                    named_https_url="https://relay.example.com",
                    token_file=tok_b,
                    pid_alive_fn=lambda _p: True,
                    proc_cmdline_fn=lambda _p: cmd_a,
                    health_check_fn=lambda _u, _port: True,
                )
            )

        # 2. _resolve_atspi_python rejects symlink whose real.parent is group/world-writable
        if os.name == "posix":
            with tempfile.TemporaryDirectory(prefix="cc_443_atspi_") as td:
                root = Path(td)
                safe_dir = root / "safe_bin"
                bad_dir = root / "writable_target"
                safe_dir.mkdir(mode=0o700)
                bad_dir.mkdir(mode=0o777)
                os.chmod(bad_dir, 0o777)
                target_py = bad_dir / "python3"
                target_py.write_text("#!/bin/sh\n", encoding="utf-8")
                os.chmod(target_py, 0o755)
                link_py = safe_dir / "python3"
                link_py.symlink_to(target_py)
                adapter = mcp_bridge.LinuxAtSpiAdapter()
                with mock.patch.dict(os.environ, {"CHAOS_CONTROL_ATSPI_PYTHON": str(link_py)}):
                    self.assertEqual(adapter._resolve_atspi_python(), "python3")

        # 3. voice_persona_bundle_and_worker_guard does not double-close fd when os.fdopen raises
        with tempfile.TemporaryDirectory(prefix="cc_443_fdopen_") as td:
            close_calls: list[int] = []
            orig_close = os.close

            def _tracking_close(fd: int) -> None:
                close_calls.append(fd)
                orig_close(fd)

            def _failing_fdopen(fd: int, *args: Any, **kwargs: Any):
                # Emulate CPython closing fd internally on fdopen failure
                orig_close(fd)
                raise OSError("simulated fdopen failure")

            with mock.patch.object(voice_guard.os, "fdopen", side_effect=_failing_fdopen), mock.patch.object(
                voice_guard.os, "close", side_effect=_tracking_close
            ):
                with self.assertRaises(OSError):
                    with voice_guard.EphemeralVoiceClipGuard(b"sample-audio", temp_dir=Path(td)):
                        pass
            self.assertEqual(len(close_calls), len(set(close_calls)))

    def test_04_r2_nits_427_kex_lock_and_java_telemetry_and_fail_closed_cert(self) -> None:
        # 1. Python threading.Lock on pending_state["consumed"]
        owner_priv, owner_spki = cc.generate_p256_keypair()
        viewer_priv, viewer_spki = cc.generate_p256_keypair()
        host_priv, host_spki = cc.generate_p256_keypair()
        owner_spki_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(owner_spki).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        host_sha = hashlib.sha256(host_spki).hexdigest()
        canon_host = f"dev-android-{host_sha[:12]}"
        host_spki_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(host_spki).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        host_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=host_spki_pem,
            host_scope="*",
            allowed_ops=["stream.start"],
        )
        offer, pending = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=viewer_priv,
            viewer_identity_spki_pem_or_der=viewer_spki,
            canonical_target_host=canon_host,
        )
        self.assertIn("_lock", pending)
        _, resp = cc.accept_a2a_stream_kex_offer(
            offer,
            host_identity_priv_pem=host_priv,
            host_identity_spki_pem_or_der=host_spki,
            host_peer_cert=host_cert,
            verified_viewer_identity_spki_der=viewer_spki,
            canonical_host_id=canon_host,
        )
        barrier = threading.Barrier(4)
        wins: list[bytes] = []
        errs: list[str] = []
        lock = threading.Lock()

        def _worker() -> None:
            barrier.wait()
            try:
                key = cc.complete_a2a_stream_kex_offer(pending, resp, owner_spki_pem=owner_spki_pem)
                with lock:
                    wins.append(key)
            except cc.ChaosSecurityError as exc:
                with lock:
                    errs.append(exc.code)

        threads = [threading.Thread(target=_worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
        self.assertEqual(len(wins), 1)
        self.assertEqual(len(errs), 3)

        # 2. Verify CaliberAsyncAction preserves KEX_* error codes & ChaosRelayService fails closed
        caliber_src = (
            REPO_ROOT
            / "android-app"
            / "src"
            / "main"
            / "java"
            / "org"
            / "automatest"
            / "chaoscontrol"
            / "ui"
            / "caliber"
            / "CaliberAsyncAction.java"
        ).read_text(encoding="utf-8")
        for code in (
            "HOST_CERT_UNAVAILABLE",
            "KEX_VERIFY_FAILED",
            "KEX_OFFER_INVALID",
            "KEX_OFFER_SIG_INVALID",
            "KEX_RESPONSE_SIG_INVALID",
            "KEX_HOST_IDENTITY_MISMATCH",
            "KEX_VIEWER_AUTH_REQUIRED",
            "KEX_SESSION_MISMATCH",
        ):
            self.assertIn(f's.add("{code}");', caliber_src)

        relay_java = (
            REPO_ROOT
            / "android-app"
            / "src"
            / "main"
            / "java"
            / "org"
            / "automatest"
            / "chaoscontrol"
            / "ChaosRelayService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("Fail-closed peer stream cert policy load error", relay_java)


if __name__ == "__main__":
    unittest.main()
