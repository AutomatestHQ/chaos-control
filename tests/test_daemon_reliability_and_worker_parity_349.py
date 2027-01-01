# SPDX-License-Identifier: Apache-2.0
"""Desktop daemon reliability, memory-bound ring buffers, Worker smoke, and E2E stress tests (#349)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
RELAY_DIR = REPO_ROOT / "relay-server"
DAEMON_DIR = REPO_ROOT / "desktop-agent"
CI_DIR = REPO_ROOT / "scripts" / "ci"

for _p in (str(REPO_ROOT), str(RELAY_DIR), str(DAEMON_DIR), str(CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chaos_control_relay as relay  # noqa: E402
import chaos_desktop_daemon as daemon_mod  # noqa: E402
import check_relay_deployment_parity as dep_parity  # noqa: E402
import desktop_stream_backend as stream_backend  # noqa: E402
import install_service  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

TEST_SECRET = secrets.token_hex(24)


def _enroll_desktop(secrets_dir: Path, nickname: str = "workstation") -> None:
    vault = cc.generate_owner_vault(secrets_dir)
    reg = DeviceRegistry(vault)
    _priv, pub_der = cc.generate_p256_keypair()
    spki_b64 = base64.b64encode(pub_der).decode("ascii")
    reg.enroll_device(slot="desktop", nickname=nickname, platform="linux", device_spki_b64=spki_b64)


class TestDaemonReliabilityAndWorkerParity349(unittest.TestCase):
    def test_install_service_memory_bounds_generation_and_migration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            secrets_dir = home / "secrets"
            ws_dir = home / "workspace"
            secrets_dir.mkdir(mode=0o700)
            ws_dir.mkdir(mode=0o700)

            rendered = install_service.render_service_manifest(
                "linux",
                nickname="workstation",
                secrets_dir=secrets_dir,
                workspace_root=ws_dir,
                relay_url="https://relay.example.com",
            )
            self.assertIn("MemoryHigh=512M", rendered)
            self.assertIn("MemoryMax=1G", rendered)
            self.assertIn("MemorySwapMax=256M", rendered)
            self.assertIn("OOMPolicy=kill", rendered)

            # Migration of an existing unit lacking MemoryHigh/MemoryMax/MemorySwapMax/OOMPolicy must enforce all.
            unit_dir = home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True)
            unit_file = unit_dir / "chaos-control-desktop.service"
            unit_file.write_text(
                "[Unit]\n"
                "Description=ChaosControl Legacy\n\n"
                "[Service]\n"
                'ExecStart="/usr/bin/python3" "/tmp/daemon.py" --nickname "workstation"\n'
                "MemoryHigh=999M\n\n"
                "[Install]\n"
                "WantedBy=default.target\n",
                encoding="utf-8",
            )
            res = install_service.refresh_systemd_user_unit(home, home_dir=home, run_systemctl=False)
            self.assertTrue(res["ok"])
            updated = unit_file.read_text(encoding="utf-8")
            self.assertIn("MemoryHigh=512M", updated)
            self.assertIn("MemoryMax=1G", updated)
            self.assertIn("MemorySwapMax=256M", updated)
            self.assertIn("OOMPolicy=kill", updated)
            self.assertNotIn("MemoryHigh=999M", updated)

    def test_compiled_cryptography_fail_loud_when_blocked(self) -> None:
        script = (
            "import builtins, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            f"sys.path.insert(0, {str(DAEMON_DIR)!r})\n"
            "real_import = builtins.__import__\n"
            "def block_crypto(name, *args, **kwargs):\n"
            "    if name == 'cryptography' or name.startswith('cryptography.'):\n"
            "        raise ImportError('blocked for test')\n"
            "    return real_import(name, *args, **kwargs)\n"
            "builtins.__import__ = block_crypto\n"
            "import chaos_desktop_daemon as d\n"
            "d.enforce_compiled_crypto_for_daemon()\n"
        )
        env = dict(os.environ)
        env.pop("CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO", None)
        proc = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0, "Daemon must fail loud when cryptography is missing")
        self.assertIn("CRYPTO_BACKEND_COMPILED_REQUIRED", proc.stderr + proc.stdout)

    def test_bounded_ring_buffers_under_repeated_heartbeats_and_captures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_dir = root / "bus"
            ws_dir = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            bus_dir.mkdir(mode=0o700)
            ws_dir.mkdir(mode=0o700)
            _enroll_desktop(secrets_dir, "workstation")

            frame_counter = {"n": 0}

            def _provider(_display_id: str) -> dict[str, object]:
                frame_counter["n"] += 1
                val = frame_counter["n"] % 250
                raw = bytes([val, 10, 20, 255]) * (8 * 8)
                return {"raw": raw, "width": 8, "height": 8, "pixel_format": "bgra", "backend": "mock_ring"}

            capturer = stream_backend.DesktopFrameCapturer(frame_provider=_provider, idle_heartbeat_s=0.5)
            daemon = daemon_mod.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_dir,
                workspace_roots=[ws_dir],
                mock_backend=True,
                stream_capturer=capturer,
                allow_pure_python_test_crypto=True,
            )
            try:
                for i in range(300):
                    daemon.send_heartbeat_once()
                    capturer.capture_frame(display_id="display-0", force=(i % 2 == 0))
                    daemon_mod._log_diag("ring_test", ValueError("synthetic"))

                tel = daemon.memory_and_buffer_telemetry()
                rb = tel["ring_buffers"]
                self.assertLessEqual(rb["heartbeat_history"]["len"], rb["heartbeat_history"]["maxlen"])
                self.assertEqual(rb["heartbeat_history"]["maxlen"], daemon_mod._MAX_HEARTBEAT_HISTORY)
                self.assertLessEqual(rb["diag_ring"]["len"], rb["diag_ring"]["maxlen"])
                self.assertEqual(rb["diag_ring"]["maxlen"], daemon_mod._MAX_DIAG_RING)
                self.assertLessEqual(rb["capture_telemetry_ring"]["len"], rb["capture_telemetry_ring"]["maxlen"])
                self.assertEqual(
                    rb["capture_telemetry_ring"]["maxlen"],
                    stream_backend._MAX_CAPTURE_TELEMETRY_RING,
                )

                status = daemon_mod.build_status_json(
                    nickname="workstation",
                    bus_root=str(bus_dir),
                    secrets_dir=str(secrets_dir),
                )
                self.assertTrue(status["ok"])
                self.assertIn("compiled_cryptography", status)
                self.assertIn("crypto_backend_fallback", status)
                self.assertIn("rss_mib", status)
                self.assertIn("ring_buffer_caps", status)
            finally:
                daemon.close_clients()

    def test_cloudflare_worker_smoke_and_wrangler_contract(self) -> None:
        worker_dir = REPO_ROOT / "cloudflare-worker"
        index_src = (worker_dir / "src" / "index.mjs").read_text(encoding="utf-8")
        wrangler_src = (worker_dir / "wrangler.toml").read_text(encoding="utf-8")
        self.assertIn("status: 410", index_src)
        self.assertIn("DEPRECATED_RELAY", index_src)
        self.assertIn("export class ChaosControlRoom", index_src)
        self.assertIn('main = "src/index.mjs"', wrangler_src)
        self.assertIn('class_name = "ChaosControlRoom"', wrangler_src)

        node_exe = shutil.which("node")
        if node_exe:
            proc = subprocess.run(
                [node_exe, str(worker_dir / "verify_worker_smoke.mjs")],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"verify_worker_smoke.mjs failed: {proc.stderr}")
            data = json.loads(proc.stdout.strip())
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], 410)
            self.assertEqual(data["error_code"], "DEPRECATED_RELAY")

    def test_e2e_relay_and_daemon_stress_loop(self) -> None:
        duration_s = max(0.5, float(os.environ.get("CHAOS_STRESS_DURATION_S", "2.0")))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_dir = root / "bus"
            ws_dir = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            bus_dir.mkdir(mode=0o700)
            ws_dir.mkdir(mode=0o700)
            _enroll_desktop(secrets_dir, "workstation")

            ready_evt = threading.Event()
            stop_evt = threading.Event()
            server_info: dict[str, object] = {}

            def _serve_relay() -> None:
                async def _runner() -> None:
                    loop = asyncio.get_running_loop()
                    async_stop = asyncio.Event()
                    server_info["loop"] = loop
                    server_info["async_stop"] = async_stop
                    state = relay.RelayState(TEST_SECRET, access_audit_path=root / "audit.jsonl")
                    srv = await asyncio.start_server(
                        lambda r, w: relay.handle_client(state, r, w),
                        host="127.0.0.1",
                        port=0,
                    )
                    server_info["port"] = srv.sockets[0].getsockname()[1]
                    ready_evt.set()
                    await async_stop.wait()
                    srv.close()
                    await srv.wait_closed()

                asyncio.run(_runner())

            relay_thread = threading.Thread(target=_serve_relay, daemon=True)
            relay_thread.start()
            self.assertTrue(ready_evt.wait(timeout=5.0), "local relay failed to start")
            relay_url = f"http://127.0.0.1:{server_info['port']}"

            counter = {"n": 0}

            def _provider(_display_id: str) -> dict[str, object]:
                counter["n"] += 1
                raw = bytes([counter["n"] % 251, 33, 66, 255]) * (16 * 16)
                return {"raw": raw, "width": 16, "height": 16, "pixel_format": "bgra", "backend": "stress_mock"}

            capturer = stream_backend.DesktopFrameCapturer(frame_provider=_provider, idle_heartbeat_s=0.5)
            daemon = daemon_mod.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_dir,
                workspace_roots=[ws_dir],
                relay_url=relay_url,
                relay_secret=TEST_SECRET,
                mock_backend=True,
                stream_capturer=capturer,
                require_compiled_crypto=bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False)),
                allow_pure_python_test_crypto=not bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False)),
            )
            try:
                deadline = time.monotonic() + duration_s
                ticks = 0
                while time.monotonic() < deadline and not stop_evt.is_set():
                    hb = daemon.send_heartbeat_once()
                    self.assertTrue(hb.get("ok"), f"heartbeat failed during stress loop: {hb}")
                    cap = capturer.capture_frame(display_id="display-0", force=(ticks % 3 == 0))
                    self.assertTrue(cap.get("ok"), f"capture failed during stress loop: {cap}")
                    daemon.process_queue_once()
                    ticks += 1
                    stop_evt.wait(0.05)

                self.assertGreaterEqual(ticks, 5)
                tel = daemon.memory_and_buffer_telemetry()
                if getattr(cc, "_HAS_CRYPTOGRAPHY", False):
                    self.assertTrue(tel["compiled_cryptography"])
                    self.assertFalse(tel["crypto_backend_fallback"])
                if tel["rss_mib"] is not None:
                    self.assertLess(tel["rss_mib"], 512.0, f"RSS exceeded 512 MiB: {tel['rss_mib']}")
                for name, stats in tel["ring_buffers"].items():
                    if stats.get("maxlen") is not None:
                        self.assertLessEqual(stats["len"], stats["maxlen"], f"ring buffer {name} overflowed")

                if dep_parity.is_valid_commit_calver(relay.RELAY_VERSION) and relay.RELAY_COMMIT_SHA:
                    parity = dep_parity.verify_live_relay_parity(
                        relay_url,
                        bearer_token=TEST_SECRET,
                        expected_version=relay.RELAY_VERSION,
                        expected_commit=relay.RELAY_COMMIT_SHA,
                    )
                    self.assertTrue(parity["ok"], f"deployment parity check failed: {parity}")
                    self.assertTrue(parity["health"]["fleet_present"])
                    self.assertTrue(parity["devices"]["fleet_present"])
                else:
                    # Shallow checkout fallback: verify fail-closed rejection on static 1.3.0
                    # and positive CalVer parity when valid commit-derived metadata is present.
                    static_res = dep_parity.verify_live_relay_parity(
                        relay_url,
                        bearer_token=TEST_SECRET,
                    )
                    self.assertFalse(static_res["ok"], f"static 1.3.0 unexpectedly passed: {static_res}")
                    with mock.patch.object(relay, "RELAY_VERSION", "4.20261229.9"), mock.patch.object(
                        relay, "RELAY_COMMIT_SHA", "a" * 40
                    ):
                        parity = dep_parity.verify_live_relay_parity(
                            relay_url,
                            bearer_token=TEST_SECRET,
                            expected_version="4.20261229.9",
                            expected_commit="a" * 40,
                        )
                        self.assertTrue(parity["ok"], f"deployment parity check failed: {parity}")
                        self.assertTrue(parity["health"]["fleet_present"])
                        self.assertTrue(parity["devices"]["fleet_present"])
            finally:
                daemon.close_clients()
                stop_evt.set()
                loop = server_info.get("loop")
                async_stop = server_info.get("async_stop")
                if isinstance(loop, asyncio.AbstractEventLoop) and isinstance(async_stop, asyncio.Event):
                    loop.call_soon_threadsafe(async_stop.set)
                relay_thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
