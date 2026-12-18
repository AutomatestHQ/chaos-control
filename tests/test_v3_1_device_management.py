#!/usr/bin/env python3
"""
test_v3_1_device_management.py - ChaosControl v3.1.0 (versionCode=32) & Relay v1.3.0
Multi-Device Live Presence, 45s Heartbeat Expiry, Rename, Remote Disconnect/Reconnect,
Edge-to-Edge WindowInsets (systemBars + displayCutout), Conditional ChaosTerminal Launcher,
and Full API 35 Binary APK Compilation Test Suite.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402
from scripts import chaos_control as sealer_cli  # noqa: E402
from scripts.ci import check_zero_pii  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

TEST_SECRET = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _load_desktop_daemon_mod() -> Any:
    path = REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"
    spec = importlib.util.spec_from_file_location("cc_v31_desktop_daemon", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


desktop_daemon = _load_desktop_daemon_mod()


def _ws_client_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    mask = b"\x37\x59\x7b\x9d"
    header = bytearray([(0x80 if fin else 0x00) | (opcode & 0x0F)])
    n = len(payload)
    if n <= 125:
        header.append(0x80 | n)
    elif n <= 65535:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    masked = bytearray(payload)
    for i in range(n):
        masked[i] ^= mask[i & 3]
    return bytes(header) + mask + bytes(masked)


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    token: str | None = TEST_SECRET,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "User-Agent": relay.GOOGLE_AGENT_UA,
        "Accept": "application/json",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8")
            return int(resp.status), (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        return int(he.code), (json.loads(raw) if raw else {})


async def _connect_v31_mock_phone(
    host: str,
    port: int,
    secret: str,
    *,
    query: str = "?role=phone&slot=mobile&nickname=s25&platform=android",
    auth_nickname: str = "s25",
    nickname_override: bool = False,
    send_device_hello: bool = True,
    events_out: list[dict[str, Any]] | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None], dict[str, Any]]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(b"v31-phone-ws-key").decode("ascii")
    req = (
        f"GET /ws{query} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()

    status_line = (await reader.readline()).decode("ascii")
    assert "101" in status_line, f"Expected 101, got {status_line}"
    while (await reader.readline()) not in (b"\r\n", b"\n", b""):
        pass

    _, _, raw_challenge = await relay._ws_read_frame(reader)
    nonce = json.loads(raw_challenge.decode("utf-8"))["nonce"]
    sig = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_obj: dict[str, Any] = {
        "type": "auth",
        "hmac": sig,
        "slot": "mobile",
        "platform": "android",
        "device": "samsung SM-S948B",
        "sdk": 36,
    }
    if auth_nickname:
        auth_obj["nickname"] = auth_nickname
    if nickname_override:
        auth_obj["nickname_override"] = True
    writer.write(_ws_client_frame(0x1, json.dumps(auth_obj).encode("utf-8")))
    await writer.drain()

    _, _, raw_authed = await relay._ws_read_frame(reader)
    authed_msg = json.loads(raw_authed.decode("utf-8"))
    assert authed_msg.get("type") == "authed"

    if send_device_hello:
        hello_obj: dict[str, Any] = {
            "type": "device_hello",
            "slot": "mobile",
            "nickname": authed_msg.get("nickname") or auth_nickname or "s25",
            "platform": "android",
            "device": "samsung SM-S948B",
        }
        if nickname_override:
            hello_obj["nickname"] = auth_nickname
            hello_obj["nickname_override"] = True
        writer.write(_ws_client_frame(0x1, json.dumps(hello_obj).encode("utf-8")))
        await writer.drain()

    async def _loop() -> None:
        try:
            while True:
                _fin, op, payload = await relay._ws_read_frame(reader)
                if op == 0x8:
                    break
                if op != 0x1:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                if "event" in msg:
                    if events_out is not None:
                        events_out.append(msg)
                    if msg.get("event") == "remote_disconnect":
                        break
                    continue
                if msg.get("type") == "rpc":
                    reply = {
                        "type": "rpc_result",
                        "id": msg["id"],
                        "result": {"ok": True, "echo": msg["payload"].get("cmd")},
                    }
                    writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                    await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError):
            pass
        finally:
            writer.close()

    return reader, writer, asyncio.create_task(_loop()), authed_msg


def _ensure_shizuku_jars_if_sdk_present() -> None:
    """Populate /tmp/shizuku-libs from Maven Central if an Android SDK exists on CI without cached Shizuku JARs."""
    shizuku_dir = Path("/tmp/shizuku-libs")
    req_jars = ("shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar", "shizuku-aidl.jar")
    if shizuku_dir.is_dir() and all((shizuku_dir / j).is_file() for j in req_jars):
        return
    has_any_sdk = any(
        bool(raw) and Path(raw).is_dir()
        for raw in (
            os.environ.get("ANDROID_SDK_ROOT", ""),
            os.environ.get("ANDROID_HOME", ""),
            "/tmp/android-sdk",
            "/usr/local/lib/android/sdk",
        )
    )
    if not has_any_sdk:
        return
    shizuku_dir.mkdir(parents=True, exist_ok=True)
    maven_base = "https://repo1.maven.org/maven2/dev/rikka/shizuku"
    for mod in ("api", "provider", "shared", "aidl"):
        out_jar = shizuku_dir / f"shizuku-{mod}.jar"
        if out_jar.is_file() and out_jar.stat().st_size > 0:
            continue
        for ext in ("aar", "jar"):
            url = f"{maven_base}/{mod}/13.1.5/{mod}-13.1.5.{ext}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": relay.GOOGLE_AGENT_UA})
                with urllib.request.urlopen(req, timeout=30) as r:
                    raw = r.read()
                if ext == "aar":
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        out_jar.write_bytes(zf.read("classes.jar"))
                else:
                    out_jar.write_bytes(raw)
                break
            except Exception:
                continue


class RelayV13DeviceManagementTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.state_file = Path(self._td.name) / "chaos_devices_state.json"
        self.fake_now_ms = 1_797_585_000_000
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=self.state_file,
            clock_ms=lambda: self.fake_now_ms,
        )
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.bg_tasks: list[asyncio.Task[None]] = []

    async def asyncTearDown(self) -> None:
        for t in self.bg_tasks:
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()

    async def test_01_relay_v1_3_devices_presence_45s_heartbeat_expiry_and_state_persistence(self) -> None:
        # Unauthenticated GET /devices rejected with 401
        code_unauth, _ = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices", None, "bad")
        self.assertEqual(code_unauth, 401)

        # Initial snapshot: mobile offline ('s25'), desktop unpaired/offline
        code, snap0 = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(code, 200)
        self.assertTrue(snap0["ok"])
        self.assertEqual(snap0["relay_version"], "1.3.0")
        mob0, desk0 = snap0["devices"]
        self.assertEqual(mob0["slot"], "mobile")
        self.assertEqual(mob0["nickname"], "s25")
        self.assertFalse(mob0["online"])
        self.assertEqual(desk0["slot"], "desktop")
        self.assertEqual(desk0["status"], "unpaired")
        self.assertFalse(desk0["paired"])
        self.assertFalse(desk0["online"])

        # Connect mobile over /ws -> online=True, last_seen_ms tracked on WS frames
        events: list[dict[str, Any]] = []
        _, writer, phone_task, _ = await _connect_v31_mock_phone(
            "127.0.0.1", self.port, TEST_SECRET, events_out=events
        )
        self.bg_tasks.append(phone_task)
        for _ in range(50):
            if self.state.is_mobile_online():
                break
            await asyncio.sleep(0.01)
        self.assertTrue(self.state.is_mobile_online())

        self.fake_now_ms += 5_000
        writer.write(_ws_client_frame(0x9, b"ping-check"))
        await writer.drain()
        await asyncio.sleep(0.05)

        code, snap1 = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(code, 200)
        self.assertTrue(snap1["devices"][0]["online"])
        self.assertEqual(snap1["devices"][0]["last_seen_ms"], self.fake_now_ms)

        # Register desktop via POST /devices/heartbeat -> online=True within 45s, offline after >45s
        hb_code, hb_res = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {
                "slot": "desktop",
                "nickname": "rog",
                "platform": "linux",
                "device_id": "dev-desktop-rog01",
                "capabilities": ["desktop-ui", "browser", "cli-scoped"],
            },
        )
        self.assertEqual(hb_code, 200)
        self.assertTrue(hb_res["ok"])
        self.assertFalse(hb_res["disconnected_by_user"])
        self.assertEqual(hb_res["nickname"], "rog")

        # At +44s (<= 45,000ms), desktop remains online
        self.fake_now_ms += 44_000
        _, snap_44 = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertTrue(snap_44["devices"][1]["online"])
        self.assertEqual(snap_44["devices"][1]["status"], "online")

        # At +46s (> 45,000ms), desktop automatically expires to offline
        self.fake_now_ms += 2_000
        _, snap_46 = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertFalse(snap_46["devices"][1]["online"])
        self.assertEqual(snap_46["devices"][1]["status"], "offline")
        self.assertTrue(snap_46["devices"][1]["paired"])

        # Close mobile WS -> mobile.online immediately becomes False
        writer.close()
        for _ in range(50):
            if not self.state.is_mobile_online():
                break
            await asyncio.sleep(0.01)
        _, snap_closed = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertFalse(snap_closed["devices"][0]["online"])

        # Reloading RelayState from persisted state file preserves enrolled desktop & nicknames
        reloaded = relay.RelayState(
            TEST_SECRET,
            devices_state_path=self.state_file,
            load_persisted_state=True,
            clock_ms=lambda: self.fake_now_ms,
        )
        reloaded_devs = reloaded.snapshot_devices()
        self.assertEqual(reloaded_devs[1]["nickname"], "rog")
        self.assertTrue(reloaded_devs[1]["paired"])

    async def test_02_relay_v1_3_rename_validation_collision_ws_event_and_server_nickname_precedence(self) -> None:
        events: list[dict[str, Any]] = []
        _, writer, phone_task, _ = await _connect_v31_mock_phone(
            "127.0.0.1", self.port, TEST_SECRET, events_out=events
        )
        self.bg_tasks.append(phone_task)
        for _ in range(50):
            if self.state.is_mobile_online():
                break
            await asyncio.sleep(0.01)

        await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )

        # Invalid slugs MUST fail with HTTP 400
        for bad_slug in ("A", "UPPERCASE", "has space", "-leading", "a" * 25, ""):
            c400, _ = await asyncio.to_thread(
                _http_json,
                "POST",
                f"{self.base_url}/devices/rename",
                {"slot": "mobile", "new_nickname": bad_slug},
            )
            self.assertEqual(c400, 400, f"Expected HTTP 400 for invalid slug {bad_slug!r}")

        # Collision between mobile & desktop nicknames MUST fail with HTTP 409
        c409, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "mobile", "new_nickname": "rog"},
        )
        self.assertEqual(c409, 409)

        # Valid mobile rename -> pushes WS event frame + preserves normal RPC traffic
        c200, ren_mob = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "mobile", "new_nickname": "galaxy_s25"},
        )
        self.assertEqual(c200, 200)
        self.assertEqual(ren_mob["devices"][0]["nickname"], "galaxy_s25")

        for _ in range(50):
            if events:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(
            events[0],
            {"event": "device_renamed", "slot": "mobile", "nickname": "galaxy_s25"},
        )

        # Verify RPC immediately after event frame still succeeds cleanly
        rpc_code, rpc_res = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "ping"}
        )
        self.assertEqual(rpc_code, 200)
        self.assertTrue(rpc_res["ok"])

        # Reconnect mobile sending stale nickname 's25' (no override) -> server's 'galaxy_s25' wins!
        writer.close()
        await asyncio.sleep(0.05)
        _, writer2, phone_task2, authed2 = await _connect_v31_mock_phone(
            "127.0.0.1",
            self.port,
            TEST_SECRET,
            query="?role=phone&slot=mobile&nickname=s25&platform=android",
            auth_nickname="s25",
            send_device_hello=True,
        )
        self.bg_tasks.append(phone_task2)
        self.assertEqual(authed2.get("nickname"), "galaxy_s25")
        await asyncio.sleep(0.05)
        _, snap_after = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(snap_after["devices"][0]["nickname"], "galaxy_s25")
        writer2.close()

        # Rename desktop from mobile manager -> propagated back on next desktop heartbeat!
        c_desk, ren_desk = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "desktop", "new_nickname": "zephyrus_g14"},
        )
        self.assertEqual(c_desk, 200)
        self.assertEqual(ren_desk["devices"][1]["nickname"], "zephyrus_g14")

        hb_code2, hb_res2 = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )
        self.assertEqual(hb_code2, 200)
        self.assertEqual(hb_res2["nickname"], "zephyrus_g14")

    async def test_03_relay_v1_3_remote_disconnect_and_reconnect_for_mobile_and_desktop(self) -> None:
        events: list[dict[str, Any]] = []
        _, _, phone_task, _ = await _connect_v31_mock_phone(
            "127.0.0.1", self.port, TEST_SECRET, events_out=events
        )
        self.bg_tasks.append(phone_task)
        for _ in range(50):
            if self.state.is_mobile_online():
                break
            await asyncio.sleep(0.01)

        await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )

        # 1. Remote disconnect mobile -> sends remote_disconnect event, closes WS, marks online=False
        c_dm, res_dm = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/disconnect",
            {"slot": "mobile"},
        )
        self.assertEqual(c_dm, 200)
        self.assertTrue(res_dm["disconnected_by_user"])
        self.assertFalse(res_dm["devices"][0]["online"])

        for _ in range(50):
            if any(e.get("event") == "remote_disconnect" for e in events):
                break
            await asyncio.sleep(0.01)
        self.assertTrue(any(e.get("event") == "remote_disconnect" and e.get("slot") == "mobile" for e in events))

        # 2. Remote disconnect desktop -> sets online=False and blocks subsequent heartbeats until reconnect
        c_dd, res_dd = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/disconnect",
            {"slot": "desktop"},
        )
        self.assertEqual(c_dd, 200)
        self.assertTrue(res_dd["disconnected_by_user"])
        self.assertFalse(res_dd["devices"][1]["online"])

        # Subsequent background heartbeat WITHOUT reconnect=True stays disconnected!
        hb_blocked_code, hb_blocked = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )
        self.assertEqual(hb_blocked_code, 200)
        self.assertTrue(hb_blocked["disconnected_by_user"])
        self.assertFalse(hb_blocked["online"])

        _, snap_still_off = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertFalse(snap_still_off["devices"][1]["online"])

        # Allow Reconnect from mobile app (`action="reconnect"`) -> next heartbeat marks desktop online!
        c_rec, res_rec = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/disconnect",
            {"slot": "desktop", "action": "reconnect"},
        )
        self.assertEqual(c_rec, 200)
        self.assertFalse(res_rec["disconnected_by_user"])

        hb_ok_code, hb_ok = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )
        self.assertEqual(hb_ok_code, 200)
        self.assertFalse(hb_ok["disconnected_by_user"])
        self.assertTrue(hb_ok["online"])


class DesktopDaemonLiveRelayIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td_p = Path(self._td.name)
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=self.td_p / "relay_devices.json",
        )
        self.loop = asyncio.new_event_loop()
        self.port_ready = threading.Event()
        self.relay_port = 0

        def _run_relay() -> None:
            asyncio.set_event_loop(self.loop)

            async def _start() -> asyncio.AbstractServer:
                srv = await asyncio.start_server(
                    lambda r, w: relay.handle_client(self.state, r, w),
                    "127.0.0.1",
                    0,
                )
                self.relay_port = srv.sockets[0].getsockname()[1]
                self.port_ready.set()
                return srv

            self._srv = self.loop.run_until_complete(_start())
            self.loop.run_forever()
            self._srv.close()
            self.loop.run_until_complete(self._srv.wait_closed())

        self._thread = threading.Thread(target=_run_relay, daemon=True)
        self._thread.start()
        self.port_ready.wait(timeout=5.0)
        self.relay_url = f"http://127.0.0.1:{self.relay_port}"

    def tearDown(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5.0)
        self.loop.close()
        self._td.cleanup()

    def test_04_desktop_daemon_live_heartbeat_rename_adoption_disconnect_pause_and_cli_reconnect(self) -> None:
        secrets_dir = self.td_p / "secrets"
        bus_root = self.td_p / "bus"
        ws_root = self.td_p / "workspace"
        ws_root.mkdir(parents=True)

        saved_env = dict(os.environ)
        try:
            os.environ["CHAOS_RELAY_SECRET"] = TEST_SECRET

            # 1. Enroll desktop with --relay-url -> immediately registers online on Relay v1.3.0
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sealer_cli.main([
                    "enroll-desktop",
                    "--nickname",
                    "rog",
                    "--platform",
                    "linux",
                    "--relay-url",
                    self.relay_url,
                    "--secrets-dir",
                    str(secrets_dir),
                    "--workspace-root",
                    str(ws_root),
                ])
            self.assertEqual(rc, 0)
            code, snap = _http_json("GET", f"{self.relay_url}/devices")
            self.assertEqual(code, 200)
            self.assertTrue(snap["devices"][1]["online"])
            self.assertEqual(snap["devices"][1]["nickname"], "rog")

            daemon = desktop_daemon.StandaloneDesktopDaemon(
                nickname="rog",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url=self.relay_url,
                relay_secret=TEST_SECRET,
                heartbeat_interval_s=1.0,
            )

            # 2. Rename desktop on relay -> daemon heartbeat automatically adopts & persists new nickname
            ren_code, _ = _http_json(
                "POST",
                f"{self.relay_url}/devices/rename",
                {"slot": "desktop", "new_nickname": "rog_g14"},
            )
            self.assertEqual(ren_code, 200)

            hb_out = daemon.send_heartbeat_once()
            self.assertEqual(hb_out["nickname"], "rog_g14")
            self.assertEqual(daemon.nickname, "rog_g14")
            self.assertEqual(daemon.queue_dir, bus_root / "queue" / "rog_g14")
            daemon.registry.reload()
            active_desk = daemon.registry.get_active_device("desktop")
            assert active_desk is not None
            self.assertEqual(active_desk["nickname"], "rog_g14")

            # 3. Disconnect desktop from mobile manager -> daemon pauses queue processing
            _http_json("POST", f"{self.relay_url}/devices/disconnect", {"slot": "desktop"})
            daemon._last_heartbeat_mono = 0.0

            with redirect_stdout(io.StringIO()):
                sealer_cli.main([
                    "dispatch",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--bus-root",
                    str(bus_root),
                    "--target",
                    "rog_g14",
                    "--skip-heartbeat-check",
                    "--task-json",
                    json.dumps({"task_id": "paused-01", "steps": [{"cmd": "desktop.window_list"}]}),
                ])

            paused_res = daemon.process_queue_once()
            self.assertTrue(daemon.disconnected_by_user)
            self.assertEqual(paused_res, [])
            # Task file remains unclaimed while disconnected_by_user is True
            unclaimed = [p for p in daemon.queue_dir.glob("task-*.json") if not p.name.startswith("DONE_")]
            self.assertEqual(len(unclaimed), 1)

            # 4. Run `./chaos-control reconnect-desktop` -> clears disconnect and daemon executes task!
            rec_buf = io.StringIO()
            with redirect_stdout(rec_buf):
                rc_rec = sealer_cli.main([
                    "reconnect-desktop",
                    "--relay-url",
                    self.relay_url,
                    "--secrets-dir",
                    str(secrets_dir),
                ])
            self.assertEqual(rc_rec, 0)
            rec_doc = json.loads(rec_buf.getvalue())
            self.assertTrue(rec_doc["ok"])
            self.assertFalse(rec_doc["disconnected_by_user"])

            daemon._last_heartbeat_mono = 0.0
            resumed_res = daemon.process_queue_once()
            self.assertFalse(daemon.disconnected_by_user)
            self.assertEqual(len(resumed_res), 1)
            self.assertTrue(resumed_res[0]["ok"])
        finally:
            os.environ.clear()
            os.environ.update(saved_env)


class AndroidV31ManifestUiAndBinaryApkTests(unittest.TestCase):
    def test_05_android_manifest_window_insets_chaosterminal_button_and_connected_devices_ui_contract(self) -> None:
        manifest_path = REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml"
        root = ET.parse(manifest_path).getroot()
        self.assertEqual(int(root.attrib.get(f"{ANDROID_NS}versionCode", "0")), 32)
        self.assertEqual(root.attrib.get(f"{ANDROID_NS}versionName", ""), "3.1.0")

        queries_el = root.find("queries")
        self.assertIsNotNone(queries_el, "Missing top-level <queries> in AndroidManifest.xml")
        assert queries_el is not None
        queried_pkgs = {
            p.attrib.get(f"{ANDROID_NS}name", "")
            for p in queries_el.findall("package")
        }
        self.assertIn("io.shafthq.chaosterm.android", queried_pkgs)
        self.assertIn("org.automatest.chaosterminal", queried_pkgs)

        main_java = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
        ).read_text(encoding="utf-8")
        relay_svc_java = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java"
        ).read_text(encoding="utf-8")

        # 1. Verify Android 15/16 targetSdk=35 WindowInsets (systemBars + displayCutout) edge-to-edge fix
        for required_inset_token in (
            "setOnApplyWindowInsetsListener",
            "WindowInsets.Type.systemBars()",
            "WindowInsets.Type.displayCutout()",
            "setClipToPadding(false)",
            "requestApplyInsets()",
            "APPEARANCE_LIGHT_STATUS_BARS",
            "APPEARANCE_LIGHT_NAVIGATION_BARS",
        ):
            self.assertIn(required_inset_token, main_java)

        # 2. Verify conditional Open ChaosTerminal launcher button contract
        for required_ct_token in (
            "resolveChaosTerminalLaunchIntent",
            "io.shafthq.chaosterm.android",
            "org.automatest.chaosterminal",
            "Open ChaosTerminal",
            "FLAG_ACTIVITY_NEW_TASK",
            "Launched ChaosTerminal.",
            "View.GONE",
        ):
            self.assertIn(required_ct_token, main_java)

        # 3. Verify Card 3 Connected Devices & renumbered Card 4 Audit Log + background ExecutorService
        for required_cd_token in (
            "3. Connected Devices",
            "4. Live Gemini RPC Audit Log",
            "Executors.newSingleThreadExecutor()",
            "/devices",
            "/devices/rename",
            "/devices/disconnect",
            "No computer connected yet",
            "Allow Reconnect",
            "^[a-z0-9][a-z0-9_-]{1,23}$",
        ):
            self.assertIn(required_cd_token, main_java)

        # 4. Verify ChaosRelayService device_hello + device_renamed + remote_disconnect event handling
        for required_svc_token in (
            "device_hello",
            "device_renamed",
            "remote_disconnect",
            "Disconnected from mobile device manager.",
        ):
            self.assertIn(required_svc_token, relay_svc_java)

        # 5. Verify CWE-798 Zero-PII gate passes across entire repo
        self.assertEqual(check_zero_pii.audit_repository(REPO_ROOT), [])

    def test_06_full_api35_binary_apk_compilation_dex_zipalign_and_apksigner_v2_v3(self) -> None:
        _ensure_shizuku_jars_if_sdk_present()
        toolchain = sealer_cli._discover_android_toolchain()
        if toolchain is None:
            self.skipTest("Full Android API 35 SDK + Shizuku JARs not installed on this host")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            out_apk = td_p / "dist" / "chaos-control-v3.1.0.apk"

            saved_env = dict(os.environ)
            try:
                os.environ["CHAOS_RELAY_SECRET"] = TEST_SECRET
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = sealer_cli.main([
                        "init-and-seal",
                        "--owner-email",
                        "owner@example.com",
                        "--relay-ws-url",
                        "wss://relay.example.com/ws",
                        "--relay-secret-env",
                        "CHAOS_RELAY_SECRET",
                        "--device-nickname",
                        "s25",
                        "--secrets-dir",
                        str(secrets_dir),
                        "--output",
                        str(out_apk),
                    ])
                self.assertEqual(rc, 0)
            finally:
                os.environ.clear()
                os.environ.update(saved_env)

            self.assertTrue(out_apk.is_file(), "Expected compiled & signed API 35 binary .apk")
            self.assertGreater(out_apk.stat().st_size, 100_000)

            with zipfile.ZipFile(out_apk, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("AndroidManifest.xml", names)
                self.assertIn("classes.dex", names)
                dex_info = zf.getinfo("classes.dex")
                self.assertEqual(dex_info.compress_type, zipfile.ZIP_STORED)

            aapt2_bin = Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "aapt2"
            badging = subprocess.check_output(
                [str(aapt2_bin), "dump", "badging", str(out_apk)],
                text=True,
            )
            self.assertIn("package: name='org.automatest.chaoscontrol'", badging)
            self.assertIn("versionCode='32'", badging)
            self.assertIn("versionName='3.1.0'", badging)
            self.assertIn("targetSdkVersion:'35'", badging)

            xmltree = subprocess.check_output(
                [str(aapt2_bin), "dump", "xmltree", str(out_apk), "--file", "AndroidManifest.xml"],
                text=True,
            )
            self.assertIn("E: queries", xmltree)
            self.assertIn("io.shafthq.chaosterm.android", xmltree)
            self.assertIn("org.automatest.chaosterminal", xmltree)


if __name__ == "__main__":
    unittest.main()
