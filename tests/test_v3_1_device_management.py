#!/usr/bin/env python3
"""
test_v3_1_device_management.py - ChaosControl v3.1.1 (versionCode=33) & Relay v1.3.0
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
import time
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402
from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from scripts import chaos_control as sealer_cli  # noqa: E402
from scripts.ci import check_zero_pii  # noqa: E402
from security import chaos_crypto as cc
from tests._jdk_cache import compile_cached_java  # noqa: E402

TEST_SECRET = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _is_java_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _extract_java_method_body(src: str, sig: str) -> str:
    """Extract the balanced `{...}` body after `sig`, ignoring comments, strings, text blocks, and chars."""
    n = len(src)
    idx = 0
    matched_sig = False
    paren_depth = 0
    open_idx = -1
    depth = 0
    while idx < n:
        if not matched_sig and src.startswith(sig, idx):
            left_ok = (idx == 0) or (not _is_java_ident_char(sig[0])) or (not _is_java_ident_char(src[idx - 1]))
            end_sig = idx + len(sig)
            right_ok = (end_sig == n) or (not _is_java_ident_char(sig[-1])) or (not _is_java_ident_char(src[end_sig]))
            if left_ok and right_ok:
                matched_sig = True
                idx = end_sig
                continue
        ch = src[idx]
        nxt = src[idx + 1] if idx + 1 < n else ""
        if ch == "/" and nxt == "/":
            nl = src.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = src.find("*/", idx + 2)
            if end == -1:
                raise AssertionError(f"Unclosed block comment while parsing method: {sig}")
            idx = end + 2
            continue
        if ch == '"' and src.startswith('"""', idx):
            idx += 3
            # JLS §3.10.6: opening """ must be followed by optional horizontal whitespace and a line terminator.
            while idx < n and src[idx] in (" ", "\t", "\f"):
                idx += 1
            if idx < n and src[idx] == "\r":
                idx += 2 if (idx + 1 < n and src[idx + 1] == "\n") else 1
            elif idx < n and src[idx] == "\n":
                idx += 1
            else:
                raise AssertionError(f"Malformed text block opening delimiter while parsing method: {sig}")
            closed = False
            while idx < n:
                if src[idx] == "\\":
                    if idx + 1 >= n:
                        raise AssertionError(f"Dangling escape in text block while parsing method: {sig}")
                    idx += 2
                    continue
                if src.startswith('"""', idx):
                    # JLS §3.10.6: in a run of 3-5 unescaped quotes, the final 3 terminate the text block.
                    q_end = idx + 3
                    while q_end < n and src[q_end] == '"' and (q_end - idx) < 5:
                        q_end += 1
                    idx = q_end
                    closed = True
                    break
                idx += 1
            if not closed:
                raise AssertionError(f"Unclosed text block while parsing method: {sig}")
            continue
        if ch == '"':
            idx += 1
            closed = False
            while idx < n:
                c = src[idx]
                if c in ("\n", "\r"):
                    raise AssertionError(f"Unclosed string literal before newline while parsing method: {sig}")
                if c == "\\":
                    if idx + 1 >= n or src[idx + 1] in ("\n", "\r"):
                        raise AssertionError(f"Invalid escape in string literal while parsing method: {sig}")
                    idx += 2
                    continue
                if c == '"':
                    idx += 1
                    closed = True
                    break
                idx += 1
            if not closed:
                raise AssertionError(f"Unclosed string literal while parsing method: {sig}")
            continue
        if ch == "'":
            idx += 1
            closed = False
            while idx < n:
                c = src[idx]
                if c in ("\n", "\r"):
                    raise AssertionError(f"Unclosed char literal before newline while parsing method: {sig}")
                if c == "\\":
                    if idx + 1 >= n or src[idx + 1] in ("\n", "\r"):
                        raise AssertionError(f"Invalid escape in char literal while parsing method: {sig}")
                    idx += 2
                    continue
                if c == "'":
                    idx += 1
                    closed = True
                    break
                idx += 1
            if not closed:
                raise AssertionError(f"Unclosed char literal while parsing method: {sig}")
            continue
        if matched_sig:
            if open_idx == -1:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif ch == ";" and paren_depth == 0:
                    raise AssertionError(f"Bodyless method declaration: {sig}")
                elif ch == "{":
                    open_idx = idx
                    depth = 1
            else:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return src[open_idx : idx + 1]
        idx += 1
    if not matched_sig:
        raise ValueError(f"Method signature not found: {sig}")
    raise AssertionError(f"Unclosed method: {sig}")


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
        "User-Agent": relay.DEFAULT_USER_AGENT,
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
    query: str = "?role=phone&slot=mobile&nickname=phone&platform=android",
    auth_nickname: str = "phone",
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
        "device": "Android GenericPhone",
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
            "nickname": authed_msg.get("nickname") or auth_nickname or "phone",
            "platform": "android",
            "device": "Android GenericPhone",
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
                req = urllib.request.Request(url, headers={"User-Agent": relay.DEFAULT_USER_AGENT})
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
        if hasattr(relay, "_shutdown_relay_state"):
            await relay._shutdown_relay_state(self.state)
        self._td.cleanup()

    async def test_01_relay_v1_3_devices_presence_45s_heartbeat_expiry_and_state_persistence(self) -> None:
        # Unauthenticated GET /devices rejected with 401
        code_unauth, _ = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices", None, "bad")
        self.assertEqual(code_unauth, 401)

        # Initial snapshot: mobile offline ('phone'), desktop unpaired/offline
        code, snap0 = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(code, 200)
        self.assertTrue(snap0["ok"])
        self.assertEqual(snap0["relay_version"], relay.RELAY_VERSION)
        self.assertEqual(snap0["protocol_version"], "1.3.0")
        mob0, desk0 = snap0["devices"]
        self.assertEqual(mob0["slot"], "mobile")
        self.assertEqual(mob0["nickname"], "phone")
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
        for _ in range(50):
            _, snap_ping = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
            if snap_ping["devices"][0].get("last_seen_ms") == self.fake_now_ms:
                break
            await asyncio.sleep(0)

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
                "nickname": "workstation",
                "platform": "linux",
                "device_id": "dev-desktop-test01",
                "capabilities": ["desktop-ui", "browser", "cli-scoped"],
            },
        )
        self.assertEqual(hb_code, 200)
        self.assertTrue(hb_res["ok"])
        self.assertFalse(hb_res["disconnected_by_user"])
        self.assertEqual(hb_res["nickname"], "workstation")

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
        self.assertEqual(reloaded_devs[1]["nickname"], "workstation")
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
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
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
            {"slot": "mobile", "new_nickname": "workstation"},
        )
        self.assertEqual(c409, 409)

        # Valid mobile rename -> pushes WS event frame + preserves normal RPC traffic
        c200, ren_mob = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "mobile", "new_nickname": "android_phone"},
        )
        self.assertEqual(c200, 200)
        self.assertEqual(ren_mob["devices"][0]["nickname"], "android_phone")

        for _ in range(50):
            if events:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(
            events[0],
            {"event": "device_renamed", "slot": "mobile", "nickname": "android_phone"},
        )

        # Verify RPC immediately after event frame still succeeds cleanly
        rpc_code, rpc_res = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "ping"}
        )
        self.assertEqual(rpc_code, 200)
        self.assertTrue(rpc_res["ok"])

        # Reconnect mobile sending stale nickname 'phone' (no override) -> server's 'android_phone' wins!
        writer.close()
        for _ in range(50):
            if not self.state.is_mobile_online():
                break
            await asyncio.sleep(0)
        _, writer2, phone_task2, authed2 = await _connect_v31_mock_phone(
            "127.0.0.1",
            self.port,
            TEST_SECRET,
            query="?role=phone&slot=mobile&nickname=phone&platform=android",
            auth_nickname="phone",
            send_device_hello=True,
        )
        self.bg_tasks.append(phone_task2)
        self.assertEqual(authed2.get("nickname"), "android_phone")
        for _ in range(50):
            if self.state.is_mobile_online():
                break
            await asyncio.sleep(0)
        _, snap_after = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(snap_after["devices"][0]["nickname"], "android_phone")
        writer2.close()

        # Rename desktop from mobile manager -> propagated back on next desktop heartbeat!
        c_desk, ren_desk = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "desktop", "new_nickname": "workstation_alt"},
        )
        self.assertEqual(c_desk, 200)
        self.assertEqual(ren_desk["devices"][1]["nickname"], "workstation_alt")

        hb_code2, hb_res2 = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
        )
        self.assertEqual(hb_code2, 200)
        self.assertEqual(hb_res2["nickname"], "workstation_alt")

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
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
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
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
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
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
        )
        self.assertEqual(hb_ok_code, 200)
        self.assertFalse(hb_ok["disconnected_by_user"])
        self.assertTrue(hb_ok["online"])

        # 3. WS reconnect WITHOUT ?reconnect=1 while disconnected_by_user=True is rejected
        #    without clearing the flag or replacing an existing writer.
        async def _ws_auth_once(query: str, slot: str = "mobile") -> dict[str, Any]:
            r, w = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                key = base64.b64encode(b"v31-reconn-key16").decode("ascii")
                req = (
                    f"GET /ws{query} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                )
                w.write(req.encode("ascii"))
                await w.drain()
                status_line = (await r.readline()).decode("ascii")
                self.assertIn("101", status_line)
                while (await r.readline()) not in (b"\r\n", b"\n", b""):
                    pass
                _, _, raw_ch = await relay._ws_read_frame(r)
                nonce = json.loads(raw_ch.decode("utf-8"))["nonce"]
                sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
                w.write(_ws_client_frame(0x1, json.dumps({
                    "type": "auth",
                    "hmac": sig,
                    "slot": slot,
                    "platform": "android" if slot == "mobile" else "linux",
                    "nickname": "phone" if slot == "mobile" else "workstation",
                }).encode("utf-8")))
                await w.drain()
                _, _, raw_resp = await relay._ws_read_frame(r)
                return json.loads(raw_resp.decode("utf-8"))
            finally:
                w.close()
                await w.wait_closed()

        sentinel = object()
        self.state.phone_writer = sentinel  # type: ignore[assignment]
        try:
            blocked_ws = await _ws_auth_once("?role=phone&slot=mobile&nickname=phone&platform=android")
            self.assertEqual(blocked_ws, {"event": "remote_disconnect", "slot": "mobile", "reason": "disconnected_by_user"})  # assert-justified: exact match restored with standalone reason field
            self.assertTrue(self.state.devices["mobile"]["disconnected_by_user"])
            self.assertIs(self.state.phone_writer, sentinel)
        finally:
            self.state.phone_writer = None

        # 4. WS reconnect WITH ?reconnect=1 clears disconnected_by_user and authenticates.
        _, _, reconnected_task, authed_rec = await _connect_v31_mock_phone(
            "127.0.0.1",
            self.port,
            TEST_SECRET,
            query="?role=phone&slot=mobile&nickname=phone&platform=android&reconnect=1",
        )
        self.bg_tasks.append(reconnected_task)
        self.assertEqual(authed_rec.get("type"), "authed")
        self.assertFalse(self.state.devices["mobile"]["disconnected_by_user"])
        self.assertTrue(self.state.is_mobile_online())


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
                    "workstation",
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
            self.assertEqual(snap["devices"][1]["nickname"], "workstation")

            daemon = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url=self.relay_url,
                relay_secret=TEST_SECRET,
                heartbeat_interval_s=1.0,
            )
            # Keep test deterministic on headless CI runners lacking AT-SPI2 / GUI session.
            daemon.executor.ui_adapter._runner = lambda _argv, stdin_text=None: {
                "returncode": 0,
                "stdout": json.dumps({"ok": True, "windows": [{"app": "Code", "title": "Main"}]}),
                "stderr": "",
            }

            # 2. Rename desktop on relay -> daemon heartbeat automatically adopts & persists new nickname
            ren_code, _ = _http_json(
                "POST",
                f"{self.relay_url}/devices/rename",
                {"slot": "desktop", "new_nickname": "workstation_pro"},
            )
            self.assertEqual(ren_code, 200)

            hb_out = daemon.send_heartbeat_once()
            self.assertEqual(hb_out["nickname"], "workstation_pro")
            self.assertEqual(daemon.nickname, "workstation_pro")
            self.assertEqual(daemon.queue_dir, bus_root / "queue" / "workstation_pro")
            daemon.registry.reload()
            active_desk = daemon.registry.get_active_device("desktop")
            assert active_desk is not None
            self.assertEqual(active_desk["nickname"], "workstation_pro")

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
                    "workstation_pro",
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

            # 5. Mid-interval disconnect race (WITHOUT resetting _last_heartbeat_mono):
            #    fresh pre-claim heartbeat probe MUST detect remote disconnect and block claim!
            daemon.heartbeat_interval_s = 60.0
            daemon._last_heartbeat_mono = time.monotonic()
            daemon.disconnected_by_user = False
            _http_json("POST", f"{self.relay_url}/devices/disconnect", {"slot": "desktop"})
            with redirect_stdout(io.StringIO()):
                sealer_cli.main([
                    "dispatch",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--bus-root",
                    str(bus_root),
                    "--target",
                    "workstation_pro",
                    "--skip-heartbeat-check",
                    "--task-json",
                    json.dumps({"task_id": "race-mid-interval-01", "steps": [{"cmd": "desktop.window_list"}]}),
                ])
            race_res = daemon.process_queue_once()
            self.assertEqual(race_res, [])
            self.assertTrue(daemon.disconnected_by_user)
            unclaimed_race = [
                p for p in daemon.queue_dir.glob("task-race-mid-interval-01.json")
                if not p.name.startswith("DONE_")
            ]
            self.assertEqual(len(unclaimed_race), 1)

            # 6. Pre-claim heartbeat failure (relay unreachable) fails closed with zero task claims
            daemon.disconnected_by_user = False
            daemon._last_heartbeat_mono = time.monotonic()
            with mock.patch.object(
                daemon,
                "send_heartbeat_once",
                return_value={"ok": False, "error": "relay unreachable"},
            ):
                fail_res = daemon.process_queue_once()
            self.assertEqual(fail_res, [])
            self.assertEqual(len(list(daemon.queue_dir.glob("task-race-mid-interval-01.json"))), 1)

            # 7. Unresolved _pending_reconnect fails closed even if heartbeat_interval has not elapsed
            daemon._pending_reconnect = True
            daemon._last_heartbeat_mono = time.monotonic()
            with mock.patch.object(
                daemon,
                "send_heartbeat_once",
                return_value={"ok": False, "error": "timeout"},
            ):
                rec_fail_res = daemon.process_queue_once()
            self.assertEqual(rec_fail_res, [])
            self.assertTrue(daemon._pending_reconnect)
            self.assertEqual(len(list(daemon.queue_dir.glob("task-race-mid-interval-01.json"))), 1)
        finally:
            os.environ.clear()
            os.environ.update(saved_env)


class AndroidV31ManifestUiAndBinaryApkTests(unittest.TestCase):
    def test_05_android_manifest_window_insets_chaosterminal_button_and_connected_devices_ui_contract(self) -> None:
        manifest_path = REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml"
        root = ET.parse(manifest_path).getroot()
        self.assertEqual(int(root.attrib.get(f"{ANDROID_NS}versionCode", "0")), APP_VERSION_CODE)
        self.assertGreaterEqual(APP_VERSION_CODE, 36)
        self.assertEqual(root.attrib.get(f"{ANDROID_NS}versionName", ""), APP_VERSION)
        self.assertGreaterEqual(tuple(int(x) for x in APP_VERSION.split(".")), (4, 0, 1))

        queries_el = root.find("queries")
        self.assertIsNotNone(queries_el, "Fleet App Updater <queries> block required (#438)")
        queried_pkgs = {
            p.attrib.get(f"{ANDROID_NS}name", "")
            for p in queries_el.findall("package")
        }
        self.assertEqual(
            queried_pkgs,
            {
                "io.shafthq.chaosterm.android",
                "com.automatest.chaoshub",
                "org.automatest.chaosvr",
            },
            "Manifest <queries> must contain strictly the 3 sibling Chaos fleet apps (#438)",
        )
        activity_names = {
            a.attrib.get(f"{ANDROID_NS}name", "")
            for a in root.findall("./application/activity")
        }
        self.assertNotIn(".LocalHostTerminalActivity", activity_names)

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

        # 2. Verify ChaosTerminal launcher & local/remote terminal UI removed (#315)
        local_term_path = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/LocalHostTerminalActivity.java"
        )
        self.assertFalse(local_term_path.exists(), "LocalHostTerminalActivity.java must be deleted (#315)")
        for removed_tok in (
            "openChaosTerminalBtn",
            "resolveChaosTerminalLaunchIntent",
            "refreshChaosTerminalButton",
            "launchChaosTerminalIfInstalled",
            "styleChaosTerminalButton",
            "CHAOSTERM_PKG_PRIMARY",
            "CHAOSTERM_PKG_FALLBACK",
            "io.shafthq.chaosterm.android",
            "org.automatest.chaosterminal",
            "Open ChaosTerminal",
            "localTerminalBtn",
            "openLocalHostTerminal",
            "Local Terminal",
            "LocalHostTerminalActivity",
            "Remote Terminal",
            "launchRemoteTerminalForPeer",
            "wsUrlInput",
            "secretInput",
            ", and terminals.",
        ):
            self.assertNotIn(removed_tok, main_java)

        # 2b. Verify expandable read-only Advanced section with masked secret status (#315)
        for required_adv_token in (
            "private boolean advancedExpanded = false;",
            "advancedSyncedContainer.setVisibility(View.GONE);",
            "Advanced ▸",
            "Advanced ▾",
            '"Collapsed"',
            '"Expanded"',
            "setStateDescription",
            "setContentDescription",
            "info.setClassName(Button.class.getName());",
            "RippleDrawable",
            "withAlpha(p.textPrimary, p.dark ? 0x33 : 0x1F)",
            "advancedToggleView.setBackground(",
            "advancedSyncedContainer",
            "makeReadOnlyValueText",
            "private TextView wsUrlValueView;",
            "private TextView secretStatusValueView;",
            "private TextView vaultIdentityValueView;",
            "private TextView deviceIdentityValueView;",
            "Relay WebSocket URL",
            "Pairing Secret (HMAC-SHA256)",
            "Configured (256-bit HMAC)",
            "Not configured",
            "E2EE Vault & Owner Identity",
            "Device Slot & Nickname",
            "Paste Vault JSON",
            "refreshAdvancedSyncedFields",
            "formatSecretStatus",
            "formatVaultIdentity",
            "formatDeviceIdentity",
            "and live screen mirroring.",
        ):
            self.assertIn(required_adv_token, main_java)

        # Structural check: Card 2 contains zero EditText / makeInput widgets
        card2_start = main_java.index("// Card 2: Agent Cloud Relay Pairing")
        card2_end = main_java.index("// Card 3: Fleet Devices & Connections", card2_start)
        card2_src = main_java[card2_start:card2_end]
        self.assertNotIn("EditText", card2_src)
        self.assertNotIn("makeInput(", card2_src)

        # Structural check: secret/vault formatters never echo raw key material
        sec_fmt = _extract_java_method_body(main_java, "private static String formatSecretStatus(")
        self.assertIn("== 64", sec_fmt)
        self.assertIn('"Configured (256-bit HMAC)"', sec_fmt)
        self.assertIn('"Configured (HMAC)"', sec_fmt)
        self.assertIn('"Not configured"', sec_fmt)
        self.assertIn('return "Not configured";', sec_fmt)
        self.assertIn(
            'return secretHex.trim().length() == 64 ? "Configured (256-bit HMAC)" : "Configured (HMAC)";',
            sec_fmt,
        )
        self.assertEqual(sec_fmt.count("return "), 2)
        self.assertNotIn("return secretHex;", sec_fmt)
        self.assertNotIn("+ secretHex", sec_fmt)

        vault_fmt = _extract_java_method_body(main_java, "private static String formatVaultIdentity(")
        self.assertNotIn("e2eeKeyHex", vault_fmt)
        self.assertNotIn("secretHex", vault_fmt)

        kid_fn = _extract_java_method_body(main_java, "private static String computeOwnerKidPrefix(")
        self.assertIn("Base64.getDecoder().decode", kid_fn)
        self.assertIn('MessageDigest.getInstance("SHA-256")', kid_fn)
        self.assertIn("SealedConfig.toLowerHex(digest), 12", kid_fn)

        dev_fmt = _extract_java_method_body(main_java, "private static String formatDeviceIdentity(")
        self.assertIn("isConfiguredValue(spki)", dev_fmt)

        adv_refresh = _extract_java_method_body(main_java, "private void refreshAdvancedSyncedFields(")
        self.assertIn("formatSecretStatus(cfg.secretHex())", adv_refresh)
        self.assertIn("formatVaultIdentity(cfg)", adv_refresh)
        self.assertIn("formatDeviceIdentity(cfg)", adv_refresh)
        self.assertNotIn("secretStatusValueView.setText(cfg.secretHex()", adv_refresh)

        # 3. Verify Card 3 Connected Devices & renumbered Card 4 Audit Log + background ExecutorService
        for required_cd_token in (
            "3. Fleet Devices & Connections",
            "4. Live Agent RPC Audit Log",
            "Executors.newSingleThreadExecutor()",
            "/devices",
            "/devices/rename",
            "/devices/disconnect",
            "No computer connected yet",
            "Allow Reconnect",
            "^[a-z0-9][a-z0-9_-]{1,23}$",
        ):
            self.assertIn(required_cd_token, main_java)

        # 4. Verify ChaosRelayService delegates to RelayReconnectStateMachine + handles v1.3.0 events
        for required_svc_token in (
            "device_hello",
            "device_renamed",
            "remote_disconnect",
            "Disconnected from mobile device manager.",
            "reconnectState",
            "consumeAuthedSessionDurationMs",
            "nextAttemptAfterSession",
            "computeReconnectBackoffMs",
            "&reconnect=1",
            "stopSelf(plan.stopStartId)",
        ):
            self.assertIn(required_svc_token, relay_svc_java)
        loop_try_body = relay_svc_java.split("long authedSessionMs = 0L;")[1].split("finally {")[0]
        self.assertNotIn("attempt = 0", loop_try_body)

        # 5. Verify CWE-798 Zero-PII gate passes across entire repo
        self.assertEqual(check_zero_pii.audit_repository(REPO_ROOT), [])

    def test_05b_relay_reconnect_state_machine_and_swipe_validator_pure_jdk17(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK 17 (javac/java) not available")
        pkg_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        harness_src = """package org.automatest.chaoscontrol;
import java.util.*;
public class ReconnectAndSwipeHarness {
    private static void eq(Object a, Object b, String msg) {
        if (!Objects.equals(a, b)) throw new AssertionError(msg + ": got=" + a + " expected=" + b);
    }
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    public static void main(String[] args) {
        // 1. ?reconnect=1 retained across failed connect retries until matching authed
        RelayReconnectStateMachine sm = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision d1 = sm.onActionStart(true, 10);
        ok(d1.shouldStartLoop && d1.explicitReconnectPending, "start arms reconnect");
        Thread t1 = new Thread("t1");
        ok(sm.onLoopThreadCreated(t1, d1.loopGen), "register t1");
        RelayReconnectStateMachine.ConnectParams c1 = sm.beginConnectAttempt();
        ok(c1.sendReconnect && c1.authReconnectGen == d1.explicitReconnectGen, "attempt 1 sends reconnect");
        Object s1 = new Object();
        ok(sm.onSocketCreated(t1, s1), "s1 created");
        ok(sm.onLoopIterationExit(s1) == s1, "s1 failed exit");
        RelayReconnectStateMachine.ConnectParams c2 = sm.beginConnectAttempt();
        ok(c2.sendReconnect && c2.authReconnectGen == d1.explicitReconnectGen, "retry retains reconnect=1");
        Object s2 = new Object();
        ok(sm.onSocketCreated(t1, s2), "s2 created");
        // Late authed for failed s1 with same gen must NOT clear reconnect flag while s2 is unauthed
        sm.onAuthed(s1, c2.authReconnectGen);
        ok(sm.isExplicitReconnectPending(), "stale s1 authed must not clear flag for active s2");
        eq(sm.authedSocket(), null, "stale s1 must not become authedSocket");
        sm.onAuthed(s2, c2.authReconnectGen);
        ok(!sm.isExplicitReconnectPending(), "matching authed clears reconnect");
        eq(sm.authedSocket(), s2, "s2 authed");

        // 2. Redundant ACTION_START on already-authenticated socket does NOT arm reconnect
        RelayReconnectStateMachine.StartDecision dRed = sm.onActionStart(true, 11);
        ok(!dRed.shouldStartLoop && !dRed.explicitReconnectPending, "redundant start keeps flag cleared");

        // 3. Stale authed after atomic stop/start does NOT clear newer explicitReconnectPending
        long oldGen = c2.authReconnectGen;
        RelayReconnectStateMachine.StopPlan stop1 = sm.onStopEverything();
        ok(stop1.shouldProceed && stop1.socketToClose == s2 && stop1.threadToInterrupt == t1, "stop1 atomic close+interrupt");
        ok(!sm.onSocketCreated(t1, new Object()), "stopped loop cannot attach socket");
        RelayReconnectStateMachine.StartDecision d2 = sm.onActionStart(true, 12);
        ok(d2.shouldStartLoop && d2.explicitReconnectPending, "restart re-arms reconnect");
        ok(!sm.onLoopThreadCreated(t1, d1.loopGen), "stale loopGen ABA rejected");
        Thread t2 = new Thread("t2");
        ok(sm.onLoopThreadCreated(t2, d2.loopGen), "register t2");
        Object s3 = new Object();
        ok(sm.onSocketCreated(t2, s3), "s3 created");
        sm.onAuthed(s2, oldGen);
        ok(sm.isExplicitReconnectPending(), "stale authed must not clear newer flag");
        eq(sm.authedSocket(), null, "stale authed must not overwrite authedSocket");

        // 4. remote_disconnect on superseded socket is ignored
        RelayReconnectStateMachine.DisconnectPlan ign = sm.onRemoteDisconnect(s2);
        ok(!ign.shouldStop && sm.isRunning(), "superseded disconnect ignored");

        // 5. ACTION_START racing remote_disconnect clears stale socket/thread atomically & fences stale thread BEFORE t3 registers
        ok(sm.isActiveSocket(t2, s3), "s3 active before disconnect");
        RelayReconnectStateMachine.DisconnectPlan disc = sm.onRemoteDisconnect(s3);
        ok(disc.shouldStop && disc.stopStartId == 12 && disc.socketToClose == s3 && disc.threadToInterrupt == t2, "active disconnect returns s3+t2 atomically");
        RelayReconnectStateMachine.StartDecision d3 = sm.onActionStart(true, 13);
        ok(d3.shouldStartLoop && d3.explicitReconnectPending, "restart after disconnect starts new loop");
        // Duplicate remote_disconnect or late authed for s3 before s4 attaches must NOT affect new session
        ok(!sm.onRemoteDisconnect(s3).shouldStop && sm.isRunning(), "duplicate remote_disconnect(s3) rejected");
        sm.onAuthed(s3, oldGen);
        eq(sm.authedSocket(), null, "late authed(s3) must not populate authedSocket");
        ok(sm.isExplicitReconnectPending(), "late authed(s3) must keep reconnect pending");
        ok(!sm.isCurrentLoop(t2), "t2 fenced out before t3 registers");
        ok(!sm.isActiveSocket(t2, s3), "s3 no longer active");
        ok(!sm.onLoopExit(t2), "t2 cannot clobber DISCONNECTED before t3 registers");
        sm.onConfigMissing(t2);
        ok(sm.isRunning(), "t2 onConfigMissing cannot stop new loop before t3 registers");
        ok(!sm.prepareStopForSocket(s3, disc.disconnectGen).shouldProceed, "stale stop blocked by gen");
        ok(!sm.isCurrentGeneration(disc.disconnectGen), "stale gen rejected");
        Thread t3 = new Thread("t3");
        ok(sm.onLoopThreadCreated(t3, d3.loopGen), "register t3");
        Object s4 = new Object();
        ok(sm.onSocketCreated(t3, s4), "s4 created");
        sm.onAuthed(s4, d3.explicitReconnectGen);
        ok(!sm.isExplicitReconnectPending(), "s4 authed clears reconnect");
        // Non-explicit sticky restart records latestStartId without arming explicitReconnectPending
        RelayReconnectStateMachine.StartDecision dSticky = sm.onActionStart(false, 99);
        ok(!dSticky.shouldStartLoop && !dSticky.explicitReconnectPending, "sticky start leaves reconnect clear");
        ok(!sm.prepareStopForSocket(s3, dSticky.explicitReconnectGen).shouldProceed, "prepareStop mismatched socket rejected");
        RelayReconnectStateMachine.StopPlan matchStop = sm.prepareStopForSocket(s4, dSticky.explicitReconnectGen);
        ok(matchStop.shouldProceed && matchStop.socketToClose == s4 && matchStop.threadToInterrupt == t3, "prepareStop matching socket succeeds");
        ok(!sm.onLoopExit(t3) && !sm.isCurrentLoop(t3), "post-stop t3 fenced out");

        // 6. Stop before loopThread registered prevents thread start
        RelayReconnectStateMachine sm2 = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision sm2d1 = sm2.onActionStart(true, 1);
        ok(sm2d1.shouldStartLoop, "sm2 start");
        ok(sm2.onStopEverything().shouldProceed, "sm2 stop");
        ok(!sm2.onLoopThreadCreated(new Thread("late"), sm2d1.loopGen), "late loop thread blocked");

        // 6b. Bounded reconnect backoff (1s..120s ±25% jitter) + auth-gated 15s session reset + overflow/NaN guards (#327/#367)
        eq(RelayReconnectStateMachine.nextAttemptAfterSession(4, 15_000L), 0, "stable 15s session resets attempt");
        eq(RelayReconnectStateMachine.nextAttemptAfterSession(4, 14_999L), 5, "short session increments attempt");
        eq(RelayReconnectStateMachine.nextAttemptAfterSession(-5, 100L), 1, "negative attempt normalizes to 1");
        eq(RelayReconnectStateMachine.nextAttemptAfterSession(Integer.MAX_VALUE, 100L), Integer.MAX_VALUE, "attempt saturates");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(0, 0.0d), 1_000L, "attempt 0 min backoff clamped at 1s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(0, 0.5d), 1_000L, "attempt 0 nominal backoff");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(0, 1.0d), 1_250L, "attempt 0 max jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(1, 0.0d), 1_500L, "attempt 1 lower jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(1, 0.5d), 2_000L, "attempt 1 base backoff");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(3, 1.0d), 10_000L, "attempt 3 max jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(4, 0.5d), 15_000L, "attempt 4 nominal 15s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(5, 0.0d), 22_500L, "attempt 5 lower jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(5, 0.5d), 30_000L, "attempt 5 nominal 30s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(5, 1.0d), 37_500L, "attempt 5 upper jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(6, 0.5d), 60_000L, "attempt 6 nominal 60s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(7, 0.0d), 90_000L, "attempt 7 lower jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(7, 0.5d), 120_000L, "attempt 7 nominal 120s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(7, 1.0d), 120_000L, "attempt 7 capped at 120s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(Integer.MAX_VALUE, 0.0d), 90_000L, "max int lower jitter");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(Integer.MAX_VALUE, 1.0d), 120_000L, "max int capped at 120s");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(Integer.MIN_VALUE, 0.0d), 1_000L, "min int clamped safely");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(2, Double.NaN), 4_000L, "NaN jitter defaults to 0.5 nominal");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(2, Double.POSITIVE_INFINITY), 4_000L, "Inf jitter defaults to 0.5 nominal");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(2, -1.0d), 3_000L, "negative jitter clamped to 0 (-25%)");
        eq(RelayReconnectStateMachine.computeReconnectBackoffMs(2, 9.0d), 5_000L, "oversized jitter clamped to 1 (+25%)");
        // Auth-gated session duration: unauthed slow connect (>5s) must return 0L and NOT reset attempt
        RelayReconnectStateMachine smDur = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision sdDur = smDur.onActionStart(true, 7);
        Thread tDur = new Thread("tDur");
        ok(smDur.onLoopThreadCreated(tDur, sdDur.loopGen), "register tDur");
        Object sDur = new Object();
        ok(smDur.onSocketCreated(tDur, sDur), "sDur created");
        eq(smDur.consumeAuthedSessionDurationMs(sDur, 12_000_000_000L), 0L, "unauthed timeout returns 0ms");
        smDur.onAuthed(sDur, sdDur.explicitReconnectGen, -1_000_000_000L);
        eq(smDur.consumeAuthedSessionDurationMs(new Object(), 10_000_000_000L), 0L, "stale socket returns 0ms");
        eq(smDur.consumeAuthedSessionDurationMs(sDur, -400_000_000L), 600L, "short authed session reports 600ms");
        eq(smDur.consumeAuthedSessionDurationMs(sDur, 10_000_000_000L), 0L, "double consume returns 0ms");
        smDur.onAuthed(sDur, sdDur.explicitReconnectGen, 1_000_000_000L);
        eq(smDur.consumeAuthedSessionDurationMs(sDur, 6_000_000_000L), 5_000L, "stable authed session reports 5000ms");
        smDur.onAuthed(sDur, sdDur.explicitReconnectGen, 1_000_000_000L);
        smDur.onLoopIterationExit(sDur);
        eq(smDur.consumeAuthedSessionDurationMs(sDur, 10_000_000_000L), 0L, "loop exit clears authed timestamp");
        // Wrap-around across Long.MAX_VALUE -> Long.MIN_VALUE and null/lifecycle clears
        Object sWrap = new Object();
        ok(smDur.onSocketCreated(tDur, sWrap), "sWrap created");
        smDur.onAuthed(sWrap, sdDur.explicitReconnectGen, Long.MAX_VALUE - 1_000_000_000L);
        eq(smDur.consumeAuthedSessionDurationMs(sWrap, Long.MIN_VALUE + 4_000_000_000L), 5_000L, "nanoTime wrap-safe 5000ms");
        smDur.onAuthed(sWrap, sdDur.explicitReconnectGen, 1_000_000_000L);
        ok(smDur.onSocketCreated(tDur, new Object()), "replacement socket clears authed timestamp");
        eq(smDur.consumeAuthedSessionDurationMs(sWrap, 10_000_000_000L), 0L, "replaced socket duration 0ms");
        smDur.onStopEverything();
        smDur.onAuthed(null, sdDur.explicitReconnectGen, 1_000_000_000L);
        eq(smDur.consumeAuthedSessionDurationMs(null, 10_000_000_000L), 0L, "null socket never marks authed");
        RelayReconnectStateMachine smClr = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision sdClr = smClr.onActionStart(true, 8);
        Thread tClr = new Thread("tClr");
        ok(smClr.onLoopThreadCreated(tClr, sdClr.loopGen), "register tClr");
        Object sClr = new Object();
        ok(smClr.onSocketCreated(tClr, sClr), "sClr created");
        smClr.onAuthed(sClr, sdClr.explicitReconnectGen, 1_000_000_000L);
        smClr.onRemoteDisconnect(sClr);
        eq(smClr.consumeAuthedSessionDurationMs(sClr, 10_000_000_000L), 0L, "remoteDisconnect clears authed timestamp");
        RelayReconnectStateMachine.StartDecision sdClr2 = smClr.onActionStart(true, 9);
        Thread tClr2 = new Thread("tClr2");
        ok(smClr.onLoopThreadCreated(tClr2, sdClr2.loopGen), "register tClr2");
        Object sClr2 = new Object();
        ok(smClr.onSocketCreated(tClr2, sClr2), "sClr2 created");
        smClr.onAuthed(sClr2, sdClr2.explicitReconnectGen, 1_000_000_000L);
        ok(smClr.prepareStopForSocket(sClr2, sdClr2.explicitReconnectGen).shouldProceed, "prepareStop succeeds");
        eq(smClr.consumeAuthedSessionDurationMs(sClr2, 10_000_000_000L), 0L, "prepareStop clears authed timestamp");

        // 7. SwipeValidator shared & boundary checks
        Map<String, Object> okSwipe = new HashMap<>();
        okSwipe.put("dx", 0); okSwipe.put("dy", 200); okSwipe.put("duration_ms", 250L);
        eq(SwipeValidator.validateReadOnlySwipe(okSwipe, "INVESTIGATE"), null, "valid swipe");
        Map<String, Object> shortSwipe = new HashMap<>();
        shortSwipe.put("dx", 10); shortSwipe.put("dy", 10); shortSwipe.put("duration_ms", 250L);
        ok(SwipeValidator.validateReadOnlySwipe(shortSwipe, "recovery_nav").contains("recovery_nav"), "short swipe ctx");
        Map<String, Object> boolDur = new HashMap<>();
        boolDur.put("dx", 0); boolDur.put("dy", 200); boolDur.put("duration_ms", Boolean.TRUE);
        ok(SwipeValidator.validateReadOnlySwipe(boolDur, "INVESTIGATE") != null, "bool duration rejected");
        Map<String, Object> fracDur = new HashMap<>();
        fracDur.put("dx", 0); fracDur.put("dy", 200); fracDur.put("duration_ms", 180.5);
        ok(SwipeValidator.validateReadOnlySwipe(fracDur, "INVESTIGATE") != null, "frac duration rejected");
        Map<String, Object> negDur = new HashMap<>();
        negDur.put("dx", 0); negDur.put("dy", 200); negDur.put("duration_ms", -200);
        ok(SwipeValidator.validateReadOnlySwipe(negDur, "INVESTIGATE") != null, "neg duration rejected");
        Map<String, Object> nanCoord = new HashMap<>();
        nanCoord.put("x1", "NaN"); nanCoord.put("y1", 0); nanCoord.put("x2", 200); nanCoord.put("y2", 0); nanCoord.put("duration_ms", 250);
        ok(SwipeValidator.validateReadOnlySwipe(nanCoord, "INVESTIGATE") != null, "NaN coord rejected");
        Map<String, Object> ovf = new HashMap<>();
        ovf.put("x1", -1e308); ovf.put("y1", 0); ovf.put("x2", 1e308); ovf.put("y2", 0); ovf.put("duration_ms", 250);
        ok(SwipeValidator.validateReadOnlySwipe(ovf, "INVESTIGATE") != null, "overflow delta rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(" 42 ", true), Long.valueOf(42L), "trimmed ASCII int");
        eq(SwipeValidator.parseStrictIntegralLongOrNull("+42", true), null, "plus prefix rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull("1e2", true), null, "sci notation string rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull("9223372036854775808", true), null, "MAX+1 string rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull("-9223372036854775809", true), null, "MIN-1 string rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull("\\u0661\\u0662", true), null, "non-ASCII digits rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(new java.math.BigDecimal("180.0"), false), Long.valueOf(180L), "exact BigDecimal");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(new java.math.BigDecimal("180.5"), false), null, "inexact BigDecimal");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(new java.math.BigDecimal("1e1000"), false), null, "huge BigDecimal rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(java.math.BigInteger.valueOf(180L), false), Long.valueOf(180L), "exact BigInteger");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(java.math.BigInteger.valueOf(Long.MAX_VALUE).add(java.math.BigInteger.ONE), false), null, "huge BigInteger rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull(0x1.0p63, false), null, "2^63 double rejected");
        eq(SwipeValidator.parseStrictIntegralLongOrNull((double) Long.MIN_VALUE, false), Long.valueOf(Long.MIN_VALUE), "MIN_VALUE double ok");
        System.out.println("PURE_JDK_HELPERS_OK");
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = td_p / "cls"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            h_file = src_dir / "ReconnectAndSwipeHarness.java"
            h_file.write_text(harness_src, encoding="utf-8")
            cls_dir = compile_cached_java(
                [
                    pkg_dir / "RelayReconnectStateMachine.java",
                    pkg_dir / "SwipeValidator.java",
                    h_file,
                ],
                extra_args=("-encoding", "UTF-8"),
            )
            self.assertTrue((cls_dir / "org/automatest/chaoscontrol/ReconnectAndSwipeHarness.class").is_file())
            rp = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.ReconnectAndSwipeHarness"],
                capture_output=True, text=True,
            )
            self.assertEqual(rp.returncode, 0, rp.stderr)
            self.assertIn("PURE_JDK_HELPERS_OK", rp.stdout)

    def test_05c_extract_java_method_body_ignores_braces_in_comments_and_literals(self) -> None:
        sample = '''
        // private String demo() { return "spoof"; }
        /* /* private String demo() { return "spoof2"; } */
        static String hint = "private String demo() { return \\"spoof3\\"; }";
        private String demo() {
            // } closing brace in line comment {
            /*/*/ String afterSlashStar = " } \\" } \\\\ ";
            char c1 = '}';
            char c2 = '{';
            char c3 = '\\'';
            char c4 = '\\\\';
            String tb = """
                } } { \\""" }
                """;
            if (c1 != c2 && c3 != c4) {
                return afterSlashStar + tb;
            }
            return "";
        }
        private String trailing() { return "nope"; } // eof-comment without newline'''
        body = _extract_java_method_body(sample, "private String demo()")
        self.assertTrue(body.startswith("{"))
        self.assertTrue(body.endswith("}"))
        self.assertIn('return "";', body)
        self.assertNotIn("spoof", body)
        self.assertNotIn("trailing", body)

        with self.assertRaises(AssertionError):
            _extract_java_method_body("void broken() { String s = \"}\";", "void broken()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body('void nlStr() { String s = "}\n"; }', "void nlStr()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("void nlChar() { char c = '\n'; }", "void nlChar()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("void unclosedChar() { char c = '}", "void unclosedChar()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("void badBlock() { /*/ }", "void badBlock()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body('void badTb() { String t = """ } ', "void badTb()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("void eofComment() { // }", "void eofComment()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("abstract void iface();\nvoid next() { return; }", "abstract void iface()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body('void bsNlStr() { String s = "\\\n"; }', "void bsNlStr()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body('void bsCrStr() { String s = "\\\r"; }', "void bsCrStr()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body("void bsNlChar() { char c = '\\\n'; }", "void bsNlChar()")
        with self.assertRaises(AssertionError):
            _extract_java_method_body('void inlineTb() { String t = """a"""; }', "void inlineTb()")
        tb4 = _extract_java_method_body('void tb4() { String t = """\nhello""""; }', "void tb4()")
        self.assertIn('hello""""', tb4)
        tb5 = _extract_java_method_body('void tb5() { String t = """\nhello"""""; }', "void tb5()")
        self.assertIn('hello"""""', tb5)
        with self.assertRaises(ValueError):
            _extract_java_method_body("void fooBar() { return; }", "void foo")
        with self.assertRaises(ValueError):
            _extract_java_method_body("myvoid foo() { return; }", "void foo")
        with self.assertRaises(ValueError):
            _extract_java_method_body("void other() {}", "void missing()")

    def test_06_full_api35_binary_apk_compilation_dex_zipalign_and_apksigner_v2_v3(self) -> None:
        if os.environ.get("CI") and sys.version_info[:2] < (3, 12):
            self.skipTest("Full API-35 APK build runs once per commit on Python 3.12")
        _ensure_shizuku_jars_if_sdk_present()
        toolchain = sealer_cli._discover_android_toolchain()
        if toolchain is None:
            self.skipTest("Full Android API 35 SDK + Shizuku JARs not installed on this host")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            out_apk = td_p / "dist" / f"chaos-control-v{APP_VERSION}.apk"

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
                        "phone",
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
            expected_version = APP_VERSION
            expected_code = APP_VERSION_CODE
            try:
                from core import version_resolver

                derived = version_resolver.derive_from_git(REPO_ROOT)
                expected_version = str(derived["version"])
                expected_code = int(derived["android_version_code"])
            except (OSError, RuntimeError, ValueError):
                pass
            self.assertIn(f"versionCode='{expected_code}'", badging)
            self.assertIn(f"versionName='{expected_version}'", badging)
            self.assertGreater(expected_code, 0)
            self.assertIn("targetSdkVersion:'35'", badging)

            xmltree = subprocess.check_output(
                [str(aapt2_bin), "dump", "xmltree", str(out_apk), "--file", "AndroidManifest.xml"],
                text=True,
            )
            self.assertIn("E: queries", xmltree)
            self.assertIn("io.shafthq.chaosterm.android", xmltree)
            self.assertIn("com.automatest.chaoshub", xmltree)
            self.assertIn("org.automatest.chaosvr", xmltree)
            self.assertNotIn("org.automatest.chaosterminal", xmltree)
            self.assertNotIn("LocalHostTerminalActivity", xmltree)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_07_chaos_config_store_inplace_upgrade_auto_syncs_e2ee_and_spki_preserving_prefs(self) -> None:
        """
        Regression test for v3.1.1 in-place APK upgrade E2EE & device SPKI sync:
          1. Verifies ChaosConfigStore.java tracks `sealed_owner_spki_b64` and auto-syncs
             `e2ee_key_hex` & `device_spki_sha256` from `SealedPairingDefaults`.
          2. Compiles and executes real JDK 17 bytecode of `ChaosConfigStore` + `ChaosEnvelopeVerifier`
             across simulated `v3.0.1`/`v3.1.0` -> `v3.1.1` in-place upgrades (without clearing
             SharedPreferences) AND owner-vault rotation upgrades, confirming `GCM_AUTH_FAILED` is
             eliminated while custom `device_nickname`, `theme_mode`, and `allow_main_display`
             remain untouched.
        """
        cfg_java_path = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosConfigStore.java"
        )
        cfg_src = cfg_java_path.read_text(encoding="utf-8")
        for required_token in (
            '"sealed_owner_spki_b64"',
            "SealedConfig.SEALED_MODE",
            "SealedConfig.OWNER_ECDSA_SPKI_B64",
            "SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX",
            "SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256",
            "SealedPairingDefaults.DEFAULT_RELAY_WS_URL",
            "SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX",
        ):
            self.assertIn(required_token, cfg_src)

        fixed_now_ms = 1_797_585_500_000
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            vault_legacy = cc.generate_owner_vault(td_p / "vault_legacy", owner_identifier="owner@example.com")
            vault_v311 = cc.generate_owner_vault(td_p / "vault_v311", owner_identifier="owner@example.com")
            vault_rotated = cc.generate_owner_vault(td_p / "vault_rotated", owner_identifier="owner@example.com")

            legacy_dev_spki = cc.spki_sha256_hex(vault_legacy["device_ecdh_pub_spki_b64"])
            v311_dev_spki = cc.spki_sha256_hex(vault_v311["device_ecdh_pub_spki_b64"])
            rotated_dev_spki = cc.spki_sha256_hex(vault_rotated["device_ecdh_pub_spki_b64"])

            # Confirm stale legacy E2EE key causes GCM_AUTH_FAILED against a v3.1.1 envelope
            env_v311 = cc.seal_task_envelope_v3(
                {"task_id": "upgrade-sync-01", "steps": [{"cmd": "ping"}]},
                vault_v311,
                target_nickname="my_phone",
                target_slot="mobile",
                target_device_spki_sha256=v311_dev_spki,
                seq=1,
                now_ms=fixed_now_ms,
            )
            with self.assertRaises(cc.ChaosSecurityError) as ctx_err:
                cc.open_and_verify_envelope_v3_with_lease(
                    env_v311,
                    vault_v311["owner_pub_spki_b64"],
                    vault_legacy["e2ee_master_key"],
                    vault_v311["owner_hash"],
                    cc.BoundedReplayCache(max_entries=32),
                    expected_target_nickname="my_phone",
                    expected_target_slot="mobile",
                    expected_device_spki_sha256=v311_dev_spki,
                    now_ms=fixed_now_ms + 100,
                )
            self.assertEqual(ctx_err.exception.code, "GCM_AUTH_FAILED")

            env_rotated = cc.seal_task_envelope_v3(
                {"task_id": "upgrade-sync-02", "steps": [{"cmd": "ping"}]},
                vault_rotated,
                target_nickname="my_phone",
                target_slot="mobile",
                target_device_spki_sha256=rotated_dev_spki,
                seq=1,
                now_ms=fixed_now_ms,
            )

            stubs_dir = td_p / "stubs"
            (stubs_dir / "android" / "content").mkdir(parents=True)
            (stubs_dir / "org" / "json").mkdir(parents=True)

            (stubs_dir / "android" / "content" / "SharedPreferences.java").write_text(
                "package android.content;\n"
                "public interface SharedPreferences {\n"
                "  interface Editor {\n"
                "    Editor putString(String key, String value);\n"
                "    Editor putBoolean(String key, boolean value);\n"
                "    Editor putLong(String key, long value);\n"
                "    void apply();\n"
                "  }\n"
                "  String getString(String key, String defValue);\n"
                "  boolean getBoolean(String key, boolean defValue);\n"
                "  long getLong(String key, long defValue);\n"
                "  Editor edit();\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "android" / "content" / "Context.java").write_text(
                "package android.content;\n"
                "public abstract class Context {\n"
                "  public static final int MODE_PRIVATE = 0;\n"
                "  public Context getApplicationContext() { return this; }\n"
                "  public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "org" / "json" / "JSONArray.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONArray {\n"
                "  private final List<Object> list = new ArrayList<>();\n"
                "  public int length() { return list.size(); }\n"
                "  public JSONArray put(Object v) { list.add(v); return this; }\n"
                "  public JSONObject optJSONObject(int i) {\n"
                "    Object v = (i >= 0 && i < list.size()) ? list.get(i) : null;\n"
                "    return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
                "  }\n"
                "  public JSONObject getJSONObject(int i) { return optJSONObject(i); }\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "org" / "json" / "JSONObject.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONObject {\n"
                "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
                "  public JSONObject() {}\n"
                "  public JSONObject(String s) {}\n"
                "  public boolean has(String k) { return map.containsKey(k); }\n"
                "  public Iterator<String> keys() { return map.keySet().iterator(); }\n"
                "  public String getString(String k) { return String.valueOf(map.get(k)); }\n"
                "  public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : String.valueOf(v); }\n"
                "  public long getLong(String k) { return ((Number) map.get(k)).longValue(); }\n"
                "  public long optLong(String k, long d) { Object v = map.get(k); return v == null ? d : ((Number) v).longValue(); }\n"
                "  public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
                "  public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return v == null ? d : (Boolean) v; }\n"
                "  public JSONArray optJSONArray(String k) { return (JSONArray) map.get(k); }\n"
                "  public JSONArray getJSONArray(String k) { return optJSONArray(k); }\n"
                "  public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
                "}\n",
                encoding="utf-8",
            )

            harness_src = td_p / "UpgradeSyncHarness.java"
            harness_src.write_text(
                """package org.automatest.chaoscontrol;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

public final class UpgradeSyncHarness {
    static final class FileBackedPrefs implements SharedPreferences {
        private final Path file;
        private final Properties props = new Properties();

        FileBackedPrefs(Path file) throws Exception {
            this.file = file;
            if (Files.isRegularFile(file)) {
                try (InputStream in = Files.newInputStream(file)) {
                    props.load(in);
                }
            }
        }

        @Override
        public synchronized String getString(String key, String defValue) {
            return props.containsKey("S:" + key) ? props.getProperty("S:" + key) : defValue;
        }

        @Override
        public synchronized boolean getBoolean(String key, boolean defValue) {
            return props.containsKey("B:" + key)
                    ? Boolean.parseBoolean(props.getProperty("B:" + key))
                    : defValue;
        }

        @Override
        public synchronized long getLong(String key, long defValue) {
            return props.containsKey("L:" + key)
                    ? Long.parseLong(props.getProperty("L:" + key))
                    : defValue;
        }

        @Override
        public Editor edit() {
            return new Editor() {
                private final Properties staged = new Properties();

                @Override
                public Editor putString(String key, String value) {
                    staged.setProperty("S:" + key, value == null ? "" : value);
                    return this;
                }

                @Override
                public Editor putBoolean(String key, boolean value) {
                    staged.setProperty("B:" + key, Boolean.toString(value));
                    return this;
                }

                @Override
                public Editor putLong(String key, long value) {
                    staged.setProperty("L:" + key, Long.toString(value));
                    return this;
                }

                @Override
                public void apply() {
                    synchronized (FileBackedPrefs.this) {
                        for (String name : staged.stringPropertyNames()) {
                            props.setProperty(name, staged.getProperty(name));
                        }
                        try (OutputStream out = Files.newOutputStream(file)) {
                            props.store(out, null);
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }
                }
            };
        }
    }

    public static void main(String[] args) throws Exception {
        Path prefsPath = Paths.get(args[0]);
        Path envPath = Paths.get(args[1]);
        long nowMs = Long.parseLong(args[2]);

        final FileBackedPrefs prefs = new FileBackedPrefs(prefsPath);
        Context ctx = new Context() {
            @Override
            public SharedPreferences getSharedPreferences(String name, int mode) {
                return prefs;
            }
        };

        ChaosConfigStore.resetInstanceForTest();
        ChaosConfigStore cfg = ChaosConfigStore.get(ctx);

        String rawEnv = Files.readString(envPath, StandardCharsets.UTF_8);
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier();
        String opened = verifier.verifyAndOpenV3Json(
                rawEnv,
                cfg.e2eeKeyBytesOrNull(),
                cfg.deviceNickname(),
                cfg.deviceSpkiSha256(),
                nowMs
        );
        if (!opened.contains("ping")) {
            throw new AssertionError("Unexpected decrypted inner task: " + opened);
        }

        System.out.println("E2EE=" + cfg.e2eeKeyHex());
        System.out.println("DEV_SPKI=" + cfg.deviceSpkiSha256());
        System.out.println("WS_URL=" + cfg.wsUrl());
        System.out.println("SECRET=" + cfg.secretHex());
        System.out.println("NICK=" + cfg.deviceNickname());
        System.out.println("THEME=" + cfg.themeMode());
        System.out.println("ALLOW_MAIN=" + cfg.allowMainDisplay());
        System.out.println("NOTIF=" + cfg.notificationsEnabled());
        System.out.println("STORED_OWNER_SPKI=" + prefs.getString("sealed_owner_spki_b64", ""));
        System.exit(0);
    }
}
""",
                encoding="utf-8",
            )

            def _compile_and_run_build(
                build_name: str,
                vault: dict[str, Any],
                dev_spki_sha: str,
                ws_default: str,
                sec_default: str,
                prefs_file: Path,
                env_doc: dict[str, Any],
            ) -> dict[str, str]:
                bdir = td_p / build_name
                classes_dir = bdir / "classes"
                src_dir = bdir / "src"
                classes_dir.mkdir(parents=True)
                src_dir.mkdir(parents=True)

                pin_a = hashlib.sha256(b"pin-a").hexdigest()
                pin_b = hashlib.sha256(b"pin-b").hexdigest()
                q_hash = hashlib.sha256(b"queue-lock").hexdigest()

                (src_dir / "SealedConfig.java").write_text(
                    sealer_cli.render_sealed_config_java(
                        owner_hash=vault["owner_hash"],
                        owner_spki_b64=vault["owner_pub_spki_b64"],
                        relay_spki_pin=pin_a,
                        relay_next_spki_pin=pin_b,
                        queue_folder_hash=q_hash,
                        device_nickname="phone",
                    ),
                    encoding="utf-8",
                )
                (src_dir / "SealedPairingDefaults.java").write_text(
                    sealer_cli.render_sealed_pairing_defaults_java(
                        ws_url=ws_default,
                        secret_hex=sec_default,
                        e2ee_key_hex=vault["e2ee_master_key_hex"],
                        device_nickname="phone",
                        device_spki_sha256=dev_spki_sha,
                    ),
                    encoding="utf-8",
                )
                pkg_orig = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
                java_sources = [
                    *(str(p) for p in stubs_dir.rglob("*.java")),
                    str(src_dir / "SealedConfig.java"),
                    str(src_dir / "SealedPairingDefaults.java"),
                    str(pkg_orig / "ChaosConfigStore.java"),
                    str(pkg_orig / "SwipeValidator.java"),
                    str(pkg_orig / "MobileCommandHints.java"),
                    str(pkg_orig / "ShaftMcpMobileAdapter.java"),
                    str(pkg_orig / "ChaosEnvelopeVerifier.java"),
                    str(harness_src),
                ]
                classes_dir = compile_cached_java(
                    java_sources,
                    extra_args=("-encoding", "UTF-8"),
                )
                self.assertTrue((classes_dir / "org/automatest/chaoscontrol/UpgradeSyncHarness.class").is_file())

                env_file = bdir / "envelope.json"
                env_file.write_text(json.dumps(env_doc), encoding="utf-8")
                r_proc = subprocess.run(
                    [
                        "java",
                        "-cp",
                        str(classes_dir),
                        "org.automatest.chaoscontrol.UpgradeSyncHarness",
                        str(prefs_file),
                        str(env_file),
                        str(fixed_now_ms + 200),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r_proc.returncode, 0, f"STDOUT:\n{r_proc.stdout}\nSTDERR:\n{r_proc.stderr}")
                out_map: dict[str, str] = {}
                for ln in r_proc.stdout.strip().splitlines():
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        out_map[k] = v
                return out_map

            # Seed pre-existing v3.0.1 / v3.1.0 SharedPreferences (stale keys, empty ws_url, custom user prefs, NO sealed_owner_spki_b64)
            prefs_file = td_p / "chaos_control_prefs.properties"
            prefs_file.write_text(
                rf"S\:ws_url=" + "\n"
                + rf"S\:secret_hex={'11' * 32}" + "\n"
                + rf"S\:e2ee_key_hex={vault_legacy['e2ee_master_key_hex']}" + "\n"
                + rf"S\:device_spki_sha256={legacy_dev_spki}" + "\n"
                + rf"S\:device_nickname=my_phone" + "\n"
                + rf"S\:theme_mode=light" + "\n"
                + rf"B\:allow_main_display=true" + "\n"
                + rf"B\:notifications_enabled=false" + "\n",
                encoding="utf-8",
            )

            # Case 1: In-place upgrade from v3.0.1/v3.1.0 -> v3.1.1 (populates empty ws_url, syncs e2ee/spki/secret, preserves user prefs)
            sec_v311 = "22" * 32
            res1 = _compile_and_run_build(
                "build_v311",
                vault_v311,
                v311_dev_spki,
                "wss://relay-v311.example.com/ws",
                sec_v311,
                prefs_file,
                env_v311,
            )
            self.assertEqual(res1["E2EE"], vault_v311["e2ee_master_key_hex"])
            self.assertEqual(res1["DEV_SPKI"], v311_dev_spki)
            self.assertEqual(res1["WS_URL"], "wss://relay-v311.example.com/ws")
            self.assertEqual(res1["SECRET"], sec_v311)
            self.assertEqual(res1["STORED_OWNER_SPKI"], vault_v311["owner_pub_spki_b64"])
            self.assertEqual(res1["NICK"], "my_phone")
            self.assertEqual(res1["THEME"], "light")
            self.assertEqual(res1["ALLOW_MAIN"], "true")
            self.assertEqual(res1["NOTIF"], "false")

            # Case 2: In-place upgrade across rotated OWNER_ECDSA_SPKI_B64 when ws_url is already non-empty
            # Custom non-empty ws_url + custom nickname/theme/allow_main_display MUST remain untouched!
            sec_rot = "33" * 32
            res2 = _compile_and_run_build(
                "build_rotated",
                vault_rotated,
                rotated_dev_spki,
                "wss://new-default-should-not-overwrite.example.com/ws",
                sec_rot,
                prefs_file,
                env_rotated,
            )
            self.assertEqual(res2["E2EE"], vault_rotated["e2ee_master_key_hex"])
            self.assertEqual(res2["DEV_SPKI"], rotated_dev_spki)
            self.assertEqual(res2["WS_URL"], "wss://relay-v311.example.com/ws")
            self.assertEqual(res2["SECRET"], sec_rot)
            self.assertEqual(res2["STORED_OWNER_SPKI"], vault_rotated["owner_pub_spki_b64"])
            self.assertEqual(res2["NICK"], "my_phone")
            self.assertEqual(res2["THEME"], "light")
            self.assertEqual(res2["ALLOW_MAIN"], "true")
            self.assertEqual(res2["NOTIF"], "false")


if __name__ == "__main__":
    unittest.main()
