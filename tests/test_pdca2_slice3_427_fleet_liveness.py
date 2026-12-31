#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PDCA-2 Slice A3 (#427) regression tests: BUG-01, BUG-02, BUG-05, BUG-06, BUG-07.

Covers:
  - (a) Live loopback Python relay: secondary mobile auth + device_hello with spaced
        hardware model -> single peer, canonical whitespace-free device_id, hardware_model
        preserved, atomic rekey from slot:mobile:<nick>, pong/frame updates fleet_peers last_seen_ms.
  - (b) Live loopback Python relay: /devices/disconnect & /devices/rename target secondary mobile
        by canonical device_id, slot:mobile:<nick>, and target_nickname (primary untouched);
        unknown targets fail closed with HTTP 404 (never fall back to primary).
  - (c) Live loopback Python relay: stream.start targeting slot:mobile:<nick> while host replies
        with <nick> and dev-android-<spki12> -> single stream_sessions entry, viewer receives
        both stream.status and stream.frame; spaced host_device_id still rejected.
  - (d) Live loopback Python relay: silent desktop WS socket fails to answer RFC 6455 ping ->
        reaped cleanly and marked offline.
  - (e) Node.js edge parity worker (cloudflare-worker/src/edge_parity_relay.mjs): heartbeat TTL
        expiry (<= 90s default) and /devices/disconnect + /devices/rename targeting with fail-closed 404.
  - (f) Compiled JDK 17 test on ConnectionSnapshot.java deduplicatePeers() + MainActivity.java
        disconnect/rename payload and dialog-title contract assertions.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_PATH = REPO_ROOT / "relay-server" / "chaos_control_relay.py"
EDGE_WORKER_PATH = REPO_ROOT / "cloudflare-worker" / "src" / "edge_parity_relay.mjs"
ANDROID_SRC_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"

TEST_SECRET = secrets.token_hex(32)
SEC_DEV_ID = "dev-android-aabbcc112233"
SEC_SPKI = "aabbcc112233" + "0" * 52
PRIM_DEV_ID = "dev-android-112233445566"
PRIM_SPKI = "112233445566" + "0" * 52
DESK_DEV_ID = "dev-linux-deadbeef0001"
DESK_SPKI = "deadbeef0001" + "0" * 52


def _load_relay_module():
    spec = importlib.util.spec_from_file_location("chaos_control_relay_slice3", str(RELAY_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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
    mask_key = b"\x37\xfa\x21\x3d"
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


async def _ws_connect(
    port: int,
    *,
    secret: str,
    slot: str,
    nickname: str,
    device: str = "",
    hardware_model: str = "",
    auth_device_id: str = "",
    hello_device_id: str = "",
    send_hello: bool = True,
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
    assert chal.get("type") == "challenge", chal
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
    if device:
        auth_msg["device"] = device
    if hardware_model:
        auth_msg["hardware_model"] = hardware_model
    if auth_device_id:
        auth_msg["device_id"] = auth_device_id
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()
    authed = await _ws_read_json(reader)
    assert authed.get("type") == "authed", authed

    if send_hello:
        hello: dict[str, Any] = {
            "type": "device_hello",
            "slot": slot,
            "nickname": nickname,
            "platform": "android" if slot == "mobile" else "linux",
        }
        if device:
            hello["device"] = device
        if hardware_model:
            hello["hardware_model"] = hardware_model
        if hello_device_id:
            hello["device_id"] = hello_device_id
        writer.write(_make_ws_frame(0x1, json.dumps(hello).encode("utf-8"), masked=True))
        await writer.drain()
    return reader, writer, authed


async def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    secret: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {secret}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8") + payload
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=5.0)
        head, _, rest = raw.partition(b"\r\n\r\n")
        status_line = head.splitlines()[0].decode("ascii", errors="replace")
        status = int(status_line.split()[1])
        return status, json.loads(rest.decode("utf-8"))
    finally:
        writer.close()
        with contextlib.suppress(OSError, ConnectionError):
            await writer.wait_closed()


async def _sync_ws_barrier(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, marker: bytes) -> None:
    """Deterministic barrier: send RFC 6455 Ping and wait for matching Pong (no sleeps)."""
    writer.write(_make_ws_frame(0x9, marker, masked=True))
    await writer.drain()
    while True:
        opcode, data = await _ws_read_frame(reader)
        if opcode == 0xA and data == marker:
            return


class TestPdca2Slice3FleetLiveness(unittest.TestCase):
    def _run_with_relay(self, coro_factory, *, desktop_ping_s: float = 30.0, desktop_stale_s: float = 50.0) -> None:
        mod = _load_relay_module()

        async def _runner() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                state_path = Path(tmp) / "devices_state.json"
                old_env = {
                    "CHAOS_RELAY_SECRET": os.environ.get("CHAOS_RELAY_SECRET"),
                    "CHAOS_DEVICES_STATE_PATH": os.environ.get("CHAOS_DEVICES_STATE_PATH"),
                    "CHAOS_REQUIRE_E2EE_V2": os.environ.get("CHAOS_REQUIRE_E2EE_V2"),
                    "OWNER_ECDSA_SPKI_B64": os.environ.get("OWNER_ECDSA_SPKI_B64"),
                }
                os.environ["CHAOS_RELAY_SECRET"] = TEST_SECRET
                os.environ["CHAOS_DEVICES_STATE_PATH"] = str(state_path)
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "0"
                os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                try:
                    state = mod.RelayState(
                        TEST_SECRET,
                        devices_state_path=state_path,
                        load_persisted_state=False,
                    )
                    state.desktop_ws_ping_interval_s = desktop_ping_s
                    state.desktop_ws_stale_timeout_s = desktop_stale_s
                    server = await asyncio.start_server(
                        lambda r, w: mod.handle_client(state, r, w),
                        "127.0.0.1",
                        0,
                    )
                    port = server.sockets[0].getsockname()[1]
                    try:
                        await coro_factory(mod, state, port)
                    finally:
                        state._shutting_down = True
                        server.close()
                        await server.wait_closed()
                        for t in list(state._bg_tasks):
                            t.cancel()
                finally:
                    for k, v in old_env.items():
                        if v is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = v

        asyncio.run(_runner())

    def test_a_secondary_mobile_rekey_hardware_model_and_live_last_seen_ms(self) -> None:
        async def scenario(mod, state, port: int) -> None:
            clock_ms = [1_750_000_000_000]
            state.now_ms = lambda: clock_ms[0]

            r_prim, w_prim, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-primary",
                device="TestVendor PrimaryX",
                hardware_model="TestVendor PrimaryX",
                hello_device_id=PRIM_DEV_ID,
            )
            await _sync_ws_barrier(r_prim, w_prim, b"p1")

            r_sec, w_sec, authed_sec = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-sec",
                device="TestVendor ModelX",
                hardware_model="TestVendor ModelX",
                hello_device_id=SEC_DEV_ID,
            )
            self.assertEqual(authed_sec["device_id"], "slot:mobile:phone-sec")
            await _sync_ws_barrier(r_sec, w_sec, b"s1")

            # After device_hello upgrade: slot:mobile:phone-sec ghost MUST be gone.
            self.assertNotIn("slot:mobile:phone-sec", state.fleet_peers)
            self.assertNotIn("slot:mobile:phone-sec", state.fleet_writers)
            self.assertIn(SEC_DEV_ID, state.fleet_peers)
            self.assertIn(SEC_DEV_ID, state.fleet_writers)

            st_code, dev_resp = await _http_request(port, "GET", "/devices", secret=TEST_SECRET)
            self.assertEqual(st_code, 200)
            sec_peers = [p for p in dev_resp["fleet"]["peers"] if p["nickname"] == "phone-sec"]
            self.assertEqual(len(sec_peers), 1, dev_resp["fleet"]["peers"])
            self.assertEqual(sec_peers[0]["device_id"], SEC_DEV_ID)
            self.assertNotIn(" ", sec_peers[0]["device_id"])
            self.assertEqual(sec_peers[0]["hardware_model"], "TestVendor ModelX")
            self.assertEqual(sec_peers[0]["last_seen_ms"], 1_750_000_000_000)

            # Advance clock and send RFC 6455 Pong + Ping sync barrier -> fleet_peers last_seen_ms updates.
            clock_ms[0] = 1_750_000_012_345
            w_sec.write(_make_ws_frame(0xA, b"cc-ping", masked=True))
            await w_sec.drain()
            await _sync_ws_barrier(r_sec, w_sec, b"s2")

            self.assertEqual(state.fleet_peers[SEC_DEV_ID]["last_seen_ms"], 1_750_000_012_345)
            self.assertEqual(state.mobile_sessions["phone-sec"]["last_seen_ms"], 1_750_000_012_345)

            w_sec.close()
            w_prim.close()
            await w_sec.wait_closed()
            await w_prim.wait_closed()

        self._run_with_relay(scenario)

    def test_b_disconnect_and_rename_targeting_and_fail_closed_404(self) -> None:
        async def scenario(mod, state, port: int) -> None:
            r_prim, w_prim, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-primary",
                device="TestVendor PrimaryX",
                hello_device_id=PRIM_DEV_ID,
            )
            await _sync_ws_barrier(r_prim, w_prim, b"p0")

            r_sec, w_sec, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-sec",
                device="TestVendor ModelX",
                hello_device_id=SEC_DEV_ID,
            )
            await _sync_ws_barrier(r_sec, w_sec, b"s0")

            # Unknown device_id / spaced model / unknown nickname MUST fail closed with 404 (never touch primary!).
            for path, payload in (
                ("/devices/disconnect", {"action": "disconnect", "device_id": "dev-unknown-999999", "slot": "mobile"}),
                ("/devices/disconnect", {"action": "disconnect", "device_id": "TestVendor ModelX", "slot": "mobile"}),
                ("/devices/disconnect", {"action": "disconnect", "target_nickname": "ghost-phone", "slot": "mobile"}),
                ("/devices/rename", {"slot": "mobile", "device_id": "TestVendor ModelX", "new_nickname": "hijacked"}),
                ("/devices/rename", {"slot": "mobile", "device_id": "dev-unknown-999999", "new_nickname": "hijacked"}),
                ("/devices/rename", {"slot": "mobile", "target_nickname": "ghost-phone", "new_nickname": "hijacked"}),
            ):
                code, resp = await _http_request(port, "POST", path, secret=TEST_SECRET, body=payload)
                self.assertEqual(code, 404, f"{path} {payload} -> {code} {resp}")
                self.assertEqual(resp.get("error_code"), "UNKNOWN_DEVICE_TARGET")

            self.assertEqual(state.primary_mobile_nickname(), "phone-primary")
            self.assertFalse(state.devices["mobile"].get("disconnected_by_user", False))

            # Rename secondary mobile via slot:mobile:phone-sec
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/rename",
                secret=TEST_SECRET,
                body={"slot": "mobile", "device_id": "slot:mobile:phone-sec", "new_nickname": "phone-sec-a"},
            )
            self.assertEqual(code, 200, resp)
            self.assertEqual(resp["nickname"], "phone-sec-a")
            self.assertEqual(state.primary_mobile_nickname(), "phone-primary")
            self.assertIn("phone-sec-a", state.mobile_sessions)

            # Rename secondary mobile via canonical device_id
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/rename",
                secret=TEST_SECRET,
                body={"slot": "mobile", "device_id": SEC_DEV_ID, "new_nickname": "phone-sec-b"},
            )
            self.assertEqual(code, 200, resp)
            self.assertEqual(resp["nickname"], "phone-sec-b")
            self.assertEqual(state.primary_mobile_nickname(), "phone-primary")

            # Rename secondary mobile via target_nickname
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/rename",
                secret=TEST_SECRET,
                body={"slot": "mobile", "target_nickname": "phone-sec-b", "new_nickname": "phone-sec"},
            )
            self.assertEqual(code, 200, resp)
            self.assertEqual(resp["nickname"], "phone-sec")
            self.assertEqual(state.primary_mobile_nickname(), "phone-primary")

            # Disconnect secondary mobile via canonical device_id -> primary untouched!
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/disconnect",
                secret=TEST_SECRET,
                body={"action": "disconnect", "slot": "mobile", "device_id": SEC_DEV_ID, "target_nickname": "phone-sec"},
            )
            self.assertEqual(code, 200, resp)
            self.assertTrue(state.mobile_sessions["phone-sec"]["disconnected_by_user"])
            self.assertFalse(state.devices["mobile"].get("disconnected_by_user", False))
            self.assertIsNotNone(state.phone_writer)

            # Reconnect secondary by slot:mobile:phone-sec
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/disconnect",
                secret=TEST_SECRET,
                body={"action": "reconnect", "slot": "mobile", "device_id": "slot:mobile:phone-sec"},
            )
            self.assertEqual(code, 200, resp)
            self.assertFalse(state.mobile_sessions["phone-sec"]["disconnected_by_user"])

            # Disconnect secondary by target_nickname alone
            code, resp = await _http_request(
                port,
                "POST",
                "/devices/disconnect",
                secret=TEST_SECRET,
                body={"action": "disconnect", "slot": "mobile", "target_nickname": "phone-sec"},
            )
            self.assertEqual(code, 200, resp)
            self.assertTrue(state.mobile_sessions["phone-sec"]["disconnected_by_user"])
            self.assertFalse(state.devices["mobile"].get("disconnected_by_user", False))

            w_sec.close()
            w_prim.close()
            await w_sec.wait_closed()
            await w_prim.wait_closed()

        self._run_with_relay(scenario)

    def test_c_stream_sessions_canonical_alias_routing_and_space_rejection(self) -> None:
        async def scenario(mod, state, port: int) -> None:
            r_prim, w_prim, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-primary",
                device="TestVendor PrimaryX",
                hello_device_id=PRIM_DEV_ID,
            )
            await _sync_ws_barrier(r_prim, w_prim, b"vp")

            r_sec, w_sec, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-sec",
                device="TestVendor ModelX",
                hello_device_id=SEC_DEV_ID,
            )
            await _sync_ws_barrier(r_sec, w_sec, b"hs")

            # Strict regex MUST still reject spaces in host_device_id.
            w_prim.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.start",
                        "host_device_id": "TestVendor ModelX",
                        "requested_fps": 30,
                        "viewer_visible": True,
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_prim.drain()
            bad_ack = await _ws_read_json(r_prim)
            self.assertFalse(bad_ack.get("ok", True))
            self.assertEqual(bad_ack.get("error_code"), "ERR_INVALID_HOST_DEVICE_ID")

            # Viewer starts stream targeting slot:mobile:phone-sec.
            w_prim.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.start",
                        "host_device_id": "slot:mobile:phone-sec",
                        "requested_fps": 30,
                        "viewer_visible": True,
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_prim.drain()
            start_ack = await _ws_read_json(r_prim)
            self.assertTrue(start_ack.get("ok"), start_ack)
            self.assertEqual(start_ack["host_device_id"], "slot:mobile:phone-sec")
            self.assertEqual(start_ack["canonical_host_device_id"], SEC_DEV_ID)
            fwd_start = await _ws_read_json(r_sec)
            self.assertEqual(fwd_start["type"], "stream.start")

            # Host replies stream.status with bare nickname alias `phone-sec`.
            w_sec.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.status",
                        "src_device_id": "phone-sec",
                        "dst_device_id": fwd_start["src_device_id"],
                        "host_device_id": "phone-sec",
                        "payload": {"ok": True, "state": "STREAMING_ZERO_BFRAME", "target_fps": 30},
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_sec.drain()
            status_ack = await _ws_read_json(r_sec)
            self.assertTrue(status_ack.get("ok"), status_ack)
            viewer_status = await _ws_read_json(r_prim)
            self.assertEqual(viewer_status["type"], "stream.status")
            self.assertEqual(viewer_status["payload"]["state"], "STREAMING_ZERO_BFRAME")

            # Host emits stream.frame with canonical device_id alias.
            w_sec.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.frame",
                        "src_device_id": SEC_DEV_ID,
                        "host_device_id": SEC_DEV_ID,
                        "viewer_visible": True,
                        "ciphertext_b64": base64.b64encode(b"opaque-e2ee-frame").decode("ascii"),
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_sec.drain()
            frame_ack = await _ws_read_json(r_sec)
            self.assertTrue(frame_ack.get("ok"), frame_ack)
            self.assertTrue(frame_ack.get("routed_to"), frame_ack)
            viewer_frame = await _ws_read_json(r_prim)
            self.assertEqual(viewer_frame["type"], "stream.frame")

            # ZERO split in stream_sessions!
            self.assertEqual(list(state.stream_sessions.keys()), [SEC_DEV_ID])

            w_sec.close()
            w_prim.close()
            await w_sec.wait_closed()
            await w_prim.wait_closed()

        self._run_with_relay(scenario)

    def test_d_desktop_ws_liveness_reaper_evicts_silent_socket(self) -> None:
        async def scenario(mod, state, port: int) -> None:
            r_desk, w_desk, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="desktop",
                nickname="workstation",
                device="TestVendor Workstation",
                hello_device_id=DESK_DEV_ID,
            )
            await _sync_ws_barrier(r_desk, w_desk, b"d1")
            self.assertTrue(state.is_desktop_online())

            # Wait for relay's RFC 6455 ping frame; intentionally do NOT answer with pong.
            while True:
                opcode, payload = await _ws_read_frame(r_desk)
                if opcode == 0x9 and payload == b"cc-ping":
                    break

            # Relay must reap the silent desktop socket and close it.
            eof = await asyncio.wait_for(r_desk.read(1), timeout=5.0)
            self.assertEqual(eof, b"")

            self.assertFalse(state.is_desktop_ws_online())
            code, dev_resp = await _http_request(port, "GET", "/devices", secret=TEST_SECRET)
            self.assertEqual(code, 200)
            desk_fleet = [p for p in dev_resp["fleet"]["peers"] if p["nickname"] == "workstation"]
            self.assertEqual(len(desk_fleet), 1)
            self.assertFalse(desk_fleet[0]["ws_connected"])

            w_desk.close()
            await w_desk.wait_closed()

        self._run_with_relay(scenario, desktop_ping_s=0.06, desktop_stale_s=0.14)

    def test_e_edge_parity_worker_ttl_expiry_and_targeting(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node runtime is required for edge parity worker tests")
        script = f"""
import assert from "node:assert/strict";
import {{ ChaosEdgeParityState, handleEdgeParityRequest }} from {json.dumps(EDGE_WORKER_PATH.as_uri())};

const env = {{
  CHAOS_RELAY_SECRET: {json.dumps(TEST_SECRET)},
  CHAOS_OWNER_PUB_SPKI_B64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
  CHAOS_EXPECTED_OWNER_HASH: "{"a" * 64}",
  CHAOS_RELAY_VERSION: "4.20261231.9",
  CHAOS_RELAY_COMMIT_SHA: "abcdef123456",
}};

async function call(state, method, path, body = null) {{
  const req = new Request(`https://edge.test${{path}}`, {{
    method,
    headers: {{
      Authorization: `Bearer ${{env.CHAOS_RELAY_SECRET}}`,
      "Content-Type": "application/json",
    }},
    body: body ? JSON.stringify(body) : undefined,
  }});
  const resp = await handleEdgeParityRequest(req, env, state);
  return {{ status: resp.status, json: await resp.json() }};
}}

const state = new ChaosEdgeParityState();
const now = Date.now();
state.primaryMobileNickname = "phone-primary";
state.mobileSessions.set("phone-primary", {{
  nickname: "phone-primary",
  device_id: {json.dumps(PRIM_DEV_ID)},
  subslot_device_id: "",
  device_spki_sha256: {json.dumps(PRIM_SPKI)},
  platform: "android",
  device_profile: "mobile-android",
  online: true,
  disconnected_by_user: false,
  bg_display_active: false,
  disconnect_epoch: 0,
  takeover_epoch: 1,
  last_seen_ms: now,
}});
state.mobileSessions.set("phone-sec", {{
  nickname: "phone-sec",
  device_id: {json.dumps(SEC_DEV_ID)},
  subslot_device_id: "",
  device_spki_sha256: {json.dumps(SEC_SPKI)},
  platform: "android",
  device_profile: "mobile-android",
  online: true,
  disconnected_by_user: false,
  bg_display_active: false,
  disconnect_epoch: 0,
  takeover_epoch: 1,
  last_seen_ms: now - 95_000, // expired (> 90s default TTL)
}});
state.desktop = {{
  slot: "desktop",
  nickname: "workstation",
  device_id: {json.dumps(DESK_DEV_ID)},
  platform: "linux",
  enrolled: true,
  online: true,
  disconnected_by_user: false,
  last_seen_ms: now - 91_000, // expired (> 90s default TTL)
  device_spki_sha256: {json.dumps(DESK_SPKI)},
}};

// 1. Heartbeat TTL expiry in GET /devices (snapshotDevices & snapshotFleet)
const dRes = await call(state, "GET", "/devices");
assert.equal(dRes.status, 200);
const primDev = dRes.json.devices.find((d) => d.slot === "mobile");
const deskDev = dRes.json.devices.find((d) => d.slot === "desktop");
assert.equal(primDev.online, true);
assert.equal(deskDev.online, false);
assert.equal(deskDev.ws_connected, false);
assert.equal(deskDev.status, "offline");
const secFleet = dRes.json.fleet.peers.find((p) => p.nickname === "phone-sec");
assert.equal(secFleet.online, false);
assert.equal(secFleet.ws_connected, false);
assert.equal(secFleet.status, "offline");

// 2. Rename & reconnect on TTL-expired peer MUST NOT resurrect last_seen_ms
let rExp = await call(state, "POST", "/devices/rename", {{ slot: "mobile", device_id: {json.dumps(SEC_DEV_ID)}, new_nickname: "phone-sec-exp" }});
assert.equal(rExp.status, 200);
let secExp = rExp.json.fleet.peers.find((p) => p.nickname === "phone-sec-exp");
assert.equal(secExp.online, false);
assert.equal(secExp.ws_connected, false);
assert.equal(secExp.status, "offline");
rExp = await call(state, "POST", "/devices/disconnect", {{ action: "disconnect", slot: "mobile", target_nickname: "phone-sec-exp" }});
assert.equal(rExp.status, 200);
rExp = await call(state, "POST", "/devices/disconnect", {{ action: "reconnect", slot: "mobile", target_nickname: "phone-sec-exp" }});
assert.equal(rExp.status, 200);
secExp = rExp.json.fleet.peers.find((p) => p.nickname === "phone-sec-exp");
assert.equal(secExp.disconnected_by_user, false);
assert.equal(secExp.online, false);
assert.equal(secExp.ws_connected, false);
assert.equal(secExp.status, "offline");
// Restore name for subsequent assertions
rExp = await call(state, "POST", "/devices/rename", {{ slot: "mobile", target_nickname: "phone-sec-exp", new_nickname: "phone-sec" }});
assert.equal(rExp.status, 200);

// 2b. Reset heartbeatTtlMs to default when env.CHAOS_HEARTBEAT_TTL_MS is unset/invalid
env.CHAOS_HEARTBEAT_TTL_MS = "10000";
await call(state, "GET", "/devices");
assert.equal(state.heartbeatTtlMs, 10000);
delete env.CHAOS_HEARTBEAT_TTL_MS;
await call(state, "GET", "/devices");
assert.equal(state.heartbeatTtlMs, 90000);

// 3. Fail-closed 404 on unknown targets (never fall back to primary)
for (const [p, b] of [
  ["/devices/disconnect", {{ action: "disconnect", device_id: "dev-unknown-000", slot: "mobile" }}],
  ["/devices/disconnect", {{ action: "disconnect", target_nickname: "ghost-phone", slot: "mobile" }}],
  ["/devices/rename", {{ slot: "mobile", device_id: "dev-unknown-000", new_nickname: "hijacked" }}],
  ["/devices/rename", {{ slot: "mobile", target_nickname: "ghost-phone", new_nickname: "hijacked" }}],
]) {{
  const r = await call(state, "POST", p, b);
  assert.equal(r.status, 404, `${{p}} ${{JSON.stringify(b)}} -> ${{r.status}}`);
  assert.equal(r.json.error_code, "UNKNOWN_DEVICE_TARGET");
}}
assert.equal(state.primaryMobileNickname, "phone-primary");

// 3. Rename secondary by slot:mobile:<nick>, canonical device_id, and target_nickname
let r = await call(state, "POST", "/devices/rename", {{ slot: "mobile", device_id: "slot:mobile:phone-sec", new_nickname: "phone-sec-a" }});
assert.equal(r.status, 200);
assert.equal(r.json.nickname, "phone-sec-a");
assert.equal(state.primaryMobileNickname, "phone-primary");

r = await call(state, "POST", "/devices/rename", {{ slot: "mobile", device_id: {json.dumps(SEC_DEV_ID)}, new_nickname: "phone-sec-b" }});
assert.equal(r.status, 200);
assert.equal(r.json.nickname, "phone-sec-b");

r = await call(state, "POST", "/devices/rename", {{ slot: "mobile", target_nickname: "phone-sec-b", new_nickname: "phone-sec" }});
assert.equal(r.status, 200);
assert.equal(r.json.nickname, "phone-sec");

// 4. Disconnect secondary by device_id & desktop by slot:desktop:<nick> without touching primary
r = await call(state, "POST", "/devices/disconnect", {{ action: "disconnect", slot: "mobile", device_id: {json.dumps(SEC_DEV_ID)} }});
assert.equal(r.status, 200);
assert.equal(state.mobileSessions.get("phone-sec").disconnected_by_user, true);
assert.equal(state.mobileSessions.get("phone-primary").disconnected_by_user, false);

r = await call(state, "POST", "/devices/disconnect", {{ action: "disconnect", slot: "desktop", device_id: "slot:desktop:workstation" }});
assert.equal(r.status, 200);
assert.equal(state.desktop.disconnected_by_user, true);
assert.equal(state.mobileSessions.get("phone-primary").disconnected_by_user, false);

console.log("EDGE_PARITY_OK");
"""
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("EDGE_PARITY_OK", proc.stdout)

    def test_f_jdk_deduplicate_peers_and_main_activity_contracts(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac is required")
        self.assertIsNotNone(java, "java is required")

        harness = r"""
import java.util.Arrays;
import java.util.List;
import org.automatest.chaoscontrol.ConnectionSnapshot;
import org.automatest.chaoscontrol.ConnectionSnapshot.PeerView;

public class TestSlice3Dedup {
    private static void eq(Object exp, Object act, String msg) {
        if (exp == null ? act != null : !exp.equals(act)) {
            throw new AssertionError(msg + ": expected=" + exp + " actual=" + act);
        }
    }
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        String spkiSec = "aabbcc1122330000000000000000000000000000000000000000000000000000";
        String spkiPrim = "1122334455660000000000000000000000000000000000000000000000000000";

        // 1. Collapse slot:mobile:<nick> + canonical dev-android-<spki12> sharing (slot, lowercase nick)
        PeerView ghost = new PeerView(
                "slot:mobile:phone-sec", "Phone-Sec", "", "mobile", "relay_http",
                false, false, false, 1000L, false, false, "", "");
        PeerView canonical = new PeerView(
                "dev-android-aabbcc112233", "phone-sec", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 5000L, false, false, spkiSec.toUpperCase(), "TestVendor ModelX");

        // 2. Also collapse even when canonical is older/offline and slot alias is fresher/online
        PeerView olderCanon = new PeerView(
                "dev-linux-deadbeef0001", "workstation", "linux", "desktop", "relay_http",
                false, false, false, 2000L, false, false, "", "TestVendor Workstation");
        PeerView fresherSlot = new PeerView(
                "slot:desktop:workstation", "WORKSTATION", "", "desktop", "relay_wss_e2ee",
                true, true, false, 9000L, false, false, "", "");

        // 3. Collapse case-insensitive spkiSha256 alias even across different nicknames
        PeerView spkiA = new PeerView(
                "dev-android-112233445566", "phone-primary", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 4000L, false, true, spkiPrim, "TestVendor PrimaryX");
        PeerView spkiB = new PeerView(
                "slot:mobile:old-name", "old-name", "android", "mobile", "relay_http",
                false, false, false, 3000L, false, false, spkiPrim.toUpperCase(), "");

        // 4. Distinct peer must remain separate
        PeerView other = new PeerView(
                "dev-ios-998877665544", "tablet", "ios", "mobile", "relay_wss_e2ee",
                true, true, false, 6000L, false, false, "", "TestVendor Tablet");

        // 5. B2: same (slot, nickname) with conflicting non-empty SPKI MUST NOT collapse
        String spkiConflictA = "aaaa000000000000000000000000000000000000000000000000000000000001";
        String spkiConflictB = "bbbb000000000000000000000000000000000000000000000000000000000002";
        PeerView sameNickSpkiA = new PeerView(
                "slot:mobile:shared-nick", "shared-nick", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 7000L, false, false, spkiConflictA, "TestVendor A");
        PeerView sameNickSpkiB = new PeerView(
                "slot:mobile:shared-nick-alt", "shared-nick", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 7100L, false, false, spkiConflictB, "TestVendor B");

        // 6. B2: same (slot, nickname) with conflicting non-synthetic deviceIds MUST NOT collapse
        PeerView sameNickDidA = new PeerView(
                "dev-android-000000000001", "dup-nick", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 7200L, false, false, "", "TestVendor C");
        PeerView sameNickDidB = new PeerView(
                "dev-android-000000000002", "dup-nick", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 7300L, false, false, "", "TestVendor D");

        // 7. B2 Nit #3: stale online=true must NOT mask strictly newer disconnectedByUser=true
        PeerView staleOnline = new PeerView(
                "slot:mobile:disc-peer", "disc-peer", "android", "mobile", "relay_wss_e2ee",
                true, true, false, 1000L, false, false, "", "");
        PeerView newerDisc = new PeerView(
                "dev-android-ccccddddeeee", "disc-peer", "android", "mobile", "relay_http",
                false, false, true, 5000L, false, false, "", "");

        List<PeerView> dedup = ConnectionSnapshot.deduplicatePeers(
                Arrays.asList(
                        ghost, canonical, olderCanon, fresherSlot, spkiA, spkiB, other,
                        sameNickSpkiA, sameNickSpkiB, sameNickDidA, sameNickDidB,
                        staleOnline, newerDisc));
        eq(9, dedup.size(), "dedup size");

        PeerView pSec = dedup.get(0);
        eq("dev-android-aabbcc112233", pSec.deviceId, "prefer non-slot canonical ID");
        ok(pSec.online && pSec.wsConnected, "sec online+wsConnected");
        eq(5000L, pSec.lastSeenMs, "sec freshest lastSeenMs");
        eq("android", pSec.platform, "sec platform");
        eq("TestVendor ModelX", pSec.hardwareModel, "sec hardwareModel");
        eq(spkiSec, pSec.spkiSha256, "sec spki normalized");

        PeerView pDesk = dedup.get(1);
        eq("dev-linux-deadbeef0001", pDesk.deviceId, "desk prefer canonical non-slot ID");
        ok(pDesk.online && pDesk.wsConnected, "desk keep live online+wsConnected");
        eq(9000L, pDesk.lastSeenMs, "desk freshest lastSeenMs");
        eq("TestVendor Workstation", pDesk.hardwareModel, "desk preserve hardwareModel");
        eq("linux", pDesk.platform, "desk preserve platform");

        PeerView pPrim = dedup.get(2);
        eq("dev-android-112233445566", pPrim.deviceId, "spki collapse keep canonical ID");
        eq(4000L, pPrim.lastSeenMs, "spki collapse freshest lastSeenMs");
        ok(pPrim.isSelf, "spki collapse preserve isSelf");

        PeerView pOther = dedup.get(3);
        eq("dev-ios-998877665544", pOther.deviceId, "distinct peer preserved");

        eq("slot:mobile:shared-nick", dedup.get(4).deviceId, "conflicting SPKI A preserved");
        eq("slot:mobile:shared-nick-alt", dedup.get(5).deviceId, "conflicting SPKI B preserved");
        eq("dev-android-000000000001", dedup.get(6).deviceId, "conflicting canonical ID A preserved");
        eq("dev-android-000000000002", dedup.get(7).deviceId, "conflicting canonical ID B preserved");

        PeerView pDisc = dedup.get(8);
        eq("dev-android-ccccddddeeee", pDisc.deviceId, "disc peer canonical ID");
        ok(!pDisc.online && !pDisc.wsConnected && pDisc.disconnectedByUser, "newer disconnect wins over stale online");

        System.out.println("JDK_DEDUP_OK");
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness_path = tmp_path / "TestSlice3Dedup.java"
            harness_path.write_text(harness, encoding="utf-8")
            compile_res = subprocess.run(
                [javac, "-d", str(tmp_path), str(ANDROID_SRC_DIR / "ConnectionSnapshot.java"), str(harness_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(compile_res.returncode, 0, f"javac stderr:\n{compile_res.stderr}")
            run_res = subprocess.run(
                [java, "-cp", str(tmp_path), "TestSlice3Dedup"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(run_res.returncode, 0, f"java stderr:\n{run_res.stderr}")
            self.assertIn("JDK_DEDUP_OK", run_res.stdout)

        # Contract assertions for MainActivity.java & ChaosRelayService.java
        main_src = (ANDROID_SRC_DIR / "MainActivity.java").read_text(encoding="utf-8")
        relay_svc_src = (ANDROID_SRC_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")

        # MainActivity sends target_nickname, device_id, and slot on Disconnect and Rename without stripping slot:.
        self.assertNotIn('!deviceId.startsWith("slot:")', main_src)
        self.assertIn('.put("target_nickname", targetNickname.trim().toLowerCase(Locale.ROOT))', main_src)
        self.assertIn('.put("device_id", deviceId.trim())', main_src)
        self.assertIn('? "Rename This Phone"', main_src)
        self.assertIn(': ("Rename " + displayTarget)', main_src)
        self.assertIn('d.optBoolean("ws_connected", d.optBoolean("online", false))', main_src)
        self.assertIn('d.optString("hardware_model", "")', main_src)

        # ChaosRelayService sends hardware_model separately and derives canonical dev-android-<spki12> ID.
        self.assertIn("static String deriveCanonicalMobileDeviceId(String spkiSha256)", relay_svc_src)
        self.assertIn('.put("hardware_model", hardwareModel)', relay_svc_src)
        self.assertIn('hello.put("device_id", canonicalDeviceId);', relay_svc_src)
        self.assertIn("String cleanIdLower = deviceId.trim().toLowerCase(Locale.ROOT);", main_src)

    def test_g_b1_pop_self_upgrade_and_hijack_rejection(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node runtime is required for pure-stdlib ECDSA P-256 PoP test")

        def _sign_ws_pop_p256(transcript: bytes, priv_pem: str = "") -> dict[str, str]:
            js = """
import crypto from "node:crypto";
const input = JSON.parse(process.argv[1]);
let priv;
let pub;
if (input.priv_pem) {
  priv = crypto.createPrivateKey(input.priv_pem);
  pub = crypto.createPublicKey(priv);
} else {
  const kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  priv = kp.privateKey;
  pub = kp.publicKey;
}
const spkiDer = pub.export({ type: "spki", format: "der" });
const msg = Buffer.from(input.transcript_b64, "base64");
const sigDer = crypto.sign("sha256", msg, { key: priv, dsaEncoding: "der" });
console.log(JSON.stringify({
  priv_pem: priv.export({ type: "pkcs8", format: "pem" }).toString(),
  spki_b64: spkiDer.toString("base64"),
  spki_hex: crypto.createHash("sha256").update(spkiDer).digest("hex"),
  sig_b64: sigDer.toString("base64"),
}));
"""
            proc = subprocess.run(
                [node, "--input-type=module", "-e", js, json.dumps({
                    "priv_pem": priv_pem,
                    "transcript_b64": base64.b64encode(transcript).decode("ascii"),
                })],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"node sign failed: {proc.stderr}")
            return json.loads(proc.stdout)

        async def scenario(mod, state, port: int) -> None:
            kp_meta = _sign_ws_pop_p256(b"init")
            spki_b64 = kp_meta["spki_b64"]
            spki_hex = kp_meta["spki_hex"]
            priv_pem = kp_meta["priv_pem"]
            pop_dev_id = f"dev-android-{spki_hex[:12]}"

            # 0. Keep phone-primary connected so pop-phone and attacker are both secondary mobiles.
            r_prim, w_prim, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-primary",
                hello_device_id=PRIM_DEV_ID,
            )
            await _sync_ws_barrier(r_prim, w_prim, b"pm0")

            # 1. PoP-verified peer connects on provisional slot:mobile:pop-phone and upgrades cleanly via device_hello.
            r_pop, w_pop = await asyncio.open_connection("127.0.0.1", port)
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            w_pop.write(
                (
                    f"GET /ws?slot=mobile&nickname=pop-phone HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            await w_pop.drain()
            head = await asyncio.wait_for(r_pop.readuntil(b"\r\n\r\n"), timeout=5.0)
            self.assertIn(b" 101 ", head.splitlines()[0])
            chal = await _ws_read_json(r_pop)
            nonce = str(chal["nonce"])
            sig_hmac = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            prov_did = "slot:mobile:pop-phone"
            pop_msg = mod._ws_peer_pop_transcript(nonce, "mobile", prov_did, spki_hex)
            pop_sig_b64 = _sign_ws_pop_p256(pop_msg, priv_pem=priv_pem)["sig_b64"]
            w_pop.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "auth",
                        "hmac": sig_hmac,
                        "slot": "mobile",
                        "platform": "android",
                        "nickname": "pop-phone",
                        "spki_sha256": spki_hex,
                        "peer_spki_b64": spki_b64,
                        "peer_pop_sig_b64": pop_sig_b64,
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_pop.drain()
            authed = await _ws_read_json(r_pop)
            self.assertEqual(authed.get("type"), "authed", authed)
            self.assertEqual(authed["device_id"], prov_did)

            w_pop.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "device_hello",
                        "slot": "mobile",
                        "nickname": "pop-phone",
                        "platform": "android",
                        "device_id": pop_dev_id,
                        "hardware_model": "TestVendor PopPhone",
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_pop.drain()
            await _sync_ws_barrier(r_pop, w_pop, b"pop1")

            self.assertIn(pop_dev_id, state.fleet_peers)
            self.assertNotIn(prov_did, state.fleet_peers)
            ident = state.fleet_writer_identities.get(pop_dev_id) or {}
            self.assertTrue(ident.get("pop_verified"), ident)
            self.assertEqual(ident.get("spki_sha256"), spki_hex)

            # Close PoP peer so target is offline, then attempt hijack by unverified caller.
            w_pop.close()
            await w_pop.wait_closed()
            # Ensure cleanup ran deterministically via a lightweight HTTP read.
            await _http_request(port, "GET", "/devices", secret=TEST_SECRET)

            r_atk, w_atk, authed_atk = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="attacker",
                hello_device_id=pop_dev_id,
            )
            await _sync_ws_barrier(r_atk, w_atk, b"atk1")
            self.assertEqual(authed_atk["device_id"], "slot:mobile:attacker")
            self.assertIn("slot:mobile:attacker", state.fleet_writers)
            self.assertNotIn(pop_dev_id, state.fleet_writers)
            self.assertEqual(state.fleet_peers[pop_dev_id]["spki_sha256"], spki_hex)
            self.assertEqual(state.fleet_peers[pop_dev_id]["nickname"], "pop-phone")

            # Direct _rekey_fleet_peer_locked check: unverified caller MUST NOT inherit prior occupant's pop_verified
            # and MUST NOT pop an offline SPKI-pinned ghost.
            pinned_ghost_did = "slot:mobile:victim"
            state.fleet_peers[pinned_ghost_did] = {
                "device_id": pinned_ghost_did,
                "slot": "mobile",
                "nickname": "victim",
                "spki_sha256": spki_hex,
                "last_seen_ms": 1,
            }
            fake_prev_w = object()
            state.fleet_writer_identities["dev-android-inherit1"] = {
                "slot": "mobile",
                "spki_sha256": spki_hex,
                "pop_verified": True,
                "writer": fake_prev_w,
            }
            mod._rekey_fleet_peer_locked(
                state,
                "slot:mobile:attacker",
                "dev-android-inherit1",
                w_atk,
                slot="mobile",
                nickname="victim",
                platform="android",
                spki_sha256="",
                pop_verified=False,
                hardware_model="",
                capabilities=None,
                now_ms=10,
            )
            new_ident = state.fleet_writer_identities["dev-android-inherit1"]
            self.assertFalse(new_ident["pop_verified"])
            self.assertEqual(new_ident["spki_sha256"], "")
            self.assertIn(pinned_ghost_did, state.fleet_peers)

            w_atk.close()
            w_prim.close()
            await w_atk.wait_closed()
            await w_prim.wait_closed()

        self._run_with_relay(scenario)

    def test_h_b3_desktop_slot_input_cross_slot_isolation_and_offline_cap(self) -> None:
        async def scenario(mod, state, port: int) -> None:
            r_prim, w_prim, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="mobile",
                nickname="phone-primary",
                hello_device_id=PRIM_DEV_ID,
            )
            await _sync_ws_barrier(r_prim, w_prim, b"pm")

            r_desk, w_desk, _ = await _ws_connect(
                port,
                secret=TEST_SECRET,
                slot="desktop",
                nickname="workstation",
                hello_device_id=DESK_DEV_ID,
            )
            await _sync_ws_barrier(r_desk, w_desk, b"dk")

            # 1. Offline stream.start flooding MUST NOT exhaust MAX_STREAM_SESSIONS.
            for idx in range(mod.MAX_STREAM_SESSIONS + 5):
                w_prim.write(
                    _make_ws_frame(
                        0x1,
                        json.dumps({
                            "type": "stream.start",
                            "host_device_id": f"dev-offline-{idx:04d}",
                            "requested_fps": 30,
                            "viewer_visible": True,
                        }).encode("utf-8"),
                        masked=True,
                    )
                )
                await w_prim.drain()
                off_ack = await _ws_read_json(r_prim)
                self.assertEqual(off_ack.get("error_code"), "ERR_TARGET_OFFLINE")
            self.assertEqual(len(state.stream_sessions), 0)

            # 2. stream.start + stream.input targeting slot:desktop:workstation route cleanly.
            w_prim.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.start",
                        "host_device_id": "slot:desktop:workstation",
                        "requested_fps": 30,
                        "viewer_visible": True,
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_prim.drain()
            start_ack = await _ws_read_json(r_prim)
            self.assertTrue(start_ack.get("ok"), start_ack)
            fwd_start = await _ws_read_json(r_desk)
            self.assertEqual(fwd_start["type"], "stream.start")

            w_prim.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "stream.input",
                        "host_device_id": "slot:desktop:workstation",
                        "dst_device_id": "slot:desktop:workstation",
                        "generation_epoch": start_ack["generation_epoch"],
                        "action": "tap",
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_prim.drain()
            in_ack = await _ws_read_json(r_prim)
            self.assertTrue(in_ack.get("ok"), in_ack)
            self.assertTrue(in_ack.get("routed"), in_ack)
            fwd_in = await _ws_read_json(r_desk)
            self.assertEqual(fwd_in["type"], "stream.input")

            # 3. Cross-slot same-nickname isolation: _collect_stream_host_aliases refuses to union distinct peers.
            state.fleet_peers["dev-android-shared000001"] = {
                "device_id": "dev-android-shared000001",
                "slot": "mobile",
                "nickname": "shared-alias",
                "platform": "android",
            }
            state.fleet_peers["dev-linux-shared000002"] = {
                "device_id": "dev-linux-shared000002",
                "slot": "desktop",
                "nickname": "shared-alias",
                "platform": "linux",
            }
            aliases, preferred = state._collect_stream_host_aliases("shared-alias")
            self.assertEqual(aliases, {"shared-alias"})
            self.assertEqual(preferred, [])

            # 4. R2-B2: Fabricated offline host IDs via stream.input / stream.frame / stream.status / stream.stop
            #    MUST NOT allocate dead stream_sessions or exhaust MAX_STREAM_SESSIONS.
            before_sess_keys = set(state.stream_sessions.keys())
            for i in range(70):
                ghost_host = f"dev-ghost-offline-{i:03d}"
                for mtype in ("stream.input", "stream.frame", "stream.status"):
                    w_prim.write(
                        _make_ws_frame(
                            0x1,
                            json.dumps({
                                "type": mtype,
                                "host_device_id": ghost_host,
                                "dst_device_id": ghost_host,
                                "generation_epoch": 1,
                            }).encode("utf-8"),
                            masked=True,
                        )
                    )
                    await w_prim.drain()
                    rej = await _ws_read_json(r_prim)
                    self.assertFalse(rej.get("ok"), (mtype, rej))
                    self.assertEqual(rej.get("error_code"), "ERR_TARGET_OFFLINE", (mtype, rej))
                w_prim.write(
                    _make_ws_frame(
                        0x1,
                        json.dumps({
                            "type": "stream.stop",
                            "host_device_id": ghost_host,
                            "dst_device_id": ghost_host,
                        }).encode("utf-8"),
                        masked=True,
                    )
                )
                await w_prim.drain()
                stop_ack = await _ws_read_json(r_prim)
                self.assertTrue(stop_ack.get("ok"), stop_ack)
            self.assertEqual(set(state.stream_sessions.keys()), before_sess_keys)

            # 5. R2-B1: Primary mobile device_hello MUST NOT hijack an offline peer's canonical device_id
            #    by spoofing cand_nick in device_hello payload.
            victim_did = "dev-android-998877665544"
            state.fleet_peers[victim_did] = {
                "device_id": victim_did,
                "slot": "mobile",
                "nickname": "victim-phone",
                "platform": "android",
                "online": False,
                "ws_connected": False,
                "last_seen_ms": state.now_ms() - 5_000,
            }
            w_prim.write(
                _make_ws_frame(
                    0x1,
                    json.dumps({
                        "type": "device_hello",
                        "slot": "mobile",
                        "nickname": "victim-phone",
                        "device_id": victim_did,
                        "platform": "android",
                    }).encode("utf-8"),
                    masked=True,
                )
            )
            await w_prim.drain()
            # Probe via ping/pong barrier so device_hello is processed cleanly (no sleep).
            w_prim.write(_make_ws_frame(0x9, b"b1-sync", masked=True))
            await w_prim.drain()
            op, payload = await _ws_read_frame(r_prim)
            self.assertEqual(op, 0xA)
            self.assertEqual(payload, b"b1-sync")
            self.assertNotEqual(state.devices["mobile"].get("device_id"), victim_did)
            self.assertFalse(state.fleet_peers[victim_did].get("online"))

            w_desk.close()
            w_prim.close()
            await w_desk.wait_closed()
            await w_prim.wait_closed()

        self._run_with_relay(scenario)


if __name__ == "__main__":
    unittest.main()
