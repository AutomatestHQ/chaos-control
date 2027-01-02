#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real loopback E2E & policy suite for PDCA-2 2G (#356, #346, #290, Caliber v2.1).

Covers:
  1. Multi-device (`phone` + `op13`) DeviceRegistry collision/SPKI conflict + live
     local loopback relay concurrent WS sessions, independent readiness,
     AMBIGUOUS_DEVICE_TARGET, zero cross-device bleed, and disconnect isolation (#356).
  2. Live loopback relay + StandaloneDesktopDaemon + DesktopCompanionServer with
     >= 5 AES-256-GCM E2EE non-blank PNG frames, zero plaintext on relay, input
     dispatch, fail-closed FLAG_SECURE pixel stripping + cache purge for late-joining
     WS client, and clean disconnect/reconnect recovery (#346).
  3. Caliber v2.1 desktop & Android policy, optical alignment, RTL logical properties,
     CaliberAsyncAction, Offline tabular-nums pill, 48dp/48px close controls, and
     0% #005596 / zero U+2014 em-dash hygiene (#346, #356).
  4. Issue #290 Android CodeMirror ancestor-walk zero silent catch, Ctrl+A
     keycombination fallback, DISPLAY_EXPIRED_RELAUNCH_REQUIRED, MobileCommandHints,
     and MID_RUN_APPROVALS_ALLOWED == 0.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (REPO_ROOT, REPO_ROOT / "desktop-agent", REPO_ROOT / "relay-server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from core.device_registry import DeviceRegistry, SlotOccupiedError  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_RELAY_MOD = _load_mod("pdca2_2g_relay", "relay-server/chaos_control_relay.py")
_DAEMON_MOD = _load_mod("pdca2_2g_daemon", "desktop-agent/chaos_desktop_daemon.py")
_STREAM_MOD = _load_mod("pdca2_2g_stream_backend", "desktop-agent/desktop_stream_backend.py")
_COMPANION_MOD = _load_mod("pdca2_2g_companion", "desktop-agent/desktop_companion_ui.py")
_CALIBER_KIT = _load_mod("pdca2_2g_caliber_kit", "desktop-agent/caliber_desktop_kit.py")


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_png_bytes(width: int, height: int, seed: int = 0) -> bytes:
    """Build a real, non-blank valid PNG image using pure stdlib."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", crc)

    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            row.extend([(x * 7 + y * 3 + seed * 13) & 0xFF, (x * 3 + seed) & 0xFF, (200 - y + seed) & 0xFF])
        rows.append(bytes(row))
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b"")


def _decode_png_and_check_non_blank(png_bytes: bytes) -> tuple[int, int, int]:
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AssertionError("Invalid PNG signature")
    pos = 8
    width = height = 0
    idat_chunks: list[bytes] = []
    saw_iend = False
    while pos + 8 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        cdata = png_bytes[pos + 8 : pos + 8 + length]
        crc_expected = struct.unpack(">I", png_bytes[pos + 8 + length : pos + 12 + length])[0]
        if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) != crc_expected:
            raise AssertionError(f"PNG CRC mismatch in chunk {ctype!r}")
        pos += 12 + length
        if ctype == b"IHDR":
            width, height = struct.unpack(">II", cdata[:8])
        elif ctype == b"IDAT":
            idat_chunks.append(cdata)
        elif ctype == b"IEND":
            saw_iend = True
            break
    if not saw_iend or width <= 0 or height <= 0 or not idat_chunks:
        raise AssertionError(f"Incomplete PNG: {width}x{height} iend={saw_iend}")
    raw = zlib.decompress(b"".join(idat_chunks))
    distinct = len(set(raw[: min(len(raw), 4096)]))
    if distinct < 3:
        raise AssertionError(f"Blank/flat PNG (distinct={distinct})")
    return width, height, distinct


class _BufferedWsSocket:
    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self.sock = sock
        self.buf = bytearray(initial)

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def settimeout(self, timeout: float) -> None:
        self.sock.settimeout(timeout)

    def recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("WS socket closed")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def close(self) -> None:
        self.sock.close()


def _ws_connect(host: str, port: int, path: str, headers: dict[str, str] | None = None) -> _BufferedWsSocket:
    sock = socket.create_connection((host, port), timeout=5.0)
    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise RuntimeError("EOF during WS handshake")
        resp += chunk
    hdr_part, leftover = resp.split(b"\r\n\r\n", 1)
    status_line = hdr_part.split(b"\r\n", 1)[0].decode("latin1")
    if "101" not in status_line:
        sock.close()
        raise RuntimeError(f"WS rejected: {status_line}")
    return _BufferedWsSocket(sock, leftover)


def _ws_send_json(sock: _BufferedWsSocket, doc: dict[str, Any]) -> None:
    payload = json.dumps(doc).encode("utf-8")
    mask = secrets.token_bytes(4)
    n = len(payload)
    hdr = bytearray([0x81])
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(hdr) + masked)


def _ws_recv_json(sock: _BufferedWsSocket, timeout: float = 5.0) -> dict[str, Any]:
    sock.settimeout(timeout)
    while True:
        b1, b2 = sock.recv_exact(2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", sock.recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", sock.recv_exact(8))[0]
        mask_key = sock.recv_exact(4) if masked else b""
        payload = sock.recv_exact(length) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        if opcode == 0x9:
            mask = secrets.token_bytes(4)
            sock.sendall(
                bytes(bytearray([0x8A, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))
            )
            continue
        if opcode == 0x8:
            raise EOFError("WS close received")
        if opcode == 0x1:
            return json.loads(payload.decode("utf-8"))


def _relay_auth_ws(
    port: int,
    relay_secret: str,
    *,
    slot: str = "mobile",
    device_id: str,
    nickname: str,
    platform: str = "android",
) -> tuple[_BufferedWsSocket, dict[str, Any]]:
    query = urllib.parse.urlencode({"slot": slot, "nickname": nickname, "platform": platform})
    ws = _ws_connect("127.0.0.1", port, f"/ws?{query}")
    chal = _ws_recv_json(ws, timeout=5.0)
    assert chal.get("type") == "challenge", chal
    sig = hmac.new(relay_secret.encode("utf-8"), str(chal["nonce"]).encode("utf-8"), hashlib.sha256).hexdigest()
    _ws_send_json(
        ws,
        {
            "type": "auth",
            "hmac": sig,
            "slot": slot,
            "device_id": device_id,
            "nickname": nickname,
            "platform": platform,
        },
    )
    ack = _ws_recv_json(ws, timeout=5.0)
    assert ack.get("type") == "authed", ack
    return ws, ack


def _http_json(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, resp_hdrs, json.loads(raw)


_MISSING = object()


def _restore_relay_globals(orig_env: dict[str, Any], orig_attrs: dict[str, Any]) -> None:
    for name, prev in orig_attrs.items():
        if prev is _MISSING:
            if hasattr(_RELAY_MOD, name):
                delattr(_RELAY_MOD, name)
        else:
            setattr(_RELAY_MOD, name, prev)
    for k, v in orig_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _start_local_relay(
    *,
    relay_secret: str,
    owner_spki_b64: str,
    receipt_journal: Path,
    require_e2ee_v2: bool = True,
) -> tuple[int, Any, asyncio.AbstractEventLoop, threading.Thread, list[asyncio.Event], dict[str, Any], dict[str, Any]]:
    relay_port = _free_loopback_port()
    env_keys = (
        "CHAOS_CONTROL_SECRET",
        "OWNER_ECDSA_SPKI_B64",
        "CHAOS_REQUIRE_E2EE_V2",
        "CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO",
        "CHAOS_RELAY_RECEIPT_JOURNAL",
    )
    orig_env = {k: os.environ.get(k) for k in env_keys}
    attr_names = ("SECRET", "OWNER_ECDSA_SPKI_B64", "REQUIRE_E2EE_V2")
    orig_attrs = {name: getattr(_RELAY_MOD, name, _MISSING) for name in attr_names}

    os.environ["CHAOS_CONTROL_SECRET"] = relay_secret
    os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64
    os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1" if require_e2ee_v2 else "0"
    os.environ["CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO"] = "1"
    os.environ["CHAOS_RELAY_RECEIPT_JOURNAL"] = str(receipt_journal)

    _RELAY_MOD.SECRET = relay_secret
    _RELAY_MOD.OWNER_ECDSA_SPKI_B64 = owner_spki_b64
    _RELAY_MOD.REQUIRE_E2EE_V2 = require_e2ee_v2

    loop: asyncio.AbstractEventLoop | None = None
    thread: threading.Thread | None = None
    stop_holder: list[asyncio.Event] = []
    try:
        state = _RELAY_MOD.RelayState(relay_secret)
        loop = asyncio.new_event_loop()
        ready = threading.Event()

        def _run() -> None:
            assert loop is not None
            asyncio.set_event_loop(loop)

            async def _serve() -> None:
                ev = asyncio.Event()
                stop_holder.append(ev)
                srv = await asyncio.start_server(
                    lambda r, w: _RELAY_MOD.handle_client(state, r, w),
                    "127.0.0.1",
                    relay_port,
                )
                ready.set()
                async with srv:
                    await ev.wait()
                    srv.close()
                    for t in list(state._active_client_tasks):
                        t.cancel()
                    if state._active_client_tasks:
                        await asyncio.gather(*list(state._active_client_tasks), return_exceptions=True)

            try:
                loop.run_until_complete(_serve())
            finally:
                loop.close()

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        if not ready.wait(5.0):
            raise RuntimeError("Local relay failed to start")
        return relay_port, state, loop, thread, stop_holder, orig_env, orig_attrs
    except Exception:
        if loop is not None and thread is not None:
            _stop_local_relay(loop, thread, stop_holder, orig_env, orig_attrs)
        else:
            _restore_relay_globals(orig_env, orig_attrs)
        raise


def _stop_local_relay(
    loop: asyncio.AbstractEventLoop,
    thread: threading.Thread,
    stop_holder: list[asyncio.Event],
    orig_env: dict[str, Any],
    orig_attrs: dict[str, Any],
) -> None:
    try:
        if stop_holder and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(stop_holder[0].set)
            except RuntimeError:
                pass
        thread.join(timeout=3.0)
    finally:
        _restore_relay_globals(orig_env, orig_attrs)


class TestPdca2LiveMirrorMultideviceE2E(unittest.TestCase):
    def test_01_multidevice_phone_op13_concurrent_relay_and_slot_collision_356(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-pdca2-2g-356-") as td:
            td_path = Path(td)
            vault = cc.generate_owner_vault(td_path / "secrets", owner_identifier="owner@example.com")
            owner_spki_b64 = str(vault["owner_pub_spki_b64"])

            _, phone_spki = cc.generate_p256_keypair()
            _, op13_spki = cc.generate_p256_keypair()
            phone_spki_b64 = base64.b64encode(phone_spki).decode("ascii")
            op13_spki_b64 = base64.b64encode(op13_spki).decode("ascii")

            reg = DeviceRegistry(vault)
            phone_entry = reg.enroll_device(
                slot="mobile",
                nickname="phone",
                platform="android",
                device_spki_b64=phone_spki_b64,
            )
            op13_entry = reg.register_named_device(
                slot="mobile",
                nickname="op13",
                platform="android",
                device_spki_b64=op13_spki_b64,
            )
            self.assertEqual(phone_entry["nickname"], "phone")
            self.assertEqual(op13_entry["nickname"], "op13")

            # Active slot collision with rotate=False MUST fail closed with SlotOccupiedError
            with self.assertRaises(SlotOccupiedError):
                _, op13_new_spki = cc.generate_p256_keypair()
                reg.register_named_device(
                    slot="mobile",
                    nickname="op13",
                    platform="android",
                    device_spki_b64=base64.b64encode(op13_new_spki).decode("ascii"),
                    rotate=False,
                )

            # Duplicate hardware SPKI across devices MUST fail closed with SPKI_CONFLICT
            with self.assertRaises(cc.ChaosSecurityError) as spki_ctx:
                reg.register_named_device(
                    slot="mobile",
                    nickname="op13b",
                    platform="android",
                    device_spki_b64=phone_spki_b64,
                )
            self.assertEqual(spki_ctx.exception.code, "SPKI_CONFLICT")

            # Live local loopback relay with concurrent phone + op13 WS sessions
            relay_secret = secrets.token_hex(24)
            relay_port, _rstate, rloop, rthread, rstop, oenv, oattrs = _start_local_relay(
                relay_secret=relay_secret,
                owner_spki_b64=owner_spki_b64,
                receipt_journal=td_path / "receipts.jsonl",
                require_e2ee_v2=False,
            )
            ws_phone: _BufferedWsSocket | None = None
            ws_op13: _BufferedWsSocket | None = None
            stop_handlers = threading.Event()
            phone_cmds: list[dict[str, Any]] = []
            op13_cmds: list[dict[str, Any]] = []
            handler_threads: list[threading.Thread] = []

            def _serve_device(ws: _BufferedWsSocket, label: str, bucket: list[dict[str, Any]]) -> None:
                while not stop_handlers.is_set():
                    try:
                        msg = _ws_recv_json(ws, timeout=0.4)
                    except (socket.timeout, TimeoutError):
                        continue
                    except (EOFError, OSError):
                        break
                    if msg.get("type") == "rpc" and msg.get("id"):
                        payload = msg.get("payload") or {}
                        bucket.append(payload)
                        _ws_send_json(
                            ws,
                            {
                                "type": "rpc_result",
                                "id": msg["id"],
                                "result": {
                                    "ok": True,
                                    "handled_by": label,
                                    "cmd": payload.get("cmd"),
                                },
                            },
                        )

            try:
                ws_phone, _ = _relay_auth_ws(
                    relay_port,
                    relay_secret,
                    slot="mobile",
                    device_id="dev-phone-2g",
                    nickname="phone",
                    platform="android",
                )
                ws_op13, _ = _relay_auth_ws(
                    relay_port,
                    relay_secret,
                    slot="mobile",
                    device_id="dev-op13-2g",
                    nickname="op13",
                    platform="android",
                )
                for ws, lbl, bucket in ((ws_phone, "phone", phone_cmds), (ws_op13, "op13", op13_cmds)):
                    t = threading.Thread(target=_serve_device, args=(ws, lbl, bucket), daemon=True)
                    t.start()
                    handler_threads.append(t)

                auth_hdr = {"Authorization": f"Bearer {relay_secret}"}
                st_dev, _, dev_doc = _http_json(relay_port, "GET", "/devices", headers=auth_hdr)
                self.assertEqual(st_dev, 200)
                online_nicks = {
                    p.get("nickname")
                    for p in ((dev_doc.get("fleet") or {}).get("peers") or [])
                    if p.get("online") and p.get("slot") == "mobile"
                }
                self.assertTrue({"phone", "op13"}.issubset(online_nicks), dev_doc)

                # Untargeted RPC with 2 concurrent mobile peers MUST return 409 AMBIGUOUS_DEVICE_TARGET
                st_amb, _, amb_doc = _http_json(relay_port, "POST", "/rpc", {"cmd": "tree"}, headers=auth_hdr)
                self.assertEqual(st_amb, 409, amb_doc)
                self.assertEqual(amb_doc.get("error_code"), "AMBIGUOUS_DEVICE_TARGET")
                self.assertEqual(sorted(amb_doc.get("candidates") or []), ["op13", "phone"])

                # Targeted RPC routes independently with zero cross-device bleed
                st_p, _, res_p = _http_json(
                    relay_port, "POST", "/rpc", {"cmd": "tree", "target_nickname": "phone"}, headers=auth_hdr
                )
                st_o, _, res_o = _http_json(
                    relay_port, "POST", "/rpc", {"cmd": "tree", "target_nickname": "op13"}, headers=auth_hdr
                )
                self.assertEqual(st_p, 200, res_p)
                self.assertEqual(res_p.get("handled_by"), "phone")
                self.assertEqual(st_o, 200, res_o)
                self.assertEqual(res_o.get("handled_by"), "op13")
                self.assertEqual(len(phone_cmds), 1)
                self.assertEqual(len(op13_cmds), 1)

                # Disconnect isolation: closing op13 leaves phone online & serving
                ws_op13.close()
                ws_op13 = None
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    st_after, _, doc_after = _http_json(relay_port, "GET", "/devices", headers=auth_hdr)
                    online_after = {
                        p.get("nickname")
                        for p in ((doc_after.get("fleet") or {}).get("peers") or [])
                        if p.get("online") and p.get("slot") == "mobile"
                    }
                    if st_after == 200 and online_after == {"phone"}:
                        break
                    threading.Event().wait(0.05)

                st_iso, _, res_iso = _http_json(relay_port, "POST", "/rpc", {"cmd": "tree"}, headers=auth_hdr)
                self.assertEqual(st_iso, 200, res_iso)
                self.assertEqual(res_iso.get("handled_by"), "phone")
            finally:
                stop_handlers.set()
                for ws in (ws_phone, ws_op13):
                    if ws is not None:
                        ws.close()
                for t in handler_threads:
                    t.join(timeout=2.0)
                _stop_local_relay(rloop, rthread, rstop, oenv, oattrs)

    def test_02_live_loopback_stream_flag_secure_redaction_and_reconnect_346(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-pdca2-2g-346-") as td:
            td_path = Path(td)
            secrets_dir = td_path / "secrets"
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            owner_priv_pem = (secrets_dir / "owner_signing_key.pem").read_text(encoding="utf-8")
            owner_spki_b64 = str(vault["owner_pub_spki_b64"])
            owner_pub_pem = f"-----BEGIN PUBLIC KEY-----\n{owner_spki_b64}\n-----END PUBLIC KEY-----\n"

            viewer_priv_pem, viewer_spki_der = cc.generate_p256_keypair()
            viewer_spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
            viewer_pub_pem = f"-----BEGIN PUBLIC KEY-----\n{viewer_spki_b64}\n-----END PUBLIC KEY-----\n"

            desk_priv_pem, desk_spki_der = cc.generate_p256_keypair()
            desk_spki_b64 = base64.b64encode(desk_spki_der).decode("ascii")
            (secrets_dir / "desktop_device_key.pem").write_text(desk_priv_pem, encoding="utf-8")

            reg = DeviceRegistry(vault)
            desk_entry = reg.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=desk_spki_b64,
            )
            host_device_id = str(desk_entry.get("device_id") or "workstation")

            cert = cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv_pem,
                owner_spki_pem=owner_pub_pem,
                viewer_device_spki_pem=viewer_pub_pem,
                host_scope=host_device_id,
            )

            # Verify validate_stream_frame FLAG_SECURE fail-closed stripping directly
            sample_png = _make_png_bytes(32, 24, seed=7)
            sample_png_b64 = base64.b64encode(sample_png).decode("ascii")
            redacted = _COMPANION_MOD.validate_stream_frame(
                {
                    "mime": "image/png",
                    "data_b64": sample_png_b64,
                    "width": 32,
                    "height": 24,
                    "fps": 60.0,
                    "flag_secure": True,
                    "hud_excluded": False,
                }
            )
            self.assertEqual(redacted["data_b64"], "")
            self.assertIs(redacted["flag_secure"], True)
            self.assertIs(redacted["redacted"], True)
            self.assertEqual(redacted["fps"], 0.0)
            self.assertIs(redacted["hud_excluded"], True)

            redacted_no_data = _COMPANION_MOD.validate_stream_frame(
                {"mime": "image/png", "secure_redacted": True, "width": 0, "height": 0}
            )
            self.assertEqual(redacted_no_data["data_b64"], "")
            self.assertIs(redacted_no_data["flag_secure"], True)
            self.assertIs(redacted_no_data["redacted"], True)

            normal_validated = _COMPANION_MOD.validate_stream_frame(
                {"mime": "image/png", "data_b64": sample_png_b64, "width": 32, "height": 24, "fps": 30}
            )
            self.assertIs(normal_validated["flag_secure"], False)
            self.assertIs(normal_validated["redacted"], False)
            self.assertEqual(normal_validated["data_b64"], sample_png_b64)

            relay_secret = secrets.token_hex(24)
            relay_port, _rstate, rloop, rthread, rstop, oenv, oattrs = _start_local_relay(
                relay_secret=relay_secret,
                owner_spki_b64=owner_spki_b64,
                receipt_journal=td_path / "relay_receipts.jsonl",
            )
            relay_url = f"http://127.0.0.1:{relay_port}"

            frame_seq = [0]

            def _capture_provider(_disp: str = "display-0") -> tuple[bytes, int, int, str]:
                idx = frame_seq[0]
                frame_seq[0] += 1
                w, h = 96, 54
                row = bytearray()
                for x in range(w):
                    row.extend([(x * 3 + idx * 17) & 0xFF, (x + idx * 7) & 0xFF, (210 - x + idx * 5) & 0xFF, 255])
                return bytes(row) * h, w, h, "bgra"

            injected_events: list[dict[str, Any]] = []

            class _RecordingInjector(_STREAM_MOD.DesktopOsInputInjector):
                def inject(self, payload: dict[str, Any]) -> dict[str, Any]:
                    ev = {"ok": True, "injected": True, "action": str(payload.get("action") or "tap")}
                    injected_events.append(ev)
                    return ev

            bus_root = td_path / "bus"
            ws_root = td_path / "workspace"
            ws_root.mkdir()
            daemon = _DAEMON_MOD.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url=relay_url,
                relay_ws_url=f"ws://127.0.0.1:{relay_port}/ws",
                relay_secret=relay_secret,
                mock_backend=False,
                allow_pure_python_test_crypto=True,
            )
            daemon._stream_capturer = _STREAM_MOD.DesktopFrameCapturer(frame_provider=_capture_provider)
            daemon._stream_input_injector = _RecordingInjector()

            daemon_loop = asyncio.new_event_loop()
            ws_stop_ev: list[asyncio.Event] = []
            daemon_ws_client = _DAEMON_MOD.DesktopRelayWsClient(
                daemon,
                relay_ws_url=f"ws://127.0.0.1:{relay_port}/ws",
                relay_secret=relay_secret,
            )

            def _run_daemon_ws() -> None:
                asyncio.set_event_loop(daemon_loop)
                ev = asyncio.Event()
                ws_stop_ev.append(ev)
                daemon_loop.run_until_complete(daemon_ws_client.run_forever(stop_event=ev))

            daemon_thread = threading.Thread(target=_run_daemon_ws, daemon=True)
            daemon_thread.start()

            companion = _COMPANION_MOD.DesktopCompanionServer(
                backend=_COMPANION_MOD.CompanionBackend(
                    relay_url=relay_url,
                    secrets_dir=secrets_dir,
                    relay_secret=relay_secret,
                ),
                host="127.0.0.1",
                port=0,
            )

            viewer_ws: _BufferedWsSocket | None = None
            comp_ws_1: _BufferedWsSocket | None = None
            comp_ws_2: _BufferedWsSocket | None = None
            wait_ev = threading.Event()
            try:
                companion.start()
                # Wait for desktop peer online in relay
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    st_d, _, ddoc = _http_json(
                        relay_port, "GET", "/devices", headers={"Authorization": f"Bearer {relay_secret}"}
                    )
                    peers = (ddoc.get("fleet") or {}).get("peers") or []
                    if st_d == 200 and any(p.get("online") and p.get("slot") == "desktop" for p in peers):
                        break
                    wait_ev.wait(0.05)

                # Authenticate companion UI via real HTTP cookie & connect WS client #1
                cport = companion.port
                tok = companion.launch_url.split("#token=", 1)[1]
                st_auth, auth_hdrs, _ = _http_json(
                    cport,
                    "POST",
                    "/api/auth/session",
                    {"token": tok},
                    headers={
                        "Host": f"127.0.0.1:{cport}",
                        "Origin": f"http://127.0.0.1:{cport}",
                        "X-Chaos-CSRF": "1",
                    },
                )
                self.assertEqual(st_auth, 200)
                set_cookie = auth_hdrs["set-cookie"]
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                cookie = set_cookie.split(";", 1)[0]
                comp_ws_1 = _ws_connect(
                    "127.0.0.1",
                    cport,
                    "/ws/companion",
                    {"Origin": f"http://127.0.0.1:{cport}", "Cookie": cookie},
                )

                # Connect viewer WS to relay & send signed stream.start
                viewer_ws, _ = _relay_auth_ws(
                    relay_port,
                    relay_secret,
                    slot="mobile",
                    device_id="android-phone-2g",
                    nickname="phone",
                    platform="android",
                )
                start_pop = cc.sign_stream_pop(
                    viewer_priv_pem=viewer_priv_pem,
                    viewer_device_spki_pem=viewer_pub_pem,
                    cmd="stream.start",
                    target_host=host_device_id,
                    generation_epoch=1,
                )
                _ws_send_json(
                    viewer_ws,
                    {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "generation_epoch": 1,
                        "dst_device_id": host_device_id,
                        "host_device_id": host_device_id,
                        "viewer_device_id": "android-phone-2g",
                        "requested_fps": 30,
                        "request_control": True,
                        "viewer_visible": True,
                        "peer_stream_cert": cert,
                        "stream_pop": start_pop,
                    },
                )

                decoded = 0
                r_deadline = time.monotonic() + 10.0
                while decoded < 5 and time.monotonic() < r_deadline:
                    pkt = _ws_recv_json(viewer_ws, timeout=5.0)
                    if pkt.get("type") != "stream.frame":
                        continue
                    self.assertNotIn("frame_b64", pkt)
                    self.assertNotIn("frame_sha256", pkt)
                    self.assertEqual(pkt.get("e2ee_alg"), "AES-256-GCM")
                    iv = base64.b64decode(pkt["e2ee_nonce_b64"])
                    ct_and_tag = base64.b64decode(pkt["e2ee_ciphertext_b64"])
                    disp_id = str(pkt.get("display_id") or "display-0")
                    ts_ms = int(pkt.get("ts_ms") or 0)
                    src_host = str(pkt.get("host_device_id") or pkt.get("src_device_id") or "")
                    aad = f"stream.frame|{src_host}|{disp_id}|{ts_ms}".encode("utf-8")
                    png_bytes = cc.aes256_gcm_decrypt(
                        vault["e2ee_master_key"], iv, ct_and_tag[:-16], ct_and_tag[-16:], aad
                    )
                    w, h, _ = _decode_png_and_check_non_blank(png_bytes)
                    decoded += 1
                    companion.push_frame(
                        {
                            "data_b64": base64.b64encode(png_bytes).decode("ascii"),
                            "mime": "image/png",
                            "width": w,
                            "height": h,
                            "fps": 30,
                        }
                    )
                    c1 = _ws_recv_json(comp_ws_1, timeout=3.0)
                    while c1.get("type") != "stream.frame":
                        c1 = _ws_recv_json(comp_ws_1, timeout=3.0)
                    self.assertFalse(c1.get("flag_secure"))
                    _decode_png_and_check_non_blank(base64.b64decode(c1["data_b64"]))

                self.assertGreaterEqual(decoded, 5)

                # Dispatch signed input -> OS injector receives event
                in_pop = cc.sign_stream_pop(
                    viewer_priv_pem=viewer_priv_pem,
                    viewer_device_spki_pem=viewer_pub_pem,
                    cmd="stream.input",
                    target_host=host_device_id,
                    generation_epoch=1,
                )
                _ws_send_json(
                    viewer_ws,
                    {
                        "type": "stream.input",
                        "cmd": "stream.input",
                        "generation_epoch": 1,
                        "dst_device_id": host_device_id,
                        "host_device_id": host_device_id,
                        "viewer_device_id": "android-phone-2g",
                        "action": "tap",
                        "norm_x": 0.5,
                        "norm_y": 0.5,
                        "button": "left",
                        "peer_stream_cert": cert,
                        "stream_pop": in_pop,
                    },
                )
                in_deadline = time.monotonic() + 5.0
                while not injected_events and time.monotonic() < in_deadline:
                    try:
                        _ws_recv_json(viewer_ws, timeout=1.0)
                    except (socket.timeout, TimeoutError):
                        continue
                self.assertGreaterEqual(len(injected_events), 1)

                # Push FLAG_SECURE frame WITH pixels attached -> MUST strip pixels & purge cached frames
                companion.push_frame(
                    {
                        "data_b64": sample_png_b64,
                        "mime": "image/png",
                        "width": 32,
                        "height": 24,
                        "fps": 60,
                        "flag_secure": True,
                    }
                )
                c1_sec = _ws_recv_json(comp_ws_1, timeout=3.0)
                while c1_sec.get("type") != "stream.frame" or not c1_sec.get("flag_secure"):
                    c1_sec = _ws_recv_json(comp_ws_1, timeout=3.0)
                self.assertEqual(c1_sec["data_b64"], "")
                self.assertIs(c1_sec["flag_secure"], True)
                self.assertIs(c1_sec["redacted"], True)
                self.assertEqual(c1_sec["fps"], 0.0)
                self.assertIs(c1_sec["hud_excluded"], True)
                self.assertEqual(len(companion._frames), 1)

                # Late-joining WS client #2 MUST receive only redacted frame (zero stale pre-FLAG_SECURE pixels)
                comp_ws_2 = _ws_connect(
                    "127.0.0.1",
                    cport,
                    "/ws/companion",
                    {"Origin": f"http://127.0.0.1:{cport}", "Cookie": cookie},
                )
                c2_first = _ws_recv_json(comp_ws_2, timeout=3.0)
                self.assertEqual(c2_first["type"], "stream.frame")
                self.assertIs(c2_first["flag_secure"], True)
                self.assertIs(c2_first["redacted"], True)
                self.assertEqual(c2_first["data_b64"], "")

                # Clean disconnect & reconnect recovery
                stop_pop = cc.sign_stream_pop(
                    viewer_priv_pem=viewer_priv_pem,
                    viewer_device_spki_pem=viewer_pub_pem,
                    cmd="stream.stop",
                    target_host=host_device_id,
                    generation_epoch=1,
                )
                _ws_send_json(
                    viewer_ws,
                    {
                        "type": "stream.stop",
                        "cmd": "stream.stop",
                        "generation_epoch": 1,
                        "dst_device_id": host_device_id,
                        "host_device_id": host_device_id,
                        "viewer_device_id": "android-phone-2g",
                        "peer_stream_cert": cert,
                        "stream_pop": stop_pop,
                    },
                )
                viewer_ws.close()
                viewer_ws = None

                viewer_ws, _ = _relay_auth_ws(
                    relay_port,
                    relay_secret,
                    slot="mobile",
                    device_id="android-phone-2g",
                    nickname="phone",
                    platform="android",
                )
                restart_pop = cc.sign_stream_pop(
                    viewer_priv_pem=viewer_priv_pem,
                    viewer_device_spki_pem=viewer_pub_pem,
                    cmd="stream.start",
                    target_host=host_device_id,
                    generation_epoch=1,
                )
                _ws_send_json(
                    viewer_ws,
                    {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "generation_epoch": 1,
                        "dst_device_id": host_device_id,
                        "host_device_id": host_device_id,
                        "viewer_device_id": "android-phone-2g",
                        "requested_fps": 30,
                        "request_control": True,
                        "viewer_visible": True,
                        "peer_stream_cert": cert,
                        "stream_pop": restart_pop,
                    },
                )
                reconn_ok = False
                rec_deadline = time.monotonic() + 8.0
                while time.monotonic() < rec_deadline:
                    pkt = _ws_recv_json(viewer_ws, timeout=4.0)
                    if pkt.get("type") == "stream.frame":
                        iv = base64.b64decode(pkt["e2ee_nonce_b64"])
                        ct_and_tag = base64.b64decode(pkt["e2ee_ciphertext_b64"])
                        disp_id = str(pkt.get("display_id") or "display-0")
                        ts_ms = int(pkt.get("ts_ms") or 0)
                        src_host = str(pkt.get("host_device_id") or pkt.get("src_device_id") or "")
                        aad = f"stream.frame|{src_host}|{disp_id}|{ts_ms}".encode("utf-8")
                        png_bytes = cc.aes256_gcm_decrypt(
                            vault["e2ee_master_key"], iv, ct_and_tag[:-16], ct_and_tag[-16:], aad
                        )
                        _decode_png_and_check_non_blank(png_bytes)
                        reconn_ok = True
                        break
                self.assertTrue(reconn_ok, "Stream did not recover after reconnect")
            finally:
                try:
                    for ws in (viewer_ws, comp_ws_1, comp_ws_2):
                        if ws is not None:
                            ws.close()
                    companion.stop()
                    if ws_stop_ev and not daemon_loop.is_closed():
                        daemon_loop.call_soon_threadsafe(ws_stop_ev[0].set)
                    daemon.close_clients()
                finally:
                    _stop_local_relay(rloop, rthread, rstop, oenv, oattrs)
                    daemon_thread.join(timeout=5.0)
                    if not daemon_loop.is_running() and not daemon_loop.is_closed():
                        daemon_loop.close()

    def test_03_caliber_v21_desktop_and_android_policy_optical_rtl_346_356(self) -> None:
        html = _COMPANION_MOD.render_html()
        css = _COMPANION_MOD.render_css()
        js = _COMPANION_MOD.render_js()

        # Tokens & 0% #005596 / zero em-dash
        for req_hex in ("#0F172A", "#162033", "#C4162A", "#E11D48", "#526378", "#64748B"):
            self.assertIn(req_hex, css)
        forbidden_sapphire = "#" + "00" + "5596"
        for label, content in (("html", html), ("css", css), ("js", js)):
            self.assertNotIn(forbidden_sapphire, content.upper(), label)
            self.assertNotIn("\u2014", content, label)

        # Reduced motion, RTL logical properties, optical alignment, 48px target
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        self.assertIn("margin-inline", css)
        self.assertIn("padding-inline", css)
        self.assertIn("inset-inline", css)
        self.assertIn("line-height: 0;", css)
        self.assertIn("align-items: center;", css)
        self.assertIn("min-height: 48px;", css)
        self.assertIn('data-caliber-phase="pending"', css)
        self.assertIn("tabular-nums slashed-zero", css)
        self.assertEqual(_CALIBER_KIT.CLOSE_BUTTON_MIN_TOUCH_PX, 48)

        # JS FLAG_SECURE redaction, canvas clear, Offline · tabular-nums, CaliberAsyncAction
        self.assertIn("Protected screen (FLAG_SECURE)", js)
        self.assertIn("FLAG_SECURE · 0 FPS", js)
        self.assertIn("clearCanvas(", js)
        self.assertIn("if (gen !== state.frameGen) return;", js)
        self.assertIn("function formatOfflineAgo(", js)
        self.assertIn('if (!dev) return "Offline";', js)
        self.assertIn("Offline · ", js)
        self.assertIn("function caliberAsyncAction(", js)
        self.assertIn('if (btn.hasAttribute("data-caliber-phase"))', js)
        self.assertIn("if (!btn.isConnected)", js)
        self.assertIn("prefers-reduced-motion: reduce", js)
        self.assertIn("caliberAsyncAction(refreshDevicesBtn", js)
        self.assertIn("caliberAsyncAction(refreshDoctorBtn", js)
        self.assertIn("caliberAsyncAction(viewBtn", js)
        self.assertIn("caliberAsyncAction(toggleBtn", js)
        self.assertIn("caliberAsyncAction(stopCtrlBtn", js)

        # R1 P2-2: CSS pending/settled phase rules MUST appear after .btn:disabled
        self.assertLess(css.index(".btn:disabled"), css.index('.btn[data-caliber-phase="pending"]'))
        self.assertLess(css.index(".btn:disabled"), css.index('.btn[data-caliber-phase="settled"]'))

        # R1 P2-1: Strict boolean parsing on flag_secure / secure_redacted / redacted
        sample_png_b64 = base64.b64encode(_make_png_bytes(16, 12)).decode("ascii")
        non_sec = _COMPANION_MOD.validate_stream_frame(
            {"data_b64": sample_png_b64, "mime": "image/png", "width": 16, "height": 12, "flag_secure": "false"}
        )
        self.assertIs(non_sec["flag_secure"], False)
        self.assertEqual(non_sec["data_b64"], sample_png_b64)
        redacted_only = _COMPANION_MOD.validate_stream_frame(
            {"data_b64": sample_png_b64, "mime": "image/png", "width": 16, "height": 12, "redacted": True}
        )
        self.assertIs(redacted_only["flag_secure"], True)
        self.assertIs(redacted_only["redacted"], True)
        self.assertEqual(redacted_only["data_b64"], "")

        # R1 P1-2: Server _WsClient drops stale out-of-order frame_gen & stop_stream clears _frames
        sent_frames: list[bytes] = []

        class _FakeSock:
            def gettimeout(self) -> float:
                return 5.0

            def settimeout(self, _t: float | None) -> None:
                return

            def sendall(self, data: bytes) -> None:
                sent_frames.append(data)

            def close(self) -> None:
                return

        ws_c = _COMPANION_MOD._WsClient(_FakeSock())  # type: ignore[arg-type]
        self.assertTrue(ws_c.send_json({"type": "stream.frame", "flag_secure": True}, frame_gen=5))
        self.assertEqual(len(sent_frames), 1)
        self.assertTrue(ws_c.send_json({"type": "stream.frame", "flag_secure": False}, frame_gen=4))
        self.assertEqual(len(sent_frames), 1)

        class _StubHandler:
            def start_stream(self, dev_id: str, display_index: int = 0) -> dict[str, Any]:
                return {"ok": True, "device_id": dev_id, "display_index": display_index}

            def stop_stream(self) -> dict[str, Any]:
                return {"ok": True}

            def send_input(self, _ev: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True}

        srv_tmp = _COMPANION_MOD.DesktopCompanionServer(
            backend=_COMPANION_MOD.CompanionBackend(stream_handler=_StubHandler())
        )
        srv_tmp.start_stream("dev-a")
        srv_tmp.push_frame({"data_b64": sample_png_b64, "mime": "image/png", "width": 16, "height": 12})
        self.assertEqual(len(srv_tmp._frames), 1)
        srv_tmp.start_stream("dev-b")
        self.assertEqual(len(srv_tmp._frames), 0)
        srv_tmp.push_frame({"data_b64": sample_png_b64, "mime": "image/png", "width": 16, "height": 12})
        self.assertEqual(len(srv_tmp._frames), 1)
        srv_tmp.stop_stream()
        self.assertEqual(len(srv_tmp._frames), 0)

        # _sanitize_device_dict preserves valid offline timestamps and drops invalid ones
        now_ms = int(time.time() * 1000)
        sanitized = _COMPANION_MOD._sanitize_device_dict(
            {
                "device_id": "op13",
                "nickname": "OnePlus 13",
                "platform": "android",
                "online": False,
                "last_seen_ms": now_ms - 120_000,
                "offline_since_ms": now_ms - 60_000,
            }
        )
        self.assertEqual(sanitized["last_seen_ms"], now_ms - 120_000)
        self.assertEqual(sanitized["offline_since_ms"], now_ms - 60_000)
        bad_ts = _COMPANION_MOD._sanitize_device_dict(
            {"device_id": "op13", "last_seen_ms": True, "offline_since_ms": -5}
        )
        self.assertNotIn("last_seen_ms", bad_ts)
        self.assertNotIn("offline_since_ms", bad_ts)

        # Android RTL/optical polish
        main_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
        ).read_text(encoding="utf-8")
        mirror_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java"
        ).read_text(encoding="utf-8")

        self.assertIn("dotLp.setMarginEnd(dp(8));", main_src)
        vr_slice = main_src.split("private void renderVrCopilotControlCard(", 1)[1].split("Button closeBtn", 1)[1][:600]
        self.assertIn("closeBtn.setIncludeFontPadding(false);", vr_slice)
        self.assertIn("closeBtn.setGravity(Gravity.CENTER);", vr_slice)
        self.assertIn("VrCopilotCardModel.CLOSE_BUTTON_MIN_DP", main_src)
        self.assertNotIn("dotLp.rightMargin = dp(8);", main_src)

        dlg_slice = mirror_src.split("private AlertDialog.Builder createCaliberDialogBuilder(", 1)[1][:1200]
        self.assertIn("header.setPaddingRelative(dp(20), dp(14), dp(12), dp(8));", dlg_slice)
        self.assertIn("titleTv.setIncludeFontPadding(false);", dlg_slice)
        self.assertIn("titleTv.setPaddingRelative(0, 0, dp(8), 0);", dlg_slice)
        self.assertIn("CaliberMotionSpec.ANDROID_FITTS_MIN_DP", dlg_slice)

    def test_04_issue_290_android_codemirror_a11y_rollover_and_hints_gate(self) -> None:
        bg_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        start_idx = bg_src.index("tryA11yClickWithAncestorDetailed")
        ancestor_slice = bg_src[start_idx : start_idx + 2400]
        self.assertNotIn("catch (Throwable ignored)", ancestor_slice)
        self.assertIsNone(re.search(r"catch\s*\([^)]+\)\s*\{\s*\}", ancestor_slice))

        self.assertIn("tryCtrlASelectAllFallback", bg_src)
        self.assertIn("keycombination", bg_src)
        self.assertIn("DISPLAY_EXPIRED_RELAUNCH_REQUIRED", bg_src)

        env_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java"
        ).read_text(encoding="utf-8")
        self.assertIn("MID_RUN_APPROVALS_ALLOWED = 0;", env_src)
        self.assertEqual(cc.MID_RUN_APPROVALS_ALLOWED, 0)

        hints_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"
        ).read_text(encoding="utf-8")
        for alias in ("long_press", "replace_text", "select_all", "paste", "scroll_down", "scroll_up"):
            self.assertIn(f'"{alias}"', hints_src)

        javac = shutil.which("javac")
        java_bin = shutil.which("java")
        if javac and java_bin:
            with tempfile.TemporaryDirectory(prefix="cc-pdca2-2g-hints-") as td:
                td_p = Path(td)
                cls_dir = td_p / "cls"
                cls_dir.mkdir()
                driver = td_p / "Hints290Driver.java"
                driver.write_text(
                    """import org.automatest.chaoscontrol.MobileCommandHints;
public class Hints290Driver {
    public static void main(String[] args) {
        String h1 = MobileCommandHints.mobileCommandHint("long_press");
        String h2 = MobileCommandHints.mobileCommandHint("replace_text");
        String h3 = MobileCommandHints.mobileCommandHint("select_all");
        String hp = MobileCommandHints.blockedPackageHint("com.example.bank");
        if (!h1.contains("long_press_ms") || !h2.contains("replace_existing=true") || !h3.contains("select_all=true")) {
            throw new AssertionError("Missing expected command hints");
        }
        if (!hp.contains("OwnerPolicy")) {
            throw new AssertionError("Missing OwnerPolicy hint");
        }
        System.out.println("HINTS_290_OK");
    }
}
""",
                    encoding="utf-8",
                )
                hints_java = str(
                    REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"
                )
                comp = subprocess.run(
                    [javac, "--release", "17", "-d", str(cls_dir), hints_java, str(driver)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(comp.returncode, 0, comp.stderr)
                run_h = subprocess.run(
                    [java_bin, "-cp", str(cls_dir), "Hints290Driver"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run_h.returncode, 0, run_h.stderr)
                self.assertIn("HINTS_290_OK", run_h.stdout)

    def test_05_inflight_frame_suppressed_on_device_switch_and_stop_stream_480(self) -> None:
        class _StubBackend:
            def start_stream(self, device_id: str, *, display_index: int = 0) -> dict[str, Any]:
                return {"ok": True, "device_id": device_id, "display_index": display_index, "streaming": True}

            def stop_stream(self) -> dict[str, Any]:
                return {"ok": True, "streaming": False}

        srv = _COMPANION_MOD.DesktopCompanionServer(backend=_StubBackend(), host="127.0.0.1", port=0)
        s_srv, s_cli = socket.socketpair()
        try:
            ws_client = srv.reserve_ws_client(s_srv)
            assert ws_client is not None
            buf_cli = _BufferedWsSocket(s_cli)

            # Start on dev-a and push frame gen=2 (gen=1 was stream.start dev-a switch from None)
            self.assertTrue(srv.start_stream("dev-a")["ok"])
            m0 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m0["type"], "stream.status")
            self.assertEqual(ws_client.last_frame_gen, 1)

            # Simulate an in-flight push_frame for dev-a capturing gen=2 before device switch
            with srv._frame_lock:
                srv._frame_gen += 1
                stale_dev_a_gen = srv._frame_gen
            self.assertEqual(stale_dev_a_gen, 2)

            # Device switch to dev-b advances _frame_gen to 3 and advances ws_client.last_frame_gen to 3
            self.assertTrue(srv.start_stream("dev-b")["ok"])
            m1 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m1["type"], "stream.status")
            self.assertEqual(m1["device_id"], "dev-b")
            self.assertEqual(ws_client.last_frame_gen, 3)

            # Stale dev-a frame (gen=2) arriving after device switch MUST be dropped
            srv.broadcast_event({"type": "stream.frame", "seq": 1, "device": "dev-a"}, frame_gen=stale_dev_a_gen)

            # Post-switch dev-b frame (gen=4) MUST be delivered
            with srv._frame_lock:
                srv._frame_gen += 1
                fresh_dev_b_gen = srv._frame_gen
            srv.broadcast_event({"type": "stream.frame", "seq": 2, "device": "dev-b"}, frame_gen=fresh_dev_b_gen)
            m2 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m2["type"], "stream.frame")
            self.assertEqual(m2["device"], "dev-b")
            self.assertEqual(m2["seq"], 2)

            # Simulate in-flight frame (gen=5) captured right before stop_stream (gen=6)
            with srv._frame_lock:
                srv._frame_gen += 1
                stale_pre_stop_gen = srv._frame_gen
            self.assertTrue(srv.stop_stream()["ok"])
            m3 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m3["type"], "stream.status")
            self.assertFalse(m3["streaming"])
            self.assertEqual(ws_client.last_frame_gen, 6)

            # Stale pre-stop frame (gen=5) MUST be dropped; next status MUST still be delivered even if min_frame_gen < last_frame_gen
            srv.broadcast_event({"type": "stream.frame", "seq": 3, "device": "dev-b"}, frame_gen=stale_pre_stop_gen)
            srv.broadcast_event({"type": "stream.status", "ok": True, "streaming": False}, min_frame_gen=1)
            m4 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m4["type"], "stream.status")

            # Simulate concurrent interleaving BEFORE stream.status reaches a client:
            # server bumps _min_accepted_frame_gen under _frame_lock while existing client has not yet
            # received stream.status; stale frame (gen < _min_accepted_frame_gen) MUST be dropped atomically.
            with srv._frame_lock:
                srv._frame_gen += 1
                racing_stale_gen = srv._frame_gen
                srv._frame_gen += 1
                srv._min_accepted_frame_gen = srv._frame_gen
            srv.broadcast_event({"type": "stream.frame", "seq": 99, "device": "dev-old"}, frame_gen=racing_stale_gen)
            self.assertEqual(ws_client.last_frame_gen, 8)
            srv.broadcast_event({"type": "stream.status", "ok": True, "streaming": False}, min_frame_gen=8)
            m5 = _ws_recv_json(buf_cli, timeout=2.0)
            self.assertEqual(m5["type"], "stream.status")

            # Newly reserved client inherits _min_accepted_frame_gen immediately on registration
            s_srv2, s_cli2 = socket.socketpair()
            try:
                ws_client2 = srv.reserve_ws_client(s_srv2)
                assert ws_client2 is not None
                self.assertEqual(ws_client2.last_frame_gen, 8)
            finally:
                s_srv2.close()
                s_cli2.close()

            # Verify _parse_flag_secure strict fail-closed semantics
            self.assertFalse(_COMPANION_MOD._parse_flag_secure(""))
            self.assertFalse(_COMPANION_MOD._parse_flag_secure("false"))
            self.assertFalse(_COMPANION_MOD._parse_flag_secure("0"))
            self.assertFalse(_COMPANION_MOD._parse_flag_secure("no"))
            self.assertTrue(_COMPANION_MOD._parse_flag_secure("true"))
            self.assertTrue(_COMPANION_MOD._parse_flag_secure("1"))
            self.assertTrue(_COMPANION_MOD._parse_flag_secure("yes"))
            self.assertTrue(_COMPANION_MOD._parse_flag_secure("unexpected-token"))
        finally:
            try:
                s_srv.close()
            except OSError:
                pass
            try:
                s_cli.close()
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main()
