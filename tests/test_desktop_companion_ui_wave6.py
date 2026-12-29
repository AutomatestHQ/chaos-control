#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real live HTTP + RFC6455 WebSocket E2E tests for desktop_companion_ui.py (#346 Wave 6)."""

from __future__ import annotations

import ast
import base64
import hashlib
import http.server
import importlib.util
import json
import os
import re
import secrets
import socket
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = REPO_ROOT / "desktop-agent"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

import caliber_desktop_kit as caliber_kit  # noqa: E402
import desktop_companion_ui as ui  # noqa: E402


def _load_ci_theme_module() -> Any:
    path = REPO_ROOT / "scripts" / "ci" / "check_caliber_ui_theme.py"
    spec = importlib.util.spec_from_file_location("_test_caliber_theme_gate", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_ci_motion_module() -> Any:
    path = REPO_ROOT / "scripts" / "ci" / "check_caliber_v21_motion_and_ux_laws.py"
    spec = importlib.util.spec_from_file_location("_test_caliber_motion_gate", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_png_bytes(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """Build a real, valid PNG image using pure Python stdlib (zlib + struct)."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", crc)

    raw_rows = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw_rows)) + chunk(b"IEND", b"")


def _raw_http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, list[str]], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        hdr_list: list[tuple[str, str]] = []
        if headers is None:
            hdr_list.append(("Host", f"127.0.0.1:{port}"))
        elif isinstance(headers, dict):
            hdr_list.extend(headers.items())
        else:
            hdr_list.extend(headers)
        if body and not any(k.lower() == "content-length" for k, _ in hdr_list):
            hdr_list.append(("Content-Length", str(len(body))))
        hdr_list.append(("Connection", "close"))
        req = f"{method} {path} HTTP/1.1\r\n"
        req += "".join(f"{k}: {v}\r\n" for k, v in hdr_list)
        req += "\r\n"
        sock.sendall(req.encode("latin-1") + body)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, resp_body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    resp_headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status, resp_headers, resp_body


def _ws_handshake(
    port: int,
    *,
    host: str | None = None,
    origin: str | None = None,
    cookie: str = "",
    extra_headers: dict[str, str] | None = None,
) -> tuple[socket.socket, int, dict[str, str], bytes]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    hdrs: list[tuple[str, str]] = [
        ("Host", f"127.0.0.1:{port}" if host is None else host),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", ws_key),
        ("Sec-WebSocket-Version", "13"),
    ]
    if origin is not None:
        hdrs.append(("Origin", origin))
    if cookie:
        hdrs.append(("Cookie", cookie))
    if extra_headers:
        hdrs.extend(extra_headers.items())
    req = "GET /ws/companion HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
    sock.sendall(req.encode("latin-1"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, remainder = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    resp_hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_hdrs[k.strip().lower()] = v.strip()
    if status == 101:
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + ui.WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        assert resp_hdrs.get("sec-websocket-accept") == expected_accept
    return sock, status, resp_hdrs, remainder


def _ws_send_masked_json(sock: socket.socket, doc: dict[str, Any]) -> None:
    payload = json.dumps(doc).encode("utf-8")
    mask = os.urandom(4)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", 0x81, 0x80 | length)
    elif length < 65536:
        header = struct.pack("!BBH", 0x81, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", 0x81, 0x80 | 127, length)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(header + mask + masked)


class _WsReader:
    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self.sock = sock
        self.buf = bytearray(initial)

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_json(self) -> dict[str, Any]:
        b0, b1 = self._read_exact(2)
        opcode = b0 & 0x0F
        assert (b1 & 0x80) == 0, "server WS frames must be unmasked"
        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8))
        payload = self._read_exact(length)
        assert opcode == 0x1, f"expected text frame, got opcode {opcode}"
        return json.loads(payload.decode("utf-8"))


class _RecordingStreamHandler:
    def __init__(self) -> None:
        self.inputs_received: list[dict[str, Any]] = []
        self.started: list[tuple[str, int]] = []
        self.stopped = 0
        self._lock = threading.Lock()

    def start_stream(self, device_id: str, *, display_index: int = 0) -> dict[str, Any]:
        with self._lock:
            self.started.append((device_id, display_index))
        return {"ok": True, "device_id": device_id, "display_index": display_index, "streaming": True}

    def stop_stream(self) -> dict[str, Any]:
        with self._lock:
            self.stopped += 1
        return {"ok": True, "streaming": False}

    def send_input(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.inputs_received.append(event)
        return {"ok": True, "forwarded": True, "kind": event.get("kind")}


class _RecordingBackend(ui.CompanionBackend):
    def __init__(self) -> None:
        self.stream_handler = _RecordingStreamHandler()
        super().__init__(stream_handler=self.stream_handler)
        self.pair_device(device_id="dev-phone-1", nickname="Pixel Lab", platform="android")
        self.pair_device(device_id="dev-desk-1", nickname="Workstation", platform="linux")

    @property
    def inputs_received(self) -> list[dict[str, Any]]:
        return self.stream_handler.inputs_received


class TestDesktopCompanionUIWave6(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = _RecordingBackend()
        self.server = ui.DesktopCompanionServer(host="127.0.0.1", port=0, backend=self.backend)
        self.port = self.server.start()
        self.origin = f"http://127.0.0.1:{self.port}"
        self.host_hdr = f"127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.stop()

    def _auth_headers(self) -> str:
        parsed = urllib.parse.urlsplit(self.server.launch_url)
        self.assertEqual(parsed.query, "", "bootstrap token must NEVER be in query string")
        frag = urllib.parse.parse_qs(parsed.fragment)
        token = frag["token"][0]
        self.assertGreaterEqual(len(token), 40)
        body = json.dumps({"token": token}).encode("utf-8")
        status, hdrs, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/auth/session",
            headers={
                "Host": self.host_hdr,
                "Origin": self.origin,
                "X-Chaos-CSRF": "1",
                "Content-Type": "application/json",
            },
            body=body,
        )
        self.assertEqual(status, 200, raw.decode("utf-8", "replace"))
        set_cookie = hdrs["set-cookie"][0]
        self.assertIn("cc_session=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        self.assertIn("Path=/", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0]
        data = json.loads(raw.decode("utf-8"))
        self.assertTrue(data["ok"])
        self.assertNotIn("ws_ticket", data)
        return cookie_pair

    def test_non_loopback_bind_fails_closed(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "127.0.0.2", "evil.example.com", "localhost"):
            with self.assertRaises(ValueError) as ctx:
                ui.DesktopCompanionServer(host=bad_host, port=0)
            self.assertEqual(str(ctx.exception), "LOOPBACK_BIND_REQUIRED")

    def test_static_assets_csp_headers_and_caliber_hygiene(self) -> None:
        theme_mod = _load_ci_theme_module()
        motion_mod = _load_ci_motion_module()

        status, hdrs, html_bytes = _raw_http_request(self.port, "GET", "/")
        self.assertEqual(status, 200)
        csp = hdrs["content-security-policy"][0]
        self.assertIn("default-src 'self'", csp)
        self.assertIn(f"connect-src 'self' ws://127.0.0.1:{self.port} ws://localhost:{self.port}", csp)
        self.assertIn("img-src 'self' data: blob:", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertNotIn("unsafe-inline", csp.lower())
        self.assertEqual(hdrs["x-frame-options"][0], "DENY")
        self.assertEqual(hdrs["x-content-type-options"][0], "nosniff")
        self.assertEqual(hdrs["referrer-policy"][0], "no-referrer")
        self.assertEqual(hdrs["cache-control"][0], "no-store")

        css_status, _, css_bytes = _raw_http_request(self.port, "GET", "/app.css")
        js_status, _, js_bytes = _raw_http_request(self.port, "GET", "/app.js")
        self.assertEqual(css_status, 200)
        self.assertEqual(js_status, 200)

        html = html_bytes.decode("utf-8")
        css = css_bytes.decode("utf-8")
        js = js_bytes.decode("utf-8")

        self.assertIn("Chaos Control", html)
        self.assertIn('<canvas id="remote-canvas"', html)
        self.assertIn("window.history.replaceState", js)
        self.assertIn("X-Chaos-CSRF", js)
        self.assertIn("ALLOWED_IMAGE_MIMES", js)
        self.assertIn('"image/png"', js)
        self.assertIn('"image/jpeg"', js)
        self.assertIn('"image/webp"', js)
        self.assertIn("100svh", css)
        self.assertNotIn("100vh", css)
        self.assertIn("object-fit: contain;", css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        self.assertIn(":focus-visible", css)
        self.assertIn("tabular-nums slashed-zero", css)
        self.assertIn("@media (hover: hover)", css)
        start_ctrl_slice = js.split("function startControl(", 1)[1].split("function stopControl(", 1)[0]
        self.assertIn('"/api/stream/start"', start_ctrl_slice)
        self.assertNotIn('type: "stream.start"', start_ctrl_slice)

        # Caliber v2.1 palette tokens present for dark and light themes.
        for tok_val in (
            caliber_kit.DARK_TOKENS["bg_l0_page"],
            caliber_kit.DARK_TOKENS["bg_l1_card"],
            caliber_kit.DARK_TOKENS["bg_l2_elevated"],
            caliber_kit.DARK_TOKENS["border"],
            caliber_kit.DARK_TOKENS["primary_cta"],
            caliber_kit.LIGHT_TOKENS["bg_l0_page"],
            caliber_kit.LIGHT_TOKENS["bg_l1_card"],
            caliber_kit.LIGHT_TOKENS["border"],
            caliber_kit.LIGHT_TOKENS["primary_cta"],
        ):
            self.assertIn(tok_val, css)

        forbidden_set = set(theme_mod.FORBIDDEN_HEXES)
        hex_re = re.compile(r"#([0-9A-Fa-f]{6})\b")
        for label, content in (("html", html), ("css", css), ("js", js)):
            self.assertNotIn("\u2014", content, f"{label} has em-dash")
            self.assertNotIn("unsafe-inline", content.lower(), f"{label} has unsafe-inline")
            self.assertIsNone(re.search(r"\b100vh\b", content, re.I), f"{label} has bare 100vh")
            self.assertFalse(motion_mod._has_scale_zero(content), f"{label} has scale(0)")
            for m in hex_re.finditer(content):
                self.assertNotIn(m.group(1).upper(), forbidden_set, f"{label} has forbidden hex #{m.group(1)}")
        self.assertFalse(motion_mod._has_unguarded_hover(css), "css has unguarded :hover")

        # Pure stdlib + local modules, zero input() calls (Single-Approval Law).
        src_path = DESKTOP_AGENT_DIR / "desktop_companion_ui.py"
        src_text = src_path.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", src_text)
        tree = ast.parse(src_text, filename=str(src_path))
        allowed_local = {"caliber_desktop_kit", "core"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotEqual(node.func.id, "input", "Single-Approval Law forbids input()")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertTrue(top in sys.stdlib_module_names or top in allowed_local, f"unexpected import {top}")
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".", 1)[0]
                self.assertTrue(top in sys.stdlib_module_names or top in allowed_local, f"unexpected import {top}")

    def test_dns_rebinding_cswsh_csrf_and_auth_gates(self) -> None:
        # DNS rebinding: evil Host and wrong-port Host and duplicate Host.
        for bad_host in ("evil.example.com", f"evil.example.com:{self.port}", "127.0.0.1:9999"):
            st, _, raw = _raw_http_request(self.port, "GET", "/", headers={"Host": bad_host})
            self.assertEqual(st, 403)
            self.assertEqual(json.loads(raw)["error_code"], "HOST_FORBIDDEN")

        st, _, raw = _raw_http_request(
            self.port,
            "GET",
            "/",
            headers=[("Host", self.host_hdr), ("Host", "evil.example.com")],
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(raw)["error_code"], "HOST_FORBIDDEN")

        # Unauthenticated API returns 401.
        for path in ("/api/devices", "/api/doctor"):
            st, _, raw = _raw_http_request(self.port, "GET", path, headers={"Host": self.host_hdr})
            self.assertEqual(st, 401)
            self.assertEqual(json.loads(raw)["error_code"], "UNAUTHORIZED")

        # CSWSH on POST with evil Origin and missing Origin.
        for bad_origin in ("https://evil.example.com", "http://127.0.0.1:1"):
            st, _, raw = _raw_http_request(
                self.port,
                "POST",
                "/api/auth/session",
                headers={
                    "Host": self.host_hdr,
                    "Origin": bad_origin,
                    "X-Chaos-CSRF": "1",
                    "Content-Type": "application/json",
                },
                body=b'{"token":"bad"}',
            )
            self.assertEqual(st, 403)
            self.assertEqual(json.loads(raw)["error_code"], "ORIGIN_FORBIDDEN")

        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/auth/session",
            headers={"Host": self.host_hdr, "X-Chaos-CSRF": "1", "Content-Type": "application/json"},
            body=b'{"token":"bad"}',
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(raw)["error_code"], "ORIGIN_FORBIDDEN")

        # Missing CSRF header returns 403.
        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/auth/session",
            headers={"Host": self.host_hdr, "Origin": self.origin, "Content-Type": "application/json"},
            body=b'{"token":"bad"}',
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(raw)["error_code"], "CSRF_FORBIDDEN")

        # Authenticate once, then ensure bootstrap token is single-use.
        raw_token = urllib.parse.parse_qs(urllib.parse.urlsplit(self.server.launch_url).fragment)["token"][0]
        cookie = self._auth_headers()
        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/auth/session",
            headers={
                "Host": self.host_hdr,
                "Origin": self.origin,
                "X-Chaos-CSRF": "1",
                "Content-Type": "application/json",
            },
            body=json.dumps({"token": raw_token}).encode("utf-8"),
        )
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(raw)["error_code"], "TOKEN_INVALID")

        # CSWSH on WebSocket upgrade returns 403.
        sock, ws_status, _, _ = _ws_handshake(self.port, origin="https://evil.example.com", cookie=cookie)
        sock.close()
        self.assertEqual(ws_status, 403)

        # Unauthenticated WebSocket upgrade returns 401.
        sock, ws_status, _, _ = _ws_handshake(self.port, origin=self.origin)
        sock.close()
        self.assertEqual(ws_status, 401)

        # DNS rebinding on WebSocket upgrade returns 403.
        sock, ws_status, _, _ = _ws_handshake(self.port, host="evil.example.com", origin=self.origin, cookie=cookie)
        sock.close()
        self.assertEqual(ws_status, 403)

    def test_websocket_frames_and_input_roundtrip(self) -> None:
        cookie = self._auth_headers()
        sock, status, _, rem = _ws_handshake(self.port, origin=self.origin, cookie=cookie)
        self.addCleanup(sock.close)
        sock.settimeout(5.0)
        self.assertEqual(status, 101)
        reader = _WsReader(sock, rem)

        # Verify server rejects bool display_index (coercing to 0) and accepts stream.start over WS.
        _ws_send_masked_json(sock, {"type": "stream.start", "device_id": "dev-phone-1", "display_index": True})
        start_ack = reader.read_json()
        self.assertEqual(start_ack["type"], "stream.status")
        self.assertTrue(start_ack["ok"])
        self.assertEqual(start_ack["device_id"], "dev-phone-1")
        self.assertEqual(start_ack["display_index"], 0)

        # Push 5 distinct real PNG frames and verify exact delivery over RFC6455 WS.
        colors = [(220, 20, 60), (15, 23, 42), (16, 185, 129), (245, 158, 11), (100, 116, 139)]
        expected_pngs: list[bytes] = []
        for idx, rgb in enumerate(colors, start=1):
            png = _make_png_bytes(4, 4, rgb)
            expected_pngs.append(png)
            delivered = self.server.push_frame({
                "device_id": "dev-phone-1",
                "mime": "image/png",
                "data_b64": base64.b64encode(png).decode("ascii"),
                "width": 4,
                "height": 4,
                "seq": idx,
                "latency_ms": 12.5 + idx,
                "fps": 30.0,
                "hud_excluded": True,
            })
            self.assertEqual(delivered, 1)

        received_frames: list[dict[str, Any]] = []
        for _ in range(5):
            msg = reader.read_json()
            self.assertEqual(msg["type"], "stream.frame")
            received_frames.append(msg)

        self.assertEqual(len(received_frames), 5)
        for idx, (frame, exp_png) in enumerate(zip(received_frames, expected_pngs), start=1):
            self.assertEqual(frame["seq"], idx)
            self.assertEqual(frame["mime"], "image/png")
            self.assertTrue(frame["hud_excluded"])
            self.assertEqual(base64.b64decode(frame["data_b64"]), exp_png)

        # Send pointer, scroll, hotkey, key_text, Android nav, and monitor switch over WS.
        input_events = [
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "pointer_move", "x": 0.42, "y": 0.73, "button": "none"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "pointer_down", "x": 0.42, "y": 0.73, "button": "left"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "pointer_up", "x": 0.42, "y": 0.73, "button": "left"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "scroll", "x": 0.5, "y": 0.5, "delta_x": 0, "delta_y": -120},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "hotkey", "key": "c", "modifiers": {"ctrl": True}},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "key_text", "text": "hello"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "android_nav", "nav": "back"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "android_nav", "nav": "home"},
            {"type": "stream.input", "device_id": "dev-phone-1", "kind": "android_nav", "nav": "recents"},
            {"type": "stream.input", "device_id": "dev-desk-1", "kind": "monitor_switch", "display_index": 1},
        ]
        for ev in input_events:
            _ws_send_masked_json(sock, ev)
            ack = reader.read_json()
            self.assertEqual(ack["type"], "stream.input.ack")
            self.assertTrue(ack["ok"], ack)

        kinds = [e["kind"] for e in self.backend.inputs_received]
        self.assertEqual(
            kinds,
            [
                "pointer_move", "pointer_down", "pointer_up", "scroll",
                "hotkey", "key_text", "android_nav", "android_nav", "android_nav", "monitor_switch",
            ],
        )
        navs = [e["nav"] for e in self.backend.inputs_received if e["kind"] == "android_nav"]
        self.assertEqual(navs, ["back", "home", "recents"])

        # Doctor snapshot reflects live frame count & ws client count & epoch.
        st, _, raw = _raw_http_request(self.port, "GET", "/api/doctor", headers={"Host": self.host_hdr, "Cookie": cookie})
        self.assertEqual(st, 200)
        doc = json.loads(raw)
        self.assertTrue(doc["ok"])
        self.assertGreater(doc["daemon_rss_mib"], 0.0)
        self.assertIn(doc["crypto_backend"], ("cryptography", "stdlib-fallback"))
        self.assertEqual(doc["frame_count"], 5)
        self.assertEqual(doc["ws_clients"], 1)
        self.assertEqual(doc["active_session_epoch"], 1)
        self.assertTrue(doc["hud_excluded"])
        self.assertEqual(doc["fps"], 30.0)

        # WS send timeout is <= 1.0s and broken/stalled client is dropped without blocking healthy clients.
        self.assertLessEqual(ui.WS_SEND_TIMEOUT_SECONDS, 1.0)
        dead_left, dead_right = socket.socketpair()
        dead_right.close()
        dead_client = self.server.reserve_ws_client(dead_left)
        self.assertIsNotNone(dead_client)
        self.assertEqual(self.server.broadcast_event({"type": "doctor.update"}), 1)
        healthy_evt = reader.read_json()
        self.assertEqual(healthy_evt["type"], "doctor.update")
        with self.server._ws_lock:
            self.assertNotIn(dead_client, self.server._ws_clients)

    def test_ws_client_cap_enforced(self) -> None:
        self.assertEqual(ui.MAX_WS_CLIENTS, 16)
        cookie = self._auth_headers()
        opened: list[socket.socket] = []
        try:
            for _ in range(ui.MAX_WS_CLIENTS):
                s, status, _, _ = _ws_handshake(self.port, origin=self.origin, cookie=cookie)
                self.assertEqual(status, 101)
                opened.append(s)
            extra_sock, extra_status, _, rem = _ws_handshake(self.port, origin=self.origin, cookie=cookie)
            try:
                body = rem
                while b"WS_CLIENT_LIMIT_REACHED" not in body:
                    chunk = extra_sock.recv(4096)
                    if not chunk:
                        break
                    body += chunk
                self.assertEqual(extra_status, 503)
                self.assertEqual(json.loads(body.decode("utf-8"))["error_code"], "WS_CLIENT_LIMIT_REACHED")
            finally:
                extra_sock.close()
        finally:
            for s in opened:
                s.close()

    def test_standalone_no_backend_stream_returns_501(self) -> None:
        bare_server = ui.DesktopCompanionServer(host="127.0.0.1", port=0)
        bare_port = bare_server.start()
        self.addCleanup(bare_server.stop)
        origin = f"http://127.0.0.1:{bare_port}"
        host_hdr = f"127.0.0.1:{bare_port}"
        token = urllib.parse.parse_qs(urllib.parse.urlsplit(bare_server.launch_url).fragment)["token"][0]
        st, hdrs, _ = _raw_http_request(
            bare_port,
            "POST",
            "/api/auth/session",
            headers={"Host": host_hdr, "Origin": origin, "X-Chaos-CSRF": "1", "Content-Type": "application/json"},
            body=json.dumps({"token": token}).encode("utf-8"),
        )
        self.assertEqual(st, 200)
        cookie = hdrs["set-cookie"][0].split(";", 1)[0]
        post_hdrs = {
            "Host": host_hdr,
            "Origin": origin,
            "X-Chaos-CSRF": "1",
            "Content-Type": "application/json",
            "Cookie": cookie,
        }
        for path, payload in (
            ("/api/stream/start", {"device_id": "dev-x", "display_index": 0}),
            ("/api/stream/stop", {}),
            ("/api/stream/input", {"kind": "android_nav", "nav": "home"}),
        ):
            r_st, _, raw = _raw_http_request(bare_port, "POST", path, headers=post_hdrs, body=json.dumps(payload).encode())
            self.assertEqual(r_st, 501, f"{path}: {raw!r}")
            data = json.loads(raw)
            self.assertFalse(data["ok"])
            self.assertEqual(data["error_code"], "UNSUPPORTED_BACKEND")

    def test_device_management_endpoints_and_desktop_entry(self) -> None:
        cookie = self._auth_headers()
        hdrs = {
            "Host": self.host_hdr,
            "Origin": self.origin,
            "X-Chaos-CSRF": "1",
            "Content-Type": "application/json",
            "Cookie": cookie,
        }

        st, _, raw = _raw_http_request(self.port, "GET", "/api/devices", headers={"Host": self.host_hdr, "Cookie": cookie})
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(raw)["devices"]), 2)

        # Pair.
        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/devices/pair",
            headers=hdrs,
            body=json.dumps({"device_id": "dev-mac-1", "nickname": "Studio Mac", "platform": "macos"}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["device"]["nickname"], "Studio Mac")

        # Rename.
        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/devices/rename",
            headers=hdrs,
            body=json.dumps({"device_id": "dev-mac-1", "nickname": "Renamed Mac"}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["device"]["nickname"], "Renamed Mac")

        # Disconnect + Reconnect.
        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/devices/disconnect",
            headers=hdrs,
            body=json.dumps({"device_id": "dev-mac-1"}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(raw)["device"]["online"])

        st, _, raw = _raw_http_request(
            self.port,
            "POST",
            "/api/devices/reconnect",
            headers=hdrs,
            body=json.dumps({"device_id": "dev-mac-1"}).encode(),
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["device"]["online"])

        # Stop & Release Control.
        st, _, raw = _raw_http_request(
            self.port, "POST", "/api/stream/start", headers=hdrs, body=json.dumps({"device_id": "dev-mac-1"}).encode()
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["streaming"])

        st, _, raw = _raw_http_request(self.port, "POST", "/api/stream/stop", headers=hdrs, body=b"{}")
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(raw)["streaming"])

        # Desktop entry rendering & safe atomic install.
        entry = ui.render_desktop_entry("/usr/bin/python3", "/opt/chaos/desktop_companion_ui.py")
        self.assertIn("Name=Chaos Control", entry)
        self.assertIn("Categories=Utility;Network;", entry)
        self.assertIn("Terminal=false", entry)
        self.assertIn("Exec=/usr/bin/python3 /opt/chaos/desktop_companion_ui.py", entry)

        with tempfile.TemporaryDirectory() as td:
            installed = ui.install_desktop_entry(home_dir=td, python_exe="/usr/bin/python3", script_path="/opt/cc/app.py")
            self.assertEqual(installed, Path(td).resolve() / ".local" / "share" / "applications" / "chaos-control-companion.desktop")
            self.assertTrue(installed.is_file())
            self.assertEqual(installed.stat().st_mode & 0o777, 0o644)
            self.assertIn("Name=Chaos Control", installed.read_text(encoding="utf-8"))

        with self.assertRaises(ValueError):
            ui.render_desktop_entry("/usr/bin/python3\nEvil=1", "/opt/cc/app.py")
        with self.assertRaises(ValueError):
            ui.launch_app_window("http://evil.example.com:8080/#token=abc")
        with self.assertRaises(ValueError):
            ui.launch_app_window("http://127.0.0.1:8080/?token=leak")

    def test_relay_backend_integration(self) -> None:
        expected_secret = secrets.token_hex(24)
        recorded_requests: list[tuple[str, str, dict[str, Any] | None, dict[str, str]]] = []
        valid_spki = "a" * 64
        valid_lease = {"action": "pair", "nonce": "lease-nonce-001", "signature_b64": "AAAA"}
        fake_cert = {"schema": "chaos-peer-stream-cert/v1", "cert_epoch": 1, "host_scope": "relay-dev-1"}

        class _FakeRelay(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {expected_secret}":
                    self._reply(401, {"ok": False, "error_code": "UNAUTHORIZED"})
                    return False
                return True

            def _reply(self, status: int, doc: dict[str, Any]) -> None:
                body = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                recorded_requests.append(("GET", self.path, None, {}))
                if self.path == "/devices":
                    self._reply(200, {"devices": [{"device_id": "relay-dev-1", "nickname": "Relay Phone", "platform": "android", "transport": "WSS", "online": True}]})
                elif self.path == "/health":
                    self._reply(200, {"ok": True, "version": "4.0.3-relay"})
                else:
                    self._reply(404, {"ok": False, "error_code": "NOT_FOUND"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                hdrs = {"x-chaos-device-id": str(self.headers.get("X-Chaos-Device-Id") or "")}
                recorded_requests.append(("POST", self.path, payload, hdrs))
                if self.path == "/devices/pair":
                    spki = str(payload.get("spki_sha256") or "")
                    lease = payload.get("enrollment_lease")
                    if not re.fullmatch(r"[0-9a-f]{64}", spki) or not isinstance(lease, dict) or not lease:
                        self._reply(400, {"ok": False, "error_code": "PAIRING_CREDENTIALS_REQUIRED"})
                        return
                    self._reply(200, {"ok": True, "device": {
                        "device_id": payload.get("device_id"),
                        "nickname": payload.get("nickname"),
                        "platform": payload.get("platform"),
                        "online": True,
                    }})
                    return
                if self.path == "/devices/reconnect":
                    self._reply(404, {"ok": False, "error_code": "NOT_FOUND"})
                    return
                if self.path == "/devices/disconnect":
                    action = payload.get("action")
                    if action not in ("disconnect", "reconnect") or not payload.get("slot"):
                        self._reply(400, {"ok": False, "error_code": "BAD_DISCONNECT_BODY"})
                        return
                    self._reply(200, {"ok": True, "device_id": payload.get("device_id"), "slot": payload.get("slot"), "action": action})
                    return
                if self.path in ("/stream/start", "/stream/stop", "/stream/input"):
                    dev_hdr = hdrs["x-chaos-device-id"]
                    if (
                        not dev_hdr
                        or payload.get("src_device_id") != dev_hdr
                        or not payload.get("host_device_id")
                        or not payload.get("dst_device_id")
                        or not isinstance(payload.get("generation_epoch"), int)
                        or isinstance(payload.get("generation_epoch"), bool)
                        or not isinstance(payload.get("peer_stream_cert"), dict)
                        or not isinstance(payload.get("stream_pop"), dict)
                    ):
                        self._reply(403, {"ok": False, "error_code": "ERR_HTTP_STREAM_MUTATION_FORBIDDEN"})
                        return
                    self._reply(200, {"ok": True, "forwarded": True, "path": self.path})
                    return
                self._reply(404, {"ok": False, "error_code": "NOT_FOUND"})

        relay = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeRelay)
        r_thread = threading.Thread(target=relay.serve_forever, daemon=True)
        r_thread.start()
        try:
            relay_url = f"http://127.0.0.1:{relay.server_address[1]}"

            # Missing bearer secret MUST be rejected with 401.
            unauth_rb = ui.CompanionBackend(relay_url=relay_url)
            with self.assertRaises(urllib.error.HTTPError) as unauth_ctx:
                unauth_rb.list_devices()
            self.assertEqual(unauth_ctx.exception.code, 401)
            unauth_ctx.exception.close()

            # Explicit relay_secret succeeds for fleet/reconnect, enforces pair credentials, and returns 501 for unsigned stream control.
            rb = ui.CompanionBackend(relay_url=relay_url, relay_secret=expected_secret)
            devs = rb.list_devices()
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0]["device_id"], "relay-dev-1")

            # Pair without spki_sha256 + enrollment_lease fails cleanly (400) without sending incomplete payload.
            pair_bad = rb.pair_device(device_id="relay-dev-2", nickname="Bad Pair", platform="linux")
            self.assertFalse(pair_bad["ok"])
            self.assertEqual(pair_bad["error_code"], "PAIRING_CREDENTIALS_REQUIRED")
            self.assertEqual(pair_bad["http_status"], 400)
            self.assertFalse(any(p == "/devices/pair" for _, p, _, _ in recorded_requests))

            # Pair with valid 64-hex spki_sha256 + enrollment_lease succeeds.
            pair_ok = rb.pair_device(
                device_id="relay-dev-2",
                nickname="Good Pair",
                platform="linux",
                spki_sha256=valid_spki,
                enrollment_lease=valid_lease,
            )
            self.assertTrue(pair_ok["ok"], pair_ok)
            self.assertEqual(pair_ok["device"]["device_id"], "relay-dev-2")

            rec = rb.reconnect_device("relay-dev-1")
            self.assertTrue(rec["ok"])
            self.assertTrue(rec["device"]["online"])

            # Without peer_stream_cert + stream_pop_signer, stream control returns UNSUPPORTED_BACKEND (HTTP 501).
            for res in (
                rb.start_stream("relay-dev-1", display_index=0),
                rb.send_input({"kind": "android_nav", "nav": "home"}),
                rb.stop_stream(),
            ):
                self.assertFalse(res["ok"])
                self.assertEqual(res["error_code"], "UNSUPPORTED_BACKEND")

            # Verify HTTP server maps unsigned relay stream control to HTTP 501.
            unsigned_srv = ui.DesktopCompanionServer(host="127.0.0.1", port=0, backend=rb)
            u_port = unsigned_srv.start()
            self.addCleanup(unsigned_srv.stop)
            u_origin = f"http://127.0.0.1:{u_port}"
            u_host = f"127.0.0.1:{u_port}"
            u_tok = urllib.parse.parse_qs(urllib.parse.urlsplit(unsigned_srv.launch_url).fragment)["token"][0]
            st, hdrs, _ = _raw_http_request(
                u_port,
                "POST",
                "/api/auth/session",
                headers={"Host": u_host, "Origin": u_origin, "X-Chaos-CSRF": "1", "Content-Type": "application/json"},
                body=json.dumps({"token": u_tok}).encode("utf-8"),
            )
            self.assertEqual(st, 200)
            u_cookie = hdrs["set-cookie"][0].split(";", 1)[0]
            u_post_hdrs = {
                "Host": u_host,
                "Origin": u_origin,
                "X-Chaos-CSRF": "1",
                "Content-Type": "application/json",
                "Cookie": u_cookie,
            }
            p_st, _, p_raw = _raw_http_request(
                u_port, "POST", "/api/devices/pair", headers=u_post_hdrs,
                body=json.dumps({"device_id": "relay-dev-3", "nickname": "Missing Lease"}).encode("utf-8"),
            )
            self.assertEqual(p_st, 400)
            self.assertEqual(json.loads(p_raw)["error_code"], "PAIRING_CREDENTIALS_REQUIRED")
            for spath, spayload in (
                ("/api/stream/start", {"device_id": "relay-dev-1", "display_index": 0}),
                ("/api/stream/input", {"kind": "android_nav", "nav": "home"}),
                ("/api/stream/stop", {}),
            ):
                s_st, _, s_raw = _raw_http_request(
                    u_port, "POST", spath, headers=u_post_hdrs, body=json.dumps(spayload).encode("utf-8")
                )
                self.assertEqual(s_st, 501, f"{spath}: {s_raw!r}")
                self.assertEqual(json.loads(s_raw)["error_code"], "UNSUPPORTED_BACKEND")

            # With device_id + peer_stream_cert + stream_pop_signer, stream control succeeds with X-Chaos-Device-Id.
            signed_calls: list[tuple[str, str, int]] = []

            def _pop_signer(cmd: str, host_id: str, epoch: int) -> dict[str, Any]:
                signed_calls.append((cmd, host_id, epoch))
                return {"cmd": cmd, "target_host": host_id, "generation_epoch": epoch, "challenge_nonce": f"n-{len(signed_calls)}"}

            signed_rb = ui.CompanionBackend(
                relay_url=relay_url,
                relay_secret=expected_secret,
                device_id="companion-dev-1",
                peer_stream_cert=fake_cert,
                stream_pop_signer=_pop_signer,
            )
            self.assertTrue(signed_rb.start_stream("relay-dev-1", display_index=0)["ok"])
            self.assertTrue(signed_rb.send_input({"kind": "android_nav", "nav": "home"})["forwarded"])
            self.assertTrue(signed_rb.stop_stream()["ok"])
            self.assertEqual(
                signed_calls,
                [
                    ("stream.start", "relay-dev-1", 1),
                    ("stream.input", "relay-dev-1", 1),
                    ("stream.stop", "relay-dev-1", 1),
                ],
            )

            doc = rb.get_doctor()
            self.assertEqual(doc["relay_version"], "4.0.3-relay")
            self.assertEqual(doc["relay_url"], relay_url)
            self.assertNotIn(expected_secret, json.dumps(doc))

            # Verify exact reconnect contract (POST /devices/disconnect with slot + action=reconnect, never /devices/reconnect).
            self.assertFalse(any(p == "/devices/reconnect" for _, p, _, _ in recorded_requests))
            reconnect_calls = [body for m, p, body, _ in recorded_requests if m == "POST" and p == "/devices/disconnect"]
            self.assertEqual(reconnect_calls, [{"slot": "mobile", "device_id": "relay-dev-1", "action": "reconnect"}])
            stream_reqs = [(p, body, hdrs) for m, p, body, hdrs in recorded_requests if m == "POST" and p.startswith("/stream/")]
            self.assertEqual([p for p, _, _ in stream_reqs], ["/stream/start", "/stream/input", "/stream/stop"])
            for _, body, hdrs in stream_reqs:
                self.assertEqual(hdrs["x-chaos-device-id"], "companion-dev-1")
                assert body is not None
                self.assertEqual(body["src_device_id"], "companion-dev-1")
                self.assertEqual(body["host_device_id"], "relay-dev-1")
                self.assertEqual(body["dst_device_id"], "relay-dev-1")
                self.assertEqual(body["peer_stream_cert"], fake_cert)

            # Secret discovery via env var, relay_secret.txt, and desktop_relay_config.json.
            orig_env = os.environ.get("CHAOS_RELAY_SECRET")
            try:
                os.environ["CHAOS_RELAY_SECRET"] = expected_secret
                env_rb = ui.CompanionBackend(relay_url=relay_url)
                self.assertEqual(len(env_rb.list_devices()), 1)
            finally:
                if orig_env is None:
                    os.environ.pop("CHAOS_RELAY_SECRET", None)
                else:
                    os.environ["CHAOS_RELAY_SECRET"] = orig_env

            with tempfile.TemporaryDirectory() as td:
                sec_dir = Path(td)
                (sec_dir / "relay_secret.txt").write_text(expected_secret + "\n", encoding="utf-8")
                txt_rb = ui.CompanionBackend(relay_url=relay_url, secrets_dir=sec_dir)
                self.assertEqual(len(txt_rb.list_devices()), 1)

            with tempfile.TemporaryDirectory() as td:
                sec_dir = Path(td)
                (sec_dir / "desktop_relay_config.json").write_text(
                    json.dumps({"relay_secret": expected_secret}), encoding="utf-8"
                )
                cfg_rb = ui.CompanionBackend(relay_url=relay_url, secrets_dir=sec_dir)
                self.assertEqual(len(cfg_rb.list_devices()), 1)
        finally:
            relay.shutdown()
            relay.server_close()
            r_thread.join(timeout=2.0)

        for insecure_url in ("http://relay.example.com", "http://192.168.1.10:8787"):
            with self.assertRaises(ValueError) as ctx:
                ui.CompanionBackend(relay_url=insecure_url)
            self.assertEqual(str(ctx.exception), "INSECURE_RELAY_URL_NON_LOOPBACK")
        for allowed_url in ("http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787", "https://relay.example.com"):
            self.assertEqual(ui._validate_relay_url(allowed_url), allowed_url)
        for bad_relay in ("https://user:pass@example.com", "https://relay.example/?tok=1", "ftp://relay.example"):
            with self.assertRaises(ValueError):
                ui.CompanionBackend(relay_url=bad_relay)


if __name__ == "__main__":
    unittest.main()
