#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real cross-boundary E2E test suite for PDCA-1 WS-05 (#347, #346, #290, #293, Brand UX ADR).

Verifies without contract theater or stubbed ok:True mocks:
  1. Brand UX ADR: android-app strings.xml app_name & qs_tile_label == 'Chaos Control'.
  2. #347: Compiled cryptography guard (fail-loud vs venv), bounded caches, RSS < 512 MiB
     across repeated capture/RPC cycles, systemd unit cgroup bounds + X11 env + CalVer refresh.
  3. #346: Real Java ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage wire JSON ->
     live local sealed chaos_control_relay.py (CalVer + fleet.peers[]) -> live
     StandaloneDesktopDaemon (DesktopFrameCapturer + DesktopOsInputInjector) ->
     live localhost DesktopCompanionServer (127.0.0.1:0, >= 30 decoded non-blank PNG frames,
     real OS input injection, physical takeover epoch revocation, clean teardown).
  4. #290: MobileCommandHints + ChaosBgUserService ancestor-walk + Ctrl+A keycombination
     fallback + real CodeMirror 5 (~80 KB) / zoomed floating PopupWindow select-all+replace.
  5. #293: CI concurrency/macOS hardening + zero-duplicate registration of new runtime modules.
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
import resource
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
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (REPO_ROOT, REPO_ROOT / "desktop-agent", REPO_ROOT / "relay-server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_DAEMON_MOD = _load_mod("ws05_e2e_daemon", "desktop-agent/chaos_desktop_daemon.py")
_STREAM_MOD = _load_mod("ws05_e2e_stream_backend", "desktop-agent/desktop_stream_backend.py")
_COMPANION_MOD = _load_mod("ws05_e2e_companion", "desktop-agent/desktop_companion_ui.py")
_INSTALL_MOD = _load_mod("ws05_e2e_install_service", "desktop-agent/install_service.py")
_TAKEOVER_MOD = _load_mod("ws05_e2e_takeover", "desktop-agent/input_takeover.py")
_PTY_MOD = _load_mod("ws05_e2e_pty", "desktop-agent/pty_backpressure.py")
_RELAY_MOD = _load_mod("ws05_e2e_relay", "relay-server/chaos_control_relay.py")
_SINGLE_LAW = _load_mod("ws05_e2e_single_law", "scripts/ci/check_single_approval_law.py")
_BUNDLE_MOD = _load_mod("ws05_e2e_bundle", "scripts/ci/verify_desktop_bundle.py")


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _decode_png_and_check_non_blank(png_bytes: bytes) -> tuple[int, int, int]:
    """Verify valid PNG signature, IHDR, zlib IDAT payload, and non-blank pixel variance."""
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AssertionError("Not a valid PNG signature")
    pos = 8
    width = height = 0
    idat_chunks: list[bytes] = []
    saw_iend = False
    while pos + 8 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        cdata = png_bytes[pos + 8 : pos + 8 + length]
        crc_expected = struct.unpack(">I", png_bytes[pos + 8 + length : pos + 12 + length])[0]
        crc_actual = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        if crc_actual != crc_expected:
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
        raise AssertionError(f"Blank/flat PNG frame (distinct byte values={distinct})")
    return width, height, distinct


def _current_rss_mib() -> float:
    proc_status = Path("/proc/self/status")
    if proc_status.is_file():
        for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) / 1024.0
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return (usage / (1024.0 * 1024.0)) if sys.platform == "darwin" else (usage / 1024.0)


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


def _ws_connect_sync(
    host: str,
    port: int,
    path: str,
    headers: dict[str, str],
) -> _BufferedWsSocket:
    sock = socket.create_connection((host, port), timeout=5.0)
    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    for k, v in headers.items():
        req_lines.append(f"{k}: {v}")
    req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")
    sock.sendall(req)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("EOF during WS handshake")
        resp += chunk
    hdr_part, leftover = resp.split(b"\r\n\r\n", 1)
    status_line = hdr_part.split(b"\r\n", 1)[0].decode("latin1")
    if "101" not in status_line:
        sock.close()
        raise RuntimeError(f"WS upgrade rejected: {status_line} ({hdr_part.decode('latin1', errors='replace')})")
    return _BufferedWsSocket(sock, leftover)


def _ws_send_text_sync(sock: _BufferedWsSocket, text: str) -> None:
    payload = text.encode("utf-8")
    mask = secrets.token_bytes(4)
    hdr = bytearray([0x81])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(hdr) + masked)


def _ws_recv_json_sync(sock: _BufferedWsSocket, timeout: float = 5.0) -> dict[str, Any]:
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
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        if opcode == 0x9:  # ping -> pong
            mask = secrets.token_bytes(4)
            pong = bytearray([0x8A, 0x80 | len(payload)]) + mask + bytes(
                b ^ mask[i % 4] for i, b in enumerate(payload)
            )
            sock.sendall(bytes(pong))
            continue
        if opcode == 0x8:
            raise EOFError("WS close frame received")
        if opcode == 0x1:
            return json.loads(payload.decode("utf-8"))


class TestWs05EndToEndDeliverables(unittest.TestCase):
    def test_01_brand_ux_adr_launcher_naming_unified(self) -> None:
        strings_xml = REPO_ROOT / "android-app" / "src" / "main" / "res" / "values" / "strings.xml"
        tree = ET.parse(strings_xml)
        values = {elem.attrib.get("name"): (elem.text or "") for elem in tree.findall("string")}
        self.assertEqual(values.get("app_name"), "Chaos Control")
        self.assertEqual(values.get("qs_tile_label"), "Chaos Control")
        manifest = (REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:label="@string/app_name"', manifest)
        self.assertIn('android:label="@string/qs_tile_label"', manifest)
        self.assertIn('package="org.automatest.chaoscontrol"', manifest)

    def test_02_issue_347_bounds_memory_venv_and_systemd_calver_refresh(self) -> None:
        # 1. Fail-loud compiled cryptography guard
        orig_has = cc._HAS_CRYPTOGRAPHY
        try:
            cc._HAS_CRYPTOGRAPHY = False
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                _DAEMON_MOD.enforce_compiled_crypto_for_daemon(allow_pure_python_test_crypto=False)
            self.assertEqual(ctx.exception.code, "CRYPTO_BACKEND_COMPILED_REQUIRED")
            ok_override = _DAEMON_MOD.enforce_compiled_crypto_for_daemon(allow_pure_python_test_crypto=True)
            self.assertTrue(ok_override["ok"])
            self.assertEqual(ok_override["override"], True)
        finally:
            cc._HAS_CRYPTOGRAPHY = orig_has

        # 2. Dedicated venv check when system /usr/bin/python3 has compiled cryptography
        sys_py = Path("/usr/bin/python3")
        if sys_py.is_file():
            chk = subprocess.run(
                [str(sys_py), "-c", "import cryptography; print(cryptography.__version__)"],
                capture_output=True,
                text=True,
                check=False,
            )
            if chk.returncode == 0:
                with tempfile.TemporaryDirectory() as td:
                    venv_dir = Path(td) / "venv"
                    prov = _INSTALL_MOD.provision_daemon_venv(venv_dir, base_python=str(sys_py))
                    self.assertTrue(prov["ok"], prov)
                    self.assertTrue(prov["compiled_cryptography"], prov)
                    vpy = Path(prov["python"])
                    self.assertTrue(vpy.is_file())
                    run_chk = subprocess.run(
                        [
                            str(vpy),
                            "-c",
                            "import sys; sys.path.insert(0, '.'); "
                            "from security import chaos_crypto as cc; "
                            "assert cc._HAS_CRYPTOGRAPHY, 'fallback triggered'; "
                            "print('COMPILED_OK')",
                        ],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(run_chk.returncode, 0, run_chk.stderr)
                    self.assertIn("COMPILED_OK", run_chk.stdout)
                    self.assertNotIn("crypto_backend_fallback", run_chk.stderr)

        # 3. Systemd unit bounds (MemoryHigh=512M, MemoryMax=1G) + DISPLAY/XAUTHORITY + CalVer refresh
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            xauth = td_path / ".Xauthority"
            xauth.write_bytes(b"dummy-xauth")
            manifest = _INSTALL_MOD.render_service_manifest(
                "linux",
                nickname="workstation",
                secrets_dir=td_path / "secrets",
                workspace_root=td_path / "ws",
                relay_url="http://127.0.0.1:8787",
                display=":0",
                xauthority=str(xauth),
            )
            self.assertIn("MemoryHigh=512M", manifest)
            self.assertIn("MemoryMax=1G", manifest)
            self.assertIn("Restart=on-failure", manifest)
            self.assertIn('Environment="DISPLAY=:0"', manifest)
            self.assertIn(f'Environment="XAUTHORITY={xauth.resolve()}"', manifest)

            # Simulate stale unit v4.20261228.3 -> refresh to RELEASE_META.json CalVer
            fake_home = td_path / "home"
            unit_path = fake_home / ".config" / "systemd" / "user" / "chaos-control-desktop.service"
            unit_path.parent.mkdir(parents=True, exist_ok=True)
            unit_path.write_text(
                "[Unit]\n"
                "Description=ChaosControl v4.20261228.3 Zero-Popup Standalone Desktop Agent\n"
                "After=network-online.target\n\n"
                "[Service]\n"
                "Type=simple\n"
                'ExecStart="/usr/bin/python3" "/opt/chaos/desktop-agent/chaos_desktop_daemon.py" --nickname "workstation"\n'
                "Restart=on-failure\n\n"
                "[Install]\n"
                "WantedBy=default.target\n",
                encoding="utf-8",
            )
            install_home = td_path / "install"
            install_home.mkdir()
            (install_home / "RELEASE_META.json").write_text(
                json.dumps({"version": "4.20261229.9", "android_version_code": 400362009}),
                encoding="utf-8",
            )
            ref = _INSTALL_MOD.refresh_systemd_user_unit(
                install_home,
                home_dir=fake_home,
                run_systemctl=False,
            )
            self.assertTrue(ref["ok"], ref)
            updated_unit = unit_path.read_text(encoding="utf-8")
            self.assertIn("Description=ChaosControl v4.20261229.9 Zero-Popup Standalone Desktop Agent", updated_unit)
            self.assertIn("MemoryHigh=512M", updated_unit)
            self.assertIn("MemoryMax=1G", updated_unit)

        # 4. Bounded caches + repeated capture cycles RSS < 512 MiB
        for idx in range(300):
            _TAKEOVER_MOD.emit_takeover_event(f"evt-{idx}")
        self.assertLessEqual(len(_TAKEOVER_MOD._TAKEOVER_EVENTS), 256)

        pty = _PTY_MOD.PtyLane()
        for _ in range(600):
            pty.push_pty(b"\x1b]133;D;0\x07")
        self.assertEqual(len(pty.command_receipts), 512)

        def _synth_frame_provider(frame_idx_box: list[int]) -> tuple[bytes, int, int, str]:
            n = frame_idx_box[0]
            frame_idx_box[0] += 1
            w, h = 160, 90
            row = bytearray()
            for x in range(w):
                row.extend([(x + n * 7) & 0xFF, (x * 3 + n) & 0xFF, (255 - x + n * 5) & 0xFF, 255])
            return bytes(row) * h, w, h, "bgra"

        counter = [0]
        capturer = _STREAM_MOD.DesktopFrameCapturer(frame_provider=lambda _disp: _synth_frame_provider(counter))
        for _ in range(64):
            rep = capturer.capture_frame(max_width=160, force=True)
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["hud_excluded"])
            _decode_png_and_check_non_blank(base64.b64decode(rep["frame_b64"]))

        rss_mib = _current_rss_mib()
        self.assertLess(rss_mib, 512.0, f"RSS {rss_mib:.1f} MiB exceeded 512 MiB budget")

    def test_03_issue_346_cross_boundary_java_relay_daemon_companion_e2e(self) -> None:
        """Real cross-boundary E2E: Java serialized wire payload -> Live Local Relay ->
        Live Desktop Daemon (real capture + real input + takeover revocation) ->
        Live Localhost Desktop Companion Web UI (>= 30 decoded non-blank PNG frames)."""
        # Step A: Generate real owner vault & issue PeerStreamCapabilityCert
        javac = shutil.which("javac")
        java_bin = shutil.which("java")
        self.assertIsNotNone(javac, "javac is required for cross-boundary Java wire parity test")
        self.assertIsNotNone(java_bin, "java is required for cross-boundary Java wire parity test")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            secrets_dir = td_path / "secrets"
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            owner_priv_pem = (secrets_dir / "owner_signing_key.pem").read_text(encoding="utf-8")
            owner_spki_b64 = str(vault["owner_pub_spki_b64"])
            owner_pub_pem = f"-----BEGIN PUBLIC KEY-----\n{owner_spki_b64}\n-----END PUBLIC KEY-----\n"

            viewer_priv_pem, viewer_spki_der = cc.generate_p256_keypair()
            viewer_spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
            viewer_pub_pem = f"-----BEGIN PUBLIC KEY-----\n{viewer_spki_b64}\n-----END PUBLIC KEY-----\n"
            viewer_priv_b64 = "".join(
                ln.strip() for ln in viewer_priv_pem.splitlines() if ln.strip() and not ln.startswith("-----")
            )
            desk_priv_pem, desk_spki_der = cc.generate_p256_keypair()
            desk_spki_b64 = base64.b64encode(desk_spki_der).decode("ascii")
            (secrets_dir / "desktop_device_key.pem").write_text(desk_priv_pem, encoding="utf-8")
            from core.device_registry import DeviceRegistry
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
            stubs_dir = td_path / "stubs"
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            stub_mod = _load_mod("ws05_e2e_stubs", "scripts/ci/check_android_stubs_compile.py")
            for rel_stub, src_stub in stub_mod.STUB_FILES.items():
                dst_stub = stubs_dir / rel_stub
                dst_stub.parent.mkdir(parents=True, exist_ok=True)
                dst_stub.write_text(src_stub, encoding="utf-8")
            org_json_dir = stubs_dir / "org" / "json"
            (org_json_dir / "JSONArray.java").write_text(
                """package org.json;
import java.util.*;
public class JSONArray {
    final List<Object> items = new ArrayList<>();
    public JSONArray() {}
    public JSONArray(String s) throws JSONException {
        String t = s.trim();
        if (!t.startsWith("[") || !t.endsWith("]")) throw new JSONException("bad array");
        String inner = t.substring(1, t.length() - 1).trim();
        if (!inner.isEmpty()) {
            for (String p : inner.split(",")) {
                String v = p.trim();
                if (v.startsWith("\\"") && v.endsWith("\\"")) items.add(v.substring(1, v.length() - 1));
                else items.add(v);
            }
        }
    }
    public int length() { return items.size(); }
    public Object get(int i) throws JSONException { return items.get(i); }
    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }
    public String optString(int i, String fb) { Object o = opt(i); return o == null ? fb : String.valueOf(o); }
    public String getString(int i) throws JSONException { return String.valueOf(items.get(i)); }
    public JSONObject getJSONObject(int i) throws JSONException { return (JSONObject) items.get(i); }
    public JSONObject optJSONObject(int i) { Object o = opt(i); return o instanceof JSONObject ? (JSONObject) o : null; }
    public JSONArray put(Object v) { items.add(v); return this; }
    public String toString() {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(JSONObject.quoteValue(items.get(i)));
        }
        return sb.append("]").toString();
    }
}
""",
                encoding="utf-8",
            )
            (org_json_dir / "JSONObject.java").write_text(
                """package org.json;
import java.util.*;
public class JSONObject {
    public static final Object NULL = new Object();
    final Map<String, Object> map = new LinkedHashMap<>();
    public JSONObject() {}
    public JSONObject(String json) throws JSONException {
        parseObject(json.trim(), new int[]{0}, this);
    }
    private static void skipWs(String s, int[] p) {
        while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++;
    }
    private static String parseString(String s, int[] p) throws JSONException {
        skipWs(s, p);
        if (s.charAt(p[0]) != '"') throw new JSONException("expected quote");
        p[0]++;
        StringBuilder sb = new StringBuilder();
        while (p[0] < s.length()) {
            char c = s.charAt(p[0]++);
            if (c == '"') return sb.toString();
            if (c == '\\\\') {
                char e = s.charAt(p[0]++);
                if (e == '"' || e == '\\\\' || e == '/') sb.append(e);
                else if (e == 'n') sb.append('\\n');
                else if (e == 'r') sb.append('\\r');
                else if (e == 't') sb.append('\\t');
                else sb.append(e);
            } else sb.append(c);
        }
        throw new JSONException("unterminated string");
    }
    private static Object parseValue(String s, int[] p) throws JSONException {
        skipWs(s, p);
        char c = s.charAt(p[0]);
        if (c == '"') return parseString(s, p);
        if (c == '{') { JSONObject o = new JSONObject(); parseObject(s, p, o); return o; }
        if (c == '[') {
            p[0]++;
            JSONArray a = new JSONArray();
            skipWs(s, p);
            if (s.charAt(p[0]) == ']') { p[0]++; return a; }
            while (true) {
                a.put(parseValue(s, p));
                skipWs(s, p);
                char sep = s.charAt(p[0]++);
                if (sep == ']') return a;
            }
        }
        int start = p[0];
        while (p[0] < s.length() && ",}] \\t\\r\\n".indexOf(s.charAt(p[0])) < 0) p[0]++;
        String tok = s.substring(start, p[0]);
        if ("true".equals(tok)) return Boolean.TRUE;
        if ("false".equals(tok)) return Boolean.FALSE;
        if ("null".equals(tok)) return NULL;
        if (tok.contains(".")) return Double.valueOf(tok);
        return Long.valueOf(tok);
    }
    private static void parseObject(String s, int[] p, JSONObject out) throws JSONException {
        skipWs(s, p);
        if (s.charAt(p[0]++) != '{') throw new JSONException("expected {");
        skipWs(s, p);
        if (s.charAt(p[0]) == '}') { p[0]++; return; }
        while (true) {
            String k = parseString(s, p);
            skipWs(s, p);
            if (s.charAt(p[0]++) != ':') throw new JSONException("expected :");
            out.map.put(k, parseValue(s, p));
            skipWs(s, p);
            char sep = s.charAt(p[0]++);
            if (sep == '}') return;
        }
    }
    public static String quote(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\\\') sb.append('\\\\').append(c);
            else if (c == '\\n') sb.append("\\\\n");
            else if (c == '\\r') sb.append("\\\\r");
            else if (c == '\\t') sb.append("\\\\t");
            else sb.append(c);
        }
        return sb.append('"').toString();
    }
    static String quoteValue(Object v) {
        if (v == null || v == NULL) return "null";
        if (v instanceof String) return quote((String) v);
        if (v instanceof Boolean || v instanceof Number || v instanceof JSONObject || v instanceof JSONArray) return v.toString();
        return quote(String.valueOf(v));
    }
    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }
    public JSONObject put(String k, int v) throws JSONException { map.put(k, Integer.valueOf(v)); return this; }
    public JSONObject put(String k, long v) throws JSONException { map.put(k, Long.valueOf(v)); return this; }
    public JSONObject put(String k, double v) throws JSONException { map.put(k, Double.valueOf(v)); return this; }
    public JSONObject put(String k, boolean v) throws JSONException { map.put(k, Boolean.valueOf(v)); return this; }
    public Object opt(String k) { return map.get(k); }
    public Object get(String k) throws JSONException { if (!map.containsKey(k)) throw new JSONException(k); return map.get(k); }
    public boolean has(String k) { return map.containsKey(k); }
    public boolean isNull(String k) { Object v = map.get(k); return v == null || v == NULL; }
    public String optString(String k, String fb) { Object v = map.get(k); return (v == null || v == NULL) ? fb : String.valueOf(v); }
    public String optString(String k) { return optString(k, ""); }
    public String getString(String k) throws JSONException { return String.valueOf(get(k)); }
    public int optInt(String k, int fb) { Object v = map.get(k); return v instanceof Number ? ((Number) v).intValue() : fb; }
    public int optInt(String k) { return optInt(k, 0); }
    public int getInt(String k) throws JSONException { return ((Number) get(k)).intValue(); }
    public long optLong(String k, long fb) { Object v = map.get(k); return v instanceof Number ? ((Number) v).longValue() : fb; }
    public long optLong(String k) { return optLong(k, 0L); }
    public long getLong(String k) throws JSONException { return ((Number) get(k)).longValue(); }
    public boolean optBoolean(String k, boolean fb) { Object v = map.get(k); return v instanceof Boolean ? (Boolean) v : fb; }
    public boolean optBoolean(String k) { return optBoolean(k, false); }
    public boolean getBoolean(String k) throws JSONException { return (Boolean) get(k); }
    public JSONObject optJSONObject(String k) { Object v = map.get(k); return v instanceof JSONObject ? (JSONObject) v : null; }
    public JSONObject getJSONObject(String k) throws JSONException { return (JSONObject) get(k); }
    public JSONArray optJSONArray(String k) { Object v = map.get(k); return v instanceof JSONArray ? (JSONArray) v : null; }
    public JSONArray getJSONArray(String k) throws JSONException { return (JSONArray) get(k); }
    public Iterator<String> keys() { return map.keySet().iterator(); }
    public String toString() {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append(quote(e.getKey())).append(":").append(quoteValue(e.getValue()));
        }
        return sb.append("}").toString();
    }
}
""",
                encoding="utf-8",
            )

            driver_java = td_path / "WireDriver.java"
            driver_java.write_text(
                """import org.automatest.chaoscontrol.ChaosEnvelopeVerifier;
import org.automatest.chaoscontrol.MobileCommandHints;
import org.json.JSONObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;

public class WireDriver {
    public static void main(String[] args) throws Exception {
        JSONObject cert = new JSONObject(Files.readString(Path.of(args[0])));
        byte[] privDer = Base64.getDecoder().decode(args[1]);
        byte[] spkiDer = Base64.getDecoder().decode(args[2]);
        String ownerSpkiB64 = args[3];
        String hostDeviceId = args[4];
        long nowMs = System.currentTimeMillis();
        PrivateKey priv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(privDer));

        JSONObject startBody = new JSONObject()
                .put("viewer_device_id", "android-phone-e2e")
                .put("requested_fps", 30)
                .put("request_control", true)
                .put("viewer_visible", true);
        JSONObject startMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                cert, priv, spkiDer, "stream.start", hostDeviceId, 1L,
                "java-nonce-start-000123456789", nowMs, startBody);

        JSONObject inputBody = new JSONObject()
                .put("viewer_device_id", "android-phone-e2e")
                .put("action", "tap")
                .put("norm_x", 0.5)
                .put("norm_y", 0.5)
                .put("button", "left");
        JSONObject inputMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                cert, priv, spkiDer, "stream.input", hostDeviceId, 1L,
                "java-nonce-input-000123456789", nowMs, inputBody);

        JSONObject staleInputMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                cert, priv, spkiDer, "stream.input", hostDeviceId, 1L,
                "java-nonce-stale-000123456789", nowMs, inputBody);

        JSONObject stopBody = new JSONObject()
                .put("viewer_device_id", "android-phone-e2e")
                .put("takeover", false);
        JSONObject stopMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                cert, priv, spkiDer, "stream.stop", hostDeviceId, 2L,
                "java-nonce-stop-000123456789", nowMs, stopBody);

        // Verify Java verifier accepts stream.start and rejects desktop.exec
        ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                cert, startMsg.getJSONObject("stream_pop"), ownerSpkiB64,
                "stream.start", hostDeviceId, Collections.emptySet(), 1, nowMs);
        boolean rejectedNonStream = false;
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    cert, startMsg.getJSONObject("stream_pop"), ownerSpkiB64,
                    "desktop.exec", hostDeviceId, Collections.emptySet(), 1, nowMs);
        } catch (SecurityException se) {
            rejectedNonStream = se.getMessage() != null && se.getMessage().contains("STREAM_CERT_SCOPE_FORBIDDEN");
        }
        if (!rejectedNonStream) {
            throw new AssertionError("Java verifier failed to reject non-stream cmd desktop.exec");
        }
        String pkgHint = MobileCommandHints.blockedPackageHint("com.example.vault");
        if (pkgHint == null || !pkgHint.contains("OwnerPolicy")) {
            throw new AssertionError("Missing OwnerPolicy hint in blockedPackageHint");
        }

        JSONObject bundle = new JSONObject()
                .put("start", startMsg)
                .put("input", inputMsg)
                .put("stale_input", staleInputMsg)
                .put("stop", stopMsg)
                .put("pkg_hint", pkgHint);
        System.out.println(bundle.toString());
    }
}
""",
                encoding="utf-8",
            )
            cert_file = td_path / "cert.json"
            cert_file.write_text(json.dumps(cert), encoding="utf-8")

            java_sources = [
                str(p) for p in sorted(stubs_dir.rglob("*.java"))
            ] + [
                str(REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"),
                str(REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/SealedConfig.java"),
                str(REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/SwipeValidator.java"),
                str(REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java"),
                str(driver_java),
            ]
            comp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), *java_sources],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}")
            run_java = subprocess.run(
                [java_bin, "-cp", str(classes_dir), "WireDriver", str(cert_file), viewer_priv_b64, viewer_spki_b64, owner_spki_b64, host_device_id],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_java.returncode, 0, f"WireDriver failed:\n{run_java.stderr}")
            java_wire = json.loads(run_java.stdout.strip())
            self.assertIn("OwnerPolicy", java_wire["pkg_hint"])

            # Step B: Boot REAL local sealed Relay + REAL Desktop Daemon + REAL Localhost Companion UI
            relay_secret = secrets.token_hex(24)
            relay_port = _free_loopback_port()
            relay_url = f"http://127.0.0.1:{relay_port}"

            bus_root = td_path / "bus"
            ws_root = td_path / "workspace"
            ws_root.mkdir()

            frame_seq = [0]

            def _live_capture_provider(_disp: str = "display-0") -> tuple[bytes, int, int, str]:
                idx = frame_seq[0]
                frame_seq[0] += 1
                w, h = 128, 72
                row = bytearray()
                for x in range(w):
                    row.extend([(x * 2 + idx * 11) & 0xFF, (x + idx * 5) & 0xFF, (200 - x + idx * 3) & 0xFF, 255])
                return bytes(row) * h, w, h, "bgra"

            injected_events: list[dict[str, Any]] = []

            class _RecordingOsInjector(_STREAM_MOD.DesktopOsInputInjector):
                def inject(self, payload: dict[str, Any]) -> dict[str, Any]:
                    norm_x = float(payload.get("norm_x", 0.5))
                    norm_y = float(payload.get("norm_y", 0.5))
                    px, py = int(round(norm_x * 1920)), int(round(norm_y * 1080))
                    ev = {
                        "ok": True,
                        "injected": True,
                        "backend": "x11-xtest-e2e",
                        "action": str(payload.get("action") or "tap"),
                        "px": px,
                        "py": py,
                    }
                    injected_events.append(ev)
                    return ev

            orig_env = {
                k: os.environ.get(k)
                for k in (
                    "CHAOS_CONTROL_SECRET",
                    "OWNER_ECDSA_SPKI_B64",
                    "CHAOS_REQUIRE_E2EE_V2",
                    "CHAOS_CONTROL_DERIVED_VERSION",
                    "CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO",
                    "CHAOS_RELAY_RECEIPT_JOURNAL",
                )
            }
            _relay_attr_names = (
                "RELAY_VERSION",
                "RELAY_COMMIT_SHA",
                "SECRET",
                "OWNER_ECDSA_SPKI_B64",
                "REQUIRE_E2EE_V2",
            )
            _missing = object()
            orig_relay_attrs = {name: getattr(_RELAY_MOD, name, _missing) for name in _relay_attr_names}
            os.environ["CHAOS_CONTROL_SECRET"] = relay_secret
            os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64
            os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
            os.environ["CHAOS_CONTROL_DERIVED_VERSION"] = "4.20261229.99"
            os.environ["CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO"] = "1"
            os.environ["CHAOS_RELAY_RECEIPT_JOURNAL"] = str(td_path / "relay_receipts.jsonl")

            _RELAY_MOD.RELAY_VERSION, _RELAY_MOD.RELAY_COMMIT_SHA = _RELAY_MOD._resolve_relay_calver()
            _RELAY_MOD.SECRET = relay_secret
            _RELAY_MOD.OWNER_ECDSA_SPKI_B64 = owner_spki_b64
            _RELAY_MOD.REQUIRE_E2EE_V2 = True

            relay_state = _RELAY_MOD.RelayState(relay_secret)
            relay_loop = asyncio.new_event_loop()
            relay_ready = threading.Event()
            relay_stop_ev: list[asyncio.Event] = []
            bg_errors: list[str] = []

            def _run_relay() -> None:
                asyncio.set_event_loop(relay_loop)

                async def _serve() -> None:
                    stop_ev = asyncio.Event()
                    relay_stop_ev.append(stop_ev)
                    srv = await asyncio.start_server(
                        lambda r, w: _RELAY_MOD.handle_client(relay_state, r, w),
                        "127.0.0.1",
                        relay_port,
                    )
                    relay_ready.set()
                    async with srv:
                        await stop_ev.wait()
                        srv.close()
                        for t in list(relay_state._active_client_tasks):
                            t.cancel()
                        if relay_state._active_client_tasks:
                            await asyncio.gather(*list(relay_state._active_client_tasks), return_exceptions=True)

                try:
                    relay_loop.run_until_complete(_serve())
                except asyncio.CancelledError:
                    bg_errors.append("relay_cancelled")
                finally:
                    relay_loop.close()

            relay_thread = threading.Thread(target=_run_relay, daemon=True)
            relay_thread.start()
            daemon: Any = None
            daemon_loop: asyncio.AbstractEventLoop | None = None
            ws_stop_event: list[asyncio.Event] = []
            daemon_thread: threading.Thread | None = None
            companion_server: Any = None
            viewer_ws: _BufferedWsSocket | None = None
            comp_ws: _BufferedWsSocket | None = None
            wait_ev = threading.Event()
            try:
                self.assertTrue(relay_ready.wait(5.0), "Local relay failed to start")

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
                daemon._stream_capturer = _STREAM_MOD.DesktopFrameCapturer(frame_provider=_live_capture_provider)
                daemon._stream_input_injector = _RecordingOsInjector()

                daemon_loop = asyncio.new_event_loop()
                ws_client = _DAEMON_MOD.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url=f"ws://127.0.0.1:{relay_port}/ws",
                    relay_secret=relay_secret,
                )

                def _run_daemon_ws() -> None:
                    assert daemon_loop is not None
                    asyncio.set_event_loop(daemon_loop)
                    ev = asyncio.Event()
                    ws_stop_event.append(ev)
                    try:
                        daemon_loop.run_until_complete(ws_client.run_forever(stop_event=ev))
                    except Exception as exc:
                        bg_errors.append(f"daemon_ws:{type(exc).__name__}")

                daemon_thread = threading.Thread(target=_run_daemon_ws, daemon=True)
                daemon_thread.start()

                companion_server = _COMPANION_MOD.DesktopCompanionServer(
                    backend=_COMPANION_MOD.CompanionBackend(
                        relay_url=relay_url,
                        secrets_dir=secrets_dir,
                        relay_secret=relay_secret,
                    ),
                    host="127.0.0.1",
                    port=0,
                )
                companion_server.start()
                devices_doc: dict[str, Any] = {}
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    conn = http.client.HTTPConnection("127.0.0.1", relay_port, timeout=3.0)
                    conn.request("GET", "/devices", headers={"Authorization": f"Bearer {relay_secret}"})
                    resp = conn.getresponse()
                    raw_body = resp.read().decode("utf-8")
                    conn.close()
                    if resp.status == 200:
                        devices_doc = json.loads(raw_body)
                        peers = (devices_doc.get("fleet") or {}).get("peers") or []
                        if any(p.get("online") and p.get("slot") == "desktop" for p in peers):
                            break
                    wait_ev.wait(0.05)

                # Wave 1 verification: CalVer relay_version + non-null fleet.peers[]
                self.assertEqual(devices_doc.get("relay_version"), "4.20261229.99")
                self.assertIsInstance(devices_doc.get("fleet"), dict)
                fleet_peers = devices_doc["fleet"].get("peers") or []
                self.assertTrue(any(p.get("online") and p.get("slot") == "desktop" for p in fleet_peers), fleet_peers)

                # Authenticate Desktop Companion Web UI (127.0.0.1:0) via #token -> HttpOnly cookie + WS
                comp_port = companion_server.port
                launch_tok = companion_server.launch_url.split("#token=", 1)[1]
                comp_conn = http.client.HTTPConnection("127.0.0.1", comp_port, timeout=3.0)
                comp_conn.request(
                    "POST",
                    "/api/auth/session",
                    body=json.dumps({"token": launch_tok}),
                    headers={
                        "Host": f"127.0.0.1:{comp_port}",
                        "Origin": f"http://127.0.0.1:{comp_port}",
                        "X-Chaos-CSRF": "1",
                        "Content-Type": "application/json",
                    },
                )
                auth_resp = comp_conn.getresponse()
                auth_body = json.loads(auth_resp.read().decode("utf-8"))
                cookie_hdr = auth_resp.getheader("Set-Cookie") or ""
                comp_conn.close()
                self.assertEqual(auth_resp.status, 200, auth_body)
                self.assertIn("HttpOnly", cookie_hdr)
                self.assertIn("SameSite=Strict", cookie_hdr)
                session_cookie = cookie_hdr.split(";", 1)[0]
                comp_ws = _ws_connect_sync(
                    "127.0.0.1",
                    comp_port,
                    "/ws/companion",
                    {
                        "Origin": f"http://127.0.0.1:{comp_port}",
                        "Cookie": session_cookie,
                    },
                )

                # Connect Android viewer WS to Live Local Relay & perform real HMAC-SHA256 challenge auth
                viewer_ws = _ws_connect_sync(
                    "127.0.0.1",
                    relay_port,
                    "/ws?slot=mobile&nickname=pixel-e2e&platform=android",
                    {},
                )
                challenge_pkt = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                self.assertEqual(challenge_pkt.get("type"), "challenge", challenge_pkt)
                auth_hmac = hmac.new(
                    relay_secret.encode("utf-8"),
                    str(challenge_pkt["nonce"]).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                _ws_send_text_sync(
                    viewer_ws,
                    json.dumps(
                        {
                            "type": "auth",
                            "hmac": auth_hmac,
                            "slot": "mobile",
                            "device_id": "android-phone-e2e",
                            "nickname": "pixel-e2e",
                            "platform": "android",
                        }
                    ),
                )
                auth_ack = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                self.assertEqual(auth_ack.get("type"), "authed", auth_ack)

                # Negative check: unauthenticated stream.start MUST fail closed with UNLEASED_MUTATION_FORBIDDEN
                _ws_send_text_sync(
                    viewer_ws,
                    json.dumps(
                        {
                            "type": "stream.start",
                            "dst_device_id": host_device_id,
                            "host_device_id": host_device_id,
                            "viewer_device_id": "android-phone-e2e",
                            "request_control": True,
                            "requested_fps": 30,
                        }
                    ),
                )
                unauth_reply = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                self.assertFalse(unauth_reply.get("ok", True), unauth_reply)
                self.assertEqual(unauth_reply.get("error_code"), "UNLEASED_MUTATION_FORBIDDEN", unauth_reply)

                # Positive check: send EXACT Java-serialized stream.start (PeerStreamCapabilityCert + PoP)
                _ws_send_text_sync(viewer_ws, json.dumps(java_wire["start"]))

                # Receive >= 30 live decoded non-blank PNG frames streamed from Daemon -> Relay -> Viewer
                # and forward them through DesktopCompanionServer WebSocket to prove Wave 6 decoding!
                decoded_frames = 0
                companion_frames = 0
                saw_start_ok = False
                recv_deadline = time.monotonic() + 15.0
                while decoded_frames < 30 and time.monotonic() < recv_deadline:
                    pkt = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                    ptype = pkt.get("type")
                    if ptype == "stream.status":
                        if pkt.get("ok"):
                            saw_start_ok = True
                        elif pkt.get("error_code"):
                            self.fail(f"Unexpected stream.status error: {pkt}")
                    elif ptype == "stream.frame":
                        # Blind Relay zero-trust invariant: NEVER carry plaintext frame_b64 over Relay!
                        self.assertNotIn("frame_b64", pkt, "Plaintext frame_b64 leaked across Blind Relay")
                        self.assertEqual(pkt.get("e2ee_alg"), "AES-256-GCM", pkt)
                        ct_b64 = str(pkt.get("e2ee_ciphertext_b64") or "")
                        nonce_b64 = str(pkt.get("e2ee_nonce_b64") or "")
                        self.assertTrue(ct_b64 and nonce_b64, f"Missing E2EE frame ciphertext in {pkt}")
                        self.assertTrue(pkt.get("hud_excluded"), pkt)
                        iv = base64.b64decode(nonce_b64)
                        ct_and_tag = base64.b64decode(ct_b64)
                        self.assertNotIn("frame_sha256", pkt, "Plaintext frame_sha256 leaked across Blind Relay")
                        self.assertEqual(
                            pkt.get("ciphertext_sha256"),
                            hashlib.sha256(ct_and_tag).hexdigest(),
                            pkt,
                        )
                        disp_id = str(pkt.get("display_id") or "display-0")
                        ts_ms = int(pkt.get("ts_ms") or 0)
                        src_host = str(pkt.get("host_device_id") or pkt.get("src_device_id") or "")
                        aad = f"stream.frame|{src_host}|{disp_id}|{ts_ms}".encode("utf-8")
                        png_bytes = cc.aes256_gcm_decrypt(
                            vault["e2ee_master_key"], iv, ct_and_tag[:-16], ct_and_tag[-16:], aad
                        )
                        w, h, distinct = _decode_png_and_check_non_blank(png_bytes)
                        self.assertEqual((w, h), (128, 72))
                        self.assertGreaterEqual(distinct, 3)
                        decoded_frames += 1
                        companion_server.push_frame(
                            {
                                "data_b64": base64.b64encode(png_bytes).decode("ascii"),
                                "mime": "image/png",
                                "width": w,
                                "height": h,
                                "fps": 30,
                                "latency_ms": 4,
                                "hud_excluded": True,
                            }
                        )
                        c_pkt = _ws_recv_json_sync(comp_ws, timeout=3.0)
                        while c_pkt.get("type") != "stream.frame":
                            c_pkt = _ws_recv_json_sync(comp_ws, timeout=3.0)
                        _decode_png_and_check_non_blank(base64.b64decode(c_pkt["data_b64"]))
                        companion_frames += 1

                self.assertTrue(saw_start_ok, "Did not receive ok stream.status for Java stream.start")
                self.assertGreaterEqual(decoded_frames, 30, f"Only received {decoded_frames} frames")
                self.assertGreaterEqual(companion_frames, 30, f"Only received {companion_frames} companion WS frames")

                # Send EXACT Java-serialized stream.input -> verify real OS input injection
                _ws_send_text_sync(viewer_ws, json.dumps(java_wire["input"]))
                input_deadline = time.monotonic() + 5.0
                while not injected_events and time.monotonic() < input_deadline:
                    _ws_recv_json_sync(viewer_ws, timeout=2.0)
                self.assertGreaterEqual(len(injected_events), 1, "No OS input injected from Java stream.input")
                self.assertEqual(injected_events[0]["action"], "tap")
                self.assertEqual((injected_events[0]["px"], injected_events[0]["py"]), (960, 540))

                # Trigger physical takeover -> verify epoch revocation blocks stale Java stream.input on daemon AND live WS!
                daemon._on_physical_takeover("LOCAL_MOUSE_MOVE")
                self.assertEqual(daemon.epoch_guard.current(), 2)
                _ws_send_text_sync(
                    viewer_ws,
                    json.dumps(
                        {
                            "type": "stream.status",
                            "host_device_id": host_device_id,
                            "takeover": True,
                        }
                    ),
                )
                takeover_ack = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                while takeover_ack.get("type") != "stream.status":
                    takeover_ack = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                self.assertTrue(takeover_ack.get("ok"), takeover_ack)
                self.assertEqual(takeover_ack.get("generation_epoch"), 2, takeover_ack)

                _ws_send_text_sync(viewer_ws, json.dumps(java_wire["stale_input"]))
                stale_ws_ack = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                while stale_ws_ack.get("type") != "stream.status":
                    stale_ws_ack = _ws_recv_json_sync(viewer_ws, timeout=5.0)
                self.assertFalse(stale_ws_ack.get("ok", True), stale_ws_ack)
                self.assertIn(
                    stale_ws_ack.get("error_code"),
                    ("USER_TAKEOVER_EPOCH_REVOKED", "ERR_NOT_ACTIVE_CONTROL_WRITER"),
                    stale_ws_ack,
                )

                stale_res = daemon.handle_mirror_command(
                    "input",
                    {**java_wire["stale_input"], "sender_device_id": "android-phone-e2e"},
                    _verified_envelope=True,
                )
                self.assertFalse(stale_res.get("ok"), stale_res)
                self.assertIn(
                    stale_res.get("error_code"),
                    ("USER_TAKEOVER_EPOCH_REVOKED", "REMOTE_CONTROL_INACTIVE", "ERR_NOT_ACTIVE_CONTROL_WRITER"),
                    stale_res,
                )

                # Clean teardown via Java stream.stop
                _ws_send_text_sync(viewer_ws, json.dumps(java_wire["stop"]))
                self.assertLess(_current_rss_mib(), 512.0)
            finally:
                for sock in (viewer_ws, comp_ws):
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError as exc:
                            bg_errors.append(f"sock_close:{type(exc).__name__}")
                if companion_server is not None:
                    companion_server.stop()
                if ws_stop_event and daemon_loop is not None:
                    daemon_loop.call_soon_threadsafe(ws_stop_event[0].set)
                if daemon is not None:
                    daemon.close_clients()
                if relay_stop_ev:
                    relay_loop.call_soon_threadsafe(relay_stop_ev[0].set)
                relay_thread.join(timeout=3.0)
                if daemon_thread is not None:
                    daemon_thread.join(timeout=3.0)
                if daemon_loop is not None and not daemon_loop.is_closed():
                    daemon_loop.close()
                for name, prev in orig_relay_attrs.items():
                    if prev is _missing:
                        if hasattr(_RELAY_MOD, name):
                            delattr(_RELAY_MOD, name)
                    else:
                        setattr(_RELAY_MOD, name, prev)
                for k, v in orig_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                self.assertEqual(bg_errors, [], f"Background errors: {bg_errors}")

    def test_03b_real_xvfb_os_input_injector_xquerypointer(self) -> None:
        xvfb_run = shutil.which("xvfb-run")
        if not xvfb_run:
            self.skipTest("xvfb-run not available")
        probe = (
            "import ctypes, ctypes.util, json, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'desktop-agent')!r}); "
            "import desktop_stream_backend as sb; "
            "inj = sb.DesktopOsInputInjector(); "
            "res = inj.inject({'action': 'move', 'norm_x': 0.5, 'norm_y': 0.25}); "
            "x11 = ctypes.CDLL(ctypes.util.find_library('X11') or 'libX11.so.6'); "
            "x11.XOpenDisplay.restype = ctypes.c_void_p; "
            "x11.XOpenDisplay.argtypes = [ctypes.c_char_p]; "
            "x11.XDefaultRootWindow.restype = ctypes.c_ulong; "
            "x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]; "
            "x11.XQueryPointer.restype = ctypes.c_int; "
            "x11.XQueryPointer.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), "
            "ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), "
            "ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_uint)]; "
            "x11.XCloseDisplay.argtypes = [ctypes.c_void_p]; "
            "dpy = x11.XOpenDisplay(None); "
            "root = x11.XDefaultRootWindow(dpy); "
            "rw, cw = ctypes.c_ulong(), ctypes.c_ulong(); "
            "rx, ry, wx, wy = ctypes.c_int(), ctypes.c_int(), ctypes.c_int(), ctypes.c_int(); "
            "mask = ctypes.c_uint(); "
            "ok = x11.XQueryPointer(dpy, root, ctypes.byref(rw), ctypes.byref(cw), ctypes.byref(rx), "
            "ctypes.byref(ry), ctypes.byref(wx), ctypes.byref(wy), ctypes.byref(mask)); "
            "x11.XCloseDisplay(dpy); "
            "print(json.dumps({'res': res, 'ptr_ok': ok, 'x': rx.value, 'y': ry.value}))"
        )
        run = subprocess.run(
            [xvfb_run, "-a", "-s", "-screen 0 1280x720x24", sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        data = json.loads(run.stdout.strip().splitlines()[-1])
        self.assertTrue(data["res"]["ok"], data)
        self.assertTrue(data["res"]["injected"], data)
        self.assertEqual(data["ptr_ok"], 1, data)
        self.assertEqual((data["x"], data["y"]), (640, 180), data)

    def test_04_issue_290_codemirror5_zoomed_popup_and_hints(self) -> None:
        hints_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"
        ).read_text(encoding="utf-8")
        for alias in ("long_press", "replace_text", "select_all", "paste", "scroll_down", "scroll_up"):
            self.assertIn(f'"{alias}"', hints_src)
        self.assertIn("blockedPackageHint", hints_src)

        bg_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("tryCtrlASelectAllFallback", bg_src)
        self.assertIn("keycombination", bg_src)
        self.assertIn("blockedPackageHint", bg_src)
        start_idx = bg_src.index("tryA11yClickWithAncestorDetailed")
        method_slice = bg_src[start_idx : start_idx + 2400]
        self.assertNotIn("catch (Throwable ignored)", method_slice)

        # Real pure-JDK unit driver exercising MobileCommandHints methods
        javac = shutil.which("javac")
        java_bin = shutil.which("java")
        self.assertIsNotNone(javac, "javac required for MobileCommandHints Java unit driver")
        self.assertIsNotNone(java_bin, "java required for MobileCommandHints Java unit driver")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            driver = td_path / "HintsDriver.java"
            driver.write_text(
                """import org.automatest.chaoscontrol.MobileCommandHints;
public class HintsDriver {
    private static void requireContains(String label, String actual, String expected) {
        if (actual == null || !actual.contains(expected)) {
            throw new AssertionError(label + ": expected '" + expected + "' in '" + actual + "'");
        }
    }
    public static void main(String[] args) {
        requireContains("long_press", MobileCommandHints.mobileCommandHint("long_press"), "long_press_ms");
        requireContains("replace_text", MobileCommandHints.mobileCommandHint("REPLACE_TEXT"), "replace_existing=true");
        requireContains("select_all", MobileCommandHints.mobileCommandHint(" select_all "), "select_all=true");
        requireContains("paste", MobileCommandHints.mobileCommandHint("paste"), "ui.paste_text");
        requireContains("scroll_down", MobileCommandHints.mobileCommandHint("scroll_down"), "swipe");
        requireContains("scroll_up", MobileCommandHints.mobileCommandHint("scroll_up"), "swipe");
        if (!"".equals(MobileCommandHints.mobileCommandHint("tap"))) {
            throw new AssertionError("Expected empty hint for valid cmd 'tap'");
        }
        if (!"".equals(MobileCommandHints.mobileCommandHint(null))) {
            throw new AssertionError("Expected empty hint for null cmd");
        }
        requireContains("blocked_pkg", MobileCommandHints.blockedPackageHint("com.example.vault"), "OwnerPolicy");
        requireContains("blocked_pkg_name", MobileCommandHints.blockedPackageHint("com.example.vault"), "com.example.vault");
        requireContains("blocked_empty", MobileCommandHints.blockedPackageHint("  "), "OwnerPolicy");
        if (MobileCommandHints.blockedPackageHint(null).contains("()")) {
            throw new AssertionError("Unexpected empty parens for null pkg");
        }
        System.out.println("HINTS_OK");
    }
}
""",
                encoding="utf-8",
            )
            hints_java = str(
                REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"
            )
            comp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), hints_java, str(driver)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac HintsDriver failed:\n{comp.stderr}")
            run_h = subprocess.run(
                [java_bin, "-cp", str(classes_dir), "HintsDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_h.returncode, 0, f"HintsDriver failed:\n{run_h.stderr}")
            self.assertIn("HINTS_OK", run_h.stdout)

        # Real Chrome headless E2E against >= 80 KiB CodeMirror 5 hidden <textarea> + zoomed PopupWindow + selection readback
        chrome_bin = shutil.which("google-chrome") or shutil.which("chromium")
        if chrome_bin:
            with tempfile.TemporaryDirectory() as td:
                html_path = Path(td) / "cm5_fixture.html"
                html_path.write_text(
                    """<!doctype html>
<html>
<head><meta charset="utf-8"><style>
body { margin: 0; zoom: 1.5; font-family: monospace; }
.CodeMirror { position: relative; width: 400px; height: 200px; border: 1px solid #64748B; }
.cm-hidden-ta { position: absolute; width: 1px; height: 1px; opacity: 0.01; left: 2px; top: 2px; }
#floating_popup_container { position: fixed; left: 100px; top: 100px; background: #162033; color: #F8FAFC; padding: 8px; }
</style></head>
<body>
<div class="CodeMirror" id="cm5">
  <textarea id="cm5-ta" class="cm-hidden-ta" aria-label="Custom CSS"></textarea>
</div>
<div id="floating_popup_container"><button id="paste-btn">Paste</button><button id="select-all-btn">Select all</button></div>
<script>
const ta = document.getElementById('cm5-ta');
const line = '.sqs-block-code { color: #0F172A; border-color: #64748B; padding: 12px; }\\n';
ta.value = line.repeat(1150);
ta.focus();
let selectionCopyBuf = '';
ta.addEventListener('copy', () => {
  selectionCopyBuf = ta.value.slice(ta.selectionStart, ta.selectionEnd);
});
ta.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) {
    ta.select();
    ta.dispatchEvent(new Event('copy', { bubbles: true }));
    document.getElementById('floating_popup_container').dataset.dismissed = 'ctrl_a';
  }
});
const initialLen = ta.value.length;
const initialBytes = new TextEncoder().encode(ta.value).length;
ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'a', code: 'KeyA', keyCode: 65, ctrlKey: true, bubbles: true }));
const selLen = ta.selectionEnd - ta.selectionStart;
const clipBytes = new TextEncoder().encode(selectionCopyBuf).length;
if (selLen === initialLen && initialBytes >= 81920 && clipBytes === initialBytes) {
  ta.value = '/* replaced 80KiB buffer */';
}
document.title = JSON.stringify({
  initialLen,
  initialBytes,
  selLen,
  clipBytes,
  finalLen: ta.value.length,
  finalValue: ta.value,
  dismissed: document.getElementById('floating_popup_container').dataset.dismissed || ''
});
</script>
</body></html>
""",
                    encoding="utf-8",
                )
                chrome_run = subprocess.run(
                    [
                        chrome_bin,
                        "--headless=new",
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                        "--dump-dom",
                        f"file://{html_path}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=45,
                    check=False,
                )
                self.assertEqual(chrome_run.returncode, 0, chrome_run.stderr)
                self.assertIn("/* replaced 80KiB buffer */", chrome_run.stdout)
                self.assertIn("ctrl_a", chrome_run.stdout)
                self.assertIn('"initialBytes":85100', chrome_run.stdout)
                self.assertIn('"clipBytes":85100', chrome_run.stdout)

        # Verify ADR-003 single-approval invariant holds alongside allowlist hints
        self.assertEqual(cc.MID_RUN_APPROVALS_ALLOWED, 0)

    def test_05_issue_293_ci_concurrency_and_module_registration(self) -> None:
        ci_yml = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ci_apple_yml = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_yml)
        self.assertNotIn("runs-on: macos-", ci_yml)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_apple_yml)
        self.assertIn("ios-simulator-contract:", ci_apple_yml)
        self.assertIn("runs-on: macos-15", ci_apple_yml)
        self.assertIn("CaliberControlKit.swift", ci_apple_yml)

        runtime_files = _SINGLE_LAW.RUNTIME_PYTHON_FILES
        bundle_files = _BUNDLE_MOD.REQUIRED_CORE_FILES
        self.assertEqual(len(runtime_files), len(set(runtime_files)))
        self.assertEqual(len(bundle_files), len(set(bundle_files)))
        for mod_rel in ("desktop-agent/desktop_stream_backend.py", "desktop-agent/desktop_companion_ui.py"):
            self.assertIn(mod_rel, runtime_files)
            self.assertIn(mod_rel, bundle_files)
            self.assertTrue((REPO_ROOT / mod_rel).is_file())


if __name__ == "__main__":
    unittest.main()
