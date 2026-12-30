#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 + real sockets + real HTTP/WS behavioral tests for Issue #367:
- REPRO_1_BACKOFF_STORM: NetworkFingerprint diff filter, debounce, reset throttle, 1s..120s backoff
- REPRO_2_UNCANCELLABLE_CONNECT: instant-cancel Rfc6455TlsWebSocket, handshake SO_TIMEOUT, multi-IP fallback
- REPRO_3_CANDIDATE_ORDER: LAN -> Tunnel -> Relay priority, Sticky LKG, per-transport circuit breakers
- Ccb1BeaconFetcher E2E against a real local HTTP mock ntfy.sh server + real RFC 6455 WS server
- ChaosConfigStore & PackageReplacedReceiver tunnel/LAN/CCB1-only configs + LKG & cursor durability
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from security import chaos_crypto as cc  # noqa: E402

JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _derive_ntfy_topic_py(e2ee_master_key: bytes, owner_hash: str) -> str:
    owner_lower = owner_hash.strip().lower()
    digest = hmac.new(
        e2ee_master_key,
        f"CCB1|ntfy-topic|{owner_lower}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"cc-{digest[:32]}"


def _encode_ccb1_beacon(
    payload: dict,
    e2ee_master_key: bytes,
    owner_hash: str,
) -> str:
    owner_lower = owner_hash.strip().lower()
    prk = hmac.new(b"ChaosControl-CCB1-Beacon-v1", e2ee_master_key, hashlib.sha256).digest()
    info = f"CCB1|key|{owner_lower}".encode("utf-8")
    aes_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    aad = f"CCB1|{owner_lower}".encode("utf-8")
    nonce = os.urandom(12)
    pt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct, tag = cc.aes256_gcm_encrypt(aes_key, nonce, pt, aad)
    return "CCB1." + base64.urlsafe_b64encode(nonce + ct + tag).rstrip(b"=").decode("ascii")


class _MockNtfyServer:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.routes: dict[str, str] = {}
        self.request_count = 0
        self.last_path = ""
        self.delay_sec = 0.0
        self.status_code = 200
        self.omit_content_length = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with owner.lock:
                    owner.request_count += 1
                    owner.last_path = self.path
                    delay = owner.delay_sec
                    code = owner.status_code
                    omit_cl = owner.omit_content_length
                    topic = self.path.split("?", 1)[0].strip("/").split("/", 1)[0]
                    body = owner.routes.get(topic, "")
                if delay > 0:
                    time.sleep(delay)
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/x-ndjson")
                if not omit_cl:
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except BrokenPipeError:
                    pass

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def set_ndjson(
        self,
        topic: str,
        lines: list[dict],
        *,
        delay_sec: float = 0.0,
        status_code: int = 200,
        omit_content_length: bool = False,
    ) -> None:
        with self.lock:
            self.routes[topic] = "\n".join(json.dumps(x) for x in lines) + ("\n" if lines else "")
            self.delay_sec = delay_sec
            self.status_code = status_code
            self.omit_content_length = omit_content_length

    def set_raw(self, topic: str, raw: str, *, omit_content_length: bool = False) -> None:
        with self.lock:
            self.routes[topic] = raw
            self.delay_sec = 0.0
            self.status_code = 200
            self.omit_content_length = omit_content_length

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _StallingTcpServer:
    """Accepts TCP connections and intentionally sends nothing (tests SO_TIMEOUT and cancel)."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.accepted_event = threading.Event()
        self.stop_event = threading.Event()
        self.clients: list[socket.socket] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
                self.clients.append(conn)
                self.accepted_event.set()
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self) -> None:
        self.stop_event.set()
        for c in self.clients:
            try:
                c.close()
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass


class _RealLoopbackWsServer:
    """Minimal real RFC 6455 loopback server completing HTTP 101 upgrade and echoing 1 text frame."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            headers = {}
            for line in req.decode("ascii", errors="ignore").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            sec_key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(resp)
            # Send a greeting text frame ("WS_OK")
            payload = b"WS_OK"
            conn.sendall(bytes([0x81, len(payload)]) + payload)
            # Keep open briefly for client to read & close
            time.sleep(0.5)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


def _unused_loopback_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _write_stubs(stubs_dir: Path) -> list[Path]:
    stub_files: dict[str, str] = {
        "android/content/BroadcastReceiver.java": (
            "package android.content;\n"
            "public abstract class BroadcastReceiver {\n"
            "    public abstract void onReceive(Context context, Intent intent);\n"
            "}\n"
        ),
        "android/content/SharedPreferences.java": (
            "package android.content;\n"
            "public interface SharedPreferences {\n"
            "    interface Editor {\n"
            "        Editor putString(String key, String value);\n"
            "        Editor putBoolean(String key, boolean value);\n"
            "        Editor putLong(String key, long value);\n"
            "        void apply();\n"
            "    }\n"
            "    String getString(String key, String defValue);\n"
            "    boolean getBoolean(String key, boolean defValue);\n"
            "    long getLong(String key, long defValue);\n"
            "    Editor edit();\n"
            "}\n"
        ),
        "android/content/Context.java": (
            "package android.content;\n"
            "public abstract class Context {\n"
            "    public static final int MODE_PRIVATE = 0;\n"
            "    public Context getApplicationContext() { return this; }\n"
            "    public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
            "    public ComponentName startForegroundService(Intent service) { return null; }\n"
            "}\n"
        ),
        "android/content/ComponentName.java": (
            "package android.content;\n"
            "public class ComponentName {}\n"
        ),
        "android/content/Intent.java": (
            "package android.content;\n"
            "public class Intent {\n"
            "    public static final String ACTION_MY_PACKAGE_REPLACED = \"android.intent.action.MY_PACKAGE_REPLACED\";\n"
            "    public static final String ACTION_BOOT_COMPLETED = \"android.intent.action.BOOT_COMPLETED\";\n"
            "    private String action;\n"
            "    public Intent() {}\n"
            "    public Intent(Context packageContext, Class<?> cls) {}\n"
            "    public String getAction() { return action; }\n"
            "    public Intent setAction(String action) { this.action = action; return this; }\n"
            "}\n"
        ),
        "android/util/Log.java": (
            "package android.util;\n"
            "public final class Log {\n"
            "    public static int w(String tag, String msg) { return 0; }\n"
            "}\n"
        ),
        "org/json/JSONException.java": (
            "package org.json;\n"
            "public class JSONException extends Exception {\n"
            "    public JSONException(String message) { super(message); }\n"
            "}\n"
        ),
        "org/json/JSONArray.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONArray {\n"
            "    private final List<Object> items = new ArrayList<>();\n"
            "    public int length() { return items.size(); }\n"
            "    public JSONArray put(Object v) { items.add(v); return this; }\n"
            "    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }\n"
            "}\n"
        ),
        "org/json/JSONObject.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "    private final Map<String, Object> map = new LinkedHashMap<>();\n"
            "    public JSONObject() {}\n"
            "    public JSONObject(String raw) throws JSONException {\n"
            "        if (raw == null) throw new JSONException(\"null\");\n"
            "        String s = raw.trim();\n"
            "        if (!s.startsWith(\"{\") || !s.endsWith(\"}\")) throw new JSONException(\"not object\");\n"
            "        int i = 1, end = s.length() - 1;\n"
            "        while (i < end) {\n"
            "            while (i < end && Character.isWhitespace(s.charAt(i))) i++;\n"
            "            if (i >= end) break;\n"
            "            if (s.charAt(i) != '\"') throw new JSONException(\"expected key\");\n"
            "            int kEnd = s.indexOf('\"', ++i);\n"
            "            String k = s.substring(i, kEnd);\n"
            "            i = s.indexOf(':', kEnd + 1) + 1;\n"
            "            while (i < end && Character.isWhitespace(s.charAt(i))) i++;\n"
            "            if (s.charAt(i) == '\"') {\n"
            "                int vEnd = s.indexOf('\"', ++i);\n"
            "                map.put(k, s.substring(i, vEnd));\n"
            "                i = vEnd + 1;\n"
            "            } else if (s.startsWith(\"true\", i)) {\n"
            "                map.put(k, Boolean.TRUE); i += 4;\n"
            "            } else if (s.startsWith(\"false\", i)) {\n"
            "                map.put(k, Boolean.FALSE); i += 5;\n"
            "            } else if (s.startsWith(\"null\", i)) {\n"
            "                map.put(k, null); i += 4;\n"
            "            } else {\n"
            "                int start = i;\n"
            "                while (i < end && s.charAt(i) != ',' && !Character.isWhitespace(s.charAt(i))) i++;\n"
            "                map.put(k, Long.valueOf(s.substring(start, i)));\n"
            "            }\n"
            "            while (i < end && (Character.isWhitespace(s.charAt(i)) || s.charAt(i) == ',')) i++;\n"
            "        }\n"
            "    }\n"
            "    public boolean has(String k) { return map.containsKey(k); }\n"
            "    public boolean isNull(String k) { return map.get(k) == null; }\n"
            "    public Iterator<String> keys() { return map.keySet().iterator(); }\n"
            "    public String optString(String k) { return optString(k, \"\"); }\n"
            "    public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : String.valueOf(v); }\n"
            "    public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return (v instanceof Boolean) ? (Boolean) v : d; }\n"
            "    public long optLong(String k, long d) { Object v = map.get(k); return (v instanceof Number) ? ((Number) v).longValue() : d; }\n"
            "    public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
            "    public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
            "    public JSONObject put(String k, boolean v) { map.put(k, v); return this; }\n"
            "    public JSONObject put(String k, long v) { map.put(k, v); return this; }\n"
            "    @Override public String toString() {\n"
            "        StringBuilder sb = new StringBuilder(\"{\"); boolean first = true;\n"
            "        for (Map.Entry<String, Object> e : map.entrySet()) {\n"
            "            if (!first) sb.append(','); first = false;\n"
            "            sb.append('\"').append(e.getKey()).append(\"\\\":\");\n"
            "            Object v = e.getValue();\n"
            "            if (v instanceof Boolean || v instanceof Number) sb.append(v);\n"
            "            else sb.append('\"').append(String.valueOf(v).replace(\"\\\\\", \"\\\\\\\\\").replace(\"\\\"\", \"\\\\\\\"\")).append('\"');\n"
            "        }\n"
            "        return sb.append('}').toString();\n"
            "    }\n"
            "}\n"
        ),
        "org/automatest/chaoscontrol/ChaosRelayService.java": (
            "package org.automatest.chaoscontrol;\n"
            "public final class ChaosRelayService {\n"
            "    static final String ACTION_START = \"org.automatest.chaoscontrol.START_RELAY\";\n"
            "    static final String ACTION_RETRY_NOW = \"org.automatest.chaoscontrol.RETRY_NOW\";\n"
            "}\n"
        ),
    }
    paths: list[Path] = []
    for rel, content in stub_files.items():
        fp = stubs_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        paths.append(fp)
    return paths


class AndroidFailoverCcb1CancelBackoff367Tests(unittest.TestCase):
    def test_01_pure_jdk_isolation_and_source_wiring(self) -> None:
        for name in (
            "Ccb1BeaconFetcher.java",
            "MultiTransportFailover.java",
            "RelayReconnectStateMachine.java",
            "Rfc6455TlsWebSocket.java",
        ):
            src = (JAVA_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("import android.", src, f"{name} must stay pure JDK 17")
            self.assertNotIn("import rikka.", src, f"{name} must stay pure JDK 17")
            self.assertNotIn("import org.json.", src, f"{name} must stay pure JDK 17")

        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("ACTION_RETRY_NOW", svc_src)
        self.assertIn("onNetworkFingerprintChanged", svc_src)
        self.assertIn("FailoverPlanner", svc_src)
        self.assertIn("Ccb1BeaconFetcher", svc_src)
        self.assertIn("NO_NETWORK", svc_src)

        act_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("PackageReplacedReceiver.hasValidRelayConfig(", act_src)
        self.assertIn("ACTION_RETRY_NOW", act_src)
        self.assertIn("Retry Now", act_src)
        self.assertIn("Tunnel WebSocket URL", act_src)
        self.assertIn("LAN WebSocket URL", act_src)
        self.assertIn("Transport Diagnostics", act_src)

    def test_02_full_jdk17_real_sockets_ntfy_ws_failover_and_backoff(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac required")
        self.assertIsNotNone(java, "java required")

        ntfy = _MockNtfyServer()
        staller = _StallingTcpServer()
        ws_server = _RealLoopbackWsServer()
        try:
            with tempfile.TemporaryDirectory(prefix="cc-367-") as td:
                tmp = Path(td)
                vault = cc.generate_owner_vault(tmp / "vault", owner_identifier="owner@example.com")
                e2ee_key = vault["e2ee_master_key"]
                owner_hash = vault["owner_hash"]
                expected_topic = _derive_ntfy_topic_py(e2ee_key, owner_hash)
                now_ms = int(time.time() * 1000)

                ws_url = f"ws://127.0.0.1:{ws_server.port}/ws"
                beacon_seq2 = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 2,
                        "ts_ms": now_ms - 5_000,
                        "ttl_ms": 120_000,
                        "device_nickname": "host1",
                        "transports": [
                            {"kind": "lan", "ws_url": ws_url, "priority": 0},
                            {"kind": "tunnel", "ws_url": "wss://tunnel-v2.example.org/ws", "priority": 1},
                        ],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_seq5 = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 5,
                        "ts_ms": now_ms - 2_000,
                        "ttl_ms": 120_000,
                        "device_nickname": "host1",
                        "transports": [
                            {"kind": "lan", "ws_url": ws_url, "priority": 0},
                            {"kind": "tunnel", "ws_url": "wss://tunnel-v5.example.org/ws", "priority": 1},
                        ],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_expired = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 99,
                        "ts_ms": now_ms - 300_000,
                        "ttl_ms": 60_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://expired.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_cleartext_wan = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 100,
                        "ts_ms": now_ms,
                        "ttl_ms": 60_000,
                        "transports": [{"kind": "tunnel", "ws_url": "ws://insecure.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_userinfo = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 101,
                        "ts_ms": now_ms,
                        "ttl_ms": 60_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://user:pass@evil.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_neg_seq = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": -1,
                        "ts_ms": now_ms,
                        "ttl_ms": 60_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://neg.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                tampered_beacon = beacon_seq5[:-4] + ("AAAA" if not beacon_seq5.endswith("AAAA") else "BBBB")
                beacon_replay_seq3 = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 3,
                        "ts_ms": now_ms,
                        "ttl_ms": 120_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://replay.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                beacon_seq6_no_event = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 6,
                        "ts_ms": now_ms,
                        "ttl_ms": 120_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://noevent.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )

                # Seed initial NDJSON with noise, expired, tampered, unsafe, replay seq3, missing/non-message event, seq2, and seq5.
                ntfy.set_ndjson(
                    expected_topic,
                    [
                        {"event": "open"},
                        {"event": "keepalive", "message": beacon_seq6_no_event},
                        {"message": beacon_seq6_no_event},
                        {"event": "message", "message": "not a beacon"},
                        {"event": "message", "message": beacon_expired},
                        {"event": "message", "message": beacon_cleartext_wan},
                        {"event": "message", "message": beacon_userinfo},
                        {"event": "message", "message": beacon_neg_seq},
                        {"event": "message", "message": tampered_beacon},
                        {"event": "message", "message": beacon_replay_seq3},
                        {"event": "message", "message": beacon_seq2},
                        {"event": "message", "message": beacon_seq5},
                    ],
                )

                stubs_dir = tmp / "stubs"
                out_dir = tmp / "classes"
                out_dir.mkdir()
                stub_paths = _write_stubs(stubs_dir)

                harness = tmp / "TestHarness367.java"
                harness.write_text(
                    r"""package org.automatest.chaoscontrol;

import android.content.SharedPreferences;
import java.io.IOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class TestHarness367 {
    static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> data = new HashMap<>();
        @Override public String getString(String key, String def) {
            Object v = data.get(key); return v instanceof String ? (String) v : def;
        }
        @Override public boolean getBoolean(String key, boolean def) {
            Object v = data.get(key); return v instanceof Boolean ? (Boolean) v : def;
        }
        @Override public long getLong(String key, long def) {
            Object v = data.get(key); return v instanceof Long ? (Long) v : def;
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> pending = new HashMap<>();
                @Override public Editor putString(String k, String v) { pending.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { pending.put(k, v); return this; }
                @Override public Editor putLong(String k, long v) { pending.put(k, v); return this; }
                @Override public void apply() { data.putAll(pending); }
            };
        }
    }

    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    static void eq(Object exp, Object act, String msg) {
        if (!Objects.equals(exp, act)) throw new AssertionError(msg + ": expected=" + exp + " actual=" + act);
    }
    static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(hex.substring(i*2, i*2+2), 16);
        return out;
    }

    public static void main(String[] args) throws Exception {
        byte[] e2eeKey = hexToBytes(args[0]);
        String ownerHash = args[1];
        String expectedTopic = args[2];
        String ntfyBaseUrl = args[3];
        int stallPort = Integer.parseInt(args[4]);
        int wsPort = Integer.parseInt(args[5]);
        String beaconSeq5 = args[6];
        long nowMs = Long.parseLong(args[7]);
        String beaconReplaySeq3 = args[8];
        String validSec = "0123456789abcdef0123456789abcdef";

        System.out.println("STAGE: A"); System.out.flush();
        // --- A. REPRO_1_BACKOFF_STORM: NetworkFingerprint diff filter & backoff schedule ---
        RelayReconnectStateMachine sm = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision sd = sm.onActionStart(true, 1);
        CountDownLatch loopReady = new CountDownLatch(1);
        Thread fakeLoop = new Thread(() -> {
            loopReady.countDown();
            try { Thread.sleep(10_000L); } catch (InterruptedException ignored) {}
        });
        check(sm.onLoopThreadCreated(fakeLoop, sd.loopGen), "loop registered");
        fakeLoop.start();
        check(loopReady.await(2, TimeUnit.SECONDS), "loop ready");

        RelayReconnectStateMachine.NetworkFingerprint wifi1 =
                new RelayReconnectStateMachine.NetworkFingerprint(101L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI, true, true);
        RelayReconnectStateMachine.NetworkFingerprint wifi1Dup =
                new RelayReconnectStateMachine.NetworkFingerprint(101L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI, true, true);
        RelayReconnectStateMachine.NetworkFingerprint cell2 =
                new RelayReconnectStateMachine.NetworkFingerprint(202L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_CELLULAR, true, true);
        RelayReconnectStateMachine.NetworkFingerprint wifi3 =
                new RelayReconnectStateMachine.NetworkFingerprint(303L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI, true, true);

        RelayReconnectStateMachine.NetworkChangeDecision d1 = sm.onNetworkFingerprintChanged(wifi1, 1_000L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_RESET, d1.action, "initial validated wakes immediately");
        check(d1.shouldWake && d1.shouldResetBackoff && !d1.offline, "initial wake flags");
        sm.consumeNetworkWake();
        sm.consumeAttemptReset();

        for (int i = 0; i < 20; i++) {
            RelayReconnectStateMachine.NetworkChangeDecision dup = sm.onNetworkFingerprintChanged(wifi1Dup, 1_100L + i * 50L);
            eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.IGNORED, dup.action, "identical fingerprint ignored");
            check(!dup.shouldWake && !dup.shouldResetBackoff, "no storm wake/reset");
        }
        check(!sm.isNetworkWakeRequested() && !sm.isAttemptResetPending(), "no pending wake/reset after churn");

        // VALIDATED -> different VALIDATED requires 1500ms debounce
        RelayReconnectStateMachine.NetworkChangeDecision deb = sm.onNetworkFingerprintChanged(cell2, 5_000L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.DEBOUNCE_PENDING, deb.action, "debounce pending");
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.DEBOUNCE_PENDING,
                sm.flushPendingNetworkChange(6_499L).action, "still debouncing at 1499ms");
        // Committed after 1500ms, but reset throttled within 30s of 1_000L!
        RelayReconnectStateMachine.NetworkChangeDecision throttled = sm.flushPendingNetworkChange(6_500L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_NO_RESET, throttled.action, "reset throttled inside 30s");
        check(throttled.shouldWake && !throttled.shouldResetBackoff, "wake without reset inside 30s");
        sm.consumeNetworkWake();

        // After 30s elapsed, VALIDATED -> VALIDATED allows reset again
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.DEBOUNCE_PENDING,
                sm.onNetworkFingerprintChanged(wifi3, 31_000L).action, "wifi3 debounce start");
        RelayReconnectStateMachine.NetworkChangeDecision resetAllowed = sm.flushPendingNetworkChange(32_500L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_RESET, resetAllowed.action, "reset allowed after 30s");
        check(resetAllowed.shouldResetBackoff, "shouldResetBackoff true after 30s");

        // onLost -> OFFLINE standby without waking
        RelayReconnectStateMachine.NetworkChangeDecision lost =
                sm.onNetworkFingerprintChanged(RelayReconnectStateMachine.NetworkFingerprint.offline(), 33_000L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.OFFLINE, lost.action, "offline standby");
        check(sm.isOffline() && !lost.shouldWake && !lost.shouldResetBackoff, "offline never wakes");

        // OFFLINE -> VALIDATED wakes immediately even inside 30s window
        RelayReconnectStateMachine.NetworkChangeDecision back = sm.onNetworkFingerprintChanged(wifi1, 33_500L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_RESET, back.action, "offline->validated immediate wake+reset");
        check(!sm.isOffline() && back.shouldWake && back.shouldResetBackoff, "recovered flags");

        // R1 [P1 #4]: Late onNetworkLost(oldHandle) must be ignored when newer handle is committed
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.DEBOUNCE_PENDING,
                sm.onNetworkFingerprintChanged(cell2, 40_000L).action, "pending cell2 before stale loss");
        RelayReconnectStateMachine.NetworkChangeDecision staleLost = sm.onNetworkLost(999L, 40_100L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.IGNORED, staleLost.action, "stale old handle onLost ignored");
        check(!sm.isOffline() && sm.hasPendingNetworkChange(), "unrelated pending kept & still online");
        eq(wifi1, sm.currentFingerprint(), "committed fingerprint untouched by stale loss");
        // onLost matching pending handle clears pending without going offline
        RelayReconnectStateMachine.NetworkChangeDecision pendingLost = sm.onNetworkLost(202L, 40_200L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.IGNORED, pendingLost.action, "pending-only loss ignored");
        check(!sm.hasPendingNetworkChange() && !sm.isOffline(), "matching pending cleared while staying online");
        // onLost matching committed handle goes offline
        RelayReconnectStateMachine.NetworkChangeDecision curLost = sm.onNetworkLost(101L, 40_300L);
        eq(RelayReconnectStateMachine.NetworkChangeDecision.Action.OFFLINE, curLost.action, "committed loss goes offline");
        check(sm.isOffline(), "offline true after matching committed loss");

        // R1 [P2 #8]: offline must be preserved across onStopEverything() when committed fingerprint is offline
        sm.onStopEverything();
        check(sm.isOffline(), "offline preserved across onStopEverything()");

        // Bring back online for manual retry -> onAuthed test
        RelayReconnectStateMachine.StartDecision sd2 = sm.onActionStart(true, 2);
        sm.onLoopThreadCreated(fakeLoop, sd2.loopGen);
        sm.onNetworkFingerprintChanged(wifi1, 41_000L);
        check(!sm.isOffline(), "online again");

        // Manual retry wakes loop, and onAuthed clears manualRetryRequested
        Object retryThread = sm.requestManualRetry();
        eq(fakeLoop, retryThread, "requestManualRetry returns loop thread");
        Object fakeSock = new Object();
        check(sm.onSocketCreated(fakeLoop, fakeSock), "fakeSock registered");
        sm.onAuthed(fakeSock, -1L, 1_000_000L);
        check(!sm.consumeManualRetry(), "manualRetryRequested cleared on onAuthed()");

        // Manual retry still works when explicitly consumed before auth
        sm.requestManualRetry();
        check(sm.consumeManualRetry(), "consumeManualRetry true");
        sm.onStopEverything();
        check(!sm.isOffline(), "offline false after stop when committed fingerprint is usable");
        fakeLoop.interrupt();
        fakeLoop.join(2_000L);

        // Backoff progression check: 1s, 2s, 4s, 8s, 15s, 30s, 60s, 120s
        long[] expectedSchedule = {1_000L, 2_000L, 4_000L, 8_000L, 15_000L, 30_000L, 60_000L, 120_000L};
        for (int i = 0; i < expectedSchedule.length; i++) {
            eq(expectedSchedule[i], RelayReconnectStateMachine.computeReconnectBackoffMs(i, 0.5d),
                    "nominal backoff attempt " + i);
        }
        eq(1_000L, RelayReconnectStateMachine.computeReconnectBackoffMs(0, 0.0d), "attempt 0 floor clamped to 1s");
        eq(120_000L, RelayReconnectStateMachine.computeReconnectBackoffMs(7, 1.0d), "attempt 7 capped at 120s");
        eq(90_000L, RelayReconnectStateMachine.computeReconnectBackoffMs(7, 0.0d), "attempt 7 -25% jitter");
        eq(0, RelayReconnectStateMachine.nextAttemptAfterSession(5, 15_000L), "15s stable resets");
        eq(6, RelayReconnectStateMachine.nextAttemptAfterSession(5, 14_999L), "14.999s increments");

        System.out.println("STAGE: B"); System.out.flush();
        // --- B. REPRO_2_UNCANCELLABLE_CONNECT: instant cancel < 300ms + handshake SO_TIMEOUT ---
        Rfc6455TlsWebSocket stallWs = new Rfc6455TlsWebSocket(URI.create("ws://127.0.0.1:" + stallPort + "/ws"));
        ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "cancel-worker");
            t.setDaemon(true);
            return t;
        });
        AtomicReference<Throwable> connectErr = new AtomicReference<>();
        try {
            Future<?> fut = exec.submit(() -> {
                try {
                    stallWs.connect(1_500, 3_000, 5_000);
                } catch (Throwable t) {
                    connectErr.set(t);
                }
            });
            Thread.sleep(150L);
            long tCancel = System.nanoTime();
            stallWs.close();
            fut.get(2_000L, TimeUnit.MILLISECONDS);
            long cancelElapsedMs = (System.nanoTime() - tCancel) / 1_000_000L;
            check(connectErr.get() != null, "cancelled connect throws");
            check(cancelElapsedMs < 300L, "close() must unblock stalled connect in <300ms, got " + cancelElapsedMs + "ms");
        } finally {
            exec.shutdownNow();
        }

        // Handshake SO_TIMEOUT test (server accepts TCP and sends nothing)
        Rfc6455TlsWebSocket timeoutWs = new Rfc6455TlsWebSocket(URI.create("ws://127.0.0.1:" + stallPort + "/ws"));
        long tTimeoutStart = System.nanoTime();
        boolean sawTimeout = false;
        try {
            timeoutWs.connect(1_500, 3_000, 350);
        } catch (SocketTimeoutException ste) {
            sawTimeout = true;
        } finally {
            timeoutWs.close();
        }
        long timeoutElapsedMs = (System.nanoTime() - tTimeoutStart) / 1_000_000L;
        check(sawTimeout, "stalled HTTP upgrade must fail via SO_TIMEOUT");
        check(timeoutElapsedMs < 2_000L, "SO_TIMEOUT returned promptly: " + timeoutElapsedMs + "ms");

        // Multi-IP DNS fallback test: 192.0.2.1 times out after perIpTimeoutMs=200ms, then connects to 127.0.0.1!
        Rfc6455TlsWebSocket reliableFallbackWs = new Rfc6455TlsWebSocket(
                URI.create("ws://127.0.0.1:" + wsPort + "/ws"),
                null,
                false,
                host -> new InetAddress[]{
                        InetAddress.getByName("192.0.2.1"),
                        InetAddress.getByName("127.0.0.1")
                });
        reliableFallbackWs.connect(200, 3_000, 2_000);
        AtomicBoolean gotWsOk = new AtomicBoolean(false);
        CountDownLatch wsGot = new CountDownLatch(1);
        Thread reader = new Thread(() -> reliableFallbackWs.readLoop(new Rfc6455TlsWebSocket.Listener() {
            @Override public void onTextMessage(String text) {
                if ("WS_OK".equals(text)) {
                    gotWsOk.set(true);
                    wsGot.countDown();
                }
            }
            @Override public void onClosed(String reason) {}
        }));
        reader.setDaemon(true);
        reader.start();
        check(wsGot.await(3, TimeUnit.SECONDS) && gotWsOk.get(), "multi-IP fallback connected and received WS_OK");
        reliableFallbackWs.close();
        reader.join(2_000L);

        System.out.println("STAGE: C"); System.out.flush();
        // --- C. REPRO_3_CANDIDATE_ORDER: LAN -> Tunnel -> Relay, Sticky LKG, Circuit Breakers ---
        MultiTransportFailover.Candidate lan = new MultiTransportFailover.Candidate("lan", "wss://192.168.1.5:8765/ws", "", "", 0);
        MultiTransportFailover.Candidate tunnel = new MultiTransportFailover.Candidate("tunnel", "wss://t.example.org/ws", "", "", 0);
        MultiTransportFailover.Candidate relay = new MultiTransportFailover.Candidate("relay", "wss://r.example.com/ws", "", "", 0);
        List<MultiTransportFailover.Candidate> all = Arrays.asList(relay, tunnel, lan);

        MultiTransportFailover.FailoverPlanner planner = new MultiTransportFailover.FailoverPlanner();
        List<MultiTransportFailover.Candidate> wifiPlan = planner.planCandidates(all, true, false, 1_000L);
        eq("lan", wifiPlan.get(0).kind, "Wi-Fi order[0]=lan");
        eq("tunnel", wifiPlan.get(1).kind, "Wi-Fi order[1]=tunnel");
        eq("relay", wifiPlan.get(2).kind, "Wi-Fi order[2]=relay");

        // Cellular skips LAN in 0ms
        List<MultiTransportFailover.Candidate> cellPlan = planner.planCandidates(all, false, true, 1_000L);
        eq(2, cellPlan.size(), "cellular skips LAN");
        eq("tunnel", cellPlan.get(0).kind, "cellular order[0]=tunnel");
        eq("relay", cellPlan.get(1).kind, "cellular order[1]=relay");

        // Sticky LKG promoted first on Wi-Fi, skipped on cellular if LKG=LAN
        planner.recordSuccess(tunnel, 1_000L);
        eq("tunnel", planner.planCandidates(all, true, false, 1_000L).get(0).kind, "LKG tunnel promoted first");
        // Drop LKG after 2 consecutive failures + verify tunnel beacon signal after 2nd failure
        MultiTransportFailover.FailoverPlanner.FailureOutcome tf1 = planner.recordFailure(tunnel, 2_000L);
        check(!tf1.shouldRefreshTunnelBeacon && !tf1.lkgDropped, "1st tunnel fail no refresh/drop");
        MultiTransportFailover.FailoverPlanner.FailureOutcome tf2 = planner.recordFailure(tunnel, 3_000L);
        check(tf2.shouldRefreshTunnelBeacon && tf2.lkgDropped, "2nd tunnel fail refreshes beacon & drops LKG");
        eq(MultiTransportFailover.CircuitState.CLOSED, tf2.newState, "tunnel still closed after 2 fails");
        // 3rd tunnel fail opens 30s -> 60s -> 120s -> 300s
        MultiTransportFailover.FailoverPlanner.FailureOutcome tf3 = planner.recordFailure(tunnel, 4_000L);
        eq(MultiTransportFailover.CircuitState.OPEN, tf3.newState, "tunnel opens on 3rd fail");
        eq(34_000L, tf3.openUntilMs, "tunnel 1st open = 30s");
        eq(MultiTransportFailover.CircuitState.HALF_OPEN, planner.circuitState("tunnel", 34_000L), "tunnel half-open after 30s");
        eq(94_000L, planner.recordFailure(tunnel, 34_000L).openUntilMs, "tunnel 2nd open = 60s");
        eq(214_000L, planner.recordFailure(tunnel, 94_000L).openUntilMs, "tunnel 3rd open = 120s");
        eq(514_000L, planner.recordFailure(tunnel, 214_000L).openUntilMs, "tunnel 4th open = 300s");
        eq(814_000L, planner.recordFailure(tunnel, 514_000L).openUntilMs, "tunnel 5th open capped at 300s");

        // markTunnelBeaconRefreshed sets HALF_OPEN with 0ms delay
        planner.markTunnelBeaconRefreshed(515_000L);
        eq(MultiTransportFailover.CircuitState.HALF_OPEN, planner.circuitState("tunnel"), "beacon refresh -> HALF_OPEN");

        // Relay: 2 fails -> 10m -> 30m -> 60m
        planner.recordFailure(relay, 10_000L);
        MultiTransportFailover.FailoverPlanner.FailureOutcome rf2 = planner.recordFailure(relay, 10_000L);
        eq(MultiTransportFailover.CircuitState.OPEN, rf2.newState, "relay opens on 2nd fail");
        eq(610_000L, rf2.openUntilMs, "relay 1st open = 10m");
        eq(2_410_000L, planner.recordFailure(relay, 610_000L).openUntilMs, "relay 2nd open = 30m");
        eq(6_010_000L, planner.recordFailure(relay, 2_410_000L).openUntilMs, "relay 3rd open = 60m");

        // LAN: 2 fails -> 60s, reset on Wi-Fi change
        planner.recordFailure(lan, 10_000L);
        MultiTransportFailover.FailoverPlanner.FailureOutcome lf2 = planner.recordFailure(lan, 10_000L);
        eq(MultiTransportFailover.CircuitState.OPEN, lf2.newState, "lan opens on 2nd fail");
        eq(70_000L, lf2.openUntilMs, "lan open = 60s");
        planner.resetLanCircuit();
        eq(MultiTransportFailover.CircuitState.CLOSED, planner.circuitState("lan"), "lan resets on Wi-Fi change");

        planner.resetForManualRetry();
        eq(MultiTransportFailover.CircuitState.HALF_OPEN, planner.circuitState("relay"), "manual retry -> HALF_OPEN");

        System.out.println("STAGE: D"); System.out.flush();
        // --- D. Ccb1BeaconFetcher real HTTP mock ntfy.sh E2E ---
        String derivedTopic = Ccb1BeaconFetcher.deriveNtfyTopic(e2eeKey, ownerHash);
        eq(expectedTopic, derivedTopic, "topic matches Python byte-for-byte");

        boolean unsafeBaseRejected = false;
        try { new Ccb1BeaconFetcher("http://ntfy.sh", 30_000L, 1_000, 1_000); }
        catch (SecurityException se) { unsafeBaseRejected = true; }
        check(unsafeBaseRejected, "non-loopback http:// ntfy base URL rejected");

        Ccb1BeaconFetcher fetcher = new Ccb1BeaconFetcher(ntfyBaseUrl, 30_000L, 2_000, 2_000);
        Ccb1BeaconFetcher.FetchResult res = fetcher.fetchNow(e2eeKey, ownerHash, nowMs);
        eq(Ccb1BeaconFetcher.Status.UPDATED, res.status, "fetcher discovered fresh beacon");
        eq(5L, res.seq, "picked highest valid seq=5 over seq=2/expired/tampered/unsafe");
        eq("wss://tunnel-v5.example.org/ws", res.tunnelWsUrl, "tunnel URL extracted");
        eq("ws://127.0.0.1:" + wsPort + "/ws", res.lanWsUrl, "lan URL extracted");

        // Rate limit enforced inside 30s
        eq(Ccb1BeaconFetcher.Status.RATE_LIMITED,
                fetcher.fetchNow(e2eeKey, ownerHash, nowMs + 10_000L).status, "rate limited inside 30s");

        // After 30s, same seq=5 returns UNCHANGED (anti-replay)
        Ccb1BeaconFetcher.FetchResult res2 = fetcher.fetchNow(e2eeKey, ownerHash, nowMs + 31_000L);
        eq(Ccb1BeaconFetcher.Status.UNCHANGED, res2.status, "replayed/unchanged seq=5 returns UNCHANGED");

        // R1 [P3 #11]: seedCursor monotonicity + ownerHash validation
        fetcher.seedCursor(3L, nowMs + 999_999L);
        eq(5L, fetcher.lastSeq(), "seedCursor must not downgrade seq from 5 to 3");
        fetcher.seedCursor(5L, nowMs - 999_999L);
        eq(nowMs - 2_000L, fetcher.lastTsMs(), "seedCursor must not downgrade tsMs at equal seq");
        fetcher.seedCursor(-1L, nowMs + 999_999L);
        eq(5L, fetcher.lastSeq(), "seedCursor ignores negative seq");
        fetcher.seedCursor(5L, nowMs - 1_000L);
        eq(nowMs - 1_000L, fetcher.lastTsMs(), "seedCursor advances tsMs at equal seq");
        fetcher.seedCursor(6L, nowMs - 5_000L);
        eq(6L, fetcher.lastSeq(), "seedCursor advances on higher seq");

        // replay seq=3 token explicitly rejected against seeded cursor 6
        Ccb1BeaconFetcher replayFetcher = new Ccb1BeaconFetcher(ntfyBaseUrl, 0L, 2_000, 2_000);
        replayFetcher.seedCursor(5L, nowMs);
        check(beaconReplaySeq3.startsWith("CCB1."), "beaconReplaySeq3 valid format");
        Ccb1BeaconFetcher.FetchResult replayRes = replayFetcher.fetchNow(e2eeKey, ownerHash, nowMs);
        eq(Ccb1BeaconFetcher.Status.NO_BEACON, replayRes.status, "replayed seq=3 & seq=5(older ts) rejected");
        eq(5L, replayFetcher.lastSeq(), "replay did not alter cursor");

        boolean spaceOwnerRejected = false;
        try { Ccb1BeaconFetcher.deriveNtfyTopic(e2eeKey, "bad owner"); }
        catch (SecurityException se) { spaceOwnerRejected = true; }
        check(spaceOwnerRejected, "ownerHash with space rejected");

        StringBuilder longOwner = new StringBuilder();
        for (int i = 0; i < 129; i++) longOwner.append('a');
        boolean longOwnerRejected = false;
        try { Ccb1BeaconFetcher.deriveNtfyTopic(e2eeKey, longOwner.toString()); }
        catch (SecurityException se) { longOwnerRejected = true; }
        check(longOwnerRejected, "ownerHash > 128 chars rejected");

        // R1 [P3 #12]: IPv6 loopback wss:// accepted in ChaosConfigStore (cleartext ws://[::1] stays denied per PDCA-1 policy) and Rfc6455TlsWebSocket handles [::1]
        check(ChaosConfigStore.isValidRelayWsUrl("wss://[::1]:8765/ws"), "ChaosConfigStore accepts wss://[::1]:8765/ws");
        check(!ChaosConfigStore.isValidRelayWsUrl("ws://[::1]:8765/ws"), "ChaosConfigStore preserves PDCA-1 cleartext IPv6 denial");
        check(!ChaosConfigStore.isValidRelayWsUrl("ws://[2001:db8::1]:8765/ws"), "ChaosConfigStore rejects non-loopback IPv6 ws://");
        Rfc6455TlsWebSocket ipv6LoopbackWs = new Rfc6455TlsWebSocket(URI.create("ws://[::1]:1/ws"));
        boolean ipv6ForbiddenCleartext = false;
        try {
            ipv6LoopbackWs.connect(150, 300, 150);
        } catch (IOException ioe) {
            if (ioe.getMessage() != null && ioe.getMessage().contains("forbidden for non-loopback")) {
                ipv6ForbiddenCleartext = true;
            }
        } finally {
            ipv6LoopbackWs.close();
        }
        check(!ipv6ForbiddenCleartext, "Rfc6455TlsWebSocket must allow ws://[::1]:port/ws loopback check");

        // Connect to real local WS server using URL discovered by Ccb1BeaconFetcher!
        Rfc6455TlsWebSocket discoveredWs = new Rfc6455TlsWebSocket(URI.create(res.lanWsUrl));
        discoveredWs.connect(1_500, 3_000, 2_000);
        CountDownLatch discGot = new CountDownLatch(1);
        Thread discReader = new Thread(() -> discoveredWs.readLoop(new Rfc6455TlsWebSocket.Listener() {
            @Override public void onTextMessage(String text) { if ("WS_OK".equals(text)) discGot.countDown(); }
            @Override public void onClosed(String reason) {}
        }));
        discReader.start();
        check(discGot.await(3, TimeUnit.SECONDS), "connected to real WS server using discovered CCB1 URL");
        discoveredWs.close();
        discReader.join(2_000L);

        System.out.println("STAGE: E"); System.out.flush();
        // --- E. ChaosConfigStore & PackageReplacedReceiver tunnel/LAN/CCB1-only configs ---
        check(PackageReplacedReceiver.hasValidRelayConfig("", "", "", beaconSeq5, validSec),
                "CCB1-only config valid");
        check(!PackageReplacedReceiver.hasValidRelayConfig("", "", "", "not-a-beacon", validSec),
                "garbage beacon rejected");

        MemPrefs prefs = new MemPrefs();
        ChaosConfigStore store = new ChaosConfigStore(prefs);
        String ccb1OnlyVault = "{\"relay_secret_hex\":\"" + validSec + "\",\"ccb1_beacon\":\"" + beaconSeq5 + "\"}";
        check(store.importVaultJson(ccb1OnlyVault), "importVaultJson accepts CCB1-only vault");
        eq(beaconSeq5, store.ccb1Beacon(), "ccb1Beacon imported");
        // R1 [P2 #9]: invalid ccb1_beacon must NOT overwrite existing valid beacon
        String badBeaconVault = "{\"relay_ws_url\":\"wss://relay.example.org/ws\",\"relay_secret_hex\":\"" + validSec + "\",\"ccb1_beacon\":\"garbage-not-ccb1\"}";
        check(store.importVaultJson(badBeaconVault), "importVaultJson succeeds due to valid relay_ws_url");
        eq(beaconSeq5, store.ccb1Beacon(), "invalid ccb1_beacon must not overwrite valid stored beacon");
        store.setStickyLkg("tunnel", "wss://tunnel-v5.example.org/ws", 123_456L);
        store.updateCcb1Cursor(5L, nowMs - 2_000L);
        store.setCcb1AutoFetchEnabled(false);

        ChaosConfigStore reloaded = new ChaosConfigStore(prefs);
        eq("tunnel", reloaded.lkgKind(), "lkgKind persisted");
        eq("wss://tunnel-v5.example.org/ws", reloaded.lkgWsUrl(), "lkgWsUrl persisted");
        eq(123_456L, reloaded.lkgSucceededAtMs(), "lkgSucceededAtMs persisted");
        eq(5L, reloaded.ccb1LastSeq(), "ccb1LastSeq persisted");
        eq(nowMs - 2_000L, reloaded.ccb1LastTsMs(), "ccb1LastTsMs persisted");
        eq(false, reloaded.ccb1AutoFetchEnabled(), "ccb1AutoFetchEnabled persisted");

        System.out.println("PASS: ALL #367 BEHAVIORAL TESTS PASSED");
    }
}
""",
                    encoding="utf-8",
                )

                sources = [
                    JAVA_DIR / "SealedConfig.java",
                    JAVA_DIR / "SealedPairingDefaults.java",
                    JAVA_DIR / "ChaosConfigStore.java",
                    JAVA_DIR / "PackageReplacedReceiver.java",
                    JAVA_DIR / "RelayReconnectStateMachine.java",
                    JAVA_DIR / "Rfc6455TlsWebSocket.java",
                    JAVA_DIR / "MultiTransportFailover.java",
                    JAVA_DIR / "Ccb1BeaconFetcher.java",
                    harness,
                ]
                c_proc = subprocess.run(
                    [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:-options", "-d", str(out_dir),
                     *(str(p) for p in stub_paths), *(str(p) for p in sources)],
                    capture_output=True, text=True, check=False, timeout=60,
                )
                self.assertEqual(c_proc.returncode, 0, f"javac failed:\n{c_proc.stderr}\n{c_proc.stdout}")

                try:
                    r_proc = subprocess.run(
                        [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.TestHarness367",
                         e2ee_key.hex(), owner_hash, expected_topic, ntfy.base_url(),
                         str(staller.port), str(ws_server.port), beacon_seq5, str(now_ms), beacon_replay_seq3],
                        capture_output=True, text=True, check=False, timeout=15,
                    )
                except subprocess.TimeoutExpired as exc:
                    self.fail(f"java timed out:\nSTDOUT:\n{exc.stdout}\nSTDERR:\n{exc.stderr}")
                self.assertEqual(r_proc.returncode, 0, f"java failed:\n{r_proc.stderr}\n{r_proc.stdout}")
                self.assertIn("PASS: ALL #367 BEHAVIORAL TESTS PASSED", r_proc.stdout)
        finally:
            ntfy.close()
            staller.close()
            ws_server.close()

    def test_03_ccb1_fetcher_single_flight_and_anti_replay(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        ntfy = _MockNtfyServer()
        staller = _StallingTcpServer()
        try:
            with tempfile.TemporaryDirectory(prefix="cc-367-sf-") as td:
                tmp = Path(td)
                vault = cc.generate_owner_vault(tmp / "vault", owner_identifier="owner@example.com")
                e2ee_key = vault["e2ee_master_key"]
                owner_hash = vault["owner_hash"]
                topic = _derive_ntfy_topic_py(e2ee_key, owner_hash)
                now_ms = int(time.time() * 1000)
                beacon = _encode_ccb1_beacon(
                    {
                        "v": 1,
                        "seq": 10,
                        "ts_ms": now_ms,
                        "ttl_ms": 120_000,
                        "transports": [{"kind": "tunnel", "ws_url": "wss://sf.example.org/ws"}],
                    },
                    e2ee_key,
                    owner_hash,
                )
                ntfy.set_ndjson(topic, [{"event": "message", "message": beacon}], delay_sec=0.35)

                oversized_ntfy = _MockNtfyServer()
                oversized_cl_ntfy = _MockNtfyServer()
                oversized_payload = "x" * (65_536 + 1024)
                oversized_cl_ntfy.set_raw(topic, oversized_payload, omit_content_length=False)
                oversized_ntfy.set_raw(topic, oversized_payload, omit_content_length=True)

                out_dir = tmp / "classes"
                out_dir.mkdir()
                harness = tmp / "SingleFlightHarness.java"
                harness.write_text(
                    r"""package org.automatest.chaoscontrol;
import java.util.concurrent.*;
public final class SingleFlightHarness {
    static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(hex.substring(i*2, i*2+2), 16);
        return out;
    }
    public static void main(String[] args) throws Exception {
        byte[] key = hexToBytes(args[0]);
        String owner = args[1];
        String base = args[2];
        long now = Long.parseLong(args[3]);
        String oversizedClBase = args[4];
        String oversizedStreamBase = args[5];
        String stallBase = args[6];
        Ccb1BeaconFetcher fetcher = new Ccb1BeaconFetcher(base, 0L, 2_000, 2_000);
        ExecutorService ex = Executors.newFixedThreadPool(2);
        Future<Ccb1BeaconFetcher.FetchResult> f1 = ex.submit(() -> fetcher.fetchNow(key, owner, now));
        Thread.sleep(60L);
        Ccb1BeaconFetcher.FetchResult r2 = fetcher.fetchNow(key, owner, now);
        Ccb1BeaconFetcher.FetchResult r1 = f1.get(3, TimeUnit.SECONDS);
        if (r2.status != Ccb1BeaconFetcher.Status.IN_FLIGHT) throw new AssertionError("expected IN_FLIGHT, got " + r2.status);
        if (r1.status != Ccb1BeaconFetcher.Status.UPDATED) throw new AssertionError("expected UPDATED, got " + r1.status);

        // Oversized body (> 64 KB) rejected cleanly via Content-Length AND streaming limit
        Ccb1BeaconFetcher bigClFetcher = new Ccb1BeaconFetcher(oversizedClBase, 0L, 2_000, 2_000);
        Ccb1BeaconFetcher.FetchResult bigClRes = bigClFetcher.fetchNow(key, owner, now);
        if (bigClRes.status != Ccb1BeaconFetcher.Status.FAILED || !"body_too_large".equals(bigClRes.errorKind)) {
            throw new AssertionError("expected FAILED/body_too_large (CL), got " + bigClRes.status + "/" + bigClRes.errorKind);
        }
        Ccb1BeaconFetcher bigStreamFetcher = new Ccb1BeaconFetcher(oversizedStreamBase, 0L, 2_000, 2_000);
        Ccb1BeaconFetcher.FetchResult bigStreamRes = bigStreamFetcher.fetchNow(key, owner, now);
        if (bigStreamRes.status != Ccb1BeaconFetcher.Status.FAILED || !"body_too_large".equals(bigStreamRes.errorKind)) {
            throw new AssertionError("expected FAILED/body_too_large (stream), got " + bigStreamRes.status + "/" + bigStreamRes.errorKind);
        }

        // cancelActiveFetch() unblocks an in-flight stalled HTTP poll promptly
        Ccb1BeaconFetcher stallFetcher = new Ccb1BeaconFetcher(stallBase, 0L, 5_000, 5_000);
        Future<Ccb1BeaconFetcher.FetchResult> stallFut = ex.submit(() -> stallFetcher.fetchNow(key, owner, now));
        Thread.sleep(150L);
        long tCancel = System.nanoTime();
        stallFetcher.cancelActiveFetch();
        Ccb1BeaconFetcher.FetchResult stallRes = stallFut.get(2, TimeUnit.SECONDS);
        long elapsedMs = (System.nanoTime() - tCancel) / 1_000_000L;
        if (stallRes.status != Ccb1BeaconFetcher.Status.FAILED) {
            throw new AssertionError("expected FAILED after cancelActiveFetch, got " + stallRes.status);
        }
        if (elapsedMs >= 500L) {
            throw new AssertionError("cancelActiveFetch took too long: " + elapsedMs + "ms");
        }
        ex.shutdownNow();
        System.out.println("PASS: SINGLE_FLIGHT");
    }
}
""",
                    encoding="utf-8",
                )
                sources = [
                    JAVA_DIR / "SealedConfig.java",
                    JAVA_DIR / "MultiTransportFailover.java",
                    JAVA_DIR / "Ccb1BeaconFetcher.java",
                    harness,
                ]
                try:
                    c_proc = subprocess.run(
                        [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:-options", "-d", str(out_dir),
                         *(str(p) for p in sources)],
                        capture_output=True, text=True, check=False, timeout=60,
                    )
                    self.assertEqual(c_proc.returncode, 0, c_proc.stderr)
                    r_proc = subprocess.run(
                        [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.SingleFlightHarness",
                         e2ee_key.hex(), owner_hash, ntfy.base_url(), str(now_ms),
                         oversized_cl_ntfy.base_url(), oversized_ntfy.base_url(),
                         f"http://127.0.0.1:{staller.port}"],
                        capture_output=True, text=True, check=False, timeout=60,
                    )
                    self.assertEqual(r_proc.returncode, 0, r_proc.stderr + r_proc.stdout)
                    self.assertIn("PASS: SINGLE_FLIGHT", r_proc.stdout)
                finally:
                    oversized_cl_ntfy.close()
                    oversized_ntfy.close()
        finally:
            ntfy.close()
            staller.close()


    def test_04_r2_wake_no_reset_preserves_attempt_and_source_wiring(self) -> None:
        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        # ChaosRelayService must gate attempt=0 behind consumeAttemptReset() on consumeNetworkWake()
        self.assertIn("if (reconnectState.consumeNetworkWake()) {", svc_src)
        self.assertIn("if (reconnectState.consumeAttemptReset()) {", svc_src)
        self.assertIn("pendingUnauthedSocket()", svc_src)

        fetcher_src = (JAVA_DIR / "Ccb1BeaconFetcher.java").read_text(encoding="utf-8")
        self.assertIn("chaoscontrol-beacon-cancel", fetcher_src)

        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("javac/java not available")
        with tempfile.TemporaryDirectory(prefix="cc-367-r2-") as td:
            tmp = Path(td)
            out_dir = tmp / "classes"
            out_dir.mkdir()
            harness = tmp / "WakeNoResetHarness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;

public final class WakeNoResetHarness {
    public static void main(String[] args) {
        RelayReconnectStateMachine sm = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision sd = sm.onActionStart(true, 1);
        Thread t = new Thread("loop");
        if (!sm.onLoopThreadCreated(t, sd.loopGen)) throw new AssertionError("loop reg failed");
        long t0 = 1_000_000L;
        RelayReconnectStateMachine.NetworkFingerprint wifi =
                new RelayReconnectStateMachine.NetworkFingerprint(10L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI, true, true);
        RelayReconnectStateMachine.NetworkFingerprint cell =
                new RelayReconnectStateMachine.NetworkFingerprint(20L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_CELLULAR, true, true);
        RelayReconnectStateMachine.NetworkFingerprint wifi2 =
                new RelayReconnectStateMachine.NetworkFingerprint(30L, RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI, true, true);
        sm.onNetworkFingerprintChanged(wifi, t0);
        sm.consumeNetworkWake();
        sm.consumeAttemptReset();

        // First handoff after 30s window + debounce -> WAKE_RESET
        sm.onNetworkFingerprintChanged(cell, t0 + 31_000L);
        RelayReconnectStateMachine.NetworkChangeDecision d1 = sm.flushPendingNetworkChange(t0 + 32_600L);
        if (d1.action != RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_RESET) {
            throw new AssertionError("expected WAKE_RESET, got " + d1.action);
        }
        int attempt = 5;
        if (sm.consumeNetworkWake()) {
            if (sm.consumeAttemptReset()) {
                attempt = 0;
            }
        }
        if (attempt != 0) throw new AssertionError("expected reset to 0");

        // Second handoff within 30s throttle -> WAKE_NO_RESET must preserve attempt!
        attempt = 6;
        sm.onNetworkFingerprintChanged(wifi2, t0 + 35_000L);
        RelayReconnectStateMachine.NetworkChangeDecision d2 = sm.flushPendingNetworkChange(t0 + 36_600L);
        if (d2.action != RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_NO_RESET) {
            throw new AssertionError("expected WAKE_NO_RESET, got " + d2.action);
        }
        if (sm.consumeNetworkWake()) {
            if (sm.consumeAttemptReset()) {
                attempt = 0;
            }
        }
        if (attempt != 6) {
            throw new AssertionError("WAKE_NO_RESET must preserve attempt=6, got " + attempt);
        }

        // Pending unauthed socket check
        Object s = new Object();
        sm.onSocketCreated(t, s);
        if (sm.pendingUnauthedSocket() != s) throw new AssertionError("expected pending unauthed socket");
        sm.onAuthed(s, sd.explicitReconnectGen, 500L);
        if (sm.pendingUnauthedSocket() != null) throw new AssertionError("authed socket must not be pending");
        System.out.println("PASS: WAKE_NO_RESET_R2");
    }
}
""",
                encoding="utf-8",
            )
            sources = [JAVA_DIR / "RelayReconnectStateMachine.java", harness]
            c_proc = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:-options", "-d", str(out_dir),
                 *(str(p) for p in sources)],
                capture_output=True, text=True, check=False, timeout=60,
            )
            self.assertEqual(c_proc.returncode, 0, c_proc.stderr)
            r_proc = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.WakeNoResetHarness"],
                capture_output=True, text=True, check=False, timeout=60,
            )
            self.assertEqual(r_proc.returncode, 0, r_proc.stderr + r_proc.stdout)
            self.assertIn("PASS: WAKE_NO_RESET_R2", r_proc.stdout)


if __name__ == "__main__":
    unittest.main()
