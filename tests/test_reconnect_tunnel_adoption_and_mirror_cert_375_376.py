#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit + real-socket/E2E behavioral tests for #375 (reconnect + zero-drop tunnel adoption)
and #376 (auto-provisioned PeerStreamCapabilityCert + per-viewer E2EE + Mirror empty-state UX).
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
from pathlib import Path
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
if str(_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(_ROOT / "relay-server"))
if str(_ROOT / "desktop-agent") not in sys.path:
    sys.path.insert(0, str(_ROOT / "desktop-agent"))

import chaos_control_relay as relay_mod  # noqa: E402
import chaos_desktop_daemon as cdd  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

_TUNNEL_SPEC = importlib.util.spec_from_file_location(
    "chaos_control_tunnel_375_test", _ROOT / "scripts" / "chaos_control_tunnel.py"
)
assert _TUNNEL_SPEC is not None and _TUNNEL_SPEC.loader is not None
tunnel_mod = importlib.util.module_from_spec(_TUNNEL_SPEC)
sys.modules[_TUNNEL_SPEC.name] = tunnel_mod
_TUNNEL_SPEC.loader.exec_module(tunnel_mod)

JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_ws_frame(opcode: int, payload: bytes, *, masked: bool = False) -> bytes:
    out = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n <= 125:
        out.append(mask_bit | n)
    elif n <= 65535:
        out.append(mask_bit | 126)
        out.extend(struct.pack("!H", n))
    else:
        out.append(mask_bit | 127)
        out.extend(struct.pack("!Q", n))
    if masked:
        mask = os.urandom(4)
        out.extend(mask)
        out.extend(bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))
    else:
        out.extend(payload)
    return bytes(out)


async def _ws_read_frame(reader: asyncio.StreamReader, timeout: float = 5.0) -> tuple[int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    ln = hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=timeout))[0]
    mask = await asyncio.wait_for(reader.readexactly(4), timeout=timeout) if masked else b""
    data = await asyncio.wait_for(reader.readexactly(ln), timeout=timeout)
    if masked:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    return opcode, data


async def _connect_ws_client(
    port: int,
    secret: str,
    *,
    slot: str,
    nickname: str,
    subslot_device_id: str = "",
    device: str = "",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    path = f"/ws?role={slot}&slot={slot}&nickname={nickname}"
    if subslot_device_id:
        path += f"&subslot_device_id={subslot_device_id}"
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    assert b" 101 " in head.splitlines()[0], head

    op, raw = await _ws_read_frame(reader)
    assert op == 0x1
    chal = json.loads(raw.decode("utf-8"))
    assert chal.get("type") == "challenge", chal
    sig = hmac.new(secret.encode("utf-8"), str(chal["nonce"]).encode("utf-8"), hashlib.sha256).hexdigest()
    auth_msg: dict[str, Any] = {
        "type": "auth",
        "hmac": sig,
        "slot": slot,
        "platform": "android" if slot == "mobile" else "linux",
        "nickname": nickname,
        "protocol": 3,
        "sealed": True,
    }
    if subslot_device_id:
        auth_msg["subslot_device_id"] = subslot_device_id
    if device:
        auth_msg["device"] = device
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()

    op2, raw2 = await _ws_read_frame(reader)
    assert op2 == 0x1
    authed = json.loads(raw2.decode("utf-8"))
    assert authed.get("type") == "authed", authed
    return reader, writer, authed


def _build_signed_cert_request(
    *,
    viewer_priv_pem: str,
    viewer_spki_der: bytes,
    e2ee_key: bytes,
    viewer_nick: str,
    nonce: str | None = None,
    ts_ms: int | None = None,
    request_id: str = "req-1",
    host_device_id: str = "",
) -> dict[str, Any]:
    eff_nonce = nonce or secrets.token_hex(16)
    eff_ts = int(time.time() * 1000) if ts_ms is None else ts_ms
    spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
    spki_sha = hashlib.sha256(viewer_spki_der).hexdigest()
    pop_transcript = f"CHAOS_STREAM_CERT_POP|v1|{spki_b64}|{eff_nonce}|{eff_ts}".encode("utf-8")
    pop_sig = cc.ecdsa_p256_sign(viewer_priv_pem, pop_transcript)
    mac_msg = f"CHAOS_STREAM_CERT_REQ|v1|{viewer_nick}|{spki_sha}|{eff_nonce}|{eff_ts}".encode("utf-8")
    auth_mac_hex = hmac.new(e2ee_key, mac_msg, hashlib.sha256).hexdigest()
    req: dict[str, Any] = {
        "type": "stream.cert_request",
        "request_id": request_id,
        "viewer_nickname": viewer_nick,
        "viewer_device_spki_b64": spki_b64,
        "nonce": eff_nonce,
        "ts_ms": eff_ts,
        "pop_sig_b64": base64.b64encode(pop_sig).decode("ascii"),
        "auth_mac_hex": auth_mac_hex,
    }
    if host_device_id:
        req["host_device_id"] = host_device_id
    return req


class _ControlFrameLoopbackWsServer:
    """Real loopback RFC 6455 server supporting scripted TEXT/BINARY/PING/PONG or silent half-open mode."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = int(self.sock.getsockname()[1])
        self.stop_event = threading.Event()
        self.upgraded_event = threading.Event()
        self.clients: list[socket.socket] = []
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
            self.clients.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with contextlib.closing(conn), contextlib.suppress(OSError):
            conn.settimeout(3.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            key = ""
            for line in req.decode("ascii", errors="ignore").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(resp)
            self.upgraded_event.set()
            if self.mode == "silent":
                self.stop_event.wait(timeout=5.0)
            elif self.mode == "ready_then_silent":
                conn.sendall(_make_ws_frame(0x1, b"READY"))
                self.stop_event.wait(timeout=5.0)
            elif self.mode == "frames":
                conn.sendall(
                    _make_ws_frame(0xA, b"hb")
                    + _make_ws_frame(0x9, b"srv-ping")
                    + _make_ws_frame(0x2, b"\x01\x02\x03")
                    + _make_ws_frame(0x1, b"FRAME_OK")
                    + _make_ws_frame(0x8, b"")
                )

    def close(self) -> None:
        self.stop_event.set()
        for c in self.clients:
            with contextlib.suppress(OSError):
                c.close()
        with contextlib.suppress(OSError):
            self.sock.close()


class _ObservingDesktopWsClient(cdd.DesktopRelayWsClient):
    """Subclass signalling an asyncio.Event immediately when connected becomes True."""

    def __init__(self, *args: Any, ready_event: asyncio.Event, **kwargs: Any) -> None:
        self._ready_event = ready_event
        self._conn_val = False
        super().__init__(*args, **kwargs)

    @property
    def connected(self) -> bool:
        return self._conn_val

    @connected.setter
    def connected(self, value: bool) -> None:
        self._conn_val = bool(value)
        if value:
            self._ready_event.set()


class TestReconnectAndMirror375And376(unittest.TestCase):
    def test_01_jdk17_websocket_watchdog_so_timeout_and_dead_tunnel_failover(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        silent_srv = _ControlFrameLoopbackWsServer("silent")
        ready_silent_srv = _ControlFrameLoopbackWsServer("ready_then_silent")
        frame_srv = _ControlFrameLoopbackWsServer("frames")
        try:
            with tempfile.TemporaryDirectory(prefix="cc-375-jdk-") as td:
                tmp = Path(td)
                out_dir = tmp / "classes"
                out_dir.mkdir()

                harness = tmp / "TestHarness375.java"
                harness.write_text(
                    r"""package org.automatest.chaoscontrol;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class TestHarness375 {
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        int silentPort = Integer.parseInt(args[0]);
        int readySilentPort = Integer.parseInt(args[1]);
        int framePort = Integer.parseInt(args[2]);

        check(Rfc6455TlsWebSocket.SO_TIMEOUT_MS == 65_000, "SO_TIMEOUT_MS must be 65000");
        check(Rfc6455TlsWebSocket.STALE_IDLE_THRESHOLD_MS == 55_000L, "STALE_IDLE_THRESHOLD_MS must be 55000");

        // 1. Inbound PONG/PING/BINARY/TEXT frames update lastInboundMonoNs and reset staleness
        Rfc6455TlsWebSocket wsFrames = new Rfc6455TlsWebSocket(URI.create("ws://127.0.0.1:" + framePort + "/ws"));
        wsFrames.connect(2_000);
        long afterConnectNs = wsFrames.lastInboundMonoNs();
        check(afterConnectNs != 0L, "lastInboundMonoNs initialized on connect");
        check(!wsFrames.isStale(55_000L, afterConnectNs + TimeUnit.MILLISECONDS.toNanos(54_999L)),
                "not stale at 54999ms");
        check(wsFrames.isStale(55_000L, afterConnectNs + TimeUnit.MILLISECONDS.toNanos(55_001L)),
                "stale at 55001ms");

        AtomicBoolean gotText = new AtomicBoolean(false);
        AtomicReference<String> closedReason = new AtomicReference<>("");
        CountDownLatch closedLatch = new CountDownLatch(1);
        wsFrames.readLoop(new Rfc6455TlsWebSocket.Listener() {
            @Override public void onTextMessage(String text) {
                if ("FRAME_OK".equals(text)) gotText.set(true);
            }
            @Override public void onClosed(String reason) {
                closedReason.set(reason);
                closedLatch.countDown();
            }
        });
        check(gotText.get(), "received TEXT after PONG/PING/BINARY");
        check(closedLatch.await(2, TimeUnit.SECONDS), "clean close callback fired");
        check("clean".equals(closedReason.get()), "clean close reason expected, got " + closedReason.get());
        check(wsFrames.lastInboundMonoNs() >= afterConnectNs,
                "inbound frames maintained/advanced lastInboundMonoNs");

        // 2. closeQuietly() immediately breaks a blocked readLoop() on silent half-open socket
        Rfc6455TlsWebSocket wsStale = new Rfc6455TlsWebSocket(
                URI.create("ws://127.0.0.1:" + readySilentPort + "/ws"));
        wsStale.connect(2_000);
        CountDownLatch readyLatch = new CountDownLatch(1);
        CountDownLatch loopExited = new CountDownLatch(1);
        Thread reader = new Thread(() -> {
            wsStale.readLoop(new Rfc6455TlsWebSocket.Listener() {
                @Override public void onTextMessage(String text) {
                    if ("READY".equals(text)) readyLatch.countDown();
                }
                @Override public void onClosed(String reason) {}
            });
            loopExited.countDown();
        });
        reader.setDaemon(true);
        reader.start();
        check(readyLatch.await(2, TimeUnit.SECONDS), "readLoop entered and processed READY frame");
        long t0 = System.nanoTime();
        wsStale.closeQuietly();
        check(loopExited.await(2, TimeUnit.SECONDS), "closeQuietly must break blocked readLoop promptly");
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        check(elapsedMs < 1_500L, "closeQuietly took too long: " + elapsedMs + "ms");

        // 3. SO_TIMEOUT breaks silent half-open socket with SocketTimeoutException (not infinite hang)
        Rfc6455TlsWebSocket wsTimeout = new Rfc6455TlsWebSocket(URI.create("ws://127.0.0.1:" + silentPort + "/ws"));
        wsTimeout.setReadSoTimeoutMs(250);
        wsTimeout.connect(2_000);
        AtomicReference<String> timeoutReason = new AtomicReference<>("");
        CountDownLatch timeoutDone = new CountDownLatch(1);
        Thread timeoutReader = new Thread(() -> {
            wsTimeout.readLoop(new Rfc6455TlsWebSocket.Listener() {
                @Override public void onTextMessage(String text) {}
                @Override public void onClosed(String reason) {
                    timeoutReason.set(reason);
                    timeoutDone.countDown();
                }
            });
        });
        timeoutReader.setDaemon(true);
        timeoutReader.start();
        check(timeoutDone.await(3, TimeUnit.SECONDS), "SO_TIMEOUT must break silent readLoop");
        check(timeoutReason.get().contains("SocketTimeoutException"),
                "expected SocketTimeoutException close reason, got: " + timeoutReason.get());

        // 4. MultiTransportFailover: dead-tunnel signatures refresh on attempt 1; clean close refreshes tunnel on attempt 1
        MultiTransportFailover.Candidate tunnel =
                new MultiTransportFailover.Candidate("tunnel", "wss://t.example.org/ws", "", "", 0);
        MultiTransportFailover.Candidate relay =
                new MultiTransportFailover.Candidate("relay", "wss://r.example.org/ws", "", "", 1);
        Throwable[] deadSigs = new Throwable[] {
                new IOException("WebSocket upgrade rejected: HTTP/1.1 530 Origin DNS Error"),
                new IOException("WebSocket upgrade rejected: HTTP/1.1 404 Not Found"),
                new UnknownHostException("dead.example.org"),
                new ConnectException("Connection refused"),
                new SocketTimeoutException("Read timed out"),
        };
        for (Throwable sig : deadSigs) {
            MultiTransportFailover.FailoverPlanner p = new MultiTransportFailover.FailoverPlanner();
            MultiTransportFailover.FailoverPlanner.FailureOutcome out = p.recordFailure(tunnel, 1_000L, sig);
            check(out.shouldRefreshTunnelBeacon, "dead tunnel sig must trigger beacon refresh on attempt 1: " + sig);
        }

        // Non-dead generic error still uses threshold 2
        MultiTransportFailover.FailoverPlanner genericPlanner = new MultiTransportFailover.FailoverPlanner();
        check(!genericPlanner.recordFailure(tunnel, 1_000L, new IOException("TLS transient")).shouldRefreshTunnelBeacon,
                "generic tunnel failure attempt 1 should not immediately refresh");
        check(genericPlanner.recordFailure(tunnel, 2_000L, new IOException("TLS transient")).shouldRefreshTunnelBeacon,
                "generic tunnel failure attempt 2 should refresh");

        // Clean close on tunnel triggers immediate refresh on attempt 1, while clean close on relay does not;
        // 2x authenticated clean closes on relay MUST NOT trip the 10-minute circuit breaker!
        MultiTransportFailover.FailoverPlanner cleanPlanner = new MultiTransportFailover.FailoverPlanner();
        check(cleanPlanner.recordCleanClose(tunnel, 1_000L, true).shouldRefreshTunnelBeacon,
                "authed clean close on KIND_TUNNEL must trigger beacon refresh on attempt 1");
        check(cleanPlanner.circuitState("tunnel") == MultiTransportFailover.CircuitState.CLOSED,
                "authed clean close must not open tunnel breaker");
        MultiTransportFailover.FailoverPlanner.FailureOutcome rc1 = cleanPlanner.recordCleanClose(relay, 1_000L, true);
        MultiTransportFailover.FailoverPlanner.FailureOutcome rc2 = cleanPlanner.recordCleanClose(relay, 2_000L, true);
        check(!rc1.shouldRefreshTunnelBeacon && !rc2.shouldRefreshTunnelBeacon,
                "clean close on KIND_RELAY must not trigger tunnel beacon refresh");
        check(rc2.newState == MultiTransportFailover.CircuitState.CLOSED && rc2.openUntilMs == 0L,
                "2x authed clean closes on KIND_RELAY must NOT trip 10-minute lockout");
        // Unauthenticated rapid clean closes on relay still trip protection after 2 failures
        MultiTransportFailover.FailoverPlanner unauthPlanner = new MultiTransportFailover.FailoverPlanner();
        unauthPlanner.recordCleanClose(relay, 1_000L, false);
        MultiTransportFailover.FailoverPlanner.FailureOutcome ur2 = unauthPlanner.recordCleanClose(relay, 2_000L, false);
        check(ur2.newState == MultiTransportFailover.CircuitState.OPEN,
                "2x unauthenticated clean closes on KIND_RELAY should still open circuit breaker");

        System.out.println("HARNESS_375_OK");
    }
}
""",
                    encoding="utf-8",
                )

                sources = [
                    str(JAVA_DIR / "SealedConfig.java"),
                    str(JAVA_DIR / "Rfc6455TlsWebSocket.java"),
                    str(JAVA_DIR / "MultiTransportFailover.java"),
                    str(harness),
                ]
                comp = subprocess.run(
                    [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(out_dir), *sources],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")
                run = subprocess.run(
                    [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.TestHarness375",
                     str(silent_srv.port), str(ready_silent_srv.port), str(frame_srv.port)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}\n{run.stdout}")
                self.assertIn("HARNESS_375_OK", run.stdout)
        finally:
            silent_srv.close()
            ready_silent_srv.close()
            frame_srv.close()

    def test_02_tunnel_zero_drop_pid_adoption_and_sigterm_preservation(self) -> None:
        host_adopted = "adopted-keep" + ".trycloudflare" + ".com"
        host_fresh = "fresh-spawn" + ".trycloudflare" + ".com"

        with tempfile.TemporaryDirectory(prefix="cc-375-tunnel-") as td:
            secrets_dir = Path(td)
            cc.generate_owner_vault(secrets_dir)

            # 1. Valid live PID + matching cmdline + healthy -> adopt zero-drop without spawning!
            tunnel_mod._save_tunnel_state(
                secrets_dir,
                pid=424242,
                url=f"https://{host_adopted}",
                port=10000,
                mode="quick",
            )
            state_path = secrets_dir / tunnel_mod._TUNNEL_STATE_FILE
            self.assertEqual(stat.S_IMODE(os.lstat(state_path).st_mode), 0o600)

            spawn_calls: list[Any] = []
            published: list[str] = []
            stop_ev = threading.Event()

            def _fake_publish(token: str, **_kwargs: Any) -> dict[str, Any]:
                published.append(token)
                stop_ev.set()
                return {"ok": True, "http_status": 200}

            rc = tunnel_mod.run_tunnel_supervisor(
                secrets_dir=secrets_dir,
                local_port=10000,
                mode="quick",
                refresh_interval_s=3600.0,
                stop_event=stop_ev,
                publish_fn=_fake_publish,
                popen_factory=lambda *a, **k: spawn_calls.append(a),
                pid_alive_fn=lambda pid: pid == 424242,
                proc_cmdline_fn=lambda pid: [
                    "/usr/local/bin/cloudflared",
                    "tunnel",
                    "--no-autoupdate",
                    "--url",
                    "http://127.0.0.1:10000",
                ],
                health_check_fn=lambda url, port: url == f"https://{host_adopted}" and port == 10000,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(spawn_calls, [], "must adopt running cloudflared without spawning a new one")
            self.assertEqual(len(published), 1)

            # 2. Rejects mismatched cmdline (wrong port or wrong binary) or dead PID or insecure state perms -> respawns
            for case_name, alive_fn, cmdline_fn, health_fn, bad_mode, expect_preserve in (
                ("dead_pid", lambda p: False, lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:10000"], lambda u, pt: u == f"https://{host_fresh}", 0o600, True),
                ("wrong_binary", lambda p: True, lambda p: ["python3", "app.py"], lambda u, pt: u == f"https://{host_fresh}", 0o600, True),
                ("wrong_port_cmdline", lambda p: True, lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:9999"], lambda u, pt: u == f"https://{host_fresh}", 0o600, True),
                ("unhealthy_adopted_healthy_fresh", lambda p: True, lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:10000"], lambda u, pt: u == f"https://{host_fresh}", 0o600, True),
                ("unhealthy_fresh_terminated_on_sigterm", lambda p: True, lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:10000"], lambda u, pt: False, 0o600, False),
                ("world_readable_state", lambda p: True, lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:10000"], lambda u, pt: u == f"https://{host_fresh}", 0o644, True),
            ):
                with self.subTest(case=case_name):
                    tunnel_mod._save_tunnel_state(
                        secrets_dir,
                        pid=424242,
                        url=f"https://{host_adopted}",
                        port=10000,
                        mode="quick",
                    )
                    os.chmod(state_path, bad_mode)

                    class _LiveFakeProc:
                        def __init__(self) -> None:
                            self.pid = 515151
                            self.terminated = False
                            self._lines = iter([f"INF |  https://{host_fresh}  |\n"])
                            self.stderr = self

                        def __iter__(self):
                            return self

                        def __next__(self) -> str:
                            return next(self._lines)

                        def poll(self) -> int | None:
                            return 0 if self.terminated else None

                        def terminate(self) -> None:
                            self.terminated = True

                        def wait(self, timeout: float | None = None) -> int:
                            return 0

                        def kill(self) -> None:
                            self.terminated = True

                    fake_proc = _LiveFakeProc()
                    stop_ev2 = threading.Event()
                    spawned_flag = False

                    def _spawner(*a: Any, **k: Any) -> _LiveFakeProc:
                        nonlocal spawned_flag
                        spawned_flag = True
                        return fake_proc

                    def _pub2(token: str, **_kw: Any) -> dict[str, Any]:
                        stop_ev2.set()
                        return {"ok": True, "http_status": 200}

                    rc2 = tunnel_mod.run_tunnel_supervisor(
                        secrets_dir=secrets_dir,
                        local_port=10000,
                        mode="quick",
                        refresh_interval_s=3600.0,
                        stop_event=stop_ev2,
                        publish_fn=_pub2,
                        popen_factory=_spawner,
                        pid_alive_fn=alive_fn,
                        proc_cmdline_fn=cmdline_fn,
                        health_check_fn=health_fn,
                    )
                    self.assertEqual(rc2, 0)
                    self.assertTrue(spawned_flag, f"expected fresh spawn for {case_name}")
                    if expect_preserve:
                        # SIGTERM (stop_event) with healthy URL must leave cloudflared alive!
                        self.assertFalse(fake_proc.terminated, "SIGTERM must NOT terminate healthy cloudflared")
                    else:
                        # SIGTERM with unhealthy tunnel MUST terminate it rather than leaking an orphan!
                        self.assertTrue(fake_proc.terminated, "SIGTERM MUST terminate unhealthy cloudflared")
                    saved = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertEqual(saved["pid"], 515151)
                    self.assertEqual(saved["url"], f"https://{host_fresh}")
                    self.assertEqual(saved["port"], 10000)
                    self.assertEqual(stat.S_IMODE(os.lstat(state_path).st_mode), 0o600)

    def test_03_e2e_relay_and_desktop_cert_provisioning_and_per_viewer_e2ee(self) -> None:
        port = _free_port()
        secret = secrets.token_hex(24)

        async def _exercise() -> None:
            with tempfile.TemporaryDirectory(prefix="cc-376-e2e-") as td:
                root = Path(td)
                secrets_dir = root / "secrets"
                bus_root = root / "bus"
                ws_root = root / "ws"
                secrets_dir.mkdir(mode=0o700)
                ws_root.mkdir(mode=0o700)

                vault = cc.generate_owner_vault(secrets_dir)
                primary_key = bytes(vault["e2ee_master_key"])
                owner_spki_b64 = str(vault["owner_pub_spki_b64"])

                reg = DeviceRegistry(vault)
                _, desk_pub = cc.generate_p256_keypair()
                reg.enroll_device(
                    nickname="desk-host",
                    slot="desktop",
                    platform="linux",
                    device_spki_b64=base64.b64encode(desk_pub).decode("ascii"),
                )
                p1_priv, p1_pub = cc.generate_p256_keypair()
                p1_spki_b64 = base64.b64encode(p1_pub).decode("ascii")
                reg.enroll_device(
                    nickname="phone-primary",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=p1_spki_b64,
                )

                p2_priv, p2_pub = cc.generate_p256_keypair()
                p2_spki_b64 = base64.b64encode(p2_pub).decode("ascii")
                p2_spki_sha = hashlib.sha256(p2_pub).hexdigest()
                p2_key = os.urandom(32)
                reg.register_named_device(
                    nickname="phone-sec",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=p2_spki_b64,
                    subslot_device_id="sub-phone-sec",
                )
                sec_vault_path = secrets_dir / "mobile_pairing_vault_phone-sec.json"
                sec_vault_path.write_text(
                    json.dumps(
                        {
                            "owner_hash": vault["owner_hash"],
                            "device_spki_sha256": p2_spki_sha,
                            "e2ee_master_key_hex": p2_key.hex(),
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(sec_vault_path, 0o600)

                old_req_e2ee = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
                old_owner_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64

                state = relay_mod.RelayState(secret, load_persisted_state=False, minimal_healthz=True)
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    port,
                )
                daemon = cdd.StandaloneDesktopDaemon(
                    nickname="desk-host",
                    secrets_dir=secrets_dir,
                    bus_root=bus_root,
                    workspace_roots=[ws_root],
                    relay_url=f"http://127.0.0.1:{port}",
                    relay_secret=secret,
                    mock_backend=True,
                    allow_pure_python_test_crypto=True,
                )

                class _SyntheticPngCapturer:
                    def __init__(self) -> None:
                        self._seq = 0

                    def capture_frame(self, *, display_id: str = "display-0", force: bool = False) -> dict[str, Any]:
                        self._seq += 1
                        png_bytes = b"\x89PNG\r\n\x1a\n" + f"frame-{self._seq}-{display_id}".encode("ascii")
                        return {
                            "ok": True,
                            "display_id": display_id,
                            "mime_type": "image/png",
                            "frame_b64": base64.b64encode(png_bytes).decode("ascii"),
                            "width": 640,
                            "height": 360,
                            "hud_excluded": True,
                            "idle_unchanged": False,
                            "ts_ms": int(time.time() * 1000),
                        }

                daemon._stream_capturer = _SyntheticPngCapturer()
                ready_ev = asyncio.Event()
                ws_client = _ObservingDesktopWsClient(
                    daemon,
                    relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                    relay_secret=secret,
                    backoff_schedule_s=(0.05, 0.05),
                    ready_event=ready_ev,
                )
                stop_ev = asyncio.Event()
                daemon_task = asyncio.create_task(ws_client.run_forever(stop_ev))
                r1 = w1 = r2 = w2 = None
                try:
                    await asyncio.wait_for(ready_ev.wait(), timeout=5.0)
                    self.assertTrue(ws_client.connected, "desktop daemon did not connect to relay")

                    r1, w1, auth1 = await _connect_ws_client(port, secret, slot="mobile", nickname="phone-primary")
                    r2, w2, auth2 = await _connect_ws_client(
                        port, secret, slot="mobile", nickname="phone-sec", subslot_device_id="sub-phone-sec"
                    )
                    dev1_id = str(auth1["device_id"])
                    dev2_id = str(auth2["device_id"])
                    desk_id = str(getattr(ws_client, "_relay_device_id", "") or "slot:desktop:desk-host")

                    # 1. Primary mobile provisions cert over Blind Relay WS
                    req1 = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        request_id="req-p1",
                        host_device_id=desk_id,
                    )
                    w1.write(_make_ws_frame(0x1, json.dumps(req1).encode("utf-8"), masked=True))
                    await w1.drain()
                    _, raw_resp1 = await _ws_read_frame(r1, timeout=5.0)
                    resp1 = json.loads(raw_resp1.decode("utf-8"))
                    self.assertEqual(resp1["type"], "stream.cert_response")
                    self.assertTrue(resp1["ok"], resp1)
                    self.assertEqual(resp1["request_id"], "req-p1")
                    cert1 = resp1["peer_stream_cert"]
                    self.assertEqual(cert1["host_scope"], "*")
                    self.assertEqual(cert1["viewer_device_spki_sha256"], hashlib.sha256(p1_pub).hexdigest())

                    # 2. Replay of exact same req1 MUST be rejected
                    w1.write(_make_ws_frame(0x1, json.dumps(req1).encode("utf-8"), masked=True))
                    await w1.drain()
                    _, raw_replay = await _ws_read_frame(r1, timeout=5.0)
                    replay_resp = json.loads(raw_replay.decode("utf-8"))
                    self.assertFalse(replay_resp["ok"])
                    self.assertIn("REPLAY", replay_resp["error_code"])

                    # 3. Secondary named mobile fails closed if using primary key instead of isolated vault key
                    bad_req2 = _build_signed_cert_request(
                        viewer_priv_pem=p2_priv,
                        viewer_spki_der=p2_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-sec",
                        request_id="req-p2-badmac",
                        host_device_id=desk_id,
                    )
                    w2.write(_make_ws_frame(0x1, json.dumps(bad_req2).encode("utf-8"), masked=True))
                    await w2.drain()
                    _, raw_bad2 = await _ws_read_frame(r2, timeout=5.0)
                    bad2 = json.loads(raw_bad2.decode("utf-8"))
                    self.assertFalse(bad2["ok"])
                    self.assertEqual(bad2["error_code"], "STREAM_CERT_AUTH_MAC_INVALID")

                    # 4. Secondary named mobile succeeds with its isolated vault key
                    req2 = _build_signed_cert_request(
                        viewer_priv_pem=p2_priv,
                        viewer_spki_der=p2_pub,
                        e2ee_key=p2_key,
                        viewer_nick="phone-sec",
                        request_id="req-p2-ok",
                        host_device_id=desk_id,
                    )
                    w2.write(_make_ws_frame(0x1, json.dumps(req2).encode("utf-8"), masked=True))
                    await w2.drain()
                    _, raw_resp2 = await _ws_read_frame(r2, timeout=5.0)
                    resp2 = json.loads(raw_resp2.decode("utf-8"))
                    self.assertTrue(resp2["ok"], resp2)
                    cert2 = resp2["peer_stream_cert"]
                    self.assertEqual(cert2["viewer_device_spki_sha256"], p2_spki_sha)

                    # 5. Stale ts_ms (> 120s) rejected
                    stale_req = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        ts_ms=int(time.time() * 1000) - 180_000,
                        request_id="req-stale",
                    )
                    stale_res = ws_client._handle_stream_cert_request_sync(stale_req)
                    self.assertFalse(stale_res["ok"])
                    self.assertEqual(stale_res["error_code"], "STREAM_CERT_REQ_STALE")

                    # 6. Bad ECDSA PoP signature rejected
                    bad_pop = dict(req1)
                    bad_pop["nonce"] = secrets.token_hex(16)
                    bad_pop["pop_sig_b64"] = base64.b64encode(b"not-a-valid-der-sig").decode("ascii")
                    pop_res = ws_client._handle_stream_cert_request_sync(bad_pop)
                    self.assertFalse(pop_res["ok"])
                    self.assertEqual(pop_res["error_code"], "STREAM_CERT_POP_INVALID")

                    # 7. Unsafe owner_signing_key.pem perms (0644) fail closed
                    key_path = secrets_dir / "owner_signing_key.pem"
                    os.chmod(key_path, 0o644)
                    try:
                        perm_res = ws_client._handle_stream_cert_request_sync(
                            _build_signed_cert_request(
                                viewer_priv_pem=p1_priv,
                                viewer_spki_der=p1_pub,
                                e2ee_key=primary_key,
                                viewer_nick="phone-primary",
                            )
                        )
                        self.assertFalse(perm_res["ok"])
                        self.assertEqual(perm_res["error_code"], "OWNER_SIGNING_KEY_UNAVAILABLE")
                    finally:
                        os.chmod(key_path, 0o600)

                    # 8. Start live mirror for BOTH phone-primary (control=True) and phone-sec (control=False)
                    #    and verify each receives AES-256-GCM frames encrypted with ITS OWN E2EE key!
                    p1_spki_pem = cdd._spki_b64_to_pem(p1_spki_b64)
                    p2_spki_pem = cdd._spki_b64_to_pem(p2_spki_b64)
                    pop1 = cc.sign_stream_pop(
                        viewer_priv_pem=p1_priv,
                        viewer_device_spki_pem=p1_spki_pem,
                        cmd="stream.start",
                        target_host=desk_id,
                        generation_epoch=1,
                    )
                    start1 = {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "src_device_id": dev1_id,
                        "viewer_device_id": dev1_id,
                        "dst_device_id": desk_id,
                        "host_device_id": desk_id,
                        "requested_fps": 30,
                        "request_control": True,
                        "viewer_visible": True,
                        "display_id": "display-0",
                        "generation_epoch": 1,
                        "peer_stream_cert": cert1,
                        "stream_pop": pop1,
                    }
                    w1.write(_make_ws_frame(0x1, json.dumps(start1).encode("utf-8"), masked=True))
                    await w1.drain()

                    pop2 = cc.sign_stream_pop(
                        viewer_priv_pem=p2_priv,
                        viewer_device_spki_pem=p2_spki_pem,
                        cmd="stream.start",
                        target_host=desk_id,
                        generation_epoch=1,
                    )
                    start2 = {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "src_device_id": dev2_id,
                        "viewer_device_id": dev2_id,
                        "dst_device_id": desk_id,
                        "host_device_id": desk_id,
                        "requested_fps": 30,
                        "request_control": False,
                        "viewer_visible": True,
                        "display_id": "display-0",
                        "generation_epoch": 1,
                        "peer_stream_cert": cert2,
                        "stream_pop": pop2,
                    }
                    w2.write(_make_ws_frame(0x1, json.dumps(start2).encode("utf-8"), masked=True))
                    await w2.drain()

                    async def _recv_first_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
                        end = time.monotonic() + 6.0
                        while time.monotonic() < end:
                            op, raw = await _ws_read_frame(reader, timeout=max(0.2, end - time.monotonic()))
                            if op != 0x1:
                                continue
                            obj = json.loads(raw.decode("utf-8"))
                            if obj.get("type") == "stream.frame":
                                return obj
                        raise AssertionError("Timed out waiting for stream.frame")

                    frame1, frame2 = await asyncio.gather(
                        _recv_first_frame(r1),
                        _recv_first_frame(r2),
                    )
                    self.assertEqual(frame1["e2ee_alg"], "AES-256-GCM")
                    self.assertEqual(frame2["e2ee_alg"], "AES-256-GCM")
                    self.assertNotEqual(frame1["e2ee_nonce_b64"], frame2["e2ee_nonce_b64"])

                    def _decrypt_frame(frame: dict[str, Any], key: bytes) -> bytes:
                        iv = base64.b64decode(frame["e2ee_nonce_b64"])
                        ct_tag = base64.b64decode(frame["e2ee_ciphertext_b64"])
                        ct, tag = ct_tag[:-16], ct_tag[-16:]
                        aad = (
                            f"stream.frame|{frame['src_device_id']}|{frame['display_id']}|{frame['ts_ms']}"
                        ).encode("utf-8")
                        return cc.aes256_gcm_decrypt(key, iv, ct, tag, aad)

                    pt1 = _decrypt_frame(frame1, primary_key)
                    pt2 = _decrypt_frame(frame2, p2_key)
                    self.assertGreater(len(pt1), 16)
                    self.assertGreater(len(pt2), 16)

                    # Cross-key decryption MUST fail (strict per-viewer key isolation!)
                    with self.assertRaises(Exception):
                        _decrypt_frame(frame2, primary_key)
                    with self.assertRaises(Exception):
                        _decrypt_frame(frame1, p2_key)

                    # 8b. Explicit offline host_device_id on stream.cert_request fails closed (no silent reroute!)
                    offline_req = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        request_id="req-offline-host",
                        host_device_id="slot:desktop:offline-host",
                    )
                    w1.write(_make_ws_frame(0x1, json.dumps(offline_req).encode("utf-8"), masked=True))
                    await w1.drain()
                    end_off = time.monotonic() + 5.0
                    offline_resp = None
                    while time.monotonic() < end_off:
                        op, raw = await _ws_read_frame(r1, timeout=max(0.2, end_off - time.monotonic()))
                        if op != 0x1:
                            continue
                        obj = json.loads(raw.decode("utf-8"))
                        if obj.get("type") == "stream.cert_response" and obj.get("request_id") == "req-offline-host":
                            offline_resp = obj
                            break
                    self.assertIsNotNone(offline_resp)
                    assert offline_resp is not None
                    self.assertFalse(offline_resp["ok"])
                    self.assertEqual(offline_resp["error_code"], "ERR_DESKTOP_OFFLINE")

                    # 8c. Plaintext leak fields on stream.cert_request rejected at relay edge!
                    leak_req = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        request_id="req-leak",
                        host_device_id=desk_id,
                    )
                    leak_req["jpeg_base64"] = "AAAA"
                    w1.write(_make_ws_frame(0x1, json.dumps(leak_req).encode("utf-8"), masked=True))
                    await w1.drain()
                    end_lk = time.monotonic() + 5.0
                    leak_resp = None
                    while time.monotonic() < end_lk:
                        op, raw = await _ws_read_frame(r1, timeout=max(0.2, end_lk - time.monotonic()))
                        if op != 0x1:
                            continue
                        obj = json.loads(raw.decode("utf-8"))
                        if obj.get("type") == "stream.cert_response" and obj.get("request_id") == "req-leak":
                            leak_resp = obj
                            break
                    self.assertIsNotNone(leak_resp)
                    assert leak_resp is not None
                    self.assertFalse(leak_resp["ok"])
                    self.assertEqual(leak_resp["error_code"], "ERR_PLAINTEXT_LEAK_TO_RELAY")

                    # 8d. Renamed secondary mobile (unknown nickname + subslot/spki metadata) NEVER falls back to primary key!
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta["mobile:renamed-sec"] = {
                            "subslot_device_id": "sub-phone-sec",
                            "spki_sha256": p2_spki_sha,
                        }
                        daemon._mirror_viewer_meta["mobile:unregistered-sec"] = {
                            "subslot_device_id": "unknown-subslot",
                            "spki_sha256": "",
                        }
                    resolved_keys = ws_client._resolve_viewer_e2ee_keys_sync(
                        ["mobile:renamed-sec", "mobile:unregistered-sec"]
                    )
                    self.assertEqual(resolved_keys.get("mobile:renamed-sec"), p2_key)
                    self.assertNotIn("mobile:unregistered-sec", resolved_keys)

                    # 9. Revoked viewer SPKI in registry.json MUST be rejected for cert issuance
                    reg.reload()
                    reg.revoke_device("phone-sec")
                    rev_res = ws_client._handle_stream_cert_request_sync(
                        _build_signed_cert_request(
                            viewer_priv_pem=p2_priv,
                            viewer_spki_der=p2_pub,
                            e2ee_key=p2_key,
                            viewer_nick="phone-sec",
                        )
                    )
                    self.assertFalse(rev_res["ok"])
                    self.assertEqual(rev_res["error_code"], "STREAM_CERT_REVOKED")
                finally:
                    stop_ev.set()
                    if ws_client._writer is not None:
                        ws_client._writer.close()
                    for w in (w1, w2):
                        if w is not None:
                            w.close()
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(daemon_task, timeout=3.0)
                    daemon.close_clients()
                    server.close()
                    await server.wait_closed()
                    await relay_mod._shutdown_relay_state(state)
                    if old_req_e2ee is None:
                        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
                    else:
                        os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req_e2ee
                    if old_owner_spki is None:
                        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                    else:
                        os.environ["OWNER_ECDSA_SPKI_B64"] = old_owner_spki

        asyncio.run(_exercise())

    def test_04_jdk17_android_cert_verification_and_cross_language_interop(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        with tempfile.TemporaryDirectory(prefix="cc-376-interop-") as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_root = root / "bus"
            ws_root = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            ws_root.mkdir(mode=0o700)

            vault = cc.generate_owner_vault(secrets_dir)
            owner_spki_b64 = str(vault["owner_pub_spki_b64"])
            e2ee_hex = bytes(vault["e2ee_master_key"]).hex()

            reg = DeviceRegistry(vault)
            _, desk_pub = cc.generate_p256_keypair()
            reg.enroll_device(
                nickname="desk-interop",
                slot="desktop",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_pub).decode("ascii"),
            )

            out_dir = root / "classes"
            out_dir.mkdir()
            req_out = root / "java_cert_req.json"
            cert_in = root / "python_issued_cert.json"

            gen_java = root / "GenCertReq.java"
            gen_java.write_text(
                r"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class GenCertReq {
    static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(hex.substring(i*2, i*2+2), 16);
        return out;
    }
    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.ROOT, "%02x", x & 0xFF));
        return sb.toString();
    }
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        if ("gen".equals(mode)) {
            byte[] e2eeKey = hexToBytes(args[1]);
            Path outPath = Path.of(args[2]);
            long nowMs = System.currentTimeMillis();
            String nick = "phone-java";
            String nonce = "0123456789abcdef0123456789abcdef";

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            byte[] spkiDer = kp.getPublic().getEncoded();
            String spkiB64 = Base64.getEncoder().encodeToString(spkiDer);
            String spkiSha = toHex(MessageDigest.getInstance("SHA-256").digest(spkiDer));

            byte[] popTranscript = ("CHAOS_STREAM_CERT_POP|v1|" + spkiB64 + "|" + nonce + "|" + nowMs)
                    .getBytes(StandardCharsets.UTF_8);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(kp.getPrivate());
            sig.update(popTranscript);
            String popSigB64 = Base64.getEncoder().encodeToString(sig.sign());

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(e2eeKey, "HmacSHA256"));
            byte[] macMsg = ("CHAOS_STREAM_CERT_REQ|v1|" + nick + "|" + spkiSha + "|" + nonce + "|" + nowMs)
                    .getBytes(StandardCharsets.UTF_8);
            String authMacHex = toHex(mac.doFinal(macMsg));

            String json = "{\"type\":\"stream.cert_request\",\"request_id\":\"java-1\","
                    + "\"viewer_nickname\":\"" + nick + "\","
                    + "\"viewer_device_spki_b64\":\"" + spkiB64 + "\","
                    + "\"nonce\":\"" + nonce + "\","
                    + "\"ts_ms\":" + nowMs + ","
                    + "\"pop_sig_b64\":\"" + popSigB64 + "\","
                    + "\"auth_mac_hex\":\"" + authMacHex + "\"}";
            Files.writeString(outPath, json, StandardCharsets.UTF_8);
            System.out.println("GEN_OK");
        } else if ("verify".equals(mode)) {
            String ownerSpkiB64 = args[1];
            String certJson = Files.readString(Path.of(args[2]), StandardCharsets.UTF_8);
            String expectedViewerSha = args[3];
            byte[] ownerDer = Base64.getDecoder().decode(ownerSpkiB64);
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> cert = (java.util.Map<String, Object>)
                    MultiTransportFailover.MiniJsonParser.parse(certJson);
            String sigB64 = (String) cert.get("signature_b64");
            String viewerSha = (String) cert.get("viewer_device_spki_sha256");
            long expMs = ((Number) cert.get("expires_at_ms")).longValue();
            if (!expectedViewerSha.equals(viewerSha)) throw new AssertionError("viewer sha mismatch");
            if (expMs <= System.currentTimeMillis() + 60_000L) throw new AssertionError("cert expiring");

            java.util.Map<String, Object> claims = new java.util.TreeMap<>(cert);
            claims.remove("signature_b64");
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (java.util.Map.Entry<String, Object> e : claims.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                sb.append('"').append(e.getKey()).append("\":");
                Object v = e.getValue();
                if (v instanceof String) {
                    sb.append('"').append(v).append('"');
                } else if (v instanceof java.util.List) {
                    sb.append('[');
                    java.util.List<?> lst = (java.util.List<?>) v;
                    for (int i = 0; i < lst.size(); i++) {
                        if (i > 0) sb.append(',');
                        sb.append('"').append(lst.get(i)).append('"');
                    }
                    sb.append(']');
                } else {
                    sb.append(v);
                }
            }
            sb.append('}');

            PublicKey ownerPub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ownerDer));
            Signature v = Signature.getInstance("SHA256withECDSA");
            v.initVerify(ownerPub);
            v.update(sb.toString().getBytes(StandardCharsets.UTF_8));
            if (!v.verify(Base64.getDecoder().decode(sigB64))) {
                throw new AssertionError("Owner ECDSA P-256 signature failed in Java");
            }
            System.out.println("VERIFY_OK");
        }
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(out_dir),
                 str(JAVA_DIR / "SealedConfig.java"),
                 str(JAVA_DIR / "MultiTransportFailover.java"),
                 str(gen_java)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}")

            run_gen = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.GenCertReq", "gen", e2ee_hex, str(req_out)],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(run_gen.returncode, 0, f"java gen failed:\n{run_gen.stderr}")
            self.assertIn("GEN_OK", run_gen.stdout)

            java_req = json.loads(req_out.read_text(encoding="utf-8"))
            daemon = cdd.StandaloneDesktopDaemon(
                nickname="desk-interop",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url="http://127.0.0.1:10000",
                relay_secret=secrets.token_hex(24),
                mock_backend=True,
                allow_pure_python_test_crypto=True,
            )
            try:
                ws_client = cdd.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url="ws://127.0.0.1:10000/ws",
                    relay_secret=secrets.token_hex(24),
                )
                issued = ws_client._handle_stream_cert_request_sync(java_req)
                self.assertTrue(issued["ok"], issued)
                cert = issued["peer_stream_cert"]
                cert_in.write_text(json.dumps(cert), encoding="utf-8")
            finally:
                daemon.close_clients()

            # Step 3: Compile & invoke REAL production ChaosEnvelopeVerifier.canonicalPeerStreamCertJson
            # + ChaosEnvelopeVerifier.verifyPeerStreamAuth + ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage
            stubs_dir = root / "stubs"
            (stubs_dir / "org" / "json").mkdir(parents=True)
            (stubs_dir / "android" / "util").mkdir(parents=True)
            (stubs_dir / "android" / "security" / "keystore").mkdir(parents=True)
            (stubs_dir / "android" / "util" / "Log.java").write_text(
                "package android.util; public final class Log { public static int w(String t, String m){return 0;} }\n",
                encoding="utf-8",
            )
            (stubs_dir / "android" / "security" / "keystore" / "KeyProperties.java").write_text(
                "package android.security.keystore; public final class KeyProperties {"
                " public static final int PURPOSE_SIGN = 4; public static final int PURPOSE_VERIFY = 8;"
                " public static final String DIGEST_SHA256 = \"SHA-256\";"
                " public static final String KEY_ALGORITHM_EC = \"EC\"; }\n",
                encoding="utf-8",
            )
            (stubs_dir / "android" / "security" / "keystore" / "KeyGenParameterSpec.java").write_text(
                "package android.security.keystore; import java.security.spec.AlgorithmParameterSpec;"
                " public final class KeyGenParameterSpec implements AlgorithmParameterSpec {"
                " public static final class Builder {"
                "  public Builder(String a, int p) {}"
                "  public Builder setAlgorithmParameterSpec(AlgorithmParameterSpec s) { return this; }"
                "  public Builder setDigests(String... d) { return this; }"
                "  public Builder setIsStrongBoxBacked(boolean b) { return this; }"
                "  public KeyGenParameterSpec build() { return new KeyGenParameterSpec(); }"
                " } }\n",
                encoding="utf-8",
            )
            (stubs_dir / "org" / "json" / "JSONException.java").write_text(
                "package org.json; public class JSONException extends Exception {"
                " public JSONException(String m){super(m);} }\n",
                encoding="utf-8",
            )
            (stubs_dir / "org" / "json" / "JSONArray.java").write_text(
                "package org.json; import java.util.*; public class JSONArray {"
                " final List<Object> items = new ArrayList<>();"
                " public JSONArray() {}"
                " public JSONArray(Collection<?> c) { if (c != null) items.addAll(c); }"
                " public int length() { return items.size(); }"
                " public Object opt(int i) { return (i>=0 && i<items.size()) ? items.get(i) : null; }"
                " public JSONObject optJSONObject(int i) { Object v = opt(i); return (v instanceof JSONObject) ? (JSONObject) v : null; }"
                " public String optString(int i, String d) { Object v = opt(i); return v==null?d:String.valueOf(v); }"
                " public JSONArray put(Object v) { items.add(v); return this; }"
                " @Override public String toString() {"
                "  StringBuilder sb = new StringBuilder(\"[\");"
                "  for (int i=0;i<items.size();i++){ if(i>0) sb.append(',');"
                "   Object v = items.get(i);"
                "   if (v instanceof String) sb.append('\"').append(v).append('\"'); else sb.append(v); }"
                "  return sb.append(']').toString(); } }\n",
                encoding="utf-8",
            )
            (stubs_dir / "org" / "json" / "JSONObject.java").write_text(
                "package org.json; import java.util.*;"
                " public class JSONObject {"
                " private final Map<String, Object> map = new LinkedHashMap<>();"
                " public JSONObject() {}"
                " @SuppressWarnings(\"unchecked\")"
                " public JSONObject(String raw) throws JSONException {"
                "  Object parsed = org.automatest.chaoscontrol.JsonBridge.parse(raw);"
                "  if (!(parsed instanceof Map)) throw new JSONException(\"not obj\");"
                "  for (Map.Entry<String, Object> e : ((Map<String, Object>) parsed).entrySet()) {"
                "   map.put(e.getKey(), wrap(e.getValue())); } }"
                " private static Object wrap(Object v) {"
                "  if (v instanceof Map) { JSONObject o = new JSONObject();"
                "   for (Map.Entry<?,?> e : ((Map<?,?>) v).entrySet()) o.map.put(String.valueOf(e.getKey()), wrap(e.getValue()));"
                "   return o; }"
                "  if (v instanceof List) { JSONArray a = new JSONArray();"
                "   for (Object x : (List<?>) v) a.put(wrap(x)); return a; }"
                "  return v; }"
                " public boolean has(String k) { return map.containsKey(k); }"
                " public boolean isNull(String k) { return map.get(k) == null; }"
                " public Iterator<String> keys() { return map.keySet().iterator(); }"
                " public Object opt(String k) { return map.get(k); }"
                " public Object get(String k) throws JSONException { if(!map.containsKey(k)) throw new JSONException(k); return map.get(k); }"
                " public String getString(String k) throws JSONException { return String.valueOf(get(k)); }"
                " public String optString(String k) { return optString(k, \"\"); }"
                " public String optString(String k, String d) { Object v = map.get(k); return v==null?d:String.valueOf(v); }"
                " public long optLong(String k, long d) { Object v = map.get(k); return (v instanceof Number)?((Number)v).longValue():d; }"
                " public long getLong(String k) throws JSONException { return ((Number)get(k)).longValue(); }"
                " public int optInt(String k, int d) { return (int)optLong(k, d); }"
                " public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return (v instanceof Boolean)?(Boolean)v:d; }"
                " public JSONArray optJSONArray(String k) { Object v = map.get(k); return (v instanceof JSONArray)?(JSONArray)v:null; }"
                " public JSONObject optJSONObject(String k) { Object v = map.get(k); return (v instanceof JSONObject)?(JSONObject)v:null; }"
                " public JSONObject put(String k, Object v) { map.put(k, v); return this; }"
                " private static String fmt(Object v) {"
                "  if (v == null) return \"null\";"
                "  if (v instanceof String) return '\"' + ((String)v).replace(\"\\\\\", \"\\\\\\\\\").replace(\"\\\"\", \"\\\\\\\"\") + '\"';"
                "  if (v instanceof JSONObject) return v.toString();"
                "  if (v instanceof JSONArray) return v.toString();"
                "  return String.valueOf(v); }"
                " @Override public String toString() {"
                "  StringBuilder sb = new StringBuilder(\"{\"); boolean first = true;"
                "  for (Map.Entry<String,Object> e : map.entrySet()) { if (!first) sb.append(','); first = false;"
                "   sb.append(fmt(e.getKey())).append(':').append(fmt(e.getValue())); }"
                "  return sb.append('}').toString(); } }\n",
                encoding="utf-8",
            )
            json_bridge = root / "JsonBridge.java"
            json_bridge.write_text(
                "package org.automatest.chaoscontrol;\n"
                "public final class JsonBridge {\n"
                "    public static Object parse(String raw) { return MultiTransportFailover.MiniJsonParser.parse(raw); }\n"
                "}\n",
                encoding="utf-8",
            )
            prod_verify_java = root / "ProdCertInterop.java"
            prod_verify_java.write_text(
                r"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import org.json.JSONObject;

public final class ProdCertInterop {
    public static void main(String[] args) throws Exception {
        String ownerSpkiB64 = args[0];
        String certJson = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
        String expectedViewerSha = args[2];
        JSONObject cert = new JSONObject(certJson);

        // Exercise REAL production ChaosEnvelopeVerifier.canonicalPeerStreamCertJson!
        String canonical = ChaosEnvelopeVerifier.canonicalPeerStreamCertJson(cert);
        byte[] ownerDer = Base64.getDecoder().decode(ownerSpkiB64);
        byte[] sigDer = Base64.getDecoder().decode(cert.optString("signature_b64", ""));
        PublicKey ownerPub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ownerDer));
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(ownerPub);
        v.update(canonical.getBytes(StandardCharsets.UTF_8));
        if (!v.verify(sigDer)) {
            throw new AssertionError("Production canonicalPeerStreamCertJson signature mismatch");
        }
        if (!expectedViewerSha.equals(cert.optString("viewer_device_spki_sha256", ""))) {
            throw new AssertionError("viewer_device_spki_sha256 mismatch");
        }

        // Also test epoch revocation & viewer SPKI revocation with real ChaosEnvelopeVerifier.verifyPeerStreamAuth
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair wrongKp = kpg.generateKeyPair();
        JSONObject wrongPop = ChaosEnvelopeVerifier.signStreamPop(
                wrongKp.getPrivate(), wrongKp.getPublic().getEncoded(),
                "stream.start", "desk-interop", 1L, "nonce0123456789abcdef", System.currentTimeMillis());
        boolean rejectedWrongSpki = false;
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    cert, wrongPop, ownerSpkiB64, "stream.start", "desk-interop",
                    Collections.emptySet(), 1, System.currentTimeMillis());
        } catch (SecurityException se) {
            rejectedWrongSpki = se.getMessage().contains("STREAM_POP_SPKI_MISMATCH");
        }
        if (!rejectedWrongSpki) throw new AssertionError("Expected STREAM_POP_SPKI_MISMATCH");

        boolean rejectedEpoch = false;
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    cert, wrongPop, ownerSpkiB64, "stream.start", "desk-interop",
                    Collections.emptySet(), 99, System.currentTimeMillis());
        } catch (SecurityException se) {
            rejectedEpoch = se.getMessage().contains("STREAM_CERT_EPOCH_REVOKED");
        }
        if (!rejectedEpoch) throw new AssertionError("Expected STREAM_CERT_EPOCH_REVOKED");

        System.out.println("VERIFY_OK");
    }
}
""",
                encoding="utf-8",
            )
            prod_out = root / "prod_classes"
            prod_out.mkdir()
            comp_prod = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(prod_out),
                 str(stubs_dir / "android" / "util" / "Log.java"),
                 str(stubs_dir / "android" / "security" / "keystore" / "KeyProperties.java"),
                 str(stubs_dir / "android" / "security" / "keystore" / "KeyGenParameterSpec.java"),
                 str(stubs_dir / "org" / "json" / "JSONException.java"),
                 str(stubs_dir / "org" / "json" / "JSONArray.java"),
                 str(stubs_dir / "org" / "json" / "JSONObject.java"),
                 str(JAVA_DIR / "SealedConfig.java"),
                 str(JAVA_DIR / "MultiTransportFailover.java"),
                 str(JAVA_DIR / "SwipeValidator.java"),
                 str(JAVA_DIR / "OwnerPolicy.java"),
                 str(JAVA_DIR / "MobileCommandHints.java"),
                 str(JAVA_DIR / "ChaosEnvelopeVerifier.java"),
                 str(json_bridge),
                 str(prod_verify_java)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(comp_prod.returncode, 0, f"prod javac failed:\n{comp_prod.stderr}")
            expected_sha = hashlib.sha256(base64.b64decode(java_req["viewer_device_spki_b64"])).hexdigest()
            run_ver = subprocess.run(
                [java, "-cp", str(prod_out), "org.automatest.chaoscontrol.ProdCertInterop",
                 owner_spki_b64, str(cert_in), expected_sha],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(run_ver.returncode, 0, f"prod java verify failed:\n{run_ver.stderr}")
            self.assertIn("VERIFY_OK", run_ver.stdout)

    def test_05_android_source_wiring_375_and_376_contracts(self) -> None:
        relay_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        mirror_src = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        ws_src = (JAVA_DIR / "Rfc6455TlsWebSocket.java").read_text(encoding="utf-8")

        # #375 contracts
        self.assertIn("SO_TIMEOUT_MS = 65_000", ws_src)
        self.assertNotIn("setSoTimeout(0)", ws_src)
        self.assertIn("lastInboundMonoNs", ws_src)
        self.assertIn("isStale(", ws_src)
        self.assertIn("closeQuietly()", ws_src)

        self.assertIn("ws.isStale(Rfc6455TlsWebSocket.STALE_IDLE_THRESHOLD_MS)", relay_src)
        self.assertIn("ws.closeQuietly();", relay_src)
        self.assertIn("if (isCurrentLoop(self) && cfg.isRelayEnabled())", relay_src)
        self.assertIn("failoverPlanner.recordCleanClose(", relay_src)
        self.assertIn("failoverPlanner.recordFailure(candidate, failNowMs, e)", relay_src)
        self.assertIn("clearStoredPeerStreamCert(", relay_src)
        self.assertIn("cfg.minStreamCertEpoch()", relay_src)
        self.assertIn("cfg.revokedSpkis()", relay_src)

        # #376 contracts
        for tok in (
            "storePeerStreamCert(",
            "isPeerStreamCertValidForKey(",
            "buildStreamCertRequest(",
            "requestPeerStreamCertIfNeeded(",
            "\"stream.cert_request\"",
            "\"stream.cert_response\"",
            "activeRelayDeviceIdOrNick(",
        ):
            self.assertIn(tok, relay_src, f"Missing {tok} in ChaosRelayService.java")

        for tok in (
            "ensureCertAndStartStream()",
            "\"stream.cert_response\"",
            "canvasOverlay",
            "overlayTitleView",
            "overlayDetailView",
            "retryBtn",
            "\"Retry\"",
            "hideCanvasOverlay()",
            "showCanvasOverlay(",
            "ChaosRelayService.activeRelayDeviceIdOrNick(this)",
        ):
            self.assertIn(tok, mirror_src, f"Missing {tok} in LiveScreenMirrorActivity.java")

    def test_06_op13_distinct_keystore_spki_binding_cached_cert_and_fail_closed(self) -> None:
        port = _free_port()
        secret = secrets.token_hex(24)

        async def _exercise() -> None:
            with tempfile.TemporaryDirectory(prefix="cc-mirror-key-op13-") as td:
                root = Path(td)
                secrets_dir = root / "secrets"
                bus_root = root / "bus"
                ws_root = root / "ws"
                secrets_dir.mkdir(mode=0o700)
                ws_root.mkdir(mode=0o700)

                vault = cc.generate_owner_vault(secrets_dir)
                primary_key = bytes(vault["e2ee_master_key"])
                owner_spki_b64 = str(vault["owner_pub_spki_b64"])

                reg = DeviceRegistry(vault)
                _, desk_pub = cc.generate_p256_keypair()
                reg.enroll_device(
                    nickname="desk-op13",
                    slot="desktop",
                    platform="linux",
                    device_spki_b64=base64.b64encode(desk_pub).decode("ascii"),
                )
                p1_priv, p1_pub = cc.generate_p256_keypair()
                p1_spki_b64 = base64.b64encode(p1_pub).decode("ascii")
                p1_spki_sha = hashlib.sha256(p1_pub).hexdigest()
                reg.enroll_device(
                    nickname="phone-primary",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=p1_spki_b64,
                )

                # OP13 enrolled with one enrollment SPKI + empty subslot_device_id,
                # while Android Keystore generates a DISTINCT ECDSA keypair for stream certs!
                _, op13_enroll_pub = cc.generate_p256_keypair()
                op13_enroll_spki_b64 = base64.b64encode(op13_enroll_pub).decode("ascii")
                op13_enroll_sha = hashlib.sha256(op13_enroll_pub).hexdigest()
                op13_ks_priv, op13_ks_pub = cc.generate_p256_keypair()
                op13_ks_spki_b64 = base64.b64encode(op13_ks_pub).decode("ascii")
                op13_ks_sha = hashlib.sha256(op13_ks_pub).hexdigest()
                self.assertNotEqual(op13_enroll_sha, op13_ks_sha)

                op13_key = os.urandom(32)
                reg.register_named_device(
                    nickname="op13",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=op13_enroll_spki_b64,
                    subslot_device_id="",
                )
                op13_vault_path = secrets_dir / "mobile_pairing_vault_op13.json"
                op13_vault_path.write_text(
                    json.dumps(
                        {
                            "owner_hash": vault["owner_hash"],
                            "device_spki_sha256": op13_enroll_sha,
                            "e2ee_master_key_hex": op13_key.hex(),
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(op13_vault_path, 0o600)

                # Second named device to test cross-device conflict fail-closed
                _, other_enroll_pub = cc.generate_p256_keypair()
                other_enroll_spki_b64 = base64.b64encode(other_enroll_pub).decode("ascii")
                other_enroll_sha = hashlib.sha256(other_enroll_pub).hexdigest()
                other_key = os.urandom(32)
                reg.register_named_device(
                    nickname="pixel-other",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=other_enroll_spki_b64,
                    subslot_device_id="",
                )
                other_vault_path = secrets_dir / "mobile_pairing_vault_pixel-other.json"
                other_vault_path.write_text(
                    json.dumps(
                        {
                            "owner_hash": vault["owner_hash"],
                            "device_spki_sha256": other_enroll_sha,
                            "e2ee_master_key_hex": other_key.hex(),
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(other_vault_path, 0o600)

                old_req_e2ee = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
                old_owner_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64

                state = relay_mod.RelayState(secret, load_persisted_state=False, minimal_healthz=True)
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    port,
                )
                daemon = cdd.StandaloneDesktopDaemon(
                    nickname="desk-op13",
                    secrets_dir=secrets_dir,
                    bus_root=bus_root,
                    workspace_roots=[ws_root],
                    relay_url=f"http://127.0.0.1:{port}",
                    relay_secret=secret,
                    mock_backend=True,
                    allow_pure_python_test_crypto=True,
                )

                class _SyntheticPngCapturer:
                    def __init__(self) -> None:
                        self._seq = 0

                    def capture_frame(self, *, display_id: str = "display-0", force: bool = False) -> dict[str, Any]:
                        self._seq += 1
                        png_bytes = b"\x89PNG\r\n\x1a\n" + f"op13-frame-{self._seq}-{display_id}".encode("ascii")
                        return {
                            "ok": True,
                            "display_id": display_id,
                            "mime_type": "image/png",
                            "frame_b64": base64.b64encode(png_bytes).decode("ascii"),
                            "width": 640,
                            "height": 360,
                            "hud_excluded": True,
                            "idle_unchanged": False,
                            "ts_ms": int(time.time() * 1000),
                        }

                daemon._stream_capturer = _SyntheticPngCapturer()
                ready_ev = asyncio.Event()
                ws_client = _ObservingDesktopWsClient(
                    daemon,
                    relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                    relay_secret=secret,
                    backoff_schedule_s=(0.05, 0.05),
                    ready_event=ready_ev,
                )
                stop_ev = asyncio.Event()
                daemon_task = asyncio.create_task(ws_client.run_forever(stop_ev))
                r_op13 = w_op13 = None
                try:
                    await asyncio.wait_for(ready_ev.wait(), timeout=5.0)
                    self.assertTrue(ws_client.connected)

                    # Connect OP13 with exact production profile: device="OnePlus CPH2649",
                    # nickname="op13", subslot_device_id="" (#427 BUG-01: hardware model is stored
                    # separately in hardware_model and device_id stays canonical whitespace-free).
                    r_op13, w_op13, auth_op13 = await _connect_ws_client(
                        port,
                        secret,
                        slot="mobile",
                        nickname="op13",
                        subslot_device_id="",
                        device="OnePlus CPH2649",
                    )
                    op13_dev_id = str(auth_op13["device_id"])
                    self.assertEqual(op13_dev_id, "slot:mobile:op13")
                    self.assertEqual(state.mobile_sessions["op13"].get("hardware_model"), "OnePlus CPH2649")
                    desk_id = str(getattr(ws_client, "_relay_device_id", "") or "slot:desktop:desk-op13")

                    # 1. stream.cert_request with distinct Keystore SPKI + spoofed client src_nickname="phone-primary"
                    #    Relay MUST overwrite src_nickname with server-authoritative "op13",
                    #    daemon verifies HMAC with OP13 isolated key and persists binding (0600).
                    cert_req = _build_signed_cert_request(
                        viewer_priv_pem=op13_ks_priv,
                        viewer_spki_der=op13_ks_pub,
                        e2ee_key=op13_key,
                        viewer_nick="OnePlus CPH2649",
                        request_id="req-op13-ks",
                        host_device_id=desk_id,
                    )
                    cert_req["src_nickname"] = "phone-primary"
                    w_op13.write(_make_ws_frame(0x1, json.dumps(cert_req).encode("utf-8"), masked=True))
                    await w_op13.drain()
                    _, raw_cresp = await _ws_read_frame(r_op13, timeout=5.0)
                    cresp = json.loads(raw_cresp.decode("utf-8"))
                    self.assertEqual(cresp["type"], "stream.cert_response")
                    self.assertTrue(cresp["ok"], cresp)
                    op13_cert = cresp["peer_stream_cert"]
                    self.assertEqual(op13_cert["viewer_device_spki_sha256"], op13_ks_sha)

                    bindings_path = secrets_dir / cdd._STREAM_VIEWER_SPKI_BINDINGS_FILE
                    self.assertTrue(bindings_path.is_file())
                    self.assertEqual(stat.S_IMODE(os.lstat(bindings_path).st_mode), 0o600)
                    bindings_doc = json.loads(bindings_path.read_text(encoding="utf-8"))
                    self.assertIn(op13_ks_sha, bindings_doc)
                    self.assertEqual(bindings_doc[op13_ks_sha]["nickname"], "op13")
                    self.assertFalse(bindings_doc[op13_ks_sha]["is_primary"])
                    self.assertIsInstance(bindings_doc[op13_ks_sha]["bound_at_ms"], int)

                    # 2. stream.start with spoofed client src_nickname="phone-primary":
                    #    Relay overwrites src_nickname="op13"; stream.frame is encrypted with OP13 key!
                    op13_ks_pem = cdd._spki_b64_to_pem(op13_ks_spki_b64)
                    pop_op13 = cc.sign_stream_pop(
                        viewer_priv_pem=op13_ks_priv,
                        viewer_device_spki_pem=op13_ks_pem,
                        cmd="stream.start",
                        target_host=desk_id,
                        generation_epoch=1,
                    )
                    start_msg = {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "src_device_id": op13_dev_id,
                        "viewer_device_id": op13_dev_id,
                        "dst_device_id": desk_id,
                        "host_device_id": desk_id,
                        "src_nickname": "phone-primary",
                        "requested_fps": 30,
                        "request_control": True,
                        "viewer_visible": True,
                        "display_id": "display-0",
                        "generation_epoch": 1,
                        "peer_stream_cert": op13_cert,
                        "stream_pop": pop_op13,
                    }
                    w_op13.write(_make_ws_frame(0x1, json.dumps(start_msg).encode("utf-8"), masked=True))
                    await w_op13.drain()

                    frame_op13 = None
                    deadline = time.monotonic() + 6.0
                    while time.monotonic() < deadline:
                        op, raw = await _ws_read_frame(r_op13, timeout=max(0.2, deadline - time.monotonic()))
                        if op != 0x1:
                            continue
                        obj = json.loads(raw.decode("utf-8"))
                        if obj.get("type") == "stream.frame":
                            frame_op13 = obj
                            break
                    self.assertIsNotNone(frame_op13, "Timed out waiting for OP13 stream.frame")
                    assert frame_op13 is not None

                    def _decrypt(frame: dict[str, Any], key: bytes) -> bytes:
                        iv = base64.b64decode(frame["e2ee_nonce_b64"])
                        ct_tag = base64.b64decode(frame["e2ee_ciphertext_b64"])
                        ct, tag = ct_tag[:-16], ct_tag[-16:]
                        aad = (
                            f"stream.frame|{frame['src_device_id']}|{frame['display_id']}|{frame['ts_ms']}"
                        ).encode("utf-8")
                        return cc.aes256_gcm_decrypt(key, iv, ct, tag, aad)

                    pt = _decrypt(frame_op13, op13_key)
                    self.assertIn(b"op13-frame-", pt)
                    with self.assertRaises(Exception):
                        _decrypt(frame_op13, primary_key)

                    # Verify handle_mirror_command stored relay-stamped src_nickname="op13" (not spoofed "phone-primary")
                    with daemon._state_lock:
                        stored_meta = dict(daemon._mirror_viewer_meta.get(op13_dev_id) or {})
                    self.assertEqual(stored_meta.get("src_nickname"), "op13")
                    self.assertEqual(stored_meta.get("spki_sha256"), op13_ks_sha)
                    self.assertEqual(stored_meta.get("subslot_device_id"), "")

                    # 3. Persisted-binding-only path (empty src_nickname, e.g. non-WS/direct): resolves OP13 key
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta[op13_dev_id] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "",
                        }
                    self.assertEqual(
                        ws_client._resolve_viewer_e2ee_keys_sync([op13_dev_id]).get(op13_dev_id),
                        op13_key,
                    )

                    # 4. Cached-cert path: empty stream_viewer_spki_bindings.json + relay-stamped src_nickname="op13"
                    bindings_path.write_text("{}", encoding="utf-8")
                    os.chmod(bindings_path, 0o600)
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta[op13_dev_id] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "op13",
                        }
                    cached_keys = ws_client._resolve_viewer_e2ee_keys_sync([op13_dev_id])
                    self.assertEqual(cached_keys.get(op13_dev_id), op13_key)

                    # 5. Conflicting SPKI binding vs src_nickname MUST fail closed!
                    # 5a. Primary-bound SPKI with named src_nickname="op13" -> fail closed
                    prim_req = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        request_id="req-prim-bind",
                    )
                    prim_res = ws_client._handle_stream_cert_request_sync(prim_req)
                    self.assertTrue(prim_res["ok"], prim_res)
                    # Re-bind op13_ks_sha as named device "op13"
                    rebind_req = _build_signed_cert_request(
                        viewer_priv_pem=op13_ks_priv,
                        viewer_spki_der=op13_ks_pub,
                        e2ee_key=op13_key,
                        viewer_nick="op13",
                        request_id="req-op13-rebind",
                    )
                    rebind_res = ws_client._handle_stream_cert_request_sync(rebind_req)
                    self.assertTrue(rebind_res["ok"], rebind_res)

                    with daemon._state_lock:
                        daemon._mirror_viewer_meta["conflict-prim-vs-op13"] = {
                            "spki_sha256": p1_spki_sha,
                            "subslot_device_id": "",
                            "src_nickname": "op13",
                        }
                        daemon._mirror_viewer_meta["conflict-op13-vs-other"] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "pixel-other",
                        }
                        daemon._mirror_viewer_meta["conflict-op13-vs-prim"] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "phone-primary",
                        }
                        daemon._mirror_viewer_meta["valid-primary"] = {
                            "spki_sha256": p1_spki_sha,
                            "subslot_device_id": "",
                            "src_nickname": "phone-primary",
                        }
                    conflict_keys = ws_client._resolve_viewer_e2ee_keys_sync(
                        [
                            "conflict-prim-vs-op13",
                            "conflict-op13-vs-other",
                            "conflict-op13-vs-prim",
                            "valid-primary",
                        ]
                    )
                    self.assertNotIn("conflict-prim-vs-op13", conflict_keys)
                    self.assertNotIn("conflict-op13-vs-other", conflict_keys)
                    self.assertNotIn("conflict-op13-vs-prim", conflict_keys)
                    self.assertEqual(conflict_keys.get("valid-primary"), primary_key)

                    # 6. Unsafe permissions (0644) and symlink on stream_viewer_spki_bindings.json fail closed
                    #    WITHOUT consuming replay nonce!
                    os.chmod(bindings_path, 0o644)
                    retry_req = _build_signed_cert_request(
                        viewer_priv_pem=p1_priv,
                        viewer_spki_der=p1_pub,
                        e2ee_key=primary_key,
                        viewer_nick="phone-primary",
                        request_id="req-bad-store",
                    )
                    try:
                        self.assertEqual(ws_client._resolve_viewer_e2ee_keys_sync(["valid-primary"]), {})
                        bad_store_res = ws_client._handle_stream_cert_request_sync(retry_req)
                        self.assertFalse(bad_store_res["ok"])
                        self.assertEqual(bad_store_res["error_code"], "STREAM_BINDING_STORE_UNSAFE")
                    finally:
                        os.chmod(bindings_path, 0o600)
                    # Same nonce still succeeds once permissions are fixed (was not burned on fail-fast)
                    recovered_res = ws_client._handle_stream_cert_request_sync(retry_req)
                    self.assertTrue(recovered_res["ok"], recovered_res)

                    # 7. Per-device cap (8) prevents single-device eviction DoS; global cap (64) bounds store!
                    mixed_bindings: dict[str, dict[str, Any]] = {
                        p1_spki_sha: {
                            "nickname": "",
                            "is_primary": True,
                            "bound_at_ms": 500,
                            "device_spki_sha256": p1_spki_sha,
                        },
                    }
                    # 15 entries from one device ("op13") must NOT evict primary or other devices
                    for i in range(15):
                        mixed_bindings[f"{0x100 + i:064x}"] = {
                            "nickname": "op13",
                            "is_primary": False,
                            "bound_at_ms": 2_000 + i,
                            "device_spki_sha256": op13_enroll_sha,
                        }
                    # Add 9 distinct devices x 8 entries = 72 entries (> 64 global cap)
                    for d in range(9):
                        for j in range(8):
                            mixed_bindings[f"{0x1000 + d * 100 + j:064x}"] = {
                                "nickname": f"dev-{d}",
                                "is_primary": False,
                                "bound_at_ms": 1_000 + d * 10 + j,
                                "device_spki_sha256": op13_enroll_sha,
                            }
                    pruned = cdd._save_stream_viewer_spki_bindings(secrets_dir, mixed_bindings)
                    self.assertEqual(len(pruned), 64)
                    self.assertEqual(sum(1 for r in pruned.values() if r["nickname"] == "op13"), 8)
                    self.assertEqual(stat.S_IMODE(os.lstat(bindings_path).st_mode), 0o600)

                    # Per-device isolation check: 20 fresh op13 bindings never evict older primary/pixel-other
                    iso_bindings: dict[str, dict[str, Any]] = {
                        p1_spki_sha: {
                            "nickname": "",
                            "is_primary": True,
                            "bound_at_ms": 100,
                            "device_spki_sha256": p1_spki_sha,
                        },
                        other_enroll_sha: {
                            "nickname": "pixel-other",
                            "is_primary": False,
                            "bound_at_ms": 101,
                            "device_spki_sha256": other_enroll_sha,
                        },
                    }
                    for i in range(20):
                        iso_bindings[f"{0x200 + i:064x}"] = {
                            "nickname": "op13",
                            "is_primary": False,
                            "bound_at_ms": 5_000 + i,
                            "device_spki_sha256": op13_enroll_sha,
                        }
                    iso_pruned = cdd._save_stream_viewer_spki_bindings(secrets_dir, iso_bindings)
                    self.assertIn(p1_spki_sha, iso_pruned)
                    self.assertIn(other_enroll_sha, iso_pruned)
                    self.assertEqual(sum(1 for r in iso_pruned.values() if r["nickname"] == "op13"), 8)

                    # 7b. Unbound viewer (both with spki_sha and with empty spki_sha) + empty src_nickname
                    #     fails closed (NEVER falls back to primary_key when named devices exist!)
                    bindings_path.write_text("{}", encoding="utf-8")
                    os.chmod(bindings_path, 0o600)
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta["OnePlus CPH2649"] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "",
                        }
                        daemon._mirror_viewer_meta["OnePlus NoSpki"] = {
                            "spki_sha256": "",
                            "subslot_device_id": "",
                            "src_nickname": "",
                        }
                    unbound_res = ws_client._resolve_viewer_e2ee_keys_sync(["OnePlus CPH2649", "OnePlus NoSpki"])
                    self.assertNotIn("OnePlus CPH2649", unbound_res)
                    self.assertNotIn("OnePlus NoSpki", unbound_res)

                    # 7c. Malformed binding records (>64 entries, root array, non-bool is_primary, primary w/ nick,
                    #     primary w/ invalid dev spki, named w/o enrolled spki, bool/negative bound_at_ms,
                    #     non-hex64 key, >64KiB) all fail closed end-to-end via BOTH key resolution and cert issuance!
                    for bad_case, bad_raw in (
                        ("json_root_array", "[]"),
                        ("non_bool_is_primary", json.dumps({p1_spki_sha: {"nickname": "", "is_primary": "yes", "bound_at_ms": 1, "device_spki_sha256": p1_spki_sha}})),
                        ("primary_with_nick", json.dumps({p1_spki_sha: {"nickname": "op13", "is_primary": True, "bound_at_ms": 1, "device_spki_sha256": p1_spki_sha}})),
                        ("primary_bad_dev_spki", json.dumps({p1_spki_sha: {"nickname": "", "is_primary": True, "bound_at_ms": 1, "device_spki_sha256": "not-hex64"}})),
                        ("named_missing_nick", json.dumps({op13_ks_sha: {"nickname": "", "is_primary": False, "bound_at_ms": 1, "device_spki_sha256": op13_enroll_sha}})),
                        ("named_missing_dev_spki", json.dumps({op13_ks_sha: {"nickname": "op13", "is_primary": False, "bound_at_ms": 1}})),
                        ("bool_bound_at", json.dumps({op13_ks_sha: {"nickname": "op13", "is_primary": False, "bound_at_ms": True, "device_spki_sha256": op13_enroll_sha}})),
                        ("neg_bound_at", json.dumps({op13_ks_sha: {"nickname": "op13", "is_primary": False, "bound_at_ms": -5, "device_spki_sha256": op13_enroll_sha}})),
                        ("non_hex64_key", json.dumps({"not-hex64": {"nickname": "op13", "is_primary": False, "bound_at_ms": 1, "device_spki_sha256": op13_enroll_sha}})),
                        ("over_64_entries", json.dumps({f"{i:064x}": {"nickname": "op13", "is_primary": False, "bound_at_ms": i, "device_spki_sha256": op13_enroll_sha} for i in range(65)})),
                        ("oversized_64kib", "{" + (" " * 70_000) + "}"),
                    ):
                        with self.subTest(malformed_binding=bad_case):
                            bindings_path.write_text(bad_raw, encoding="utf-8")
                            os.chmod(bindings_path, 0o600)
                            self.assertEqual(ws_client._resolve_viewer_e2ee_keys_sync(["valid-primary"]), {})
                            bad_cert_res = ws_client._handle_stream_cert_request_sync(
                                _build_signed_cert_request(
                                    viewer_priv_pem=p1_priv,
                                    viewer_spki_der=p1_pub,
                                    e2ee_key=primary_key,
                                    viewer_nick="phone-primary",
                                    request_id=f"req-malformed-{bad_case}",
                                )
                            )
                            self.assertFalse(bad_cert_res["ok"])
                            self.assertEqual(bad_cert_res["error_code"], "STREAM_BINDING_STORE_UNSAFE")

                    # Tampered is_primary=True with empty device_spki_sha256 while primary mobile IS enrolled fails closed!
                    bindings_path.write_text(
                        json.dumps({p1_spki_sha: {"nickname": "", "is_primary": True, "bound_at_ms": 1, "device_spki_sha256": ""}}),
                        encoding="utf-8",
                    )
                    os.chmod(bindings_path, 0o600)
                    self.assertNotIn("valid-primary", ws_client._resolve_viewer_e2ee_keys_sync(["valid-primary"]))

                    # 7d. View-only stream.start(request_control=False) & stream.stop with colliding
                    #     viewer_device_id (both SPKI mismatch and empty-vs-SPKI) MUST be rejected!
                    start_ok_v = daemon.handle_mirror_command(
                        "stream.start",
                        {
                            "viewer_device_id": "ViewOnly CPH2649",
                            "requested_fps": 30,
                            "request_control": False,
                            "_verified_viewer_spki_sha256": op13_ks_sha,
                            "src_nickname": "op13",
                        },
                        _verified_envelope=True,
                    )
                    self.assertTrue(start_ok_v["ok"], start_ok_v)
                    collide_res = daemon.handle_mirror_command(
                        "stream.start",
                        {
                            "viewer_device_id": "ViewOnly CPH2649",
                            "requested_fps": 30,
                            "request_control": False,
                            "_verified_viewer_spki_sha256": p1_spki_sha,
                            "src_nickname": "phone-primary",
                        },
                        _verified_envelope=True,
                    )
                    self.assertFalse(collide_res["ok"])
                    self.assertEqual(collide_res["error_code"], "ERR_VIEWER_IDENTITY_CONFLICT")
                    collide_stop = daemon.handle_mirror_command(
                        "stream.stop",
                        {
                            "viewer_device_id": "ViewOnly CPH2649",
                            "_verified_viewer_spki_sha256": p1_spki_sha,
                        },
                        _verified_envelope=True,
                    )
                    self.assertFalse(collide_stop["ok"])
                    self.assertEqual(collide_stop["error_code"], "ERR_VIEWER_IDENTITY_CONFLICT")
                    # Empty SPKI stream.stop against SPKI-bound view-only session MUST also be rejected!
                    empty_spki_stop = daemon.handle_mirror_command(
                        "stream.stop",
                        {"viewer_device_id": "ViewOnly CPH2649"},
                        _verified_envelope=True,
                    )
                    self.assertFalse(empty_spki_stop["ok"])
                    self.assertEqual(empty_spki_stop["error_code"], "ERR_VIEWER_IDENTITY_CONFLICT")
                    with daemon._state_lock:
                        self.assertEqual(daemon._mirror_viewer_meta["ViewOnly CPH2649"]["spki_sha256"], op13_ks_sha)
                        self.assertEqual(daemon._mirror_viewer_meta["ViewOnly CPH2649"]["src_nickname"], "op13")
                    ok_stop_v = daemon.handle_mirror_command(
                        "stream.stop",
                        {
                            "viewer_device_id": "ViewOnly CPH2649",
                            "_verified_viewer_spki_sha256": op13_ks_sha,
                        },
                        _verified_envelope=True,
                    )
                    self.assertTrue(ok_stop_v["ok"], ok_stop_v)

                    # Existing empty-SPKI viewer session also rejects colliding non-empty SPKI stream.start!
                    start_env_v = daemon.handle_mirror_command(
                        "stream.start",
                        {
                            "viewer_device_id": "EnvOnly Viewer",
                            "requested_fps": 30,
                            "request_control": False,
                        },
                        _verified_envelope=True,
                    )
                    self.assertTrue(start_env_v["ok"], start_env_v)
                    collide_env_v = daemon.handle_mirror_command(
                        "stream.start",
                        {
                            "viewer_device_id": "EnvOnly Viewer",
                            "requested_fps": 30,
                            "request_control": False,
                            "_verified_viewer_spki_sha256": op13_ks_sha,
                            "src_nickname": "op13",
                        },
                        _verified_envelope=True,
                    )
                    self.assertFalse(collide_env_v["ok"])
                    self.assertEqual(collide_env_v["error_code"], "ERR_VIEWER_IDENTITY_CONFLICT")
                    daemon.handle_mirror_command("stream.stop", {"viewer_device_id": "EnvOnly Viewer"}, _verified_envelope=True)

                    # 7e. Revoking primary mobile invalidates primary binding + cert issuance;
                    #     re-enrolling primary with a NEW SPKI keeps old primary Keystore SPKI binding invalid!
                    p1_ks_priv, p1_ks_pub = cc.generate_p256_keypair()
                    p1_ks_sha = hashlib.sha256(p1_ks_pub).hexdigest()
                    cdd._save_stream_viewer_spki_bindings(
                        secrets_dir,
                        {
                            p1_ks_sha: {
                                "nickname": "",
                                "is_primary": True,
                                "bound_at_ms": int(time.time() * 1000),
                                "device_spki_sha256": p1_spki_sha,
                            }
                        },
                    )
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta["PrimaryKS"] = {
                            "spki_sha256": p1_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "phone-primary",
                        }
                    self.assertEqual(
                        ws_client._resolve_viewer_e2ee_keys_sync(["PrimaryKS"]).get("PrimaryKS"),
                        primary_key,
                    )
                    reg.reload()
                    reg.revoke_device("phone-primary")
                    self.assertNotIn("PrimaryKS", ws_client._resolve_viewer_e2ee_keys_sync(["PrimaryKS"]))
                    rev_prim_cert = ws_client._handle_stream_cert_request_sync(
                        _build_signed_cert_request(
                            viewer_priv_pem=p1_ks_priv,
                            viewer_spki_der=p1_ks_pub,
                            e2ee_key=primary_key,
                            viewer_nick="phone-primary",
                            request_id="req-rev-prim",
                        )
                    )
                    self.assertFalse(rev_prim_cert["ok"])
                    self.assertEqual(rev_prim_cert["error_code"], "STREAM_CERT_REVOKED")
                    # Re-enroll primary with new hardware SPKI -> old p1_ks_sha binding MUST stay rejected!
                    _, p1_new_pub = cc.generate_p256_keypair()
                    reg.enroll_device(
                        nickname="phone-primary",
                        slot="mobile",
                        platform="android",
                        device_spki_b64=base64.b64encode(p1_new_pub).decode("ascii"),
                    )
                    self.assertNotIn("PrimaryKS", ws_client._resolve_viewer_e2ee_keys_sync(["PrimaryKS"]))

                    # 7f. Revoking "op13" and re-registering a NEW device with nickname "op13" MUST invalidate
                    #     the pre-revocation Keystore SPKI binding (device_spki_sha256 mismatch)!
                    cdd._save_stream_viewer_spki_bindings(
                        secrets_dir,
                        {
                            op13_ks_sha: {
                                "nickname": "op13",
                                "is_primary": False,
                                "bound_at_ms": int(time.time() * 1000),
                                "device_spki_sha256": op13_enroll_sha,
                            }
                        },
                    )
                    reg.reload()
                    reg.revoke_device("op13")
                    _, op13_new_enroll_pub = cc.generate_p256_keypair()
                    op13_new_enroll_b64 = base64.b64encode(op13_new_enroll_pub).decode("ascii")
                    op13_new_enroll_sha = hashlib.sha256(op13_new_enroll_pub).hexdigest()
                    op13_new_key = os.urandom(32)
                    reg.register_named_device(
                        nickname="op13",
                        slot="mobile",
                        platform="android",
                        device_spki_b64=op13_new_enroll_b64,
                        subslot_device_id="",
                    )
                    op13_vault_path.write_text(
                        json.dumps(
                            {
                                "owner_hash": vault["owner_hash"],
                                "device_spki_sha256": op13_new_enroll_sha,
                                "e2ee_master_key_hex": op13_new_key.hex(),
                            }
                        ),
                        encoding="utf-8",
                    )
                    os.chmod(op13_vault_path, 0o600)
                    with daemon._state_lock:
                        daemon._mirror_viewer_meta["OnePlus CPH2649"] = {
                            "spki_sha256": op13_ks_sha,
                            "subslot_device_id": "",
                            "src_nickname": "op13",
                        }
                    self.assertNotIn(
                        "OnePlus CPH2649",
                        ws_client._resolve_viewer_e2ee_keys_sync(["OnePlus CPH2649"]),
                    )

                    # Restore op13 binding with new enrollment SPKI and verify missing isolated vault NEVER falls back to primary_key!
                    cdd._save_stream_viewer_spki_bindings(
                        secrets_dir,
                        {
                            op13_ks_sha: {
                                "nickname": "op13",
                                "is_primary": False,
                                "bound_at_ms": int(time.time() * 1000),
                                "device_spki_sha256": op13_new_enroll_sha,
                            }
                        },
                    )
                    op13_vault_path.unlink()
                    self.assertNotIn(
                        "OnePlus CPH2649",
                        ws_client._resolve_viewer_e2ee_keys_sync(["OnePlus CPH2649"]),
                    )

                    # Also with empty bindings + src_nickname="op13", missing vault fails closed!
                    bindings_path.write_text("{}", encoding="utf-8")
                    os.chmod(bindings_path, 0o600)
                    self.assertNotIn(
                        "OnePlus CPH2649",
                        ws_client._resolve_viewer_e2ee_keys_sync(["OnePlus CPH2649"]),
                    )

                    # Symlinked stream_viewer_spki_bindings.json fails closed on BOTH read AND cert issuance!
                    decoy = root / "decoy_bindings.json"
                    decoy.write_text("{}", encoding="utf-8")
                    os.chmod(decoy, 0o600)
                    bindings_path.unlink()
                    bindings_path.symlink_to(decoy)
                    try:
                        self.assertEqual(ws_client._resolve_viewer_e2ee_keys_sync(["valid-primary"]), {})
                        sym_cert_res = ws_client._handle_stream_cert_request_sync(
                            _build_signed_cert_request(
                                viewer_priv_pem=p1_ks_priv,
                                viewer_spki_der=p1_ks_pub,
                                e2ee_key=primary_key,
                                viewer_nick="phone-primary",
                                request_id="req-sym-store",
                            )
                        )
                        self.assertFalse(sym_cert_res["ok"])
                        self.assertEqual(sym_cert_res["error_code"], "STREAM_BINDING_STORE_UNSAFE")
                    finally:
                        bindings_path.unlink()
                finally:
                    stop_ev.set()
                    if ws_client._writer is not None:
                        ws_client._writer.close()
                    if w_op13 is not None:
                        w_op13.close()
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(daemon_task, timeout=3.0)
                    daemon.close_clients()
                    server.close()
                    await server.wait_closed()
                    await relay_mod._shutdown_relay_state(state)
                    if old_req_e2ee is None:
                        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
                    else:
                        os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req_e2ee
                    if old_owner_spki is None:
                        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                    else:
                        os.environ["OWNER_ECDSA_SPKI_B64"] = old_owner_spki

        asyncio.run(_exercise())


if __name__ == "__main__":
    unittest.main()
