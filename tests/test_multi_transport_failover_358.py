#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Epic #358 tests: Multi-Transport LAN/Tunnel/CCB1 Beacon Failover + Real E2E Failover."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "desktop-agent") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))
if str(REPO_ROOT / "agent-client") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "agent-client"))

import chaos_control_client as ccc  # noqa: E402
import chaos_desktop_daemon as cdd  # noqa: E402
import desktop_companion_ui as dcu  # noqa: E402
from core.bind_guard import BindRefused, preflight_bind  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from core.multi_transport_failover import (  # noqa: E402
    CloudflareTunnelSpec,
    LanDirectRelayEndpoint,
    MultiTransportFailoverController,
    TransportCandidate,
    build_transport_candidates_from_urls,
    classify_transport_error,
    decode_ccb1_beacon,
    encode_ccb1_beacon,
    format_transport_banner,
    scrub_transport_detail,
)
from security import chaos_crypto as cc  # noqa: E402

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _BlackholeTcpServer:
    """Accepts TCP connections and holds them silently to trigger real socket/TCP timeouts."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._conns: list[socket.socket] = []
        self._thr = threading.Thread(target=self._serve, daemon=True)

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws"

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
                self._conns.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    def start(self) -> None:
        self._thr.start()

    def stop(self) -> None:
        self._stop.set()
        for c in self._conns:
            with contextlib.suppress(OSError):
                c.close()
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thr.join(timeout=1.5)


def _ws_server_encode_text(text: str) -> bytes:
    payload = text.encode("utf-8")
    n = len(payload)
    if n < 126:
        return bytes([0x81, n]) + payload
    if n < 65536:
        return bytes([0x81, 126, (n >> 8) & 0xFF, n & 0xFF]) + payload
    raise ValueError("Payload too large for test WS server")


async def _ws_server_read_client_json(reader: asyncio.StreamReader) -> dict:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
    length = hdr[1] & 0x7F
    if length == 126:
        ext = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
        length = int.from_bytes(ext, "big")
    elif length == 127:
        ext = await asyncio.wait_for(reader.readexactly(8), timeout=3.0)
        length = int.from_bytes(ext, "big")
    mask = await asyncio.wait_for(reader.readexactly(4), timeout=3.0)
    raw = await asyncio.wait_for(reader.readexactly(length), timeout=3.0)
    unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(raw))
    return json.loads(unmasked.decode("utf-8"))


class TestCcb1BeaconAndRedaction(unittest.TestCase):
    def setUp(self) -> None:
        self.master_key = secrets.token_bytes(32)
        self.owner_hash = hashlib.sha256(b"owner-test-fixture").hexdigest()
        self.now_ms = 1_760_000_000_000

    def test_ccb1_round_trip_and_java_kdf_parity(self) -> None:
        pin = "a" * 64
        cands = [
            TransportCandidate(
                kind="relay",
                ws_url="wss://relay.example.invalid/ws",
                http_url="https://relay.example.invalid",
                spki_pin_sha256=pin,
                priority=0,
            ),
            TransportCandidate(
                kind="tunnel",
                ws_url="wss://tunnel.example.invalid/ws",
                http_url="https://tunnel.example.invalid",
                spki_pin_sha256="",
                priority=1,
            ),
            TransportCandidate(
                kind="lan",
                ws_url="ws://127.0.0.1:9443/ws",
                http_url="http://127.0.0.1:9443",
                spki_pin_sha256="",
                priority=2,
            ),
        ]
        nonce = bytes(range(12))
        token = encode_ccb1_beacon(
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash.upper(),
            device_nickname="Workstation-Alpha",
            transports=cands,
            ts_ms=self.now_ms,
            ttl_ms=120_000,
            nonce=nonce,
        )
        self.assertTrue(token.startswith("CCB1."))
        self.assertLessEqual(len(token), 8192)
        # Zero plaintext leaks in encoded token
        self.assertNotIn("relay.example.invalid", token)
        self.assertNotIn("Workstation-Alpha", token)

        # Independent KDF verification matching Java wire spec byte-for-byte
        owner_lower = self.owner_hash.lower()
        prk = hmac.new(b"ChaosControl-CCB1-Beacon-v1", self.master_key, hashlib.sha256).digest()
        aes_key = hmac.new(prk, f"CCB1|key|{owner_lower}".encode("utf-8") + b"\x01", hashlib.sha256).digest()
        aad = f"CCB1|{owner_lower}".encode("utf-8")
        raw_b64 = token[5:]
        raw_bytes = base64.urlsafe_b64decode(raw_b64 + "=" * ((-len(raw_b64)) % 4))
        self.assertEqual(raw_bytes[:12], nonce)
        pt = cc.aes256_gcm_decrypt(aes_key, raw_bytes[:12], raw_bytes[12:-16], raw_bytes[-16:], aad)
        doc = json.loads(pt.decode("utf-8"))
        self.assertEqual(doc["v"], 1)
        self.assertEqual(doc["ts_ms"], self.now_ms)
        self.assertEqual(doc["ttl_ms"], 120_000)

        decoded = decode_ccb1_beacon(
            token,
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash,
            now_ms=self.now_ms + 5000,
        )
        self.assertEqual(decoded.device_nickname, "Workstation-Alpha")
        self.assertEqual([c.kind for c in decoded.transports], ["relay", "tunnel", "lan"])
        self.assertEqual(decoded.transports[0].spki_pin_sha256, pin)

    def test_ccb1_rejects_tamper_wrong_owner_expired_skew(self) -> None:
        token = encode_ccb1_beacon(
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash,
            device_nickname="Lab",
            transports=[TransportCandidate(kind="relay", ws_url="wss://relay.example.invalid/ws")],
            ts_ms=self.now_ms,
            ttl_ms=10_000,
        )
        # Tamper last char
        bad_char = "A" if token[-1] != "A" else "B"
        tampered = token[:-1] + bad_char
        with self.assertRaises(cc.ChaosSecurityError):
            decode_ccb1_beacon(tampered, e2ee_master_key=self.master_key, owner_hash=self.owner_hash, now_ms=self.now_ms)

        # Wrong owner_hash
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            decode_ccb1_beacon(
                token,
                e2ee_master_key=self.master_key,
                owner_hash="0" * 64,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "CCB1_AUTH_FAILED")

        # Expired TTL
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            decode_ccb1_beacon(
                token,
                e2ee_master_key=self.master_key,
                owner_hash=self.owner_hash,
                now_ms=self.now_ms + 10_001,
            )
        self.assertEqual(ctx.exception.code, "CCB1_EXPIRED")

        # Future clock skew > 60s
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            decode_ccb1_beacon(
                token,
                e2ee_master_key=self.master_key,
                owner_hash=self.owner_hash,
                now_ms=self.now_ms - 60_001,
            )
        self.assertEqual(ctx.exception.code, "CCB1_FUTURE_SKEW")

    def test_ccb1_rejects_insecure_non_loopback_and_bad_urls(self) -> None:
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            TransportCandidate(kind="lan", ws_url="ws://192.168.1.55:8080/ws")
        self.assertEqual(ctx.exception.code, "CCB1_URL_INSECURE")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            TransportCandidate(kind="relay", http_url="http://relay.example.invalid")
        self.assertEqual(ctx.exception.code, "CCB1_URL_INSECURE")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            TransportCandidate(kind="relay", ws_url="wss://user:pw@example.com/ws")
        self.assertEqual(ctx.exception.code, "CCB1_URL_INVALID")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            TransportCandidate(kind="relay", ws_url="wss://relay.example.invalid/ws#frag")
        self.assertEqual(ctx.exception.code, "CCB1_URL_INVALID")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            TransportCandidate(kind="relay", ws_url="wss://relay.example.invalid/ws", spki_pin_sha256="BAD")
        self.assertEqual(ctx.exception.code, "CCB1_PIN_INVALID")

    def test_redaction_banners_and_tunnel_spec_env(self) -> None:
        fake_bearer = "sample" + "tok" + "123"
        fake_hex = "abcd" * 5
        dirty = f"failed wss://secret.example.invalid:8443/ws?q=1 10.20.30.40 Bearer {fake_bearer} {fake_hex}"
        clean = scrub_transport_detail(dirty)
        for leaked in ("secret.example.invalid", "q=1", "10.20.30.40", fake_bearer, fake_hex[:16]):
            self.assertNotIn(leaked, clean)

        self.assertEqual(classify_transport_error(TimeoutError("timed out")), "TCP timeout")
        self.assertEqual(classify_transport_error(ConnectionRefusedError("refused")), "connection refused")
        self.assertEqual(classify_transport_error(ssl.SSLError("bad cert")), "TLS error")
        self.assertEqual(format_transport_banner(active_kind="relay", connected=True), "Connected · Relay")
        self.assertEqual(format_transport_banner(active_kind="tunnel", connected=True), "Connected · Tunnel")
        self.assertEqual(format_transport_banner(active_kind="lan", connected=True), "Connected · LAN")
        self.assertEqual(
            format_transport_banner(failed_kind="relay", error_kind="TCP timeout", next_kind="tunnel"),
            "Relay TCP timeout · trying Tunnel",
        )
        self.assertEqual(
            format_transport_banner(failed_kind="tunnel", error_kind="TLS error", next_kind="lan"),
            "Tunnel TLS error · trying LAN",
        )
        self.assertEqual(
            format_transport_banner(failed_kind="relay", error_kind="TCP timeout"),
            "Offline · Relay TCP timeout",
        )

        env_name = "TEST_CHAOS_TUNNEL_" + "VAR"
        spec = CloudflareTunnelSpec(
            enabled=True,
            named_tunnel_http_url="https://tunnel.example.invalid",
            tunnel_token_env=env_name,
        )
        with mock.patch.dict(os.environ, {env_name: "env-only-val"}, clear=False):
            self.assertEqual(spec.resolve_token(), "env-only-val")
            cand = spec.to_candidate()
            self.assertIsNotNone(cand)
            self.assertEqual(cand.kind, "tunnel")


class TestLanEndpointAndFailoverE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = secrets.token_hex(24)

    def test_lan_endpoint_auth_and_bind_guard(self) -> None:
        with self.assertRaises(BindRefused):
            preflight_bind("0.0.0.0", authenticated=False)
        with self.assertRaises(cc.ChaosSecurityError):
            LanDirectRelayEndpoint(host="127.0.0.1", port=0, relay_secret="short")

        with LanDirectRelayEndpoint(
            host="127.0.0.1",
            port=0,
            relay_secret=self.secret,
            rpc_handler=lambda p: {"ok": True, "transport": "lan", "cmd": p.get("cmd")},
        ) as ep:
            # Unauthenticated -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{ep.base_url}/healthz", timeout=2.0)
            self.assertEqual(ctx.exception.code, 401)

            # Wrong secret -> 401
            bad_req = urllib.request.Request(
                f"{ep.base_url}/healthz",
                headers={"Authorization": "Bearer " + ("0" * 24)},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=2.0)
            self.assertEqual(ctx.exception.code, 401)

            # Valid secret -> 200 on /healthz, /devices/heartbeat, /rpc
            good_req = urllib.request.Request(
                f"{ep.base_url}/healthz",
                headers={"Authorization": f"Bearer {self.secret}"},
            )
            with urllib.request.urlopen(good_req, timeout=2.0) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            rpc_res = ccc._http_json(
                "POST",
                f"{ep.base_url}/rpc",
                self.secret,
                payload={"cmd": "ping"},
                timeout=2.0,
            )
            self.assertTrue(rpc_res["ok"])
            self.assertEqual(rpc_res["cmd"], "ping")

    def test_e2e_daemon_heartbeat_and_client_failover_from_blackhole(self) -> None:
        blackhole = _BlackholeTcpServer()
        blackhole.start()
        try:
            with LanDirectRelayEndpoint(
                host="127.0.0.1",
                port=0,
                relay_secret=self.secret,
                rpc_handler=lambda p: {"ok": True, "transport": "lan", "echo_cmd": p.get("cmd")},
            ) as lan_ep:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    secrets_dir = root / "secrets"
                    bus_root = root / "bus"
                    ws_root = root / "workspace"
                    secrets_dir.mkdir(mode=0o700)
                    ws_root.mkdir(mode=0o700)
                    vault = cc.generate_owner_vault(secrets_dir)
                    reg = DeviceRegistry(vault)
                    reg.enroll_device(
                        nickname="desk-358",
                        slot="desktop",
                        platform="linux",
                        device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
                    )
                    daemon = cdd.StandaloneDesktopDaemon(
                        nickname="desk-358",
                        secrets_dir=secrets_dir,
                        bus_root=bus_root,
                        workspace_roots=[ws_root],
                        relay_url=blackhole.http_url,
                        relay_secret=self.secret,
                        mock_backend=True,
                        allow_pure_python_test_crypto=True,
                    )
                    try:
                        daemon.heartbeat_timeout_s = 0.25
                        daemon.failover.set_candidates(
                            [
                                TransportCandidate(kind="relay", http_url=blackhole.http_url, priority=0),
                                TransportCandidate(kind="lan", http_url=lan_ep.base_url, priority=2),
                            ]
                        )
                        banners: list[str] = []
                        orig_rec_fail = daemon.failover.record_failure

                        def _capture_fail(*args, **kwargs):
                            b = orig_rec_fail(*args, **kwargs)
                            banners.append(b)
                            return b

                        daemon.failover.record_failure = _capture_fail  # type: ignore[method-assign]
                        hb = daemon.send_heartbeat_once()
                        self.assertTrue(hb.get("ok"), hb)
                        self.assertEqual(hb.get("transport"), "lan")
                        self.assertEqual(daemon.active_transport, "lan")
                        self.assertEqual(daemon.transport_banner, "Connected · LAN")
                        self.assertTrue(any(b == "Relay TCP timeout · trying LAN" for b in banners), banners)

                        tel = daemon.memory_and_buffer_telemetry()
                        self.assertEqual(tel["transport_mode"], "lan")
                        self.assertEqual(tel["transport_banner"], "Connected · LAN")
                        self.assertEqual(tel["failover_candidates_count"], 2)
                    finally:
                        daemon.close_clients()

                # Client E2E failover from blackholed primary relay to live LAN endpoint
                client_ctrl = MultiTransportFailoverController(
                    build_transport_candidates_from_urls(
                        relay_http_url=blackhole.http_url,
                        lan_http_url=lan_ep.base_url,
                    )
                )
                cli_res = ccc._http_json(
                    "POST",
                    f"{blackhole.http_url}/rpc",
                    self.secret,
                    payload={"cmd": "ping"},
                    timeout=0.35,
                    failover=client_ctrl,
                )
                self.assertTrue(cli_res.get("ok"))
                self.assertEqual(cli_res.get("echo_cmd"), "ping")
                cli_status = ccc.get_last_transport_status()
                self.assertEqual(cli_status["transport_mode"], "lan")
                self.assertEqual(cli_status["transport_banner"], "Connected · LAN")
        finally:
            blackhole.stop()

    def test_e2e_ws_client_failover_from_blackhole_to_tunnel(self) -> None:
        blackhole = _BlackholeTcpServer()
        blackhole.start()
        try:
            async def _run() -> tuple[str, bool, list[str]]:
                authed_event = asyncio.Event()
                client_connected_event = asyncio.Event()
                close_server_conn = asyncio.Event()
                banners: list[str] = []

                async def _ws_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                    try:
                        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
                        lines = raw_hdr.decode("iso-8859-1").split("\r\n")
                        hdrs = {}
                        for ln in lines[1:]:
                            if ":" in ln:
                                k, v = ln.split(":", 1)
                                hdrs[k.strip().lower()] = v.strip()
                        ws_key = hdrs["sec-websocket-key"]
                        accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
                        resp = (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        writer.write(resp.encode("ascii"))
                        await writer.drain()
                        nonce = secrets.token_hex(16)
                        writer.write(_ws_server_encode_text(json.dumps({"type": "challenge", "nonce": nonce})))
                        await writer.drain()
                        auth_msg = await _ws_server_read_client_json(reader)
                        expected = hmac.new(self.secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
                        if hmac.compare_digest(str(auth_msg.get("hmac", "")), expected):
                            writer.write(
                                _ws_server_encode_text(
                                    json.dumps({"type": "authed", "nickname": "desk-ws-358", "device_id": "slot:desktop:desk-ws-358"})
                                )
                            )
                            await writer.drain()
                            authed_event.set()
                        await asyncio.wait_for(close_server_conn.wait(), timeout=3.0)
                    finally:
                        writer.close()

                server = await asyncio.start_server(_ws_handler, "127.0.0.1", 0)
                ws_port = server.sockets[0].getsockname()[1]
                tunnel_ws_url = f"ws://127.0.0.1:{ws_port}/ws"
                try:
                    with tempfile.TemporaryDirectory() as td:
                        root = Path(td)
                        secrets_dir = root / "secrets"
                        bus_root = root / "bus"
                        ws_root = root / "workspace"
                        secrets_dir.mkdir(mode=0o700)
                        ws_root.mkdir(mode=0o700)
                        vault = cc.generate_owner_vault(secrets_dir)
                        reg = DeviceRegistry(vault)
                        reg.enroll_device(
                            nickname="desk-ws-358",
                            slot="desktop",
                            platform="linux",
                            device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
                        )
                        daemon = cdd.StandaloneDesktopDaemon(
                            nickname="desk-ws-358",
                            secrets_dir=secrets_dir,
                            bus_root=bus_root,
                            workspace_roots=[ws_root],
                            relay_ws_url=blackhole.ws_url,
                            relay_secret=self.secret,
                            mock_backend=True,
                            allow_pure_python_test_crypto=True,
                        )
                        try:
                            daemon.ws_connect_timeout_s = 0.25
                            daemon.failover.set_candidates(
                                [
                                    TransportCandidate(kind="relay", ws_url=blackhole.ws_url, priority=0),
                                    TransportCandidate(kind="tunnel", ws_url=tunnel_ws_url, priority=1),
                                ]
                            )
                            orig_rec_fail = daemon.failover.record_failure
                            orig_rec_conn = daemon.failover.record_connected
                            loop = asyncio.get_running_loop()

                            def _capture_fail(*args, **kwargs):
                                b = orig_rec_fail(*args, **kwargs)
                                banners.append(b)
                                return b

                            def _capture_conn(*args, **kwargs):
                                b = orig_rec_conn(*args, **kwargs)
                                loop.call_soon_threadsafe(client_connected_event.set)
                                return b

                            daemon.failover.record_failure = _capture_fail  # type: ignore[method-assign]
                            daemon.failover.record_connected = _capture_conn  # type: ignore[method-assign]
                            client = cdd.DesktopRelayWsClient(
                                daemon,
                                relay_ws_url=blackhole.ws_url,
                                relay_secret=self.secret,
                                backoff_schedule_s=(0.05,),
                                failover=daemon.failover,
                            )
                            stop_ev = asyncio.Event()
                            task = asyncio.create_task(client.run_forever(stop_ev))
                            try:
                                await asyncio.wait_for(authed_event.wait(), timeout=3.0)
                                await asyncio.wait_for(client_connected_event.wait(), timeout=3.0)
                                return daemon.transport_banner, client.connected, banners
                            finally:
                                close_server_conn.set()
                                stop_ev.set()
                                await client.close()
                                await asyncio.wait_for(task, timeout=2.0)
                        finally:
                            daemon.close_clients()
                finally:
                    server.close()
                    await server.wait_closed()

            banner, connected, fail_banners = asyncio.run(_run())
            self.assertTrue(connected)
            self.assertEqual(banner, "Connected · Tunnel")
            self.assertTrue(any(b == "Relay TCP timeout · trying Tunnel" for b in fail_banners), fail_banners)
        finally:
            blackhole.stop()


class TestCompanionUiAndIosContractParity(unittest.TestCase):
    def test_companion_ui_doctor_transport_banner_parity(self) -> None:
        secret = secrets.token_hex(24)
        with LanDirectRelayEndpoint(host="127.0.0.1", port=0, relay_secret=secret) as lan_ep:
            backend = dcu.CompanionBackend(relay_url=lan_ep.base_url, relay_secret=secret)
            doc = backend.get_doctor()
            self.assertEqual(doc["transport_mode"], "lan")
            self.assertEqual(doc["transport_banner"], "Connected · LAN")
            self.assertNotIn(secret, json.dumps(doc))
            self.assertNotIn("127.0.0.1", doc["transport_banner"])

        standalone = dcu.DesktopCompanionServer()
        port = standalone.start()
        try:
            tok = standalone._bootstrap_token
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/auth/session",
                data=json.dumps({"token": tok}).encode("utf-8"),
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "X-Chaos-CSRF": "1",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
            doc_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/doctor",
                headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie},
            )
            with urllib.request.urlopen(doc_req, timeout=2.0) as resp:
                doc = json.loads(resp.read().decode("utf-8"))
            self.assertIn("transport_mode", doc)
            self.assertIn("transport_banner", doc)
        finally:
            standalone.stop()

        html = dcu.render_html()
        js = dcu.render_js()
        self.assertIn('id="doc-transport"', html)
        self.assertIn('id="conn-pill"', html)
        self.assertIn("doc-transport", js)
        self.assertNotIn("innerHTML", js)

    def test_ios_swift_transport_persistence_contract_parity(self) -> None:
        swift_path = (
            REPO_ROOT
            / "ios-companion-app"
            / "ChaosControlIOS"
            / "Transport"
            / "ChaosTransportPersistenceContract.swift"
        )
        self.assertTrue(swift_path.is_file())
        text = swift_path.read_text(encoding="utf-8")
        for required in (
            "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
            "NWPathMonitor",
            "handleScenePhaseChange(_ phase: ScenePhase)",
            "BGAppRefreshTask",
            "BGTaskScheduler.shared.register(",
            "forTaskWithIdentifier:",
            "errSecInteractionNotAllowed",
            "errSecNotAvailable",
            "errSecAuthFailed",
            "MAX_APPROVALS: Int = 1",
            "MID_RUN_APPROVALS_ALLOWED: Int = 0",
            "POST_RUN_APPROVALS_ALLOWED: Int = 0",
            "ChaosKeychainVaultStore",
            "ChaosNetworkReconnectCoordinator",
            "ChaosMultiTransportFailover",
            "CCB1.",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("{"), text.count("}"))
        # SecItemDelete may ONLY appear in explicitlyClearForUserUnpair
        self.assertEqual(text.count("SecItemDelete"), 1)
        idx_clear = text.index("func explicitlyClearForUserUnpair")
        idx_del = text.index("SecItemDelete")
        self.assertGreater(idx_del, idx_clear)

    def test_client_decodes_hex_vault_ccb1_and_no_blind_retry_on_post_send_mutation(self) -> None:
        master_key = secrets.token_bytes(32)
        owner_hash = "b" * 64
        beacon = encode_ccb1_beacon(
            e2ee_master_key=master_key,
            owner_hash=owner_hash,
            device_nickname="Lab",
            transports=[
                TransportCandidate(kind="tunnel", ws_url="wss://tunnel.example.com/ws", http_url="https://tunnel.example.com", priority=5),
            ],
        )
        self.assertNotIn("CCB1.", scrub_transport_detail(f"err {beacon}"))

        with tempfile.TemporaryDirectory() as td:
            vault_path = Path(td) / "mobile_pairing_vault_v2.json"
            vault_path.write_text(
                json.dumps(
                    {
                        "relay_http_url": "https://relay.example.com",
                        "e2ee_master_key_hex": master_key.hex(),
                        "owner_hash": owner_hash,
                        "ccb1_beacon": beacon,
                    }
                ),
                encoding="utf-8",
            )
            cands = ccc._load_transport_candidates(str(vault_path))
            self.assertIn("tunnel", [c.kind for c in cands])

        # UNKNOWN_NO_RETRY: post-send TimeoutError on mutating POST must NOT blindly retry on second candidate
        ctrl = MultiTransportFailoverController(
            build_transport_candidates_from_urls(
                relay_http_url="http://127.0.0.1:18081",
                lan_http_url="http://127.0.0.1:18082",
            )
        )
        calls: list[str] = []

        def _post_send_timeout(method, url, secret, **_kw):
            calls.append(url)
            raise TimeoutError("read timed out after request sent")

        with mock.patch.object(ccc, "_http_json_single", side_effect=_post_send_timeout):
            with self.assertRaises(TimeoutError):
                ccc._http_json(
                    "POST",
                    "http://127.0.0.1:18081/rpc",
                    "a" * 32,
                    payload={"cmd": "tap", "x": 10, "y": 20},
                    failover=ctrl,
                )
        self.assertEqual(len(calls), 1, "Non-idempotent mutating POST must not blindly retry after send")

        # UNKNOWN_NO_RETRY also blocks post-send retry for blind envelopes and non-INVESTIGATE /batch bundles
        for url_suffix, req_payload in (
            ("/rpc", {"chaos_envelope_v3": {"v": 3, "ciphertext_b64": "AAAA"}}),
            ("/batch", {"steps": [{"cmd": "tap", "x": 1, "y": 2}]}),
        ):
            calls.clear()
            with mock.patch.object(ccc, "_http_json_single", side_effect=_post_send_timeout):
                with self.assertRaises(TimeoutError):
                    ccc._http_json(
                        "POST",
                        f"http://127.0.0.1:18081{url_suffix}",
                        "a" * 32,
                        payload=req_payload,
                        failover=ctrl,
                    )
            self.assertEqual(len(calls), 1, f"Post-send retry must be blocked for {url_suffix}")

        # Malformed DER cert must raise ssl.SSLError, never IndexError
        import ssl as _ssl
        with self.assertRaises(_ssl.SSLError):
            ccc._extract_cert_spki_sha256_der(b"\x30\x80\x00\x00")
        with self.assertRaises(_ssl.SSLError):
            ccc._extract_cert_spki_sha256_der(b"\x30\x10\x01")

        # Bare IPv6 and chaoscontrol:// URLs are scrubbed
        scrubbed = scrub_transport_detail("fail fe80::1 2001:db8:85a3::8a2e:370:7334 chaoscontrol://pair?secret=abcd")
        self.assertNotIn("fe80::1", scrubbed)
        self.assertNotIn("2001:db8", scrubbed)
        self.assertNotIn("chaoscontrol://", scrubbed)
        self.assertNotIn("secret=abcd", scrubbed)

    def test_zero_forbidden_cloud_domains_in_assigned_files(self) -> None:
        forbidden_suffixes = tuple(
            "." + "".join(parts)
            for parts in (
                ("on", "render", ".com"),
                ("try", "cloudflare", ".com"),
                ("fly", ".dev"),
                ("rail", "way", ".app"),
                ("work", "ers", ".dev"),
            )
        )
        assigned = (
            REPO_ROOT / "core/multi_transport_failover.py",
            REPO_ROOT / "desktop-agent/chaos_desktop_daemon.py",
            REPO_ROOT / "desktop-agent/desktop_companion_ui.py",
            REPO_ROOT / "agent-client/chaos_control_client.py",
            REPO_ROOT / "ios-companion-app/ChaosControlIOS/Transport/ChaosTransportPersistenceContract.swift",
            REPO_ROOT / "tests/test_multi_transport_failover_358.py",
        )
        for path in assigned:
            content = path.read_text(encoding="utf-8").lower()
            for suffix in forbidden_suffixes:
                self.assertNotIn(suffix, content, f"Forbidden domain {suffix} in {path}")


if __name__ == "__main__":
    unittest.main()
