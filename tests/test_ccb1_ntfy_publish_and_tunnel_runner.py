#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Behavioral unit + E2E tests for Issue #369:
  - Loopback-only relay default, --minimal-healthz, non-loopback refusal
  - CCB1. ntfy.sh topic derivation, seq, zero-leak POST publishing
  - Priority order lan -> tunnel -> relay & per-transport circuit breakers
  - Desktop WS backoff schedule, jitter bounds, error collapsing, failover
  - Cloudflare Tunnel supervisor (Quick Tunnel rotation + Named token-file 0600 guard)
  - v4-managed systemd unit protection vs legacy v1.0.0 cleanup
  - CLI setup-workstation-relay and publish-beacon subcommands
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import http.server
import importlib.util
import io
import json
import os
import random
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(REPO_ROOT), str(REPO_ROOT / "relay-server")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from core.device_registry import DeviceRegistry  # noqa: E402
from core.multi_transport_failover import (  # noqa: E402
    CCB1_DEFAULT_TUNNEL_TTL_MS,
    MultiTransportFailoverController,
    TransportCandidate,
    build_transport_candidates_from_urls,
    decode_ccb1_beacon,
    derive_ccb1_ntfy_topic,
    encode_ccb1_beacon,
    publish_ccb1_beacon,
)
from scripts import chaos_control as cli_mod  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


relay_mod = _load_mod("cc_369_relay", "relay-server/chaos_control_relay.py")
cdd = _load_mod("cc_369_daemon", "desktop-agent/chaos_desktop_daemon.py")
tunnel_mod = _load_mod("cc_369_tunnel", "scripts/chaos_control_tunnel.py")
install_svc = _load_mod("cc_369_install_svc", "desktop-agent/install_service.py")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockNtfyServer:
    """Real loopback HTTP server recording incoming POSTs for CCB1. publish tests."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        owner = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                with owner._lock:
                    owner.received.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thr = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def start(self) -> None:
        self._thr.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thr.join(timeout=2.0)

    def __enter__(self) -> "_MockNtfyServer":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


class _FakeProc:
    def __init__(self, stderr_lines: list[str]) -> None:
        self._lines = list(stderr_lines)
        self._idx = 0
        self._terminated = False
        self.stderr = self

    def __iter__(self):
        return self

    def __next__(self) -> str:
        if self._terminated or self._idx >= len(self._lines):
            raise StopIteration
        line = self._lines[self._idx]
        self._idx += 1
        time.sleep(0.05)
        return line

    def poll(self) -> int | None:
        return 0 if self._terminated else None

    def terminate(self) -> None:
        self._terminated = True

    def wait(self, timeout: float | None = None) -> int:
        self._terminated = True
        return 0

    def kill(self) -> None:
        self._terminated = True


class TestRelayHardeningAndMinimalHealthz(unittest.TestCase):
    def test_minimal_healthz_and_auth_enforcement_real_loopback(self) -> None:
        secret = secrets.token_hex(24)
        port = _free_port()

        async def _exercise() -> None:
            state = relay_mod.RelayState(secret, load_persisted_state=False, minimal_healthz=True)
            server = await asyncio.start_server(
                lambda r, w: relay_mod.handle_client(state, r, w),
                "127.0.0.1",
                port,
            )
            try:
                def _get(path: str, method: str = "GET", headers: dict[str, str] | None = None):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        method=method,
                        headers=headers or {},
                    )
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        return resp.status, resp.read().decode("utf-8")

                status, body = await asyncio.to_thread(_get, "/healthz")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body), {"ok": True})

                status_head, body_head = await asyncio.to_thread(_get, "/healthz", "HEAD")
                self.assertEqual(status_head, 200)
                self.assertEqual(body_head, "")

                # /devices must still enforce Bearer auth
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    await asyncio.to_thread(_get, "/devices")
                self.assertEqual(ctx.exception.code, 401)

                # Default RelayState keeps minimal_healthz=False for cloud relay parity
                default_state = relay_mod.RelayState(secret, load_persisted_state=False)
                self.assertFalse(default_state.minimal_healthz)
            finally:
                server.close()
                await server.wait_closed()
                await relay_mod._shutdown_relay_state(state)

        asyncio.run(_exercise())

    def test_cli_refuses_non_loopback_without_lan_tls_or_override(self) -> None:
        env = dict(os.environ)
        env["CHAOS_CONTROL_SECRET"] = secrets.token_hex(24)
        env.pop("CHAOS_RELAY_ALLOW_PUBLIC_BIND", None)
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "relay-server" / "chaos_control_relay.py"),
                "--host",
                "0.0.0.0",
                "--port",
                str(_free_port()),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Refusing non-loopback bind", proc.stderr)


class TestCcb1TopicSeqAndNtfyPublish(unittest.TestCase):
    def setUp(self) -> None:
        self.master_key = bytes.fromhex("11" * 32)
        self.owner_hash = "ab" * 32
        self.now_ms = 1_760_000_000_000

    def test_topic_derivation_byte_for_byte_and_validation(self) -> None:
        expected_hex = hmac.new(
            self.master_key,
            f"CCB1|ntfy-topic|{self.owner_hash.lower()}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        topic = derive_ccb1_ntfy_topic(self.master_key, self.owner_hash.upper())
        self.assertEqual(topic, "cc-" + expected_hex[:32])
        self.assertNotIn(self.owner_hash[:12], topic)

        with self.assertRaises(cc.ChaosSecurityError):
            derive_ccb1_ntfy_topic(b"short", self.owner_hash)
        with self.assertRaises(cc.ChaosSecurityError):
            derive_ccb1_ntfy_topic(self.master_key, "")

    def test_seq_round_trip_and_default_priority_order(self) -> None:
        self.assertEqual(CCB1_DEFAULT_TUNNEL_TTL_MS, 21_600_000)
        cands = build_transport_candidates_from_urls(
            relay_http_url="https://relay.example.invalid",
            tunnel_http_url="https://tunnel.example.invalid",
            lan_http_url="http://127.0.0.1:9443",
        )
        self.assertEqual([c.kind for c in cands], ["lan", "tunnel", "relay"])
        self.assertEqual([c.priority for c in cands], [0, 1, 2])

        token = encode_ccb1_beacon(
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash,
            device_nickname="Workstation-Private",
            transports=cands,
            ts_ms=self.now_ms,
            ttl_ms=CCB1_DEFAULT_TUNNEL_TTL_MS,
            seq=42,
        )
        decoded = decode_ccb1_beacon(
            token,
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash,
            now_ms=self.now_ms + 1000,
        )
        self.assertEqual(decoded.seq, 42)
        self.assertEqual([c.kind for c in decoded.transports], ["lan", "tunnel", "relay"])

        # Reject bool/negative seq
        with self.assertRaises(cc.ChaosSecurityError):
            encode_ccb1_beacon(
                e2ee_master_key=self.master_key,
                owner_hash=self.owner_hash,
                device_nickname="W",
                transports=cands,
                seq=True,  # type: ignore[arg-type]
            )
        with self.assertRaises(cc.ChaosSecurityError):
            encode_ccb1_beacon(
                e2ee_master_key=self.master_key,
                owner_hash=self.owner_hash,
                device_nickname="W",
                transports=cands,
                seq=-1,
            )

    def test_publish_ccb1_beacon_real_http_zero_leak(self) -> None:
        secret_host = "secret-endpoint.example.invalid"
        nick = "PrivateHostNick"
        cands = build_transport_candidates_from_urls(
            tunnel_http_url=f"https://{secret_host}",
        )
        token = encode_ccb1_beacon(
            e2ee_master_key=self.master_key,
            owner_hash=self.owner_hash,
            device_nickname=nick,
            transports=cands,
            ts_ms=int(time.time() * 1000),
            ttl_ms=CCB1_DEFAULT_TUNNEL_TTL_MS,
            seq=7,
        )
        expected_topic = derive_ccb1_ntfy_topic(self.master_key, self.owner_hash)
        with _MockNtfyServer() as srv:
            res = publish_ccb1_beacon(
                token,
                e2ee_master_key=self.master_key,
                owner_hash=self.owner_hash,
                ntfy_base_url=srv.base_url,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["topic"], expected_topic)
            self.assertEqual(len(srv.received), 1)
            rec = srv.received[0]
            self.assertEqual(rec["path"], f"/{expected_topic}")
            self.assertEqual(rec["body"], token)
            non_host_headers = {k: v for k, v in rec["headers"].items() if k != "host"}
            serialized_headers = json.dumps(non_host_headers)
            for leak in (secret_host, nick, "127.0.0.1", self.owner_hash):
                self.assertNotIn(leak, rec["body"])
                self.assertNotIn(leak, serialized_headers)
                self.assertNotIn(leak, rec["path"])

            # Refuse non-CCB1 plaintext payload
            with self.assertRaises(cc.ChaosSecurityError):
                publish_ccb1_beacon(
                    f"https://{secret_host}",
                    e2ee_master_key=self.master_key,
                    owner_hash=self.owner_hash,
                    ntfy_base_url=srv.base_url,
                )


class TestCircuitBreakersAndWsBackoff(unittest.TestCase):
    def test_per_transport_circuit_breaker_schedules(self) -> None:
        cands = build_transport_candidates_from_urls(
            lan_http_url="http://127.0.0.1:9001",
            tunnel_http_url="https://tunnel.example.invalid",
            relay_http_url="https://relay.example.invalid",
        )
        ctrl = MultiTransportFailoverController(cands)
        t0 = 1000.0

        # LAN: 2 failures -> OPEN 60s
        ctrl.record_failure("lan", TimeoutError("t"), now_mono=t0)
        self.assertEqual(ctrl.circuit_state("lan", now_mono=t0), "CLOSED")
        ctrl.record_failure("lan", TimeoutError("t"), now_mono=t0 + 1)
        self.assertEqual(ctrl.circuit_state("lan", now_mono=t0 + 1), "OPEN")
        self.assertEqual(ctrl.circuit_state("lan", now_mono=t0 + 60), "OPEN")
        self.assertEqual(ctrl.circuit_state("lan", now_mono=t0 + 61.5), "HALF_OPEN")
        ctrl.record_connected("lan")
        self.assertEqual(ctrl.circuit_state("lan", now_mono=t0 + 62), "CLOSED")

        # Tunnel: 3 failures -> OPEN 30 -> 60 -> 120 -> 300s
        ctrl.record_failure("tunnel", TimeoutError("t"), now_mono=t0)
        ctrl.record_failure("tunnel", TimeoutError("t"), now_mono=t0)
        self.assertEqual(ctrl.circuit_state("tunnel", now_mono=t0), "CLOSED")
        ctrl.record_failure("tunnel", TimeoutError("t"), now_mono=t0)
        self.assertEqual(ctrl.circuit_state("tunnel", now_mono=t0 + 29), "OPEN")
        self.assertEqual(ctrl.circuit_state("tunnel", now_mono=t0 + 30.1), "HALF_OPEN")
        ctrl.record_failure("tunnel", TimeoutError("t"), now_mono=t0 + 31)
        self.assertEqual(ctrl.circuit_state("tunnel", now_mono=t0 + 90), "OPEN")
        self.assertEqual(ctrl.circuit_state("tunnel", now_mono=t0 + 91.1), "HALF_OPEN")

        # Relay: 2 failures -> OPEN 600 -> 1800 -> 3600s
        ctrl.record_failure("relay", TimeoutError("t"), now_mono=t0)
        self.assertEqual(ctrl.circuit_state("relay", now_mono=t0), "CLOSED")
        ctrl.record_failure("relay", TimeoutError("t"), now_mono=t0)
        self.assertEqual(ctrl.circuit_state("relay", now_mono=t0 + 599), "OPEN")
        self.assertEqual(ctrl.circuit_state("relay", now_mono=t0 + 600.1), "HALF_OPEN")
        ctrl.record_failure("relay", TimeoutError("t"), now_mono=t0 + 601)
        self.assertEqual(ctrl.circuit_state("relay", now_mono=t0 + 2400), "OPEN")
        self.assertEqual(ctrl.circuit_state("relay", now_mono=t0 + 2401.1), "HALF_OPEN")

        snap = ctrl.status_snapshot()
        self.assertIn("circuit_states", snap)
        self.assertEqual(set(snap["circuit_states"].keys()), {"lan", "tunnel", "relay"})

        # Explicit cooldown_s preserves legacy exponential cooldown behavior
        legacy_ctrl = MultiTransportFailoverController(cands, cooldown_s=2.0, max_cooldown_s=10.0)
        legacy_ctrl.record_failure("relay", TimeoutError("t"), now_mono=t0)
        self.assertEqual(legacy_ctrl.circuit_state("relay", now_mono=t0), "OPEN")
        self.assertEqual(legacy_ctrl.circuit_state("relay", now_mono=t0 + 2.1), "HALF_OPEN")

    def test_ws_backoff_schedule_jitter_and_error_collapse(self) -> None:
        self.assertEqual(
            cdd._WS_BACKOFF_SCHEDULE_S,
            (1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0, 120.0),
        )
        rng = random.Random(1234)
        for attempt in range(1, 15):
            for _ in range(10):
                d = cdd._compute_ws_backoff_delay_s(cdd._WS_BACKOFF_SCHEDULE_S, attempt, rng=rng)
                self.assertGreaterEqual(d, 1.0)
                self.assertLessEqual(d, 120.0)

        # Verify real DesktopRelayWsClient collapses repeated errors to (xN) & trips relay CB after 2 failures
        dead_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_root = root / "bus"
            ws_root = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            ws_root.mkdir(mode=0o700)
            vault = cc.generate_owner_vault(secrets_dir)
            reg = DeviceRegistry(vault)
            reg.enroll_device(
                nickname="desk-cb",
                slot="desktop",
                platform="linux",
                device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
            )
            daemon = cdd.StandaloneDesktopDaemon(
                nickname="desk-cb",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url=f"http://127.0.0.1:{dead_port}",
                relay_secret=secrets.token_hex(24),
                mock_backend=True,
                allow_pure_python_test_crypto=True,
            )
            try:
                daemon.ws_connect_timeout_s = 0.25
                short_failover = MultiTransportFailoverController(
                    daemon.failover.candidates(),
                    cooldown_s=0.05,
                    max_cooldown_s=0.1,
                )
                client = cdd.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url=f"ws://127.0.0.1:{dead_port}/ws",
                    relay_secret=daemon.relay_secret,
                    backoff_schedule_s=(0.05, 0.05),
                    failover=short_failover,
                )
                calls = {"n": 0}
                stop_ev = asyncio.Event()

                async def _failing_run_once() -> None:
                    calls["n"] += 1
                    short_failover.record_failure("relay", ConnectionRefusedError("refused"))
                    client._failure_recorded_for_attempt = True
                    if calls["n"] >= 3:
                        stop_ev.set()
                    raise ConnectionRefusedError("refused")

                err_buf = io.StringIO()
                with mock.patch.object(client, "run_once", side_effect=_failing_run_once):
                    with contextlib.redirect_stderr(err_buf):
                        asyncio.run(client.run_forever(stop_ev))
                lines = [ln for ln in err_buf.getvalue().splitlines() if ln.strip()]
                self.assertEqual(len(lines), 2, lines)
                self.assertIn("(x3)", lines[1])
                self.assertEqual(short_failover.circuit_state("relay"), "OPEN")
            finally:
                daemon.close_clients()

    def test_resolve_candidates_local_relay_priority_minus_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            secrets_dir = Path(td)
            cfg_p = secrets_dir / "desktop_relay_config.json"
            cfg_p.write_text(
                json.dumps(
                    {
                        "local_relay_url": "http://127.0.0.1:10123",
                        "tunnel_http_url": "https://tunnel.example.invalid",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(cfg_p, 0o600)
            cands = cdd.resolve_desktop_transport_candidates(
                secrets_dir,
                relay_http_url="https://relay.example.invalid",
            )
            self.assertEqual([c.kind for c in cands], ["lan", "tunnel", "relay"])
            self.assertEqual(cands[0].priority, -1)
            self.assertEqual(cands[0].http_url, "http://127.0.0.1:10123")


class TestTunnelRunnerAndServiceMigration(unittest.TestCase):
    def test_quick_tunnel_rotation_publish_and_config_propagation(self) -> None:
        host_a = "quick-one" + ".trycloudflare" + ".com"
        host_b = "quick-two" + ".trycloudflare" + ".com"
        secret_tok = "tok-" + secrets.token_hex(8)

        with tempfile.TemporaryDirectory() as td, _MockNtfyServer() as ntfy:
            secrets_dir = Path(td)
            vault = cc.generate_owner_vault(secrets_dir)
            e2ee_key = bytes(vault["e2ee_master_key"])
            (secrets_dir / "mobile_pairing_vault_v2.json").write_text(
                json.dumps(
                    {
                        "owner_hash": vault["owner_hash"],
                        "e2ee_master_key_hex": vault["e2ee_master_key_hex"],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(secrets_dir / "mobile_pairing_vault_v2.json", 0o600)

            fake_proc = _FakeProc(
                [
                    f"INF |  https://{host_a}  |\n",
                    f"INF |  https://{host_b}  |\n",
                ]
            )
            stop_ev = threading.Event()
            stderr_buf = io.StringIO()

            def _stop_after_two() -> None:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if len(ntfy.received) >= 2:
                        stop_ev.set()
                        return
                    time.sleep(0.05)
                stop_ev.set()

            stopper = threading.Thread(target=_stop_after_two, daemon=True)
            stopper.start()
            with contextlib.redirect_stderr(stderr_buf):
                rc = tunnel_mod.run_tunnel_supervisor(
                    secrets_dir=secrets_dir,
                    local_port=10000,
                    mode="quick",
                    ntfy_base_url=ntfy.base_url,
                    refresh_interval_s=3600.0,
                    stop_event=stop_ev,
                    popen_factory=lambda *a, **k: fake_proc,
                )
            stopper.join(timeout=2.0)
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(len(ntfy.received), 2)

            # Zero plaintext URLs or tokens in logs
            logs = stderr_buf.getvalue()
            self.assertNotIn(host_a, logs)
            self.assertNotIn(host_b, logs)
            self.assertNotIn(secret_tok, logs)

            # Decode both published beacons and verify monotonic seq
            d1 = decode_ccb1_beacon(ntfy.received[0]["body"], e2ee_master_key=e2ee_key, owner_hash=vault["owner_hash"])
            d2 = decode_ccb1_beacon(ntfy.received[1]["body"], e2ee_master_key=e2ee_key, owner_hash=vault["owner_hash"])
            self.assertEqual(d1.seq, 1)
            self.assertEqual(d2.seq, 2)
            self.assertEqual(d1.ttl_ms, CCB1_DEFAULT_TUNNEL_TTL_MS)
            self.assertEqual(d2.transports[0].http_url, f"https://{host_b}")

            desk_cfg = json.loads((secrets_dir / "desktop_relay_config.json").read_text(encoding="utf-8"))
            self.assertEqual(desk_cfg["tunnel_http_url"], f"https://{host_b}")
            self.assertEqual(desk_cfg["ccb1_seq"], 2)
            mv_cfg = json.loads((secrets_dir / "mobile_pairing_vault_v2.json").read_text(encoding="utf-8"))
            self.assertEqual(mv_cfg["tunnel_http_url"], f"https://{host_b}")
            self.assertEqual(mv_cfg["ccb1_seq"], 2)

    def test_named_tunnel_token_file_0600_and_symlink_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            synthetic_tok = "named-tok-" + secrets.token_hex(8)
            tf_bad = root / "bad.tok"
            tf_bad.write_text(f"{synthetic_tok}\n", encoding="utf-8")
            os.chmod(tf_bad, 0o644)
            with self.assertRaises(PermissionError):
                tunnel_mod.build_cloudflared_command(mode="named", token_file=tf_bad)

            tf_good = root / "good.tok"
            tf_good.write_text(f"{synthetic_tok}\n", encoding="utf-8")
            os.chmod(tf_good, 0o600)
            cmd = tunnel_mod.build_cloudflared_command(mode="named", token_file=tf_good)
            self.assertIn("--token-file", cmd)
            self.assertNotIn(synthetic_tok, " ".join(cmd))

            tf_link = root / "link.tok"
            tf_link.symlink_to(tf_good)
            with self.assertRaises(PermissionError):
                tunnel_mod.build_cloudflared_command(mode="named", token_file=tf_link)

    def test_v4_managed_units_preserved_while_legacy_v1_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            unit_dir = fake_home / ".config" / "systemd" / "user"
            secrets_dir = fake_home / ".chaos-control" / "secrets"
            unit_dir.mkdir(parents=True)
            secrets_dir.mkdir(parents=True, mode=0o700)

            secret = secrets.token_hex(24)
            res = install_svc.write_workstation_relay_services(
                secrets_dir=secrets_dir,
                relay_secret=secret,
                port=10042,
                unit_dir=unit_dir,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(stat.S_IMODE(os.lstat(res["env_file"]).st_mode), 0o600)
            relay_unit_text = Path(res["relay_unit_path"]).read_text(encoding="utf-8")
            self.assertNotIn(secret, relay_unit_text)
            self.assertIn("--host 127.0.0.1 --port 10042 --minimal-healthz", relay_unit_text)
            self.assertIn(install_svc.V4_MANAGED_UNIT_MARKER, relay_unit_text)

            # v4-managed units MUST NOT be detected or deleted as legacy v1
            det = install_svc.detect_legacy_v1_artifacts(home_dir=fake_home)
            self.assertFalse(det["detected"], det)
            mig = install_svc.migrate_legacy_v1_artifacts(home_dir=fake_home, run_systemctl=False)
            self.assertEqual(mig["removed_units"], [])
            self.assertTrue(Path(res["relay_unit_path"]).is_file())
            self.assertTrue(Path(res["tunnel_unit_path"]).is_file())

            # Legacy v1.0.0 chaos-control.service (without marker) MUST still be detected & removed
            legacy_unit = unit_dir / "chaos-control.service"
            legacy_unit.write_text("[Unit]\nDescription=Legacy v1\n", encoding="utf-8")
            det2 = install_svc.detect_legacy_v1_artifacts(home_dir=fake_home)
            self.assertTrue(det2["detected"])
            self.assertEqual(det2["unit_names"], ["chaos-control.service"])
            mig2 = install_svc.migrate_legacy_v1_artifacts(home_dir=fake_home, run_systemctl=False)
            self.assertEqual(mig2["removed_units"], [str(legacy_unit)])
            self.assertFalse(legacy_unit.exists())
            self.assertTrue(Path(res["relay_unit_path"]).is_file())

    def test_cli_setup_workstation_relay_and_publish_beacon(self) -> None:
        with tempfile.TemporaryDirectory() as td, _MockNtfyServer() as ntfy:
            root = Path(td)
            secrets_dir = root / "secrets"
            unit_dir = root / "units"
            secrets_dir.mkdir(mode=0o700)
            vault = cc.generate_owner_vault(secrets_dir)

            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                rc1 = cli_mod.main(
                    [
                        "setup-workstation-relay",
                        "--secrets-dir",
                        str(secrets_dir),
                        "--unit-dir",
                        str(unit_dir),
                        "--port",
                        "10099",
                        "--tunnel-url",
                        "https://tunnel.example.invalid",
                    ]
                )
            self.assertEqual(rc1, 0)
            out1 = json.loads(buf1.getvalue())
            self.assertTrue(out1["ok"])
            self.assertEqual(out1["local_relay_url"], "http://127.0.0.1:10099")

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli_mod.main(
                    [
                        "publish-beacon",
                        "--secrets-dir",
                        str(secrets_dir),
                        "--ntfy-url",
                        ntfy.base_url,
                        "--print-beacon",
                    ]
                )
            self.assertEqual(rc2, 0)
            out2 = json.loads(buf2.getvalue())
            self.assertTrue(out2["ok"])
            self.assertEqual(out2["seq"], 1)
            self.assertTrue(out2["beacon"].startswith("CCB1."))
            self.assertEqual(len(ntfy.received), 1)

            decoded = decode_ccb1_beacon(
                ntfy.received[0]["body"],
                e2ee_master_key=bytes(vault["e2ee_master_key"]),
                owner_hash=vault["owner_hash"],
            )
            self.assertEqual(decoded.seq, 1)


class TestR1AdversarialReviewFixes(unittest.TestCase):
    def test_tunnel_supervisor_backs_off_on_publish_failure_and_resets_on_rotation(self) -> None:
        host_a = "backoff-one" + ".trycloudflare" + ".com"
        host_b = "backoff-two" + ".trycloudflare" + ".com"

        with tempfile.TemporaryDirectory() as td:
            secrets_dir = Path(td)
            cc.generate_owner_vault(secrets_dir)

            attempts: list[tuple[float, str]] = []
            allow_host_b = threading.Event()
            stop_ev = threading.Event()

            class _ControlledProc:
                def __init__(self) -> None:
                    self._idx = 0
                    self._done = False
                    self.stderr = self

                def __iter__(self):
                    return self

                def __next__(self) -> str:
                    if self._done:
                        raise StopIteration
                    if self._idx == 0:
                        self._idx = 1
                        return f"INF |  https://{host_a}  |\n"
                    if self._idx == 1:
                        allow_host_b.wait(timeout=5.0)
                        if self._done:
                            raise StopIteration
                        self._idx = 2
                        return f"INF |  https://{host_b}  |\n"
                    stop_ev.wait(timeout=5.0)
                    raise StopIteration

                def poll(self) -> int | None:
                    return 0 if self._done else None

                def terminate(self) -> None:
                    self._done = True
                    allow_host_b.set()

                def wait(self, timeout: float | None = None) -> int:
                    self._done = True
                    return 0

                def kill(self) -> None:
                    self._done = True

            def _flaky_publish(token: str, **_kwargs: Any) -> dict[str, Any]:
                now = time.monotonic()
                label = "b" if allow_host_b.is_set() else "a"
                attempts.append((now, label))
                if label == "a":
                    raise cc.ChaosSecurityError("CCB1_PUBLISH_FAILED", "simulated HTTP 429")
                stop_ev.set()
                return {"ok": True, "http_status": 200}

            def _driver() -> None:
                # Wait long enough that a 1 Hz storm would fire 2-3 times,
                # while backoff_base=0.6s (+/-20% => >=0.48s) allows only 1-2 attempts
                # and strictly spaces attempt 2 after attempt 1.
                time.sleep(0.35)
                count_during_first_backoff = len([x for x in attempts if x[1] == "a"])
                self.assertEqual(count_during_first_backoff, 1, f"retry storm detected: {attempts}")
                # Wait for first backoff to elapse and second failure to trigger 2x backoff
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and len([x for x in attempts if x[1] == "a"]) < 2:
                    time.sleep(0.02)
                self.assertEqual(len([x for x in attempts if x[1] == "a"]), 2, attempts)
                # Rotating to host_b must reset backoff and publish immediately
                allow_host_b.set()

            driver = threading.Thread(target=_driver, daemon=True)
            driver.start()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc = tunnel_mod.run_tunnel_supervisor(
                    secrets_dir=secrets_dir,
                    local_port=10000,
                    mode="quick",
                    refresh_interval_s=3600.0,
                    failure_backoff_base_s=0.6,
                    stop_event=stop_ev,
                    publish_fn=_flaky_publish,
                    popen_factory=lambda *a, **k: _ControlledProc(),
                )
            driver.join(timeout=2.0)
            self.assertEqual(rc, 0)
            a_times = [t for t, lbl in attempts if lbl == "a"]
            b_times = [t for t, lbl in attempts if lbl == "b"]
            self.assertEqual(len(a_times), 2, attempts)
            self.assertGreaterEqual(a_times[1] - a_times[0], 0.45, attempts)
            self.assertGreaterEqual(len(b_times), 1, attempts)
            # host_b should publish well before the 2x backoff (~1.2s) would expire
            self.assertLess(b_times[0] - a_times[1], 0.9, attempts)

    def test_ws_client_e2e_failover_from_dead_port_to_live_loopback_relay(self) -> None:
        dead_port = _free_port()
        live_port = _free_port()
        secret = secrets.token_hex(24)

        async def _exercise() -> None:
            state = relay_mod.RelayState(secret, load_persisted_state=False, minimal_healthz=True)
            server = await asyncio.start_server(
                lambda r, w: relay_mod.handle_client(state, r, w),
                "127.0.0.1",
                live_port,
            )
            try:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    secrets_dir = root / "secrets"
                    bus_root = root / "bus"
                    ws_root = root / "ws"
                    secrets_dir.mkdir(mode=0o700)
                    ws_root.mkdir(mode=0o700)
                    vault = cc.generate_owner_vault(secrets_dir)
                    reg = DeviceRegistry(vault)
                    reg.enroll_device(
                        nickname="desk-e2e",
                        slot="desktop",
                        platform="linux",
                        device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
                    )
                    daemon = cdd.StandaloneDesktopDaemon(
                        nickname="desk-e2e",
                        secrets_dir=secrets_dir,
                        bus_root=bus_root,
                        workspace_roots=[ws_root],
                        relay_url=f"http://127.0.0.1:{live_port}",
                        relay_secret=secret,
                        mock_backend=True,
                        allow_pure_python_test_crypto=True,
                    )
                    try:
                        daemon.ws_connect_timeout_s = 0.5
                        cands = (
                            TransportCandidate(
                                kind="lan",
                                ws_url=f"ws://127.0.0.1:{dead_port}/ws",
                                http_url=f"http://127.0.0.1:{dead_port}",
                                priority=-1,
                            ),
                            TransportCandidate(
                                kind="relay",
                                ws_url=f"ws://127.0.0.1:{live_port}/ws",
                                http_url=f"http://127.0.0.1:{live_port}",
                                priority=2,
                            ),
                        )
                        failover = MultiTransportFailoverController(cands)
                        daemon.failover = failover
                        client = cdd.DesktopRelayWsClient(
                            daemon,
                            relay_ws_url=f"ws://127.0.0.1:{live_port}/ws",
                            relay_secret=secret,
                            backoff_schedule_s=(0.05, 0.05),
                            failover=failover,
                        )
                        stop_ev = asyncio.Event()

                        async def _watch_connected() -> None:
                            deadline = time.monotonic() + 5.0
                            while time.monotonic() < deadline:
                                if client.connected and daemon._ws_connected:
                                    stop_ev.set()
                                    if client._writer is not None:
                                        client._writer.close()
                                    return
                                await asyncio.sleep(0.05)
                            stop_ev.set()

                        watcher = asyncio.create_task(_watch_connected())
                        with contextlib.redirect_stderr(io.StringIO()):
                            await asyncio.wait_for(client.run_forever(stop_ev), timeout=6.0)
                        await watcher

                        snap = failover.status_snapshot()
                        self.assertEqual(snap["transport_mode"], "relay")
                        self.assertTrue(snap["connected"])
                        self.assertGreaterEqual(failover._failures.get("lan", 0), 1)
                        self.assertEqual(failover._failures.get("relay", 0), 0)
                    finally:
                        daemon.close_clients()
            finally:
                server.close()
                await server.wait_closed()
                await relay_mod._shutdown_relay_state(state)

        asyncio.run(_exercise())

    def test_send_heartbeat_once_skips_when_all_circuits_open(self) -> None:
        live_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_root = root / "bus"
            ws_root = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            ws_root.mkdir(mode=0o700)
            vault = cc.generate_owner_vault(secrets_dir)
            reg = DeviceRegistry(vault)
            reg.enroll_device(
                nickname="desk-open-cb",
                slot="desktop",
                platform="linux",
                device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
            )
            daemon = cdd.StandaloneDesktopDaemon(
                nickname="desk-open-cb",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url=f"http://127.0.0.1:{live_port}",
                relay_secret=secrets.token_hex(24),
                mock_backend=True,
                allow_pure_python_test_crypto=True,
            )
            try:
                cands = build_transport_candidates_from_urls(
                    relay_http_url=f"http://127.0.0.1:{live_port}",
                )
                ctrl = MultiTransportFailoverController(cands)
                now = time.monotonic()
                ctrl.record_failure("relay", TimeoutError("t1"), now_mono=now)
                ctrl.record_failure("relay", TimeoutError("t2"), now_mono=now)
                self.assertEqual(ctrl.circuit_state("relay", now_mono=now), "OPEN")
                fails_before = ctrl._failures.get("relay", 0)
                cooldown_before = ctrl._cooldown_until.get("relay", 0.0)
                trips_before = ctrl._cb_trips.get("relay", 0)
                daemon.failover = ctrl

                with mock.patch.object(cdd, "_open_heartbeat_request") as mocked_open:
                    res = daemon.send_heartbeat_once()

                mocked_open.assert_not_called()
                self.assertFalse(res["ok"])
                self.assertTrue(res["skipped"])
                self.assertEqual(res["error"], "All transport circuits open")
                # Relay failure count, trip count & cooldown must NOT escalate when skipped
                self.assertEqual(ctrl._failures.get("relay", 0), fails_before)
                self.assertEqual(ctrl._cb_trips.get("relay", 0), trips_before)
                self.assertEqual(ctrl._cooldown_until.get("relay", 0.0), cooldown_before)
                self.assertEqual(ctrl.circuit_state("relay"), "OPEN")
            finally:
                daemon.close_clients()

    def test_cmd_setup_workstation_relay_rejects_invalid_and_insecure_urls(self) -> None:
        bad_urls = [
            "http://evil.example.com",
            "ws://evil.example.com/ws",
            "ftp://bad.example.com",
            "https://user:pass@example.com",
            "https://tunnel.example.invalid#frag",
            "https://tunnel.example.invalid:99999",
        ]
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                secrets_dir = root / "secrets"
                unit_dir = root / "units"
                with self.assertRaises(SystemExit) as ctx:
                    cli_mod.main(
                        [
                            "setup-workstation-relay",
                            "--secrets-dir",
                            str(secrets_dir),
                            "--unit-dir",
                            str(unit_dir),
                            "--tunnel-url",
                            bad_url,
                        ]
                    )
                self.assertNotEqual(ctx.exception.code, 0)
                self.assertFalse((secrets_dir / "desktop_relay_config.json").exists())
                self.assertFalse((unit_dir / "chaos-control-relay.service").exists())

    def test_local_relay_url_rejects_userinfo_fragment_and_invalid_port(self) -> None:
        bad_local = [
            "http://user:pass@127.0.0.1:10123",
            "http://127.0.0.1:10123#frag",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:0",
        ]
        for bad_url in bad_local:
            with self.subTest(bad_url=bad_url), tempfile.TemporaryDirectory() as td:
                secrets_dir = Path(td)
                cfg_p = secrets_dir / "desktop_relay_config.json"
                cfg_p.write_text(
                    json.dumps({"local_relay_url": bad_url}),
                    encoding="utf-8",
                )
                os.chmod(cfg_p, 0o600)
                cands = cdd.resolve_desktop_transport_candidates(
                    secrets_dir,
                    relay_http_url="https://relay.example.invalid",
                )
                self.assertEqual([c.kind for c in cands], ["relay"])

    def test_token_file_uid_check_and_relay_secret_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "good.tok"
            tf.write_text("secret-token\n", encoding="utf-8")
            os.chmod(tf, 0o600)
            if os.name == "posix":
                with mock.patch("os.getuid", return_value=os.lstat(tf).st_uid + 1):
                    with self.assertRaises(PermissionError):
                        tunnel_mod.validate_tunnel_token_file(tf)

            bad_secrets = [
                "a" * 31 + " ",
                "a" * 20 + '"' + "b" * 20,
                "a" * 20 + "'" + "b" * 20,
                "a" * 20 + "\\" + "b" * 20,
                "a" * 20 + "%" + "b" * 20,
                "a" * 20 + "$" + "b" * 20,
                "a" * 20 + "\t" + "b" * 20,
            ]
            for bad_sec in bad_secrets:
                with self.subTest(bad_sec=bad_sec):
                    with self.assertRaises(ValueError):
                        install_svc.write_workstation_relay_services(
                            secrets_dir=Path(td) / "secrets",
                            relay_secret=bad_sec,
                            unit_dir=Path(td) / "units",
                        )


    def test_r2_desktop_daemon_vault_ccb1_open_ws_wait_tunnel_pin_and_url_anchor(self) -> None:
        # 1. StandaloneDesktopDaemon loads CCB1 beacon from real vault (e2ee_master_key bytes)
        #    and starts WS/heartbeat even when only local_relay_url / ccb1_beacon is configured.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_root = root / "bus"
            ws_root = root / "ws"
            ws_root.mkdir()
            vault = cc.generate_owner_vault(secrets_dir)
            owner_hash = str(vault["owner_hash"])
            e2ee_key = bytes(vault["e2ee_master_key"])
            reg = cdd.DeviceRegistry(vault)
            reg.enroll_device(
                slot="desktop",
                nickname="r2desk",
                platform="linux",
                device_spki_b64=base64.b64encode(cc.generate_p256_keypair()[1]).decode("ascii"),
            )
            beacon = encode_ccb1_beacon(
                e2ee_master_key=e2ee_key,
                owner_hash=owner_hash,
                device_nickname="r2desk",
                transports=[
                    TransportCandidate(
                        kind="tunnel",
                        ws_url="wss://tunnel-r2.example.invalid/ws",
                        http_url="https://tunnel-r2.example.invalid",
                        priority=1,
                    ),
                ],
                seq=7,
                ttl_ms=CCB1_DEFAULT_TUNNEL_TTL_MS,
            )
            cfg_p = secrets_dir / "desktop_relay_config.json"
            cfg_p.write_text(
                json.dumps({"ccb1_beacon": beacon}),
                encoding="utf-8",
            )
            os.chmod(cfg_p, 0o600)
            daemon = cdd.StandaloneDesktopDaemon(
                nickname="r2desk",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                relay_url="",
                relay_secret="a" * 32,
                mock_backend=True,
                allow_pure_python_test_crypto=True,
            )
            try:
                kinds = [c.kind for c in daemon.failover.candidates()]
                self.assertEqual(kinds, ["tunnel"])
                self.assertEqual(daemon._effective_initial_ws_url(), "wss://tunnel-r2.example.invalid/ws")

                # 2. _verify_peer_pin applies relay_spki_pins ONLY to relay, never unpinned tunnel
                ws_cli = cdd.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url="wss://tunnel-r2.example.invalid/ws",
                    relay_secret="a" * 32,
                    spki_pins=("f" * 64,),
                )
                ws_cli._active_ws_kind = "tunnel"
                ws_cli._active_ws_pin = ""
                fake_writer = mock.MagicMock()
                fake_writer.get_extra_info.return_value = None
                # Must return cleanly without enforcing relay SPKI pin on unpinned tunnel
                ws_cli._verify_peer_pin(fake_writer)
                # On relay kind, must enforce self.spki_pins and fail closed when ssl_object absent
                ws_cli._active_ws_kind = "relay"
                with self.assertRaises(cc.ChaosSecurityError):
                    ws_cli._verify_peer_pin(fake_writer)

                # 3. DesktopRelayWsClient.run_forever() waits out OPEN circuit without dialing
                relay_only = MultiTransportFailoverController(
                    [TransportCandidate(kind="relay", ws_url="wss://relay.example.invalid/ws", priority=2)]
                )
                relay_only.record_failure("relay", TimeoutError("t1"))
                relay_only.record_failure("relay", TimeoutError("t2"))
                self.assertEqual(relay_only.circuit_state("relay"), "OPEN")
                self.assertGreater(relay_only.next_ready_delay_s(require_ws=True) or 0.0, 500.0)
                daemon.failover = relay_only
                ws_open = cdd.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url="wss://relay.example.invalid/ws",
                    relay_secret="a" * 32,
                )
                dial_calls = 0

                async def _fake_run_once() -> None:
                    nonlocal dial_calls
                    dial_calls += 1

                ws_open.run_once = _fake_run_once  # type: ignore[method-assign]

                async def _run_and_stop() -> None:
                    stop_ev = asyncio.Event()
                    task = asyncio.create_task(ws_open.run_forever(stop_event=stop_ev))
                    await asyncio.sleep(0.08)
                    stop_ev.set()
                    await asyncio.wait_for(task, timeout=2.0)

                asyncio.run(_run_and_stop())
                self.assertEqual(dial_calls, 0, "run_forever must not dial while all WS circuits are OPEN")
            finally:
                daemon.close_clients()

        # 4. _QUICK_TUNNEL_URL_RE rejects lookalike suffix domains (e.g. .com.attacker.org)
        suffix = ".trycloudflare" + ".com"
        spoofed = f"https://evil{suffix}.attacker.org/path"
        self.assertEqual(tunnel_mod.extract_quick_tunnel_url(spoofed), "")
        legit = f"|  https://good-node-1{suffix}  |"
        self.assertEqual(tunnel_mod.extract_quick_tunnel_url(legit), f"https://good-node-1{suffix}")

        # 5. IPv6 loopback local_relay_url accepted
        with tempfile.TemporaryDirectory() as td:
            secrets_dir = Path(td)
            cfg_p = secrets_dir / "desktop_relay_config.json"
            cfg_p.write_text(
                json.dumps({"local_relay_url": "http://[::1]:10123"}),
                encoding="utf-8",
            )
            os.chmod(cfg_p, 0o600)
            cands = cdd.resolve_desktop_transport_candidates(secrets_dir)
            self.assertEqual([c.kind for c in cands], ["lan"])
            self.assertEqual(cands[0].ws_url, "ws://[::1]:10123/ws")


if __name__ == "__main__":
    unittest.main()
