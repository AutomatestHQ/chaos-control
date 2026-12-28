#!/usr/bin/env python3
"""End-to-end tests for ChaosControl #34 desktop outbound WS bridge, vault export, and BrowserSessionManager."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


relay = _load_mod("cc_test_ws_relay", "relay-server/chaos_control_relay.py")
desktop_daemon = _load_mod("cc_test_ws_daemon", "desktop-agent/chaos_desktop_daemon.py")
shaft_bridge = _load_mod("cc_test_ws_bridge", "desktop-agent/shaft_mcp_bridge.py")
sealer_cli = _load_mod("cc_test_ws_cli", "scripts/chaos_control.py")

TEST_SECRET = "ab" * 32  # 64 hex chars; a fixture key, not a live credential


def _http_json(method: str, url: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {TEST_SECRET}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace") if he.fp is not None else "{}"
        return int(he.code), json.loads(raw)


async def _wait_until(pred: Any, timeout_s: float = 4.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        if pred():
            return
        tick = loop.create_future()
        loop.call_later(0.02, lambda f=tick: f.done() or f.set_result(None))
        await tick
    raise AssertionError("Timed out waiting for condition")


def _build_client_masked_frame(opcode: int, payload: bytes) -> bytes:
    return desktop_daemon._encode_masked_client_frame(opcode, payload)


async def _mock_mobile_ws_client(
    port: int,
    *,
    nickname: str,
    vault: dict[str, Any],
    mob_spki_sha256: str,
    stop_event: asyncio.Event,
    seen_slots: list[str],
) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        req = (
            f"GET /ws?slot=mobile&nickname={nickname}&platform=android HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        _, _, ch_raw = await desktop_daemon._ws_read_server_frame(reader)
        nonce = json.loads(ch_raw.decode("utf-8"))["nonce"]
        mac = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        writer.write(
            _build_client_masked_frame(
                0x1,
                json.dumps(
                    {
                        "type": "auth",
                        "hmac": mac,
                        "slot": "mobile",
                        "nickname": nickname,
                        "platform": "android",
                    }
                ).encode("utf-8"),
            )
        )
        await writer.drain()
        _, _, authed_raw = await desktop_daemon._ws_read_server_frame(reader)
        assert json.loads(authed_raw.decode("utf-8"))["type"] == "authed"
        replay_cache = cc.BoundedReplayCache(max_entries=64)
        while not stop_event.is_set():
            try:
                _, op, raw = await asyncio.wait_for(desktop_daemon._ws_read_server_frame(reader), timeout=0.1)
            except asyncio.TimeoutError:
                continue
            if op == 0x8:
                break
            if op == 0x9:
                writer.write(_build_client_masked_frame(0xA, raw))
                await writer.drain()
                continue
            if op != 0x1:
                continue
            msg = json.loads(raw.decode("utf-8"))
            if msg.get("type") != "rpc":
                continue
            payload = msg["payload"]
            try:
                cc.open_and_verify_envelope_v3_with_lease(
                    payload,
                    owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                    e2ee_key=vault["e2ee_master_key"],
                    expected_owner_hash=vault["owner_hash"],
                    replay_cache=replay_cache,
                    expected_target_nickname=nickname,
                    expected_target_slot="mobile",
                    expected_device_spki_sha256=mob_spki_sha256,
                )
                seen_slots.append("mobile")
                res = {"ok": True, "slot": "mobile", "steps_executed": 1, "hitl_prompts_triggered": 0}
            except cc.ChaosSecurityError as exc:
                res = {"ok": False, "error_code": exc.code, "error": str(exc)}
            writer.write(
                _build_client_masked_frame(
                    0x1,
                    json.dumps({"type": "rpc_result", "id": msg["id"], "result": res}).encode("utf-8"),
                )
            )
            await writer.drain()
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


class DesktopWsBridgeE2ETests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.secrets_dir = self.td / "secrets"
        self.bus_root = self.td / "bus"
        self.ws_root = self.td / "ws"
        self.ws_root.mkdir(parents=True)

        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        self.registry = DeviceRegistry(self.vault)
        _, desk_spki_der = cc.generate_p256_keypair()
        _, mob_spki_der = cc.generate_p256_keypair()

        self.desk_entry = self.registry.enroll_device(
            slot="desktop",
            nickname="workstation",
            platform="linux",
            device_spki_b64=base64.b64encode(desk_spki_der).decode("ascii"),
        )
        self.mob_entry = self.registry.enroll_device(
            slot="mobile",
            nickname="phone",
            platform="android",
            device_spki_b64=base64.b64encode(mob_spki_der).decode("ascii"),
        )

        self.state = relay.RelayState(TEST_SECRET, devices_state_path=self.td / "relay_devices.json")
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.ws_url = f"ws://127.0.0.1:{self.port}/ws"

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()

    def _make_daemon(self) -> Any:
        daemon = desktop_daemon.StandaloneDesktopDaemon(
            nickname="workstation",
            secrets_dir=self.secrets_dir,
            bus_root=self.bus_root,
            workspace_roots=[self.ws_root],
            relay_url=self.base_url,
            relay_ws_url=self.ws_url,
            relay_secret=TEST_SECRET,
            heartbeat_interval_s=0.3,
            mock_backend=True,
        )
        daemon.executor.ui_adapter._runner = lambda _argv, stdin_text=None: {
            "returncode": 0,
            "stdout": json.dumps({"ok": True, "windows": []}),
            "stderr": "",
        }
        return daemon

    def _seal_desktop(self, steps: list[dict[str, Any]], *, seq: int = 1, task_id: str = "t-desk") -> dict[str, Any]:
        return cc.seal_task_envelope_v3(
            {"task_id": task_id, "steps": steps},
            self.vault,
            target_nickname=self.registry.get_active_device("desktop")["nickname"],
            target_slot="desktop",
            target_device_spki_sha256=self.desk_entry["spki_sha256"],
            batch_preauthorized=True,
            task_id=task_id,
            seq=seq,
        )

    def _seal_mobile(self, steps: list[dict[str, Any]], *, seq: int = 1, task_id: str = "t-mob") -> dict[str, Any]:
        return cc.seal_task_envelope_v3(
            {"task_id": task_id, "steps": steps},
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=True,
            task_id=task_id,
            seq=seq,
        )

    async def test_desktop_ws_auth_and_batch_e2e_without_phone(self) -> None:
        daemon = self._make_daemon()
        stop = asyncio.Event()
        task = asyncio.create_task(daemon.serve_forever_async(poll_interval_s=0.5, stop_event=stop))
        try:
            await _wait_until(lambda: self.state.is_desktop_ws_online())
            self.assertIsNone(self.state.phone_writer)

            code, devs = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
            self.assertEqual(code, 200)
            desk_row = next(d for d in devs["devices"] if d["slot"] == "desktop")
            self.assertTrue(desk_row["online"])
            self.assertTrue(desk_row["ws_connected"])

            env = self._seal_desktop([{"cmd": "ping"}, {"cmd": "desktop.readiness"}], seq=1, task_id="e2e-desk-1")
            b_code, b_res = await asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", env)
            self.assertEqual(b_code, 200, msg=b_res)
            self.assertTrue(b_res.get("ok"), msg=b_res)
            self.assertEqual(b_res.get("steps_executed"), 2)
            self.assertEqual(b_res.get("hitl_prompts_triggered"), 0)
        finally:
            stop.set()
            await asyncio.wait_for(task, timeout=4.0)

    async def test_concurrent_mobile_and_desktop_batches_isolated(self) -> None:
        daemon = self._make_daemon()
        stop = asyncio.Event()
        seen_slots: list[str] = []
        d_task = asyncio.create_task(daemon.serve_forever_async(poll_interval_s=0.5, stop_event=stop))
        m_task = asyncio.create_task(
            _mock_mobile_ws_client(
                self.port,
                nickname="phone",
                vault=self.vault,
                mob_spki_sha256=self.mob_entry["spki_sha256"],
                stop_event=stop,
                seen_slots=seen_slots,
            )
        )
        try:
            await _wait_until(lambda: self.state.is_desktop_ws_online() and self.state.is_mobile_online())
            desk_env = self._seal_desktop([{"cmd": "ping"}], seq=10, task_id="conc-desk")
            mob_env = self._seal_mobile([{"cmd": "ping"}], seq=10, task_id="conc-mob")
            (dc, dr), (mc, mr) = await asyncio.gather(
                asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", desk_env),
                asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", mob_env),
            )
            self.assertEqual(dc, 200)
            self.assertTrue(dr["ok"], msg=dr)
            self.assertEqual(mc, 200)
            self.assertTrue(mr["ok"], msg=mr)
            self.assertEqual(seen_slots, ["mobile"])

            bad_env = dict(desk_env)
            bad_env["target_slot"] = "mobile"
            _, bad_res = await asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", bad_env)
            self.assertFalse(bad_res.get("ok", True))
        finally:
            stop.set()
            await asyncio.gather(d_task, m_task, return_exceptions=True)

    async def test_desktop_ws_auto_reconnect_and_mid_rpc_disconnect(self) -> None:
        daemon = self._make_daemon()
        ws_client = desktop_daemon.DesktopRelayWsClient(
            daemon,
            relay_ws_url=self.ws_url,
            relay_secret=TEST_SECRET,
            backoff_schedule_s=(0.05, 0.1),
        )
        stop = asyncio.Event()
        ws_task = asyncio.create_task(ws_client.run_forever(stop_event=stop))
        entered_exec = threading.Event()
        release_exec = threading.Event()
        try:
            await _wait_until(lambda: self.state.is_desktop_ws_online())

            def _blocked_exec(*_a: Any, **_kw: Any) -> dict[str, Any]:
                entered_exec.set()
                release_exec.wait(timeout=3.0)
                return {"ok": True, "steps_executed": 1, "hitl_prompts_triggered": 0}

            env1 = self._seal_desktop([{"cmd": "ping"}], seq=20, task_id="mid-rpc-1")
            with mock.patch.object(daemon.executor, "execute_verified_envelope_v3", side_effect=_blocked_exec):
                rpc_call = asyncio.create_task(
                    asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", env1)
                )
                await _wait_until(entered_exec.is_set)
                old_w = self.state.desktop_writer
                assert old_w is not None
                t0 = asyncio.get_running_loop().time()
                old_w.close()
                if old_w.transport is not None:
                    old_w.transport.abort()
                code, body = await rpc_call
                elapsed = asyncio.get_running_loop().time() - t0
                release_exec.set()
            self.assertLess(elapsed, 2.0)
            self.assertEqual(code, 200)
            self.assertFalse(body.get("ok", True))
            self.assertIn("Desktop disconnected mid-RPC", str(body.get("error", "")))

            await _wait_until(lambda: self.state.is_desktop_ws_online() and self.state.desktop_writer is not old_w)
            env2 = self._seal_desktop([{"cmd": "ping"}], seq=21, task_id="mid-rpc-2")
            c2, r2 = await asyncio.to_thread(_http_json, "POST", f"{self.base_url}/batch", env2)
            self.assertEqual(c2, 200)
            self.assertTrue(r2.get("ok"), msg=r2)
        finally:
            release_exec.set()
            stop.set()
            await ws_client.close()
            await asyncio.wait_for(ws_task, timeout=4.0)

    async def test_desktop_user_disconnect_and_server_rename_over_ws(self) -> None:
        daemon = self._make_daemon()
        stop = asyncio.Event()
        task = asyncio.create_task(daemon.serve_forever_async(poll_interval_s=0.5, stop_event=stop))
        try:
            await _wait_until(lambda: self.state.is_desktop_ws_online())
            rc, _ = await asyncio.to_thread(
                _http_json,
                "POST",
                f"{self.base_url}/devices/rename",
                {"slot": "desktop", "new_nickname": "workstation_ws"},
            )
            self.assertEqual(rc, 200)
            await _wait_until(lambda: daemon.nickname == "workstation_ws")

            dc, _ = await asyncio.to_thread(
                _http_json,
                "POST",
                f"{self.base_url}/devices/disconnect",
                {"slot": "desktop", "action": "disconnect"},
            )
            self.assertEqual(dc, 200)
            await _wait_until(lambda: daemon.disconnected_by_user and not self.state.is_desktop_ws_online())
        finally:
            stop.set()
            await asyncio.wait_for(task, timeout=4.0)

    async def test_desktop_ws_rejects_plaintext_rpc_and_spki_pin_mismatch(self) -> None:
        daemon = self._make_daemon()
        client = desktop_daemon.DesktopRelayWsClient(
            daemon,
            relay_ws_url=self.ws_url,
            relay_secret=TEST_SECRET,
        )
        plain_res = client._run_rpc_envelope_sync({"cmd": "ping"})
        self.assertFalse(plain_res["ok"])
        self.assertEqual(plain_res["error_code"], "ENVELOPE_REQUIRED")

        pinned = desktop_daemon.DesktopRelayWsClient(
            daemon,
            relay_ws_url="wss://example.com/ws",
            relay_secret=TEST_SECRET,
            spki_pins=("0" * 64,),
        )
        _, cert_der_fake = cc.generate_p256_keypair()
        self.assertRaises(ValueError, desktop_daemon._extract_cert_spki_sha256, cert_der_fake)

        if shutil.which("openssl"):
            subprocess.check_output(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    str(self.td / "k.pem"),
                    "-out",
                    str(self.td / "c.pem"),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                ],
                stderr=subprocess.DEVNULL,
            )
            cert_der = subprocess.check_output(
                ["openssl", "x509", "-in", str(self.td / "c.pem"), "-outform", "DER"]
            )
            pub_pem = subprocess.check_output(
                ["openssl", "x509", "-in", str(self.td / "c.pem"), "-pubkey", "-noout"]
            )
            spki_der = subprocess.check_output(
                ["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub_pem
            )
            expected_pin = hashlib.sha256(spki_der).hexdigest()
            self.assertEqual(desktop_daemon._extract_cert_spki_sha256(cert_der), expected_pin)

            fake_ssl_obj = mock.Mock()
            fake_ssl_obj.getpeercert.return_value = cert_der
            fake_writer = mock.Mock()
            fake_writer.get_extra_info.return_value = fake_ssl_obj
            with self.assertRaises(cc.ChaosSecurityError) as err:
                pinned._verify_peer_pin(fake_writer)
            self.assertEqual(err.exception.code, "RELAY_PIN_MISMATCH")

    def test_vault_export_populates_desktop_spki(self) -> None:
        sec2 = self.td / "sec2"
        out_p = self.td / "vault-v3.json"
        with redirect_stdout(io.StringIO()):
            rc = sealer_cli.main(
                [
                    "enroll-desktop",
                    "--nickname",
                    "workstation",
                    "--platform",
                    "linux",
                    "--secrets-dir",
                    str(sec2),
                ]
            )
        self.assertEqual(rc, 0)
        with redirect_stdout(io.StringIO()):
            rc2 = sealer_cli.main(
                [
                    "export-vault-bundle",
                    "--secrets-dir",
                    str(sec2),
                    "--output",
                    str(out_p),
                ]
            )
        self.assertEqual(rc2, 0)
        bundle = json.loads(out_p.read_text(encoding="utf-8"))
        reg_doc = json.loads(bundle["files"]["registry.json"])
        spki_hex = reg_doc["slots"]["desktop"]["spki_sha256"]
        self.assertEqual(len(spki_hex), 64)
        self.assertNotIn("signing_priv_pem", bundle)
        self.assertNotIn("e2ee_master_key", bundle)
        self.assertEqual(oct(out_p.stat().st_mode & 0o777), "0o600")

    def test_browser_session_manager_real_backend_fail_closed_and_mock(self) -> None:
        mgr_mock = shaft_bridge.BrowserSessionManager(mock_backend=True)
        self.assertTrue(mgr_mock.open_session()["ok"])
        self.assertTrue(mgr_mock.navigate("https://example.com")["ok"])
        self.assertTrue(mgr_mock.act("replace_text", selector="#q", value="ok")["ok"])
        self.assertEqual(mgr_mock.dom_snapshot()["fields"]["#q"], "ok")
        self.assertTrue(mgr_mock.close_session()["ok"])

        import os

        mgr_real = shaft_bridge.BrowserSessionManager(mock_backend=False, shaft_cli_path="/nonexistent/shaft-cli")
        with (
            mock.patch("shutil.which", return_value=None),
            mock.patch.object(Path, "home", return_value=self.td),
            mock.patch.dict(os.environ, {"CHAOS_SHAFT_CLI_PATH": "", "PIPX_BIN_DIR": "", "UV_TOOL_BIN_DIR": ""}),
            mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}),
        ):
            with self.assertRaises(cc.ChaosSecurityError) as err:
                mgr_real.open_session(headless=True)
            self.assertEqual(err.exception.code, "UNSUPPORTED_BACKEND")

        # Reject flag-injection session name and non-loopback CDP attach host.
        with self.assertRaises(cc.ChaosSecurityError):
            shaft_bridge.BrowserSessionManager(session_name="--bad-flag")
        with self.assertRaises(cc.ChaosSecurityError) as attach_err:
            mgr_mock.open_session(attach_url="http://evil.example:9222")
        self.assertEqual(attach_err.exception.code, "NON_LOOPBACK_REFUSED")

        # Reject symlink storage_state path.
        real_state = self.td / "real-state.json"
        real_state.write_text('{"cookies":[],"origins":[]}', encoding="utf-8")
        sym_state = self.td / "sym-state.json"
        sym_state.symlink_to(real_state)
        with self.assertRaises(cc.ChaosSecurityError) as sym_err:
            mgr_mock.storage_load(sym_state)
        self.assertEqual(sym_err.exception.code, "STORAGE_STATE_INVALID")

        # shaft-cli returning exit 0 with {"ok": false} must raise BROWSER_BACKEND_FAILED.
        mgr_cli = shaft_bridge.BrowserSessionManager(mock_backend=False, shaft_cli_path=sys.executable)
        with mock.patch.object(
            shaft_bridge,
            "_default_subprocess_runner",
            return_value={"returncode": 0, "stdout": json.dumps({"ok": False, "error": "boom"}), "stderr": ""},
        ):
            with self.assertRaises(cc.ChaosSecurityError) as cli_err:
                mgr_cli._run_shaft_cli(["browser", "url"])
            self.assertEqual(cli_err.exception.code, "BROWSER_BACKEND_FAILED")

    async def test_ws_security_hardening_and_vault_symlink_guards(self) -> None:
        # 1. Non-loopback ws:// must fail closed.
        with self.assertRaises(cc.ChaosSecurityError) as ws_err:
            desktop_daemon._normalize_ws_url("ws://relay.example.com/ws")
        self.assertEqual(ws_err.exception.code, "INSECURE_RELAY_WS_URL")

        # 2. Malformed SPKI pin in env must fail closed (never silently dropped).
        with mock.patch.dict("os.environ", {"CHAOS_RELAY_SPKI_PIN_SHA256": "not-hex"}, clear=False):
            with self.assertRaises(cc.ChaosSecurityError) as pin_err:
                desktop_daemon.resolve_desktop_spki_pins(self.secrets_dir)
            self.assertEqual(pin_err.exception.code, "RELAY_PIN_INVALID")

        # 3. Local placeholder pin hash skipped, real pin preserved.
        ph_dir = self.td / "ph_sec"
        ph_dir.mkdir()
        ph_pem, ph_spki = cc.generate_p256_keypair()
        (ph_dir / "relay_leaf_primary.pem").write_text(ph_pem, encoding="utf-8")
        ph_hash = hashlib.sha256(ph_spki).hexdigest()
        real_hash = "b" * 64
        pins_path = ph_dir / "relay_spki_pins.json"
        pins_path.write_text(
            json.dumps({"relay_spki_pin_sha256": ph_hash, "relay_next_spki_pin_sha256": real_hash}),
            encoding="utf-8",
        )
        pins_path.chmod(0o600)
        self.assertEqual(desktop_daemon.resolve_desktop_spki_pins(ph_dir), (real_hash,))

        # 4. RFC 6455 frame validation rejects non-minimal 16-bit length, oversized control frame, reserved opcode.
        for bad_frame in (
            bytes([0x81, 126, 0x00, 0x05]) + b"hello",
            bytes([0x89, 126, 0x00, 0x7E]),
            bytes([0x8B, 0x00]),
        ):
            r = asyncio.StreamReader()
            r.feed_data(bad_frame)
            r.feed_eof()
            with self.assertRaises(desktop_daemon._WsClientProtocolError):
                await desktop_daemon._ws_read_server_frame(r)

        # 5. export-vault-bundle fails closed on missing vault, symlinked registry.json, and symlinked output.
        empty_dir = self.td / "empty_sec"
        empty_dir.mkdir()
        with self.assertRaises(SystemExit):
            sealer_cli.export_vault_bundle(empty_dir)

        sym_dir = self.td / "sym_sec"
        v_sym = cc.generate_owner_vault(sym_dir, owner_identifier="owner@example.com")
        secret_file = sym_dir / "owner_signing_key.pem"
        reg_sym = sym_dir / "registry.json"
        if reg_sym.exists():
            reg_sym.unlink()
        reg_sym.symlink_to(secret_file)
        with self.assertRaises(SystemExit):
            sealer_cli.export_vault_bundle(sym_dir, vault=v_sym)

        reg_sym.unlink()
        DeviceRegistry(v_sym)
        sym_out = self.td / "sym_out.json"
        sym_out.symlink_to(self.td / "target_out.json")
        with self.assertRaises(SystemExit):
            sealer_cli.export_vault_bundle(sym_dir, output_path=sym_out, vault=v_sym)


if __name__ == "__main__":
    unittest.main()
