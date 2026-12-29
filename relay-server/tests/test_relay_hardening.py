#!/usr/bin/env python3
"""Security, reliability, ADR-003 standalone fallback, and v1.3.0 device-manager tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.server
import json
import os
import socketserver
import stat
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _make_test_campaign_lease, _ws_client_frame


async def _wait_until(predicate: Callable[[], bool], timeout_s: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + timeout_s
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for condition")
        tick: asyncio.Future[None] = loop.create_future()
        loop.call_later(0.005, lambda f=tick: None if f.done() else f.set_result(None))
        await tick


async def _open_authed_ws(
    host: str,
    port: int,
    secret: str,
    *,
    slot: str = "mobile",
    nickname: str = "phone",
    key_bytes: bytes = b"hardening-ws-key",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(key_bytes).decode("ascii")
    req = (
        f"GET /ws?slot={slot}&nickname={nickname} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()
    status_line = (await reader.readline()).decode("ascii")
    assert "101" in status_line, f"expected 101, got {status_line}"
    while (await reader.readline()) not in (b"\r\n", b"\n", b""):
        pass
    _, _, raw_ch = await relay._ws_read_frame(reader)
    nonce = json.loads(raw_ch.decode("utf-8"))["nonce"]
    sig = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    writer.write(
        _ws_client_frame(
            0x1,
            json.dumps({"type": "auth", "hmac": sig, "slot": slot, "nickname": nickname}).encode("utf-8"),
        )
    )
    await writer.drain()
    _, _, raw_ok = await relay._ws_read_frame(reader)
    assert json.loads(raw_ok.decode("utf-8"))["type"] == "authed"
    return reader, writer


async def _raw_http_send(host: str, port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(raw)
        await writer.drain()
        return await asyncio.wait_for(reader.read(4096), timeout=3.0)
    finally:
        writer.close()


class RelayHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        self._td = tempfile.TemporaryDirectory()
        os.environ["CHAOS_RELAY_AUDIT_PATH"] = str(Path(self._td.name) / "access.jsonl")
        self.state_file = Path(self._td.name) / "devices.json"
        self.fake_now_ms = 1_800_000_000_000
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
        self._tasks: list[asyncio.Task[None]] = []

    async def asyncTearDown(self) -> None:
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        await relay._shutdown_relay_state(self.state)
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _spawn_phone_echo(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cmds: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
    ) -> None:
        async def _loop() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(reader)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    if "event" in msg:
                        if events is not None:
                            events.append(msg)
                        if msg.get("event") == "remote_disconnect":
                            break
                        continue
                    if msg.get("type") == "rpc":
                        payload = msg["payload"]
                        cmds.append(payload)
                        reply = {
                            "type": "rpc_result",
                            "id": msg["id"],
                            "result": {"ok": True, "echo_cmd": payload.get("cmd")},
                        }
                        writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                        await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                self.assertIsNotNone(exc)
            finally:
                writer.close()

        self._tasks.append(asyncio.create_task(_loop()))

    async def test_devices_lifecycle_ttl_rename_disconnect_and_atomic_state(self) -> None:
        events: list[dict[str, Any]] = []
        cmds: list[dict[str, Any]] = []
        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, cmds, events)
        await _wait_until(self.state.is_mobile_online)

        code, hb = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "workstation", "platform": "linux"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(hb["online"])

        self.assertTrue(self.state_file.is_file())
        self.assertEqual(stat.S_IMODE(self.state_file.stat().st_mode), 0o600)
        self.assertEqual(list(self.state_file.parent.glob("*.tmp")), [])

        self.fake_now_ms += 46_000
        code, devs = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(code, 200)
        self.assertFalse(devs["devices"][1]["online"])

        c409, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/rename", {"slot": "mobile", "new_nickname": "workstation"}
        )
        self.assertEqual(c409, 409)
        c200, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/rename", {"slot": "mobile", "new_nickname": "phone_1"}
        )
        self.assertEqual(c200, 200)
        await _wait_until(lambda: {"event": "device_renamed", "slot": "mobile", "nickname": "phone_1"} in events)

        prev_seen = self.state.devices["mobile"]["last_seen_ms"]
        self.fake_now_ms += 1_000
        writer.write(
            _ws_client_frame(
                0x1,
                json.dumps({"type": "device_hello", "slot": "desktop", "nickname": "hijacked", "platform": "windows"}).encode("utf-8"),
            )
        )
        await writer.drain()
        await _wait_until(lambda: self.state.devices["mobile"]["last_seen_ms"] > prev_seen)
        _, devs_after = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(devs_after["devices"][1]["nickname"], "workstation")
        self.assertEqual(devs_after["devices"][1]["platform"], "linux")

        c_dd, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop"}
        )
        self.assertEqual(c_dd, 200)
        _, hb_blocked = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/heartbeat", {"slot": "desktop", "nickname": "workstation", "platform": "linux"}
        )
        self.assertTrue(hb_blocked["disconnected_by_user"])
        self.assertFalse(hb_blocked["online"])
        c_rec, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop", "action": "reconnect"}
        )
        self.assertEqual(c_rec, 200)

        c_dm, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "mobile"}
        )
        self.assertEqual(c_dm, 200)
        await _wait_until(lambda: any(e.get("event") == "remote_disconnect" and e.get("slot") == "mobile" for e in events))
        self.assertFalse(self.state.is_mobile_online())

    async def test_adr003_standalone_guards_phase0_swipes_and_item_groups_deferral(self) -> None:
        cmds: list[dict[str, Any]] = []
        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, cmds)
        await _wait_until(self.state.is_mobile_online)

        c403, body403 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 10, "y": 20})
        self.assertEqual(c403, 403)
        self.assertEqual(body403["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        c_sw, body_sw = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"phase": "INVESTIGATE", "steps": [{"cmd": "swipe", "x1": 100, "y1": 100, "x2": 105, "y2": 105, "duration_ms": 50}]},
        )
        self.assertEqual(c_sw, 403)
        self.assertEqual(body_sw["error_code"], "PHASE0_MUTATION_FORBIDDEN")

        c_ig0, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "item_groups": []}
        )
        self.assertEqual(c_ig0, 403)

        c_fk, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "steps": [{"cmd": "ping", "shell": True}]}
        )
        self.assertEqual(c_fk, 403)

        relay._validate_phase0_relay_payload({
            "phase": "INVESTIGATE",
            "v": 2,
            "alg": "ECDSA-P256+AES-256-GCM",
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
        })

        groups = [
            {
                "item_id": "drift_item",
                "preconditions": {"expect_package": "com.expected.app"},
                "observed_state": {"package": "com.other.app"},
                "steps": [{"cmd": "tap", "x": 10, "y": 20}],
            },
            {
                "item_id": "ok_item",
                "preconditions": {"expect_package": "com.expected.app"},
                "observed_state": {"package": "com.expected.app"},
                "steps": [{"cmd": "tap", "x": 30, "y": 40}],
            },
        ]
        lease = _make_test_campaign_lease("camp-h1", groups, now_ms=self.fake_now_ms)
        c_reg, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/campaign/register-lease", {"campaign_lease": lease}
        )
        self.assertEqual(c_reg, 200)

        c_pdig, body_pdig = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "approved_items": ["tampered"], "campaign_lease": lease},
        )
        self.assertEqual(c_pdig, 403)
        self.assertEqual(body_pdig["error_code"], "PLAN_DIGEST_MISMATCH")

        c_exec, exec_res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "campaign_lease": lease, "stop_bg_on_complete": True},
        )
        self.assertEqual(c_exec, 200)
        self.assertEqual(exec_res["status"], "COMPLETED_WITH_SKIPS")
        self.assertEqual(len(exec_res["unexpected_findings"]), 1)
        self.assertEqual(exec_res["unexpected_findings"][0]["item_id"], "drift_item")
        self.assertEqual(exec_res["unexpected_findings"][0]["action"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertEqual([c["cmd"] for c in cmds], ["tap", "stop_bg"])
        self.assertEqual(cmds[0]["x"], 30)

        c_dup, dup_res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "campaign_lease": lease},
        )
        self.assertEqual(c_dup, 409)
        self.assertEqual(dup_res["error_code"], "APPROVAL_BUDGET_EXCEEDED")

        ledger = relay.CampaignLeaseLedger(max_entries=16)
        for i in range(16):
            ttl = 1000 if i == 0 else 300_000
            l_i = _make_test_campaign_lease(f"c-{i}", [{"cmd": "ping"}], ttl_ms=ttl, now_ms=self.fake_now_ms)
            ledger.register_or_verify_wave(l_i, session_id=f"s-{i}", now_ms=self.fake_now_ms)
        l_16 = _make_test_campaign_lease("c-16", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignLedgerFullError):
            ledger.register_or_verify_wave(l_16, session_id="s-16", now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(l_16, session_id="s-16", now_ms=self.fake_now_ms + 1001)
        self.assertNotIn("mobile:s-0", ledger._active_session_campaign)

    async def test_require_e2ee_v2_enforced_on_rpc_batch_and_goal(self) -> None:
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        os.environ["AGENT_API_KEY"] = "test-key"
        for path, body in (
            ("/rpc", {"cmd": "ping"}),
            ("/batch", {"steps": [{"cmd": "ping"}]}),
            ("/goal", {"goal": "check screen"}),
        ):
            code, res = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
            self.assertEqual(code, 403, f"{path} must reject plaintext when CHAOS_REQUIRE_E2EE_V2=1")
            self.assertIn("CHAOS_REQUIRE_E2EE_V2", res["error"])

    async def test_drive_firewall_pre_claim_dedupe_and_sanitization(self) -> None:
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"shared": True})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"ownedByMe": False})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"sharedWithMeTime": "2026-01-01T00:00:00Z"})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"permissions": [{"type": "anyone", "role": "reader"}]})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"appProperties": {"owner_hash": "é-non-ascii"}}, expected_owner_hash="abc")
        with mock.patch.dict(os.environ, {"CHAOS_OWNER_PBKDF2_SALT_B64": "!!!not-base64!!!"}):
            with self.assertRaises(relay.DriveSingleOwnerError):
                relay.verify_drive_file_single_owner(
                    {"owners": [{"emailAddress": "owner@example.com", "me": True}]},
                    expected_owner_hash="abc",
                )

        self.assertEqual(relay._derive_task_id("task-../../evil?.json", {}), "evil")
        self.assertEqual(relay._drive_query_escape("a'b\\c"), "a\\'b\\\\c")

        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, [])
        await _wait_until(self.state.is_mobile_online)
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "mock-q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "mock-r-id"

        class FakeDriveClient:
            def __init__(self) -> None:
                self.claimed: list[str] = []
                self.uploaded: list[str] = []

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks(self, *_args: str) -> list[dict[str, Any]]:
                return [{"id": "ext-1", "name": "task-shared.json", "shared": True, "ownedByMe": False}]

            def claim_file(self, _tok: str, fid: str, _name: str) -> dict[str, Any]:
                self.claimed.append(fid)
                return {"id": fid, "name": f"DONE_{_name}"}

            def download_json(self, *_args: str) -> dict[str, Any]:
                raise AssertionError("must not download rejected file")

            def upload_result(self, _tok: str, _folder: str, task_id: str, _payload: dict[str, Any]) -> dict[str, Any]:
                self.uploaded.append(task_id)
                return {"id": "up-1"}

        fake = FakeDriveClient()
        c1 = await relay.process_drive_queue_once(self.state, drive_client=fake)  # type: ignore[arg-type]
        c2 = await relay.process_drive_queue_once(self.state, drive_client=fake)  # type: ignore[arg-type]
        self.assertEqual(c1, 1)
        self.assertEqual(c2, 0)
        self.assertEqual(fake.claimed, [])
        self.assertEqual(fake.uploaded, ["shared"])

    async def test_ws_and_http_security_edge_cases_and_goal_resilience(self) -> None:
        raw_non_ascii_auth = (
            b"GET /devices HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Authorization: Bearer \xff\xfe\r\n\r\n"
        )
        resp_auth = await _raw_http_send("127.0.0.1", self.port, raw_non_ascii_auth)
        self.assertTrue(resp_auth.startswith(b"HTTP/1.1 401"))

        too_many_headers = b"GET /healthz HTTP/1.1\r\n" + b"".join(
            f"X-H-{i}: v\r\n".encode("ascii") for i in range(relay.MAX_HTTP_HEADERS + 2)
        ) + b"\r\n"
        resp_431 = await _raw_http_send("127.0.0.1", self.port, too_many_headers)
        self.assertTrue(resp_431.startswith(b"HTTP/1.1 431"))

        bad_ws_req = (
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Key: not-valid-key\r\n\r\n"
        )
        resp_ws400 = await _raw_http_send("127.0.0.1", self.port, bad_ws_req)
        self.assertTrue(resp_ws400.startswith(b"HTTP/1.1 400"))

        public_key = base64.b64encode(b"public-host-ws!!").decode("ascii")
        public_ws_req = (
            f"GET /ws HTTP/1.1\r\nHost: relay.example.com\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {public_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        resp_public = await _raw_http_send("127.0.0.1", self.port, public_ws_req)
        self.assertTrue(resp_public.startswith(b"HTTP/1.1 101"), resp_public[:80])

        evil_origin_req = (
            f"GET /ws HTTP/1.1\r\nHost: relay.example.com\r\n"
            f"Origin: https://evil.example\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {public_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        resp_evil = await _raw_http_send("127.0.0.1", self.port, evil_origin_req)
        self.assertTrue(resp_evil.startswith(b"HTTP/1.1 403"), resp_evil[:80])

        same_origin_req = (
            f"GET /ws HTTP/1.1\r\nHost: relay.example.com\r\n"
            f"Origin: https://relay.example.com\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {public_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        resp_same = await _raw_http_send("127.0.0.1", self.port, same_origin_req)
        self.assertTrue(resp_same.startswith(b"HTTP/1.1 101"), resp_same[:80])

        chunked_req = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ).encode("ascii")
        resp_chunked = await _raw_http_send("127.0.0.1", self.port, chunked_req)
        self.assertTrue(resp_chunked.startswith(b"HTTP/1.1 400"))

        r_bad, w_bad = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            key = base64.b64encode(b"bad-hmac-ws-key!").decode("ascii")
            w_bad.write(
                f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode("ascii")
            )
            await w_bad.drain()
            await r_bad.readline()
            while (await r_bad.readline()) not in (b"\r\n", b"\n", b""):
                pass
            await relay._ws_read_frame(r_bad)
            w_bad.write(_ws_client_frame(0x1, json.dumps({"type": "auth", "hmac": "é-non-ascii"}).encode("utf-8")))
            await w_bad.drain()
            _, _, err_raw = await asyncio.wait_for(relay._ws_read_frame(r_bad), timeout=2.0)
            self.assertEqual(json.loads(err_raw.decode("utf-8"))["error"], "HMAC mismatch")
        finally:
            w_bad.close()

        _, w_ping = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"ping-limit-wskey")
        try:
            await _wait_until(self.state.is_mobile_online)
            w_ping.write(_ws_client_frame(0x9, b"P" * 126, fin=True))
            await w_ping.drain()
            await _wait_until(lambda: self.state.phone_writer is None)
        finally:
            w_ping.close()

        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        c_ms, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/goal", {"goal": "x", "max_steps": "abc"})
        self.assertEqual(c_ms, 400)
        c_tm, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping", "timeout_ms": "bad"})
        self.assertEqual(c_tm, 400)

        _, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"cancel-clean-key")
        await _wait_until(self.state.is_mobile_online)
        act_task = asyncio.create_task(relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=10.0))
        await _wait_until(lambda: len(self.state.pending) == 1)
        act_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await act_task
        self.assertEqual(len(self.state.pending), 0)

        os.environ["AGENT_API_KEY"] = "test-key"
        with mock.patch.object(relay, "_call_agent_generate_content", side_effect=RuntimeError("upstream 500")):
            c_502, b_502 = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/goal",
                {"goal": "read screen", "stop_bg_on_complete": False},
            )
        self.assertEqual(c_502, 502)
        self.assertFalse(b_502["ok"])

        class BigHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = b"X" * 2048
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        httpd = Server(("127.0.0.1", 0), BigHandler)
        t = threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.02), daemon=True)
        t.start()
        try:
            with self.assertRaises(RuntimeError):
                relay._http_request_bytes(
                    "GET",
                    f"http://127.0.0.1:{httpd.server_address[1]}/big",
                    {},
                    max_response_bytes=512,
                )
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2.0)

        script = [
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "tap", "args": {"x": "oops", "y": 10}}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "finish_task", "args": {"summary": "recovered"}}}]}}]},
        ]
        with mock.patch.object(relay, "_call_agent_generate_content", side_effect=script):
            g_res = await relay.run_goal_loop(self.state, "test", "key", stop_bg_on_complete=False)
        self.assertTrue(g_res["ok"])
        self.assertEqual(g_res["summary"], "recovered")

        writer.close()

    async def test_r1_adversarial_regressions(self) -> None:
        # H-6: Duplicate headers hit MAX_HTTP_HEADERS
        dup_headers = b"GET /healthz HTTP/1.1\r\n" + b"X-Dup: 1\r\n" * (relay.MAX_HTTP_HEADERS + 2) + b"\r\n"
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, dup_headers)).startswith(b"HTTP/1.1 431"))

        # L-1: Empty Transfer-Encoding and underscore Content-Length rejected
        empty_te = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Transfer-Encoding:\r\n\r\n"
        ).encode("ascii")
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, empty_te)).startswith(b"HTTP/1.1 400"))
        bad_cl = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Content-Length: 1_3\r\n\r\n{}"
        ).encode("ascii")
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, bad_cl)).startswith(b"HTTP/1.1 400"))

        # M-1: Non-hex digest rejected; wave 0 cannot run after wave 1
        bad_lease = _make_test_campaign_lease("nonhex-c", [{"cmd": "ping"}], plan_digest_sha256="z" * 64, now_ms=self.fake_now_ms)
        c_nh, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/campaign/register-lease", {"campaign_lease": bad_lease})
        self.assertEqual(c_nh, 400)
        ledger = relay.CampaignLeaseLedger()
        l0 = _make_test_campaign_lease("w-order", [{"cmd": "ping"}], wave_index=0, now_ms=self.fake_now_ms)
        l1 = _make_test_campaign_lease("w-order", [{"cmd": "ping"}], wave_index=1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(l0, device_id="mobile", now_ms=self.fake_now_ms, source="endpoint")
        ledger.register_or_verify_wave(l1, device_id="mobile", now_ms=self.fake_now_ms, source="batch")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave(l0, device_id="mobile", now_ms=self.fake_now_ms, source="batch", allow_pre_registered_once=True)

        # M-2: Overflow/bool swipe coords and desktop ops rejected on mobile Phase 0
        for bad_step in (
            {"cmd": "swipe", "x1": -1e308, "y1": 0, "x2": 1e308, "y2": 0, "duration_ms": 300},
            {"cmd": "swipe", "x1": False, "y1": 0, "x2": True, "y2": 120, "duration_ms": 300},
            {"cmd": "desktop.window_list"},
        ):
            c_m2, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "steps": [bad_step]}
            )
            self.assertEqual(c_m2, 403)

        # M-5: Unsupported plaintext waves container rejected
        with self.assertRaises(ValueError):
            relay._verify_plaintext_lease_digests({"waves": []}, l0)

        # M-8: /goal rejects INVESTIGATE with campaign_lease and returns error_code
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        c_m8, b_m8 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "inspect", "phase": "INVESTIGATE", "campaign_lease": l0},
        )
        self.assertEqual(c_m8, 403)
        self.assertEqual(b_m8["error_code"], "PHASE0_MUTATION_FORBIDDEN")

        # H-4: Offline phone 503 must NOT consume wave-0 lease
        tap_step = [{"cmd": "tap", "x": 5, "y": 6}]
        offline_lease = _make_test_campaign_lease("offline-retry", tap_step, now_ms=self.fake_now_ms)
        c_off, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"steps": tap_step, "campaign_lease": offline_lease}
        )
        self.assertEqual(c_off, 503)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("offline-retry"))

        # Connect phone for remaining live assertions
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r1-live-ws-key-1")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)

        # H-4 retry succeeds once phone connects
        c_on, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"steps": tap_step, "campaign_lease": offline_lease}
        )
        self.assertEqual(c_on, 200)

        # B-1 & M-4: Mixed plaintext+envelope rejected, pure envelope forwarded without outer keys, env contains_mutations checked
        env_only = {"v": 2, "alg": "ECDSA-P256+AES-256-GCM", "ciphertext_b64": "AAAA", "sig_b64": "BBBB"}
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        c_mix, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "chaos_envelope_v2": env_only}
        )
        self.assertEqual(c_mix, 403)
        cmds.clear()
        c_pure, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"chaos_envelope_v2": env_only, "extra_tag": "ignored"}
        )
        self.assertEqual(c_pure, 200)
        self.assertEqual(cmds[-1], env_only)
        c_env_mut, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"phase": "INVESTIGATE", "chaos_envelope_v2": {**env_only, "contains_mutations": True}},
        )
        self.assertEqual(c_env_mut, 403)
        c_env_sh, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"phase": "INVESTIGATE", "chaos_envelope_v2": env_only, "shell": "id"},
        )
        self.assertEqual(c_env_sh, 403)
        del os.environ["CHAOS_REQUIRE_E2EE_V2"]

        # H-1: Invalid first-call steps_sha256 does not pollute ledger; drift rejected
        bad_s1 = _make_test_campaign_lease("pollute-c", [{"cmd": "tap", "x": 99, "y": 99}], now_ms=self.fake_now_ms)
        c_pol, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "campaign_lease": bad_s1}
        )
        self.assertEqual(c_pol, 403)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("pollute-c"))
        good_s1 = _make_test_campaign_lease("drift-c", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        c_g1, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "campaign_lease": good_s1}
        )
        self.assertEqual(c_g1, 200)
        alt_step = {"cmd": "tap", "x": 3, "y": 4}
        drift_s2 = {**good_s1, "steps_sha256": relay._canonical_steps_sha256_fallback([alt_step])}
        c_g2, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {**alt_step, "campaign_lease": drift_s2}
        )
        self.assertEqual(c_g2, 409)

        # H-2: target_nickname spoofing cannot bypass session_id campaign lock
        sess_a = _make_test_campaign_lease("sess-a", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        sess_b = _make_test_campaign_lease("sess-b", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        c_sa, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "session_id": "s1", "campaign_lease": sess_a}
        )
        self.assertEqual(c_sa, 200)
        c_sb, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"cmd": "tap", "x": 1, "y": 2, "target_nickname": "spoof", "session_id": "s1", "campaign_lease": sess_b},
        )
        self.assertEqual(c_sb, 409)

        # H-3 & M-3: tree failure skips item cleanly; forbidden key in item_groups rejected before item 0
        cmds.clear()
        orig_send = relay.send_phone_action

        async def _fail_tree(st: relay.RelayState, pl: dict[str, Any], **kw: Any) -> dict[str, Any]:
            if pl.get("cmd") == "tree":
                return {"ok": False, "error": "timeout"}
            return await orig_send(st, pl, **kw)

        with mock.patch.object(relay, "send_phone_action", side_effect=_fail_tree):
            tree_res = await relay._execute_campaign_item_groups_async(
                self.state,
                [{"item_id": "g1", "preconditions": {"expect_empty_composer": True, "forbid_unread_drift": True}, "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
                stop_bg_on_complete=False,
            )
        self.assertEqual(tree_res["unexpected_findings"][0]["reason"], "PRECONDITION_TREE_FAILED")
        self.assertEqual(cmds, [])
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            await relay._execute_campaign_item_groups_async(
                self.state,
                [{"item_id": "bad", "steps": [{"cmd": "ping", "shell": "id"}]}],
                stop_bg_on_complete=False,
            )

        # M-9: REPLACE_WITH_* folder skips Drive polling; missing shared/ownedByMe rejected
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "mock-r-id"

        class PartialDrive:
            def __init__(self) -> None:
                self.listed = 0
                self.uploaded = 0

            def get_access_token(self, *_a: str) -> str:
                return "tok"

            def list_unclaimed_tasks(self, *_a: str) -> list[dict[str, Any]]:
                self.listed += 1
                return [{"id": "partial-1", "name": "task-p.json"}]

            def upload_result(self, *_a: Any) -> dict[str, Any]:
                self.uploaded += 1
                return {"id": "u"}

        pd = PartialDrive()
        self.assertEqual(await relay.process_drive_queue_once(self.state, drive_client=pd), 0)  # type: ignore[arg-type]
        self.assertEqual(pd.listed, 0)
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "mock-q-id"
        self.assertEqual(await relay.process_drive_queue_once(self.state, drive_client=pd), 1)  # type: ignore[arg-type]
        self.assertEqual(pd.uploaded, 1)

        # M-7: Stale replaced writer's device_hello must NOT overwrite active mobile nickname
        # Reconnect with the same nickname ("phone") so w2 legitimately replaces w1 under #356 multi-mobile isolation.
        r2, w2 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, nickname="phone", key_bytes=b"r1-live-ws-key-2")
        self._spawn_phone_echo(r2, w2, cmds)
        await _wait_until(lambda: self.state.phone_writer is not None and self.state.devices["mobile"]["nickname"] == "phone")
        w1.write(_ws_client_frame(0x1, json.dumps({"type": "device_hello", "slot": "mobile", "nickname": "stale_mob"}).encode("utf-8")))
        w1.close()
        w2.close()
        self.assertEqual(self.state.devices["mobile"]["nickname"], "phone")

        # L-3: Non-dict rpc_result normalized cleanly
        r3, w3 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r1-live-ws-key-3")
        await _wait_until(lambda: self.state.phone_writer is not None)
        rpc_task = asyncio.create_task(relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=5.0))
        _, _, rpc_frame = await asyncio.wait_for(relay._ws_read_frame(r3), timeout=2.0)
        rid = json.loads(rpc_frame.decode("utf-8"))["id"]
        w3.write(_ws_client_frame(0x1, json.dumps({"type": "rpc_result", "id": rid, "result": "oops"}).encode("utf-8")))
        await w3.drain()
        norm_res = await rpc_task
        self.assertEqual(norm_res, {"ok": False, "error": "invalid result"})
        w3.close()

    async def test_r2_adversarial_regressions(self) -> None:
        # H-1: Direct & wrapped envelope mixing and Phase 0 item_groups inside env_v2 rejected
        direct_mixed = {
            "v": 2,
            "alg": "ECDSA-P256+AES-256-GCM",
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
            "cmd": "tap",
            "x": 10,
            "y": 20,
            "shell": "id",
        }
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields(direct_mixed, direct_mixed)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({}, direct_mixed)
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_relay_payload({
                "phase": "INVESTIGATE",
                "chaos_envelope_v2": {
                    "v": 2,
                    "alg": "ECDSA-P256+AES-256-GCM",
                    "ciphertext_b64": "AAAA",
                    "sig_b64": "BBBB",
                    "item_groups": [{"item_id": "x", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
                },
            })

        # H-2: register_or_verify_wave preserves steps_sha256; read-only /rpc rejects empty steps_sha256
        ledger = relay.CampaignLeaseLedger()
        tap1 = [{"cmd": "tap", "x": 1, "y": 2}]
        tap2 = [{"cmd": "tap", "x": 9, "y": 9}]
        lease1 = _make_test_campaign_lease("r2-c1", tap1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(lease1, device_id="mobile", session_id="s1", now_ms=self.fake_now_ms, source="batch")
        lease_drift = {**lease1, "steps_sha256": relay._canonical_steps_sha256_fallback(tap2)}
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(lease_drift, device_id="mobile", session_id="s1", now_ms=self.fake_now_ms)
        lease_empty_sha = {**lease1, "campaign_id": "r2-empty", "steps_sha256": ""}
        with self.assertRaises(ValueError):
            ledger.verify_active_step_lease(lease_empty_sha, device_id="mobile", session_id="s2", now_ms=self.fake_now_ms)

        # H-3: verify_active_step_lease enforces session lock on existing campaign; session_id conflict rejected
        la = _make_test_campaign_lease("r2-a", tap1, now_ms=self.fake_now_ms)
        lb = _make_test_campaign_lease("r2-b", tap1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(la, device_id="mobile", session_id="sa", now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(lb, device_id="mobile", session_id="sb", now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(lb, device_id="mobile", session_id="sa", now_ms=self.fake_now_ms)
        with self.assertRaises(ValueError):
            relay._resolve_envelope_session_id({"session_id": "s1"}, {"session_id": "s2"})

        # L-1: Mismatched expires_at_ms on subsequent wave rejected
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave({**la, "wave_index": 1, "expires_at_ms": la["expires_at_ms"] + 5000}, device_id="mobile", now_ms=self.fake_now_ms)

        # M-4: String "false" fails composer_empty / input_empty preconditions
        ok_c, _, _, _ = relay._evaluate_item_preconditions_fallback({"expect_empty_composer": True}, {"composer_empty": "false"})
        ok_i, _, _, _ = relay._evaluate_item_preconditions_fallback({"expect_empty_input": True}, {"input_empty": "false"})
        self.assertFalse(ok_c)
        self.assertFalse(ok_i)

        # M-5: _writer_locks is WeakKeyDictionary and refuses closing writers
        import weakref
        self.assertIsInstance(self.state._writer_locks, weakref.WeakKeyDictionary)

        # M-7 & M-8: /goal rejects unbound campaign_lease; leased /rpc & /batch reject forbidden keys
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        c_goal_unbound, b_gu = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "arbitrary goal", "phase": "EXECUTE_SILENTLY", "campaign_lease": lease1},
        )
        self.assertIn(c_goal_unbound, (403, 503))
        if c_goal_unbound == 403:
            self.assertEqual(b_gu["error_code"], "STEPS_DIGEST_MISMATCH")
        c_forb_rpc, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"cmd": "ping", "shell": "id"},
        )
        self.assertEqual(c_forb_rpc, 403)
        c_forb_batch, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"steps": [{"cmd": "ping", "shell": "id"}], "campaign_lease": _make_test_campaign_lease("fs", [{"cmd": "ping", "shell": "id"}], now_ms=self.fake_now_ms)},
        )
        self.assertEqual(c_forb_batch, 403)

        # M-2: Drive blind E2EE v3 envelope wave 0 isolates unverified passthrough lease from campaign_ledger
        env_lease = _make_test_campaign_lease("r2-drive-env", tap1, now_ms=self.fake_now_ms)
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2-live-ws-key-1")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)
        d_env = await relay._execute_drive_task_payload(
            self.state,
            "d-env-1",
            {
                "v": 3,
                "version": "3.0",
                "alg": "ECDSA-P256+AES-256-GCM",
                "target_nickname": "phone",
                "steps_sha256": env_lease["steps_sha256"],
                "ciphertext_b64": "AAAA",
                "sig_b64": "BBBB",
                "campaign_lease": env_lease,
            },
        )
        self.assertEqual(d_env["status"], "completed")
        self.assertFalse(self.state.campaign_ledger.has_active_lease("r2-drive-env"))
        self.assertTrue(self.state.passthrough_campaign_ledger.has_active_lease("r2-drive-env"))

        # M-3: Drive item_groups pre-validates before consuming wave 0
        bad_ig_lease = _make_test_campaign_lease("r2-bad-ig", [{"item_id": "x", "steps": [{"cmd": "ping", "shell": "id"}]}], now_ms=self.fake_now_ms)
        d_ig = await relay._execute_drive_task_payload(
            self.state,
            "d-bad-ig",
            {"item_groups": [{"item_id": "x", "steps": [{"cmd": "ping", "shell": "id"}]}], "campaign_lease": bad_ig_lease},
        )
        self.assertEqual(d_ig["error_code"], "CWE78_CMD_REJECTED")
        self.assertFalse(self.state.campaign_ledger.has_active_lease("r2-bad-ig"))

        # M-7 live check: unbound goal lease returns 403 STEPS_DIGEST_MISMATCH even when Agent configured
        os.environ["AGENT_API_KEY"] = "test-key"
        c_gu_live, b_gu_live = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "arbitrary goal", "phase": "EXECUTE_SILENTLY", "campaign_lease": lease1},
        )
        self.assertEqual(c_gu_live, 403)
        self.assertEqual(b_gu_live["error_code"], "STEPS_DIGEST_MISMATCH")

        # L-3: stop_bg_invoked is False when stop_bg returns ok=False
        async def _fail_stop(_st: relay.RelayState, pl: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if pl.get("cmd") == "stop_bg":
                return {"ok": False, "error": "busy"}
            return {"ok": True}

        with mock.patch.object(relay, "send_phone_action", side_effect=_fail_stop):
            b_res = await relay.run_batch_steps(self.state, [{"cmd": "ping"}], stop_bg_on_complete=True)
            self.assertFalse(b_res["stop_bg_invoked"])
            ig_res = await relay._execute_campaign_item_groups_async(self.state, [], stop_bg_on_complete=True)
            self.assertFalse(ig_res["teardown_stop_bg_verified"])

        # L-5: Duplicate Content-Length and non-GET /ws rejected
        dup_cl = (
            b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}"
        )
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, dup_cl)).startswith(b"HTTP/1.1 400"))
        post_ws = (
            b"POST /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n"
        )
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, post_ws)).startswith(b"HTTP/1.1 405"))

        # L-2: Offline phone fails precondition check with PRECONDITION_TREE_FAILED
        w1.close()
        await _wait_until(lambda: not self.state.is_mobile_online())
        off_ig = await relay._execute_campaign_item_groups_async(
            self.state,
            [{"item_id": "g_off", "preconditions": {"expect_package": ""}, "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
            stop_bg_on_complete=False,
        )
        self.assertEqual(off_ig["unexpected_findings"][0]["reason"], "PRECONDITION_TREE_FAILED")

        # M-1: list_unclaimed_tasks_page paginates past rejected head page
        pages = [
            {"files": [{"id": f"bad-{i}", "name": f"task-b{i}.json", "shared": True, "ownedByMe": False} for i in range(10)], "nextPageToken": "p2"},
            {"files": [{"id": "good-1", "name": "task-g1.json", "shared": False, "ownedByMe": True}]},
        ]
        page_calls: list[str] = []

        def _fake_http(_m: str, url: str, *_a: Any, **_kw: Any) -> tuple[int, bytes]:
            page_calls.append(url)
            data = pages.pop(0)
            return 200, json.dumps(data).encode("utf-8")

        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        for i in range(10):
            self.state._rejected_drive_files[f"bad-{i}"] = None
        client = relay.DriveOAuthClient()
        client._access_token = "tok"
        client._creds_fingerprint = ("cid", "csec", "rtok")
        client._expires_at = time.monotonic() + 300
        with mock.patch.object(relay, "_http_request_bytes", side_effect=_fake_http):
            p1, tok = client.list_unclaimed_tasks_page("tok", "q-id")
            self.assertEqual(len(p1), 10)
            self.assertEqual(tok, "p2")
            p2, tok2 = client.list_unclaimed_tasks_page("tok", "q-id", tok)
            self.assertEqual(p2[0]["id"], "good-1")
            self.assertIsNone(tok2)
        self.assertTrue(any("pageToken=p2" in u for u in page_calls))

    async def test_pr18_union_standalone_fallback_and_readiness(self) -> None:
        self.assertNotIn("swipe_scroll", relay._FALLBACK_READONLY_OPS)
        self.assertNotIn("swipe_scroll", relay._FALLBACK_ALLOWED_MOBILE_V3)
        self.assertIn("ui.observe_state", relay._FALLBACK_READONLY_OPS)
        self.assertEqual(relay._lease_err_code("CWE78_CMD_REJECTED: bad"), "CWE78_CMD_REJECTED")
        self.assertEqual(relay._lease_err_code("SLOT_CMD_FORBIDDEN: bad"), "SLOT_CMD_FORBIDDEN")

        saved_cc = relay._chaos_crypto
        try:
            relay._chaos_crypto = None
            with self.assertRaises(relay.Phase0MutationForbiddenError):
                relay._validate_phase0_relay_payload(
                    {"phase": "INVESTIGATE", "cmd": "ping", "steps": [{"cmd": "ping"}]}
                )
            for sw in (
                {"cmd": "ui.swipe", "x1": "NaN", "y1": 0, "x2": 200, "y2": 0, "duration_ms": 250},
                {"cmd": "ui.swipe", "x1": -1e308, "y1": 0, "x2": 1e308, "y2": 0, "duration_ms": 250},
                {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": True},
                {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": 1.5},
                {"cmd": "ui.swipe", "x1": 0, "y1": 0, "x2": 200, "y2": 0, "duration_ms": "250"},
            ):
                with self.assertRaises(relay.Phase0MutationForbiddenError):
                    relay._validate_phase0_relay_payload({"phase": "INVESTIGATE", **sw})
            for mixed in (
                {"cmd": "ping", "steps": None},
                {"cmd": "ping", "item_groups": None},
                {"cmd": "ping", "waves": None},
            ):
                with self.assertRaises(ValueError):
                    relay._verify_plaintext_lease_digests(mixed, {"steps_sha256": "0" * 64})
            ok_steps = [{"cmd": "ping"}]
            ok_sha = relay._canonical_steps_sha256_fallback(ok_steps)
            relay._verify_plaintext_lease_digests(
                {"steps": ok_steps, "approved_items": None},
                {"steps_sha256": ok_sha, "plan_digest_sha256": ok_sha},
            )
            with self.assertRaises(ValueError) as bad_pd:
                relay._verify_plaintext_lease_digests(
                    {"steps": ok_steps, "approved_items": None},
                    {"steps_sha256": ok_sha, "plan_digest_sha256": "é" * 64},
                )
            self.assertEqual(relay._lease_err_code(str(bad_pd.exception)), "PLAN_DIGEST_MISMATCH")
            c_desk, b_desk = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "browser.open"}
            )
            self.assertEqual(c_desk, 403)
            self.assertEqual(b_desk["error_code"], "SLOT_CMD_FORBIDDEN")
            c_sh, b_sh = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {"steps": [{"cmd": "shell"}]}
            )
            self.assertEqual(c_sh, 403)
            self.assertEqual(b_sh["error_code"], "CWE78_CMD_REJECTED")
            drv_waves = [{"wave_index": 0, "steps": [{"cmd": "ping"}]}]
            w_lease = _make_test_campaign_lease("union-wave", drv_waves, now_ms=self.fake_now_ms)
            drv_w = await relay._execute_drive_task_payload(
                self.state, "t-union-wave", {"waves": drv_waves, "campaign_lease": w_lease}
            )
            self.assertEqual(drv_w["error_code"], "UNSUPPORTED_CONTAINER")
            self.assertIn("per-wave", drv_w["summary"])
            self.assertFalse(self.state.campaign_ledger.has_active_lease("union-wave"))
        finally:
            relay._chaos_crypto = saved_cc

        c_hb, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {
                "slot": "desktop",
                "nickname": "workstation",
                "platform": "linux",
                "readiness": {
                    "background_ready": True,
                    "restore_token_present": True,
                    "v_basic_benign": "basic configuration",
                    "v_basic": "Basic dXNlcjpwYXNz",
                    "passphrase": "DROP_ME",
                    "Bearer abcdefgh12345678": "DROP_KEY",
                },
            },
        )
        self.assertEqual(c_hb, 200)
        san = self.state.devices["desktop"]["readiness"]
        self.assertEqual(san["v_basic_benign"], "basic configuration")
        self.assertEqual(san["v_basic"], "[REDACTED]")
        self.assertNotIn("DROP_ME", json.dumps(san))
        self.assertNotIn("DROP_KEY", json.dumps(san))
        prior = dict(self.state.devices["desktop"])
        c_big, b_big = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {
                "slot": "desktop",
                "nickname": "workstation-other",
                "platform": "macos",
                "readiness": {f"k{i:02d}": "a" * 256 for i in range(64)},
            },
        )
        self.assertEqual(c_big, 400)
        self.assertIn("16 KiB", b_big["error"])
        self.assertEqual(self.state.devices["desktop"], prior)

    async def test_t2_r1_adversarial_regressions(self) -> None:
        import struct

        self.assertIn("desktop.readiness", relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS)
        self.assertIn("goal", relay._DIRECT_ENVELOPE_DISALLOWED_KEYS)

        tap1 = [{"cmd": "tap", "x": 1, "y": 2}]
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-r1-ws-key-001")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)

        # (1) _chaos_crypto loaded + absent: mixed cmd+container, leased desktop-only /rpc, nested containers
        saved_cc = relay._chaos_crypto
        try:
            for cc_val in (saved_cc, None):
                relay._chaos_crypto = cc_val
                mode = "loaded" if cc_val is not None else "fallback"
                with self.subTest(mode=mode):
                    c_mix, _ = await asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping", "steps": [{"cmd": "ping"}]}
                    )
                    self.assertEqual(c_mix, 403)
                    d_step = {"cmd": "desktop.window_list"}
                    d_lease = _make_test_campaign_lease(f"t2-desk-{mode}", [d_step], now_ms=self.fake_now_ms)
                    c_dk, b_dk = await asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/rpc", {**d_step, "campaign_lease": d_lease}
                    )
                    self.assertEqual(c_dk, 403)
                    self.assertEqual(b_dk["error_code"], "SLOT_CMD_FORBIDDEN")
                    self.assertFalse(self.state.campaign_ledger.has_active_lease(f"t2-desk-{mode}"))
                    nested_steps = [{"cmd": "ping", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}]
                    c_nb, _ = await asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/batch", {"steps": nested_steps}
                    )
                    self.assertEqual(c_nb, 403)
                    d_nd = await relay._execute_drive_task_payload(
                        self.state, f"t2-nd-{mode}", {"steps": nested_steps}
                    )
                    self.assertEqual(d_nd["status"], "error")
                    nested_sh = [{"cmd": "ping", "meta": {"inner": [{"shell": "id"}]}}]
                    c_ns, _ = await asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/batch", {"steps": nested_sh}
                    )
                    self.assertEqual(c_ns, 403)
                    self.assertTrue(relay._is_mutating_rpc_payload({"cmd": "ping", "steps": []}))
                    if cc_val is None:
                        with self.assertRaisesRegex(ValueError, "SLOT_CMD_FORBIDDEN"):
                            relay._fallback_validate_mobile_task({"cmd": "Browser.open"})
        finally:
            relay._chaos_crypto = saved_cc

        # (2) v2 envelope with injected campaign_lease/phase rejected; passthrough skips ledger mutation on /rpc & Drive
        v2_base = {"v": 2, "alg": "ECDSA-P256+AES-256-GCM", "ciphertext_b64": "AAAA", "sig_b64": "BBBB"}
        p_lease = _make_test_campaign_lease("t2-v2-inj", tap1, now_ms=self.fake_now_ms)
        for bad_v2 in (
            {**v2_base, "campaign_lease": p_lease},
            {**v2_base, "phase": "EXECUTE_SILENTLY"},
            {"chaos_envelope_v2": v2_base, "campaign_lease": p_lease},
            {"chaos_envelope_v2": v2_base, "phase": "INVESTIGATE"},
        ):
            c_v2, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", bad_v2)
            self.assertEqual(c_v2, 403)
            c_v2b, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", bad_v2)
            self.assertEqual(c_v2b, 403)
            d_v2 = await relay._execute_drive_task_payload(self.state, "t2-v2-d", bad_v2)
            self.assertEqual(d_v2["status"], "error")
        v3_pass = {
            "v": 3,
            "version": "3.0",
            "alg": "ECDSA-P256+AES-256-GCM",
            "target_nickname": "phone",
            "steps_sha256": p_lease["steps_sha256"],
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
            "campaign_lease": p_lease,
        }
        c_vp, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", v3_pass)
        self.assertEqual(c_vp, 200)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("t2-v2-inj"))
        self.assertTrue(self.state.passthrough_campaign_ledger.has_active_lease("t2-v2-inj"))
        d_lease = _make_test_campaign_lease("t2-v3-pass-d", tap1, now_ms=self.fake_now_ms)
        v3_pass_d = {**v3_pass, "steps_sha256": d_lease["steps_sha256"], "campaign_lease": d_lease}
        d_vp = await relay._execute_drive_task_payload(self.state, "t2-v3-pass", v3_pass_d)
        self.assertEqual(d_vp["status"], "completed")
        self.assertFalse(self.state.campaign_ledger.has_active_lease("t2-v3-pass-d"))
        self.assertTrue(self.state.passthrough_campaign_ledger.has_active_lease("t2-v3-pass-d"))

        # (3) CampaignLeaseLedger hardening
        ledger = relay.CampaignLeaseLedger()
        cl0 = _make_test_campaign_lease("t2-l1", tap1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(cl0, device_id="mobile", session_id="owner-s", now_ms=self.fake_now_ms, source="batch")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave({**cl0, "wave_index": 1}, device_id="mobile", session_id="", now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(cl0, device_id="mobile", session_id="", now_ms=self.fake_now_ms)
        # validate-before-mutate preserves session_key & steps_sha256
        cl_unbound = {**_make_test_campaign_lease("t2-l2", tap1, now_ms=self.fake_now_ms), "steps_sha256": ""}
        ledger.register_or_verify_wave(cl_unbound, device_id="mobile", session_id="", now_ms=self.fake_now_ms, source="endpoint")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave(
                {**cl_unbound, "wave_index": 1, "steps_sha256": cl0["steps_sha256"], "expires_at_ms": cl_unbound["expires_at_ms"] + 1000},
                device_id="mobile",
                session_id="attacker-s",
                now_ms=self.fake_now_ms,
            )
        saved_rec = ledger._entries[("mobile", "t2-l2")]
        self.assertEqual(saved_rec["session_key"], "")
        self.assertEqual(saved_rec["steps_sha256"], "")
        for bad_l in (
            {k: v for k, v in _make_test_campaign_lease("t2-bad-pol", tap1, now_ms=self.fake_now_ms).items() if k != "unexpected_policy"},
            _make_test_campaign_lease("t2-bad-mw0", tap1, max_waves=0, now_ms=self.fake_now_ms),
            _make_test_campaign_lease("t2-bad-mw65", tap1, max_waves=65, now_ms=self.fake_now_ms),
            _make_test_campaign_lease("t2-bad-ttl", tap1, ttl_ms=900_001, now_ms=self.fake_now_ms),
        ):
            with self.assertRaises(ValueError):
                ledger.register_or_verify_wave(bad_l, device_id="mobile", now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave(
                {**cl0, "wave_index": 1, "steps_sha256": ""},
                device_id="mobile",
                session_id="owner-s",
                now_ms=self.fake_now_ms,
            )
        # Read-only /rpc with wave_index=2 must NOT advance last_wave_index or register new campaign
        c_ro_new, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"cmd": "ping", "campaign_lease": _make_test_campaign_lease("t2-ro-none", tap1, now_ms=self.fake_now_ms)},
        )
        self.assertEqual(c_ro_new, 200)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("t2-ro-none"))
        ro_adv = _make_test_campaign_lease("t2-ro-adv", tap1, now_ms=self.fake_now_ms)
        self.state.campaign_ledger.register_or_verify_wave(ro_adv, device_id="mobile", now_ms=self.fake_now_ms, source="batch")
        c_ro_w2, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping", "campaign_lease": {**ro_adv, "wave_index": 2}}
        )
        self.assertEqual(c_ro_w2, 200)
        self.assertEqual(self.state.campaign_ledger._entries[("mobile", "t2-ro-adv")]["last_wave_index"], 0)

        # (4) Plaintext INVESTIGATE + campaign_lease, empty INVESTIGATE, conflicting outer vs inner phase
        for ep, body_inv in (
            ("/rpc", {"phase": "INVESTIGATE", "campaign_lease": cl0}),
            ("/batch", {"phase": "INVESTIGATE", "steps": [{"cmd": "ping"}], "campaign_lease": cl0}),
            ("/rpc", {"phase": "INVESTIGATE"}),
            ("/batch", {"phase": "INVESTIGATE"}),
        ):
            c_inv, b_inv = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{ep}", body_inv)
            self.assertEqual(c_inv, 403)
            self.assertEqual(b_inv["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        d_inv_l = await relay._execute_drive_task_payload(
            self.state, "t2-inv-l", {"phase": "INVESTIGATE", "goal": "inspect", "campaign_lease": cl0}
        )
        self.assertEqual(d_inv_l["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        relay._validate_phase0_relay_payload({"phase": "INVESTIGATE", "goal": "inspect"}, allow_goal=True)
        for bad_conf in (
            {"phase": "INVESTIGATE", "chaos_envelope_v3": {**v3_pass, "phase": "EXECUTE_SILENTLY"}},
            {"phase": "EXECUTE_SILENTLY", "chaos_envelope_v3": {**v3_pass, "phase": "INVESTIGATE"}},
        ):
            c_cf, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", bad_conf)
            self.assertEqual(c_cf, 403)
            c_cfb, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", bad_conf)
            self.assertEqual(c_cfb, 403)
            d_cf = await relay._execute_drive_task_payload(self.state, "t2-cf", bad_conf)
            self.assertEqual(d_cf["status"], "error")

        # (5) GET /devices readiness + new secret patterns + >64-char key drop + _load_devices_state sanitization
        akia = "AK" + "IA" + "0123456789ABCDEF"
        sk_live = "sk_" + "live_" + "A" * 20
        hex64 = "a1b2" * 16
        dsn = "https://" + "usr:pw" + "@example.invalid/db"
        long_key = "k" + "x" * 70
        c_hb2, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {
                "slot": "desktop",
                "nickname": "workstation",
                "platform": "linux",
                "readiness": {
                    "background_ready": True,
                    "k_ok": "safe",
                    long_key: "DROP_LONG_KEY",
                    "k_akia": akia,
                    "k_sk": sk_live,
                    "k_hex": hex64,
                    "k_dsn": dsn,
                },
            },
        )
        self.assertEqual(c_hb2, 200)
        c_dev, b_dev = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(c_dev, 200)
        mob_r = b_dev["devices"][0]["readiness"]
        desk_r = b_dev["devices"][1]["readiness"]
        self.assertIn("background_ready", mob_r)
        self.assertEqual(desk_r["k_ok"], "safe")
        self.assertNotIn(long_key[:64], desk_r)
        for s_val in (akia, sk_live, hex64, "usr:pw"):
            self.assertNotIn(s_val, json.dumps(desk_r))
        # Dirty persisted state sanitized on load & capabilities capped at 64 chars
        dirty_file = Path(self._td.name) / "dirty_devices.json"
        dirty_file.write_text(
            json.dumps({
                "devices": {
                    "desktop": {
                        "enrolled": True,
                        "nickname": "workstation",
                        "platform": "linux",
                        "capabilities": ["c" * 100],
                        "readiness": {"k_sk": sk_live, "ok_flag": True},
                    }
                }
            }),
            encoding="utf-8",
        )
        reloaded = relay.RelayState(TEST_SECRET, devices_state_path=dirty_file, load_persisted_state=True)
        self.assertEqual(len(reloaded.devices["desktop"]["capabilities"][0]), 64)
        self.assertEqual(reloaded.devices["desktop"]["readiness"]["k_sk"], "[REDACTED]")
        self.assertTrue(reloaded.devices["desktop"]["readiness"]["ok_flag"])

        # (6) Graceful shutdown cancels overdue _bg_tasks & closes live WS cleanly (including serve())
        async def _stuck_bg() -> None:
            await asyncio.sleep(60.0)

        stuck_t = asyncio.create_task(_stuck_bg())
        relay._track_bg_task(self.state, stuck_t)
        await asyncio.wait_for(relay._shutdown_relay_state(self.state), timeout=4.0)
        self.assertTrue(stuck_t.cancelled() or stuck_t.done())

        os.environ["CHAOS_DEVICES_STATE_FILE"] = str(Path(self._td.name) / "serve_devices.json")
        orig_start_server = asyncio.start_server
        srv_ready: asyncio.Future[int] = asyncio.get_running_loop().create_future()

        async def _capture_start_server(*a: Any, **kw: Any) -> asyncio.Server:
            srv = await orig_start_server(*a, **kw)
            if not srv_ready.done():
                srv_ready.set_result(srv.sockets[0].getsockname()[1])
            return srv

        with mock.patch.object(asyncio, "start_server", side_effect=_capture_start_server):
            serve_task = asyncio.create_task(relay.serve("127.0.0.1", 0, TEST_SECRET))
            srv_port = await asyncio.wait_for(srv_ready, timeout=2.0)
            sr, sw = await _open_authed_ws("127.0.0.1", srv_port, TEST_SECRET, key_bytes=b"t2-srv-ws-key-06")
            try:
                serve_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(serve_task, timeout=4.0)
                self.assertEqual(await asyncio.wait_for(sr.read(16), timeout=2.0), b"\x88\x00")
            finally:
                sw.close()

        # (7) WS RSV / reserved opcode / mid-fragmentation data frame close with 1002
        async def _check_ws_1002(raw_frame: bytes, key_b: bytes) -> None:
            rr, ww = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=key_b)
            try:
                ww.write(raw_frame)
                await ww.drain()
                b0, b1 = await asyncio.wait_for(rr.readexactly(2), timeout=2.0)
                self.assertEqual(b0 & 0x0F, 0x8)
                plen = b1 & 0x7F
                pl = await asyncio.wait_for(rr.readexactly(plen), timeout=2.0)
                self.assertEqual(struct.unpack("!H", pl[:2])[0], 1002)
            finally:
                ww.close()

        await _check_ws_1002(b"\xC1\x80\x01\x02\x03\x04", b"t2-rsv-ws-key-01")
        await _check_ws_1002(b"\x8B\x80\x01\x02\x03\x04", b"t2-opc-ws-key-02")
        await _check_ws_1002(
            _ws_client_frame(0x1, b"{", fin=False) + _ws_client_frame(0x1, b"{}", fin=True),
            b"t2-mfr-ws-key-03",
        )

        # (8) goal_preauth denied on APPROVE_ONCE / REPORT_ALL
        os.environ["AGENT_API_KEY"] = "test-key"
        r2, w2 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-goal-ws-key-4")
        self._spawn_phone_echo(r2, w2, cmds)
        await _wait_until(self.state.is_mobile_online)
        for ph in ("APPROVE_ONCE", "REPORT_ALL"):
            g_text = f"check {ph}"
            g_lease = _make_test_campaign_lease(f"t2-gp-{ph.lower()}", [{"cmd": "goal", "goal": g_text}], now_ms=self.fake_now_ms)
            seen_preauth: list[bool] = []

            async def _fake_goal(*_a: Any, batch_preauthorized: bool = False, **_kw: Any) -> dict[str, Any]:
                seen_preauth.append(batch_preauthorized)
                return {"ok": True, "status": "completed", "summary": "ok", "steps_executed": 0}

            with mock.patch.object(relay, "run_goal_loop", side_effect=_fake_goal):
                c_gp, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/goal", {"goal": g_text, "phase": ph, "campaign_lease": g_lease}
                )
            self.assertEqual(c_gp, 200)
            self.assertEqual(seen_preauth, [False])
        w1.close()
        w2.close()

        # (9) Drive pagination skips empty-id and DONE_ rows
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        r3, w3 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-drv-ws-key-05")
        self._spawn_phone_echo(r3, w3, cmds)
        await _wait_until(self.state.is_mobile_online)
        pages_seen: list[str | None] = []

        class PagedDrive:
            def get_access_token(self, *_a: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(self, _tok: str, _qid: str, ptok: str | None) -> tuple[list[dict[str, Any]], str | None]:
                pages_seen.append(ptok)
                if ptok is None:
                    return [{"id": "", "name": "empty.json"}, {"id": "d1", "name": "DONE_old.json"}], "p2"
                return [], None

        self.assertEqual(await relay.process_drive_queue_once(self.state, drive_client=PagedDrive()), 0)  # type: ignore[arg-type]
        self.assertEqual(pages_seen, [None, "p2"])

        # (10) send_phone_action closes wedged writer on send timeout
        wedged_writer = self.state.phone_writer
        with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=asyncio.TimeoutError("wedged")):
            to_res = await relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=2.0)
        self.assertFalse(to_res["ok"])
        self.assertIsNone(self.state.phone_writer)
        assert wedged_writer is not None
        self.assertTrue(wedged_writer.is_closing())
        w3.close()

    async def test_t2_r2_adversarial_regressions(self) -> None:
        import struct

        tap1 = [{"cmd": "tap", "x": 1, "y": 2}]
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-r2-ws-key-001")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)

        # MAJOR #1: non-None drive_client implementing list_unclaimed_tasks_page paginates
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        pages_seen: list[str | None] = []

        class ExplicitPagedDrive:
            def get_access_token(self, *_a: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(
                self, _tok: str, _qid: str, ptok: str | None
            ) -> tuple[list[dict[str, Any]], str | None]:
                pages_seen.append(ptok)
                if ptok is None:
                    return [{"id": "", "name": "empty.json"}, {"id": "d1", "name": "DONE_old.json"}], "p2"
                return [], None

            def list_unclaimed_tasks(self, *_a: str) -> list[dict[str, Any]]:
                raise AssertionError("list_unclaimed_tasks should not be called when list_unclaimed_tasks_page exists")

        self.assertEqual(
            await relay.process_drive_queue_once(self.state, drive_client=ExplicitPagedDrive()),  # type: ignore[arg-type]
            0,
        )
        self.assertEqual(pages_seen, [None, "p2"])

        # MAJOR #2: Drive forbidden keys before branching & unleased validation with task_doc (incl. steps==[])
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        for tid, doc, exp_code in (
            ("r2-d1", {"waves": [{"steps": [{"cmd": "ping"}]}], "meta": {"shell": "id"}}, "PHASE0_MUTATION_FORBIDDEN"),
            ("r2-d2", {"steps": [{"cmd": "ping"}], "shell": "id", "cmd": "ping", "waves": None}, "PHASE0_MUTATION_FORBIDDEN"),
            ("r2-d3", {"steps": [], "shell": "id"}, "PHASE0_MUTATION_FORBIDDEN"),
            ("r2-d4", {"steps": [], "waves": None}, "PAYLOAD_INVALID"),
            ("r2-d5", {"steps": [{"cmd": "ping"}], "cmd": "ping"}, "PAYLOAD_INVALID"),
            ("r2-d6", {"steps": []}, "CWE78_CMD_REJECTED"),
            ("r2-d7", {"phase": "EXECUTE_SILENTLY", "goal": "run it"}, "UNLEASED_MUTATION_FORBIDDEN"),
        ):
            res_d = await relay._execute_drive_task_payload(self.state, tid, doc)
            self.assertEqual(res_d["status"], "error", msg=tid)
            self.assertEqual(res_d["error_code"], exp_code, msg=f"{tid}: {res_d}")

        # MAJOR #3: /batch checks forbidden keys before branching & validates unleased steps==[] / mixed containers
        for body_b, exp_code in (
            ({"waves": [{"steps": [{"cmd": "ping"}]}], "meta": {"shell": "id"}}, "PHASE0_MUTATION_FORBIDDEN"),
            ({"steps": [{"cmd": "ping"}], "meta": {"shell": "id"}}, "PHASE0_MUTATION_FORBIDDEN"),
            ({"steps": [], "shell": "id"}, "PHASE0_MUTATION_FORBIDDEN"),
            ({"steps": [], "waves": None}, "PAYLOAD_INVALID"),
            ({"steps": []}, "CWE78_CMD_REJECTED"),
        ):
            cb, bb = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", body_b)
            self.assertEqual(cb, 403, msg=f"{body_b}: {bb}")
            self.assertEqual(bb.get("error_code"), exp_code, msg=f"{body_b}: {bb}")

        # MAJOR #4: plaintext /rpc rejects container/goal keys and requires non-empty string cmd
        for body_r in (
            {"steps": [{"cmd": "ping"}]},
            {"item_groups": [{"item_id": "i1", "steps": [{"cmd": "ping"}]}]},
            {"waves": [{"steps": [{"cmd": "ping"}]}]},
            {"goal": "inspect"},
            {"cmd": ""},
            {"cmd": 123},
            {},
        ):
            cr, br = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", body_r)
            self.assertEqual(cr, 403, msg=f"{body_r}: {br}")
            self.assertIn("error_code", br)

        # MAJOR #5 + MINOR #6 + MINOR #9: Drive passthrough INVESTIGATE+lease, isolated passthrough ledger, wrapper checks
        p_lease = _make_test_campaign_lease("t2-r2-pass", tap1, now_ms=self.fake_now_ms)
        v3_pass = {
            "v": 3,
            "version": "3.0",
            "alg": "ECDSA-P256+AES-256-GCM",
            "target_nickname": "phone",
            "steps_sha256": p_lease["steps_sha256"],
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
            "campaign_lease": p_lease,
        }
        v3_inv_lease = {**v3_pass, "phase": "INVESTIGATE"}
        d_inv_p = await relay._execute_drive_task_payload(self.state, "r2-inv-p", v3_inv_lease)
        self.assertEqual(d_inv_p["status"], "error")
        self.assertEqual(d_inv_p["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        d_inv_o = await relay._execute_drive_task_payload(
            self.state,
            "r2-inv-o",
            {"chaos_envelope_v3": {**v3_pass, "phase": "INVESTIGATE"}, "campaign_lease": p_lease},
        )
        self.assertEqual(d_inv_o["status"], "error")

        c_p1, b_p1 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", v3_pass)
        self.assertEqual(c_p1, 200, msg=b_p1)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("t2-r2-pass"))
        self.assertTrue(self.state.passthrough_campaign_ledger.has_active_lease("t2-r2-pass"))
        c_p2, b_p2 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", v3_pass)
        self.assertEqual(c_p2, 409)
        self.assertEqual(b_p2.get("error_code"), "APPROVAL_BUDGET_EXCEEDED")

        # MINOR #9: outer campaign_lease on v3 wrapper & outer session_id when inner empty rejected
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v3": v3_pass, "campaign_lease": p_lease}, v3_pass)
        with self.assertRaises(ValueError):
            relay._resolve_envelope_session_id({"chaos_envelope_v3": v3_pass, "session_id": "outer-s"}, v3_pass)
        c_wrap_l, b_wrap_l = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"chaos_envelope_v3": v3_pass, "campaign_lease": p_lease}
        )
        self.assertEqual(c_wrap_l, 403)
        self.assertIn("error_code", b_wrap_l)
        c_wrap_b, b_wrap_b = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"chaos_envelope_v3": v3_pass, "campaign_lease": p_lease}
        )
        self.assertEqual(c_wrap_b, 403)
        self.assertIn("error_code", b_wrap_b)

        # MINOR #8: strict ints, empty steps_sha256 on wave>=1, and max TTL without issued_at_ms
        ledger = relay.CampaignLeaseLedger()
        cl_base = _make_test_campaign_lease("r2-l1", tap1, now_ms=self.fake_now_ms)
        for bad_val in ("0", True):
            with self.assertRaises(ValueError):
                ledger.register_or_verify_wave({**cl_base, "wave_index": bad_val}, now_ms=self.fake_now_ms)
        cl_no_iss = {k: v for k, v in cl_base.items() if k != "issued_at_ms"}
        cl_no_iss["expires_at_ms"] = self.fake_now_ms + relay._MAX_CAMPAIGN_LEASE_TTL_MS + 1
        with self.assertRaisesRegex(ValueError, "TTL_WINDOW_INVALID"):
            ledger.register_or_verify_wave(cl_no_iss, now_ms=self.fake_now_ms)
        cl_unbound = {**_make_test_campaign_lease("r2-lu", tap1, now_ms=self.fake_now_ms), "steps_sha256": ""}
        ledger.register_or_verify_wave(cl_unbound, now_ms=self.fake_now_ms, source="endpoint")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave({**cl_unbound, "wave_index": 1, "steps_sha256": ""}, now_ms=self.fake_now_ms)

        # MINOR #11 + NIT: _prevalidate_item_groups fallback & non-list guard, /goal invalid phase & forbidden keys
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._prevalidate_item_groups([{"item_id": "x", "steps": 123}])
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._prevalidate_item_groups([{"item_id": "x", "steps": [], "recovery_nav": "bad"}])
        saved_cc = relay._chaos_crypto
        try:
            relay._chaos_crypto = None
            with self.assertRaisesRegex(ValueError, "CWE78_CMD_REJECTED"):
                relay._prevalidate_item_groups([{"item_id": "x", "steps": [{"cmd": "unknown_cmd"}]}])
            for bad_doc in (
                {"cmd": "ping", "meta": {"shell": "id"}},
                {"item_groups": [{"steps": [{"cmd": "ping"}], "meta": {"exec": "id"}}]},
                {"waves": [{"steps": [{"cmd": "ping"}], "meta": {"bash": "id"}}]},
            ):
                with self.assertRaisesRegex(ValueError, "CWE78_CMD_REJECTED"):
                    relay._fallback_validate_mobile_task(bad_doc)
        finally:
            relay._chaos_crypto = saved_cc
        cg_bad, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/goal", {"goal": "x", "phase": "BOGUS"}
        )
        self.assertEqual(cg_bad, 400)
        cg_sh, bg_sh = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/goal", {"goal": "x", "meta": {"shell": "id"}}
        )
        self.assertEqual(cg_sh, 403)
        self.assertEqual(bg_sh.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")

        # MINOR #10: timeout covers lock acquisition + rechecks is_closing
        fake_w = mock.MagicMock()
        fake_w.is_closing.return_value = False
        held_lock = asyncio.Lock()
        await held_lock.acquire()
        self.state._writer_locks[fake_w] = held_lock  # type: ignore[index]
        try:
            with self.assertRaises(asyncio.TimeoutError):
                await relay._send_ws_frame_locked(self.state, fake_w, 0x1, b"{}", timeout_s=0.05)  # type: ignore[arg-type]
        finally:
            held_lock.release()
            self.state._writer_locks.pop(fake_w, None)  # type: ignore[arg-type]

        close_seq = [False, True]
        fake_w2 = mock.MagicMock()
        fake_w2.is_closing.side_effect = lambda: close_seq.pop(0) if close_seq else True
        with self.assertRaises(ConnectionError):
            await relay._send_ws_frame_locked(self.state, fake_w2, 0x1, b"{}", timeout_s=0.5)  # type: ignore[arg-type]

        # NIT: replacing active phone_writer fails pending mobile RPC futures without affecting desktop
        old_fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.state.pending["r2-old-rpc"] = old_fut
        assert self.state.phone_writer is not None
        self.state._pending_owners["r2-old-rpc"] = (self.state.phone_writer, "mobile")
        r2, w2 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-r2-ws-key-002")
        self._spawn_phone_echo(r2, w2, cmds)
        await _wait_until(lambda: old_fut.done())
        self.assertFalse(old_fut.result()["ok"])
        self.assertEqual(self.state.pending, {})
        w1.close()

        # WS 0x3 reserved non-control opcode, unexpected 0x0, and 0x2 mid-fragmentation -> 1002
        async def _check_ws_1002(raw_frame: bytes, key_b: bytes) -> None:
            rr, ww = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=key_b)
            try:
                ww.write(raw_frame)
                await ww.drain()
                b0, b1 = await asyncio.wait_for(rr.readexactly(2), timeout=2.0)
                self.assertEqual(b0 & 0x0F, 0x8)
                plen = b1 & 0x7F
                pl = await asyncio.wait_for(rr.readexactly(plen), timeout=2.0)
                self.assertEqual(struct.unpack("!H", pl[:2])[0], 1002)
            finally:
                ww.close()

        await _check_ws_1002(_ws_client_frame(0x3, b""), b"t2-r2-op3-key-01")
        await _check_ws_1002(_ws_client_frame(0x0, b""), b"t2-r2-op0-key-02")
        await _check_ws_1002(
            _ws_client_frame(0x1, b"{", fin=False) + _ws_client_frame(0x2, b"\x00", fin=True),
            b"t2-r2-op2-key-03",
        )

        # Timeout cleans up _writer_locks and pending
        r3, w3 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t2-r2-to-key-004")
        self._spawn_phone_echo(r3, w3, cmds)
        await _wait_until(self.state.is_mobile_online)
        wedged_w = self.state.phone_writer
        assert wedged_w is not None
        with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=asyncio.TimeoutError("wedged")):
            to_res = await relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=2.0)
        self.assertFalse(to_res["ok"])
        self.assertIsNone(self.state.phone_writer)
        self.assertNotIn(wedged_w, self.state._writer_locks)
        self.assertEqual(self.state.pending, {})
        w2.close()
        w3.close()

        # MINOR #10: non-cancel exception in bg task still runs _shutdown_relay_state & server.wait_closed()
        os.environ["CHAOS_DEVICES_STATE_FILE"] = str(Path(self._td.name) / "serve_r2_devices.json")
        orig_start_server = asyncio.start_server
        srv_ready: asyncio.Future[int] = asyncio.get_running_loop().create_future()
        worker_failed = asyncio.Event()

        async def _cap_srv(*a: Any, **kw: Any) -> asyncio.Server:
            srv = await orig_start_server(*a, **kw)
            if not srv_ready.done():
                srv_ready.set_result(srv.sockets[0].getsockname()[1])
            return srv

        async def _boom_worker(_state: relay.RelayState) -> None:
            worker_failed.set()
            raise RuntimeError("boom")

        shutdown_called = False
        orig_shutdown = relay._shutdown_relay_state

        async def _wrap_shutdown(st: relay.RelayState) -> None:
            nonlocal shutdown_called
            shutdown_called = True
            await orig_shutdown(st)

        with (
            mock.patch.object(asyncio, "start_server", side_effect=_cap_srv),
            mock.patch.object(relay, "drive_task_worker", side_effect=_boom_worker),
            mock.patch.object(relay, "_shutdown_relay_state", side_effect=_wrap_shutdown),
        ):
            serve_task = asyncio.create_task(relay.serve("127.0.0.1", 0, TEST_SECRET))
            await asyncio.wait_for(srv_ready, timeout=2.0)
            await asyncio.wait_for(worker_failed.wait(), timeout=2.0)
            serve_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(serve_task, timeout=4.0)
        self.assertTrue(shutdown_called)

    async def test_snapshot_ws_connected_and_drive_hinted_slot_skip(self) -> None:
        snaps = self.state.snapshot_devices()
        by_slot = {d["slot"]: d for d in snaps}
        self.assertIn("ws_connected", by_slot["mobile"])
        self.assertIn("ws_connected", by_slot["desktop"])
        self.assertIs(by_slot["desktop"]["ws_connected"], False)

        # Fake live desktop writer so Drive worker enters the loop with mobile offline.
        self.state.devices["desktop"]["enrolled"] = True
        self.state.devices["desktop"]["disconnected_by_user"] = False
        self.state.desktop_writer = mock.Mock()  # type: ignore[assignment]
        self.state.phone_writer = None
        claimed: list[str] = []
        uploaded: dict[str, dict[str, Any]] = {}
        pages_seen: list[str | None] = []
        owner_hash = "a" * 64

        class PagedHintedDrive:
            def get_access_token(self, *_a: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(
                self, _tok: str, _folder: str, page_token: str | None = None
            ) -> tuple[list[dict[str, Any]], str | None]:
                pages_seen.append(page_token)
                if page_token is None:
                    return (
                        [
                            {
                                "id": "m-skip",
                                "name": "task-mob-skip.json",
                                "shared": False,
                                "ownedByMe": True,
                                "owners": [{"me": True}],
                                "permissions": [{"type": "user", "role": "owner"}],
                                "appProperties": {"owner_hash": owner_hash, "target_slot": "mobile"},
                            },
                            {
                                "id": "bad-mob",
                                "name": "task-bad-mob.json",
                                "shared": True,
                                "ownedByMe": False,
                                "owners": [{"me": False}],
                                "permissions": [{"type": "anyone", "role": "reader"}],
                                "appProperties": {"owner_hash": "f" * 64, "target_slot": "mobile"},
                            },
                        ],
                        "p2",
                    )
                return (
                    [
                        {
                            "id": "d-run",
                            "name": "task-desk-run.json",
                            "shared": False,
                            "ownedByMe": True,
                            "owners": [{"me": True}],
                            "permissions": [{"type": "user", "role": "owner"}],
                            "appProperties": {"owner_hash": owner_hash, "target_slot": "desktop"},
                        }
                    ],
                    None,
                )

            def claim_file(self, _tok: str, fid: str, name: str) -> dict[str, Any]:
                claimed.append(fid)
                return {"id": fid, "name": f"DONE_{name}"}

            def download_json(self, _tok: str, _fid: str) -> dict[str, Any]:
                return {"task_id": "d-run-t", "steps": [{"cmd": "ping"}]}

            def upload_result(
                self, _tok: str, _folder: str, task_id: str, payload: dict[str, Any]
            ) -> dict[str, Any]:
                uploaded[task_id] = payload
                return {"id": f"up-{task_id}"}

        try:
            snaps_on = {d["slot"]: d for d in self.state.snapshot_devices()}
            self.assertIs(snaps_on["desktop"]["ws_connected"], True)
            self.state.devices["desktop"]["disconnected_by_user"] = True
            self.assertIs(
                next(d for d in self.state.snapshot_devices() if d["slot"] == "desktop")["ws_connected"],
                False,
            )
            self.state.devices["desktop"]["disconnected_by_user"] = False

            with mock.patch.dict(
                os.environ,
                {
                    "GDRIVE_CLIENT_ID": "cid",
                    "GDRIVE_CLIENT_SECRET": "csec",
                    "GDRIVE_REFRESH_TOKEN": "rtok",
                    "GDRIVE_QUEUE_FOLDER_ID": "mock-q-id",
                    "GDRIVE_RESULTS_FOLDER_ID": "mock-r-id",
                    "CHAOS_EXPECTED_OWNER_HASH": owner_hash,
                },
                clear=False,
            ):
                processed = await relay.process_drive_queue_once(self.state, drive_client=PagedHintedDrive())  # type: ignore[arg-type]
            self.assertEqual(pages_seen, [None, "p2"])
            self.assertIn("bad-mob", self.state._rejected_drive_files)
            self.assertIn("bad-mob", uploaded)
            self.assertEqual(claimed, ["d-run"])
            self.assertEqual(processed, 2)
        finally:
            self.state.desktop_writer = None

    async def test_cycle1_asn1_negative_idx_cmd_digest_batch_unleased_waves_and_shutdown_drain(self) -> None:
        # #14: _asn1_read_tlv rejects negative idx
        with self.assertRaisesRegex(ValueError, "ASN1_PARSE_ERROR"):
            relay._asn1_read_tlv(b"\x02\x01\x01", -1)

        # #14: _verify_plaintext_lease_digests rejects non-canonical keys and mismatched cmd digest
        with self.assertRaisesRegex(ValueError, "Non-canonical container key"):
            relay._verify_plaintext_lease_digests({"STEPS": [{"cmd": "ping"}]}, {"steps_sha256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "cmd digest"):
            relay._verify_plaintext_lease_digests({"cmd": "ping"}, {"steps_sha256": "0" * 64})

        # #14: unleased /batch waves (including non-canonical case) returns 403 UNLEASED_MUTATION_FORBIDDEN matching Drive
        for key in ("waves", "WAVES", " waves "):
            c_uw, b_uw = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {key: [{"steps": [{"cmd": "ping"}]}]}
            )
            self.assertEqual(c_uw, 403)
            self.assertEqual(b_uw["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        # #51: _shutdown_relay_state sets _shutting_down and drains in-flight executor writes before returning
        td = tempfile.TemporaryDirectory()
        st = relay.RelayState(TEST_SECRET, devices_state_path=Path(td.name) / "state.json")
        loop = asyncio.get_running_loop()
        write_started = asyncio.Event()
        gate = threading.Event()
        orig_write = st._write_devices_state_bytes

        def _slow_write(seq: int, raw: bytes) -> None:
            loop.call_soon_threadsafe(write_started.set)
            gate.wait(timeout=2.0)
            orig_write(seq, raw)

        st._write_devices_state_bytes = _slow_write  # type: ignore[method-assign]
        save_task = asyncio.create_task(st.save_devices_state_async())
        await asyncio.wait_for(write_started.wait(), timeout=2.0)
        shutdown_task = asyncio.create_task(relay._shutdown_relay_state(st))
        await _wait_until(lambda: st._shutting_down)
        self.assertFalse(shutdown_task.done())
        gate.set()
        await asyncio.wait_for(shutdown_task, timeout=2.0)
        self.assertTrue(st._shutting_down)
        self.assertEqual(len(st._state_save_futures), 0)
        await asyncio.gather(save_task, return_exceptions=True)
        # Queued post-shutdown _flush_devices_state_bytes_async must be a no-op
        writes_after: list[int] = []
        st._write_devices_state_bytes = lambda seq, _raw: writes_after.append(seq)  # type: ignore[method-assign]
        await st._flush_devices_state_bytes_async(st._state_written_seq + 1, b"{}")
        self.assertEqual(writes_after, [])
        td.cleanup()

    async def test_drive_unleased_waves_case_insensitive_rejected(self) -> None:
        for key in ("waves", "WAVES", " waves "):
            res = await relay._execute_drive_task_payload(
                self.state, f"t-uw-{key.strip()}", {key: [{"steps": [{"cmd": "ping"}]}]}
            )
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

    async def test_edffde8_sync_wrappers_timeouts_drive_and_parity(self) -> None:
        # Duplicate normalized wrapper keys rejected
        v3_env = {"v": 3, "version": "3.0", "alg": relay._ENVELOPE_ALG, "target_slot": "mobile", "ciphertext_b64": "AA==", "sig_b64": "BB=="}
        with self.assertRaisesRegex(ValueError, "Duplicate normalized key"):
            relay._validate_envelope_wrapper_consistency(
                {"chaos_envelope_v3": v3_env, "target_slot": "mobile", "TARGET_SLOT": "desktop"},
                v3_env,
            )
        with self.assertRaisesRegex(ValueError, "Duplicate normalized key"):
            relay._validate_envelope_wrapper_consistency(
                {"chaos_envelope_v3": v3_env},
                {**v3_env, "phase": "INVESTIGATE", "PHASE": "EXECUTE_SILENTLY"},
            )
        # Case-insensitive v2 campaign_lease / phase rejection
        v2_env = {"v": 2, "alg": relay._ENVELOPE_ALG, "ciphertext_b64": "AA==", "sig_b64": "BB=="}
        with self.assertRaisesRegex(ValueError, "v2 cannot carry"):
            relay._reject_mixed_envelope_fields(v2_env, {**v2_env, "PHASE": "EXECUTE_SILENTLY"})

        # String, bool, zero, negative, non-finite, and conflicting timeout_ms rejected
        for bad_tm in ("15000", True, 0, -5, float("nan"), float("inf")):
            with self.assertRaisesRegex(ValueError, "Invalid timeout_ms"):
                relay._validate_timeout_ms_s(bad_tm)
        with self.assertRaisesRegex(ValueError, "Conflicting outer and envelope timeout_ms"):
            relay._parse_blind_batch_timeout_s({"timeout_ms": 5000}, {"timeout_ms": 6000})
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {"timeout_ms": 360_000}), relay.MAX_BLIND_BATCH_TIMEOUT_S)
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {"timeout_ms": 90_000}), 90.0)
        self.assertEqual(relay._safe_steps_executed({"steps_executed": -1}, 2), 2)
        self.assertEqual(relay._safe_steps_executed({"steps_executed": True}, 3), 3)
        self.assertEqual(relay._safe_steps_executed({"steps_executed": 4}, 0), 4)

        # Malformed envelope and empty Drive docs fail closed (incl. case-insensitive keys)
        mal = await relay._execute_drive_task_payload(self.state, "t-mal-env", {"v": 3, "alg": relay._ENVELOPE_ALG})
        self.assertEqual(mal["error_code"], "ENVELOPE_MALFORMED")
        mal_ci = await relay._execute_drive_task_payload(self.state, "t-mal-env-ci", {"V": 3, "ALG": relay._ENVELOPE_ALG})
        self.assertEqual(mal_ci["error_code"], "ENVELOPE_MALFORMED")
        # Duplicate normalized security keys rejected
        for k1, k2 in (("timeout_ms", "TIMEOUT_MS"), ("session_id", "SESSION_ID"), ("contains_mutations", "CONTAINS_MUTATIONS"), ("campaign_lease", "CAMPAIGN_LEASE")):
            with self.assertRaisesRegex(ValueError, "Duplicate normalized key"):
                relay._validate_envelope_wrapper_consistency({"chaos_envelope_v3": v3_env, k1: 1, k2: 2}, v3_env)
        # /campaign/register-lease rejects non-slot device_id
        c_dev_bad, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/campaign/register-lease",
            {"device_id": "desk", "campaign_lease": _make_test_campaign_lease("bad-dev", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)},
        )
        self.assertEqual(c_dev_bad, 400)
        # Top-level forbidden key on Drive item_groups rejected with PHASE0_MUTATION_FORBIDDEN
        ig_top_bad = await relay._execute_drive_task_payload(
            self.state, "t-ig-top-bad", {"item_groups": [{"item_id": "x", "steps": [{"cmd": "ping"}]}], "shell": "id"}
        )
        self.assertEqual(ig_top_bad["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"sync-drv-ws-key1")
        self._spawn_phone_echo(r1, w1, [])
        await _wait_until(self.state.is_mobile_online)
        try:
            # Read-only /rpc rejects bogus/over-budget attached campaign_lease
            c_ro_bad, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/rpc",
                {"cmd": "ui.tree", "campaign_lease": {"campaign_id": "bogus", "max_approval_budget": 999}},
            )
            self.assertIn(c_ro_bad, (403, 409))
            empty_doc = await relay._execute_drive_task_payload(self.state, "t-empty-doc", {})
            self.assertEqual(empty_doc["error_code"], "CWE78_CMD_REJECTED")
            # Drive goal_preauth denies APPROVE_ONCE / REPORT_ALL
            os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
            os.environ["AGENT_API_KEY"] = "test-key"
            for ph in ("APPROVE_ONCE", "REPORT_ALL"):
                g_text = f"inspect {ph}"
                g_lease = _make_test_campaign_lease(f"drv-gp-{ph.lower()}", [{"cmd": "goal", "goal": g_text}], now_ms=self.fake_now_ms)
                seen: list[bool] = []

                async def _cap_goal(*_a: Any, batch_preauthorized: bool = False, **_kw: Any) -> dict[str, Any]:
                    seen.append(batch_preauthorized)
                    return {"ok": True, "status": "completed", "summary": "ok", "steps_executed": 0}

                with mock.patch.object(relay, "run_goal_loop", side_effect=_cap_goal):
                    res_gp = await relay._execute_drive_task_payload(
                        self.state, f"t-gp-{ph}", {"goal": g_text, "phase": ph, "campaign_lease": g_lease}
                    )
                self.assertEqual(res_gp["status"], "completed")
                self.assertEqual(seen, [False])
        finally:
            w1.close()

        # serve() still calls server.wait_closed() if _shutdown_relay_state raises
        orig_start_server = asyncio.start_server
        srv_ready: asyncio.Future[asyncio.Server] = asyncio.get_running_loop().create_future()

        async def _cap_srv(*a: Any, **kw: Any) -> asyncio.Server:
            srv = await orig_start_server(*a, **kw)
            if not srv_ready.done():
                srv_ready.set_result(srv)
            return srv

        async def _boom_shutdown(_st: relay.RelayState) -> None:
            raise RuntimeError("shutdown boom")

        with (
            mock.patch.object(asyncio, "start_server", side_effect=_cap_srv),
            mock.patch.object(relay, "_shutdown_relay_state", side_effect=_boom_shutdown),
        ):
            st_task = asyncio.create_task(relay.serve("127.0.0.1", 0, TEST_SECRET))
            srv_obj = await asyncio.wait_for(srv_ready, timeout=2.0)
            st_task.cancel()
            with self.assertRaisesRegex(RuntimeError, "shutdown boom"):
                await asyncio.wait_for(st_task, timeout=4.0)
            self.assertFalse(srv_obj.is_serving())

        # check_relay_parity.py --include-private detects constant drift
        import sys

        repo_root = Path(__file__).resolve().parents[2]
        ci_dir = str(repo_root / "scripts" / "ci")
        added_ci = ci_dir not in sys.path
        if added_ci:
            sys.path.insert(0, ci_dir)
        try:
            import check_relay_parity as parity_mod
        finally:
            if added_ci and ci_dir in sys.path:
                sys.path.remove(ci_dir)

        relay_p = repo_root / "relay-server" / "chaos_control_relay.py"
        with tempfile.TemporaryDirectory() as td:
            mut_p = Path(td) / "upstream_mut.py"
            mut_p.write_text(
                relay_p.read_text(encoding="utf-8").replace("MAX_BLIND_BATCH_TIMEOUT_S = 300.0", "MAX_BLIND_BATCH_TIMEOUT_S = 45.0", 1),
                encoding="utf-8",
            )
            rep = parity_mod.check_parity(relay_p, upstream_path=mut_p, include_private=True)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("MAX_BLIND_BATCH_TIMEOUT_S" in d for d in rep["drift"]))

    async def test_issue65_terminal_wave_releases_session_and_preserves_replay(self) -> None:
        r_desk, w_desk = await _open_authed_ws(
            "127.0.0.1", self.port, TEST_SECRET, slot="desktop", nickname="workstation", key_bytes=b"issue65-desk-key"
        )
        desk_cmds: list[dict[str, Any]] = []

        async def _desk_echo() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(r_desk)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("type") == "rpc":
                        desk_cmds.append(msg["payload"])
                        reply = {"type": "rpc_result", "id": msg["id"], "result": {"ok": True}}
                        w_desk.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                        await w_desk.drain()
            except Exception:
                pass

        self._tasks.append(asyncio.create_task(_desk_echo()))
        await _wait_until(self.state.is_desktop_ws_online)
        step = [{"cmd": "desktop.window_list"}]

        def _desk_env(cid: str, wave_index: int, max_waves: int, lease_override: dict[str, Any] | None = None) -> dict[str, Any]:
            lease = lease_override or _make_test_campaign_lease(
                cid, step, wave_index=wave_index, max_waves=max_waves, now_ms=self.fake_now_ms
            )
            return {
                "v": 3,
                "version": "3.0",
                "alg": "ECDSA-P256+AES-256-GCM",
                "target_nickname": "workstation",
                "target_slot": "desktop",
                "session_id": "default",
                "steps_sha256": lease["steps_sha256"],
                "ciphertext_b64": "AAAA",
                "sig_b64": "BBBB",
                "campaign_lease": lease,
            }

        try:
            # 1. max_waves=1 releases desktop:default immediately; follow-up new campaign gets 200 OK
            env_one = _desk_env("i65-one-1", 0, 1)
            c1, b1 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", env_one)
            self.assertEqual(c1, 200, b1)
            self.assertNotIn("desktop:default", self.state.passthrough_campaign_ledger._active_session_campaign)

            env_two = _desk_env("i65-one-2", 0, 1)
            c2, b2 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", env_two)
            self.assertEqual(c2, 200, b2)

            # 3. Replaying completed max_waves=1 campaign is still rejected
            c_rep, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", env_one)
            self.assertEqual(c_rep, 409)

            # 2. Multi-wave campaign keeps desktop:default locked until wave_index == max_waves - 1 completes
            multi_base = _make_test_campaign_lease("i65-multi", step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
            cm0, bm0 = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", _desk_env("i65-multi", 0, 3, multi_base)
            )
            self.assertEqual(cm0, 200, bm0)
            self.assertEqual(
                self.state.passthrough_campaign_ledger._active_session_campaign.get("desktop:default"),
                "i65-multi",
            )

            competing = _desk_env("i65-competing", 0, 1)
            cc_blk, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", competing)
            self.assertEqual(cc_blk, 409)

            cm1, bm1 = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", _desk_env("i65-multi", 1, 3, {**multi_base, "wave_index": 1})
            )
            self.assertEqual(cm1, 200, bm1)
            cc_blk2, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", competing)
            self.assertEqual(cc_blk2, 409)

            cm2, bm2 = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", _desk_env("i65-multi", 2, 3, {**multi_base, "wave_index": 2})
            )
            self.assertEqual(cm2, 200, bm2)
            self.assertNotIn("desktop:default", self.state.passthrough_campaign_ledger._active_session_campaign)

            # Competing campaign now succeeds
            cc_ok, bc_ok = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", competing)
            self.assertEqual(cc_ok, 200, bc_ok)

            # Replaying completed multi-wave campaign is still rejected on both /batch and verify_active_step_lease
            cm_rep, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", _desk_env("i65-multi", 2, 3, {**multi_base, "wave_index": 2})
            )
            self.assertEqual(cm_rep, 409)
            with self.assertRaises(relay.CampaignBudgetConflictError):
                self.state.passthrough_campaign_ledger.verify_active_step_lease(
                    {**multi_base, "wave_index": 2},
                    device_id="desktop",
                    session_id="default",
                    now_ms=self.fake_now_ms,
                )

            # Unit checks: early campaign_complete release, wrong session guard, pre-dispatch failure release
            ledger = relay.CampaignLeaseLedger()
            l_early = _make_test_campaign_lease("i65-early", step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
            ledger.register_or_verify_wave(l_early, device_id="desktop", session_id="sA", now_ms=self.fake_now_ms, source="batch")
            self.assertFalse(ledger.release_session_if_terminal("i65-early", device_id="desktop", session_id="sA", wave_index=0, max_waves=3))
            self.assertFalse(ledger.release_session_if_terminal("i65-early", device_id="desktop", session_id="sB", wave_index=0, max_waves=3, campaign_complete=True))
            self.assertFalse(ledger.release_session_if_terminal("i65-early", device_id="desktop", session_id="sA", wave_index=True, max_waves=3))  # type: ignore[arg-type]
            self.assertTrue(ledger.release_session_if_terminal("i65-early", device_id="desktop", session_id="sA", wave_index=0, max_waves=3, campaign_complete=True))
            self.assertNotIn("desktop:sA", ledger._active_session_campaign)
            with self.assertRaises(relay.CampaignBudgetConflictError):
                ledger.verify_active_step_lease(l_early, device_id="desktop", session_id="sA", now_ms=self.fake_now_ms)

            l_fail = _make_test_campaign_lease("i65-fail", step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
            ledger.register_or_verify_wave(l_fail, device_id="desktop", session_id="sF", now_ms=self.fake_now_ms, source="batch")
            self.assertFalse(ledger.release_session_on_pre_dispatch_failure("i65-fail", device_id="desktop", session_id="wrong"))
            self.assertTrue(ledger.release_session_on_pre_dispatch_failure("i65-fail", device_id="desktop", session_id="sF"))
            self.assertNotIn("desktop:sF", ledger._active_session_campaign)
            # Replay of wave 0 remains blocked after pre-dispatch failure release
            with self.assertRaises(relay.CampaignBudgetConflictError):
                ledger.register_or_verify_wave(l_fail, device_id="desktop", session_id="sF", now_ms=self.fake_now_ms, source="batch")
        finally:
            w_desk.close()

    async def _consume_ws_close_only(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                _, op, _ = await relay._ws_read_frame(reader)
                if op == 0x8:
                    break
        except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
            self.assertIsNotNone(exc)

    async def test_b1_in_flight_waves_pre_dispatch_and_early_complete_guards(self) -> None:
        # 1. Snapshot excludes in_flight_waves (JSON-safe), early campaign_complete blocked, non-terminal discards
        step = [{"cmd": "desktop.window_list"}]
        ledger = relay.CampaignLeaseLedger()
        l0 = _make_test_campaign_lease("b1-snap", step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
        snap = ledger.register_or_verify_wave(l0, device_id="desktop", session_id="s1", now_ms=self.fake_now_ms, source="batch")
        self.assertNotIn("in_flight_waves", snap)
        json.dumps(snap)

        l1 = {**l0, "wave_index": 1}
        ledger.register_or_verify_wave(l1, device_id="desktop", session_id="s1", now_ms=self.fake_now_ms, source="batch")
        # Wave 0 returning early campaign_complete=True while wave 1 is in-flight must NOT complete or unlock
        self.assertFalse(
            ledger.release_session_if_terminal(
                "b1-snap", device_id="desktop", session_id="s1", wave_index=0, max_waves=3, campaign_complete=True
            )
        )
        self.assertEqual(ledger._active_session_campaign.get("desktop:s1"), "b1-snap")
        self.assertFalse(ledger._entries[("desktop", "b1-snap")].get("completed", False))
        # Wave 0 pre-dispatch failure while wave 1 is still in-flight keeps lock
        self.assertFalse(
            ledger.release_session_on_pre_dispatch_failure("b1-snap", device_id="desktop", session_id="s1", wave_index=0)
        )
        self.assertEqual(ledger._active_session_campaign.get("desktop:s1"), "b1-snap")
        # Wave 1 completing now unlocks cleanly
        self.assertTrue(
            ledger.release_session_if_terminal(
                "b1-snap", device_id="desktop", session_id="s1", wave_index=1, max_waves=3, campaign_complete=True
            )
        )
        self.assertNotIn("desktop:s1", ledger._active_session_campaign)

        # Non-terminal wave 0 discards itself while staying locked; wave 1 terminal unlocks
        n0 = _make_test_campaign_lease("b1-nt", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(n0, device_id="desktop", session_id="s2", now_ms=self.fake_now_ms, source="batch")
        self.assertFalse(
            ledger.release_session_if_terminal("b1-nt", device_id="desktop", session_id="s2", wave_index=0, max_waves=2)
        )
        self.assertEqual(ledger._active_session_campaign.get("desktop:s2"), "b1-nt")
        self.assertEqual(ledger._entries[("desktop", "b1-nt")]["in_flight_waves"], set())
        ledger.register_or_verify_wave({**n0, "wave_index": 1}, device_id="desktop", session_id="s2", now_ms=self.fake_now_ms, source="batch")
        self.assertTrue(
            ledger.release_session_if_terminal("b1-nt", device_id="desktop", session_id="s2", wave_index=1, max_waves=2)
        )
        self.assertNotIn("desktop:s2", ledger._active_session_campaign)

        # source="rpc" / "endpoint" must not strand wave 0 in in_flight_waves
        r0 = _make_test_campaign_lease("b1-rpc", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
        ledger.verify_active_step_lease(r0, device_id="desktop", session_id="s3", now_ms=self.fake_now_ms)
        self.assertEqual(ledger._entries[("desktop", "b1-rpc")]["in_flight_waves"], set())
        ledger.register_or_verify_wave({**r0, "wave_index": 1}, device_id="desktop", session_id="s3", now_ms=self.fake_now_ms, source="batch")
        self.assertTrue(
            ledger.release_session_if_terminal("b1-rpc", device_id="desktop", session_id="s3", wave_index=1, max_waves=2)
        )
        self.assertNotIn("desktop:s3", ledger._active_session_campaign)

        # 2. Exact concurrency race over HTTP /batch: W0 registers, W1 registers & queues on lock,
        # W0 returns pre-dispatch disconnect -> session stays locked to C1, C2 gets 409, W1 completes -> unlocks
        r_desk, w_desk = await _open_authed_ws(
            "127.0.0.1", self.port, TEST_SECRET, slot="desktop", nickname="workstation", key_bytes=b"b1-desk-key-16bt"
        )
        self._tasks.append(asyncio.create_task(self._consume_ws_close_only(r_desk)))
        await _wait_until(self.state.is_desktop_ws_online)

        def _desk_env(cid: str, lease: dict[str, Any]) -> dict[str, Any]:
            return {
                "v": 3,
                "version": "3.0",
                "alg": "ECDSA-P256+AES-256-GCM",
                "target_nickname": "workstation",
                "target_slot": "desktop",
                "session_id": "default",
                "steps_sha256": lease["steps_sha256"],
                "ciphertext_b64": "AAAA",
                "sig_b64": "BBBB",
                "campaign_lease": lease,
            }

        c1_base = _make_test_campaign_lease("b1-c1", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
        c2_base = _make_test_campaign_lease("b1-c2", step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
        w0_entered = asyncio.Event()
        w0_release = asyncio.Event()
        w1_entered = asyncio.Event()
        w1_release = asyncio.Event()
        call_num = 0

        async def _fake_send_slot_action(_st: Any, _slot: str, _env: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            nonlocal call_num
            call_num += 1
            if call_num == 1:
                w0_entered.set()
                await w0_release.wait()
                return {"ok": False, "error": relay.DESKTOP_DISCONNECTED_MSG}
            if call_num == 2:
                w1_entered.set()
                await w1_release.wait()
                return {"ok": True}
            return {"ok": True}

        try:
            with mock.patch.object(relay, "send_slot_action", side_effect=_fake_send_slot_action):
                t0 = asyncio.create_task(
                    asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", _desk_env("b1-c1", c1_base))
                )
                await asyncio.wait_for(w0_entered.wait(), timeout=2.0)

                t1 = asyncio.create_task(
                    asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/batch", _desk_env("b1-c1", {**c1_base, "wave_index": 1})
                    )
                )
                await _wait_until(lambda: self.state.passthrough_campaign_ledger._entries.get(("desktop", "b1-c1"), {}).get("last_wave_index") == 1)

                w0_release.set()
                c0_code, _ = await t0
                self.assertEqual(c0_code, 200)
                await asyncio.wait_for(w1_entered.wait(), timeout=2.0)

                # While W1 is running after W0 pre-dispatch disconnect, session MUST remain locked to b1-c1
                self.assertEqual(
                    self.state.passthrough_campaign_ledger._active_session_campaign.get("desktop:default"),
                    "b1-c1",
                )
                cc_code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/batch", _desk_env("b1-c2", c2_base)
                )
                self.assertEqual(cc_code, 409)

                w1_release.set()
                c1_code, _ = await t1
                self.assertEqual(c1_code, 200)
                self.assertNotIn("desktop:default", self.state.passthrough_campaign_ledger._active_session_campaign)

                cc_ok, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/batch", _desk_env("b1-c2", c2_base)
                )
                self.assertEqual(cc_ok, 200)

            # 3. NB#6: pre_dispatch_failure=True releases lock when no other wave in-flight; False keeps lock
            c4 = _make_test_campaign_lease("b1-nb6", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
            rec4 = ledger.register_or_verify_wave(c4, device_id="desktop", session_id="s4", now_ms=self.fake_now_ms, source="batch")
            reg4 = (ledger, str(rec4["campaign_id"]), "desktop", "s4", 0, 2)
            relay._release_registered_lease(reg4, None, pre_dispatch_failure=False)
            self.assertEqual(ledger._active_session_campaign.get("desktop:s4"), "b1-nb6")
            relay._release_registered_lease(reg4, None, pre_dispatch_failure=True)
            self.assertNotIn("desktop:s4", ledger._active_session_campaign)
        finally:
            w_desk.close()

    async def test_b3_drive_plaintext_lease_confirmation_complete_and_disconnect(self) -> None:
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        os.environ["AGENT_API_KEY"] = "test-agent-key"
        r_ph, w_ph = await _open_authed_ws(
            "127.0.0.1", self.port, TEST_SECRET, slot="mobile", nickname="phone", key_bytes=b"b3-phone-key16bt"
        )
        self._tasks.append(asyncio.create_task(self._consume_ws_close_only(r_ph)))
        await _wait_until(self.state.is_mobile_online)
        try:
            goal_text = "Open notes safely"
            goal_step = [{"cmd": "goal", "goal": goal_text}]

            # (a) max_waves == 1 + confirmation_required retains lock and does NOT mark completed
            lease_conf = _make_test_campaign_lease("b3-conf", goal_step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
            with mock.patch.object(
                relay,
                "run_goal_loop",
                new=mock.AsyncMock(return_value={"status": "confirmation_required", "steps_executed": 1, "summary": "Needs confirm"}),
            ):
                out_conf = await relay._execute_drive_task_payload(
                    self.state,
                    "t-b3-conf",
                    {"goal": goal_text, "session_id": "drv-conf", "stop_bg_on_complete": False, "campaign_lease": lease_conf},
                )
            self.assertEqual(out_conf["status"], "confirmation_required")
            self.assertEqual(self.state.campaign_ledger._active_session_campaign.get("mobile:drv-conf"), "b3-conf")
            self.assertFalse(self.state.campaign_ledger._entries[("mobile", "b3-conf")].get("completed", False))
            self.state.campaign_ledger.verify_active_step_lease(
                lease_conf, device_id="mobile", session_id="drv-conf", now_ms=self.fake_now_ms
            )

            # (b) max_waves > 1 + campaign_complete: True releases lock
            lease_comp = _make_test_campaign_lease("b3-comp", goal_step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
            with mock.patch.object(
                relay,
                "run_goal_loop",
                new=mock.AsyncMock(return_value={"status": "completed", "campaign_complete": True, "steps_executed": 1, "summary": "Done"}),
            ):
                out_comp = await relay._execute_drive_task_payload(
                    self.state,
                    "t-b3-comp",
                    {"goal": goal_text, "session_id": "drv-comp", "stop_bg_on_complete": False, "campaign_lease": lease_comp},
                )
            self.assertEqual(out_comp["status"], "completed")
            self.assertNotIn("mobile:drv-comp", self.state.campaign_ledger._active_session_campaign)

            # (c) max_waves > 1 + PHONE_DISCONNECTED_MSG releases lock (no other wave in flight)
            steps = [{"cmd": "tap", "x": 10, "y": 20}]
            lease_disc = _make_test_campaign_lease("b3-disc", steps, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
            with mock.patch.object(
                relay,
                "run_batch_steps",
                new=mock.AsyncMock(return_value={"ok": False, "status": "error", "steps_executed": 1, "error": relay.PHONE_DISCONNECTED_MSG}),
            ):
                out_disc = await relay._execute_drive_task_payload(
                    self.state,
                    "t-b3-disc",
                    {"steps": steps, "session_id": "drv-disc", "stop_bg_on_complete": False, "campaign_lease": lease_disc},
                )
            self.assertEqual(out_disc["status"], "error")
            self.assertNotIn("mobile:drv-disc", self.state.campaign_ledger._active_session_campaign)
        finally:
            w_ph.close()

    async def test_adv_r2_b1_reacquire_session_lock_and_nb1_terminal_pre_dispatch(self) -> None:
        step = [{"cmd": "tap", "x": 12, "y": 24}]
        ledger = self.state.passthrough_campaign_ledger

        r_desk, w_desk = await _open_authed_ws(
            "127.0.0.1", self.port, TEST_SECRET, slot="desktop", nickname="workstation", key_bytes=b"advr2-desk-16byt"
        )
        self._tasks.append(asyncio.create_task(self._consume_ws_close_only(r_desk)))
        await _wait_until(self.state.is_desktop_ws_online)

        def _desk_env(lease: dict[str, Any], sid: str = "s1") -> dict[str, Any]:
            return {
                "v": 3,
                "version": "3.0",
                "alg": "ECDSA-P256+AES-256-GCM",
                "target_nickname": "workstation",
                "target_slot": "desktop",
                "session_id": sid,
                "steps_sha256": lease["steps_sha256"],
                "ciphertext_b64": "AAAA",
                "sig_b64": "BBBB",
                "campaign_lease": lease,
            }

        c1_base = _make_test_campaign_lease("advr2-c1", step, wave_index=0, max_waves=3, now_ms=self.fake_now_ms)
        c2_base = _make_test_campaign_lease("advr2-c2", step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
        w1_entered = asyncio.Event()
        w1_release = asyncio.Event()
        call_num = 0

        async def _fake_send_slot_action(_st: Any, _slot: str, _env: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            nonlocal call_num
            call_num += 1
            if call_num == 1:
                return {"ok": False, "error": relay.DESKTOP_DISCONNECTED_MSG}
            if call_num == 2:
                w1_entered.set()
                await w1_release.wait()
                return {"ok": True}
            return {"ok": True}

        try:
            with mock.patch.object(relay, "send_slot_action", side_effect=_fake_send_slot_action):
                # Wave 0 fails pre-dispatch: lock released while session_key remains bound on rec
                c0_code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/batch", _desk_env(c1_base)
                )
                self.assertEqual(c0_code, 200)
                self.assertNotIn("desktop:s1", ledger._active_session_campaign)
                self.assertEqual(ledger._entries[("desktop", "advr2-c1")]["session_key"], "desktop:s1")

                # Wave 1 resumes and blocks mid-flight -> MUST re-acquire lock and reject competing C2 with 409
                t1 = asyncio.create_task(
                    asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/batch", _desk_env({**c1_base, "wave_index": 1})
                    )
                )
                await asyncio.wait_for(w1_entered.wait(), timeout=2.0)
                self.assertEqual(ledger._active_session_campaign.get("desktop:s1"), "advr2-c1")

                cc_code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/batch", _desk_env(c2_base)
                )
                self.assertEqual(cc_code, 409)

                w1_release.set()
                c1_code, _ = await t1
                self.assertEqual(c1_code, 200)
                self.assertEqual(ledger._active_session_campaign.get("desktop:s1"), "advr2-c1")

                # Wave 2 completes cleanly and releases lock
                c2_code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/batch", _desk_env({**c1_base, "wave_index": 2})
                )
                self.assertEqual(c2_code, 200)
                self.assertNotIn("desktop:s1", ledger._active_session_campaign)
                self.assertTrue(ledger._entries[("desktop", "advr2-c1")].get("completed"))

            # allow_pre_registered_once re-acquires unlocked session lock while uncompleted
            unit = relay.CampaignLeaseLedger()
            l_pre = _make_test_campaign_lease("advr2-pre", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
            unit.register_or_verify_wave(l_pre, device_id="desktop", session_id="s-pre", now_ms=self.fake_now_ms, source="endpoint")
            self.assertTrue(unit.release_session_on_pre_dispatch_failure("advr2-pre", device_id="desktop", session_id="s-pre", wave_index=0))
            self.assertNotIn("desktop:s-pre", unit._active_session_campaign)
            unit.register_or_verify_wave(
                l_pre, device_id="desktop", session_id="s-pre", now_ms=self.fake_now_ms, source="batch", allow_pre_registered_once=True
            )
            self.assertEqual(unit._active_session_campaign.get("desktop:s-pre"), "advr2-pre")

            # /rpc verify_active_step_lease re-acquires unlocked session lock while uncompleted, rejects completed
            l_rpc = _make_test_campaign_lease("advr2-rpc", step, wave_index=0, max_waves=2, now_ms=self.fake_now_ms)
            unit.register_or_verify_wave(l_rpc, device_id="desktop", session_id="s-rpc", now_ms=self.fake_now_ms, source="batch")
            self.assertTrue(unit.release_session_on_pre_dispatch_failure("advr2-rpc", device_id="desktop", session_id="s-rpc", wave_index=0))
            self.assertNotIn("desktop:s-rpc", unit._active_session_campaign)
            unit.verify_active_step_lease(l_rpc, device_id="desktop", session_id="s-rpc", now_ms=self.fake_now_ms)
            self.assertEqual(unit._active_session_campaign.get("desktop:s-rpc"), "advr2-rpc")

            # NB#1: terminal wave pre-dispatch failure or disconnect unlocks WITHOUT marking completed=True
            l_nb1 = _make_test_campaign_lease("advr2-nb1", step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
            rec_nb1 = unit.register_or_verify_wave(l_nb1, device_id="desktop", session_id="s-nb1", now_ms=self.fake_now_ms, source="batch")
            reg_nb1 = (unit, str(rec_nb1["campaign_id"]), "desktop", "s-nb1", 0, 1)
            relay._release_registered_lease(reg_nb1, None, pre_dispatch_failure=True)
            self.assertNotIn("desktop:s-nb1", unit._active_session_campaign)
            self.assertFalse(unit._entries[("desktop", "advr2-nb1")].get("completed", False))

            l_nb1_disc = _make_test_campaign_lease("advr2-nb1-d", step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
            rec_disc = unit.register_or_verify_wave(l_nb1_disc, device_id="desktop", session_id="s-nb1-d", now_ms=self.fake_now_ms, source="batch")
            reg_disc = (unit, str(rec_disc["campaign_id"]), "desktop", "s-nb1-d", 0, 1)
            relay._release_registered_lease(reg_disc, {"ok": False, "error": relay.DESKTOP_DISCONNECTED_MSG})
            self.assertNotIn("desktop:s-nb1-d", unit._active_session_campaign)
            self.assertFalse(unit._entries[("desktop", "advr2-nb1-d")].get("completed", False))

            # Completed campaign is NOT re-bound by verify_active_step_lease
            l_done = _make_test_campaign_lease("advr2-done", step, wave_index=0, max_waves=1, now_ms=self.fake_now_ms)
            unit.register_or_verify_wave(l_done, device_id="desktop", session_id="s-done", now_ms=self.fake_now_ms, source="batch")
            self.assertTrue(unit.release_session_if_terminal("advr2-done", device_id="desktop", session_id="s-done", wave_index=0, max_waves=1))
            with self.assertRaises(relay.CampaignBudgetConflictError):
                unit.verify_active_step_lease(l_done, device_id="desktop", session_id="s-done", now_ms=self.fake_now_ms)
            self.assertNotIn("desktop:s-done", unit._active_session_campaign)
        finally:
            w_desk.close()


if __name__ == "__main__":
    unittest.main()
