#!/usr/bin/env python3
"""Wave 1 relay tests: manifest fallback parity (WP-01) and bounded heartbeated leases (WP-14)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay

TEST_SECRET = "0123456789abcdef" * 4


def _ws_client_frame(opcode: int, payload: bytes) -> bytes:
    mask = b"\x01\x02\x03\x04"
    first = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        head = bytes([first, 0x80 | n])
    elif n < 65536:
        head = bytes([first, 0x80 | 126]) + struct.pack("!H", n)
    else:
        head = bytes([first, 0x80 | 127]) + struct.pack("!Q", n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + mask + masked


async def _wait_until(predicate: Callable[[], bool], timeout_s: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + timeout_s
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for condition")
        tick: asyncio.Future[None] = loop.create_future()
        loop.call_later(0.005, lambda f=tick: None if f.done() else f.set_result(None))
        await tick


async def _open_desktop_ws(
    host: str,
    port: int,
    secret: str,
    *,
    nickname: str = "workstation",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(b"wave1-desk-ws-01").decode("ascii")
    req = (
        f"GET /ws?slot=desktop&nickname={nickname} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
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
            json.dumps({"type": "auth", "hmac": sig, "slot": "desktop", "nickname": nickname}).encode("utf-8"),
        )
    )
    await writer.drain()
    _, _, raw_ok = await relay._ws_read_frame(reader)
    assert json.loads(raw_ok.decode("utf-8"))["type"] == "authed"
    return reader, writer


class _DriveStubBase:
    def __init__(self, file_meta: dict[str, Any], task_doc: dict[str, Any]) -> None:
        self._file_meta = file_meta
        self._task_doc = task_doc
        self.events: list[tuple[str, Any]] = []
        self.results: list[tuple[str, dict[str, Any]]] = []

    def get_access_token(self, _cid: str, _csec: str, _rtok: str) -> str:
        return "tok"

    def list_unclaimed_tasks(self, _token: str, _folder: str) -> list[dict[str, Any]]:
        return [self._file_meta]

    def claim_file(self, _token: str, file_id: str, name: str) -> dict[str, Any]:
        self.events.append(("claim", file_id))
        return {"id": file_id, "name": f"DONE_{name}"}

    def download_json(self, _token: str, _file_id: str) -> dict[str, Any]:
        self.events.append(("download", self._file_meta["id"]))
        return self._task_doc

    def upload_result(
        self,
        _token: str,
        _folder: str,
        task_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        self.events.append(("result", task_id))
        self.results.append((task_id, payload))
        return {"id": f"res-{task_id}"}


class _DriveStubWithHeartbeat(_DriveStubBase):
    def __init__(
        self,
        file_meta: dict[str, Any],
        task_doc: dict[str, Any],
        *,
        on_heartbeat: Callable[[], None] | None = None,
        fail_first: bool = False,
    ) -> None:
        super().__init__(file_meta, task_doc)
        self.heartbeats: list[tuple[str, dict[str, Any]]] = []
        self._on_heartbeat = on_heartbeat
        self._fail_first = fail_first

    def upload_running_heartbeat(
        self,
        _token: str,
        _folder: str,
        task_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if self._fail_first:
            self._fail_first = False
            raise RuntimeError("transient heartbeat failure")
        self.events.append(("heartbeat", task_id))
        self.heartbeats.append((task_id, payload))
        if self._on_heartbeat is not None:
            self._on_heartbeat()
        return {"id": f"hb-{task_id}"}


class Wave1RelayLeaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        self._td = tempfile.TemporaryDirectory()
        os.environ["CHAOS_RELAY_AUDIT_PATH"] = str(Path(self._td.name) / "access.jsonl")
        self.now_ms_val = 1_800_000_000_000
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=Path(self._td.name) / "devices.json",
            clock_ms=lambda: self.now_ms_val,
        )
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        await relay._shutdown_relay_state(self.state)
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_shaft_fallback_command_sets_and_phase0_rules(self) -> None:
        ro_shaft = ("shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool")
        all_shaft = (*ro_shaft, "shaft.call_tool")

        self.assertEqual(len(relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS), 23)
        self.assertEqual(len(relay._FALLBACK_MUTATING_OPS), 56)
        self.assertIn("vr.copilot.status", relay._FALLBACK_MOBILE_READONLY_OPS)
        self.assertIn("vr.copilot.pause", relay._FALLBACK_MUTATING_OPS)
        self.assertIn("vr.copilot.rest_sanctuary", relay._FALLBACK_MUTATING_OPS)
        self.assertTrue({"browser.tabs", "browser.screenshot", "browser.wait_for"}.issubset(relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS))
        self.assertTrue(set(ro_shaft).issubset(relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS))
        self.assertIn("shaft.call_tool", relay._FALLBACK_MUTATING_OPS)
        self.assertNotIn("shaft.call_tool", relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS)
        for cmd in all_shaft:
            self.assertNotIn(cmd, relay._FALLBACK_ALLOWED_MOBILE_V3)
            self.assertNotIn(cmd, relay._FALLBACK_MOBILE_READONLY_OPS)
            with self.assertRaisesRegex(ValueError, "SLOT_CMD_FORBIDDEN"):
                relay._fallback_validate_mobile_task({"cmd": cmd})
            with self.assertRaisesRegex(ValueError, "SLOT_CMD_FORBIDDEN"):
                relay._fallback_validate_mobile_task({"cmd": cmd.upper()})
            with self.assertRaises(relay.Phase0MutationForbiddenError):
                relay._validate_phase0_step_fallback({"cmd": cmd}, 0, slot="mobile")

        for cmd in ro_shaft:
            relay._validate_phase0_step_fallback({"cmd": cmd}, 0, slot="desktop")
            relay._validate_phase0_step_fallback({"cmd": cmd}, 0, slot=None)
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_step_fallback({"cmd": "shaft.call_tool"}, 0, slot="desktop")
        with mock.patch.object(relay, "_chaos_crypto", None):
            self.assertFalse(relay._is_mutating_rpc_payload({"cmd": "shaft.list_toolsets"}, slot="desktop"))
            self.assertTrue(relay._is_mutating_rpc_payload({"cmd": "shaft.call_tool"}, slot="desktop"))

    def test_batch_timeout_ms_bounds_and_validation(self) -> None:
        self.assertEqual(relay.MAX_BLIND_BATCH_TIMEOUT_S, 300.0)
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {}), 30.0)
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {"batch_timeout_ms": 60_000}), 60.0)
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {"batch_timeout_ms": 300_000}), 300.0)
        self.assertEqual(relay._parse_blind_batch_timeout_s({}, {"batch_timeout_ms": 600_000}), 300.0)
        self.assertEqual(relay._parse_blind_batch_timeout_s({"batch_timeout_ms": 120_000}, {}), 120.0)

        for bad in (True, False, 0, -100, float("nan"), float("inf"), float("-inf"), "60000"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "Invalid timeout_ms"):
                    relay._parse_blind_batch_timeout_s({}, {"batch_timeout_ms": bad})

        with self.assertRaisesRegex(ValueError, "Conflicting timeout_ms and batch_timeout_ms"):
            relay._parse_blind_batch_timeout_s({}, {"timeout_ms": 5000, "batch_timeout_ms": 6000})
        with self.assertRaisesRegex(ValueError, "Conflicting outer and envelope timeout_ms"):
            relay._parse_blind_batch_timeout_s({"batch_timeout_ms": 5000}, {"batch_timeout_ms": 6000})
        v3_env = {"v": 3, "alg": relay._ENVELOPE_ALG, "ciphertext_b64": "AA==", "sig_b64": "BB=="}
        with self.assertRaisesRegex(ValueError, "Duplicate normalized key"):
            relay._validate_envelope_wrapper_consistency(
                {"chaos_envelope_v3": v3_env, "batch_timeout_ms": 5000, "BATCH_TIMEOUT_MS": 5000},
                v3_env,
            )

    async def test_desktop_ws_progress_frame_keeps_rpc_alive(self) -> None:
        r_desk, w_desk = await _open_desktop_ws("127.0.0.1", self.port, TEST_SECRET)
        try:
            rpc_task = asyncio.create_task(
                relay.send_slot_action(
                    self.state,
                    "desktop",
                    {"cmd": "shaft.find_tools", "query": "click", "batch_timeout_ms": 10_000},
                    timeout_s=5.0,
                    max_timeout_s=relay.MAX_BLIND_BATCH_TIMEOUT_S,
                )
            )
            _, op, raw_rpc = await asyncio.wait_for(relay._ws_read_frame(r_desk), timeout=2.0)
            self.assertEqual(op, 0x1)
            req = json.loads(raw_rpc.decode("utf-8"))
            req_id = req["id"]

            pre_seen_ms = self.state.devices["desktop"]["last_seen_ms"]
            stale_activity = self.state.last_desktop_activity - 1.0
            self.state.last_desktop_activity = stale_activity
            self.now_ms_val += 5_000

            w_desk.write(
                _ws_client_frame(
                    0x1,
                    json.dumps({"type": "progress", "id": req_id, "step": 1, "total": 2}).encode("utf-8"),
                )
            )
            await w_desk.drain()
            await _wait_until(lambda: req_id in self.state._pending_heartbeats)

            self.assertFalse(rpc_task.done())
            self.assertIn(req_id, self.state.pending)
            self.assertEqual(self.state._pending_heartbeats.get(req_id), self.now_ms_val)
            self.assertGreater(self.state.devices["desktop"]["last_seen_ms"], pre_seen_ms)
            self.assertGreater(self.state.last_desktop_activity, stale_activity)

            w_desk.write(
                _ws_client_frame(
                    0x1,
                    json.dumps({"type": "rpc_result", "id": req_id, "result": {"ok": True, "steps_executed": 2}}).encode(
                        "utf-8"
                    ),
                )
            )
            await w_desk.drain()
            res = await asyncio.wait_for(rpc_task, timeout=2.0)
            self.assertTrue(res["ok"])
            self.assertEqual(res["steps_executed"], 2)
            self.assertNotIn(req_id, self.state._pending_heartbeats)
        finally:
            w_desk.close()

    async def test_drive_queue_heartbeat_optional_and_nonfatal(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "queue-folder"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "results-folder"
        self.state.desktop_writer = mock.Mock(is_closing=lambda: False)
        self.state.devices["desktop"]["enrolled"] = True
        self.state.devices["desktop"]["last_seen_ms"] = self.now_ms_val

        file_meta = {
            "id": "file-1",
            "name": "task-hb-1.json",
            "shared": False,
            "ownedByMe": True,
            "appProperties": {"target_slot": "desktop"},
        }
        task_doc = {"task_id": "hb-1", "cmd": "ping"}

        async def _fast_exec(_st: Any, tid: str, _doc: dict[str, Any]) -> dict[str, Any]:
            return {"task_id": tid, "status": "completed", "summary": "ok", "steps_executed": 1, "output": None}

        # 1) Client without upload_running_heartbeat works cleanly (no-op).
        no_hb_client = _DriveStubBase(file_meta, task_doc)
        with (
            mock.patch.object(relay, "DRIVE_TASK_HEARTBEAT_INTERVAL_S", 0.02),
            mock.patch.object(relay, "_execute_drive_task_payload", side_effect=_fast_exec),
        ):
            count = await relay.process_drive_queue_once(self.state, drive_client=no_hb_client)  # type: ignore[arg-type]
        self.assertEqual(count, 1)
        self.assertEqual(no_hb_client.events, [("claim", "file-1"), ("download", "file-1"), ("result", "hb-1")])

        # 2) Client with upload_running_heartbeat receives PII-free running heartbeat even after 1 transient error.
        loop = asyncio.get_running_loop()
        hb_seen = asyncio.Event()
        hb_client = _DriveStubWithHeartbeat(
            file_meta,
            task_doc,
            on_heartbeat=lambda: loop.call_soon_threadsafe(hb_seen.set),
            fail_first=True,
        )

        async def _await_hb_exec(_st: Any, tid: str, _doc: dict[str, Any]) -> dict[str, Any]:
            await asyncio.wait_for(hb_seen.wait(), timeout=2.0)
            return {"task_id": tid, "status": "completed", "summary": "ok", "steps_executed": 1, "output": None}

        with (
            mock.patch.object(relay, "DRIVE_TASK_HEARTBEAT_INTERVAL_S", 0.01),
            mock.patch.object(relay, "_execute_drive_task_payload", side_effect=_await_hb_exec),
        ):
            count_hb = await relay.process_drive_queue_once(self.state, drive_client=hb_client)  # type: ignore[arg-type]
        self.assertEqual(count_hb, 1)
        self.assertTrue(hb_client.heartbeats)
        hb_tid, hb_body = hb_client.heartbeats[0]
        self.assertEqual(hb_tid, "hb-1")
        self.assertEqual(hb_body["status"], "running")
        self.assertEqual(
            set(hb_body.keys()),
            {"task_id", "status", "started_at_ms", "heartbeat_at_ms", "elapsed_ms", "updated_at"},
        )
        self.assertEqual(hb_client.events[-1], ("result", "hb-1"))
        self.assertEqual(hb_client.results[0][1]["status"], "completed")

        # 3) DriveOAuthClient helper targets RUNNING_task-<id>.json via upsert.
        real_client = relay.DriveOAuthClient()
        with mock.patch.object(real_client, "_upsert_named_json", return_value={"id": "hb-file"}) as up_mock:
            out = real_client.upload_running_heartbeat("tok", "res-folder", "hb-1", hb_body)
        self.assertEqual(out, {"id": "hb-file"})
        up_mock.assert_called_once_with("tok", "res-folder", "RUNNING_task-hb-1.json", hb_body)


if __name__ == "__main__":
    unittest.main()
