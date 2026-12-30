# SPDX-License-Identifier: Apache-2.0
"""Real async server + WebSocket E2E tests for Epic #356 WS1 multi-mobile concurrent support."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from unittest import mock

RELAY_DIR = Path(__file__).resolve().parents[1]
if str(RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(RELAY_DIR))

import chaos_control_relay as relay  # noqa: E402

TEST_SECRET = secrets.token_hex(24)


async def _wait_until(cond: Callable[[], bool], *, timeout_s: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while not cond():
        if loop.time() >= deadline:
            raise AssertionError("Timed out waiting for condition")
        ev = asyncio.Event()
        loop.call_later(0.01, ev.set)
        await ev.wait()


def _ws_client_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    mask = secrets.token_bytes(4)
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    header = bytearray([first])
    n = len(payload)
    if n <= 125:
        header.append(0x80 | n)
    elif n <= 65535:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


async def _ws_read_server_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    b0, b1 = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
    opcode = b0 & 0x0F
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=3.0))[0]
    elif length == 127:
        length = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=3.0))[0]
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=3.0) if length else b""
    return opcode, payload


async def _open_ws(
    port: int,
    *,
    query: str = "",
    auth_extra: dict[str, Any] | None = None,
    expect_authed: bool = True,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    target = f"/ws?{query}" if query else "/ws"
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req = (
        f"GET {target} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()
    raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
    if b"101 " not in raw_hdr.split(b"\r\n", 1)[0]:
        raise AssertionError(f"Expected 101 Switching Protocols, got {raw_hdr!r}")

    op, chal_raw = await _ws_read_server_frame(reader)
    assert op == 0x1
    chal = json.loads(chal_raw.decode("utf-8"))
    sig = hmac.new(TEST_SECRET.encode("utf-8"), chal["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
    auth_msg: dict[str, Any] = {"type": "auth", "hmac": sig, "slot": "mobile"}
    if auth_extra:
        auth_msg.update(auth_extra)
    writer.write(_ws_client_frame(0x1, json.dumps(auth_msg).encode("utf-8")))
    await writer.drain()

    op2, resp_raw = await _ws_read_server_frame(reader)
    assert op2 == 0x1
    resp = json.loads(resp_raw.decode("utf-8"))
    if expect_authed and resp.get("type") != "authed":
        raise AssertionError(f"Expected authed frame, got {resp!r}")
    return reader, writer, resp


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    *,
    auth: bool = True,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {TEST_SECRET}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return exc.code, json.loads(raw)


def _der_encode_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _make_p256_keypair() -> tuple[int, bytes, str]:
    while True:
        d = secrets.randbelow(relay._P256_N - 1) + 1
        pt = relay._p256_scalar_mul(d, (relay._P256_GX, relay._P256_GY))
        if pt is not None:
            spki_der = relay._P256_SPKI_PREFIX + b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
            return d, spki_der, base64.b64encode(spki_der).decode("ascii")


def _p256_sign(priv_d: int, msg: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = secrets.randbelow(relay._P256_N - 1) + 1
        r_pt = relay._p256_scalar_mul(k, (relay._P256_GX, relay._P256_GY))
        if r_pt is None:
            continue
        r = r_pt[0] % relay._P256_N
        if r == 0:
            continue
        s = (pow(k, -1, relay._P256_N) * (z + r * priv_d)) % relay._P256_N
        if s == 0:
            continue
        if s > relay._P256_N // 2:
            s = relay._P256_N - s
        body = _der_encode_int(r) + _der_encode_int(s)
        return b"\x30" + bytes([len(body)]) + body


def _make_signed_v3_envelope(
    priv_d: int,
    spki_der: bytes,
    *,
    target_nickname: str,
    target_slot: str = "mobile",
    now_ms: int,
    task_id: str = "task-356",
    session_id: str = "sess-356",
    phase: str = "INVESTIGATE",
    steps_sha256: str | None = None,
) -> dict[str, Any]:
    iv = secrets.token_bytes(12)
    ciphertext = b"sealed-payload-356"
    tag = secrets.token_bytes(16)
    nonce_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    s_sha = steps_sha256 or hashlib.sha256(b"readonly-steps").hexdigest()
    owner_hash = hashlib.sha256(spki_der).hexdigest()
    kid = owner_hash
    aad = relay._build_canonical_aad_v3_stdlib(
        v=3,
        alg=relay._ENVELOPE_ALG,
        kid=kid,
        owner_hash=owner_hash,
        session_id=session_id,
        task_id=task_id,
        target_nickname=target_nickname,
        target_slot=target_slot,
        target_device_spki_sha256="2" * 64,
        batch_preauthorized=False,
        steps_sha256=s_sha,
        issued_at_ms=now_ms,
        expires_at_ms=now_ms + 60_000,
        seq=1,
        nonce_b64=nonce_b64,
        phase=phase,
        campaign_lease=None,
    )
    transcript = relay._build_sig_transcript(relay._SIG_DOMAIN_PREFIX_V3, aad, iv, ciphertext, tag)
    sig_der = _p256_sign(priv_d, transcript)
    return {
        "v": 3,
        "version": "3.0",
        "alg": relay._ENVELOPE_ALG,
        "kid": kid,
        "owner_hash": owner_hash,
        "session_id": session_id,
        "task_id": task_id,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "target_device_spki_sha256": "2" * 64,
        "batch_preauthorized": False,
        "steps_sha256": s_sha,
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + 60_000,
        "seq": 1,
        "nonce_b64": nonce_b64,
        "phase": phase,
        "aad_b64": base64.b64encode(aad).decode("ascii"),
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }


def _make_lease(
    steps_or_groups: list[dict[str, Any]],
    *,
    campaign_id: str,
    now_ms: int,
    generation_epoch: int = 1,
) -> dict[str, Any]:
    return {
        "campaign_id": campaign_id,
        "plan_digest_sha256": hashlib.sha256(campaign_id.encode("utf-8")).hexdigest(),
        "steps_sha256": relay._canonical_steps_sha256_fallback(steps_or_groups),
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + 300_000,
        "wave_index": 0,
        "max_waves": 2,
        "max_approval_budget": 1,
        "approvals_consumed": 1,
        "mid_run_approval_policy": "FORBIDDEN",
        "post_run_approval_policy": "FORBIDDEN",
        "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        "generation_epoch": generation_epoch,
    }


class MultiMobileConcurrent356Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="chaos-356-")
        self.fake_now_ms = 1_800_000_000_000
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=Path(self._tmp.name) / "devices.json",
            clock_ms=lambda: self.fake_now_ms,
        )
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._tasks: list[asyncio.Task[Any]] = []
        self._writers: list[asyncio.StreamWriter] = []

    async def asyncTearDown(self) -> None:
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        for w in self._writers:
            if not w.is_closing():
                w.close()
        await relay._shutdown_relay_state(self.state)
        self.server.close()
        await self.server.wait_closed()
        self._tmp.cleanup()

    def _spawn_mobile_handler(
        self,
        label: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cmds: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
        *,
        gate: asyncio.Event | None = None,
    ) -> asyncio.Task[None]:
        async def _loop() -> None:
            with contextlib.suppress(
                asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError
            ):
                while True:
                    op, raw = await _ws_read_server_frame(reader)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(raw.decode("utf-8"))
                    if msg.get("event"):
                        if events is not None:
                            events.append(msg)
                        continue
                    if msg.get("type") == "rpc":
                        payload = msg.get("payload") or {}
                        cmds.append(payload)
                        if gate is not None:
                            await gate.wait()
                        res = {"ok": True, "handled_by": label, "cmd": payload.get("cmd")}
                        frame = json.dumps({"type": "rpc_result", "id": msg["id"], "result": res}).encode("utf-8")
                        writer.write(_ws_client_frame(0x1, frame))
                        await writer.drain()

        task = asyncio.create_task(_loop())
        self._tasks.append(task)
        return task

    async def _attach_mobile(
        self,
        nickname: str,
        *,
        device_id: str = "",
        subslot_device_id: str = "",
        query_extra: str = "",
        auth_extra: dict[str, Any] | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
        parts = ["slot=mobile", f"nickname={nickname}"]
        if device_id:
            parts.append(f"device_id={device_id}")
        if subslot_device_id:
            parts.append(f"subslot_device_id={subslot_device_id}")
        if query_extra:
            parts.append(query_extra)
        r, w, resp = await _open_ws(self.port, query="&".join(parts), auth_extra=auth_extra)
        self._writers.append(w)
        return r, w, resp

    async def test_concurrent_connections_no_cross_eviction_and_presence(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o_cmds: list[dict[str, Any]] = []
        r_p, w_p, auth_p = await self._attach_mobile("phone", device_id="dev-phone-1", subslot_device_id="sub-p1")
        r_o, w_o, auth_o = await self._attach_mobile("oneplus13", device_id="dev-op13-1", subslot_device_id="sub-o1")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds)
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds)

        self.assertEqual(auth_p["nickname"], "phone")
        self.assertEqual(auth_o["nickname"], "oneplus13")
        self.assertIsNotNone(self.state.phone_writer)
        self.assertIs(self.state.phone_writer, self.state.mobile_writers["phone"])
        self.assertIsNot(self.state.mobile_writers["oneplus13"], self.state.phone_writer)
        self.assertEqual(self.state.devices["mobile"]["nickname"], "phone")
        self.assertEqual(self.state.devices["mobile"]["device_id"], "dev-phone-1")

        hello = {
            "type": "device_hello",
            "slot": "mobile",
            "nickname": "oneplus13",
            "platform": "android",
            "device_profile": "mobile-android",
            "subslot_device_id": "sub-op13-v2",
        }
        w_o.write(_ws_client_frame(0x1, json.dumps(hello).encode("utf-8")))
        await w_o.drain()
        await _wait_until(
            lambda: self.state.mobile_sessions["oneplus13"].get("subslot_device_id") == "sub-op13-v2"
        )

        self.assertEqual(self.state.devices["mobile"]["nickname"], "phone")
        self.assertEqual(self.state.devices["mobile"]["subslot_device_id"], "sub-p1")
        self.assertEqual(self.state.mobile_sessions["oneplus13"]["subslot_device_id"], "sub-op13-v2")

        hz_code, hz = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/healthz", auth=False)
        self.assertEqual(hz_code, 200)
        self.assertTrue(hz["phone_connected"])
        self.assertEqual(hz["mobile_count"], 2)
        self.assertNotIn("mobile_nicknames", hz)

        h_code, h_auth = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/health", auth=True)
        self.assertEqual(h_code, 200)
        self.assertEqual(h_auth["mobile_nicknames"], ["oneplus13", "phone"])

        dv_code, dv = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices")
        self.assertEqual(dv_code, 200)
        self.assertEqual([d["slot"] for d in dv["devices"]], ["mobile", "desktop"])
        named = {d["nickname"]: d for d in dv["named_devices"]}
        self.assertEqual(set(named.keys()), {"phone", "oneplus13"})
        self.assertTrue(named["phone"]["online"])
        self.assertTrue(named["oneplus13"]["online"])
        self.assertEqual(named["oneplus13"]["subslot_device_id"], "sub-op13-v2")
        self.assertNotIn("email", json.dumps(dv).lower())

    async def test_same_nickname_reconnect_evicts_only_matching_sibling_untouched(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o1_cmds: list[dict[str, Any]] = []
        o2_cmds: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-2")
        r_o1, w_o1, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-2")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds)
        self._spawn_mobile_handler("oneplus13-old", r_o1, w_o1, o1_cmds)

        srv_w_p = self.state.mobile_writers["phone"]
        srv_w_o1 = self.state.mobile_writers["oneplus13"]
        phone_fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        op13_fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.state.pending["p-inflight"] = phone_fut
        self.state._pending_owners["p-inflight"] = (srv_w_p, "mobile", "phone")
        self.state.pending["o-inflight"] = op13_fut
        self.state._pending_owners["o-inflight"] = (srv_w_o1, "mobile", "oneplus13")

        r_o2, w_o2, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-2")
        self._spawn_mobile_handler("oneplus13-new", r_o2, w_o2, o2_cmds)

        await _wait_until(op13_fut.done)
        self.assertFalse(op13_fut.result()["ok"])
        self.assertFalse(phone_fut.done())
        self.assertIs(self.state.phone_writer, srv_w_p)
        self.assertIsNot(self.state.mobile_writers["oneplus13"], srv_w_o1)

        self.state.pending.pop("p-inflight", None)
        self.state._pending_owners.pop("p-inflight", None)

        code, res = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "oneplus13"}
        )
        self.assertEqual(code, 200)
        self.assertEqual(res["handled_by"], "oneplus13-new")

        code_p, res_p = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "phone"}
        )
        self.assertEqual(code_p, 200)
        self.assertEqual(res_p["handled_by"], "phone")

    async def test_targeted_routing_ambiguity_unknown_offline_and_envelope_v3(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o_cmds: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-3")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds)

        c1, r1 = await asyncio.to_thread(_http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree"})
        self.assertEqual(c1, 200)
        self.assertEqual(r1["handled_by"], "phone")
        cb1, rb1 = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/batch", {"steps": [{"cmd": "tree"}], "stop_bg_on_complete": False}
        )
        self.assertEqual(cb1, 200)
        self.assertTrue(rb1["ok"])

        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-3")
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds)

        ca, ra = await asyncio.to_thread(_http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree"})
        self.assertEqual(ca, 409)
        self.assertEqual(ra["error_code"], "AMBIGUOUS_DEVICE_TARGET")
        self.assertEqual(ra["candidates"], ["oneplus13", "phone"])

        cba, rba = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/batch", {"steps": [{"cmd": "tree"}], "stop_bg_on_complete": False}
        )
        self.assertEqual(cba, 409)
        self.assertEqual(rba["error_code"], "AMBIGUOUS_DEVICE_TARGET")

        cu, ru = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "ghost99"}
        )
        self.assertEqual(cu, 404)
        self.assertEqual(ru["error_code"], "UNKNOWN_DEVICE_TARGET")

        co, ro = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "oneplus13"}
        )
        self.assertEqual(co, 200)
        self.assertEqual(ro["handled_by"], "oneplus13")

        cp, rp = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/batch",
            {"target_nickname": "phone", "steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(cp, 200)
        self.assertEqual(rp["results"][0]["handled_by"], "phone")

        owner_d, spki_der, owner_spki_b64 = _make_p256_keypair()
        env_op13 = _make_signed_v3_envelope(
            owner_d, spki_der, target_nickname="oneplus13", now_ms=self.fake_now_ms
        )
        with mock.patch.dict(os.environ, {"OWNER_ECDSA_SPKI_B64": owner_spki_b64}, clear=False):
            ce, re_res = await asyncio.to_thread(
                _http_json, "POST", f"{self.base_url}/rpc", {"chaos_envelope_v3": env_op13}
            )
            self.assertEqual(ce, 200, re_res)
            self.assertEqual(re_res["handled_by"], "oneplus13")

            cc, rc = await asyncio.to_thread(
                _http_json,
                "POST",
                f"{self.base_url}/rpc",
                {"chaos_envelope_v3": env_op13, "target_nickname": "phone"},
            )
            self.assertEqual(cc, 403, rc)

        cd, _ = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/devices/disconnect", {"target_nickname": "oneplus13"}
        )
        self.assertEqual(cd, 200)
        coff, roff = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "oneplus13"}
        )
        self.assertEqual(coff, 503)
        self.assertEqual(roff["error_code"], "TARGET_DEVICE_OFFLINE")

    async def test_disconnect_rename_and_per_nickname_disconnect_epoch_isolation(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o_cmds: list[dict[str, Any]] = []
        p_evts: list[dict[str, Any]] = []
        o_evts: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-4")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-4")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds, p_evts)
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds, o_evts)

        cr, rr = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"target_nickname": "oneplus13", "new_nickname": "op13pro"},
        )
        self.assertEqual(cr, 200, rr)
        self.assertEqual(rr["nickname"], "op13pro")
        await _wait_until(lambda: bool(o_evts))
        self.assertEqual(p_evts, [])
        self.assertEqual(o_evts[-1]["event"], "device_renamed")
        self.assertEqual(o_evts[-1]["nickname"], "op13pro")
        self.assertEqual(self.state.devices["mobile"]["nickname"], "phone")

        c_new, r_new = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "op13pro"}
        )
        self.assertEqual(c_new, 200)
        self.assertEqual(r_new["handled_by"], "oneplus13")
        c_old, r_old = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "oneplus13"}
        )
        self.assertEqual(c_old, 404)
        self.assertEqual(r_old["error_code"], "UNKNOWN_DEVICE_TARGET")

        srv_w_p = self.state.phone_writer
        cd, rd = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/devices/disconnect", {"target_nickname": "op13pro"}
        )
        self.assertEqual(cd, 200, rd)
        self.assertTrue(rd["disconnected_by_user"])
        self.assertGreater(rd["disconnect_epoch"], 0)
        self.assertIs(self.state.phone_writer, srv_w_p)
        self.assertFalse(self.state.devices["mobile"]["disconnected_by_user"])

        with mock.patch.dict(os.environ, {"CHAOS_STRICT_WS_RECONNECT": "1"}, clear=False):
            _r_rej, w_rej, rej_msg = await _open_ws(
                self.port,
                query="slot=mobile&nickname=op13pro&device_id=dev-op13-4",
                expect_authed=False,
            )
            w_rej.close()
            self.assertEqual(rej_msg.get("event"), "remote_disconnect")
            self.assertEqual(rej_msg.get("nickname"), "op13pro")

        r_rec, w_rec, rec_msg = await _open_ws(
            self.port,
            query="slot=mobile&nickname=op13pro&device_id=dev-op13-4&reconnect=1",
            expect_authed=True,
        )
        self._writers.append(w_rec)
        rec_cmds: list[dict[str, Any]] = []
        self._spawn_mobile_handler("op13pro-reconnected", r_rec, w_rec, rec_cmds)
        self.assertEqual(rec_msg["nickname"], "op13pro")
        c_rec, r_rec_rpc = await asyncio.to_thread(
            _http_json, "POST", f"{self.base_url}/rpc", {"cmd": "tree", "target_nickname": "op13pro"}
        )
        self.assertEqual(c_rec, 200)
        self.assertEqual(r_rec_rpc["handled_by"], "op13pro-reconnected")

    async def test_per_device_idle_watchdog_and_takeover_epoch_isolation(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o_cmds: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-5")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-5")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds)
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds)

        steps = [{"cmd": "tap", "x": 10, "y": 20}]
        lease_o = _make_lease(steps, campaign_id="camp-op13-iso", now_ms=self.fake_now_ms, generation_epoch=1)
        lease_p = _make_lease(steps, campaign_id="camp-phone-iso", now_ms=self.fake_now_ms, generation_epoch=1)
        c_lo, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"device_id": "mobile:oneplus13", "campaign_lease": lease_o, "session_id": "s-op13"},
        )
        c_lp, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"device_id": "mobile:phone", "campaign_lease": lease_p, "session_id": "s-phone"},
        )
        self.assertEqual(c_lo, 200)
        self.assertEqual(c_lp, 200)

        self.state.mobile_sessions["oneplus13"]["takeover_epoch"] = 3
        c_bo, r_bo = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/batch",
            {"target_nickname": "oneplus13", "session_id": "s-op13", "steps": steps, "campaign_lease": lease_o, "stop_bg_on_complete": False},
        )
        self.assertEqual(c_bo, 409)
        self.assertEqual(r_bo["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

        c_bp, r_bp = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/batch",
            {"target_nickname": "phone", "session_id": "s-phone", "steps": steps, "campaign_lease": lease_p, "stop_bg_on_complete": False},
        )
        self.assertEqual(c_bp, 200, r_bp)
        self.assertTrue(r_bp["ok"])

        self.state.idle_bg_timeout_s = 0.10
        start_o = await relay.send_phone_action(self.state, {"cmd": "start_bg"}, target_nickname="oneplus13")
        self.assertTrue(start_o["ok"])
        self.assertTrue(self.state.mobile_sessions["oneplus13"]["bg_display_active"])
        self.assertFalse(self.state.bg_display_active)
        self.state.mobile_sessions["phone"]["active_runs"] = 1
        self.state.active_runs = 1

        wd_task = asyncio.create_task(relay.idle_display_watchdog_loop(self.state, poll_interval_s=0.03))
        try:
            await _wait_until(lambda: not self.state.mobile_sessions["oneplus13"]["bg_display_active"])
            self.assertIn("stop_bg", [c.get("cmd") for c in o_cmds])
            self.assertNotIn("stop_bg", [c.get("cmd") for c in p_cmds])
        finally:
            self.state.mobile_sessions["phone"]["active_runs"] = 0
            self.state.active_runs = 0
            wd_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await wd_task

    async def test_drive_helpers_honor_target_nickname_and_spkis(self) -> None:
        p_cmds: list[dict[str, Any]] = []
        o_cmds: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-6")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-6")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds)
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds)

        spki_p = "a" * 64
        spki_o = "b" * 64
        self.state.devices["mobile"]["device_spki_sha256"] = spki_p
        self.state.mobile_sessions["phone"]["device_spki_sha256"] = spki_p
        self.state.mobile_sessions["oneplus13"]["device_spki_sha256"] = spki_o

        online_spkis = relay._online_spkis_by_slot(self.state)
        self.assertEqual(online_spkis["mobile:phone"], spki_p)
        self.assertEqual(online_spkis["mobile:oneplus13"], spki_o)

        f_op = {"id": "f1", "name": "t1.json", "appProperties": {"target_slot": "mobile", "target_nickname": "oneplus13", "target_device_spki_sha256": spki_o}}
        f_off = {"id": "f2", "name": "t2.json", "appProperties": {"target_slot": "mobile", "target_nickname": "offline99"}}
        self.assertTrue(
            relay._is_eligible_drive_file(
                f_op,
                {},
                mobile_online=True,
                online_spkis_by_slot=online_spkis,
                online_mobile_nicknames={"phone", "oneplus13"},
            )
        )
        self.assertFalse(
            relay._is_eligible_drive_file(
                f_off,
                {},
                mobile_online=True,
                online_spkis_by_slot=online_spkis,
                online_mobile_nicknames={"phone", "oneplus13"},
            )
        )

        res = await relay._execute_drive_task_payload(
            self.state,
            "drv-op13-1",
            {"target_nickname": "oneplus13", "steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(res["status"], "completed", res)
        self.assertEqual(len(o_cmds), 1)
        self.assertEqual(len(p_cmds), 0)

        res_amb = await relay._execute_drive_task_payload(
            self.state,
            "drv-amb-1",
            {"steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(res_amb["status"], "error")
        self.assertEqual(res_amb["error_code"], "AMBIGUOUS_DEVICE_TARGET")

    async def test_per_device_task_lock_allows_concurrent_batches(self) -> None:
        p_gate = asyncio.Event()
        o_cmds: list[dict[str, Any]] = []
        p_cmds: list[dict[str, Any]] = []
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-7")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-7")
        self._spawn_mobile_handler("phone", r_p, w_p, p_cmds, gate=p_gate)
        self._spawn_mobile_handler("oneplus13", r_o, w_o, o_cmds)

        p_task = asyncio.create_task(
            asyncio.to_thread(
                _http_json,
                "POST",
                f"{self.base_url}/batch",
                {"target_nickname": "phone", "steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
            )
        )
        await _wait_until(lambda: len(p_cmds) == 1)

        co, ro = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/batch",
            {"target_nickname": "oneplus13", "steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(co, 200, ro)
        self.assertEqual(ro["results"][0]["handled_by"], "oneplus13")

        p_gate.set()
        cp, rp = await p_task
        self.assertEqual(cp, 200, rp)
        self.assertEqual(rp["results"][0]["handled_by"], "phone")

    async def test_relay_restart_preserves_secondary_disconnect_and_prevents_primary_hijack(self) -> None:
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-restart")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-restart")
        self._spawn_mobile_handler("phone", r_p, w_p, [])
        self._spawn_mobile_handler("oneplus13", r_o, w_o, [])

        # Rename collision on device_id branch against sibling mobile must fail closed (409)
        cc_ren, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/rename",
            {"device_id": "dev-op13-restart", "new_nickname": "phone"},
        )
        self.assertEqual(cc_ren, 409)

        # Disconnect oneplus13, then reload RelayState from the same persisted devices.json
        cd, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/disconnect",
            {"slot": "mobile", "target_nickname": "oneplus13", "action": "disconnect"},
        )
        self.assertEqual(cd, 200)
        self.state.save_devices_state()

        reloaded = relay.RelayState(
            TEST_SECRET,
            devices_state_path=self.state.devices_state_path,
            clock_ms=self.state._clock_ms,
        )
        self.assertIn("oneplus13", reloaded.mobile_sessions)
        self.assertTrue(reloaded.mobile_sessions["oneplus13"]["disconnected_by_user"])
        self.assertGreaterEqual(reloaded._mobile_disconnect_epoch.get("oneplus13", 0), 1)
        self.assertEqual(reloaded.primary_mobile_nickname(), "phone")
        self.assertFalse(reloaded.devices["mobile"]["disconnected_by_user"])

    async def test_pinned_secondary_mobile_blocks_unpinned_spoofed_device_id_hijack(self) -> None:
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-pop")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-pop")
        self._spawn_mobile_handler("phone", r_p, w_p, [])
        self._spawn_mobile_handler("oneplus13", r_o, w_o, [])

        # Pin oneplus13 session with a hardware SPKI
        pinned_spki = "b" * 64
        self.state.mobile_sessions["oneplus13"]["device_spki_sha256"] = pinned_spki
        orig_writer = self.state.mobile_writers["oneplus13"]

        # Unpinned attacker with spoofed device_id + ?nickname=oneplus13 MUST be rejected
        r_att, w_att, auth_att = await _open_ws(
            self.port,
            query="slot=mobile&nickname=oneplus13&device_id=spoofed-attacker-did",
            expect_authed=False,
        )
        self.assertEqual(auth_att.get("type"), "error", f"Expected spoofed takeover rejection, got {auth_att}")
        self.assertEqual(auth_att.get("error_code"), "ERR_PEER_POP_REQUIRED")
        self.assertIs(self.state.mobile_writers.get("oneplus13"), orig_writer)
        self.assertFalse(orig_writer.is_closing())
        w_att.close()
        try:
            await w_att.wait_closed()
        except Exception:
            pass

    async def test_device_hello_cannot_hijack_offline_secondary_mobile_nickname(self) -> None:
        r_p, w_p, _ = await self._attach_mobile("phone", device_id="dev-phone-hellocoll")
        r_o, w_o, _ = await self._attach_mobile("oneplus13", device_id="dev-op13-hellocoll")
        r_t, w_t, _ = await self._attach_mobile("pixel9", device_id="dev-pixel9-hellocoll")
        self._spawn_mobile_handler("phone", r_p, w_p, [])
        self._spawn_mobile_handler("oneplus13", r_o, w_o, [])
        self._spawn_mobile_handler("pixel9", r_t, w_t, [])

        # Disconnect oneplus13 (offline, user-disconnected, epoch incremented)
        cd, _ = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/devices/disconnect",
            {"slot": "mobile", "target_nickname": "oneplus13", "action": "disconnect"},
        )
        self.assertEqual(cd, 200)
        await _wait_until(lambda: "oneplus13" not in self.state.mobile_writers)
        self.assertTrue(self.state.mobile_sessions["oneplus13"]["disconnected_by_user"])
        saved_epoch = self.state._mobile_disconnect_epoch["oneplus13"]

        # pixel9 attempts to rename itself to offline 'oneplus13' via device_hello
        hello = {
            "type": "device_hello",
            "slot": "mobile",
            "nickname": "oneplus13",
            "nickname_override": True,
            "platform": "android",
            "device": "dev-pixel9-hellocoll",
            "subslot_device_id": "sub-pixel9-marker",
        }
        w_t.write(_ws_client_frame(0x1, json.dumps(hello).encode("utf-8")))
        await w_t.drain()
        await _wait_until(
            lambda: self.state.mobile_sessions["pixel9"].get("subslot_device_id") == "sub-pixel9-marker"
        )

        # Offline oneplus13 session & disconnect_epoch must remain untouched; pixel9 keeps its own nick
        self.assertNotIn("oneplus13", self.state.mobile_writers)
        self.assertTrue(self.state.mobile_sessions["oneplus13"]["disconnected_by_user"])
        self.assertEqual(self.state._mobile_disconnect_epoch["oneplus13"], saved_epoch)
        self.assertIn("pixel9", self.state.mobile_writers)


if __name__ == "__main__":
    unittest.main()
