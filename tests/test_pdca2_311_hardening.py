#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Targeted unit tests for AutomatestHQ/chaos-control#311 (all 8 Adv R2 hardening items)."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from core.headed_terminal_launcher import HeadedTerminalError, validate_scoped_argv
from security import chaos_crypto as cc
from security import node_tokens

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"


def _load_relay():
    spec = importlib.util.spec_from_file_location(
        "chaos_control_relay_311_test", REPO_ROOT / "relay-server" / "chaos_control_relay.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _ws_client_send(writer: asyncio.StreamWriter, payload: bytes) -> None:
    mkey = b"\x21\x43\x65\x87"
    ln = len(payload)
    hdr = bytearray([0x81])
    if ln < 126:
        hdr.append(0x80 | ln)
    elif ln < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", ln))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", ln))
    hdr.extend(mkey)
    masked = bytes(b ^ mkey[i % 4] for i, b in enumerate(payload))
    writer.write(bytes(hdr) + masked)
    await writer.drain()


class TestIssue311Hardening(unittest.TestCase):
    def test_item1_ws_auth_binds_peer_private_key_pop(self) -> None:
        relay = _load_relay()
        secret = "a" * 64
        peer_priv, peer_spki_der = cc.generate_p256_keypair()
        peer_spki_b64 = base64.b64encode(peer_spki_der).decode("ascii")
        peer_spki_hex = cc.spki_sha256_hex(peer_spki_der)

        other_priv, other_spki_der = cc.generate_p256_keypair()
        other_spki_b64 = base64.b64encode(other_spki_der).decode("ascii")
        other_spki_hex = cc.spki_sha256_hex(other_spki_der)

        did = f"dev-linux-{peer_spki_hex[:12]}"

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="cc_311_pop_") as td:
                state = relay.RelayState(secret, devices_state_path=Path(td) / "devices.json")
                # Pre-pair peer in fleet_peers (offline pinned peer)
                state.fleet_peers[did] = {
                    "device_id": did,
                    "slot": "desktop",
                    "nickname": "workstation",
                    "platform": "linux",
                    "form_factor": "desktop",
                    "spki_sha256": peer_spki_hex,
                    "paired": True,
                    "last_seen_ms": state.now_ms(),
                    "disconnected_by_user": False,
                }
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w), "127.0.0.1", 0
                )
                port = server.sockets[0].getsockname()[1]

                async def _attempt(auth_builder) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict]:
                    r, w = await asyncio.open_connection("127.0.0.1", port)
                    key = base64.b64encode(b"0123456789abcdef").decode("ascii")
                    w.write(
                        (
                            f"GET /ws?slot=desktop&nickname=workstation&device_id={did} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    await w.drain()
                    await r.readuntil(b"\r\n\r\n")
                    _, _, ch_b = await relay._ws_read_frame(r)
                    nonce = json.loads(ch_b.decode("utf-8"))["nonce"]
                    mac = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
                    msg = auth_builder(nonce, mac)
                    await _ws_client_send(w, json.dumps(msg).encode("utf-8"))
                    _, _, rb = await relay._ws_read_frame(r)
                    return r, w, json.loads(rb.decode("utf-8"))

                try:
                    # 1. Connecting to offline pinned peer without PoP -> ERR_PEER_POP_REQUIRED
                    _, w1, r1 = await _attempt(
                        lambda n, m: {"type": "auth", "hmac": m, "slot": "desktop", "nickname": "workstation", "device_id": did}
                    )
                    w1.close()
                    self.assertEqual(r1.get("error_code"), "ERR_PEER_POP_REQUIRED")

                    # 2. Sending public spki_sha256 alone without private-key PoP -> ERR_PEER_POP_REQUIRED
                    _, w2, r2 = await _attempt(
                        lambda n, m: {
                            "type": "auth",
                            "hmac": m,
                            "slot": "desktop",
                            "nickname": "workstation",
                            "device_id": did,
                            "spki_sha256": peer_spki_hex,
                        }
                    )
                    w2.close()
                    self.assertEqual(r2.get("error_code"), "ERR_PEER_POP_REQUIRED")

                    # 3. Forged PoP signature (signed by wrong private key) -> ERR_PEER_POP_INVALID
                    _, w3, r3 = await _attempt(
                        lambda n, m: {
                            "type": "auth",
                            "hmac": m,
                            "slot": "desktop",
                            "nickname": "workstation",
                            "device_id": did,
                            "spki_sha256": peer_spki_hex,
                            "peer_spki_b64": peer_spki_b64,
                            "peer_pop_sig_b64": base64.b64encode(
                                cc.ecdsa_p256_sign(
                                    other_priv,
                                    relay._ws_peer_pop_transcript(n, "desktop", did, peer_spki_hex),
                                )
                            ).decode("ascii"),
                        }
                    )
                    w3.close()
                    self.assertEqual(r3.get("error_code"), "ERR_PEER_POP_INVALID")

                    # 4. Mismatched peer_spki_b64 vs spki_sha256 -> ERR_PEER_POP_SPKI_MISMATCH
                    _, w4, r4 = await _attempt(
                        lambda n, m: {
                            "type": "auth",
                            "hmac": m,
                            "slot": "desktop",
                            "nickname": "workstation",
                            "device_id": did,
                            "spki_sha256": peer_spki_hex,
                            "peer_spki_b64": other_spki_b64,
                            "peer_pop_sig_b64": base64.b64encode(
                                cc.ecdsa_p256_sign(
                                    other_priv,
                                    relay._ws_peer_pop_transcript(n, "desktop", did, other_spki_hex),
                                )
                            ).decode("ascii"),
                        }
                    )
                    w4.close()
                    self.assertEqual(r4.get("error_code"), "ERR_PEER_POP_SPKI_MISMATCH")

                    # 5. Valid PoP for wrong keypair against pinned peer -> ERR_DEVICE_ID_COLLISION
                    _, w5, r5 = await _attempt(
                        lambda n, m: {
                            "type": "auth",
                            "hmac": m,
                            "slot": "desktop",
                            "nickname": "workstation",
                            "device_id": did,
                            "peer_spki_b64": other_spki_b64,
                            "peer_pop_sig_b64": base64.b64encode(
                                cc.ecdsa_p256_sign(
                                    other_priv,
                                    relay._ws_peer_pop_transcript(n, "desktop", did, other_spki_hex),
                                )
                            ).decode("ascii"),
                        }
                    )
                    w5.close()
                    self.assertEqual(r5.get("error_code"), "ERR_DEVICE_ID_COLLISION")

                    # 6. Valid PoP with peer's private key -> authed!
                    captured_sig = ""

                    def _valid_auth(n: str, m: str) -> dict:
                        nonlocal captured_sig
                        captured_sig = base64.b64encode(
                            cc.ecdsa_p256_sign(
                                peer_priv,
                                relay._ws_peer_pop_transcript(n, "desktop", did, peer_spki_hex),
                            )
                        ).decode("ascii")
                        return {
                            "type": "auth",
                            "hmac": m,
                            "slot": "desktop",
                            "nickname": "workstation",
                            "device_id": did,
                            "spki_sha256": peer_spki_hex,
                            "peer_spki_b64": peer_spki_b64,
                            "peer_pop_sig_b64": captured_sig,
                        }

                    _, w6, r6 = await _attempt(_valid_auth)
                    try:
                        self.assertEqual(r6.get("type"), "authed", r6)
                        self.assertTrue(state.fleet_writer_identities[did]["pop_verified"])
                        orig_desktop_writer = state.desktop_writer

                        # 7. Replaying captured_sig on a fresh connection (different nonce) -> ERR_PEER_POP_INVALID
                        _, w7, r7 = await _attempt(
                            lambda n, m: {
                                "type": "auth",
                                "hmac": m,
                                "slot": "desktop",
                                "nickname": "workstation",
                                "device_id": did,
                                "spki_sha256": peer_spki_hex,
                                "peer_spki_b64": peer_spki_b64,
                                "peer_pop_sig_b64": captured_sig,
                            }
                        )
                        w7.close()
                        self.assertEqual(r7.get("error_code"), "ERR_PEER_POP_INVALID")

                        # 8. Unpinned client omitting device_id cannot evict PoP-pinned slot primary writer
                        r_nopop_def, w_nopop_def = await asyncio.open_connection("127.0.0.1", port)
                        key_def = base64.b64encode(b"0123456789abcdef").decode("ascii")
                        w_nopop_def.write(
                            (
                                f"GET /ws?slot=desktop&nickname=intruder HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{port}\r\n"
                                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                f"Sec-WebSocket-Key: {key_def}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                            ).encode("ascii")
                        )
                        await w_nopop_def.drain()
                        await r_nopop_def.readuntil(b"\r\n\r\n")
                        _, _, ch_def = await relay._ws_read_frame(r_nopop_def)
                        n_def = json.loads(ch_def.decode("utf-8"))["nonce"]
                        m_def = hmac.new(secret.encode("utf-8"), n_def.encode("utf-8"), hashlib.sha256).hexdigest()
                        await _ws_client_send(
                            w_nopop_def,
                            json.dumps({"type": "auth", "hmac": m_def, "slot": "desktop", "nickname": "intruder"}).encode("utf-8"),
                        )
                        _, _, rb_def = await relay._ws_read_frame(r_nopop_def)
                        w_nopop_def.close()
                        self.assertEqual(json.loads(rb_def.decode("utf-8")).get("error_code"), "ERR_PEER_POP_REQUIRED")
                        self.assertIs(state.desktop_writer, orig_desktop_writer)

                        # 9. Unpinned client with fresh device_id cannot hijack desktop_writer from PoP-pinned peer
                        r_fresh, w_fresh = await asyncio.open_connection("127.0.0.1", port)
                        w_fresh.write(
                            (
                                f"GET /ws?slot=desktop&nickname=otherbox&device_id=dev-linux-999999999999 HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{port}\r\n"
                                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                f"Sec-WebSocket-Key: {key_def}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                            ).encode("ascii")
                        )
                        await w_fresh.drain()
                        await r_fresh.readuntil(b"\r\n\r\n")
                        _, _, ch_fr = await relay._ws_read_frame(r_fresh)
                        n_fr = json.loads(ch_fr.decode("utf-8"))["nonce"]
                        m_fr = hmac.new(secret.encode("utf-8"), n_fr.encode("utf-8"), hashlib.sha256).hexdigest()
                        await _ws_client_send(
                            w_fresh,
                            json.dumps({
                                "type": "auth",
                                "hmac": m_fr,
                                "slot": "desktop",
                                "nickname": "otherbox",
                                "device_id": "dev-linux-999999999999",
                            }).encode("utf-8"),
                        )
                        _, _, rb_fr = await relay._ws_read_frame(r_fresh)
                        w_fresh.close()
                        self.assertEqual(json.loads(rb_fr.decode("utf-8")).get("type"), "authed")
                        self.assertIs(state.desktop_writer, orig_desktop_writer)
                        self.assertEqual(state.devices["desktop"].get("device_id"), did)
                    finally:
                        w6.close()
                        await asyncio.sleep(0.05)
                finally:
                    state._shutting_down = True
                    server.close()
                    await server.wait_closed()

        asyncio.run(_run())

    def test_item2_fleet_proof_fails_closed_when_e2ee_v2_required_and_spki_unset(self) -> None:
        relay = _load_relay()
        old_req = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
        old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
        try:
            with tempfile.TemporaryDirectory(prefix="cc_311_proof_") as td:
                state = relay.RelayState("b" * 64, devices_state_path=Path(td) / "devices.json")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                now_ms = state.now_ms()
                fake_proof = {
                    "nonce": "nonce-fail-closed-1",
                    "expires_at_ms": now_ms + 60_000,
                    "sig_b64": base64.b64encode(b"0" * 64).decode("ascii"),
                    "target_device_id": "dev-linux-111111111111",
                }
                ok, code, _ = relay._verify_owner_signed_fleet_proof(
                    state,
                    fake_proof,
                    expected_action="unpair",
                    expected_fields={"target_device_id": "dev-linux-111111111111"},
                    now_ms=now_ms,
                )
                self.assertFalse(ok)
                self.assertEqual(code, "OWNER_SPKI_REQUIRED")
        finally:
            if old_req is None:
                os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
            else:
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req
            if old_spki is None:
                os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            else:
                os.environ["OWNER_ECDSA_SPKI_B64"] = old_spki

    def test_item3_http_stream_node_token_binding_and_env_v3_replay_cache(self) -> None:
        relay = _load_relay()
        secret = "c" * 64
        master_key = "m" * 48
        host_id = "dev-android-222222222222"
        viewer_a = "dev-linux-111111111111"
        viewer_b = "dev-macos-333333333333"

        async def _run() -> None:
            old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
            old_master = os.environ.get("CHAOS_NODE_MASTER_KEY")
            try:
                with tempfile.TemporaryDirectory(prefix="cc_311_stream_") as td:
                    sec_dir = Path(td) / "sec"
                    sec_dir.mkdir(mode=0o700)
                    vault = cc.generate_owner_vault(sec_dir, owner_identifier="owner@example.com")
                    os.environ["OWNER_ECDSA_SPKI_B64"] = vault["owner_pub_spki_b64"]
                    os.environ["CHAOS_NODE_MASTER_KEY"] = master_key

                    state = relay.RelayState(secret, devices_state_path=Path(td) / "devices.json")
                    now_ms = state.now_ms()
                    for did, slot, nick, plat, peer_spki in (
                        (host_id, "mobile", "phone", "android", "22" * 32),
                        (viewer_a, "desktop", "workstation", "linux", "11" * 32),
                        (viewer_b, "desktop", "macbook", "macos", "33" * 32),
                    ):
                        state.fleet_peers[did] = {
                            "device_id": did,
                            "slot": slot,
                            "nickname": nick,
                            "platform": plat,
                            "form_factor": "desktop" if slot == "desktop" else "mobile",
                            "spki_sha256": peer_spki,
                            "paired": True,
                            "last_seen_ms": now_ms,
                            "disconnected_by_user": False,
                        }

                    class _OnlineHostWriter:
                        def is_closing(self) -> bool:
                            return False

                        def write(self, _data: bytes) -> None:
                            return None

                        async def drain(self) -> None:
                            return None

                    state.fleet_writers[host_id] = _OnlineHostWriter()  # type: ignore[assignment]

                    server = await asyncio.start_server(
                        lambda r, w: relay.handle_client(state, r, w), "127.0.0.1", 0
                    )
                    port = server.sockets[0].getsockname()[1]
                    base = f"http://127.0.0.1:{port}"

                    def _post(path: str, body: dict, headers: dict[str, str]) -> tuple[int, dict]:
                        req = urllib.request.Request(
                            base + path,
                            data=json.dumps(body).encode("utf-8"),
                            method="POST",
                            headers={"Content-Type": "application/json", **headers},
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=5) as resp:
                                return resp.status, json.loads(resp.read().decode("utf-8"))
                        except urllib.error.HTTPError as he:
                            return he.code, json.loads(he.read().decode("utf-8"))

                    tok_a = node_tokens.derive_node_token(master_key.encode("utf-8"), "desktop", viewer_a, "default")
                    tok_wrong_slot = node_tokens.derive_node_token(master_key.encode("utf-8"), "mobile", viewer_a, "default")

                    env1 = cc.seal_task_envelope_v3(
                        {"steps": [{"cmd": "stream.start", "host_device_id": host_id}]},
                        vault,
                        target_nickname="phone",
                        target_slot="mobile",
                        target_device_spki_sha256="22" * 32,
                        batch_preauthorized=True,
                        seq=1,
                    )
                    try:
                        # 1. Node token for viewer_a spoofing viewer_device_id=viewer_b -> 403 ERR_SENDER_IDENTITY_SPOOFED
                        st_spoof, r_spoof = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "viewer_device_id": viewer_b,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env1,
                            },
                            {
                                "Authorization": f"Bearer {tok_a}",
                                "x-chaos-slot": "desktop",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_spoof, 403)
                        self.assertEqual(r_spoof.get("error_code"), "ERR_SENDER_IDENTITY_SPOOFED")

                        # 2. Node token with wrong slot for desktop peer -> 403 ERR_NODE_TOKEN_DEVICE_MISMATCH
                        st_slot, r_slot = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env1,
                            },
                            {
                                "Authorization": f"Bearer {tok_wrong_slot}",
                                "x-chaos-slot": "mobile",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_slot, 403)
                        self.assertEqual(r_slot.get("error_code"), "ERR_NODE_TOKEN_DEVICE_MISMATCH")

                        # 3. Master bearer with mismatched x-chaos-device-id vs body src_device_id -> 403
                        st_hdr, r_hdr = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "src_device_id": viewer_b,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env1,
                            },
                            {
                                "Authorization": f"Bearer {secret}",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_hdr, 403)
                        self.assertEqual(r_hdr.get("error_code"), "ERR_SENDER_IDENTITY_SPOOFED")

                        # 3b. Envelope targeting wrong host_device_id rejected with 403 ERR_STREAM_ENVELOPE_TARGET_MISMATCH
                        env_wrong_host = cc.seal_task_envelope_v3(
                            {"steps": [{"cmd": "stream.start", "host_device_id": viewer_b}]},
                            vault,
                            target_nickname="macbook",
                            target_slot="desktop",
                            target_device_spki_sha256="33" * 32,
                            batch_preauthorized=True,
                            seq=99,
                        )
                        st_wh, r_wh = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env_wrong_host,
                            },
                            {
                                "Authorization": f"Bearer {tok_a}",
                                "x-chaos-slot": "desktop",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_wh, 403)
                        self.assertEqual(r_wh.get("error_code"), "ERR_STREAM_ENVELOPE_TARGET_MISMATCH")

                        # 4. Valid node-token request with matching x-chaos-device-id + fresh env1 -> 200 OK
                        st_ok, r_ok = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env1,
                            },
                            {
                                "Authorization": f"Bearer {tok_a}",
                                "x-chaos-slot": "desktop",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_ok, 200, r_ok)
                        self.assertTrue(r_ok.get("ok"))

                        # 5. Replaying env1 on HTTP /stream/start -> 409 ERR_STREAM_ENVELOPE_REPLAY
                        st_rep, r_rep = await asyncio.to_thread(
                            _post,
                            "/stream/start",
                            {
                                "host_device_id": host_id,
                                "requested_fps": 30,
                                "request_control": True,
                                "chaos_envelope_v3": env1,
                            },
                            {
                                "Authorization": f"Bearer {tok_a}",
                                "x-chaos-slot": "desktop",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_rep, 409)
                        self.assertEqual(r_rep.get("error_code"), "ERR_STREAM_ENVELOPE_REPLAY")

                        # 6. Direct WS _verify_stream_lease_if_sealed also rejects replayed env1 and mismatched host target
                        ok_ws_rep, code_ws_rep, _ = relay._verify_stream_lease_if_sealed(
                            state, {"chaos_envelope_v3": env1}, state.now_ms(), host_id=host_id
                        )
                        self.assertFalse(ok_ws_rep)
                        self.assertEqual(code_ws_rep, "ERR_STREAM_ENVELOPE_REPLAY")

                        ok_ws_mismatch, code_ws_mismatch, _ = relay._verify_stream_lease_if_sealed(
                            state, {"chaos_envelope_v3": env_wrong_host}, state.now_ms(), host_id=host_id
                        )
                        self.assertFalse(ok_ws_mismatch)
                        self.assertEqual(code_ws_mismatch, "ERR_STREAM_ENVELOPE_TARGET_MISMATCH")

                        # 6b. Pure-stdlib v3 verifier exposes target_device_spki_sha256 for blind relay edge checks
                        stdlib_res = relay._verify_envelope_v3_sig_only_stdlib(
                            env1, owner_pub_spki_b64=vault["owner_pub_spki_b64"], now_ms=state.now_ms()
                        )
                        self.assertTrue(stdlib_res["verified"])
                        self.assertEqual(stdlib_res.get("target_device_spki_sha256"), "22" * 32)

                        # 6c. Cross-host stream.input with mismatched dst_device_id != host_device_id rejected
                        env_input = cc.seal_task_envelope_v3(
                            {"steps": [{"cmd": "stream.input", "host_device_id": host_id}]},
                            vault,
                            target_nickname="phone",
                            target_slot="mobile",
                            target_device_spki_sha256="22" * 32,
                            batch_preauthorized=True,
                            seq=2,
                        )
                        st_xhost, r_xhost = await asyncio.to_thread(
                            _post,
                            "/stream/input",
                            {
                                "host_device_id": host_id,
                                "dst_device_id": viewer_b,
                                "generation_epoch": 1,
                                "ciphertext_b64": "YWJj",
                                "chaos_envelope_v3": env_input,
                            },
                            {
                                "Authorization": f"Bearer {tok_a}",
                                "x-chaos-slot": "desktop",
                                "x-chaos-device-id": viewer_a,
                            },
                        )
                        self.assertEqual(st_xhost, 403)
                        self.assertEqual(r_xhost.get("error_code"), "ERR_STREAM_HOST_DST_MISMATCH")

                        # 7. Full unexpired replay cache fails closed (ERR_STREAM_REPLAY_CACHE_FULL) without evicting unexpired entries
                        future_ms = state.now_ms() + 120_000
                        for idx in range(relay.MAX_CONSUMED_STREAM_ENV_NONCES):
                            state._consumed_stream_env_nonces[f"synthetic-unexpired-{idx}"] = future_ms
                        ok_full, code_full = relay._record_consumed_stream_env_v3(
                            state,
                            {"nonce_b64": "fresh-nonce", "task_id": "t-full", "session_id": "s", "seq": 77, "expires_at_ms": future_ms},
                            state.now_ms(),
                        )
                        self.assertFalse(ok_full)
                        self.assertEqual(code_full, "ERR_STREAM_REPLAY_CACHE_FULL")
                    finally:
                        state._shutting_down = True
                        server.close()
                        await server.wait_closed()
            finally:
                if old_spki is None:
                    os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                else:
                    os.environ["OWNER_ECDSA_SPKI_B64"] = old_spki
                if old_master is None:
                    os.environ.pop("CHAOS_NODE_MASTER_KEY", None)
                else:
                    os.environ["CHAOS_NODE_MASTER_KEY"] = old_master

        asyncio.run(_run())

    def test_item4_combined_shell_flags_and_encoded_command_blocked(self) -> None:
        ps_b64 = base64.b64encode("systemctl restart chaos-control-relay".encode("utf-16-le")).decode("ascii")
        ps_b64_ws = f"  {ps_b64[:8]}  {ps_b64[8:]}  "
        for bad_argv in (
            ["bash", "-ec", "systemctl restart chaos-control-relay.service"],
            ["sh", "-euxc", "reboot"],
            ["bash", "-ce", "service ssh stop"],
            ["zsh", "-ilc", "shutdown -h now"],
            ["bash", "-xc", "launchctl unload com.example.plist"],
            ["bash", "-c", "--", "systemctl stop foo"],
            ["bash", "--command=systemctl stop foo"],
            ["bash", "-csystemctl stop foo"],
            ["sh", "-ecreboot"],
            ["cmd.exe", "/creboot"],
            ["cmd.exe", "/c", "echo", "hi", "&", "reboot"],
            ["powershell.exe", "-Command", "echo", "hi;", "systemctl", "restart", "foo"],
            ["python3", "-uc", "import os; os.system('systemctl stop x')"],
            ["powershell.exe", "-EncodedCommand", ps_b64],
            ["pwsh", "-enc", ps_b64],
            ["powershell.exe", "-ec", ps_b64],
            ["powershell.exe", "-en", ps_b64],
            ["powershell.exe", "-enco", ps_b64_ws],
            ["powershell.exe", f"-enc:{ps_b64}"],
            ["powershell.exe", "-command:systemctl stop foo"],
        ):
            with self.assertRaises(HeadedTerminalError, msg=f"Expected block for {bad_argv}") as ctx:
                validate_scoped_argv(bad_argv)
            self.assertEqual(ctx.exception.code, "FORBIDDEN_BINARY")

        # Benign combined flags and non-shell short flags containing c/C remain allowed
        for ok_argv in (
            ["bash", "-ec", "echo hello"],
            ["sh", "-euxc", "printf ok"],
            ["tar", "-czf", "/tmp/archive.tgz", "."],
            ["grep", "-ic", "shutdown", "app.log"],
            ["grep", "-c", "systemctl", "notes.txt"],
            ["git", "-C", "/tmp/repo", "status"],
            ["curl", "-c", "cookies.txt", "https://example.com"],
            ["python3", "-c", "print(42)"],
        ):
            self.assertEqual(validate_scoped_argv(ok_argv), ok_argv)

    def test_items5_6_7_8_android_owner_policy_jvm_and_source_invariants(self) -> None:
        # Source invariants across the 4 hardened Android files
        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("hasValidStreamCampaignLease(", bg_src)
        self.assertIn("OwnerPolicy.isValidStreamLeaseFields(", bg_src)
        self.assertNotIn('req.optBoolean("session_leased"', bg_src)
        self.assertNotIn('req.optBoolean("batch_preauthorized"', bg_src)

        relay_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("OwnerPolicy.isStreamHostTargetedAtSelf(", relay_src)
        self.assertNotIn("hostTarget.contains(", relay_src)

        mirror_src = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        self.assertIn("OwnerPolicy.shouldDecodeStreamFrame(", mirror_src)
        self.assertIn("OwnerPolicy.isMatchingStreamHost(", mirror_src)

        self.assertFalse((JAVA_DIR / "LocalHostTerminalActivity.java").exists())
        owner_src = (JAVA_DIR / "OwnerPolicy.java").read_text(encoding="utf-8")
        self.assertIn("runProcessWithBoundedOutputAndTimeout(", owner_src)
        self.assertIn("destroyProcessTreeForcibly(", owner_src)

        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK not available on PATH")

        harness_src = r"""
package org.automatest.chaoscontrol;

import java.util.concurrent.atomic.AtomicReference;

public final class Issue311Harness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) {
        String hex64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        long now = 1_700_000_000_000L;

        // Item 5: Structured stream CampaignApprovalLease validation
        check(OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, hex64, 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "valid stream lease accepted");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, hex64, 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 60_000L, now - 1L, 900_000L, 0, 1, now),
                "expired stream lease rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, hex64, 2L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "maxApprovalBudget != 1 rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", "short-digest", "", 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "bad planDigest rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "", hex64, "", 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "empty campaignId rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, "", 1L, 1L,
                "ALLOWED", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "non-FORBIDDEN midRunPolicy rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, "", 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 60_000L, 900_000L, 0, 1, now),
                "empty stepsSha256 rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, hex64, 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now + 60_000L, now + 120_000L, 900_000L, 0, 1, now),
                "future issuedAtMs exceeding +30s skew rejected");
        check(!OwnerPolicy.isValidStreamLeaseFields(
                "camp-001", hex64, hex64, 1L, 1L,
                "FORBIDDEN", "FORBIDDEN", "SKIP_AND_DEFER_TO_END_REPORT",
                now - 1000L, now + 1_000_000L, 900_000L, 0, 1, now),
                "TTL exceeding maxTtlMs rejected");

        // Item 6: Exact host targeting (no substring .contains())
        String spki = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        check(OwnerPolicy.isStreamHostTargetedAtSelf("dev-android-0123456789ab", "phone", spki, ""),
                "exact canonical dev-android-<spki12> accepted");
        check(OwnerPolicy.isStreamHostTargetedAtSelf(spki, "phone", spki, ""),
                "exact full 64-hex spki accepted");
        check(OwnerPolicy.isStreamHostTargetedAtSelf("slot:mobile:phone", "phone", spki, ""),
                "exact slot:mobile:<nick> accepted");
        check(OwnerPolicy.isStreamHostTargetedAtSelf("custom-assigned-did", "phone", spki, "custom-assigned-did"),
                "exact activeRelayDeviceId accepted");
        check(!OwnerPolicy.isStreamHostTargetedAtSelf("mobile", "phone", spki, "custom-assigned-did"),
                "bare mobile rejected when activeRelayDeviceId is bound");
        check(!OwnerPolicy.isStreamHostTargetedAtSelf("dev-linux-0123456789ab", "phone", spki, ""),
                "different platform sharing spki prefix rejected");
        check(!OwnerPolicy.isStreamHostTargetedAtSelf("evil-0123456789ab-hijack", "phone", spki, ""),
                "substring match rejected");
        check(!OwnerPolicy.isStreamHostTargetedAtSelf("short", "phone", "short", ""),
                "malformed short localSpki rejected");
        check(!OwnerPolicy.isStreamHostTargetedAtSelf("", "phone", spki, ""),
                "empty target rejected");

        // Item 7: LiveScreenMirrorActivity authoritative host resolution + frame filtering
        check("dev-linux-111111111111".equals(OwnerPolicy.resolveAuthoritativeStreamHost(
                "dev-linux-111111111111", "dev-linux-111111111111", "dev-linux-111111111111")),
                "matching outer/payload host accepted");
        check("".equals(OwnerPolicy.resolveAuthoritativeStreamHost(
                "dev-evil-999999999999", "", "dev-linux-111111111111")),
                "spoofed payload.host_device_id disagreeing with outer src_device_id rejected");
        check("".equals(OwnerPolicy.resolveAuthoritativeStreamHost(
                "dev-evil-999999999999", "dev-linux-111111111111", "")),
                "disagreeing outer src_device_id and host_device_id rejected");

        // Item 7: LiveScreenMirrorActivity frame & host filtering
        check(OwnerPolicy.shouldDecodeStreamFrame("stream.frame", "dev-linux-111111111111", "dev-linux-111111111111", "workstation"),
                "stream.frame from target device_id decoded");
        check(OwnerPolicy.shouldDecodeStreamFrame("stream.frame", "workstation", "dev-linux-111111111111", "workstation"),
                "stream.frame from target nickname decoded");
        check(!OwnerPolicy.shouldDecodeStreamFrame("stream.status", "dev-linux-111111111111", "dev-linux-111111111111", "workstation"),
                "stream.status must NOT decode frame");
        check(!OwnerPolicy.shouldDecodeStreamFrame("stream.input", "dev-linux-111111111111", "dev-linux-111111111111", "workstation"),
                "stream.input must NOT decode frame");
        check(!OwnerPolicy.shouldDecodeStreamFrame("stream.frame", "dev-macos-333333333333", "dev-linux-111111111111", "workstation"),
                "stream.frame from different fleet host must NOT decode");
        check(!OwnerPolicy.shouldDecodeStreamFrame("stream.frame", "", "dev-linux-111111111111", "workstation"),
                "stream.frame with empty host must NOT decode");

        // Item 8: Concurrent timeout unblocks silent hanging child (even with grandchild sleep) + output cap
        AtomicReference<Process> activeRef = new AtomicReference<>(null);
        String okOut = OwnerPolicy.runProcessWithBoundedOutputAndTimeout(
                new ProcessBuilder("/bin/sh", "-c", "printf hello-311"),
                3000L, 4096, activeRef);
        check("hello-311\n[sh exit=0]".equals(okOut), "normal command output mismatch: " + okOut);
        check(activeRef.get() == null, "activeRef cleared after normal exit");

        long t0 = System.nanoTime();
        String hangOut = OwnerPolicy.runProcessWithBoundedOutputAndTimeout(
                new ProcessBuilder("/bin/sh", "-c", "sleep 30"),
                300L, 4096, activeRef);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        check(hangOut.contains("[sh timeout after "), "silent hanging child must timeout: " + hangOut);
        check(elapsedMs < 4000L, "silent hanging child blocked too long: " + elapsedMs + "ms");
        check(activeRef.get() == null, "activeRef cleared after timeout");

        String capOut = OwnerPolicy.runProcessWithBoundedOutputAndTimeout(
                new ProcessBuilder("/bin/sh", "-c", "head -c 5000 /dev/zero | tr '\\0' a"),
                3000L, 128, activeRef);
        check(capOut.contains("[sh output capped at 128 chars; process terminated]"),
                "output cap marker missing: " + capOut);
        check(capOut.startsWith("aaaaaaaaaaaaaaaa"), "capped output prefix missing");
        System.out.println("PASS_ISSUE_311_JAVA");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_311_java_") as td:
            tmp = Path(td)
            hpath = tmp / "Issue311Harness.java"
            hpath.write_text(harness_src, encoding="utf-8")
            out_dir = tmp / "classes"
            out_dir.mkdir()
            comp = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(out_dir),
                    str(JAVA_DIR / "OwnerPolicy.java"),
                    str(hpath),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            t0 = time.monotonic()
            run = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.Issue311Harness"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, f"java harness failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("PASS_ISSUE_311_JAVA", run.stdout)
            self.assertLess(time.monotonic() - t0, 15.0)


if __name__ == "__main__":
    unittest.main()
