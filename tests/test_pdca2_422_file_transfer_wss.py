#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real Android-to-Relay-to-Desktop WebSocket regression tests for #422.

Reproduces the live secondary-mobile (`secphone-test-01`) -> `workstation` failure where a named
mobile peer holding its own isolated per-device `e2ee_master_key` streamed live frames
successfully while `Files` (`file.list`, upload, download) failed with
`FILE_REQ_MAC_INVALID` collapsed to `Browse failed [NetworkError]`.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for d in (REPO_ROOT, REPO_ROOT / "core", REPO_ROOT / "desktop-agent", REPO_ROOT / "relay-server"):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

from core import file_transfer_contract as ftc  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
import chaos_control_relay as relay_mod  # noqa: E402
import chaos_desktop_daemon as cdd  # noqa: E402
import file_transfer_backend as ftb  # noqa: E402

ANDROID_JAVA_DIR = (
    REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
)


def _make_ws_frame(opcode: int, payload: bytes, *, masked: bool = True) -> bytes:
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


async def _ws_read_json(reader: asyncio.StreamReader, timeout: float = 10.0) -> dict[str, Any]:
    while True:
        _fin, op, data = await asyncio.wait_for(
            relay_mod._ws_read_frame(reader, max_payload_bytes=2 * 1024 * 1024),
            timeout=timeout,
        )
        if op == 0x1:
            return json.loads(data.decode("utf-8"))
        if op == 0x8:
            raise EOFError("WebSocket closed")


async def _connect_mobile_ws(
    port: int,
    secret_hex: str,
    *,
    nickname: str,
    subslot_device_id: str = "",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    path = f"/ws?role=mobile&slot=mobile&nickname={nickname}"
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

    chal = await _ws_read_json(reader)
    assert chal.get("type") == "challenge", chal
    sig = hmac.new(
        secret_hex.encode("utf-8"),
        str(chal["nonce"]).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    auth_msg: dict[str, Any] = {
        "type": "auth",
        "hmac": sig,
        "slot": "mobile",
        "platform": "android",
        "nickname": nickname,
        "protocol": 3,
        "sealed": True,
    }
    if subslot_device_id:
        auth_msg["subslot_device_id"] = subslot_device_id
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()
    authed = await _ws_read_json(reader)
    assert authed.get("type") == "authed", authed
    return reader, writer, authed


def _build_cert_request(
    *,
    viewer_priv_pem: str,
    viewer_spki_der: bytes,
    e2ee_key: bytes,
    viewer_nick: str,
    host_device_id: str,
    request_id: str,
) -> dict[str, Any]:
    nonce = secrets.token_hex(16)
    ts_ms = int(time.time() * 1000)
    spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
    spki_sha = hashlib.sha256(viewer_spki_der).hexdigest()
    pop_transcript = f"CHAOS_STREAM_CERT_POP|v1|{spki_b64}|{nonce}|{ts_ms}".encode("utf-8")
    pop_sig = cc.ecdsa_p256_sign(viewer_priv_pem, pop_transcript)
    mac_msg = f"CHAOS_STREAM_CERT_REQ|v1|{viewer_nick}|{spki_sha}|{nonce}|{ts_ms}".encode("utf-8")
    auth_mac_hex = hmac.new(e2ee_key, mac_msg, hashlib.sha256).hexdigest()
    return {
        "type": "stream.cert_request",
        "request_id": request_id,
        "viewer_nickname": viewer_nick,
        "viewer_device_spki_b64": spki_b64,
        "nonce": nonce,
        "ts_ms": ts_ms,
        "pop_sig_b64": base64.b64encode(pop_sig).decode("ascii"),
        "auth_mac_hex": auth_mac_hex,
        "host_device_id": host_device_id,
    }


def _sign_stream_pop(
    *,
    viewer_priv_pem: str,
    viewer_spki_der: bytes,
    cmd: str,
    target_host: str,
    generation_epoch: int = 1,
) -> dict[str, Any]:
    nonce = secrets.token_hex(16)
    ts_ms = int(time.time() * 1000)
    spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
    claims = {
        "challenge_nonce": nonce,
        "cmd": cmd,
        "generation_epoch": generation_epoch,
        "target_host": target_host,
        "ts_ms": ts_ms,
        "viewer_device_spki_b64": spki_b64,
    }
    sig = cc.ecdsa_p256_sign(viewer_priv_pem, cc._canonical_json_bytes(claims))
    return {**claims, "pop_sig_b64": base64.b64encode(sig).decode("ascii")}


def _build_android_style_file_msg(
    *,
    verb: str,
    target_host: str,
    request_id: str,
    cert: dict[str, Any],
    viewer_priv_pem: str,
    viewer_spki_der: bytes,
    e2ee_key: bytes,
    body: dict[str, Any],
    generation_epoch: int = 1,
) -> dict[str, Any]:
    viewer_spki_sha = hashlib.sha256(viewer_spki_der).hexdigest()
    pop = _sign_stream_pop(
        viewer_priv_pem=viewer_priv_pem,
        viewer_spki_der=viewer_spki_der,
        cmd=verb,
        target_host=target_host,
        generation_epoch=generation_epoch,
    )
    mac = ftc.compute_file_request_mac(
        e2ee_key,
        verb=verb,
        target_host=target_host,
        viewer_spki_sha256=viewer_spki_sha,
        request_id=request_id,
        transfer_id=str(body.get("transfer_id") or ""),
        seq="" if body.get("seq") is None else body.get("seq"),
        path=str(body.get("path") or ""),
        filename=str(body.get("filename") or ""),
        size="" if body.get("size") is None else body.get("size"),
        sha256=str(body.get("sha256") or ""),
        chunk_sha256=str(body.get("chunk_sha256") or ""),
    )
    return {
        **body,
        "type": verb,
        "cmd": verb,
        "dst_device_id": target_host,
        "host_device_id": target_host,
        "generation_epoch": generation_epoch,
        "request_id": request_id,
        "peer_stream_cert": cert,
        "stream_pop": pop,
        "file_req_mac": mac,
    }


class _ObservingDesktopWsClient(cdd.DesktopRelayWsClient):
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


class TestPdca2Issue422FileTransferWss(unittest.TestCase):
    def test_01_live_wss_named_mobile_op13_file_list_upload_download_while_streaming(self) -> None:
        async def _run() -> None:
            secret_hex = secrets.token_hex(32)
            with tempfile.TemporaryDirectory(prefix="cc-422-wss-") as td:
                tmp = Path(td)
                secrets_dir = tmp / "secrets"
                bus_root = tmp / "bus"
                relay_dir = tmp / "relay"
                dl_root = tmp / "Downloads"
                drop_dir = dl_root / "ChaosControl"
                for d in (secrets_dir, bus_root, relay_dir, dl_root, drop_dir):
                    d.mkdir(parents=True, exist_ok=True)
                os.chmod(secrets_dir, 0o700)

                seeded_file = dl_root / "hello-workstation.txt"
                seeded_bytes = b"ChaosControl live named-mobile->workstation file transfer payload #422\n" * 64
                seeded_file.write_bytes(seeded_bytes)
                seeded_sha = hashlib.sha256(seeded_bytes).hexdigest()

                vault = cc.generate_owner_vault(secrets_dir)
                primary_key = bytes(vault["e2ee_master_key"])
                reg = DeviceRegistry(vault)

                _, desk_pub = cc.generate_p256_keypair()
                desk_entry = reg.enroll_device(
                    nickname="workstation",
                    slot="desktop",
                    platform="linux",
                    device_spki_b64=base64.b64encode(desk_pub).decode("ascii"),
                )
                target_host = str(desk_entry.get("device_id") or "slot:desktop:workstation")

                _, prim_pub = cc.generate_p256_keypair()
                reg.enroll_device(
                    nickname="phone-primary",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=base64.b64encode(prim_pub).decode("ascii"),
                )

                # Enroll named secondary mobile (`phone-sec`) with isolated vault key K_sec != K_primary
                # AND separate Android Keystore ECDSA P-256 stream keypair (exact live topology).
                _, op13_enroll_pub = cc.generate_p256_keypair()
                op13_enroll_sha = hashlib.sha256(op13_enroll_pub).hexdigest()
                op13_ks_priv, op13_ks_pub = cc.generate_p256_keypair()
                op13_key = secrets.token_bytes(32)
                self.assertNotEqual(op13_key, primary_key)

                reg.register_named_device(
                    nickname="phone-sec",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=base64.b64encode(op13_enroll_pub).decode("ascii"),
                    subslot_device_id="sub-secphone-test-01",
                )
                op13_vault_path = secrets_dir / "mobile_pairing_vault_phone-sec.json"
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

                old_req = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
                old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ["OWNER_ECDSA_SPKI_B64"] = str(vault["owner_pub_spki_b64"])

                state = relay_mod.RelayState(
                    secret_hex=secret_hex,
                    devices_state_path=relay_dir / "devices.json",
                )
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = int(server.sockets[0].getsockname()[1])

                daemon = cdd.StandaloneDesktopDaemon(
                    nickname="workstation",
                    secrets_dir=secrets_dir,
                    bus_root=bus_root,
                    workspace_roots=[tmp],
                    relay_url=f"http://127.0.0.1:{port}",
                    relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                    relay_secret=secret_hex,
                    mock_backend=True,
                    require_compiled_crypto=False,
                    allow_pure_python_test_crypto=True,
                )
                daemon.file_transfer_backend = ftb.DesktopFileTransferBackend(
                    approved_roots=[dl_root, drop_dir],
                    default_upload_dir=drop_dir,
                )
                ready_ev = asyncio.Event()
                ws_client = _ObservingDesktopWsClient(
                    daemon,
                    relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                    relay_secret=secret_hex,
                    ready_event=ready_ev,
                )
                desk_task = asyncio.create_task(ws_client.run_once())
                mob_reader = mob_writer = None
                try:
                    await asyncio.wait_for(ready_ev.wait(), timeout=10.0)
                    mob_reader, mob_writer, _mob_auth = await _connect_mobile_ws(
                        port,
                        secret_hex,
                        nickname="phone-sec",
                        subslot_device_id="sub-secphone-test-01",
                    )

                    async def _send_and_await(msg: dict[str, Any], expect_type: str, req_id: str) -> dict[str, Any]:
                        mob_writer.write(
                            _make_ws_frame(0x1, json.dumps(msg, separators=(",", ":")).encode("utf-8"), masked=True)
                        )
                        await mob_writer.drain()
                        deadline = time.monotonic() + 10.0
                        while True:
                            rem = max(0.1, deadline - time.monotonic())
                            resp = await _ws_read_json(mob_reader, timeout=rem)
                            if resp.get("type") == expect_type and str(resp.get("request_id") or "") == req_id:
                                return resp

                    # 1. Provision PeerStreamCapabilityCert as named mobile `phone-sec`
                    cert_req = _build_cert_request(
                        viewer_priv_pem=op13_ks_priv,
                        viewer_spki_der=op13_ks_pub,
                        e2ee_key=op13_key,
                        viewer_nick="phone-sec",
                        host_device_id=target_host,
                        request_id="cert-sec-1",
                    )
                    cert_resp = await _send_and_await(cert_req, "stream.cert_response", "cert-sec-1")
                    self.assertTrue(cert_resp.get("ok"), cert_resp)
                    cert = cert_resp["peer_stream_cert"]

                    # 2. Start live stream (`stream.start`) so file RPCs run concurrently while streaming
                    start_pop = _sign_stream_pop(
                        viewer_priv_pem=op13_ks_priv,
                        viewer_spki_der=op13_ks_pub,
                        cmd="stream.start",
                        target_host=target_host,
                    )
                    start_msg = {
                        "type": "stream.start",
                        "cmd": "stream.start",
                        "dst_device_id": target_host,
                        "host_device_id": target_host,
                        "request_id": "start-op13-1",
                        "fps": 10,
                        "display_id": "display-0",
                        "generation_epoch": 1,
                        "peer_stream_cert": cert,
                        "stream_pop": start_pop,
                    }
                    start_resp = await _send_and_await(start_msg, "stream.status", "start-op13-1")
                    self.assertTrue(start_resp.get("payload", {}).get("ok"), start_resp)

                    # 3. `file.list` over live WSS while streaming (the exact #422 failure path!)
                    list_msg = _build_android_style_file_msg(
                        verb="file.list",
                        target_host=target_host,
                        request_id="ft-list-1",
                        cert=cert,
                        viewer_priv_pem=op13_ks_priv,
                        viewer_spki_der=op13_ks_pub,
                        e2ee_key=op13_key,
                        body={},
                    )
                    list_resp = await _send_and_await(list_msg, "file.response", "ft-list-1")
                    self.assertEqual(list_resp.get("host_device_id"), target_host, list_resp)
                    list_payload = list_resp["payload"]
                    self.assertTrue(list_payload.get("ok"), list_payload)
                    names = [e["name"] for e in list_payload.get("entries", [])]
                    self.assertIn("hello-workstation.txt", names, list_payload)

                    # 4. E2EE Upload (`file.upload.init` -> `chunk` -> `commit`) using op13's isolated key
                    upload_bytes = secrets.token_bytes(300 * 1024)  # multi-chunk (>256 KiB)
                    upload_sha = hashlib.sha256(upload_bytes).hexdigest()
                    up_init = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.upload.init",
                            target_host=target_host,
                            request_id="ft-up-init",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=op13_key,
                            body={"filename": "op13-upload.bin", "size": len(upload_bytes), "sha256": upload_sha},
                        ),
                        "file.response",
                        "ft-up-init",
                    )
                    self.assertTrue(up_init["payload"].get("ok"), up_init)
                    up_tid = up_init["payload"]["transfer_id"]
                    chunk_sz = int(up_init["payload"]["chunk_size"])
                    for seq, off in enumerate(range(0, len(upload_bytes), chunk_sz)):
                        enc = ftc.encrypt_file_chunk(op13_key, up_tid, seq, upload_bytes[off : off + chunk_sz])
                        up_chunk = await _send_and_await(
                            _build_android_style_file_msg(
                                verb="file.upload.chunk",
                                target_host=target_host,
                                request_id=f"ft-up-c-{seq}",
                                cert=cert,
                                viewer_priv_pem=op13_ks_priv,
                                viewer_spki_der=op13_ks_pub,
                                e2ee_key=op13_key,
                                body={
                                    "transfer_id": up_tid,
                                    "seq": seq,
                                    "e2ee_alg": enc["e2ee_alg"],
                                    "e2ee_nonce_b64": enc["e2ee_nonce_b64"],
                                    "e2ee_ciphertext_b64": enc["e2ee_ciphertext_b64"],
                                    "chunk_sha256": enc["chunk_sha256"],
                                },
                            ),
                            "file.response",
                            f"ft-up-c-{seq}",
                        )
                        self.assertTrue(up_chunk["payload"].get("ok"), up_chunk)
                    up_commit = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.upload.commit",
                            target_host=target_host,
                            request_id="ft-up-commit",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=op13_key,
                            body={"transfer_id": up_tid, "sha256": upload_sha},
                        ),
                        "file.response",
                        "ft-up-commit",
                    )
                    self.assertTrue(up_commit["payload"].get("ok"), up_commit)
                    self.assertEqual((drop_dir / "op13-upload.bin").read_bytes(), upload_bytes)

                    # 5. E2EE Download (`file.download.init` -> `chunk` -> `verify`) decrypted with op13's isolated key
                    dn_init = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.download.init",
                            target_host=target_host,
                            request_id="ft-dn-init",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=op13_key,
                            body={"path": str(seeded_file)},
                        ),
                        "file.response",
                        "ft-dn-init",
                    )
                    self.assertTrue(dn_init["payload"].get("ok"), dn_init)
                    dn_tid = dn_init["payload"]["transfer_id"]
                    dn_buf = bytearray()
                    for seq in range(int(dn_init["payload"]["total_chunks"])):
                        dn_c = await _send_and_await(
                            _build_android_style_file_msg(
                                verb="file.download.chunk",
                                target_host=target_host,
                                request_id=f"ft-dn-c-{seq}",
                                cert=cert,
                                viewer_priv_pem=op13_ks_priv,
                                viewer_spki_der=op13_ks_pub,
                                e2ee_key=op13_key,
                                body={"transfer_id": dn_tid, "seq": seq},
                            ),
                            "file.response",
                            f"ft-dn-c-{seq}",
                        )
                        cp = dn_c["payload"]
                        self.assertTrue(cp.get("ok"), cp)
                        raw = ftc.decrypt_file_chunk(
                            op13_key,
                            dn_tid,
                            seq,
                            cp["e2ee_nonce_b64"],
                            cp["e2ee_ciphertext_b64"],
                            expected_chunk_sha256=cp.get("chunk_sha256"),
                        )
                        dn_buf.extend(raw)
                    self.assertEqual(bytes(dn_buf), seeded_bytes)
                    dn_ver = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.download.verify",
                            target_host=target_host,
                            request_id="ft-dn-ver",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=op13_key,
                            body={"transfer_id": dn_tid, "sha256": seeded_sha},
                        ),
                        "file.response",
                        "ft-dn-ver",
                    )
                    self.assertTrue(dn_ver["payload"].get("ok"), dn_ver)

                    # 6. Fail-closed: wrong E2EE key (primary key instead of op13 key) MUST reject with FILE_REQ_MAC_INVALID
                    wrong_mac_resp = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.list",
                            target_host=target_host,
                            request_id="ft-wrong-mac",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=primary_key,
                            body={},
                        ),
                        "file.response",
                        "ft-wrong-mac",
                    )
                    self.assertFalse(wrong_mac_resp["payload"].get("ok"), wrong_mac_resp)
                    self.assertEqual(wrong_mac_resp["payload"].get("error_code"), "FILE_REQ_MAC_INVALID")

                    # 7. Fail-closed: revoked named device MUST reject `file.list`
                    reg.revoke_device("phone-sec")
                    revoked_resp = await _send_and_await(
                        _build_android_style_file_msg(
                            verb="file.list",
                            target_host=target_host,
                            request_id="ft-revoked",
                            cert=cert,
                            viewer_priv_pem=op13_ks_priv,
                            viewer_spki_der=op13_ks_pub,
                            e2ee_key=op13_key,
                            body={},
                        ),
                        "file.response",
                        "ft-revoked",
                    )
                    self.assertFalse(revoked_resp["payload"].get("ok"), revoked_resp)
                    # Dual-key enrolled_device_spki_sha256 binding rejects revoked enrolled devices immediately
                    # during cert verification instead of falling through to E2EE_REQUIRED.
                    self.assertEqual(revoked_resp["payload"].get("error_code"), "STREAM_CERT_REVOKED")
                finally:
                    if mob_writer is not None:
                        mob_writer.close()
                        with contextlib.suppress(Exception):
                            await mob_writer.wait_closed()
                    await ws_client.close()
                    desk_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await desk_task
                    daemon.close_clients()
                    server.close()
                    await server.wait_closed()
                    if old_req is None:
                        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
                    else:
                        os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req
                    if old_spki is None:
                        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                    else:
                        os.environ["OWNER_ECDSA_SPKI_B64"] = old_spki

        asyncio.run(_run())

    def test_02_android_caliber_error_codes_and_live_java_rfc6455_file_list(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        # Spin up a live relay + desktop daemon in a background asyncio thread so a REAL compiled
        # Java Android client (`Rfc6455TlsWebSocket` + `FileTransferClient` + `CaliberAsyncAction`)
        # runs end-to-end over TCP/WS against the real relay & real desktop daemon.
        secret_hex = secrets.token_hex(32)
        op13_key = secrets.token_bytes(32)
        loop_ready = threading.Event()
        env_info: dict[str, Any] = {}

        def _bg_server() -> None:
            async def _serve() -> None:
                stop_async = asyncio.Event()
                env_info["loop"] = asyncio.get_running_loop()
                env_info["stop_async"] = stop_async
                with tempfile.TemporaryDirectory(prefix="cc-422-java-wss-") as td:
                    tmp = Path(td)
                    secrets_dir = tmp / "secrets"
                    bus_root = tmp / "bus"
                    relay_dir = tmp / "relay"
                    dl_root = tmp / "Downloads"
                    drop_dir = dl_root / "ChaosControl"
                    for d in (secrets_dir, bus_root, relay_dir, dl_root, drop_dir):
                        d.mkdir(parents=True, exist_ok=True)
                    os.chmod(secrets_dir, 0o700)
                    (dl_root / "java-e2e-note.txt").write_bytes(b"real-java-wss-422")

                    vault = cc.generate_owner_vault(secrets_dir)
                    reg = DeviceRegistry(vault)
                    _, desk_pub = cc.generate_p256_keypair()
                    desk_entry = reg.enroll_device(
                        nickname="workstation",
                        slot="desktop",
                        platform="linux",
                        device_spki_b64=base64.b64encode(desk_pub).decode("ascii"),
                    )
                    target_host = str(desk_entry.get("device_id") or "slot:desktop:workstation")
                    _, op13_enroll_pub = cc.generate_p256_keypair()
                    op13_enroll_sha = hashlib.sha256(op13_enroll_pub).hexdigest()
                    reg.register_named_device(
                        nickname="phone-sec",
                        slot="mobile",
                        platform="android",
                        device_spki_b64=base64.b64encode(op13_enroll_pub).decode("ascii"),
                        subslot_device_id="sub-java-sec",
                    )
                    op13_vault = secrets_dir / "mobile_pairing_vault_phone-sec.json"
                    op13_vault.write_text(
                        json.dumps(
                            {
                                "owner_hash": vault["owner_hash"],
                                "device_spki_sha256": op13_enroll_sha,
                                "e2ee_master_key_hex": op13_key.hex(),
                            }
                        ),
                        encoding="utf-8",
                    )
                    os.chmod(op13_vault, 0o600)

                    old_req = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
                    old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
                    os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                    os.environ["OWNER_ECDSA_SPKI_B64"] = str(vault["owner_pub_spki_b64"])

                    state = relay_mod.RelayState(
                        secret_hex=secret_hex,
                        devices_state_path=relay_dir / "devices.json",
                    )
                    server = await asyncio.start_server(
                        lambda r, w: relay_mod.handle_client(state, r, w),
                        "127.0.0.1",
                        0,
                    )
                    port = int(server.sockets[0].getsockname()[1])
                    daemon = cdd.StandaloneDesktopDaemon(
                        nickname="workstation",
                        secrets_dir=secrets_dir,
                        bus_root=bus_root,
                        workspace_roots=[tmp],
                        relay_url=f"http://127.0.0.1:{port}",
                        relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                        relay_secret=secret_hex,
                        mock_backend=True,
                        require_compiled_crypto=False,
                        allow_pure_python_test_crypto=True,
                    )
                    daemon.file_transfer_backend = ftb.DesktopFileTransferBackend(
                        approved_roots=[dl_root, drop_dir],
                        default_upload_dir=drop_dir,
                    )
                    ready_ev = asyncio.Event()
                    ws_client = _ObservingDesktopWsClient(
                        daemon,
                        relay_ws_url=f"ws://127.0.0.1:{port}/ws",
                        relay_secret=secret_hex,
                        ready_event=ready_ev,
                    )
                    desk_task = asyncio.create_task(ws_client.run_once())
                    try:
                        await asyncio.wait_for(ready_ev.wait(), timeout=10.0)
                        env_info["port"] = port
                        env_info["target_host"] = target_host
                        loop_ready.set()
                        await stop_async.wait()
                    finally:
                        await ws_client.close()
                        desk_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await desk_task
                        daemon.close_clients()
                        server.close()
                        await server.wait_closed()
                        if old_req is None:
                            os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
                        else:
                            os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req
                        if old_spki is None:
                            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                        else:
                            os.environ["OWNER_ECDSA_SPKI_B64"] = old_spki

            asyncio.run(_serve())

        srv_thread = threading.Thread(target=_bg_server, daemon=True)
        srv_thread.start()
        self.assertTrue(loop_ready.wait(timeout=15.0), "Background relay+daemon failed to start")
        try:
            with tempfile.TemporaryDirectory(prefix="cc-422-jdk-") as td:
                tmp = Path(td)
                out_dir = tmp / "classes"
                out_dir.mkdir()
                stub_dir = tmp / "stubs"
                (stub_dir / "android" / "util").mkdir(parents=True)
                (stub_dir / "android" / "util" / "Log.java").write_text(
                    "package android.util; public final class Log { "
                    "public static int d(String t, String m) { return 0; } "
                    "public static int i(String t, String m) { return 0; } "
                    "public static int w(String t, String m) { return 0; } "
                    "public static int w(String t, String m, Throwable tr) { return 0; } "
                    "public static int e(String t, String m) { return 0; } "
                    "public static int e(String t, String m, Throwable tr) { return 0; } }\n",
                    encoding="utf-8",
                )
                harness = tmp / "TestHarness422.java"
                harness.write_text(
                    r"""package org.automatest.chaoscontrol;

import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class TestHarness422 {
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAILED: " + msg);
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : d) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }

    private static String hmacHex(byte[] key, String msg) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] raw = m.doFinal(msg.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(64);
        for (byte b : raw) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }

    private static String extractString(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return "";
        int colon = json.indexOf(':', i + pat.length());
        if (colon < 0) return "";
        int start = json.indexOf('"', colon + 1);
        if (start < 0) return "";
        int end = json.indexOf('"', start + 1);
        return end > start ? json.substring(start + 1, end) : "";
    }

    private static String extractObject(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return "";
        int colon = json.indexOf(':', i + pat.length());
        if (colon < 0) return "";
        int start = json.indexOf('{', colon + 1);
        if (start < 0) return "";
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        for (int p = start; p < json.length(); p++) {
            char c = json.charAt(p);
            if (inStr) {
                if (esc) { esc = false; }
                else if (c == '\\') { esc = true; }
                else if (c == '"') { inStr = false; }
            } else {
                if (c == '"') inStr = true;
                else if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) return json.substring(start, p + 1);
                }
            }
        }
        return "";
    }

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        String secretHex = args[1];
        String op13KeyHex = args[2];
        String targetHost = args[3];
        byte[] op13Key = hexToBytes(op13KeyHex);

        // 1. Verify CaliberAsyncAction preserves canonical file.* error codes (never collapses to [NetworkError])
        ok("[FILE_REQ_MAC_INVALID]".equals(CaliberAsyncAction.redactErrorCode("FILE_REQ_MAC_INVALID")), "FILE_REQ_MAC_INVALID preserved");
        ok("[E2EE_REQUIRED]".equals(CaliberAsyncAction.redactErrorCode("E2EE_REQUIRED")), "E2EE_REQUIRED preserved");
        ok("[PATH_FORBIDDEN]".equals(CaliberAsyncAction.redactErrorCode("PATH_FORBIDDEN")), "PATH_FORBIDDEN preserved");
        ok("[HASH_MISMATCH]".equals(CaliberAsyncAction.redactErrorCode("HASH_MISMATCH")), "HASH_MISMATCH preserved");
        ok("[FILE_TRANSFER_TIMEOUT]".equals(CaliberAsyncAction.redactErrorCode("FILE_TRANSFER_TIMEOUT")), "FILE_TRANSFER_TIMEOUT preserved");
        ok("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode("https://relay.example.com/ws?token=secret")), "URL still redacted");
        ok("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode("Bearer super_secret_token")), "Bearer still redacted");

        // 1b. Verify OwnerPolicy.isRelayOriginatedFileError fails closed on contradictory/spoofed hosts and ok:true
        ok(OwnerPolicy.isRelayOriginatedFileError("", "", "", true, "ft-1", true), "all-empty ok:false accepted");
        ok(!OwnerPolicy.isRelayOriginatedFileError("workstation", "evil", "", true, "ft-1", true), "contradictory outer host rejected");
        ok(!OwnerPolicy.isRelayOriginatedFileError("workstation", "", "evil", true, "ft-1", true), "contradictory payload host rejected");
        ok(!OwnerPolicy.isRelayOriginatedFileError("", "", "", false, "ft-1", true), "all-empty ok:true rejected");
        ok(!OwnerPolicy.isRelayOriginatedFileError("", "", "", true, "ft-1", false), "unsolicited reqId rejected");

        // 2. Connect real Android Rfc6455TlsWebSocket to live relay + desktop daemon as named `phone-sec`
        BlockingQueue<String> inbox = new LinkedBlockingQueue<>();
        URI uri = new URI("ws://127.0.0.1:" + port + "/ws?role=mobile&slot=mobile&nickname=phone-sec&subslot_device_id=sub-java-sec");
        Rfc6455TlsWebSocket ws = new Rfc6455TlsWebSocket(uri);
        ws.connect(5000);
        Thread readerThread = new Thread(() -> ws.readLoop(new Rfc6455TlsWebSocket.Listener() {
            @Override public void onTextMessage(String text) { inbox.offer(text); }
            @Override public void onClosed(String reason) { inbox.offer("__CLOSED__:" + reason); }
        }), "java-ws-422-reader");
        readerThread.setDaemon(true);
        readerThread.start();
        try {
            String chal = inbox.poll(5, TimeUnit.SECONDS);
            ok(chal != null && chal.contains("\"challenge\""), "challenge received");
            String nonce = extractString(chal, "nonce");
            String authHmac = Rfc6455TlsWebSocket.computeHmacHex(secretHex, nonce);
            ws.sendText("{\"type\":\"auth\",\"hmac\":\"" + authHmac
                    + "\",\"slot\":\"mobile\",\"platform\":\"android\",\"nickname\":\"phone-sec\","
                    + "\"subslot_device_id\":\"sub-java-sec\",\"protocol\":3,\"sealed\":true}");
            String authed = inbox.poll(5, TimeUnit.SECONDS);
            ok(authed != null && authed.contains("\"authed\""), "authed received: " + authed);

            // Generate fresh Android Keystore-style ECDSA P-256 keypair and request PeerStreamCapabilityCert
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            byte[] spkiDer = kp.getPublic().getEncoded();
            String spkiB64 = Base64.getEncoder().encodeToString(spkiDer);
            String spkiSha = sha256Hex(spkiDer);
            String cNonce = "abcdef0123456789abcdef0123456789";
            long tsMs = System.currentTimeMillis();
            Signature popSig = Signature.getInstance("SHA256withECDSA");
            popSig.initSign(kp.getPrivate());
            popSig.update(("CHAOS_STREAM_CERT_POP|v1|" + spkiB64 + "|" + cNonce + "|" + tsMs).getBytes(StandardCharsets.UTF_8));
            String popSigB64 = Base64.getEncoder().encodeToString(popSig.sign());
            String authMac = hmacHex(op13Key, "CHAOS_STREAM_CERT_REQ|v1|phone-sec|" + spkiSha + "|" + cNonce + "|" + tsMs);
            ws.sendText("{\"type\":\"stream.cert_request\",\"request_id\":\"java-cert-1\",\"viewer_nickname\":\"phone-sec\","
                    + "\"viewer_device_spki_b64\":\"" + spkiB64 + "\",\"nonce\":\"" + cNonce + "\",\"ts_ms\":" + tsMs
                    + ",\"pop_sig_b64\":\"" + popSigB64 + "\",\"auth_mac_hex\":\"" + authMac + "\",\"host_device_id\":\"" + targetHost + "\"}");

            String certResp = inbox.poll(8, TimeUnit.SECONDS);
            String certCompact = certResp == null ? "" : certResp.replaceAll("\\s+", "");
            ok(certCompact.contains("\"stream.cert_response\"") && certCompact.contains("\"ok\":true"),
                    "cert_response ok: " + certResp);
            String certJson = extractObject(certResp, "peer_stream_cert");
            ok(!certJson.isEmpty(), "peer_stream_cert extracted");

            // Sign stream_pop (canonical sorted JSON keys) and compute real Android FileTransferClient.computeFileRequestMac
            String popNonce = "0123456789abcdef0123456789abcdef";
            long popTs = System.currentTimeMillis();
            String popClaims = "{\"challenge_nonce\":\"" + popNonce + "\",\"cmd\":\"file.list\","
                    + "\"generation_epoch\":1,\"target_host\":\"" + targetHost + "\",\"ts_ms\":" + popTs
                    + ",\"viewer_device_spki_b64\":\"" + spkiB64 + "\"}";
            Signature s2 = Signature.getInstance("SHA256withECDSA");
            s2.initSign(kp.getPrivate());
            s2.update(popClaims.getBytes(StandardCharsets.UTF_8));
            String s2B64 = Base64.getEncoder().encodeToString(s2.sign());
            String streamPopJson = "{\"challenge_nonce\":\"" + popNonce + "\",\"cmd\":\"file.list\","
                    + "\"generation_epoch\":1,\"pop_sig_b64\":\"" + s2B64 + "\",\"target_host\":\"" + targetHost
                    + "\",\"ts_ms\":" + popTs + ",\"viewer_device_spki_b64\":\"" + spkiB64 + "\"}";

            String reqId = "ft-java-list-1";
            String fileMac = FileTransferClient.computeFileRequestMac(
                    op13Key, "file.list", targetHost, spkiSha, reqId, "", "", "", "", "", "", "");
            ws.sendText("{\"type\":\"file.list\",\"cmd\":\"file.list\",\"dst_device_id\":\"" + targetHost
                    + "\",\"host_device_id\":\"" + targetHost + "\",\"generation_epoch\":1,\"request_id\":\"" + reqId
                    + "\",\"file_req_mac\":\"" + fileMac + "\",\"peer_stream_cert\":" + certJson
                    + ",\"stream_pop\":" + streamPopJson + "}");

            String listResp = inbox.poll(8, TimeUnit.SECONDS);
            String listCompact = listResp == null ? "" : listResp.replaceAll("\\s+", "");
            ok(listCompact.contains("\"file.response\"")
                    && listCompact.contains("\"ok\":true")
                    && listCompact.contains("java-e2e-note.txt"),
                    "Java live WSS file.list succeeded: " + listResp);
            System.out.println("JAVA_LIVE_WSS_422_PASS");
        } finally {
            ws.close();
        }
    }
}
""",
                    encoding="utf-8",
                )
                compile_cmd = [
                    javac,
                    "-d",
                    str(out_dir),
                    str(stub_dir / "android" / "util" / "Log.java"),
                    str(ANDROID_JAVA_DIR / "ui" / "caliber" / "CaliberMotionSpec.java"),
                    str(ANDROID_JAVA_DIR / "ui" / "caliber" / "CaliberAsyncAction.java"),
                    str(ANDROID_JAVA_DIR / "OwnerPolicy.java"),
                    str(ANDROID_JAVA_DIR / "FileTransferClient.java"),
                    str(ANDROID_JAVA_DIR / "Rfc6455TlsWebSocket.java"),
                    str(harness),
                ]
                c = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
                self.assertEqual(c.returncode, 0, c.stderr + c.stdout)
                r = subprocess.run(
                    [
                        java,
                        "-cp",
                        str(out_dir),
                        "org.automatest.chaoscontrol.TestHarness422",
                        str(env_info["port"]),
                        secret_hex,
                        op13_key.hex(),
                        str(env_info["target_host"]),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                self.assertIn("JAVA_LIVE_WSS_422_PASS", r.stdout)
        finally:
            if "loop" in env_info and "stop_async" in env_info:
                env_info["loop"].call_soon_threadsafe(env_info["stop_async"].set)
            srv_thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
