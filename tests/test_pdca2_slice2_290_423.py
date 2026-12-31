#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PDCA-2 Slice 2 regression tests for #423 (PeerStreamCapabilityCert v2 explicit file.* scope)
and #290 (mobile allowlist hints, key MISSING_FIELD, a11y_clicked metadata, VirtualDisplay rollover).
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


async def _connect_mobile_ws(port: int, secret_hex: str, *, nickname: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET /ws?role=mobile&slot=mobile&nickname={nickname} HTTP/1.1\r\n"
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
    sig = hmac.new(secret_hex.encode("utf-8"), str(chal["nonce"]).encode("utf-8"), hashlib.sha256).hexdigest()
    auth_msg = {
        "type": "auth",
        "hmac": sig,
        "slot": "mobile",
        "platform": "android",
        "nickname": nickname,
        "protocol": 3,
        "sealed": True,
    }
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()
    authed = await _ws_read_json(reader)
    assert authed.get("type") == "authed", authed
    return reader, writer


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


class TestPdca2Slice2Issues290And423(unittest.TestCase):
    def test_01_peer_stream_cert_v2_file_scope_crypto_and_relay_fail_closed(self) -> None:
        owner_priv, owner_pub = cc.generate_p256_keypair()
        viewer_priv, viewer_pub = cc.generate_p256_keypair()
        owner_spki_b64 = base64.b64encode(owner_pub).decode("ascii")
        owner_pem = cdd._spki_b64_to_pem(owner_spki_b64)
        viewer_pem = cdd._spki_b64_to_pem(base64.b64encode(viewer_pub).decode("ascii"))
        now_ms = int(time.time() * 1000)

        # 1. v1 stream.input-only cert MUST NOT authorize any file.* op
        v1_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_pem,
            viewer_device_spki_pem=viewer_pem,
            allowed_ops=("stream.start", "stream.stop", "stream.input"),
            schema=cc.PEER_STREAM_CERT_SCHEMA,
            now_ms=now_ms,
        )
        self.assertEqual(v1_cert["schema"], cc.PEER_STREAM_CERT_SCHEMA)
        for verb in ("file.list", "file.upload.init", "file.download.init"):
            pop = cc.sign_stream_pop(
                viewer_priv_pem=viewer_priv,
                viewer_device_spki_pem=viewer_pem,
                cmd=verb,
                target_host="slot:desktop:workstation",
                ts_ms=now_ms,
            )
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_peer_stream_auth(
                    cert=v1_cert,
                    pop=pop,
                    owner_spki_pem=owner_pem,
                    expected_cmd=verb,
                    expected_host="slot:desktop:workstation",
                    now_ms=now_ms,
                )
            self.assertEqual(ctx.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")

            # Relay pure-stdlib verifier must also fail closed
            with self.assertRaisesRegex(ValueError, "STREAM_CERT_SCOPE_FORBIDDEN"):
                relay_mod._verify_peer_stream_auth_stdlib(
                    cert=v1_cert,
                    pop=pop,
                    owner_spki_b64=owner_spki_b64,
                    expected_cmd=verb,
                    expected_host="slot:desktop:workstation",
                    now_ms=now_ms,
                )

        # 2. v1 schema MUST refuse issuing file.* ops
        with self.assertRaises(cc.ChaosSecurityError) as ctx_v1:
            cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv,
                owner_spki_pem=owner_pem,
                viewer_device_spki_pem=viewer_pem,
                allowed_ops=("stream.input", "file.list"),
                schema=cc.PEER_STREAM_CERT_SCHEMA,
                now_ms=now_ms,
            )
        self.assertEqual(ctx_v1.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")

        # 3. v2 cert with stream.input ONLY (no file.*) MUST still reject file.*
        v2_stream_only = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_pem,
            viewer_device_spki_pem=viewer_pem,
            allowed_ops=("stream.start", "stream.input"),
            schema=cc.PEER_STREAM_CERT_SCHEMA_V2,
            now_ms=now_ms,
        )
        self.assertEqual(v2_stream_only["schema"], cc.PEER_STREAM_CERT_SCHEMA_V2)
        pop_list = cc.sign_stream_pop(
            viewer_priv_pem=viewer_priv,
            viewer_device_spki_pem=viewer_pem,
            cmd="file.list",
            target_host="slot:desktop:workstation",
            ts_ms=now_ms,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx_v2_only:
            cc.verify_peer_stream_auth(
                cert=v2_stream_only,
                pop=pop_list,
                owner_spki_pem=owner_pem,
                expected_cmd="file.list",
                expected_host="slot:desktop:workstation",
                now_ms=now_ms,
            )
        self.assertEqual(ctx_v2_only.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")

        # 4. v2 cert with explicit file.* scope MUST authorize file.* and still reject arbitrary shell/tap
        v2_full = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_pem,
            viewer_device_spki_pem=viewer_pem,
            allowed_ops=cc.PEER_CAPABILITY_ALLOWED_OPS_V2,
            schema=cc.PEER_STREAM_CERT_SCHEMA_V2,
            now_ms=now_ms,
        )
        ok_res = cc.verify_peer_stream_auth(
            cert=v2_full,
            pop=pop_list,
            owner_spki_pem=owner_pem,
            expected_cmd="file.list",
            expected_host="slot:desktop:workstation",
            now_ms=now_ms,
        )
        self.assertTrue(ok_res["ok"])
        relay_ok = relay_mod._verify_peer_stream_auth_stdlib(
            cert=v2_full,
            pop=pop_list,
            owner_spki_b64=owner_spki_b64,
            expected_cmd="file.list",
            expected_host="slot:desktop:workstation",
            now_ms=now_ms,
        )
        self.assertTrue(relay_ok["ok"])
        with self.assertRaises(cc.ChaosSecurityError) as ctx_shell:
            cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv,
                owner_spki_pem=owner_pem,
                viewer_device_spki_pem=viewer_pem,
                allowed_ops=("file.list", "shell"),
                schema=cc.PEER_STREAM_CERT_SCHEMA_V2,
                now_ms=now_ms,
            )
        self.assertEqual(ctx_shell.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")

    def test_02_live_daemon_rejects_stream_input_only_cert_even_with_valid_e2ee_mac(self) -> None:
        """End-to-end live WS proof (#423): stream.input-only cert holding e2ee_master_key
        and valid file_req_mac MUST be rejected fail-closed for file.list/upload/download.
        """
        async def _run() -> None:
            secret_hex = secrets.token_hex(32)
            with tempfile.TemporaryDirectory(prefix="cc-423-live-") as td:
                tmp = Path(td)
                secrets_dir = tmp / "secrets"
                bus_root = tmp / "bus"
                relay_dir = tmp / "relay"
                dl_root = tmp / "Downloads"
                drop_dir = dl_root / "ChaosControl"
                for d in (secrets_dir, bus_root, relay_dir, dl_root, drop_dir):
                    d.mkdir(parents=True, exist_ok=True)
                os.chmod(secrets_dir, 0o700)
                sample = dl_root / "note.txt"
                sample.write_bytes(b"scope-proof-423")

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
                mob_priv, mob_pub = cc.generate_p256_keypair()
                mob_spki_b64 = base64.b64encode(mob_pub).decode("ascii")
                mob_spki_sha = hashlib.sha256(mob_pub).hexdigest()
                reg.enroll_device(
                    nickname="phone-primary",
                    slot="mobile",
                    platform="android",
                    device_spki_b64=mob_spki_b64,
                )

                owner_priv = str(vault["signing_priv_pem"])
                owner_pem = cdd._spki_b64_to_pem(str(vault["owner_pub_spki_b64"]))
                mob_pem = cdd._spki_b64_to_pem(mob_spki_b64)
                stream_only_cert = cc.issue_peer_stream_cert(
                    owner_priv_pem=owner_priv,
                    owner_spki_pem=owner_pem,
                    viewer_device_spki_pem=mob_pem,
                    allowed_ops=("stream.start", "stream.stop", "stream.input"),
                    schema=cc.PEER_STREAM_CERT_SCHEMA,
                )
                v2_file_cert = cc.issue_peer_stream_cert(
                    owner_priv_pem=owner_priv,
                    owner_spki_pem=owner_pem,
                    viewer_device_spki_pem=mob_pem,
                    allowed_ops=cc.PEER_CAPABILITY_ALLOWED_OPS_V2,
                    schema=cc.PEER_STREAM_CERT_SCHEMA_V2,
                )

                old_req = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
                old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ["OWNER_ECDSA_SPKI_B64"] = str(vault["owner_pub_spki_b64"])

                state = relay_mod.RelayState(secret_hex=secret_hex, devices_state_path=relay_dir / "devices.json")
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w), "127.0.0.1", 0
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
                    approved_roots=[dl_root, drop_dir], default_upload_dir=drop_dir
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
                    mob_reader, mob_writer = await _connect_mobile_ws(port, secret_hex, nickname="phone-primary")

                    async def _send_file(cert: dict[str, Any], verb: str, pop_cmd: str, req_id: str, body: dict[str, Any]) -> dict[str, Any]:
                        pop = cc.sign_stream_pop(
                            viewer_priv_pem=mob_priv,
                            viewer_device_spki_pem=mob_pem,
                            cmd=pop_cmd,
                            target_host=target_host,
                        )
                        mac = ftc.compute_file_request_mac(
                            primary_key,
                            verb=verb,
                            target_host=target_host,
                            viewer_spki_sha256=mob_spki_sha,
                            request_id=req_id,
                            path=str(body.get("path") or ""),
                            filename=str(body.get("filename") or ""),
                            size="" if body.get("size") is None else body.get("size"),
                            sha256=str(body.get("sha256") or ""),
                        )
                        msg = {
                            **body,
                            "type": verb,
                            "cmd": verb,
                            "dst_device_id": target_host,
                            "host_device_id": target_host,
                            "generation_epoch": 1,
                            "request_id": req_id,
                            "peer_stream_cert": cert,
                            "stream_pop": pop,
                            "file_req_mac": mac,
                        }
                        mob_writer.write(_make_ws_frame(0x1, json.dumps(msg).encode("utf-8"), masked=True))
                        await mob_writer.drain()
                        while True:
                            resp = await _ws_read_json(mob_reader, timeout=10.0)
                            if resp.get("type") == "file.response" and resp.get("request_id") == req_id:
                                return resp["payload"]

                    # stream.input-only cert MUST reject file.list, file.upload.init, file.download.init
                    # BOTH when stream_pop claims "stream.input" AND when stream_pop claims the file.* verb!
                    for idx, (verb, body) in enumerate(
                        [
                            ("file.list", {}),
                            ("file.upload.init", {"filename": "x.txt", "size": 3, "sha256": hashlib.sha256(b"abc").hexdigest()}),
                            ("file.download.init", {"path": str(sample)}),
                        ]
                    ):
                        r_as_input = await _send_file(stream_only_cert, verb, "stream.input", f"deny-in-{idx}", body)
                        self.assertFalse(r_as_input.get("ok"), r_as_input)
                        self.assertEqual(r_as_input.get("error_code"), "STREAM_CERT_SCOPE_FORBIDDEN", r_as_input)

                        r_as_file = await _send_file(stream_only_cert, verb, verb, f"deny-f-{idx}", body)
                        self.assertFalse(r_as_file.get("ok"), r_as_file)
                        self.assertEqual(r_as_file.get("error_code"), "STREAM_CERT_SCOPE_FORBIDDEN", r_as_file)

                    # v2 cert with explicit file.* scope succeeds on file.list
                    ok_list = await _send_file(v2_file_cert, "file.list", "file.list", "allow-v2-list", {})
                    self.assertTrue(ok_list.get("ok"), ok_list)
                    self.assertIn("note.txt", [e["name"] for e in ok_list.get("entries", [])])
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

    def test_03_issue_290_mobile_allowlist_hints_missing_field_a11y_and_rollover_parity(self) -> None:
        # 1. Relay mobile allowlist stays fail-closed while emitting canonical hints for long_press / replace_text
        for alias, expected_hint in (
            ("long_press", "long_press_ms"),
            ("replace_text", "replace_existing"),
        ):
            with self.assertRaises(ValueError) as ctx:
                relay_mod._fallback_validate_mobile_task({"cmd": alias})
            msg = str(ctx.exception)
            self.assertIn("CWE78_CMD_REJECTED", msg)
            self.assertIn(expected_hint, msg)

        # 2. Android Java ChaosBgUserService & ShaftMcpMobileAdapter expose #290 contracts
        bg_src = (ANDROID_JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn('resp.put("a11y_clicked", a11yRes.clicked);', bg_src)
        self.assertIn('resp.put("a11y_fallback_reason", a11yRes.fallbackReason);', bg_src)
        self.assertIn('DISPLAY_EXPIRED_RELAUNCH_REQUIRED', bg_src)
        self.assertIn('errWithCode(cmd, "MISSING_FIELD", "key requires \'keycode\' (or \'select_all\': true).")', bg_src)
        self.assertIn("tryCtrlASelectAllFallback(", bg_src)

        adapter_src = (ANDROID_JAVA_DIR / "ShaftMcpMobileAdapter.java").read_text(encoding="utf-8")
        self.assertIn("MISSING_FIELD: key requires 'keycode'", adapter_src)

        # 3. Pure-JDK runtime proof for #423 (real ECDSA P-256 v1/partial-v2/file-only-v2/full-v2 certs
        # through ChaosEnvelopeVerifier.verifyPeerStreamAuth + buildAuthenticatedStreamMessage + certGrants*)
        # and #290 MobileCommandHints runtime behavior (zero android.jar stub dependency).
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")
        with tempfile.TemporaryDirectory(prefix="cc-423-jdk-") as td:
            tmp = Path(td)
            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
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
                " public JSONObject(Map<?, ?> m) { for (Map.Entry<?,?> e : m.entrySet()) map.put(String.valueOf(e.getKey()), wrap(e.getValue())); }"
                " @SuppressWarnings(\"unchecked\")"
                " public JSONObject(String raw) throws JSONException {"
                "  Object parsed = new MiniParse(raw).readVal();"
                "  if (!(parsed instanceof Map)) throw new JSONException(\"not obj\");"
                "  for (Map.Entry<String, Object> e : ((Map<String, Object>) parsed).entrySet()) map.put(e.getKey(), wrap(e.getValue())); }"
                " private static final class MiniParse {"
                "  final String s; int i = 0; MiniParse(String s) { this.s = s == null ? \"\" : s; }"
                "  void ws() { while (i < s.length() && s.charAt(i) <= ' ') i++; }"
                "  Object readVal() throws JSONException {"
                "   ws(); if (i >= s.length()) throw new JSONException(\"eof\");"
                "   char c = s.charAt(i);"
                "   if (c == '{') { i++; Map<String,Object> m = new LinkedHashMap<>(); ws();"
                "    if (i < s.length() && s.charAt(i) == '}') { i++; return m; }"
                "    while (true) { ws(); String k = readStr(); ws(); if (i >= s.length() || s.charAt(i++) != ':') throw new JSONException(\":\");"
                "     m.put(k, readVal()); ws(); if (i < s.length() && s.charAt(i) == ',') { i++; continue; }"
                "     if (i < s.length() && s.charAt(i) == '}') { i++; return m; } throw new JSONException(\"}\"); } }"
                "   if (c == '[') { i++; List<Object> a = new ArrayList<>(); ws();"
                "    if (i < s.length() && s.charAt(i) == ']') { i++; return a; }"
                "    while (true) { a.add(readVal()); ws(); if (i < s.length() && s.charAt(i) == ',') { i++; continue; }"
                "     if (i < s.length() && s.charAt(i) == ']') { i++; return a; } throw new JSONException(\"]\"); } }"
                "   if (c == '\"') return readStr();"
                "   if (s.startsWith(\"true\", i)) { i += 4; return Boolean.TRUE; }"
                "   if (s.startsWith(\"false\", i)) { i += 5; return Boolean.FALSE; }"
                "   if (s.startsWith(\"null\", i)) { i += 4; return null; }"
                "   int st = i; while (i < s.length() && \"-0123456789.eE+\".indexOf(s.charAt(i)) >= 0) i++;"
                "   String num = s.substring(st, i);"
                "   return (num.indexOf('.') >= 0 || num.indexOf('e') >= 0 || num.indexOf('E') >= 0) ? Double.valueOf(num) : Long.valueOf(num); }"
                "  String readStr() throws JSONException {"
                "   if (i >= s.length() || s.charAt(i++) != '\"') throw new JSONException(\"str\");"
                "   StringBuilder sb = new StringBuilder();"
                "   while (i < s.length()) { char c = s.charAt(i++); if (c == '\"') return sb.toString();"
                "    if (c == '\\\\' && i < s.length()) { char e = s.charAt(i++);"
                "     if (e == 'u' && i + 4 <= s.length()) { sb.append((char) Integer.parseInt(s.substring(i, i+4), 16)); i += 4; }"
                "     else if (e == 'n') sb.append('\\n'); else if (e == 'r') sb.append('\\r'); else if (e == 't') sb.append('\\t'); else sb.append(e); }"
                "    else sb.append(c); } throw new JSONException(\"unterminated\"); } }"
                " private static Object wrap(Object v) {"
                "  if (v instanceof Map) return new JSONObject((Map<?,?>) v);"
                "  if (v instanceof List) { JSONArray a = new JSONArray(); for (Object x : (List<?>) v) a.put(wrap(x)); return a; }"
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
                "  if (v instanceof JSONObject || v instanceof JSONArray) return v.toString();"
                "  return String.valueOf(v); }"
                " @Override public String toString() {"
                "  StringBuilder sb = new StringBuilder(\"{\"); boolean first = true;"
                "  for (Map.Entry<String,Object> e : map.entrySet()) { if (!first) sb.append(','); first = false;"
                "   sb.append(fmt(e.getKey())).append(':').append(fmt(e.getValue())); }"
                "  return sb.append('}').toString(); } }\n",
                encoding="utf-8",
            )
            harness = tmp / "TestHarness423.java"
            harness.write_text(
                r"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

public final class TestHarness423 {
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAILED: " + msg);
    }

    private static JSONObject signCert(
            KeyPair ownerKp, byte[] viewerSpkiDer, String schema, String[] ops, long nowMs
    ) throws Exception {
        byte[] ownerSpkiDer = ownerKp.getPublic().getEncoded();
        JSONObject cert = new JSONObject()
                .put("schema", schema)
                .put("cert_epoch", 1)
                .put("issued_at_ms", nowMs - 1000L)
                .put("expires_at_ms", nowMs + 3600_000L)
                .put("host_scope", "*")
                .put("owner_spki_sha256", ChaosEnvelopeVerifier.sha256Hex(ownerSpkiDer))
                .put("viewer_device_spki_sha256", ChaosEnvelopeVerifier.sha256Hex(viewerSpkiDer))
                .put("allowed_ops", new JSONArray(Arrays.asList(ops)));
        String canonical = ChaosEnvelopeVerifier.canonicalPeerStreamCertJson(cert);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(ownerKp.getPrivate());
        s.update(canonical.getBytes(StandardCharsets.UTF_8));
        cert.put("signature_b64", Base64.getEncoder().encodeToString(s.sign()));
        return cert;
    }

    public static void main(String[] args) throws Exception {
        // 1. Schema allowlists
        Set<String> v1 = ChaosEnvelopeVerifier.allowedOpsForPeerCertSchema(ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA);
        Set<String> v2 = ChaosEnvelopeVerifier.allowedOpsForPeerCertSchema(ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA_V2);
        ok(v1 != null && v1.contains("stream.input") && !v1.contains("file.list"), "v1 must exclude file.*");
        ok(v2 != null && v2.contains("stream.input") && v2.contains("file.list")
                && v2.contains("file.upload.commit") && v2.contains("file.download.verify"),
                "v2 must include all 8 explicit file.* ops");
        ok(!v2.contains("shell") && !v2.contains("tap"), "v2 must exclude shell/tap");
        ok(ChaosEnvelopeVerifier.allowedOpsForPeerCertSchema("chaos-peer-stream-cert/v99") == null, "unknown schema null");

        // 2. Real ECDSA P-256 runtime proof across v1, partial-v2, file-only-v2, and full-v2
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ownerKp = kpg.generateKeyPair();
        KeyPair viewerKp = kpg.generateKeyPair();
        String ownerSpkiB64 = Base64.getEncoder().encodeToString(ownerKp.getPublic().getEncoded());
        byte[] viewerSpkiDer = viewerKp.getPublic().getEncoded();
        String expectedViewerSha = ChaosEnvelopeVerifier.sha256Hex(viewerSpkiDer);
        long nowMs = System.currentTimeMillis();

        JSONObject v1Cert = signCert(ownerKp, viewerSpkiDer, ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA,
                new String[]{"stream.start", "stream.stop", "stream.input"}, nowMs);
        JSONObject partialV2 = signCert(ownerKp, viewerSpkiDer, ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA_V2,
                new String[]{"stream.start", "file.list"}, nowMs);
        JSONObject fileOnlyV2 = signCert(ownerKp, viewerSpkiDer, ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA_V2,
                ChaosEnvelopeVerifier.FILE_CAPABILITY_ALLOWED_OPS.toArray(new String[0]), nowMs);
        JSONObject fullV2 = signCert(ownerKp, viewerSpkiDer, ChaosEnvelopeVerifier.PEER_STREAM_CERT_SCHEMA_V2,
                ChaosEnvelopeVerifier.PEER_CAPABILITY_ALLOWED_OPS_V2.toArray(new String[0]), nowMs);

        // certGrantsOp / certGrantsAllFileTransferOps checks (R1 findings 1 & 2)
        ok(!ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(v1Cert), "v1 must not grant file transfer");
        ok(ChaosEnvelopeVerifier.certGrantsOp(v1Cert, "stream.start"), "v1 grants stream.start");
        ok(!ChaosEnvelopeVerifier.certGrantsOp(v1Cert, "file.list"), "v1 must not grant file.list");
        ok(ChaosEnvelopeVerifier.certGrantsOp(partialV2, "file.list"), "partial v2 grants file.list");
        ok(!ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(partialV2), "partial v2 must trigger upgrade (missing upload/download)");
        ok(ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(fileOnlyV2), "file-only v2 grants all file.* ops");
        ok(!ChaosEnvelopeVerifier.certGrantsOp(fileOnlyV2, "stream.start"), "file-only v2 does not grant stream.start");
        ok(ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(fullV2), "full v2 grants all file.* ops");

        // Build & verify real ECDSA PoP: v1 MUST fail closed on file.list
        JSONObject v1ListMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                v1Cert, viewerKp.getPrivate(), viewerSpkiDer, "file.list", "workstation", 1L,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nowMs, null);
        boolean v1Denied = false;
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    v1ListMsg.optJSONObject("peer_stream_cert"),
                    v1ListMsg.optJSONObject("stream_pop"),
                    ownerSpkiB64, "file.list", "workstation", Collections.emptySet(), 1, nowMs);
        } catch (SecurityException ex) {
            v1Denied = ex.getMessage() != null && ex.getMessage().contains("STREAM_CERT_SCOPE_FORBIDDEN");
        }
        ok(v1Denied, "v1 stream.input-only cert MUST be rejected with STREAM_CERT_SCOPE_FORBIDDEN on file.list");

        // File-only v2 cert: MUST pass file.download.verify and MUST reject stream.start
        JSONObject fileVerifyMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                fileOnlyV2, viewerKp.getPrivate(), viewerSpkiDer, "file.download.verify", "workstation", 1L,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", nowMs, null);
        String verifiedSha = ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                fileVerifyMsg.optJSONObject("peer_stream_cert"),
                fileVerifyMsg.optJSONObject("stream_pop"),
                ownerSpkiB64, "file.download.verify", "workstation", Collections.emptySet(), 1, nowMs);
        ok(expectedViewerSha.equals(verifiedSha), "file-only v2 cert must verify file.download.verify");

        JSONObject fileStreamMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                fileOnlyV2, viewerKp.getPrivate(), viewerSpkiDer, "stream.start", "workstation", 1L,
                "cccccccccccccccccccccccccccccccc", nowMs, null);
        boolean fileOnlyStreamDenied = false;
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    fileStreamMsg.optJSONObject("peer_stream_cert"),
                    fileStreamMsg.optJSONObject("stream_pop"),
                    ownerSpkiB64, "stream.start", "workstation", Collections.emptySet(), 1, nowMs);
        } catch (SecurityException ex) {
            fileOnlyStreamDenied = ex.getMessage() != null && ex.getMessage().contains("STREAM_CERT_SCOPE_FORBIDDEN");
        }
        ok(fileOnlyStreamDenied, "file-only v2 cert MUST reject stream.start");

        // Full v2 cert passes both file.list and stream.start
        JSONObject fullListMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                fullV2, viewerKp.getPrivate(), viewerSpkiDer, "file.list", "workstation", 1L,
                "dddddddddddddddddddddddddddddddd", nowMs, null);
        ok(expectedViewerSha.equals(ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                fullListMsg.optJSONObject("peer_stream_cert"),
                fullListMsg.optJSONObject("stream_pop"),
                ownerSpkiB64, "file.list", "workstation", Collections.emptySet(), 1, nowMs)),
                "full v2 cert must verify file.list");

        // 3. #290 MobileCommandHints runtime checks
        ok(MobileCommandHints.mobileCommandHint("long_press").contains("long_press_ms"), "long_press hint");
        ok(MobileCommandHints.mobileCommandHint("replace_text").contains("replace_existing"), "replace_text hint");
        ok(MobileCommandHints.mobileCommandHint("select_all").contains("select_all=true"), "select_all hint");
        System.out.println("JAVA_423_RUNTIME_ECDSA_AND_290_HINTS_PASS");
    }
}
""",
                encoding="utf-8",
            )
            c = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-d",
                    str(out_dir),
                    str(stubs_dir / "android" / "util" / "Log.java"),
                    str(stubs_dir / "android" / "security" / "keystore" / "KeyProperties.java"),
                    str(stubs_dir / "android" / "security" / "keystore" / "KeyGenParameterSpec.java"),
                    str(stubs_dir / "org" / "json" / "JSONException.java"),
                    str(stubs_dir / "org" / "json" / "JSONArray.java"),
                    str(stubs_dir / "org" / "json" / "JSONObject.java"),
                    str(ANDROID_JAVA_DIR / "SealedConfig.java"),
                    str(ANDROID_JAVA_DIR / "MobileCommandHints.java"),
                    str(ANDROID_JAVA_DIR / "SwipeValidator.java"),
                    str(ANDROID_JAVA_DIR / "ChaosEnvelopeVerifier.java"),
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c.returncode, 0, c.stderr + c.stdout)
            r = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.TestHarness423"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn("JAVA_423_RUNTIME_ECDSA_AND_290_HINTS_PASS", r.stdout)

        # Verify ChaosRelayService & LiveScreenMirrorActivity file-cert upgrade wiring (R1 findings 1 & 2)
        relay_svc_src = (ANDROID_JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("hasValidPeerCertForOp", relay_svc_src)
        self.assertIn("ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(cert)", relay_svc_src)
        self.assertIn("if (!hasStreamStart && !hasFileOp)", relay_svc_src)
        mirror_src = (ANDROID_JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        self.assertIn("requestFileCertUpgradeSync(", mirror_src)
        self.assertIn("hasValidPeerCertForOp(this, canonicalHost, verb)", mirror_src)


if __name__ == "__main__":
    unittest.main()
