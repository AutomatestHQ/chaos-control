#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PDCA-3 #427 BUG-04 E2E & cross-language security tests (ADR-010).

Verifies A2A ephemeral ECDH-P256 + HKDF-SHA256 stream key exchange across isolated mobile vaults:
  1. Live loopback Blind Relay (`chaos_control_relay.py`) with two isolated mobile vaults
     (`vault_key_A != vault_key_B`): full `stream.start (e2ee_kex)` -> `stream.status (e2ee_kex_response)`
     -> `stream.frame (AES-256-GCM, e2ee_key_mode=ecdh-p256-hkdf-sha256)` E2E flow, proving neither
     long-term vault key decrypts the frame and Blind Relay sees zero plaintext.
  2. Bidirectional cross-language JDK 17 (`StreamE2eeKeyExchange.java`) <-> Python (`security/chaos_crypto.py`)
     parity across both `cryptography` and `stdlib` backends.
  3. Fail-closed security invariants: MITM ephemeral key substitution, rogue CA host cert,
     cross-device substitution (`dev-android-<spki12>`), revoked host SPKI, session_id mismatch,
     single-use offer replay, frame session_id tamper, SessionKey zeroization, and legacy fallback.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "security") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "security"))

import security.chaos_crypto as cc  # noqa: E402

RELAY_PATH = REPO_ROOT / "relay-server" / "chaos_control_relay.py"
ANDROID_SRC_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"


def _load_relay_module():
    spec = importlib.util.spec_from_file_location("chaos_control_relay_bug04", str(RELAY_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _der_to_spki_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def _make_ws_frame(opcode: int, payload: bytes, *, masked: bool = True) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", n))
    if not masked:
        return bytes(header) + payload
    mask_key = b"\x37\xfa\x21\x3d"
    masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask_key + masked_payload


async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    opcode = hdr[0] & 0x0F
    is_masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=5.0))[0]
    elif length == 127:
        length = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=5.0))[0]
    mask = await asyncio.wait_for(reader.readexactly(4), timeout=5.0) if is_masked else b""
    data = await asyncio.wait_for(reader.readexactly(length), timeout=5.0) if length else b""
    if is_masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


async def _ws_read_json(reader: asyncio.StreamReader) -> dict[str, Any]:
    while True:
        opcode, data = await _ws_read_frame(reader)
        if opcode == 0x1:
            return json.loads(data.decode("utf-8"))
        if opcode == 0x9:
            continue
        if opcode == 0x8:
            raise ConnectionError("WebSocket closed")


async def _ws_send_json(writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    writer.write(_make_ws_frame(0x1, raw))
    await writer.drain()


async def _ws_connect_mobile(
    relay_mod: Any,
    port: int,
    *,
    secret: str,
    nickname: str,
    device_id: str,
    spki_sha256: str,
    priv_pem: str,
    spki_der: bytes,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req = (
        f"GET /ws?slot=mobile&nickname={nickname} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()
    resp = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    assert b" 101 " in resp.splitlines()[0], f"WS upgrade failed: {resp!r}"
    chal = await _ws_read_json(reader)
    nonce = str(chal["nonce"])
    proof = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    pop_msg = relay_mod._ws_peer_pop_transcript(nonce, "mobile", device_id, spki_sha256)
    pop_sig_b64 = base64.b64encode(cc.ecdsa_p256_sign(priv_pem, pop_msg)).decode("ascii")
    await _ws_send_json(
        writer,
        {
            "type": "auth",
            "hmac": proof,
            "slot": "mobile",
            "platform": "android",
            "nickname": nickname,
            "protocol": 1,
            "sealed": False,
            "device_id": device_id,
            "spki_sha256": spki_sha256,
            "peer_spki_b64": base64.b64encode(spki_der).decode("ascii"),
            "peer_pop_sig_b64": pop_sig_b64,
        },
    )
    ack = await _ws_read_json(reader)
    assert ack.get("type") == "authed", f"auth failed: {ack}"
    await _ws_send_json(
        writer,
        {
            "type": "device_hello",
            "slot": "mobile",
            "platform": "android",
            "nickname": nickname,
            "device_id": device_id,
            "spki_sha256": spki_sha256,
        },
    )
    return reader, writer


def _org_json_stubs(dst_root: Path) -> list[Path]:
    """Minimal org.json stubs matching scripts/ci/check_android_stubs_compile.py."""
    org_json = dst_root / "org" / "json"
    org_json.mkdir(parents=True, exist_ok=True)
    je = org_json / "JSONException.java"
    ja = org_json / "JSONArray.java"
    jo = org_json / "JSONObject.java"
    je.write_text(
        "package org.json;\npublic class JSONException extends Exception { public JSONException(String m) { super(m); } }\n",
        encoding="utf-8",
    )
    ja.write_text(
        "package org.json;\n"
        "import java.util.*;\n"
        "public class JSONArray {\n"
        "    private final List<Object> items = new ArrayList<>();\n"
        "    public JSONArray() {}\n"
        "    public JSONArray(List<?> list) { if (list != null) items.addAll(list); }\n"
        "    public int length() { return items.size(); }\n"
        "    public JSONArray put(Object v) { items.add(v); return this; }\n"
        "    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }\n"
        "    public String optString(int i, String d) { Object v = opt(i); return v == null ? d : String.valueOf(v); }\n"
        "    public JSONObject optJSONObject(int i) { Object v = opt(i); return v instanceof JSONObject ? (JSONObject) v : null; }\n"
        "    @Override public String toString() {\n"
        "        StringBuilder sb = new StringBuilder(\"[\");\n"
        "        for (int i = 0; i < items.size(); i++) {\n"
        "            if (i > 0) sb.append(',');\n"
        "            sb.append(JSONObject.valueToString(items.get(i)));\n"
        "        }\n"
        "        return sb.append(']').toString();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    jo.write_text(
        "package org.json;\n"
        "import java.util.*;\n"
        "public class JSONObject {\n"
        "    public static final Object NULL = new Object() { @Override public String toString() { return \"null\"; } };\n"
        "    private final LinkedHashMap<String, Object> map = new LinkedHashMap<>();\n"
        "    public JSONObject() {}\n"
        "    public JSONObject(String json) throws JSONException {\n"
        "        if (json == null || json.trim().isEmpty()) return;\n"
        "        Object parsed = new SimpleParser(json).parseValue();\n"
        "        if (!(parsed instanceof Map)) throw new JSONException(\"Not a JSON object\");\n"
        "        for (Map.Entry<?, ?> e : ((Map<?, ?>) parsed).entrySet()) {\n"
        "            map.put(String.valueOf(e.getKey()), wrap(e.getValue()));\n"
        "        }\n"
        "    }\n"
        "    private static Object wrap(Object v) {\n"
        "        if (v == null) return NULL;\n"
        "        if (v instanceof Map) {\n"
        "            JSONObject jo = new JSONObject();\n"
        "            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) jo.map.put(String.valueOf(e.getKey()), wrap(e.getValue()));\n"
        "            return jo;\n"
        "        }\n"
        "        if (v instanceof List) {\n"
        "            JSONArray ja = new JSONArray();\n"
        "            for (Object item : (List<?>) v) ja.put(wrap(item));\n"
        "            return ja;\n"
        "        }\n"
        "        return v;\n"
        "    }\n"
        "    public JSONObject put(String k, Object v) { map.put(k, v == null ? NULL : v); return this; }\n"
        "    public JSONObject put(String k, int v) { map.put(k, Integer.valueOf(v)); return this; }\n"
        "    public JSONObject put(String k, long v) { map.put(k, Long.valueOf(v)); return this; }\n"
        "    public JSONObject put(String k, boolean v) { map.put(k, Boolean.valueOf(v)); return this; }\n"
        "    public Object opt(String k) { Object v = map.get(k); return v == NULL ? null : v; }\n"
        "    public boolean has(String k) { return map.containsKey(k); }\n"
        "    public boolean isNull(String k) { return !map.containsKey(k) || map.get(k) == NULL || map.get(k) == null; }\n"
        "    public String optString(String k, String d) { Object v = opt(k); return v == null ? d : String.valueOf(v); }\n"
        "    public String optString(String k) { return optString(k, \"\"); }\n"
        "    public String getString(String k) throws JSONException { Object v = opt(k); if (v == null) throw new JSONException(k); return String.valueOf(v); }\n"
        "    public long optLong(String k, long d) { Object v = opt(k); return v instanceof Number ? ((Number) v).longValue() : d; }\n"
        "    public long getLong(String k) throws JSONException { Object v = opt(k); if (!(v instanceof Number)) throw new JSONException(k); return ((Number) v).longValue(); }\n"
        "    public int optInt(String k, int d) { Object v = opt(k); return v instanceof Number ? ((Number) v).intValue() : d; }\n"
        "    public int getInt(String k) throws JSONException { Object v = opt(k); if (!(v instanceof Number)) throw new JSONException(k); return ((Number) v).intValue(); }\n"
        "    public boolean optBoolean(String k, boolean d) { Object v = opt(k); return v instanceof Boolean ? (Boolean) v : d; }\n"
        "    public JSONObject optJSONObject(String k) { Object v = opt(k); return v instanceof JSONObject ? (JSONObject) v : null; }\n"
        "    public JSONObject getJSONObject(String k) throws JSONException { JSONObject o = optJSONObject(k); if (o == null) throw new JSONException(k); return o; }\n"
        "    public JSONArray optJSONArray(String k) { Object v = opt(k); return v instanceof JSONArray ? (JSONArray) v : null; }\n"
        "    public JSONArray getJSONArray(String k) throws JSONException { JSONArray a = optJSONArray(k); if (a == null) throw new JSONException(k); return a; }\n"
        "    public Iterator<String> keys() { return map.keySet().iterator(); }\n"
        "    static String valueToString(Object v) {\n"
        "        if (v == null || v == NULL) return \"null\";\n"
        "        if (v instanceof Boolean || v instanceof Number || v instanceof JSONObject || v instanceof JSONArray) return v.toString();\n"
        "        String s = String.valueOf(v);\n"
        "        StringBuilder sb = new StringBuilder(\"\\\"\");\n"
        "        for (int i = 0; i < s.length(); i++) {\n"
        "            char c = s.charAt(i);\n"
        "            if (c == '\"') sb.append(\"\\\\\\\"\");\n"
        "            else if (c == '\\\\') sb.append(\"\\\\\\\\\");\n"
        "            else if (c == '\\n') sb.append(\"\\\\n\");\n"
        "            else if (c == '\\r') sb.append(\"\\\\r\");\n"
        "            else if (c == '\\t') sb.append(\"\\\\t\");\n"
        "            else sb.append(c);\n"
        "        }\n"
        "        return sb.append('\"').toString();\n"
        "    }\n"
        "    @Override public String toString() {\n"
        "        StringBuilder sb = new StringBuilder(\"{\");\n"
        "        boolean first = true;\n"
        "        for (Map.Entry<String, Object> e : map.entrySet()) {\n"
        "            if (!first) sb.append(',');\n"
        "            first = false;\n"
        "            sb.append(valueToString(e.getKey())).append(':').append(valueToString(e.getValue()));\n"
        "        }\n"
        "        return sb.append('}').toString();\n"
        "    }\n"
        "    private static final class SimpleParser {\n"
        "        final String s; int i = 0;\n"
        "        SimpleParser(String s) { this.s = s; }\n"
        "        void ws() { while (i < s.length() && \" \\t\\r\\n\".indexOf(s.charAt(i)) >= 0) i++; }\n"
        "        Object parseValue() throws JSONException {\n"
        "            ws(); if (i >= s.length()) throw new JSONException(\"EOF\");\n"
        "            char c = s.charAt(i);\n"
        "            if (c == '{') return parseObj();\n"
        "            if (c == '[') return parseArr();\n"
        "            if (c == '\"') return parseStr();\n"
        "            if (s.startsWith(\"true\", i)) { i += 4; return Boolean.TRUE; }\n"
        "            if (s.startsWith(\"false\", i)) { i += 5; return Boolean.FALSE; }\n"
        "            if (s.startsWith(\"null\", i)) { i += 4; return null; }\n"
        "            int st = i;\n"
        "            if (c == '-') i++;\n"
        "            while (i < s.length() && (Character.isDigit(s.charAt(i)) || s.charAt(i) == '.')) i++;\n"
        "            String num = s.substring(st, i);\n"
        "            if (num.contains(\".\")) return Double.valueOf(num);\n"
        "            long lv = Long.parseLong(num);\n"
        "            return (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) ? Integer.valueOf((int) lv) : Long.valueOf(lv);\n"
        "        }\n"
        "        Map<String, Object> parseObj() throws JSONException {\n"
        "            i++; ws(); Map<String, Object> m = new LinkedHashMap<>();\n"
        "            if (i < s.length() && s.charAt(i) == '}') { i++; return m; }\n"
        "            while (true) {\n"
        "                ws(); String k = parseStr(); ws(); if (s.charAt(i++) != ':') throw new JSONException(\":\");\n"
        "                m.put(k, parseValue()); ws();\n"
        "                char sep = s.charAt(i++); if (sep == '}') break; if (sep != ',') throw new JSONException(\",\");\n"
        "            }\n"
        "            return m;\n"
        "        }\n"
        "        List<Object> parseArr() throws JSONException {\n"
        "            i++; ws(); List<Object> l = new ArrayList<>();\n"
        "            if (i < s.length() && s.charAt(i) == ']') { i++; return l; }\n"
        "            while (true) {\n"
        "                l.add(parseValue()); ws();\n"
        "                char sep = s.charAt(i++); if (sep == ']') break; if (sep != ',') throw new JSONException(\",\");\n"
        "            }\n"
        "            return l;\n"
        "        }\n"
        "        String parseStr() throws JSONException {\n"
        "            if (s.charAt(i++) != '\"') throw new JSONException(\"\\\"\");\n"
        "            StringBuilder sb = new StringBuilder();\n"
        "            while (i < s.length()) {\n"
        "                char c = s.charAt(i++);\n"
        "                if (c == '\"') return sb.toString();\n"
        "                if (c == '\\\\') {\n"
        "                    char e = s.charAt(i++);\n"
        "                    if (e == 'n') sb.append('\\n'); else if (e == 'r') sb.append('\\r'); else if (e == 't') sb.append('\\t'); else sb.append(e);\n"
        "                } else sb.append(c);\n"
        "            }\n"
        "            throw new JSONException(\"unterminated string\");\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    return [je, ja, jo]


class TestPdca3427Bug04A2aEcdhStreamE2e(unittest.TestCase):
    def test_01_live_loopback_relay_isolated_mobile_vaults_a2a_ecdh_e2e(self) -> None:
        relay = _load_relay_module()

        async def _scenario() -> None:
            owner_priv, owner_spki_der = cc.generate_p256_keypair()
            owner_spki_pem = _der_to_spki_pem(owner_spki_der)

            viewer_priv, viewer_spki_der = cc.generate_p256_keypair()
            viewer_spki_pem = _der_to_spki_pem(viewer_spki_der)
            viewer_sha = hashlib.sha256(viewer_spki_der).hexdigest()
            viewer_dev_id = f"dev-android-{viewer_sha[:12]}"

            host_priv, host_spki_der = cc.generate_p256_keypair()
            host_spki_pem = _der_to_spki_pem(host_spki_der)
            host_sha = hashlib.sha256(host_spki_der).hexdigest()
            host_dev_id = f"dev-android-{host_sha[:12]}"

            # Completely isolated per-device long-term vault master keys (root cause of #427 BUG-04).
            vault_key_a = secrets.token_bytes(32)
            vault_key_b = secrets.token_bytes(32)
            self.assertNotEqual(vault_key_a, vault_key_b)

            now_ms = int(time.time() * 1000)
            viewer_cert = cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv,
                owner_spki_pem=owner_spki_pem,
                viewer_device_spki_pem=viewer_spki_pem,
                host_scope="*",
                now_ms=now_ms,
            )
            host_cert = cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv,
                owner_spki_pem=owner_spki_pem,
                viewer_device_spki_pem=host_spki_pem,
                host_scope="*",
                now_ms=now_ms,
            )

            secret = secrets.token_hex(32)
            with tempfile.TemporaryDirectory(prefix="cc_bug04_relay_") as td:
                state = relay.RelayState(secret, devices_state_path=Path(td) / "devices.json")
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                w_viewer = w_host = None
                try:
                    r_viewer, w_viewer = await _ws_connect_mobile(
                        relay,
                        port,
                        secret=secret,
                        nickname="phone",
                        device_id=viewer_dev_id,
                        spki_sha256=viewer_sha,
                        priv_pem=viewer_priv,
                        spki_der=viewer_spki_der,
                    )
                    r_host, w_host = await _ws_connect_mobile(
                        relay,
                        port,
                        secret=secret,
                        nickname="phone-b",
                        device_id=host_dev_id,
                        spki_sha256=host_sha,
                        priv_pem=host_priv,
                        spki_der=host_spki_der,
                    )
                    self.assertIn(host_dev_id, state.fleet_writers)
                    self.assertIn(viewer_dev_id, state.fleet_writers)

                    # 1. Viewer (Vault A) initiates stream.start with e2ee_kex offer -> Blind Relay -> Host (Vault B).
                    offer_wire, pending_state = cc.create_a2a_stream_kex_offer(
                        viewer_identity_priv_pem=viewer_priv,
                        viewer_identity_spki_pem_or_der=viewer_spki_der,
                        canonical_target_host=host_dev_id,
                    )
                    stream_pop = cc.sign_stream_pop(
                        viewer_priv_pem=viewer_priv,
                        viewer_device_spki_pem=viewer_spki_pem,
                        cmd="stream.start",
                        target_host=host_dev_id,
                        generation_epoch=1,
                        ts_ms=now_ms,
                    )
                    await _ws_send_json(
                        w_viewer,
                        {
                            "type": "stream.start",
                            "src_device_id": viewer_dev_id,
                            "viewer_device_id": viewer_dev_id,
                            "dst_device_id": host_dev_id,
                            "host_device_id": host_dev_id,
                            "requested_fps": 30,
                            "viewer_visible": True,
                            "request_control": True,
                            "display_id": "display-0",
                            "peer_stream_cert": viewer_cert,
                            "stream_pop": stream_pop,
                            "e2ee_kex": offer_wire,
                        },
                    )

                    # Viewer receives relay ack stream.status; Host receives forwarded stream.start with e2ee_kex.
                    relay_ack = await _ws_read_json(r_viewer)
                    self.assertEqual(relay_ack.get("type"), "stream.status")
                    self.assertTrue(relay_ack.get("ok"))

                    fwd_start = await _ws_read_json(r_host)
                    self.assertEqual(fwd_start.get("type"), "stream.start")
                    self.assertEqual(fwd_start.get("e2ee_kex"), offer_wire)

                    # 2. Host verifies viewer peer_stream_cert + stream_pop, accepts e2ee_kex, emits stream.status + encrypted stream.frame.
                    cc.verify_peer_stream_auth(
                        cert=fwd_start["peer_stream_cert"],
                        pop=fwd_start["stream_pop"],
                        owner_spki_pem=owner_spki_pem,
                        expected_cmd="stream.start",
                        expected_host=host_dev_id,
                        now_ms=now_ms,
                    )
                    verified_viewer_der = base64.b64decode(fwd_start["stream_pop"]["viewer_device_spki_b64"])
                    host_session_key, kex_resp_wire = cc.accept_a2a_stream_kex_offer(
                        fwd_start["e2ee_kex"],
                        host_identity_priv_pem=host_priv,
                        host_identity_spki_pem_or_der=host_spki_der,
                        host_peer_cert=host_cert,
                        verified_viewer_identity_spki_der=verified_viewer_der,
                        canonical_host_id=host_dev_id,
                    )
                    await _ws_send_json(
                        w_host,
                        {
                            "type": "stream.status",
                            "src_device_id": host_dev_id,
                            "dst_device_id": viewer_dev_id,
                            "host_device_id": host_dev_id,
                            "payload": {
                                "ok": True,
                                "cmd": "stream.start",
                                "state": "STREAMING_ZERO_BFRAME",
                                "target_fps": 30,
                                "e2ee_key_mode": cc.A2A_STREAM_KEX_SUITE,
                                "e2ee_kex_response": kex_resp_wire,
                            },
                        },
                    )
                    raw_jpeg = b"\xff\xd8\xff\xe0MOCK_A2A_ISOLATED_VAULT_FRAME_JPEG\xff\xd9"
                    enc_payload = cc.encrypt_stream_frame(
                        host_session_key,
                        raw_jpeg,
                        canonical_host_id=host_dev_id,
                        display_label="display-0",
                        ts_ms=now_ms + 50,
                        session_id=offer_wire["session_id"],
                    )
                    await _ws_send_json(
                        w_host,
                        {
                            "type": "stream.frame",
                            "src_device_id": host_dev_id,
                            "dst_device_id": viewer_dev_id,
                            "host_device_id": host_dev_id,
                            "payload": enc_payload,
                        },
                    )

                    # 3. Viewer receives forwarded stream.status (e2ee_kex_response) and encrypted stream.frame.
                    fwd_status = await _ws_read_json(r_viewer)
                    self.assertEqual(fwd_status.get("type"), "stream.status")
                    kex_resp = fwd_status["payload"]["e2ee_kex_response"]
                    viewer_session_key = cc.complete_a2a_stream_kex_offer(
                        pending_state,
                        kex_resp,
                        owner_spki_pem=owner_spki_pem,
                        now_ms=now_ms,
                    )
                    self.assertEqual(viewer_session_key, host_session_key)

                    fwd_frame = await _ws_read_json(r_viewer)
                    self.assertEqual(fwd_frame.get("type"), "stream.frame")
                    frame_pl = fwd_frame["payload"]
                    self.assertNotIn("jpeg_base64", frame_pl)
                    self.assertNotIn("frame_b64", frame_pl)
                    self.assertEqual(frame_pl["e2ee_key_mode"], cc.A2A_STREAM_KEX_SUITE)
                    self.assertEqual(frame_pl["e2ee_session_id"], offer_wire["session_id"])

                    # Decrypt succeeds with ephemeral session key across isolated vaults.
                    decrypted = cc.decrypt_stream_frame(
                        frame_pl,
                        canonical_host_id=host_dev_id,
                        session_key=viewer_session_key,
                        expected_session_id=offer_wire["session_id"],
                        master_key=vault_key_a,
                    )
                    self.assertEqual(decrypted, raw_jpeg)

                    # Neither isolated long-term vault key can decrypt the ephemeral session frame!
                    for wrong_key in (vault_key_a, vault_key_b):
                        with self.assertRaises(cc.ChaosSecurityError) as ctx:
                            cc.decrypt_stream_frame(
                                frame_pl,
                                canonical_host_id=host_dev_id,
                                session_key=wrong_key,
                                expected_session_id=offer_wire["session_id"],
                            )
                        self.assertEqual(ctx.exception.code, "GCM_AUTH_FAILED")
                finally:
                    for w in (w_viewer, w_host):
                        if w is not None:
                            w.close()
                    server.close()
                    await server.wait_closed()

        asyncio.run(_scenario())

    def test_02_cross_language_jdk17_python_ecdh_hkdf_and_aead_parity(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 not installed")

        owner_priv, owner_spki_der = cc.generate_p256_keypair(backend="stdlib")
        owner_spki_pem = _der_to_spki_pem(owner_spki_der)
        owner_spki_b64 = base64.b64encode(owner_spki_der).decode("ascii")

        py_priv, py_spki_der = cc.generate_p256_keypair(backend="stdlib")
        py_spki_pem = _der_to_spki_pem(py_spki_der)
        py_sha = hashlib.sha256(py_spki_der).hexdigest()
        py_dev_id = f"dev-android-{py_sha[:12]}"
        now_ms = int(time.time() * 1000)

        py_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=py_spki_pem,
            host_scope="*",
            now_ms=now_ms,
        )

        driver_java = r"""
package org.automatest.chaoscontrol;

import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public final class Bug04CrossLangDriver {
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        Path ioDir = Paths.get(args[1]);
        if ("java_gen_id".equals(mode)) {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            Files.write(ioDir.resolve("java_priv.pkcs8"), kp.getPrivate().getEncoded());
            Files.write(ioDir.resolve("java_pub.spki"), kp.getPublic().getEncoded());
            String spkiB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
            String sha = ChaosEnvelopeVerifier.sha256Hex(kp.getPublic().getEncoded());
            JSONObject out = new JSONObject()
                    .put("spki_b64", spkiB64)
                    .put("spki_sha256", sha)
                    .put("device_id", StreamE2eeKeyExchange.deriveCanonicalAndroidDeviceId(sha));
            Files.writeString(ioDir.resolve("java_id.json"), out.toString(), StandardCharsets.UTF_8);
            return;
        }
        KeyFactory kf = KeyFactory.getInstance("EC");
        PrivateKey javaPriv = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(ioDir.resolve("java_priv.pkcs8"))));
        PublicKey javaPub = kf.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(ioDir.resolve("java_pub.spki"))));
        KeyPair javaKp = new KeyPair(javaPub, javaPriv);
        JSONObject meta = new JSONObject(Files.readString(ioDir.resolve("meta.json"), StandardCharsets.UTF_8));

        if ("java_host_accept".equals(mode)) {
            JSONObject offer = new JSONObject(Files.readString(ioDir.resolve("py_offer.json"), StandardCharsets.UTF_8));
            JSONObject hostCert = new JSONObject(Files.readString(ioDir.resolve("java_cert.json"), StandardCharsets.UTF_8));
            byte[] viewerSpkiDer = Base64.getDecoder().decode(meta.optString("py_spki_b64", ""));
            StreamE2eeKeyExchange.HostExchangeResult res = StreamE2eeKeyExchange.acceptOffer(
                    offer, javaKp, hostCert, viewerSpkiDer, meta.optString("java_dev_id"), new SecureRandom());
            byte[] keyCopy = res.sessionKey.copyKeyBytesOrNull();
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            long ts = meta.optLong("now_ms", 1700000000000L);
            byte[] aad = StreamE2eeKeyExchange.buildFrameAad(meta.optString("java_dev_id"), "display-0", ts, res.sessionKey.sessionId());
            byte[] rawFrame = "JAVA_HOST_TO_PY_VIEWER_FRAME".getBytes(StandardCharsets.UTF_8);
            byte[] ct = StreamE2eeKeyExchange.encryptFrame(keyCopy, iv, rawFrame, aad);
            JSONObject out = new JSONObject()
                    .put("response", res.responseJson)
                    .put("session_key_b64", Base64.getEncoder().encodeToString(keyCopy))
                    .put("frame", new JSONObject()
                            .put("e2ee_alg", "AES-256-GCM")
                            .put("e2ee_key_mode", StreamE2eeKeyExchange.KEX_SUITE)
                            .put("e2ee_session_id", res.sessionKey.sessionId())
                            .put("e2ee_nonce_b64", Base64.getEncoder().encodeToString(iv))
                            .put("e2ee_ciphertext_b64", Base64.getEncoder().encodeToString(ct))
                            .put("display_id", "display-0")
                            .put("ts_ms", ts));
            res.sessionKey.destroy();
            if (res.sessionKey.copyKeyBytesOrNull() != null || !res.sessionKey.isDestroyed()) {
                throw new AssertionError("SessionKey.destroy() did not invalidate key");
            }
            Files.writeString(ioDir.resolve("java_host_out.json"), out.toString(), StandardCharsets.UTF_8);
            return;
        }

        if ("java_viewer_interactive".equals(mode)) {
            StreamE2eeKeyExchange.PendingOffer offer = StreamE2eeKeyExchange.createOffer(
                    javaKp, meta.optString("py_dev_id"), new SecureRandom());
            System.out.println(offer.offerJson().toString());
            System.out.flush();
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(System.in, StandardCharsets.UTF_8));
            String line = br.readLine();
            if (line == null || line.trim().isEmpty()) {
                throw new AssertionError("Missing Python host response line on stdin");
            }
            JSONObject pyIn = new JSONObject(line);
            JSONObject pyResp = pyIn.getJSONObject("response");
            JSONObject pyFrame = pyIn.getJSONObject("frame");
            String ownerSpkiB64 = meta.optString("owner_spki_b64");
            long nowMs = meta.optLong("now_ms", System.currentTimeMillis());
            StreamE2eeKeyExchange.SessionKey sk = StreamE2eeKeyExchange.completeOffer(
                    offer, pyResp, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
            byte[] keyCopy = sk.copyKeyBytesOrNull();
            byte[] iv = Base64.getDecoder().decode(pyFrame.getString("e2ee_nonce_b64"));
            byte[] ct = Base64.getDecoder().decode(pyFrame.getString("e2ee_ciphertext_b64"));
            byte[] aad = StreamE2eeKeyExchange.buildFrameAad(
                    meta.optString("py_dev_id"),
                    pyFrame.optString("display_id", "display-0"),
                    pyFrame.optLong("ts_ms", 0L),
                    pyFrame.optString("e2ee_session_id", ""));
            byte[] plain = StreamE2eeKeyExchange.decryptFrame(keyCopy, iv, ct, aad);
            String plainStr = new String(plain, StandardCharsets.UTF_8);
            if (!"PY_HOST_TO_JAVA_VIEWER_FRAME".equals(plainStr)) {
                throw new AssertionError("Decrypted frame mismatch: " + plainStr);
            }
            String expectedKeyB64 = pyIn.getString("session_key_b64");
            if (!expectedKeyB64.equals(Base64.getEncoder().encodeToString(keyCopy))) {
                throw new AssertionError("Java Viewer and Python Host derived keys diverged");
            }
            sk.destroy();
            System.out.println("JAVA_VIEWER_INTERACTIVE_OK");
            return;
        }

        if ("java_viewer_roundtrip".equals(mode)) {
            StreamE2eeKeyExchange.PendingOffer offer = StreamE2eeKeyExchange.createOffer(
                    javaKp, meta.optString("py_dev_id"), new SecureRandom());
            Files.writeString(ioDir.resolve("java_offer.json"), offer.offerJson().toString(), StandardCharsets.UTF_8);
            JSONObject javaCert = new JSONObject(Files.readString(ioDir.resolve("java_cert.json"), StandardCharsets.UTF_8));
            String ownerSpkiB64 = meta.optString("owner_spki_b64");
            long nowMs = meta.optLong("now_ms", System.currentTimeMillis());

            // Negative check: secp384r1 key rejected by validateP256PublicKey
            KeyPairGenerator kpg384 = KeyPairGenerator.getInstance("EC");
            kpg384.initialize(new ECGenParameterSpec("secp384r1"));
            KeyPair kp384 = kpg384.generateKeyPair();
            try {
                StreamE2eeKeyExchange.validateP256PublicKey(kp384.getPublic().getEncoded(), "secp384r1_test");
                throw new AssertionError("Expected KEX_KEY_INVALID for secp384r1 key");
            } catch (SecurityException se) {
                if (!se.getMessage().startsWith("KEX_KEY_INVALID")) {
                    throw new AssertionError("Unexpected curve error: " + se.getMessage());
                }
            }

            // Negative check: pipe delimiter in displayLabel rejected by buildFrameAad
            try {
                StreamE2eeKeyExchange.buildFrameAad("dev-android-112233445566", "display-0|evil", 1000L, "");
                throw new AssertionError("Expected KEX_AAD_INVALID for '|' in displayLabel");
            } catch (SecurityException se) {
                if (!se.getMessage().startsWith("KEX_AAD_INVALID")) {
                    throw new AssertionError("Unexpected AAD error: " + se.getMessage());
                }
            }

            KeyPairGenerator kpg2 = KeyPairGenerator.getInstance("EC");
            kpg2.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair rogueKp = kpg2.generateKeyPair();

            // Negative check: tampered offer ephemeral key rejected with KEX_OFFER_SIG_INVALID
            JSONObject badOffer = offer.offerJson();
            badOffer.put("viewer_eph_spki_b64", Base64.getEncoder().encodeToString(rogueKp.getPublic().getEncoded()));
            try {
                StreamE2eeKeyExchange.acceptOffer(badOffer, javaKp, javaCert, javaPub.getEncoded(), meta.optString("py_dev_id"), new SecureRandom());
                throw new AssertionError("Expected KEX_OFFER_SIG_INVALID on tampered ephemeral key");
            } catch (SecurityException se) {
                if (!se.getMessage().startsWith("KEX_OFFER_SIG_INVALID")) {
                    throw new AssertionError("Unexpected error: " + se.getMessage());
                }
            }

            // Positive Java Viewer -> Java Host -> Java Viewer + single-use replay rejection
            StreamE2eeKeyExchange.PendingOffer offer2 = StreamE2eeKeyExchange.createOffer(
                    javaKp, meta.optString("java_dev_id"), new SecureRandom());
            StreamE2eeKeyExchange.HostExchangeResult hostRes = StreamE2eeKeyExchange.acceptOffer(
                    offer2.offerJson(), javaKp, javaCert, javaPub.getEncoded(), meta.optString("java_dev_id"), new SecureRandom());

            // Negative check: tampered host_eph_spki_b64 fails KEX_RESPONSE_SIG_INVALID on fresh offer
            StreamE2eeKeyExchange.PendingOffer offerTamper = StreamE2eeKeyExchange.createOffer(
                    javaKp, meta.optString("java_dev_id"), new SecureRandom());
            StreamE2eeKeyExchange.HostExchangeResult hostResTamper = StreamE2eeKeyExchange.acceptOffer(
                    offerTamper.offerJson(), javaKp, javaCert, javaPub.getEncoded(), meta.optString("java_dev_id"), new SecureRandom());
            JSONObject badResp = new JSONObject(hostResTamper.responseJson.toString());
            badResp.put("host_eph_spki_b64", Base64.getEncoder().encodeToString(rogueKp.getPublic().getEncoded()));
            try {
                StreamE2eeKeyExchange.completeOffer(offerTamper, badResp, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
                throw new AssertionError("Expected KEX_RESPONSE_SIG_INVALID");
            } catch (SecurityException se) {
                if (!se.getMessage().startsWith("KEX_RESPONSE_SIG_INVALID")) {
                    throw new AssertionError("Unexpected error: " + se.getMessage());
                }
            }

            // Complete offer2 -> key must equal hostRes.sessionKey
            StreamE2eeKeyExchange.SessionKey viewerKey = StreamE2eeKeyExchange.completeOffer(
                    offer2, hostRes.responseJson, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
            if (!Arrays.equals(viewerKey.copyKeyBytesOrNull(), hostRes.sessionKey.copyKeyBytesOrNull())) {
                throw new AssertionError("Java Viewer/Host derived keys diverged");
            }
            // Replay of consumed offer2 must fail closed!
            try {
                StreamE2eeKeyExchange.completeOffer(offer2, hostRes.responseJson, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
                throw new AssertionError("Expected replay rejection on consumed PendingOffer");
            } catch (SecurityException se) {
                if (!se.getMessage().startsWith("KEX_VERIFY_FAILED")) {
                    throw new AssertionError("Unexpected replay error: " + se.getMessage());
                }
            }
            viewerKey.destroy();
            hostRes.sessionKey.destroy();
            System.out.println("JAVA_ROUNDTRIP_AND_NEGATIVES_OK");
        }
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_bug04_jdk_") as td:
            td_path = Path(td)
            stubs = _org_json_stubs(td_path)
            pkg_dir = td_path / "org" / "automatest" / "chaoscontrol"
            pkg_dir.mkdir(parents=True, exist_ok=True)
            driver_path = pkg_dir / "Bug04CrossLangDriver.java"
            driver_path.write_text(driver_java, encoding="utf-8")

            sources = [
                *stubs,
                ANDROID_SRC_DIR / "SealedConfig.java",
                ANDROID_SRC_DIR / "SwipeValidator.java",
                ANDROID_SRC_DIR / "MobileCommandHints.java",
                ANDROID_SRC_DIR / "ChaosEnvelopeVerifier.java",
                ANDROID_SRC_DIR / "StreamE2eeKeyExchange.java",
                driver_path,
            ]
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            cp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), *(str(s) for s in sources)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stderr + cp.stdout)

            # 1. Generate Java host identity keypair
            r1 = subprocess.run(
                [java, "-cp", str(classes_dir), "org.automatest.chaoscontrol.Bug04CrossLangDriver", "java_gen_id", td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stderr + r1.stdout)
            java_id = json.loads((td_path / "java_id.json").read_text(encoding="utf-8"))
            java_spki_der = base64.b64decode(java_id["spki_b64"])
            java_dev_id = java_id["device_id"]

            java_cert = cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv,
                owner_spki_pem=owner_spki_pem,
                viewer_device_spki_pem=_der_to_spki_pem(java_spki_der),
                host_scope="*",
                now_ms=now_ms,
            )
            (td_path / "java_cert.json").write_text(json.dumps(java_cert), encoding="utf-8")
            (td_path / "meta.json").write_text(
                json.dumps(
                    {
                        "owner_spki_b64": owner_spki_b64,
                        "py_spki_b64": base64.b64encode(py_spki_der).decode("ascii"),
                        "py_dev_id": py_dev_id,
                        "java_dev_id": java_dev_id,
                        "now_ms": now_ms,
                    }
                ),
                encoding="utf-8",
            )

            # 2. Direction A: Python Viewer (stdlib backend) -> Java Host -> Python Viewer (stdlib backend)
            py_offer, py_pending = cc.create_a2a_stream_kex_offer(
                viewer_identity_priv_pem=py_priv,
                viewer_identity_spki_pem_or_der=py_spki_der,
                canonical_target_host=java_dev_id,
                backend="stdlib",
            )
            (td_path / "py_offer.json").write_text(json.dumps(py_offer), encoding="utf-8")
            r2 = subprocess.run(
                [java, "-cp", str(classes_dir), "org.automatest.chaoscontrol.Bug04CrossLangDriver", "java_host_accept", td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r2.returncode, 0, msg=r2.stderr + r2.stdout)
            java_host_out = json.loads((td_path / "java_host_out.json").read_text(encoding="utf-8"))

            py_derived_key = cc.complete_a2a_stream_kex_offer(
                py_pending,
                java_host_out["response"],
                owner_spki_pem=owner_spki_pem,
                now_ms=now_ms,
                backend="stdlib",
            )
            java_derived_key = base64.b64decode(java_host_out["session_key_b64"])
            self.assertEqual(py_derived_key, java_derived_key)

            decrypted_java_frame = cc.decrypt_stream_frame(
                java_host_out["frame"],
                canonical_host_id=java_dev_id,
                session_key=py_derived_key,
                expected_session_id=py_offer["session_id"],
                backend="stdlib",
            )
            self.assertEqual(decrypted_java_frame, b"JAVA_HOST_TO_PY_VIEWER_FRAME")

            # 3. Direction B (FULL round-trip): Java Viewer creates offer -> Python Host accepts & encrypts frame
            #    -> Java Viewer completes KEX & decrypts Python's AES-256-GCM frame!
            proc = subprocess.Popen(
                [java, "-cp", str(classes_dir), "org.automatest.chaoscontrol.Bug04CrossLangDriver", "java_viewer_interactive", td],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert proc.stdout is not None and proc.stdin is not None
            offer_line = proc.stdout.readline().strip()
            java_live_offer = json.loads(offer_line)
            py_host_key, py_host_resp = cc.accept_a2a_stream_kex_offer(
                java_live_offer,
                host_identity_priv_pem=py_priv,
                host_identity_spki_pem_or_der=py_spki_der,
                host_peer_cert=py_cert,
                verified_viewer_identity_spki_der=java_spki_der,
                canonical_host_id=py_dev_id,
                backend="stdlib",
            )
            py_frame = cc.encrypt_stream_frame(
                py_host_key,
                b"PY_HOST_TO_JAVA_VIEWER_FRAME",
                canonical_host_id=py_dev_id,
                display_label="display-0",
                ts_ms=now_ms + 77,
                session_id=java_live_offer["session_id"],
                backend="stdlib",
            )
            out_rest, err_rest = proc.communicate(
                json.dumps(
                    {
                        "response": py_host_resp,
                        "frame": py_frame,
                        "session_key_b64": base64.b64encode(py_host_key).decode("ascii"),
                    }
                )
                + "\n",
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=err_rest + out_rest)
            self.assertIn("JAVA_VIEWER_INTERACTIVE_OK", out_rest)

            # 4. Java-side negative checks (secp384r1 rejection, AAD '|' rejection, tamper, replay)
            r3 = subprocess.run(
                [java, "-cp", str(classes_dir), "org.automatest.chaoscontrol.Bug04CrossLangDriver", "java_viewer_roundtrip", td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r3.returncode, 0, msg=r3.stderr + r3.stdout)
            self.assertIn("JAVA_ROUNDTRIP_AND_NEGATIVES_OK", r3.stdout)

            # Also verify default/cryptography backend parity when installed
            for backend_name in ("stdlib", None):
                o_b, p_b = cc.create_a2a_stream_kex_offer(
                    viewer_identity_priv_pem=py_priv,
                    viewer_identity_spki_pem_or_der=py_spki_der,
                    canonical_target_host=py_dev_id,
                    backend=backend_name,
                )
                hk_b, resp_b = cc.accept_a2a_stream_kex_offer(
                    o_b,
                    host_identity_priv_pem=py_priv,
                    host_identity_spki_pem_or_der=py_spki_der,
                    host_peer_cert=py_cert,
                    verified_viewer_identity_spki_der=py_spki_der,
                    canonical_host_id=py_dev_id,
                    backend=backend_name,
                )
                vk_b = cc.complete_a2a_stream_kex_offer(
                    p_b,
                    resp_b,
                    owner_spki_pem=owner_spki_pem,
                    now_ms=now_ms,
                    backend=backend_name,
                )
                self.assertEqual(hk_b, vk_b)

    def test_03_security_fail_closed_mitm_substitution_revocation_replay_and_legacy_fallback(self) -> None:
        owner_priv, owner_spki_der = cc.generate_p256_keypair()
        owner_spki_pem = _der_to_spki_pem(owner_spki_der)
        rogue_ca_priv, rogue_ca_der = cc.generate_p256_keypair()
        rogue_ca_pem = _der_to_spki_pem(rogue_ca_der)

        v_priv, v_der = cc.generate_p256_keypair()
        h1_priv, h1_der = cc.generate_p256_keypair()
        h2_priv, h2_der = cc.generate_p256_keypair()
        h1_sha = hashlib.sha256(h1_der).hexdigest()
        h1_id = f"dev-android-{h1_sha[:12]}"
        now_ms = int(time.time() * 1000)

        h1_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv, owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=_der_to_spki_pem(h1_der), host_scope="*", now_ms=now_ms,
        )
        h2_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv, owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=_der_to_spki_pem(h2_der), host_scope="*", now_ms=now_ms,
        )
        rogue_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=rogue_ca_priv, owner_spki_pem=rogue_ca_pem,
            viewer_device_spki_pem=_der_to_spki_pem(h1_der), host_scope="*", now_ms=now_ms,
        )

        # 1. MITM substitutes viewer ephemeral key -> KEX_OFFER_SIG_INVALID
        offer, _ = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv, viewer_identity_spki_pem_or_der=v_der, canonical_target_host=h1_id
        )
        _, mitm_eph_der = cc.generate_p256_keypair()
        bad_offer = dict(offer, viewer_eph_spki_b64=base64.b64encode(mitm_eph_der).decode("ascii"))
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.accept_a2a_stream_kex_offer(
                bad_offer, host_identity_priv_pem=h1_priv, host_identity_spki_pem_or_der=h1_der,
                host_peer_cert=h1_cert, verified_viewer_identity_spki_der=v_der, canonical_host_id=h1_id,
            )
        self.assertEqual(ctx.exception.code, "KEX_OFFER_SIG_INVALID")

        # 2. Rogue CA host cert -> STREAM_CERT_INVALID
        offer2, pend2 = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv, viewer_identity_spki_pem_or_der=v_der, canonical_target_host=h1_id
        )
        _, resp2 = cc.accept_a2a_stream_kex_offer(
            offer2, host_identity_priv_pem=h1_priv, host_identity_spki_pem_or_der=h1_der,
            host_peer_cert=rogue_cert, verified_viewer_identity_spki_der=v_der, canonical_host_id=h1_id,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx2:
            cc.complete_a2a_stream_kex_offer(pend2, resp2, owner_spki_pem=owner_spki_pem, now_ms=now_ms)
        self.assertEqual(ctx2.exception.code, "STREAM_CERT_INVALID")

        # 3. Cross-device substitution (target h1_id, relay routes to owner's second device h2) -> KEX_HOST_IDENTITY_MISMATCH
        offer3, pend3 = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv, viewer_identity_spki_pem_or_der=v_der, canonical_target_host=h1_id
        )
        _, resp3 = cc.accept_a2a_stream_kex_offer(
            offer3, host_identity_priv_pem=h2_priv, host_identity_spki_pem_or_der=h2_der,
            host_peer_cert=h2_cert, verified_viewer_identity_spki_der=v_der, canonical_host_id=h1_id,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx3:
            cc.complete_a2a_stream_kex_offer(pend3, resp3, owner_spki_pem=owner_spki_pem, now_ms=now_ms)
        self.assertEqual(ctx3.exception.code, "KEX_HOST_IDENTITY_MISMATCH")

        # 4. Revoked host SPKI -> STREAM_CERT_REVOKED
        offer4, pend4 = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv, viewer_identity_spki_pem_or_der=v_der, canonical_target_host=h1_id
        )
        _, resp4 = cc.accept_a2a_stream_kex_offer(
            offer4, host_identity_priv_pem=h1_priv, host_identity_spki_pem_or_der=h1_der,
            host_peer_cert=h1_cert, verified_viewer_identity_spki_der=v_der, canonical_host_id=h1_id,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx4:
            cc.complete_a2a_stream_kex_offer(
                pend4, resp4, owner_spki_pem=owner_spki_pem, revoked_spkis=[h1_sha], now_ms=now_ms
            )
        self.assertEqual(ctx4.exception.code, "STREAM_CERT_REVOKED")

        # 5. Session ID mismatch on response -> KEX_SESSION_MISMATCH
        offer5, pend5 = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv, viewer_identity_spki_pem_or_der=v_der, canonical_target_host=h1_id
        )
        _, resp5 = cc.accept_a2a_stream_kex_offer(
            offer5, host_identity_priv_pem=h1_priv, host_identity_spki_pem_or_der=h1_der,
            host_peer_cert=h1_cert, verified_viewer_identity_spki_der=v_der, canonical_host_id=h1_id,
        )
        resp5_bad = dict(resp5, session_id="0" * 32)
        with self.assertRaises(cc.ChaosSecurityError) as ctx5:
            cc.complete_a2a_stream_kex_offer(pend5, resp5_bad, owner_spki_pem=owner_spki_pem, now_ms=now_ms)
        self.assertEqual(ctx5.exception.code, "KEX_SESSION_MISMATCH")

        # 6. Ephemeral frame NEVER falls back to master_key if session_id mismatches
        master_key = secrets.token_bytes(32)
        eph_key = secrets.token_bytes(32)
        sid = secrets.token_hex(16)
        eph_frame = cc.encrypt_stream_frame(
            eph_key, b"EPH_FRAME", canonical_host_id=h1_id, display_label="display-0", ts_ms=now_ms, session_id=sid
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx6:
            cc.decrypt_stream_frame(
                eph_frame, canonical_host_id=h1_id, session_key=None, expected_session_id="", master_key=master_key
            )
        self.assertEqual(ctx6.exception.code, "KEX_SESSION_MISMATCH")

        # 7. Legacy frame (no e2ee_key_mode) still decrypts cleanly with shared master_key when no ephemeral session is active,
        #    but MUST fail closed with KEX_SESSION_MISMATCH if an ephemeral session is active!
        legacy_frame = cc.encrypt_stream_frame(
            master_key, b"LEGACY_DESKTOP_FRAME", canonical_host_id="desktop-host", display_label="display-0", ts_ms=now_ms
        )
        self.assertNotIn("e2ee_key_mode", legacy_frame)
        self.assertEqual(
            cc.decrypt_stream_frame(legacy_frame, canonical_host_id="desktop-host", master_key=master_key),
            b"LEGACY_DESKTOP_FRAME",
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx7:
            cc.decrypt_stream_frame(
                legacy_frame,
                canonical_host_id="desktop-host",
                session_key=eph_key,
                expected_session_id=sid,
                master_key=master_key,
            )
        self.assertEqual(ctx7.exception.code, "KEX_SESSION_MISMATCH")

        # 8. Pipe delimiter in AAD components and non-string e2ee_key_mode fail closed
        with self.assertRaises(cc.ChaosSecurityError) as ctx8:
            cc.build_stream_frame_aad(h1_id, "display-0|injected", now_ms, sid)
        self.assertEqual(ctx8.exception.code, "KEX_AAD_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx8b:
            cc.decrypt_stream_frame(
                dict(legacy_frame, e2ee_key_mode=False), canonical_host_id="desktop-host", master_key=master_key
            )
        self.assertEqual(ctx8b.exception.code, "E2EE_FRAME_INVALID")

        # 9. Android host/viewer concurrency & fail-closed contracts
        relay_java = (ANDROID_SRC_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("stopStreamFramePumpLocked();", relay_java)
        self.assertIn("sessionTransferredToPump = true;", relay_java)
        mirror_java = (ANDROID_SRC_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        self.assertIn("kexGeneration", mirror_java)
        self.assertIn("kexFailed = true;", mirror_java)
        self.assertIn("if (kexFailed)", mirror_java)
        self.assertIn("if (activeE2eeSession != null)", mirror_java)

    def test_04_dual_key_enrolled_spki_binding_python_and_jdk17(self) -> None:
        owner_priv, owner_spki_der = cc.generate_p256_keypair(backend="stdlib")
        owner_spki_pem = _der_to_spki_pem(owner_spki_der)
        owner_spki_b64 = base64.b64encode(owner_spki_der).decode("ascii")

        v_priv, v_der = cc.generate_p256_keypair(backend="stdlib")
        # Host 1: enrolled pairing SPKI A1 != AndroidKeyStore TEE SPKI B1
        _, h1_enrolled_der = cc.generate_p256_keypair(backend="stdlib")
        h1_tee_priv, h1_tee_der = cc.generate_p256_keypair(backend="stdlib")
        h1_enrolled_sha = hashlib.sha256(h1_enrolled_der).hexdigest()
        h1_tee_sha = hashlib.sha256(h1_tee_der).hexdigest()
        self.assertNotEqual(h1_enrolled_sha, h1_tee_sha)
        h1_target_id = f"dev-android-{h1_enrolled_sha[:12]}"

        # Host 2: enrolled pairing SPKI A2 != AndroidKeyStore TEE SPKI B2
        _, h2_enrolled_der = cc.generate_p256_keypair(backend="stdlib")
        h2_tee_priv, h2_tee_der = cc.generate_p256_keypair(backend="stdlib")
        h2_enrolled_sha = hashlib.sha256(h2_enrolled_der).hexdigest()
        now_ms = int(time.time() * 1000)

        h1_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=_der_to_spki_pem(h1_tee_der),
            host_scope="*",
            now_ms=now_ms,
            enrolled_device_spki_sha256=h1_enrolled_sha,
        )
        h2_cert = cc.issue_peer_stream_cert(
            owner_priv_pem=owner_priv,
            owner_spki_pem=owner_spki_pem,
            viewer_device_spki_pem=_der_to_spki_pem(h2_tee_der),
            host_scope="*",
            now_ms=now_ms,
            enrolled_device_spki_sha256=h2_enrolled_sha,
        )
        self.assertEqual(h1_cert.get("enrolled_device_spki_sha256"), h1_enrolled_sha)
        self.assertEqual(h1_cert.get("viewer_device_spki_sha256"), h1_tee_sha)

        # 1. Python positive: dual-key KEX succeeds & frame decrypts
        offer, pending = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv,
            viewer_identity_spki_pem_or_der=v_der,
            canonical_target_host=h1_target_id,
            backend="stdlib",
        )
        host_key, resp = cc.accept_a2a_stream_kex_offer(
            offer,
            host_identity_priv_pem=h1_tee_priv,
            host_identity_spki_pem_or_der=h1_tee_der,
            host_peer_cert=h1_cert,
            verified_viewer_identity_spki_der=v_der,
            canonical_host_id=h1_target_id,
            backend="stdlib",
        )
        viewer_key = cc.complete_a2a_stream_kex_offer(
            pending, resp, owner_spki_pem=owner_spki_pem, now_ms=now_ms, backend="stdlib"
        )
        self.assertEqual(host_key, viewer_key)
        frame = cc.encrypt_stream_frame(
            host_key,
            b"DUAL_KEY_OK",
            canonical_host_id=h1_target_id,
            display_label="display-0",
            ts_ms=now_ms + 10,
            session_id=offer["session_id"],
            backend="stdlib",
        )
        self.assertEqual(
            cc.decrypt_stream_frame(
                frame,
                canonical_host_id=h1_target_id,
                session_key=viewer_key,
                expected_session_id=offer["session_id"],
                backend="stdlib",
            ),
            b"DUAL_KEY_OK",
        )

        # 2. Python negative: cross-device substitution (target A1, host 2 responds with enrolled A2 / tee B2)
        offer_sub, pend_sub = cc.create_a2a_stream_kex_offer(
            viewer_identity_priv_pem=v_priv,
            viewer_identity_spki_pem_or_der=v_der,
            canonical_target_host=h1_target_id,
            backend="stdlib",
        )
        _, resp_sub = cc.accept_a2a_stream_kex_offer(
            offer_sub,
            host_identity_priv_pem=h2_tee_priv,
            host_identity_spki_pem_or_der=h2_tee_der,
            host_peer_cert=h2_cert,
            verified_viewer_identity_spki_der=v_der,
            canonical_host_id=h1_target_id,
            backend="stdlib",
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx_sub:
            cc.complete_a2a_stream_kex_offer(pend_sub, resp_sub, owner_spki_pem=owner_spki_pem, now_ms=now_ms, backend="stdlib")
        self.assertEqual(ctx_sub.exception.code, "KEX_HOST_IDENTITY_MISMATCH")

        # 3. Python negative: tampered enrolled_device_spki_sha256 & stripped claim fail signature verification
        tampered_cert = dict(h1_cert, enrolled_device_spki_sha256=h2_enrolled_sha)
        stripped_cert = {k: v for k, v in h1_cert.items() if k != "enrolled_device_spki_sha256"}
        for bad_cert in (tampered_cert, stripped_cert):
            with self.assertRaises(cc.ChaosSecurityError) as ctx_bad:
                cc.verify_peer_stream_cert(bad_cert, owner_spki_pem=owner_spki_pem, now_ms=now_ms, backend="stdlib")
            self.assertEqual(ctx_bad.exception.code, "STREAM_CERT_INVALID")

        # 4. Python negative: revoked enrolled_device_spki_sha256 fails STREAM_CERT_REVOKED
        with self.assertRaises(cc.ChaosSecurityError) as ctx_rev:
            cc.verify_peer_stream_cert(
                h1_cert,
                owner_spki_pem=owner_spki_pem,
                revoked_spkis=[h1_enrolled_sha],
                now_ms=now_ms,
                backend="stdlib",
            )
        self.assertEqual(ctx_rev.exception.code, "STREAM_CERT_REVOKED")

        # 5. JDK 17 cross-language parity for dual-key certs
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 not installed")

        driver_java = r"""
package org.automatest.chaoscontrol;

import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public final class DualKeyDriver {
    public static void main(String[] args) throws Exception {
        Path ioDir = Paths.get(args[0]);
        JSONObject meta = new JSONObject(Files.readString(ioDir.resolve("meta.json"), StandardCharsets.UTF_8));
        String ownerSpkiB64 = meta.getString("owner_spki_b64");
        long nowMs = meta.getLong("now_ms");
        String targetId = meta.getString("h1_target_id");
        String h1EnrolledSha = meta.getString("h1_enrolled_sha");
        String h2EnrolledSha = meta.getString("h2_enrolled_sha");

        JSONObject h1Cert = new JSONObject(Files.readString(ioDir.resolve("h1_cert.json"), StandardCharsets.UTF_8));
        JSONObject h1CertStripped = new JSONObject(Files.readString(ioDir.resolve("h1_cert_stripped.json"), StandardCharsets.UTF_8));
        JSONObject h2Cert = new JSONObject(Files.readString(ioDir.resolve("h2_cert.json"), StandardCharsets.UTF_8));
        JSONObject pyFrame = new JSONObject(Files.readString(ioDir.resolve("py_frame.json"), StandardCharsets.UTF_8));
        JSONObject pyResp = new JSONObject(Files.readString(ioDir.resolve("py_resp.json"), StandardCharsets.UTF_8));
        JSONObject pyOffer = new JSONObject(Files.readString(ioDir.resolve("py_offer.json"), StandardCharsets.UTF_8));

        KeyFactory kf = KeyFactory.getInstance("EC");
        KeyPair vKp = new KeyPair(
                kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(meta.getString("v_spki_b64")))),
                kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(meta.getString("v_priv_b64")))));
        KeyPair h1TeeKp = new KeyPair(
                kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(meta.getString("h1_tee_spki_b64")))),
                kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(meta.getString("h1_tee_priv_b64")))));
        KeyPair h2TeeKp = new KeyPair(
                kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(meta.getString("h2_tee_spki_b64")))),
                kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(meta.getString("h2_tee_priv_b64")))));

        // Positive: Java viewer -> Java host (dual-key) -> Java viewer + decrypt
        StreamE2eeKeyExchange.PendingOffer oPos = StreamE2eeKeyExchange.createOffer(vKp, targetId, new SecureRandom());
        StreamE2eeKeyExchange.HostExchangeResult hPos = StreamE2eeKeyExchange.acceptOffer(
                oPos.offerJson(), h1TeeKp, h1Cert, vKp.getPublic().getEncoded(), targetId, new SecureRandom());
        StreamE2eeKeyExchange.SessionKey vKey = StreamE2eeKeyExchange.completeOffer(
                oPos, hPos.responseJson, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        byte[] aad = StreamE2eeKeyExchange.buildFrameAad(targetId, "display-0", nowMs + 5, oPos.sessionId());
        byte[] ct = StreamE2eeKeyExchange.encryptFrame(
                hPos.sessionKey.copyKeyBytesOrNull(), iv, "JAVA_DUAL_KEY_OK".getBytes(StandardCharsets.UTF_8), aad);
        byte[] pt = StreamE2eeKeyExchange.decryptFrame(vKey.copyKeyBytesOrNull(), iv, ct, aad);
        if (!"JAVA_DUAL_KEY_OK".equals(new String(pt, StandardCharsets.UTF_8))) {
            throw new AssertionError("Java dual-key decrypted frame mismatch");
        }
        vKey.destroy();
        hPos.sessionKey.destroy();

        // Cross-lang sanity: Python cert canonicalization verified by Java verifyPeerStreamCertDetails
        ChaosEnvelopeVerifier.VerifiedPeerStreamCert verified =
                ChaosEnvelopeVerifier.verifyPeerStreamCertDetails(h1Cert, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
        if (!h1EnrolledSha.equals(verified.enrolledDeviceSpkiSha256)) {
            throw new AssertionError("enrolledDeviceSpkiSha256 mismatch");
        }
        if (pyOffer == null || pyResp == null || pyFrame == null) {
            throw new AssertionError("missing python fixture");
        }

        // Negative: cross-device substitution (target A1, host 2 with enrolled A2 / tee B2)
        StreamE2eeKeyExchange.PendingOffer oSub = StreamE2eeKeyExchange.createOffer(vKp, targetId, new SecureRandom());
        StreamE2eeKeyExchange.HostExchangeResult hSub = StreamE2eeKeyExchange.acceptOffer(
                oSub.offerJson(), h2TeeKp, h2Cert, vKp.getPublic().getEncoded(), targetId, new SecureRandom());
        try {
            StreamE2eeKeyExchange.completeOffer(oSub, hSub.responseJson, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
            throw new AssertionError("Expected KEX_HOST_IDENTITY_MISMATCH for dual-key substitution");
        } catch (SecurityException se) {
            if (!se.getMessage().startsWith("KEX_HOST_IDENTITY_MISMATCH")) {
                throw new AssertionError("Unexpected substitution error: " + se.getMessage());
            }
        }

        // Negative: tampered enrolled_device_spki_sha256 -> STREAM_CERT_SIG_INVALID
        JSONObject tampered = new JSONObject(h1Cert.toString());
        tampered.put("enrolled_device_spki_sha256", h2EnrolledSha);
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamCertDetails(tampered, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
            throw new AssertionError("Expected STREAM_CERT_SIG_INVALID on tampered enrolled_device_spki_sha256");
        } catch (SecurityException se) {
            if (!se.getMessage().startsWith("STREAM_CERT_SIG_INVALID")) {
                throw new AssertionError("Unexpected tamper error: " + se.getMessage());
            }
        }

        // Negative: stripped enrolled_device_spki_sha256 -> STREAM_CERT_SIG_INVALID
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamCertDetails(h1CertStripped, ownerSpkiB64, Collections.emptySet(), 1, nowMs);
            throw new AssertionError("Expected STREAM_CERT_SIG_INVALID on stripped enrolled_device_spki_sha256");
        } catch (SecurityException se) {
            if (!se.getMessage().startsWith("STREAM_CERT_SIG_INVALID")) {
                throw new AssertionError("Unexpected strip error: " + se.getMessage());
            }
        }

        // Negative: revoked enrolled_device_spki_sha256 -> STREAM_CERT_REVOKED
        try {
            ChaosEnvelopeVerifier.verifyPeerStreamCertDetails(
                    h1Cert, ownerSpkiB64, Collections.singleton(h1EnrolledSha), 1, nowMs);
            throw new AssertionError("Expected STREAM_CERT_REVOKED on revoked enrolled_device_spki_sha256");
        } catch (SecurityException se) {
            if (!se.getMessage().startsWith("STREAM_CERT_REVOKED")) {
                throw new AssertionError("Unexpected revoke error: " + se.getMessage());
            }
        }
        System.out.println("JAVA_DUAL_KEY_PARITY_OK");
    }
}
"""
        from cryptography.hazmat.primitives import serialization
        v_priv_der = serialization.load_pem_private_key(v_priv.encode("ascii"), password=None).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        h1_tee_priv_der = serialization.load_pem_private_key(h1_tee_priv.encode("ascii"), password=None).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        h2_tee_priv_der = serialization.load_pem_private_key(h2_tee_priv.encode("ascii"), password=None).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        with tempfile.TemporaryDirectory(prefix="cc_dual_key_jdk_") as td:
            td_path = Path(td)
            stubs = _org_json_stubs(td_path)
            pkg_dir = td_path / "org" / "automatest" / "chaoscontrol"
            pkg_dir.mkdir(parents=True, exist_ok=True)
            driver_path = pkg_dir / "DualKeyDriver.java"
            driver_path.write_text(driver_java, encoding="utf-8")
            (td_path / "h1_cert.json").write_text(json.dumps(h1_cert), encoding="utf-8")
            (td_path / "h1_cert_stripped.json").write_text(json.dumps(stripped_cert), encoding="utf-8")
            (td_path / "h2_cert.json").write_text(json.dumps(h2_cert), encoding="utf-8")
            (td_path / "py_offer.json").write_text(json.dumps(offer), encoding="utf-8")
            (td_path / "py_resp.json").write_text(json.dumps(resp), encoding="utf-8")
            (td_path / "py_frame.json").write_text(json.dumps(frame), encoding="utf-8")
            (td_path / "meta.json").write_text(
                json.dumps(
                    {
                        "owner_spki_b64": owner_spki_b64,
                        "now_ms": now_ms,
                        "h1_target_id": h1_target_id,
                        "h1_enrolled_sha": h1_enrolled_sha,
                        "h2_enrolled_sha": h2_enrolled_sha,
                        "v_spki_b64": base64.b64encode(v_der).decode("ascii"),
                        "v_priv_b64": base64.b64encode(v_priv_der).decode("ascii"),
                        "h1_tee_spki_b64": base64.b64encode(h1_tee_der).decode("ascii"),
                        "h1_tee_priv_b64": base64.b64encode(h1_tee_priv_der).decode("ascii"),
                        "h2_tee_spki_b64": base64.b64encode(h2_tee_der).decode("ascii"),
                        "h2_tee_priv_b64": base64.b64encode(h2_tee_priv_der).decode("ascii"),
                    }
                ),
                encoding="utf-8",
            )
            sources = [
                *stubs,
                ANDROID_SRC_DIR / "SealedConfig.java",
                ANDROID_SRC_DIR / "SwipeValidator.java",
                ANDROID_SRC_DIR / "MobileCommandHints.java",
                ANDROID_SRC_DIR / "ChaosEnvelopeVerifier.java",
                ANDROID_SRC_DIR / "StreamE2eeKeyExchange.java",
                driver_path,
            ]
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            cp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), *(str(s) for s in sources)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stderr + cp.stdout)
            rj = subprocess.run(
                [java, "-cp", str(classes_dir), "org.automatest.chaoscontrol.DualKeyDriver", td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(rj.returncode, 0, msg=rj.stderr + rj.stdout)
            self.assertIn("JAVA_DUAL_KEY_PARITY_OK", rj.stdout)


if __name__ == "__main__":
    unittest.main()
