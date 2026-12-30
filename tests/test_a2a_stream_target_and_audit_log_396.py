#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 + live TCP relay E2E tests for Issue #396:
1. Pure-JDK ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost + OwnerPolicy.parseStreamDisplayId
   + PeerStreamCapabilityCert/PoP signing for Android hardware IDs containing whitespace
   ("Acme PhoneModelB" / "Vendor HandsetA").
2. Real JDK + Python live TCP relay E2E proving Android-to-Android
   (phone/"Vendor HandsetA" -> peerb/"Acme PhoneModelB") stream.cert_request -> stream.cert_response
   -> stream.start -> stream.status -> AES-256-GCM stream.frame -> stream.input -> stream.stop
   succeeds with zero IllegalArgumentException, while rejecting identity spoofing, SPKI mismatch,
   unsolicited stream.status push, and offline desktops.
3. Pure-JDK Card 4 AuditLogBuffer test proving forced stream/RPC/network exceptions emit strictly
   redacted ERROR entries into AuditLogBuffer with zero secret/token/SPKI/IP leakage.
4. Wiring & regression checks preserving PR #387, PR #391, and PR #392.
"""

from __future__ import annotations

import asyncio
import base64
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
from unittest import mock
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
if str(_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(_ROOT / "relay-server"))

import chaos_control_relay as relay_mod  # noqa: E402

JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"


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


async def _ws_read_json(reader: asyncio.StreamReader, timeout: float = 5.0) -> dict[str, Any]:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    ln = hdr[1] & 0x7F
    masked = (hdr[1] & 0x80) != 0
    if ln == 126:
        ln = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=timeout))[0]
    mask = await asyncio.wait_for(reader.readexactly(4), timeout=timeout) if masked else b""
    data = await asyncio.wait_for(reader.readexactly(ln), timeout=timeout)
    if masked:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    return json.loads(data.decode("utf-8"))


async def _connect_ws_peer(
    port: int,
    secret: str,
    *,
    slot: str,
    nickname: str,
    device: str = "",
    device_id: str = "",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    path = f"/ws?role={slot}&slot={slot}&nickname={nickname}"
    if device_id:
        path += f"&device_id={device_id}"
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
    sig = hmac.new(secret.encode("utf-8"), str(chal["nonce"]).encode("utf-8"), hashlib.sha256).hexdigest()
    auth_msg: dict[str, Any] = {
        "type": "auth",
        "hmac": sig,
        "slot": slot,
        "platform": "android" if slot == "mobile" else "linux",
        "nickname": nickname,
        "protocol": 3,
        "sealed": True,
    }
    if device:
        auth_msg["device"] = device
    if device_id:
        auth_msg["device_id"] = device_id
    writer.write(_make_ws_frame(0x1, json.dumps(auth_msg).encode("utf-8"), masked=True))
    await writer.drain()

    authed = await _ws_read_json(reader)
    assert authed.get("type") == "authed", authed

    hello: dict[str, Any] = {
        "type": "device_hello",
        "slot": slot,
        "nickname": nickname,
        "platform": "android" if slot == "mobile" else "linux",
    }
    if device:
        hello["device"] = device
    if device_id:
        hello["device_id"] = device_id
    writer.write(_make_ws_frame(0x1, json.dumps(hello).encode("utf-8"), masked=True))
    await writer.drain()
    return reader, writer, authed


def _write_minimal_jdk_stubs(stubs_dir: Path) -> None:
    (stubs_dir / "android" / "util").mkdir(parents=True, exist_ok=True)
    (stubs_dir / "android" / "security" / "keystore").mkdir(parents=True, exist_ok=True)
    (stubs_dir / "org" / "json").mkdir(parents=True, exist_ok=True)

    (stubs_dir / "android" / "util" / "Log.java").write_text(
        """package android.util;
public final class Log {
    public static int d(String t, String m) { return 0; }
    public static int i(String t, String m) { return 0; }
    public static int w(String t, String m) { return 0; }
    public static int w(String t, String m, Throwable e) { return 0; }
    public static int e(String t, String m) { return 0; }
    public static int e(String t, String m, Throwable e) { return 0; }
}
""",
        encoding="utf-8",
    )
    (stubs_dir / "android" / "security" / "keystore" / "KeyProperties.java").write_text(
        """package android.security.keystore;
public final class KeyProperties {
    public static final String KEY_ALGORITHM_EC = "EC";
    public static final String DIGEST_SHA256 = "SHA-256";
    public static final int PURPOSE_SIGN = 4;
    public static final int PURPOSE_VERIFY = 8;
}
""",
        encoding="utf-8",
    )
    (stubs_dir / "android" / "security" / "keystore" / "KeyGenParameterSpec.java").write_text(
        """package android.security.keystore;
import java.security.spec.AlgorithmParameterSpec;
public final class KeyGenParameterSpec implements AlgorithmParameterSpec {
    public static final class Builder {
        public Builder(String alias, int purposes) {}
        public Builder setDigests(String... d) { return this; }
        public Builder setAlgorithmParameterSpec(AlgorithmParameterSpec s) { return this; }
        public Builder setIsStrongBoxBacked(boolean b) { return this; }
        public KeyGenParameterSpec build() { return new KeyGenParameterSpec(); }
    }
}
""",
        encoding="utf-8",
    )
    (stubs_dir / "org" / "json" / "JSONException.java").write_text(
        """package org.json;
public class JSONException extends Exception {
    public JSONException(String msg) { super(msg); }
}
""",
        encoding="utf-8",
    )
    (stubs_dir / "org" / "json" / "JSONArray.java").write_text(
        """package org.json;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
public class JSONArray {
    private final List<Object> items = new ArrayList<>();
    public JSONArray() {}
    public JSONArray(Collection<?> c) { if (c != null) items.addAll(c); }
    public JSONArray put(Object v) { items.add(v); return this; }
    public int length() { return items.size(); }
    public Object get(int i) throws JSONException { return items.get(i); }
    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }
    public String optString(int i, String def) {
        Object v = opt(i);
        return v == null ? def : String.valueOf(v);
    }
    public JSONObject optJSONObject(int i) {
        Object v = opt(i);
        return v instanceof JSONObject ? (JSONObject) v : null;
    }
    public String toString() {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(JSONObject.quoteValue(items.get(i)));
        }
        return sb.append("]").toString();
    }
}
""",
        encoding="utf-8",
    )
    (stubs_dir / "org" / "json" / "JSONObject.java").write_text(
        r"""package org.json;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

public class JSONObject {
    public static final Object NULL = new Object() { public String toString() { return "null"; } };
    private final Map<String, Object> map = new LinkedHashMap<>();

    public JSONObject() {}
    public JSONObject(String json) throws JSONException {
        if (json == null) throw new JSONException("null");
        Object parsed = new Parser(json).parseValue();
        if (!(parsed instanceof JSONObject)) throw new JSONException("not an object");
        this.map.putAll(((JSONObject) parsed).map);
    }

    private static final class Parser {
        private final String s;
        private int i = 0;
        Parser(String s) { this.s = s; }
        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        Object parseValue() throws JSONException {
            ws();
            if (i >= s.length()) throw new JSONException("eof");
            char c = s.charAt(i);
            if (c == '{') return parseObj();
            if (c == '[') return parseArr();
            if (c == '"') return parseStr();
            if (c == 't' && s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (c == 'f' && s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (c == 'n' && s.startsWith("null", i)) { i += 4; return NULL; }
            return parseNum();
        }
        private JSONObject parseObj() throws JSONException {
            i++; ws();
            JSONObject o = new JSONObject();
            if (i < s.length() && s.charAt(i) == '}') { i++; return o; }
            while (true) {
                ws();
                String k = parseStr();
                ws();
                if (i >= s.length() || s.charAt(i) != ':') throw new JSONException("expected :");
                i++;
                o.map.put(k, parseValue());
                ws();
                if (i >= s.length()) throw new JSONException("unterminated obj");
                char ch = s.charAt(i++);
                if (ch == '}') break;
                if (ch != ',') throw new JSONException("expected , or }");
            }
            return o;
        }
        private JSONArray parseArr() throws JSONException {
            i++; ws();
            JSONArray a = new JSONArray();
            if (i < s.length() && s.charAt(i) == ']') { i++; return a; }
            while (true) {
                a.put(parseValue());
                ws();
                if (i >= s.length()) throw new JSONException("unterminated arr");
                char ch = s.charAt(i++);
                if (ch == ']') break;
                if (ch != ',') throw new JSONException("expected , or ]");
            }
            return a;
        }
        private String parseStr() throws JSONException {
            if (s.charAt(i) != '"') throw new JSONException("expected quote");
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                            break;
                        default: sb.append(e);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new JSONException("unterminated string");
        }
        private Number parseNum() throws JSONException {
            int st = i;
            if (s.charAt(i) == '-') i++;
            while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            boolean fl = false;
            if (i < s.length() && s.charAt(i) == '.') {
                fl = true; i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                fl = true; i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            String num = s.substring(st, i);
            if (fl) return Double.valueOf(num);
            return Long.valueOf(num);
        }
    }

    public static String quote(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else sb.append(c);
        }
        return sb.append("\"").toString();
    }

    static String quoteValue(Object v) {
        if (v == null || v == NULL) return "null";
        if (v instanceof String) return quote((String) v);
        if (v instanceof Boolean || v instanceof Number || v instanceof JSONObject || v instanceof JSONArray) {
            return v.toString();
        }
        return quote(String.valueOf(v));
    }

    public JSONObject put(String k, Object v) { map.put(k, v); return this; }
    public JSONObject put(String k, boolean v) { map.put(k, Boolean.valueOf(v)); return this; }
    public JSONObject put(String k, int v) { map.put(k, Integer.valueOf(v)); return this; }
    public JSONObject put(String k, long v) { map.put(k, Long.valueOf(v)); return this; }
    public JSONObject put(String k, double v) { map.put(k, Double.valueOf(v)); return this; }
    public boolean has(String k) { return map.containsKey(k); }
    public Object opt(String k) { return map.get(k); }
    public Object get(String k) throws JSONException {
        if (!map.containsKey(k)) throw new JSONException("missing " + k);
        return map.get(k);
    }
    public String optString(String k, String def) {
        Object v = map.get(k);
        return (v == null || v == NULL) ? def : String.valueOf(v);
    }
    public String getString(String k) throws JSONException {
        Object v = get(k);
        if (v == null || v == NULL) throw new JSONException("null " + k);
        return String.valueOf(v);
    }
    public int optInt(String k, int def) {
        Object v = map.get(k);
        if (v instanceof Number) return ((Number) v).intValue();
        try { return v == null ? def : Integer.parseInt(String.valueOf(v)); } catch (Exception e) { return def; }
    }
    public long getLong(String k) throws JSONException {
        Object v = get(k);
        if (v instanceof Number) return ((Number) v).longValue();
        try { return Long.parseLong(String.valueOf(v)); } catch (Exception e) { throw new JSONException("not long " + k); }
    }
    public JSONObject getJSONObject(String k) throws JSONException {
        Object v = get(k);
        if (!(v instanceof JSONObject)) throw new JSONException("not obj " + k);
        return (JSONObject) v;
    }
    public JSONObject optJSONObject(String k) {
        Object v = map.get(k);
        return v instanceof JSONObject ? (JSONObject) v : null;
    }
    public JSONArray optJSONArray(String k) {
        Object v = map.get(k);
        return v instanceof JSONArray ? (JSONArray) v : null;
    }
    public Iterator<String> keys() { return map.keySet().iterator(); }
    public String toString() {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append(quote(e.getKey())).append(":").append(quoteValue(e.getValue()));
        }
        return sb.append("}").toString();
    }
}
""",
        encoding="utf-8",
    )


def _compile_jdk_bundle(td_path: Path, driver_sources: list[Path]) -> Path:
    javac = shutil.which("javac")
    assert javac is not None, "javac required for JDK 17 behavioral tests"
    stubs_dir = td_path / "stubs"
    _write_minimal_jdk_stubs(stubs_dir)
    classes_dir = td_path / "classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    java_sources = (
        [str(p) for p in sorted(stubs_dir.rglob("*.java"))]
        + [
            str(JAVA_DIR / "LogRedactor.java"),
            str(JAVA_DIR / "AuditLogBuffer.java"),
            str(JAVA_DIR / "MultiTransportFailover.java"),
            str(JAVA_DIR / "MobileCommandHints.java"),
            str(JAVA_DIR / "SealedConfig.java"),
            str(JAVA_DIR / "SwipeValidator.java"),
            str(JAVA_DIR / "OwnerPolicy.java"),
            str(JAVA_DIR / "ChaosEnvelopeVerifier.java"),
        ]
        + [str(p) for p in driver_sources]
    )
    comp = subprocess.run(
        [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(classes_dir), *java_sources],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert comp.returncode == 0, f"javac failed:\n{comp.stderr}\n{comp.stdout}"
    return classes_dir


class TestA2AStreamTargetHostAndAuditLog396(unittest.TestCase):
    def test_jdk_canonical_target_host_display_id_and_redacted_audit_log(self) -> None:
        java_bin = shutil.which("java")
        if not java_bin or not shutil.which("javac"):
            self.skipTest("JDK 17 (javac/java) not available")

        with tempfile.TemporaryDirectory(prefix="cc_396_jdk_") as td:
            td_path = Path(td)
            driver = td_path / "AuditAndTargetHarness.java"
            driver.write_text(
                r"""package org.automatest.chaoscontrol;

import java.util.Map;

public class AuditAndTargetHarness {
    private static void eq(Object exp, Object act, String msg) {
        if (exp == null ? act != null : !exp.equals(act)) {
            throw new AssertionError("FAIL " + msg + ": expected=<" + exp + "> actual=<" + act + ">");
        }
    }
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) {
        // 1. resolveCanonicalStreamTargetHost matrix
        eq("dev-linux-111122223333",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("dev-linux-111122223333", "workstation"),
                "valid desktop id preferred");
        eq("peerb",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("Acme PhoneModelB", "peerb"),
                "whitespace android model falls back to valid nickname peerb");
        eq("phone",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("Vendor HandsetA", "phone"),
                "whitespace handset model falls back to valid nickname phone");
        String sanitized = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("Acme PhoneModelB", "My Phone 2");
        eq("Acme-PhoneModelB", sanitized, "both whitespace falls back to hyphenated ASCII");
        ok(ChaosEnvelopeVerifier.isValidStreamTargetHost(sanitized), "sanitized must be valid targetHost");
        eq("My-Phone",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("!!!", "My Phone"),
                "punctuation-only deviceId falls back to sanitized nickname");
        eq("remote-host",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("   ", "   "),
                "blank inputs return remote-host");
        eq("remote-host",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(null, null),
                "null inputs return remote-host");
        eq("remote-host",
                ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost("  !!!  ", "\t\n"),
                "punctuation-only inputs return remote-host");
        StringBuilder longDev = new StringBuilder();
        for (int i = 0; i < 40; i++) longDev.append("Phone 9 Pro ");
        String longResolved = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(longDev.toString(), "bad nick");
        ok(ChaosEnvelopeVerifier.isValidStreamTargetHost(longResolved), "long sanitized must be valid");
        ok(longResolved.length() <= 128, "long sanitized must be <= 128 chars");

        // 2. OwnerPolicy.parseStreamDisplayId & parseStreamDisplayIdForAndroidHost & mobile:<nick> matrix
        eq(0, OwnerPolicy.parseStreamDisplayId("display-0"), "display-0 -> 0");
        eq(1, OwnerPolicy.parseStreamDisplayId("display-1"), "display-1 -> 1");
        eq(2, OwnerPolicy.parseStreamDisplayId("DISPLAY-2"), "DISPLAY-2 -> 2");
        eq(0, OwnerPolicy.parseStreamDisplayId(0), "int 0 -> 0");
        eq(7, OwnerPolicy.parseStreamDisplayId(7L), "long 7 -> 7");
        eq(-1, OwnerPolicy.parseStreamDisplayId(-1), "neg -> -1");
        eq(-1, OwnerPolicy.parseStreamDisplayId("display--1"), "neg str -> -1");
        eq(-1, OwnerPolicy.parseStreamDisplayId("display-abc"), "bad str -> -1");
        eq(-1, OwnerPolicy.parseStreamDisplayId(1.5), "float -> -1");
        eq(-1, OwnerPolicy.parseStreamDisplayId(null), "null -> -1");
        eq(-1, OwnerPolicy.parseStreamDisplayIdForAndroidHost("display-0", "background", ""),
                "default display-0 under background maps to -1 (isolated bg VirtualDisplay)");
        eq(0, OwnerPolicy.parseStreamDisplayIdForAndroidHost("display-0", "main", ""),
                "explicit screen=main preserves display 0");
        eq(0, OwnerPolicy.parseStreamDisplayIdForAndroidHost("display-0", "background", "foreground"),
                "explicit execution_surface=foreground preserves display 0");
        eq(2, OwnerPolicy.parseStreamDisplayIdForAndroidHost("display-2", "background", ""),
                "explicit bg display-2 preserved");
        ok(OwnerPolicy.isStreamHostTargetedAtSelf("mobile:peerb", "peerb", "", ""),
                "mobile:<nick> alias matches self");

        // 3. Forced LiveScreenMirrorActivity/ChaosRelayService stream errors emit redacted ERROR entries into Card 4
        AuditLogBuffer buf = new AuditLogBuffer();
        String synSecretHex = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        String synBearer = "tok_live_secret_9876543210abcdef";
        String synSpki = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1234567890abcdefABCDEF1234567890==";
        String synEmail = "user-test" + "@private-corp.invalid";
        String synBeacon = "CCB1.SuperSecretBeaconPayload9876543210==";
        Throwable forcedStartErr = new IllegalArgumentException(
                "targetHost invalid Bearer " + synBearer
                        + " relay_secret=" + synSecretHex
                        + " spki_b64=" + synSpki
                        + " hmac_hex=abcd1234 e2ee_nonce_b64=shortnonce12"
                        + " from 10.42.0.19:9443 " + synEmail + " " + synBeacon);
        long t0 = 1_767_100_000_000L;
        buf.appendRedactedError(AuditLogBuffer.Category.ERRORS, "stream.start error (peerb)", forcedStartErr, t0);
        buf.append(
                AuditLogBuffer.Category.SECURITY,
                AuditLogBuffer.Level.ERROR,
                "Stream cert rejected for peerb: auth_mac_hex=" + synSecretHex + " spki_sha256=" + synSecretHex,
                t0 + 1000L);
        buf.append(
                AuditLogBuffer.Category.RPC,
                AuditLogBuffer.Level.INFO,
                "stream.start initiated -> peerb (target=peerb, display-0).",
                t0 + 2000L);

        Map<AuditLogBuffer.Category, Integer> counts = buf.categoryCounts();
        ok(counts.get(AuditLogBuffer.Category.ERRORS) >= 2, "expected >=2 ERROR entries, got " + counts);
        String errsRendered = buf.renderFiltered(AuditLogBuffer.Category.ERRORS);
        String bundleRendered = buf.renderForDiagnosticsBundle();
        ok(errsRendered.contains("stream.start error (peerb)"), "missing stream.start error prefix: " + errsRendered);
        ok(errsRendered.contains("IllegalArgumentException"), "missing exception class tag: " + errsRendered);
        for (String leaked : new String[]{
                synSecretHex, synBearer, synSpki, "abcd1234", "shortnonce12",
                "10.42.0.19", "9443", synEmail, "SuperSecretBeaconPayload"
        }) {
            ok(!errsRendered.contains(leaked), "SECRET LEAKED in ERRORS filter (" + leaked + "): " + errsRendered);
            ok(!bundleRendered.contains(leaked), "SECRET LEAKED in diagnostics bundle (" + leaked + "): " + bundleRendered);
        }
        System.out.println("JDK_396_HARNESS_OK");
    }
}
""",
                encoding="utf-8",
            )
            classes_dir = _compile_jdk_bundle(td_path, [driver])
            run = subprocess.run(
                [java_bin, "-cp", str(classes_dir), "org.automatest.chaoscontrol.AuditAndTargetHarness"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, f"Java harness failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("JDK_396_HARNESS_OK", run.stdout)

    def test_live_tcp_relay_e2e_android_to_android_stream(self) -> None:
        java_bin = shutil.which("java")
        if not java_bin or not shutil.which("javac"):
            self.skipTest("JDK 17 (javac/java) not available")

        e2ee_key = secrets.token_bytes(32)
        e2ee_key_b64 = base64.b64encode(e2ee_key).decode("ascii")
        relay_secret = secrets.token_hex(32)

        with tempfile.TemporaryDirectory(prefix="cc_396_e2e_") as td:
            td_path = Path(td)
            driver = td_path / "A2AStreamWireDriver.java"
            driver.write_text(
                r"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONArray;
import org.json.JSONObject;

public class A2AStreamWireDriver {
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        if ("bootstrap".equals(mode)) {
            String rawHostDeviceId = args[1];   // "Acme PhoneModelB"
            String hostNickname = args[2];      // "peerb"
            String rawViewerDeviceId = args[3]; // "Vendor HandsetA"
            String viewerNickname = args[4];    // "phone"
            byte[] e2eeKey = Base64.getDecoder().decode(args[5]);
            long nowMs = System.currentTimeMillis();

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair ownerKp = kpg.generateKeyPair();
            KeyPair viewerKp = kpg.generateKeyPair();
            KeyPair otherViewerKp = kpg.generateKeyPair();

            byte[] ownerSpkiDer = ownerKp.getPublic().getEncoded();
            byte[] viewerSpkiDer = viewerKp.getPublic().getEncoded();
            byte[] otherViewerSpkiDer = otherViewerKp.getPublic().getEncoded();
            String ownerSpkiB64 = Base64.getEncoder().encodeToString(ownerSpkiDer);
            String viewerSpkiB64 = Base64.getEncoder().encodeToString(viewerSpkiDer);
            String viewerSpkiSha = ChaosEnvelopeVerifier.sha256Hex(viewerSpkiDer);

            // Owner signs PeerStreamCapabilityCert using canonical cert transcript
            JSONObject cert = new JSONObject()
                    .put("schema", "chaos-peer-stream-cert/v1")
                    .put("owner_spki_sha256", ChaosEnvelopeVerifier.sha256Hex(ownerSpkiDer))
                    .put("viewer_device_spki_sha256", viewerSpkiSha)
                    .put("host_scope", "*")
                    .put("allowed_ops", new JSONArray(Arrays.asList(
                            "stream.frame", "stream.input", "stream.start", "stream.status", "stream.stop")))
                    .put("cert_epoch", 1L)
                    .put("issued_at_ms", nowMs)
                    .put("expires_at_ms", nowMs + 300_000L);
            String certTranscript = ChaosEnvelopeVerifier.canonicalPeerStreamCertJson(cert);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(ownerKp.getPrivate());
            sig.update(certTranscript.getBytes(StandardCharsets.UTF_8));
            cert.put("signature_b64", Base64.getEncoder().encodeToString(sig.sign()));

            // Second valid cert bound to otherViewerKp (for SPKI sender-binding mismatch test)
            JSONObject otherCert = new JSONObject()
                    .put("schema", "chaos-peer-stream-cert/v1")
                    .put("owner_spki_sha256", ChaosEnvelopeVerifier.sha256Hex(ownerSpkiDer))
                    .put("viewer_device_spki_sha256", ChaosEnvelopeVerifier.sha256Hex(otherViewerSpkiDer))
                    .put("host_scope", "*")
                    .put("allowed_ops", new JSONArray(Arrays.asList(
                            "stream.frame", "stream.input", "stream.start", "stream.status", "stream.stop")))
                    .put("cert_epoch", 1L)
                    .put("issued_at_ms", nowMs)
                    .put("expires_at_ms", nowMs + 300_000L);
            Signature sig2 = Signature.getInstance("SHA256withECDSA");
            sig2.initSign(ownerKp.getPrivate());
            sig2.update(ChaosEnvelopeVerifier.canonicalPeerStreamCertJson(otherCert).getBytes(StandardCharsets.UTF_8));
            otherCert.put("signature_b64", Base64.getEncoder().encodeToString(sig2.sign()));

            String canonicalHost = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(rawHostDeviceId, hostNickname);
            String canonicalViewer = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(rawViewerDeviceId, viewerNickname);
            if (!"peerb".equals(canonicalHost)) {
                throw new AssertionError("Expected canonicalHost=peerb, got " + canonicalHost);
            }
            if (!"phone".equals(canonicalViewer)) {
                throw new AssertionError("Expected canonicalViewer=phone, got " + canonicalViewer);
            }

            JSONObject startBody = new JSONObject()
                    .put("src_device_id", canonicalViewer)
                    .put("viewer_device_id", canonicalViewer)
                    .put("requested_fps", 30)
                    .put("request_control", true)
                    .put("viewer_visible", true)
                    .put("display_id", "display-0");
            JSONObject startMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                    cert, viewerKp.getPrivate(), viewerSpkiDer, "stream.start", canonicalHost, 1L,
                    "a2a-start-nonce-000123456789", nowMs, startBody);

            JSONObject mismatchStartMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                    otherCert, otherViewerKp.getPrivate(), otherViewerSpkiDer, "stream.start", canonicalHost, 1L,
                    "a2a-mismatch-nonce-0001234567", nowMs, startBody);

            JSONObject inputBody = new JSONObject()
                    .put("src_device_id", canonicalViewer)
                    .put("sender_device_id", canonicalViewer)
                    .put("action", "tap")
                    .put("norm_x", 0.5)
                    .put("norm_y", 0.5)
                    .put("display_id", "display-0");
            JSONObject inputMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                    cert, viewerKp.getPrivate(), viewerSpkiDer, "stream.input", canonicalHost, 1L,
                    "a2a-input-nonce-000123456789", nowMs, inputBody);

            JSONObject stopBody = new JSONObject()
                    .put("src_device_id", canonicalViewer)
                    .put("viewer_device_id", canonicalViewer)
                    .put("takeover", false)
                    .put("display_id", "display-0");
            JSONObject stopMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                    cert, viewerKp.getPrivate(), viewerSpkiDer, "stream.stop", canonicalHost, 1L,
                    "a2a-stop-nonce-000123456789", nowMs, stopBody);

            // SPKI-pinned paired host target (dev-android-<spki12>) start message
            String spkiHostTarget = "dev-android-aabbccddeeff";
            JSONObject spkiStartMsg = ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                    cert, viewerKp.getPrivate(), viewerSpkiDer, "stream.start", spkiHostTarget, 1L,
                    "a2a-spkihost-nonce-0001234567", nowMs, startBody);

            // Host encrypts AES-256-GCM frame identically to ChaosRelayService.startStreamFramePump
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            String disp = "display-0";
            byte[] aad = ("stream.frame|" + canonicalHost + "|" + disp + "|" + nowMs).getBytes(StandardCharsets.UTF_8);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(e2eeKey, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(aad);
            byte[] ct = cipher.doFinal("A2A_LIVE_FRAME_BYTES_OK".getBytes(StandardCharsets.UTF_8));
            JSONObject frameMsg = new JSONObject()
                    .put("type", "stream.frame")
                    .put("src_device_id", canonicalHost)
                    .put("dst_device_id", canonicalViewer)
                    .put("host_device_id", canonicalHost)
                    .put("payload", new JSONObject()
                            .put("e2ee_alg", "AES-256-GCM")
                            .put("e2ee_nonce_b64", Base64.getEncoder().encodeToString(iv))
                            .put("e2ee_ciphertext_b64", Base64.getEncoder().encodeToString(ct))
                            .put("display_id", disp)
                            .put("target_fps", 30)
                            .put("ts_ms", nowMs)
                            .put("sent_at_ms", nowMs)
                            .put("state", "STREAMING_ZERO_BFRAME"));

            JSONObject out = new JSONObject()
                    .put("owner_spki_b64", ownerSpkiB64)
                    .put("viewer_spki_b64", viewerSpkiB64)
                    .put("viewer_spki_sha256", viewerSpkiSha)
                    .put("cert", cert)
                    .put("start", startMsg)
                    .put("mismatch_start", mismatchStartMsg)
                    .put("spki_host_start", spkiStartMsg)
                    .put("input", inputMsg)
                    .put("stop", stopMsg)
                    .put("frame", frameMsg);
            System.out.println(out.toString());
        } else if ("host_verify".equals(mode)) {
            JSONObject startMsg = new JSONObject(Files.readString(Path.of(args[1])));
            String ownerSpkiB64 = args[2];
            String hostTarget = startMsg.optString("host_device_id", "");
            if (!OwnerPolicy.isStreamHostTargetedAtSelf(hostTarget, "peerb", "", "Acme PhoneModelB")) {
                throw new AssertionError("Host peerb did not match target " + hostTarget);
            }
            int parsedDisplayId = OwnerPolicy.parseStreamDisplayIdForAndroidHost(
                    startMsg.opt("display_id"),
                    startMsg.optString("screen", "background"),
                    startMsg.optString("execution_surface", ""));
            if (parsedDisplayId != -1) {
                throw new AssertionError("Expected parsedDisplayId=-1 for default background display-0, got " + parsedDisplayId);
            }
            String verifiedSha = ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                    startMsg.getJSONObject("peer_stream_cert"),
                    startMsg.getJSONObject("stream_pop"),
                    ownerSpkiB64,
                    "stream.start",
                    hostTarget,
                    Collections.emptySet(),
                    1,
                    System.currentTimeMillis());
            System.out.println("HOST_VERIFIED:" + verifiedSha + ":display=" + parsedDisplayId);
        } else if ("viewer_decrypt".equals(mode)) {
            JSONObject frameMsg = new JSONObject(Files.readString(Path.of(args[1])));
            byte[] e2eeKey = Base64.getDecoder().decode(args[2]);
            JSONObject payload = frameMsg.getJSONObject("payload");
            String msgHost = OwnerPolicy.resolveAuthoritativeStreamHost(
                    frameMsg.optString("src_device_id", ""),
                    frameMsg.optString("host_device_id", ""),
                    payload.optString("host_device_id", ""));
            if (!OwnerPolicy.shouldDecodeStreamFrame("stream.frame", msgHost, "peerb", "peerb")) {
                throw new AssertionError("shouldDecodeStreamFrame rejected msgHost=" + msgHost);
            }
            byte[] iv = Base64.getDecoder().decode(payload.optString("e2ee_nonce_b64", ""));
            byte[] ct = Base64.getDecoder().decode(payload.optString("e2ee_ciphertext_b64", ""));
            String disp = payload.optString("display_id", "display-0");
            long tsMs = Long.parseLong(String.valueOf(payload.opt("ts_ms")));
            byte[] aad = ("stream.frame|" + msgHost + "|" + disp + "|" + tsMs).getBytes(StandardCharsets.UTF_8);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(e2eeKey, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(aad);
            String plaintext = new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
            System.out.println("VIEWER_DECRYPTED:" + plaintext);
        }
    }
}
""",
                encoding="utf-8",
            )
            classes_dir = _compile_jdk_bundle(td_path, [driver])
            boot_run = subprocess.run(
                [
                    java_bin,
                    "-cp",
                    str(classes_dir),
                    "org.automatest.chaoscontrol.A2AStreamWireDriver",
                    "bootstrap",
                    "Acme PhoneModelB",
                    "peerb",
                    "Vendor HandsetA",
                    "phone",
                    e2ee_key_b64,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(boot_run.returncode, 0, f"JDK bootstrap failed:\n{boot_run.stderr}")
            bundle = json.loads(boot_run.stdout.strip())
            owner_spki_b64 = bundle["owner_spki_b64"]
            viewer_spki_b64 = bundle["viewer_spki_b64"]
            viewer_spki_sha = bundle["viewer_spki_sha256"]
            cert = bundle["cert"]

            async def _run_e2e() -> None:
                env_patch = {
                    "OWNER_ECDSA_SPKI_B64": owner_spki_b64,
                    "CHAOS_REQUIRE_E2EE_V2": "1",
                    "CHAOS_DEVICES_STATE_FILE": str(td_path / "devices.json"),
                    "CHAOS_RELAY_AUDIT_PATH": str(td_path / "audit.jsonl"),
                    "CHAOS_REVOKED_SPKIS": "",
                    "CHAOS_MIN_STREAM_CERT_EPOCH": "1",
                }
                with mock.patch.dict(os.environ, env_patch, clear=False):
                    state = relay_mod.RelayState(
                        relay_secret,
                        devices_state_path=td_path / "devices.json",
                        access_audit_path=td_path / "audit.jsonl",
                    )
                    server = await asyncio.start_server(
                        lambda r, w: relay_mod.handle_client(state, r, w), "127.0.0.1", 0
                    )
                    port = server.sockets[0].getsockname()[1]
                    r_desk = w_desk = r_phone = w_phone = r_peerb = w_peerb = None
                    try:
                        # 1. Connect desktop issuer (workstation), primary mobile viewer (phone), secondary mobile host (peerb)
                        r_desk, w_desk, _ = await _connect_ws_peer(
                            port,
                            relay_secret,
                            slot="desktop",
                            nickname="workstation",
                            device_id="dev-linux-111122223333",
                        )
                        r_phone, w_phone, phone_authed = await _connect_ws_peer(
                            port,
                            relay_secret,
                            slot="mobile",
                            nickname="phone",
                            device="Vendor HandsetA",
                        )
                        r_peerb, w_peerb, peerb_authed = await _connect_ws_peer(
                            port,
                            relay_secret,
                            slot="mobile",
                            nickname="peerb",
                            device="Acme PhoneModelB",
                        )
                        self.assertIn("phone", state.mobile_writers)
                        self.assertIn("peerb", state.mobile_writers)

                        # Pin SPKIs on fleet_peers + mobile_sessions so BLOCKER-1 & BLOCKER-3 are exercised live!
                        phone_did = str(phone_authed["device_id"])
                        peerb_did = str(peerb_authed["device_id"])
                        peerb_spki = "aabbccddeeff" + ("0" * 52)
                        state.fleet_peers[phone_did]["spki_sha256"] = viewer_spki_sha
                        state.fleet_peers[peerb_did]["spki_sha256"] = peerb_spki
                        state.mobile_sessions["peerb"]["device_spki_sha256"] = peerb_spki

                        # 2. phone sends stream.cert_request targeting mobile host "peerb":
                        #    Relay MUST route to desktop issuer "workstation" (NOT ERR_DESKTOP_OFFLINE!).
                        cert_req = {
                            "type": "stream.cert_request",
                            "request_id": "a2a-cert-req-1",
                            "viewer_nickname": "phone",
                            "viewer_device_spki_b64": viewer_spki_b64,
                            "nonce": secrets.token_hex(16),
                            "ts_ms": int(time.time() * 1000),
                            "pop_sig_b64": "AAAA",
                            "auth_mac_hex": "a" * 64,
                            "host_device_id": "peerb",
                        }
                        w_phone.write(_make_ws_frame(0x1, json.dumps(cert_req).encode("utf-8"), masked=True))
                        await w_phone.drain()

                        fwd_cert_req = await _ws_read_json(r_desk)
                        self.assertEqual(fwd_cert_req["type"], "stream.cert_request")
                        self.assertEqual(fwd_cert_req["request_id"], "a2a-cert-req-1")
                        self.assertEqual(fwd_cert_req["src_nickname"], "phone")

                        # Negative check: cert_request with offline desktop hint still fails closed ERR_DESKTOP_OFFLINE
                        bad_cert_req = {**cert_req, "request_id": "a2a-cert-req-bad", "host_device_id": "dev-desktop-missing"}
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bad_cert_req).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        bad_cert_resp = await _ws_read_json(r_phone)
                        self.assertFalse(bad_cert_resp["ok"])
                        self.assertEqual(bad_cert_resp["error_code"], "ERR_DESKTOP_OFFLINE")

                        # Desktop delivers owner-signed PeerStreamCapabilityCert back to phone
                        cert_resp = {
                            "type": "stream.cert_response",
                            "ok": True,
                            "request_id": "a2a-cert-req-1",
                            "dst_device_id": fwd_cert_req["src_device_id"],
                            "peer_stream_cert": cert,
                        }
                        w_desk.write(_make_ws_frame(0x1, json.dumps(cert_resp).encode("utf-8"), masked=True))
                        await w_desk.drain()

                        got_cert_resp = await _ws_read_json(r_phone)
                        self.assertEqual(got_cert_resp["type"], "stream.cert_response")
                        self.assertTrue(got_cert_resp["ok"])
                        self.assertEqual(got_cert_resp["peer_stream_cert"], cert)

                        # BLOCKER-1 regression check: pinned peer claiming nickname alias "phone" with
                        # ANOTHER device's valid cert+PoP MUST be rejected with STREAM_CERT_SENDER_SPKI_MISMATCH!
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bundle["mismatch_start"]).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        mismatch_ack = await _ws_read_json(r_phone)
                        self.assertFalse(mismatch_ack.get("ok", True), mismatch_ack)
                        self.assertEqual(mismatch_ack.get("error_code"), "STREAM_CERT_SENDER_SPKI_MISMATCH")

                        # 3. phone sends JDK-signed stream.start over live TCP WS -> relay accepts & forwards to peerb
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bundle["start"]).encode("utf-8"), masked=True))
                        await w_phone.drain()

                        start_ack = await _ws_read_json(r_phone)
                        self.assertTrue(start_ack.get("ok"), start_ack)
                        self.assertEqual(start_ack["host_device_id"], "peerb")
                        self.assertEqual(start_ack["active_writer_device_id"], "phone")

                        fwd_start = await _ws_read_json(r_peerb)
                        self.assertEqual(fwd_start["type"], "stream.start")
                        self.assertEqual(fwd_start["host_device_id"], "peerb")
                        self.assertEqual(fwd_start["src_device_id"], "phone")

                        # 4. JDK 17 verifies incoming stream.start on Android host peerb
                        fwd_start_file = td_path / "fwd_start.json"
                        fwd_start_file.write_text(json.dumps(fwd_start), encoding="utf-8")
                        host_ver = subprocess.run(
                            [
                                java_bin,
                                "-cp",
                                str(classes_dir),
                                "org.automatest.chaoscontrol.A2AStreamWireDriver",
                                "host_verify",
                                str(fwd_start_file),
                                owner_spki_b64,
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=30,
                        )
                        self.assertEqual(host_ver.returncode, 0, f"JDK host verify failed:\n{host_ver.stderr}")
                        self.assertIn("HOST_VERIFIED:", host_ver.stdout)
                        self.assertIn(":display=-1", host_ver.stdout)

                        # 5. peerb sends stream.status + AES-256-GCM encrypted stream.frame back to phone
                        host_status = {
                            "type": "stream.status",
                            "src_device_id": "peerb",
                            "dst_device_id": "phone",
                            "host_device_id": "peerb",
                            "payload": {"ok": True, "state": "STREAMING_ZERO_BFRAME", "target_fps": 30, "generation_epoch": 1},
                        }
                        w_peerb.write(_make_ws_frame(0x1, json.dumps(host_status).encode("utf-8"), masked=True))
                        await w_peerb.drain()
                        peerb_status_ack = await _ws_read_json(r_peerb)
                        self.assertTrue(peerb_status_ack.get("ok"), peerb_status_ack)
                        phone_got_status = await _ws_read_json(r_phone)
                        self.assertEqual(phone_got_status["type"], "stream.status")
                        self.assertEqual(phone_got_status["host_device_id"], "peerb")
                        self.assertEqual(phone_got_status["payload"]["state"], "STREAMING_ZERO_BFRAME")

                        w_peerb.write(_make_ws_frame(0x1, json.dumps(bundle["frame"]).encode("utf-8"), masked=True))
                        await w_peerb.drain()
                        frame_ack = await _ws_read_json(r_peerb)
                        self.assertTrue(frame_ack.get("ok"), frame_ack)
                        self.assertIn("phone", frame_ack.get("routed_to", []))

                        phone_got_frame = await _ws_read_json(r_phone)
                        self.assertEqual(phone_got_frame["type"], "stream.frame")
                        self.assertEqual(phone_got_frame["src_device_id"], "peerb")
                        self.assertEqual(phone_got_frame["host_device_id"], "peerb")

                        # JDK 17 viewer checks authoritative host attribution + decrypts AES-256-GCM frame
                        frame_file = td_path / "frame.json"
                        frame_file.write_text(json.dumps(phone_got_frame), encoding="utf-8")
                        dec_run = subprocess.run(
                            [
                                java_bin,
                                "-cp",
                                str(classes_dir),
                                "org.automatest.chaoscontrol.A2AStreamWireDriver",
                                "viewer_decrypt",
                                str(frame_file),
                                e2ee_key_b64,
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=30,
                        )
                        self.assertEqual(dec_run.returncode, 0, f"JDK decrypt failed:\n{dec_run.stderr}")
                        self.assertIn("VIEWER_DECRYPTED:A2A_LIVE_FRAME_BYTES_OK", dec_run.stdout)

                        # 6. phone sends JDK-signed stream.input -> routed cleanly to peerb
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bundle["input"]).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        in_ack = await _ws_read_json(r_phone)
                        self.assertTrue(in_ack.get("ok"), in_ack)
                        self.assertTrue(in_ack.get("routed"), in_ack)
                        fwd_in = await _ws_read_json(r_peerb)
                        self.assertEqual(fwd_in["type"], "stream.input")
                        self.assertEqual(fwd_in["action"], "tap")

                        # 7. BLOCKER-3 regression: SPKI-pinned paired host target dev-android-<spki12>
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bundle["spki_host_start"]).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        spki_start_ack = await _ws_read_json(r_phone)
                        self.assertTrue(spki_start_ack.get("ok"), spki_start_ack)
                        fwd_spki_start = await _ws_read_json(r_peerb)
                        self.assertEqual(fwd_spki_start["host_device_id"], "dev-android-aabbccddeeff")
                        spki_reply = {
                            "type": "stream.status",
                            "src_device_id": "dev-android-aabbccddeeff",
                            "dst_device_id": "phone",
                            "host_device_id": "dev-android-aabbccddeeff",
                            "payload": {"ok": True, "state": "STREAMING_ZERO_BFRAME"},
                        }
                        w_peerb.write(_make_ws_frame(0x1, json.dumps(spki_reply).encode("utf-8"), masked=True))
                        await w_peerb.drain()
                        spki_reply_ack = await _ws_read_json(r_peerb)
                        self.assertTrue(spki_reply_ack.get("ok"), spki_reply_ack)
                        phone_got_spki_status = await _ws_read_json(r_phone)
                        self.assertEqual(phone_got_spki_status["host_device_id"], "dev-android-aabbccddeeff")

                        # 8. Negative security checks:
                        #    (a) peerb spoofing src_device_id="phone" MUST fail ERR_SENDER_IDENTITY_SPOOFED
                        spoof_msg = {
                            "type": "stream.status",
                            "src_device_id": "phone",
                            "host_device_id": "peerb",
                        }
                        w_peerb.write(_make_ws_frame(0x1, json.dumps(spoof_msg).encode("utf-8"), masked=True))
                        await w_peerb.drain()
                        spoof_ack = await _ws_read_json(r_peerb)
                        self.assertFalse(spoof_ack.get("ok", True))
                        self.assertEqual(spoof_ack.get("error_code"), "ERR_SENDER_IDENTITY_SPOOFED")

                        #    (b) viewer phone emitting stream.frame for host peerb MUST fail ERR_NOT_STREAM_HOST
                        fake_frame = {
                            "type": "stream.frame",
                            "src_device_id": "phone",
                            "host_device_id": "peerb",
                            "payload": {"state": "STREAMING_ZERO_BFRAME"},
                        }
                        w_phone.write(_make_ws_frame(0x1, json.dumps(fake_frame).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        fake_frame_ack = await _ws_read_json(r_phone)
                        self.assertFalse(fake_frame_ack.get("ok", True))
                        self.assertEqual(fake_frame_ack.get("error_code"), "ERR_NOT_STREAM_HOST")

                        #    (c) unsolicited stream.status to non-viewer workstation MUST NOT be forwarded
                        unsol_status = {
                            "type": "stream.status",
                            "src_device_id": "peerb",
                            "dst_device_id": "workstation",
                            "host_device_id": "peerb",
                            "payload": {"ok": False, "error_code": "UNSOLICITED"},
                        }
                        w_peerb.write(_make_ws_frame(0x1, json.dumps(unsol_status).encode("utf-8"), masked=True))
                        await w_peerb.drain()
                        _unsol_ack = await _ws_read_json(r_peerb)
                        self.assertTrue(_unsol_ack.get("ok"))
                        with self.assertRaises(asyncio.TimeoutError):
                            await _ws_read_json(r_desk, timeout=0.15)

                        # 9. Clean stream.stop
                        w_phone.write(_make_ws_frame(0x1, json.dumps(bundle["stop"]).encode("utf-8"), masked=True))
                        await w_phone.drain()
                        stop_ack = await _ws_read_json(r_phone)
                        self.assertTrue(stop_ack.get("ok"), stop_ack)
                        fwd_stop = await _ws_read_json(r_peerb)
                        self.assertEqual(fwd_stop["type"], "stream.stop")
                    finally:
                        for w in (w_desk, w_phone, w_peerb):
                            if w is not None:
                                w.close()
                        server.close()
                        await server.wait_closed()

            asyncio.run(_run_e2e())

    def test_android_wiring_and_preserved_pr_invariants(self) -> None:
        mirror_src = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        relay_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        main_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")

        # Canonical targetHost wired in all 3 Android call sites
        self.assertIn("ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost", main_src)
        self.assertIn("ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost", mirror_src)
        self.assertIn("ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost", relay_src)
        self.assertIn("OwnerPolicy.parseStreamDisplayIdForAndroidHost", relay_src)

        # Card 4 Audit Log wired in LiveScreenMirrorActivity, ChaosRelayService, MainActivity
        self.assertIn("ShizukuBridgeManager.get(this).appendLog(", mirror_src)
        self.assertIn("AuditLogBuffer.formatRedactedThrowable", mirror_src)
        self.assertIn("AuditLogBuffer.formatRedactedThrowable", relay_src)
        self.assertIn("AuditLogBuffer.formatRedactedThrowable", main_src)
        self.assertIn("MultiTransportFailover.redactSensitive", mirror_src)
        self.assertIn("MultiTransportFailover.redactSensitive", relay_src)
        self.assertIn("MultiTransportFailover.redactSensitive", main_src)

        # Preserve PR #387 NO-FLAG_SECURE + two-finger pan/zoom
        self.assertNotIn("FLAG_SECURE", mirror_src.split("private void buildUi()")[0])
        self.assertIn("updateTwoFingerCentroid", mirror_src)
        self.assertIn("MirrorViewportMath", mirror_src)

        # Preserve PR #392 4-phase Refresh UX + Doze card
        self.assertIn("CaliberAsyncAction", main_src)
        self.assertIn("DozeExemptionPolicy", main_src)


if __name__ == "__main__":
    unittest.main()
