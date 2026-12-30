#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 behavioral tests for Epic #358 (boot receiver, NetworkCallback wake,
durable ChaosConfigStore, MultiTransportFailover/CCB1, redacted banners) and
Epic #356 WS3 (strict target_nickname v2/v3, subslot_device_id, multi-mobile fleet UI).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from security import chaos_crypto as cc  # noqa: E402

ANDROID_DIR = _ROOT / "android-app" / "src" / "main"
JAVA_DIR = ANDROID_DIR / "java" / "org" / "automatest" / "chaoscontrol"
MANIFEST_PATH = ANDROID_DIR / "AndroidManifest.xml"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _encode_ccb1_beacon(
    payload: dict,
    e2ee_master_key: bytes,
    owner_hash: str,
    nonce: bytes | None = None,
) -> str:
    owner_lower = owner_hash.strip().lower()
    prk = hmac.new(b"ChaosControl-CCB1-Beacon-v1", e2ee_master_key, hashlib.sha256).digest()
    info = f"CCB1|key|{owner_lower}".encode("utf-8")
    aes_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    aad = f"CCB1|{owner_lower}".encode("utf-8")
    if nonce is None:
        nonce = os.urandom(12)
    pt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct, tag = cc.aes256_gcm_encrypt(aes_key, nonce, pt, aad)
    return "CCB1." + base64.urlsafe_b64encode(nonce + ct + tag).rstrip(b"=").decode("ascii")


def _write_stubs(stubs_dir: Path) -> list[Path]:
    stub_files: dict[str, str] = {
        "android/content/BroadcastReceiver.java": (
            "package android.content;\n"
            "public abstract class BroadcastReceiver {\n"
            "    public abstract void onReceive(Context context, Intent intent);\n"
            "}\n"
        ),
        "android/content/SharedPreferences.java": (
            "package android.content;\n"
            "public interface SharedPreferences {\n"
            "    interface Editor {\n"
            "        Editor putString(String key, String value);\n"
            "        Editor putBoolean(String key, boolean value);\n"
            "        Editor putLong(String key, long value);\n"
            "        void apply();\n"
            "    }\n"
            "    String getString(String key, String defValue);\n"
            "    boolean getBoolean(String key, boolean defValue);\n"
            "    long getLong(String key, long defValue);\n"
            "    Editor edit();\n"
            "}\n"
        ),
        "android/content/Context.java": (
            "package android.content;\n"
            "public abstract class Context {\n"
            "    public static final int MODE_PRIVATE = 0;\n"
            "    public Context getApplicationContext() { return this; }\n"
            "    public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
            "    public ComponentName startForegroundService(Intent service) { return null; }\n"
            "}\n"
        ),
        "android/content/ComponentName.java": (
            "package android.content;\n"
            "public class ComponentName {}\n"
        ),
        "android/content/Intent.java": (
            "package android.content;\n"
            "public class Intent {\n"
            "    public static final String ACTION_MY_PACKAGE_REPLACED = \"android.intent.action.MY_PACKAGE_REPLACED\";\n"
            "    public static final String ACTION_BOOT_COMPLETED = \"android.intent.action.BOOT_COMPLETED\";\n"
            "    private String action;\n"
            "    public Intent() {}\n"
            "    public Intent(Context packageContext, Class<?> cls) {}\n"
            "    public String getAction() { return action; }\n"
            "    public Intent setAction(String action) { this.action = action; return this; }\n"
            "}\n"
        ),
        "android/util/Log.java": (
            "package android.util;\n"
            "public final class Log {\n"
            "    public static int w(String tag, String msg) { return 0; }\n"
            "}\n"
        ),
        "org/json/JSONException.java": (
            "package org.json;\n"
            "public class JSONException extends Exception {\n"
            "    public JSONException(String message) { super(message); }\n"
            "}\n"
        ),
        "org/json/JSONArray.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONArray {\n"
            "    private final List<Object> items = new ArrayList<>();\n"
            "    public JSONArray() {}\n"
            "    public JSONArray(String raw) throws JSONException {\n"
            "        Object p = MiniJsonCodec.parse(raw);\n"
            "        if (!(p instanceof List)) throw new JSONException(\"not array\");\n"
            "        for (Object x : (List<?>) p) items.add(MiniJsonCodec.wrap(x));\n"
            "    }\n"
            "    public int length() { return items.size(); }\n"
            "    public JSONArray put(Object v) { items.add(v); return this; }\n"
            "    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }\n"
            "    public JSONObject optJSONObject(int i) {\n"
            "        Object v = opt(i); return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
            "    }\n"
            "    public JSONObject getJSONObject(int i) throws JSONException {\n"
            "        JSONObject o = optJSONObject(i); if (o == null) throw new JSONException(\"not obj\"); return o;\n"
            "    }\n"
            "    public String optString(int i, String d) {\n"
            "        Object v = opt(i); return v == null ? d : String.valueOf(v);\n"
            "    }\n"
            "    @Override public String toString() { return MiniJsonCodec.stringify(items); }\n"
            "}\n"
        ),
        "org/json/JSONObject.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "    private final Map<String, Object> map = new LinkedHashMap<>();\n"
            "    public JSONObject() {}\n"
            "    @SuppressWarnings(\"unchecked\")\n"
            "    public JSONObject(String raw) throws JSONException {\n"
            "        Object p = MiniJsonCodec.parse(raw);\n"
            "        if (!(p instanceof Map)) throw new JSONException(\"not object\");\n"
            "        for (Map.Entry<String, Object> e : ((Map<String, Object>) p).entrySet()) {\n"
            "            map.put(e.getKey(), MiniJsonCodec.wrap(e.getValue()));\n"
            "        }\n"
            "    }\n"
            "    public boolean has(String k) { return map.containsKey(k); }\n"
            "    public boolean isNull(String k) { return map.get(k) == null; }\n"
            "    public Iterator<String> keys() { return map.keySet().iterator(); }\n"
            "    public Object opt(String k) { return map.get(k); }\n"
            "    public Object get(String k) throws JSONException {\n"
            "        if (!map.containsKey(k)) throw new JSONException(\"missing: \" + k); return map.get(k);\n"
            "    }\n"
            "    public String getString(String k) throws JSONException { return String.valueOf(get(k)); }\n"
            "    public String optString(String k) { return optString(k, \"\"); }\n"
            "    public String optString(String k, String d) {\n"
            "        Object v = map.get(k); return v == null ? d : String.valueOf(v);\n"
            "    }\n"
            "    public long getLong(String k) throws JSONException { return ((Number) get(k)).longValue(); }\n"
            "    public long optLong(String k, long d) {\n"
            "        Object v = map.get(k); return (v instanceof Number) ? ((Number) v).longValue() : d;\n"
            "    }\n"
            "    public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
            "    public boolean optBoolean(String k, boolean d) {\n"
            "        Object v = map.get(k); return (v instanceof Boolean) ? (Boolean) v : d;\n"
            "    }\n"
            "    public JSONArray optJSONArray(String k) {\n"
            "        Object v = map.get(k); return (v instanceof JSONArray) ? (JSONArray) v : null;\n"
            "    }\n"
            "    public JSONArray getJSONArray(String k) throws JSONException {\n"
            "        JSONArray a = optJSONArray(k); if (a == null) throw new JSONException(\"not arr\"); return a;\n"
            "    }\n"
            "    public JSONObject optJSONObject(String k) {\n"
            "        Object v = map.get(k); return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
            "    }\n"
            "    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }\n"
            "    public JSONObject put(String k, boolean v) throws JSONException { map.put(k, v); return this; }\n"
            "    public JSONObject put(String k, int v) throws JSONException { map.put(k, v); return this; }\n"
            "    public JSONObject put(String k, long v) throws JSONException { map.put(k, v); return this; }\n"
            "    @Override public String toString() { return MiniJsonCodec.stringify(map); }\n"
            "}\n"
        ),
        "org/json/MiniJsonCodec.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "final class MiniJsonCodec {\n"
            "    private final String s; private int i = 0;\n"
            "    private MiniJsonCodec(String s) { this.s = s; }\n"
            "    static Object parse(String raw) throws JSONException {\n"
            "        try { MiniJsonCodec p = new MiniJsonCodec(raw); return p.val(); }\n"
            "        catch (RuntimeException e) { throw new JSONException(e.getMessage()); }\n"
            "    }\n"
            "    @SuppressWarnings(\"unchecked\")\n"
            "    static Object wrap(Object x) throws JSONException {\n"
            "        if (x instanceof Map) {\n"
            "            JSONObject o = new JSONObject();\n"
            "            for (Map.Entry<String, Object> e : ((Map<String, Object>) x).entrySet()) o.put(e.getKey(), wrap(e.getValue()));\n"
            "            return o;\n"
            "        }\n"
            "        if (x instanceof List) {\n"
            "            JSONArray a = new JSONArray();\n"
            "            for (Object e : (List<?>) x) a.put(wrap(e));\n"
            "            return a;\n"
            "        }\n"
            "        return x;\n"
            "    }\n"
            "    private void ws() { while (i < s.length() && \" \\t\\r\\n\".indexOf(s.charAt(i)) >= 0) i++; }\n"
            "    private Object val() {\n"
            "        ws(); char c = s.charAt(i);\n"
            "        if (c == '{') return obj();\n"
            "        if (c == '[') return arr();\n"
            "        if (c == '\"') return str();\n"
            "        if (s.startsWith(\"true\", i)) { i += 4; return Boolean.TRUE; }\n"
            "        if (s.startsWith(\"false\", i)) { i += 5; return Boolean.FALSE; }\n"
            "        if (s.startsWith(\"null\", i)) { i += 4; return null; }\n"
            "        int st = i; if (c == '-') i++;\n"
            "        while (i < s.length() && Character.isDigit(s.charAt(i))) i++;\n"
            "        if (i < s.length() && s.charAt(i) == '.') { i++; while (i < s.length() && Character.isDigit(s.charAt(i))) i++; return Double.valueOf(s.substring(st, i)); }\n"
            "        return Long.valueOf(s.substring(st, i));\n"
            "    }\n"
            "    private Map<String, Object> obj() {\n"
            "        i++; Map<String, Object> m = new LinkedHashMap<>(); ws();\n"
            "        if (s.charAt(i) == '}') { i++; return m; }\n"
            "        while (true) {\n"
            "            ws(); String k = str(); ws(); i++; m.put(k, val()); ws();\n"
            "            char n = s.charAt(i++); if (n == '}') return m;\n"
            "        }\n"
            "    }\n"
            "    private List<Object> arr() {\n"
            "        i++; List<Object> l = new ArrayList<>(); ws();\n"
            "        if (s.charAt(i) == ']') { i++; return l; }\n"
            "        while (true) {\n"
            "            l.add(val()); ws(); char n = s.charAt(i++); if (n == ']') return l;\n"
            "        }\n"
            "    }\n"
            "    private String str() {\n"
            "        i++; StringBuilder sb = new StringBuilder();\n"
            "        while (true) {\n"
            "            char c = s.charAt(i++); if (c == '\"') return sb.toString();\n"
            "            if (c == '\\\\') {\n"
            "                char e = s.charAt(i++);\n"
            "                if (e == 'u') { sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; }\n"
            "                else if (e == 'n') sb.append('\\n'); else if (e == 'r') sb.append('\\r'); else if (e == 't') sb.append('\\t');\n"
            "                else sb.append(e);\n"
            "            } else sb.append(c);\n"
            "        }\n"
            "    }\n"
            "    static String stringify(Object v) {\n"
            "        if (v == null) return \"null\";\n"
            "        if (v instanceof JSONObject || v instanceof JSONArray) return v.toString();\n"
            "        if (v instanceof Boolean || v instanceof Number) return String.valueOf(v);\n"
            "        if (v instanceof String) {\n"
            "            String t = (String) v; StringBuilder sb = new StringBuilder(\"\\\"\");\n"
            "            for (int k = 0; k < t.length(); k++) {\n"
            "                char c = t.charAt(k);\n"
            "                if (c == '\"' || c == '\\\\') sb.append('\\\\').append(c);\n"
            "                else if (c == '\\n') sb.append(\"\\\\n\"); else if (c == '\\r') sb.append(\"\\\\r\"); else if (c == '\\t') sb.append(\"\\\\t\");\n"
            "                else sb.append(c);\n"
            "            }\n"
            "            return sb.append('\"').toString();\n"
            "        }\n"
            "        if (v instanceof Map) {\n"
            "            StringBuilder sb = new StringBuilder(\"{\"); boolean first = true;\n"
            "            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {\n"
            "                if (!first) sb.append(','); first = false;\n"
            "                sb.append(stringify(String.valueOf(e.getKey()))).append(':').append(stringify(e.getValue()));\n"
            "            }\n"
            "            return sb.append('}').toString();\n"
            "        }\n"
            "        if (v instanceof List) {\n"
            "            StringBuilder sb = new StringBuilder(\"[\"); boolean first = true;\n"
            "            for (Object e : (List<?>) v) { if (!first) sb.append(','); first = false; sb.append(stringify(e)); }\n"
            "            return sb.append(']').toString();\n"
            "        }\n"
            "        return stringify(String.valueOf(v));\n"
            "    }\n"
            "}\n"
        ),
        "org/automatest/chaoscontrol/ChaosRelayService.java": (
            "package org.automatest.chaoscontrol;\n"
            "public final class ChaosRelayService {\n"
            "    static final String ACTION_START = \"org.automatest.chaoscontrol.START_RELAY\";\n"
            "}\n"
        ),
    }
    paths: list[Path] = []
    for rel, content in stub_files.items():
        fp = stubs_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        paths.append(fp)
    return paths


class AndroidBootFailoverDurabilityAndMultiMobileTests(unittest.TestCase):
    def test_01_manifest_boot_completed_and_security_attributes(self) -> None:
        root = ET.fromstring(MANIFEST_PATH.read_text(encoding="utf-8"))
        perms = [el.attrib.get(f"{ANDROID_NS}name") for el in root.findall("uses-permission")]
        self.assertIn("android.permission.RECEIVE_BOOT_COMPLETED", perms)

        app = root.find("application")
        self.assertIsNotNone(app)
        receivers = [r for r in app.findall("receiver") if r.attrib.get(f"{ANDROID_NS}name") == ".PackageReplacedReceiver"]
        self.assertEqual(len(receivers), 1)
        rec = receivers[0]
        self.assertEqual(rec.attrib.get(f"{ANDROID_NS}enabled"), "true")
        self.assertEqual(rec.attrib.get(f"{ANDROID_NS}exported"), "false")

        actions = [a.attrib.get(f"{ANDROID_NS}name") for a in rec.findall("intent-filter/action")]
        self.assertIn("android.intent.action.MY_PACKAGE_REPLACED", actions)
        self.assertIn("android.intent.action.BOOT_COMPLETED", actions)

    def test_02_source_contracts_ws05_358_and_356(self) -> None:
        ws_src = (JAVA_DIR / "Rfc6455TlsWebSocket.java").read_text(encoding="utf-8")
        self.assertIn('params.setEndpointIdentificationAlgorithm("HTTPS")', ws_src)
        self.assertIn("if (!isLoopback && (!isIpLiteral || !hasExplicitSpkiPin))", ws_src)
        self.assertNotIn("import android.", ws_src)
        self.assertNotIn("import org.json.", ws_src)

        mtf_src = (JAVA_DIR / "MultiTransportFailover.java").read_text(encoding="utf-8")
        self.assertNotIn("import android.", mtf_src)
        self.assertNotIn("import rikka.", mtf_src)
        self.assertNotIn("import org.json.", mtf_src)
        self.assertIn("AndroidCAStore", mtf_src)
        self.assertIn("SealedConfig.isRelaySpkiAllowed", mtf_src)

        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("registerDefaultNetworkCallback", svc_src)
        self.assertIn("unregisterNetworkCallback", svc_src)
        self.assertIn("reconnectState.onNetworkFingerprintChanged(", svc_src)
        self.assertIn("reconnectState.consumeNetworkWake()", svc_src)
        self.assertIn("ChaosConfigStore.isTransientKeystoreError", svc_src)
        self.assertIn("MultiTransportFailover.buildCandidates", svc_src)
        self.assertIn("MultiTransportFailover.buildPinnedSslSocketFactory", svc_src)
        self.assertIn("subslot_device_id", svc_src)
        self.assertIn("mgr.setTransportStatus", svc_src)

        mgr_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("activeTransport()", mgr_src)
        self.assertIn("transportBanner()", mgr_src)
        self.assertIn("setTransportStatus(", mgr_src)

        act_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("transportBannerView", act_src)
        self.assertIn("named_devices", act_src)
        self.assertIn("isSelfMobileSnapshotEntry", act_src)

    def test_03_jdk17_behavioral_suite_boot_durability_failover_ccb1_and_envelopes(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac is required for JDK 17 behavioral tests")
        self.assertIsNotNone(java, "java is required for JDK 17 behavioral tests")

        with tempfile.TemporaryDirectory(prefix="cc-jdk-358-356-") as td:
            tmp = Path(td)
            vault = cc.generate_owner_vault(tmp / "vault", owner_identifier="owner@example.com")
            dev_spki = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])
            now_ms = 1_760_000_000_000

            beacon_payload = {
                "v": 1,
                "ts_ms": now_ms - 5_000,
                "ttl_ms": 120_000,
                "transports": [
                    {"kind": "lan", "ws_url": "wss://192.168.1.25:8765/ws", "priority": 5, "spki_pin_sha256": "a" * 64},
                    {"kind": "tunnel", "ws_url": "wss://tunnel.example.org/ws", "priority": 2},
                    {"kind": "relay", "ws_url": "wss://relay.example.com/ws", "priority": 1},
                ],
            }
            valid_beacon = _encode_ccb1_beacon(beacon_payload, vault["e2ee_master_key"], vault["owner_hash"])
            expired_beacon = _encode_ccb1_beacon(
                {**beacon_payload, "ts_ms": now_ms - 200_000, "ttl_ms": 60_000},
                vault["e2ee_master_key"],
                vault["owner_hash"],
            )
            future_beacon = _encode_ccb1_beacon(
                {**beacon_payload, "ts_ms": now_ms + 120_000, "ttl_ms": 60_000},
                vault["e2ee_master_key"],
                vault["owner_hash"],
            )
            unsafe_url_beacon = _encode_ccb1_beacon(
                {
                    "v": 1,
                    "ts_ms": now_ms,
                    "ttl_ms": 60_000,
                    "transports": [{"kind": "lan", "ws_url": "ws://192.168.1.25:8765/ws"}],
                },
                vault["e2ee_master_key"],
                vault["owner_hash"],
            )

            v3_match = cc.seal_task_envelope_v3(
                {"task_id": "v3-ok", "steps": [{"cmd": "ping"}]},
                vault,
                target_nickname="oneplus13",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                seq=1,
                now_ms=now_ms,
            )
            v3_mismatch = cc.seal_task_envelope_v3(
                {"task_id": "v3-bad", "steps": [{"cmd": "ping"}]},
                vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                seq=2,
                now_ms=now_ms,
            )

            v2_legacy = cc.seal_task_envelope(
                {"cmd": "ping"},
                vault,
                task_id="v2-legacy",
                seq=1,
                now_ms=now_ms,
            )
            v2_inner_mismatch = cc.seal_task_envelope(
                {"cmd": "ping", "target_nickname": "phone"},
                vault,
                task_id="v2-inner-bad",
                seq=2,
                now_ms=now_ms,
            )
            v2_inner_match = cc.seal_task_envelope(
                {"cmd": "ping", "target_nickname": "oneplus13"},
                vault,
                task_id="v2-inner-ok",
                seq=3,
                now_ms=now_ms,
            )
            v2_outer_mismatch = dict(v2_legacy, target_nickname="phone")
            v2_outer_only_unauth = dict(v2_legacy, target_nickname="oneplus13")
            v2_outer_match = dict(v2_inner_match, target_nickname="oneplus13")

            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
            stub_paths = _write_stubs(stubs_dir)

            harness = tmp / "TestHarness358And356.java"
            harness.write_text(
                r"""package org.automatest.chaoscontrol;

import android.content.SharedPreferences;
import org.json.JSONObject;
import java.net.SocketTimeoutException;
import java.security.KeyStoreException;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLHandshakeException;

public final class TestHarness358And356 {
    static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> data = new HashMap<>();
        boolean throwOnRead = false;
        @Override public String getString(String key, String def) {
            if (throwOnRead) throw new RuntimeException("KeyStore temporarily locked");
            Object v = data.get(key); return v instanceof String ? (String) v : def;
        }
        @Override public boolean getBoolean(String key, boolean def) {
            if (throwOnRead) throw new RuntimeException("KeyStore temporarily locked");
            Object v = data.get(key); return v instanceof Boolean ? (Boolean) v : def;
        }
        @Override public long getLong(String key, long def) {
            if (throwOnRead) throw new RuntimeException("KeyStore temporarily locked");
            Object v = data.get(key); return v instanceof Long ? (Long) v : def;
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> pending = new HashMap<>();
                @Override public Editor putString(String k, String v) { pending.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { pending.put(k, v); return this; }
                @Override public Editor putLong(String k, long v) { pending.put(k, v); return this; }
                @Override public void apply() { data.putAll(pending); }
            };
        }
    }

    static void eq(Object a, Object b, String msg) {
        if (!Objects.equals(a, b)) throw new AssertionError(msg + ": expected=" + a + " actual=" + b);
    }
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(hex.substring(i*2, i*2+2), 16);
        return out;
    }

    public static void main(String[] args) throws Exception {
        String validSec = "0123456789abcdef0123456789abcdef";
        long nowMs = Long.parseLong(args[0]);
        byte[] e2eeKey = hexToBytes(args[1]);
        String ownerHash = args[2];
        String ownerSpki = args[3];
        String devSpki = args[4];
        String validBeacon = args[5];
        String expiredBeacon = args[6];
        String futureBeacon = args[7];
        String unsafeBeacon = args[8];
        String v3MatchJson = args[9];
        String v3MismatchJson = args[10];
        String v2LegacyJson = args[11];
        String v2InnerMismatchJson = args[12];
        String v2InnerMatchJson = args[13];
        String v2OuterMismatchJson = args[14];
        String v2OuterMatchJson = args[15];

        // 1. PackageReplacedReceiver: BOOT_COMPLETED & MY_PACKAGE_REPLACED
        check(PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.MY_PACKAGE_REPLACED", true, true, true,
                "wss://relay.example.com/ws", validSec), "MY_PACKAGE_REPLACED valid");
        check(PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, true, true,
                "wss://relay.example.com/ws", validSec), "BOOT_COMPLETED valid");
        check(PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, true, true,
                "", "wss://tunnel.example.org/ws", "", validSec), "BOOT_COMPLETED tunnel-only valid");
        check(PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, true, true,
                "", "", "wss://192.168.1.25:8765/ws", validSec), "BOOT_COMPLETED lan-only valid");
        check(!PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.USER_PRESENT", true, true, true,
                "wss://relay.example.com/ws", validSec), "unknown action rejected");
        check(!PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", false, true, true,
                "wss://relay.example.com/ws", validSec), "unsealed mode rejected");
        check(!PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, false, true,
                "wss://relay.example.com/ws", validSec), "invalid sealed rejected");
        check(!PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, true, false,
                "wss://relay.example.com/ws", validSec), "relayEnabled=false rejected");
        check(!PackageReplacedReceiver.shouldRestartRelay(
                "android.intent.action.BOOT_COMPLETED", true, true, true,
                "ws://evil.example.com/ws", "", "", validSec), "cleartext non-loopback rejected");

        // 2. RelayReconnectStateMachine: onNetworkChanged wakes waiting backoff and resets attempt
        RelayReconnectStateMachine sm = new RelayReconnectStateMachine();
        check(sm.onNetworkChanged() == null, "stopped returns null");
        check(sm.consumeAttemptReset(), "stopped still sets attempt reset flag");

        RelayReconnectStateMachine.StartDecision sd = sm.onActionStart(true, 1);
        CountDownLatch waiting = new CountDownLatch(1);
        CountDownLatch neverSignaled = new CountDownLatch(1);
        AtomicBoolean wokeWithReset = new AtomicBoolean(false);
        Thread waiter = new Thread(() -> {
            waiting.countDown();
            try {
                neverSignaled.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                if (sm.consumeNetworkWake() && sm.consumeAttemptReset()) {
                    wokeWithReset.set(true);
                }
            }
        });
        check(sm.onLoopThreadCreated(waiter, sd.loopGen), "loop thread registered");
        waiter.start();
        check(waiting.await(2, TimeUnit.SECONDS), "waiter started");
        Object wakeTarget = sm.onNetworkChanged();
        eq(waiter, wakeTarget, "onNetworkChanged returns waiting thread");
        ((Thread) wakeTarget).interrupt();
        waiter.join(2_000L);
        check(wokeWithReset.get(), "waiter woke with networkWake and attemptReset");

        // When authed, onNetworkChanged returns null (does not kill healthy socket)
        Object sock = new Object();
        check(sm.onSocketCreated(waiter, sock), "socket created");
        sm.onAuthed(sock, sd.explicitReconnectGen);
        check(sm.onNetworkChanged() == null, "authed socket not interrupted");
        check(sm.isAttemptResetPending(), "authed still marks attemptReset for future drop");

        // 3. ChaosConfigStore: synchronous cold-restart durability + transient Keystore guard
        MemPrefs prefs = new MemPrefs();
        ChaosConfigStore store1 = new ChaosConfigStore(prefs);
        store1.updateConnection("wss://relay.example.com/ws", validSec, args[1], false);
        store1.setRelayEnabled(true);
        store1.setPaused(true);
        store1.setNotificationsEnabled(false);
        store1.setThemeMode("dark");
        store1.setBlockedPackages(Arrays.asList("com.bank.app", "com.wallet.app"));
        store1.updateV3DeviceIdentity("oneplus13", devSpki);
        store1.updateFailoverTransports("wss://tunnel.example.org/ws", "wss://192.168.1.25:8765/ws", validBeacon);
        store1.setSubslotDeviceId("subslot-op13");
        store1.setLastTransportBanner("Connected \u00b7 LAN");

        ChaosConfigStore store2 = new ChaosConfigStore(prefs);
        eq("wss://relay.example.com/ws", store2.wsUrl(), "wsUrl persisted");
        eq("wss://tunnel.example.org/ws", store2.tunnelWsUrl(), "tunnelWsUrl persisted");
        eq("wss://192.168.1.25:8765/ws", store2.lanWsUrl(), "lanWsUrl persisted");
        eq(validBeacon, store2.ccb1Beacon(), "ccb1Beacon persisted");
        eq("subslot-op13", store2.subslotDeviceId(), "subslotDeviceId persisted");
        eq("Connected \u00b7 LAN", store2.lastTransportBanner(), "lastTransportBanner persisted");
        eq("oneplus13", store2.deviceNickname(), "nickname persisted");
        eq(devSpki, store2.deviceSpkiSha256(), "deviceSpki persisted");
        eq(true, store2.isRelayEnabled(), "isRelayEnabled persisted");
        eq(true, store2.isPaused(), "paused persisted");
        eq(false, store2.notificationsEnabled(), "notificationsEnabled persisted");
        eq("dark", store2.themeMode(), "themeMode persisted");
        check(store2.blockedPackages().contains("com.bank.app"), "blockedPackages persisted");

        String partialVault = new JSONObject()
                .put("relay_ws_url", "wss://relay2.example.com/ws")
                .put("relay_secret_hex", validSec)
                .put("tunnel_ws_url", "")
                .toString();
        check(store2.importVaultJson(partialVault), "partial vault import ok");
        eq("wss://relay2.example.com/ws", store2.wsUrl(), "wsUrl updated");
        eq("wss://tunnel.example.org/ws", store2.tunnelWsUrl(), "absent/empty tunnelWsUrl preserved");
        eq("wss://192.168.1.25:8765/ws", store2.lanWsUrl(), "absent lanWsUrl preserved");
        eq("subslot-op13", store2.subslotDeviceId(), "absent subslotDeviceId preserved");

        check(ChaosConfigStore.isTransientKeystoreError(new KeyStoreException("locked")), "KeyStoreException transient");
        check(ChaosConfigStore.isTransientKeystoreError(new RuntimeException("User not authenticated")), "msg transient");
        check(!ChaosConfigStore.isTransientKeystoreError(new IllegalArgumentException("bad url")), "unrelated not transient");
        prefs.throwOnRead = true;
        ChaosConfigStore lockedStore = new ChaosConfigStore(prefs);
        eq("", lockedStore.wsUrl(), "locked read safe");
        prefs.throwOnRead = false;
        eq("wss://relay2.example.com/ws", prefs.data.get("ws_url"), "vault not wiped on transient read error");
        eq(validSec, prefs.data.get("secret_hex"), "secret not wiped on transient read error");

        // 4. MultiTransportFailover: CCB1 decode, failover order, redacted banners, SPKI factory
        MultiTransportFailover.DecodedBeacon dec =
                MultiTransportFailover.decodeCcb1Beacon(validBeacon, e2eeKey, ownerHash, nowMs);
        eq(1, dec.version, "CCB1 v==1");
        eq(3, dec.candidates.size(), "CCB1 3 transports");
        eq("lan", dec.candidates.get(0).kind, "order[0]=lan");
        eq("tunnel", dec.candidates.get(1).kind, "order[1]=tunnel");
        eq("relay", dec.candidates.get(2).kind, "order[2]=relay");
        eq("a".repeat(64), dec.candidates.get(0).spkiPinSha256, "lan spki pin parsed");

        for (String bad : new String[]{expiredBeacon, futureBeacon, unsafeBeacon}) {
            boolean threw = false;
            try { MultiTransportFailover.decodeCcb1Beacon(bad, e2eeKey, ownerHash, nowMs); }
            catch (SecurityException se) { threw = true; }
            check(threw, "invalid/expired/unsafe beacon rejected");
        }

        List<MultiTransportFailover.Candidate> cands = MultiTransportFailover.buildCandidates(
                "wss://relay.example.com/ws", "wss://tunnel.example.org/ws", "wss://192.168.1.25:8765/ws",
                expiredBeacon, e2eeKey, ownerHash, nowMs);
        eq(3, cands.size(), "expired beacon ignored cleanly");
        List<MultiTransportFailover.Candidate> mergedCands = MultiTransportFailover.buildCandidates(
                "wss://relay.example.com/ws", "wss://tunnel.example.org/ws", "wss://192.168.1.25:8765/ws",
                validBeacon, e2eeKey, ownerHash, nowMs);
        MultiTransportFailover.Candidate mergedLan = null;
        for (MultiTransportFailover.Candidate mc : mergedCands) {
            if ("wss://192.168.1.25:8765/ws".equals(mc.wsUrl)) mergedLan = mc;
        }
        check(mergedLan != null && "a".repeat(64).equals(mergedLan.spkiPinSha256),
                "duplicate wsUrl must preserve CCB1 beacon SPKI pin");
        eq("lan", MultiTransportFailover.selectNext(cands, 0).kind, "select 0 = lan");
        eq("tunnel", MultiTransportFailover.selectNext(cands, 1).kind, "select 1 = tunnel");
        eq("relay", MultiTransportFailover.selectNext(cands, 2).kind, "select 2 = relay");
        eq("lan", MultiTransportFailover.selectNext(cands, 3).kind, "select 3 wraps to lan");

        eq("Connected \u00b7 LAN",
                MultiTransportFailover.formatBanner("CONNECTED", "lan", null, null, null), "connected LAN banner");
        eq("Relay TCP timeout \u00b7 trying Tunnel",
                MultiTransportFailover.formatBanner("RECONNECTING", "relay", "relay",
                        MultiTransportFailover.classifyThrowable(new SocketTimeoutException("connect wss://192.168.1.25:8765")),
                        "tunnel"),
                "relay timeout trying tunnel banner");
        eq("Tunnel TLS error \u00b7 trying LAN",
                MultiTransportFailover.formatBanner("RECONNECTING", "tunnel", "tunnel",
                        MultiTransportFailover.classifyThrowable(new SSLHandshakeException("bad cert")),
                        "lan"),
                "tunnel TLS error trying LAN banner");
        eq("Offline \u00b7 Relay TCP timeout",
                MultiTransportFailover.formatBanner("RECONNECTING", "relay", "relay", "TCP timeout", null),
                "offline banner");
        String redacted = MultiTransportFailover.redactSensitive(
                "err wss://relay.example.com/ws 192.168.1.25 " + validSec + " " + validBeacon);
        check(!redacted.contains("relay.example.com") && !redacted.contains("192.168.1.25")
                && !redacted.contains(validSec) && !redacted.contains("CCB1."), "banner strictly redacted: " + redacted);
        check(MultiTransportFailover.buildPinnedSslSocketFactory("b".repeat(64), false) != null, "pinned SSLSocketFactory built");
        boolean badPinThrew = false;
        try { MultiTransportFailover.buildPinnedSslSocketFactory("not-hex", false); }
        catch (SecurityException se) { badPinThrew = true; }
        check(badPinThrew, "bad pin rejected");

        // 5. ChaosEnvelopeVerifier: v3 & v2 strict target_nickname enforcement
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier(ownerHash, ownerSpki, 64);
        JSONObject v3Ok = verifier.verifyAndOpenV3(new JSONObject(v3MatchJson), e2eeKey, "oneplus13", devSpki, nowMs);
        eq("v3-ok", v3Ok.optString("task_id"), "v3 matching oneplus13 accepted");
        boolean v3Rejected = false;
        try {
            verifier.verifyAndOpenV3(new JSONObject(v3MismatchJson), e2eeKey, "oneplus13", devSpki, nowMs);
        } catch (SecurityException se) {
            v3Rejected = se.getMessage().contains("TARGET_DEVICE_MISMATCH");
        }
        check(v3Rejected, "v3 cross-device mismatch rejected");

        JSONObject v2Leg = verifier.openAndVerify(new JSONObject(v2LegacyJson), e2eeKey, "oneplus13", nowMs);
        eq("ping", v2Leg.optString("cmd"), "v2 legacy accepted");

        boolean v2OuterBad = false;
        try {
            verifier.openAndVerify(new JSONObject(v2OuterMismatchJson), e2eeKey, "oneplus13", nowMs);
        } catch (SecurityException se) {
            v2OuterBad = se.getMessage().contains("TARGET_DEVICE_MISMATCH");
        }
        check(v2OuterBad, "v2 outer target_nickname mismatch rejected");

        boolean v2InnerBad = false;
        try {
            verifier.openAndVerify(new JSONObject(v2InnerMismatchJson), e2eeKey, "oneplus13", nowMs);
        } catch (SecurityException se) {
            v2InnerBad = se.getMessage().contains("TARGET_DEVICE_MISMATCH");
        }
        check(v2InnerBad, "v2 inner target_nickname mismatch rejected");

        JSONObject v2InOk = verifier.openAndVerify(new JSONObject(v2InnerMatchJson), e2eeKey, "oneplus13", nowMs);
        eq("oneplus13", v2InOk.optString("target_nickname"), "v2 inner match accepted");

        ChaosEnvelopeVerifier verifier2 = new ChaosEnvelopeVerifier(ownerHash, ownerSpki, 64);
        JSONObject v2OutOk = verifier2.openAndVerify(new JSONObject(v2OuterMatchJson), e2eeKey, "oneplus13", nowMs);
        eq("ping", v2OutOk.optString("cmd"), "v2 authenticated outer+inner match accepted");

        ChaosEnvelopeVerifier verifier3 = new ChaosEnvelopeVerifier(ownerHash, ownerSpki, 64);
        boolean v2UnauthOuterRejected = false;
        try {
            JSONObject unauth = new JSONObject(v2LegacyJson);
            unauth.put("target_nickname", "oneplus13");
            verifier3.openAndVerify(unauth, e2eeKey, "oneplus13", nowMs);
        } catch (SecurityException se) {
            v2UnauthOuterRejected = se.getMessage().contains("TARGET_DEVICE_MISMATCH");
        }
        check(v2UnauthOuterRejected, "v2 unauthenticated outer-only target_nickname must be rejected");

        System.out.println("PASS: ALL JDK 17 BEHAVIORAL ASSERTIONS PASSED");
    }
}
""",
                encoding="utf-8",
            )

            sources = [
                JAVA_DIR / "SealedConfig.java",
                JAVA_DIR / "SealedPairingDefaults.java",
                JAVA_DIR / "SwipeValidator.java",
                JAVA_DIR / "MobileCommandHints.java",
                JAVA_DIR / "ChaosConfigStore.java",
                JAVA_DIR / "PackageReplacedReceiver.java",
                JAVA_DIR / "RelayReconnectStateMachine.java",
                JAVA_DIR / "Rfc6455TlsWebSocket.java",
                JAVA_DIR / "MultiTransportFailover.java",
                JAVA_DIR / "ChaosEnvelopeVerifier.java",
                harness,
            ]
            compile_cmd = [
                javac,
                "--release", "17",
                "-encoding", "UTF-8",
                "-Xlint:-options",
                "-d", str(out_dir),
                *(str(p) for p in stub_paths),
                *(str(p) for p in sources),
            ]
            c_proc = subprocess.run(compile_cmd, capture_output=True, text=True, check=False, timeout=60)
            self.assertEqual(c_proc.returncode, 0, f"javac failed:\n{c_proc.stderr}\n{c_proc.stdout}")

            run_cmd = [
                java,
                "-cp", str(out_dir),
                "org.automatest.chaoscontrol.TestHarness358And356",
                str(now_ms),
                vault["e2ee_master_key"].hex(),
                vault["owner_hash"],
                vault["owner_pub_spki_b64"],
                dev_spki,
                valid_beacon,
                expired_beacon,
                future_beacon,
                unsafe_url_beacon,
                json.dumps(v3_match),
                json.dumps(v3_mismatch),
                json.dumps(v2_legacy),
                json.dumps(v2_inner_mismatch),
                json.dumps(v2_inner_match),
                json.dumps(v2_outer_mismatch),
                json.dumps(v2_outer_match),
            ]
            r_proc = subprocess.run(run_cmd, capture_output=True, text=True, check=False, timeout=60)
            self.assertEqual(r_proc.returncode, 0, f"java failed:\n{r_proc.stderr}\n{r_proc.stdout}")
            self.assertIn("PASS: ALL JDK 17 BEHAVIORAL ASSERTIONS PASSED", r_proc.stdout)


if __name__ == "__main__":
    unittest.main()
