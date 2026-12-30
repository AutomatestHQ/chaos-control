#!/usr/bin/env python3
"""Regression tests for #225: MY_PACKAGE_REPLACED receiver, shared GitHubHostBroker TTL cache, CI gates & SC 1.4.11 note."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import github_broker as gb  # noqa: E402
import shaft_mcp_bridge as bridge  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakePopen:
    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self._stdout = stdout
        self.returncode = returncode
        self.pid = 43210
        self.stdout = None
        self.stderr = None

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        return (self._stdout, "")

    def kill(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


class Pdca225RegressionTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_my_package_replaced_receiver_guards_sealed_and_pref(self) -> None:
        stubs_mod = _load("check_android_stubs_compile_225", "scripts/ci/check_android_stubs_compile.py")
        pkg_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"

        with tempfile.TemporaryDirectory(prefix="cc-mpr-test-") as td:
            tmp = Path(td)
            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
            stub_paths: list[Path] = []
            for rel, content in stubs_mod.STUB_FILES.items():
                if rel == "android/content/Context.java":
                    content = (
                        "package android.content;\n"
                        "public abstract class Context {\n"
                        "    public static final int MODE_PRIVATE = 0;\n"
                        "    public int startFgCalls = 0;\n"
                        "    public Intent lastStarted = null;\n"
                        "    public Context getApplicationContext() { return this; }\n"
                        "    public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
                        "    public ComponentName startForegroundService(Intent service) {\n"
                        "        startFgCalls++; lastStarted = service; return new ComponentName();\n"
                        "    }\n"
                        "}\n"
                    )
                if rel == "android/content/Intent.java":
                    content = (
                        "package android.content;\n"
                        "public class Intent {\n"
                        "    public static final String ACTION_MY_PACKAGE_REPLACED = \"android.intent.action.MY_PACKAGE_REPLACED\";\n"
                        "    private String action;\n"
                        "    public Class<?> targetClass;\n"
                        "    public Intent() {}\n"
                        "    public Intent(Context packageContext, Class<?> cls) { this.targetClass = cls; }\n"
                        "    public String getAction() { return action; }\n"
                        "    public Intent setAction(String action) { this.action = action; return this; }\n"
                        "}\n"
                    )
                if rel == "org/json/JSONObject.java":
                    content = content.replace(
                        "public JSONObject(String raw) throws JSONException {}",
                        (
                            "public JSONObject(String raw) throws JSONException {\n"
                            "        java.util.regex.Matcher m = java.util.regex.Pattern\n"
                            "            .compile(\"\\\"([^\\\"]+)\\\"\\\\s*:\\\\s*\\\"([^\\\"]*)\\\"\").matcher(raw);\n"
                            "        while (m.find()) map.put(m.group(1), m.group(2));\n"
                            "    }"
                        ),
                    )
                fp = stubs_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                stub_paths.append(fp)

            def _compile_and_run(sealed_mode: bool, sealed_placeholder: bool, case_name: str) -> str:
                src_dir = tmp / case_name / "src"
                cls_dir = tmp / case_name / "cls"
                src_dir.mkdir(parents=True)
                cls_dir.mkdir(parents=True)
                sealed_src = (pkg_dir / "SealedConfig.java").read_text(encoding="utf-8")
                if sealed_mode:
                    sealed_src = sealed_src.replace("SEALED_MODE = false;", "SEALED_MODE = true;")
                if not sealed_placeholder:
                    for ph in (
                        "REPLACE_WITH_OWNER_SUB_PBKDF2_SHA256",
                        "REPLACE_WITH_OWNER_ECDSA_SPKI_B64",
                        "REPLACE_WITH_RELAY_SPKI_PIN_SHA256",
                        "REPLACE_WITH_RELAY_NEXT_SPKI_PIN_SHA256",
                        "REPLACE_WITH_QUEUE_FOLDER_HASH",
                    ):
                        sealed_src = sealed_src.replace(ph, "a" * 64)
                (src_dir / "SealedConfig.java").write_text(sealed_src, encoding="utf-8")
                for fname in ("SealedPairingDefaults.java", "ChaosConfigStore.java", "PackageReplacedReceiver.java", "RelayReconnectStateMachine.java"):
                    (src_dir / fname).write_text((pkg_dir / fname).read_text(encoding="utf-8"), encoding="utf-8")

                harness = src_dir / "ReceiverHarness.java"
                harness.write_text(
                    """package org.automatest.chaoscontrol;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import java.util.HashMap;
import java.util.Map;

public final class ReceiverHarness {
    static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> map = new HashMap<>();
        final java.util.List<String> applyOrder = new java.util.ArrayList<>();
        @Override public synchronized String getString(String k, String d) {
            return map.containsKey(k) ? String.valueOf(map.get(k)) : d;
        }
        @Override public synchronized boolean getBoolean(String k, boolean d) {
            return map.containsKey(k) ? (Boolean) map.get(k) : d;
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> staged = new HashMap<>();
                @Override public Editor putString(String k, String v) { staged.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { staged.put(k, v); return this; }
                @Override public void apply() {
                    synchronized (MemPrefs.this) {
                        map.putAll(staged);
                        applyOrder.addAll(staged.keySet());
                    }
                }
            };
        }
    }
    static final class FakeContext extends Context {
        final MemPrefs prefs = new MemPrefs();
        @Override public SharedPreferences getSharedPreferences(String n, int m) { return prefs; }
    }
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        String sec = "0123456789abcdef0123456789abcdef";
        check(!PackageReplacedReceiver.shouldRestartRelay("android.intent.action.AIRPLANE_MODE", true, true, true, "wss://r.example.com/ws", sec), "wrong action");
        check(PackageReplacedReceiver.shouldRestartRelay("android.intent.action.BOOT_COMPLETED", true, true, true, "wss://r.example.com/ws", sec), "boot completed restarts when sealed+enabled");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, false, true, true, "wss://r.example.com/ws", sec), "unsealed");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, false, true, "wss://r.example.com/ws", sec), "invalid seal");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, false, "wss://r.example.com/ws", sec), "pref false");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "http://r.example.com/ws", sec), "http scheme");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "https://r.example.com/ws", sec), "https scheme");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "ws://r.example.com/ws", sec), "non-loopback ws");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "ws://127.0.0.1.evil.com/ws", sec), "spoof loopback");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "ws://user@127.0.0.1:8080/ws", sec), "userinfo");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com/ws\\r\\nX:1", sec), "embedded crlf in url");
        check(!PackageReplacedReceiver.hasValidRelayConfig("ws://[::1]:8443/ws", sec), "ipv6 loopback ws");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://@r.example.com/ws", sec), "empty userinfo");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com/ws#", sec), "empty fragment");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com:65536/ws", sec), "port 65536");
        check(PackageReplacedReceiver.hasValidRelayConfig("WSS://r.example.com/ws", sec), "uppercase WSS scheme");
        check(PackageReplacedReceiver.hasValidRelayConfig("wss://[::1]/ws", sec), "ipv6 wss");
        check(PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com:65535/ws", sec), "port 65535");
        check(PackageReplacedReceiver.hasValidRelayConfig("  ws://localhost:8443/ws  ", sec), "trimmed localhost loopback");
        check(PackageReplacedReceiver.hasValidRelayConfig("ws://127.0.0.1:8443/ws?foo=bar", sec), "loopback with query");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com/ws", "short"), "short secret");
        check(ChaosConfigStore.MIN_RELAY_SECRET_HEX_LENGTH == 32, "unified min secret length 32");
        check(!ChaosConfigStore.isValidRelaySecretHex(null), "null secret");
        check(!ChaosConfigStore.isValidRelaySecretHex("0123456789abcdef"), "16-char secret rejected");
        check(!ChaosConfigStore.isValidRelaySecretHex("0123456789abcdef0123456789abcde"), "31-char secret rejected");
        check(!ChaosConfigStore.isValidRelaySecretHex("g".repeat(32)), "non-hex g rejected");
        check(!ChaosConfigStore.isValidRelaySecretHex("0123456789abcdef 123456789abcdef"), "space in secret rejected");
        check(!ChaosConfigStore.isValidRelaySecretHex("\u0660".repeat(32)), "non-ASCII digits rejected");
        check(ChaosConfigStore.isValidRelaySecretHex("0123456789abcdefABCDEF0123456789"), "32 mixed-case hex accepted");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com/ws", "z".repeat(32)), "hasValidRelayConfig rejects non-hex");
        check(!PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com/ws", "0123456789abcdef0123456789abcde"), "hasValidRelayConfig rejects 31 hex");
        check(PackageReplacedReceiver.hasValidRelayConfig("wss://r.example.com/ws", sec.toUpperCase(java.util.Locale.ROOT)), "hasValidRelayConfig accepts uppercase hex");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com:0/ws", sec), "port 0");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com:70000/ws", sec), "port overflow");
        check(!PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com/ws#frag", sec), "url fragment");
        check(PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com:8443/ws", sec), "valid port");
        check(PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "wss://r.example.com/ws", sec), "valid wss");
        check(PackageReplacedReceiver.shouldRestartRelay(Intent.ACTION_MY_PACKAGE_REPLACED, true, true, true, "ws://127.0.0.1:8443/ws", sec), "valid loopback");

        // Behavioral race check: stale remote_disconnect must not overwrite explicit OR START_STICKY restarts.
        RelayReconnectStateMachine sm = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision s1 = sm.onActionStart(true, 1);
        Thread fakeLoop = new Thread("fake");
        check(sm.onLoopThreadCreated(fakeLoop, s1.loopGen), "loop bind");
        Object sock1 = new Object();
        check(sm.onSocketCreated(fakeLoop, sock1), "sock bind");
        final boolean[] persisted = new boolean[]{true};
        RelayReconnectStateMachine.DisconnectPlan dp = sm.onRemoteDisconnect(sock1);
        check(dp.shouldStop, "disconnect stops active socket");
        // Intervening ACTION_START advances explicitReconnectGen before disconnect persists false.
        RelayReconnectStateMachine.StartDecision s2 = sm.onActionStart(true, 2);
        check(sm.runIfCurrentGeneration(s2.explicitReconnectGen, () -> persisted[0] = true), "new start persists true");
        check(!sm.runIfCurrentGeneration(dp.disconnectGen, () -> persisted[0] = false), "stale disconnect must not run");
        check(persisted[0], "relay_enabled must remain true after stale disconnect");

        // START_STICKY redelivery (isExplicitStartAction=false) must also invalidate stale disconnect plan.
        RelayReconnectStateMachine smSticky = new RelayReconnectStateMachine();
        RelayReconnectStateMachine.StartDecision st1 = smSticky.onActionStart(true, 1);
        Thread stickyLoop = new Thread("sticky-fake");
        check(smSticky.onLoopThreadCreated(stickyLoop, st1.loopGen), "sticky loop bind");
        Object stickySock = new Object();
        check(smSticky.onSocketCreated(stickyLoop, stickySock), "sticky sock bind");
        RelayReconnectStateMachine.DisconnectPlan dpSticky = smSticky.onRemoteDisconnect(stickySock);
        check(dpSticky.shouldStop, "sticky disconnect stops active socket");
        RelayReconnectStateMachine.StartDecision st2 = smSticky.onActionStart(false, 2);
        check(st2.shouldStartLoop, "START_STICKY restarts loop");
        check(!st2.explicitReconnectPending, "START_STICKY must not set explicitReconnectPending");
        check(!smSticky.isCurrentGeneration(dpSticky.disconnectGen), "START_STICKY must invalidate stale disconnectGen");
        check(!smSticky.runIfCurrentGeneration(dpSticky.disconnectGen, () -> { throw new AssertionError("stale sticky ran"); }), "stale disconnect callback blocked");

        // QueuedWork FIFO ordering: updateConnection() applies ws_url/secret_hex synchronously before setRelayEnabled(true).
        FakeContext orderedCtx = new FakeContext();
        ChaosConfigStore orderedStore = new ChaosConfigStore(orderedCtx.prefs);
        orderedStore.updateConnection("wss://ordered.example.com/ws", sec, false);
        orderedStore.setRelayEnabled(true);
        int idxUrl = orderedCtx.prefs.applyOrder.indexOf("ws_url");
        int idxSec = orderedCtx.prefs.applyOrder.indexOf("secret_hex");
        int idxEnabled = orderedCtx.prefs.applyOrder.indexOf(ChaosConfigStore.KEY_RELAY_ENABLED);
        check(idxUrl >= 0 && idxSec >= 0 && idxEnabled > idxUrl && idxEnabled > idxSec, "updateConnection must apply before relay_enabled=true");

        // ChaosConfigStore.importVaultJson parity: reject cleartext non-loopback ws:// and bad relay_http_url.
        FakeContext vaultCtx = new FakeContext();
        ChaosConfigStore vaultStore = new ChaosConfigStore(vaultCtx.prefs);
        check(!vaultStore.importVaultJson("{\\"relay_ws_url\\":\\"ws://attacker.example/ws\\",\\"relay_secret_hex\\":\\"" + sec + "\\"}"), "vault rejects non-loopback ws");
        check(!vaultStore.importVaultJson("{\\"relay_ws_url\\":\\"wss://r.example.com/ws#frag\\",\\"relay_secret_hex\\":\\"" + sec + "\\"}"), "vault rejects fragment");
        check(!vaultStore.importVaultJson("{\\"relay_http_url\\":\\"https://r.example.com?x=1\\",\\"relay_secret_hex\\":\\"" + sec + "\\"}"), "vault rejects query in relay_http_url");
        check(vaultStore.importVaultJson("{\\"relay_http_url\\":\\"HTTPS://r.example.com/\\",\\"relay_secret_hex\\":\\"" + sec + "\\"}"), "vault accepts uppercase HTTPS relay_http_url");
        check("wss://r.example.com/ws".equals(vaultStore.wsUrl()), "vault normalizes relay_http_url to wss://.../ws");
        check(ChaosConfigStore.isValidRelayWsUrl("wss://r.example.com/ws"), "isValidRelayWsUrl accepts wss");
        check(!ChaosConfigStore.isValidRelayWsUrl("ws://attacker.example/ws"), "isValidRelayWsUrl rejects non-loopback ws");

        PackageReplacedReceiver rx = new PackageReplacedReceiver();
        FakeContext ctx = new FakeContext();
        ctx.prefs.map.put("ws_url", "wss://relay.example.com/ws");
        ctx.prefs.map.put("secret_hex", sec);
        ctx.prefs.map.put(ChaosConfigStore.KEY_RELAY_ENABLED, Boolean.TRUE);
        ChaosConfigStore.resetInstanceForTest();

        // Default false in fresh store without explicit pref
        FakeContext fresh = new FakeContext();
        check(!new ChaosConfigStore(fresh.prefs).relayEnabled(), "default relayEnabled must be false");

        // Null + wrong action fail closed
        rx.onReceive(null, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
        rx.onReceive(ctx, null);
        rx.onReceive(ctx, new Intent().setAction("android.intent.action.AIRPLANE_MODE"));
        check(ctx.startFgCalls == 0, "null/wrong action must not start service");

        rx.onReceive(ctx, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
        if ("sealed_valid".equals(mode)) {
            check(ctx.startFgCalls == 1, "sealed valid + pref true must restart once");
            check(ctx.lastStarted != null && ChaosRelayService.ACTION_START.equals(ctx.lastStarted.getAction()), "ACTION_START required");
            check(ctx.lastStarted.targetClass == ChaosRelayService.class, "target must be ChaosRelayService");
            // Invalid URL / short secret / non-hex secret with sealed_valid + pref true must block restart.
            FakeContext badUrl = new FakeContext();
            badUrl.prefs.map.put("ws_url", "http://relay.example.com/ws");
            badUrl.prefs.map.put("secret_hex", sec);
            badUrl.prefs.map.put(ChaosConfigStore.KEY_RELAY_ENABLED, Boolean.TRUE);
            ChaosConfigStore.resetInstanceForTest();
            rx.onReceive(badUrl, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
            check(badUrl.startFgCalls == 0, "invalid ws_url must block restart");
            FakeContext badSec = new FakeContext();
            badSec.prefs.map.put("ws_url", "wss://relay.example.com/ws");
            badSec.prefs.map.put("secret_hex", "short");
            badSec.prefs.map.put(ChaosConfigStore.KEY_RELAY_ENABLED, Boolean.TRUE);
            ChaosConfigStore.resetInstanceForTest();
            rx.onReceive(badSec, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
            check(badSec.startFgCalls == 0, "short secret must block restart");
            FakeContext nonHexSec = new FakeContext();
            nonHexSec.prefs.map.put("ws_url", "wss://relay.example.com/ws");
            nonHexSec.prefs.map.put("secret_hex", "z".repeat(32));
            nonHexSec.prefs.map.put(ChaosConfigStore.KEY_RELAY_ENABLED, Boolean.TRUE);
            ChaosConfigStore.resetInstanceForTest();
            rx.onReceive(nonHexSec, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
            check(nonHexSec.startFgCalls == 0, "non-hex secret must block restart");

            // Disable pref and verify persistence across ChaosConfigStore.resetInstanceForTest().
            ChaosConfigStore.resetInstanceForTest();
            ChaosConfigStore.get(ctx).setRelayEnabled(false);
            ChaosConfigStore.resetInstanceForTest();
            check(!ChaosConfigStore.get(ctx).relayEnabled(), "relayEnabled=false must persist across store reset");
            rx.onReceive(ctx, new Intent().setAction(Intent.ACTION_MY_PACKAGE_REPLACED));
            check(ctx.startFgCalls == 1, "pref false must block restart");
            System.out.println("SEALED_VALID_OK");
        } else {
            check(ctx.startFgCalls == 0, "unsealed/placeholder must block restart");
            System.out.println("BLOCKED_OK");
        }
        System.exit(0);
    }
}
""",
                    encoding="utf-8",
                )
                subprocess.run(
                    [
                        "javac",
                        "--release",
                        "17",
                        "-encoding",
                        "UTF-8",
                        "-Xlint:-options",
                        "-d",
                        str(cls_dir),
                        *(str(p) for p in stub_paths),
                        *(str(p) for p in sorted(src_dir.glob("*.java"))),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                return subprocess.run(
                    ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.ReceiverHarness", case_name],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()

            self.assertEqual(_compile_and_run(False, True, "unsealed"), "BLOCKED_OK")
            self.assertEqual(_compile_and_run(True, True, "sealed_placeholder"), "BLOCKED_OK")
            self.assertEqual(_compile_and_run(True, False, "sealed_valid"), "SEALED_VALID_OK")

        # Verify ChaosRelayService persists relay_enabled via generation-guarded transitions
        # and all Android relay URL/secret checks share canonical validators.
        import re as _re
        svc_src = (pkg_dir / "ChaosRelayService.java").read_text(encoding="utf-8")
        ma_src = (pkg_dir / "MainActivity.java").read_text(encoding="utf-8")
        rx_src = (pkg_dir / "PackageReplacedReceiver.java").read_text(encoding="utf-8")
        cs_src = (pkg_dir / "ChaosConfigStore.java").read_text(encoding="utf-8")
        self.assertIn("reconnectState.runIfCurrentGeneration(", svc_src)
        self.assertIn("cfg.setRelayEnabled(true)", svc_src)
        self.assertIn("ChaosConfigStore.get(this).setRelayEnabled(false);", svc_src)
        self.assertIn("cfg.setRelayEnabled(false)", svc_src)
        self.assertIn("PackageReplacedReceiver.hasValidRelayConfig(", svc_src)
        self.assertNotIn("url.isEmpty() || !ChaosConfigStore.isValidRelaySecretHex(secret)", svc_src)
        self.assertIn("PackageReplacedReceiver.hasValidRelayConfig(", ma_src)
        self.assertNotIn('url.startsWith("wss://")', ma_src)
        self.assertIn("ChaosConfigStore.isValidRelayWsUrl(wsCandidate)", ma_src)
        self.assertIn("clean.toLowerCase(Locale.ROOT)", ma_src)
        ws_src = (pkg_dir / "Rfc6455TlsWebSocket.java").read_text(encoding="utf-8")
        self.assertIn('!socketHost.contains(":")', ws_src)
        self.assertIn('host.startsWith("[") && host.endsWith("]")', ws_src)
        self.assertIn("ChaosConfigStore.isValidRelayWsUrl(wsUrl)", rx_src)
        self.assertIn("ChaosConfigStore.isValidRelaySecretHex(secretHex)", rx_src)
        self.assertIn("PackageReplacedReceiver.hasValidRelayConfig(ws, sec)", ma_src)
        self.assertNotIn("secret.length() < 16", svc_src)
        self.assertNotIn("secret.length() < 16", ma_src)
        self.assertNotIn("sec.length() < 32", ma_src)
        self.assertNotIn("sec.length() < 32", rx_src)
        for label, src in (
            ("ChaosRelayService.java", svc_src),
            ("MainActivity.java", ma_src),
            ("PackageReplacedReceiver.java", rx_src),
            ("ChaosConfigStore.java", cs_src),
        ):
            self.assertIsNone(
                _re.search(r"\b(?:sec|secret)\w*\.length\(\)\s*(?:<|<=|>|>=)\s*(?:16|31|32)\b", src),
                f"Direct secret length literal found in {label}",
            )

    def test_shaft_mcp_bridge_shares_github_broker_ttl_cache_and_keeps_fail_closed_auth(self) -> None:
        fresh_cache = gb.GitHubTokenCache()
        fake_st = os.stat_result((0o100755, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        fake_dir_st = os.stat_result((0o040755, 1, 1, 1, 0, 0, 100, 0, 0, 0))

        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            bridge, "_SHARED_GITHUB_TOKEN_CACHE", fresh_cache
        ):
            exe1 = bridge.DesktopBatchExecutor(
                nickname="workstation-1",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            exe2 = bridge.DesktopBatchExecutor(
                nickname="workstation-1",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )

            seen_auth: list[str] = []

            class _Resp:
                def __init__(self, status: int, body: bytes) -> None:
                    self.status = status
                    self._body = body

                def read(self, _limit: int) -> bytes:
                    return self._body

            status_seq = [200, 200, 401, 200, 200]

            class _FakeConn:
                def request(self, _method: str, _path: str, body=None, headers=None) -> None:
                    seen_auth.append((headers or {}).get("Authorization", ""))

                def getresponse(self) -> _Resp:
                    st = status_seq.pop(0)
                    return _Resp(st, b'{"archived":false,"fork":false}')

                def close(self) -> None:
                    pass

            meta_step = {"cmd": "github.repo_metadata", "owner": "AutomatestHQ", "repo": "chaos-control"}
            with mock.patch.dict(
                os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False
            ), mock.patch.object(
                gb.shutil, "which", return_value="/usr/bin/gh"
            ), mock.patch.object(
                gb.os.path, "realpath", return_value="/usr/bin/gh"
            ), mock.patch.object(
                gb.os.path, "isfile", return_value=True
            ), mock.patch.object(
                gb.os, "access", return_value=True
            ), mock.patch.object(
                gb.os, "stat", side_effect=lambda p, **_kw: fake_st if str(p).endswith("gh") else fake_dir_st
            ), mock.patch.object(
                gb.os, "lstat", return_value=fake_dir_st
            ), mock.patch.object(
                gb.subprocess,
                "Popen",
                side_effect=[_FakePopen(stdout="tok_shared_ttl_1\n"), _FakePopen(stdout="tok_shared_ttl_2\n")],
            ) as mock_popen, mock.patch.object(
                gb.GitHubHostBroker, "_ensure_conn", return_value=_FakeConn()
            ):
                r1 = exe1.execute_step(meta_step)
                r2 = exe2.execute_step(meta_step)
                self.assertEqual(r1["data"]["repo"]["status"], 200)
                self.assertEqual(r2["data"]["repo"]["status"], 200)
                # Both calls across two executor instances reused the 300s TTL cache after broker.close()
                self.assertEqual(mock_popen.call_count, 1)
                self.assertEqual(seen_auth, ["Bearer tok_shared_ttl_1", "Bearer tok_shared_ttl_1"])

                # 401 immediately evicts the shared cached token so the next call re-fetches rotated token
                r3 = exe1.execute_step(meta_step)
                self.assertEqual(r3["data"]["repo"]["status"], 401)
                self.assertEqual(fresh_cache.token, "")
                r4 = exe2.execute_step(meta_step)
                self.assertEqual(r4["data"]["repo"]["status"], 200)
                self.assertEqual(mock_popen.call_count, 2)

                # End-to-end repo_metadata -> issue_batch shares token cache via _ensure_conn
                batch_step = {
                    "cmd": "github.issue_batch",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "operations": [{"op": "create_issue", "title": "t"}],
                    "dry_run": True,
                }
                with self.assertRaises(cc.ChaosSecurityError):
                    exe1.execute_step(batch_step)
                now_ms = int(time.time() * 1000)
                lease = cc.CampaignApprovalLease(
                    campaign_id="camp-shared-1",
                    plan_digest_sha256="b" * 64,
                    steps_sha256=cc.compute_steps_sha256([batch_step]),
                    issued_at_ms=now_ms,
                    expires_at_ms=now_ms + 60_000,
                    target_nickname="workstation-1",
                    target_slot="desktop",
                    target_device_spki_sha256="a" * 64,
                )
                leased_res = exe1.execute_rpc_checked(batch_step, campaign_lease=lease, now_ms=now_ms)
                self.assertTrue(leased_res["ok"])
                self.assertTrue(leased_res["dry_run"])
                self.assertEqual(mock_popen.call_count, 2)
                self.assertEqual(seen_auth[-1], "Bearer tok_shared_ttl_2")
                # Next unleased call fails closed (no verifier leaked via shared cache)
                with self.assertRaises(cc.ChaosSecurityError):
                    exe1.execute_step(batch_step)

        # Negative TTL (10s) shared across bridge calls even when unauthenticated request gets HTTP 401
        neg_cache = gb.GitHubTokenCache()
        neg_cache.token = "tok_expired"
        neg_cache.token_until = 0.0
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            bridge, "_SHARED_GITHUB_TOKEN_CACHE", neg_cache
        ):
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation-1",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            step = {"cmd": "github.repo_metadata", "owner": "AutomatestHQ", "repo": "chaos-control"}
            with mock.patch.dict(
                os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False
            ), mock.patch.object(
                gb.shutil, "which", return_value="/usr/bin/gh"
            ), mock.patch.object(
                gb.os.path, "realpath", return_value="/usr/bin/gh"
            ), mock.patch.object(
                gb.os.path, "isfile", return_value=True
            ), mock.patch.object(
                gb.os, "access", return_value=True
            ), mock.patch.object(
                gb.os, "stat", side_effect=lambda p, **_kw: fake_st if str(p).endswith("gh") else fake_dir_st
            ), mock.patch.object(
                gb.os, "lstat", return_value=fake_dir_st
            ), mock.patch.object(
                gb.subprocess, "Popen", return_value=_FakePopen(stdout="", returncode=1)
            ) as mock_fail_popen, mock.patch.object(
                gb.GitHubHostBroker, "_ensure_conn", return_value=mock.Mock(
                    request=mock.Mock(),
                    getresponse=mock.Mock(return_value=mock.Mock(status=401, read=mock.Mock(return_value=b"{}"))),
                    close=mock.Mock(),
                )
            ):
                r_unauth_1 = exe.execute_step(step)
                r_unauth_2 = exe.execute_step(step)
                self.assertEqual(r_unauth_1["data"]["repo"]["status"], 401)
                self.assertEqual(r_unauth_2["data"]["repo"]["status"], 401)
                self.assertEqual(mock_fail_popen.call_count, 1)
                self.assertGreater(neg_cache.fail_until, time.monotonic())
                self.assertEqual(neg_cache.token, "")

        # Empty expected_token never wipes negative TTL; stale token never clobbers newer token
        race_cache = gb.GitHubTokenCache()
        race_cache.fail_until = 9e18
        race_cache.clear(expected_token="")
        self.assertEqual(race_cache.fail_until, 9e18)
        race_cache.token = "tok_new"
        race_cache.token_until = 9e18
        race_cache.clear(expected_token="tok_old")
        self.assertEqual(race_cache.token, "tok_new")
        race_cache.clear(expected_token="tok_new")
        self.assertEqual(race_cache.token, "")

        # Non-JSON / bad-UTF-8 HTTP 401 MUST still evict cached token immediately
        nonjson_cache = gb.GitHubTokenCache()
        nonjson_cache.token = "tok_revoked_html"
        nonjson_cache.token_until = time.monotonic() + 300.0
        broker_html_401 = gb.GitHubHostBroker(token_cache=nonjson_cache)
        fake_conn_401 = mock.Mock(
            request=mock.Mock(),
            getresponse=mock.Mock(return_value=mock.Mock(status=401, read=mock.Mock(return_value=b"\xff<html>401</html>"))),
            close=mock.Mock(),
        )
        with mock.patch.dict(
            os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False
        ), mock.patch.object(
            gb.GitHubHostBroker, "_ensure_conn", return_value=fake_conn_401
        ):
            with self.assertRaises(gb.GitHubBrokerError) as ctx_err:
                broker_html_401._request_json("GET", "/repos/AutomatestHQ/chaos-control")
        self.assertEqual(ctx_err.exception.code, "GITHUB_TRANSPORT_ERROR")
        self.assertEqual(nonjson_cache.token, "")

    @unittest.skipUnless(shutil.which("javac"), "JDK 17+ required")
    def test_ci_android_stubs_compile_and_sc1411_doc_note(self) -> None:
        stubs_mod = _load("check_android_stubs_compile_ci", "scripts/ci/check_android_stubs_compile.py")
        ok, names, detail = stubs_mod.check_android_stubs_compile(REPO_ROOT)
        self.assertTrue(ok, detail)
        self.assertIn("PackageReplacedReceiver.java", names)
        self.assertIn("ChaosConfigStore.java", names)
        self.assertIn("ChaosEnvelopeVerifier.java", names)

        # Negative test: broken Java fails closed; ACTION_START stub drift fails closed
        with tempfile.TemporaryDirectory() as td:
            bad_pkg = Path(td) / "android-app/src/main/java/org/automatest/chaoscontrol"
            bad_pkg.mkdir(parents=True)
            (bad_pkg / "ChaosRelayService.java").write_text(
                'class ChaosRelayService { static final String ACTION_START = "org.automatest.chaoscontrol.START_RELAY"; }\n',
                encoding="utf-8",
            )
            for fname in ("ChaosConfigStore.java", "ChaosEnvelopeVerifier.java", "PackageReplacedReceiver.java"):
                (bad_pkg / fname).write_text("class Broken { ;\n", encoding="utf-8")
            bad_ok, _names, bad_detail = stubs_mod.check_android_stubs_compile(Path(td))
            self.assertFalse(bad_ok)
            self.assertTrue(bad_detail)

            (bad_pkg / "ChaosRelayService.java").write_text(
                'class ChaosRelayService { private static final String ACTION_START = "wrong"; }\n',
                encoding="utf-8",
            )
            drift_ok, _names, drift_detail = stubs_mod.check_android_stubs_compile(Path(td))
            self.assertFalse(drift_ok)
            self.assertIn("ACTION_START", drift_detail)

        ci_txt = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/ci/check_caliber_ui_theme.py", ci_txt)
        self.assertIn("python3 scripts/ci/check_android_stubs_compile.py", ci_txt)

        brand_txt = (REPO_ROOT / "docs/brand/BRAND.md").read_text(encoding="utf-8")
        self.assertIn("SC 1.4.11", brand_txt)
        self.assertIn("2.97:1", brand_txt)
        self.assertIn("2.71:1", brand_txt)
        self.assertIn("#64748B", brand_txt)
        self.assertIn("#C4162A", brand_txt)


if __name__ == "__main__":
    unittest.main()
