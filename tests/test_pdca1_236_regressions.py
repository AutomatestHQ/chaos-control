#!/usr/bin/env python3
"""Regression tests for #236 (safe_fs Windows/dir_fd guards, ChaosRelayService URL, resolveRelayHttpBaseUrl, IPv6 TLS, AST batch parity)."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import safe_fs  # noqa: E402

JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _extract_method(src: str, signature_prefix: str) -> str:
    idx = src.index(signature_prefix)
    brace = src.index("{", idx)
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx : pos + 1]
    raise AssertionError(f"Unclosed method body for {signature_prefix}")


class SafeFsCrossOsGuardsTests(unittest.TestCase):
    def test_is_link_or_junction_win32_reparse_point_fallback(self) -> None:
        reparse_flag = getattr(safe_fs, "_FILE_ATTR_REPARSE_POINT", 0x0400)
        reparse_st = mock.Mock(st_mode=0o040755, st_file_attributes=reparse_flag)
        regular_st = mock.Mock(st_mode=0o040755, st_file_attributes=0)

        with mock.patch.object(safe_fs, "_IS_JUNCTION", None), mock.patch.object(
            safe_fs.os, "name", "nt"
        ), mock.patch.object(safe_fs.os.path, "islink", return_value=False):
            with mock.patch.object(safe_fs.os, "lstat", return_value=reparse_st):
                self.assertTrue(safe_fs.is_link_or_junction("C:\\fake\\junction"))
            with mock.patch.object(safe_fs.os, "lstat", return_value=regular_st):
                self.assertFalse(safe_fs.is_link_or_junction("C:\\fake\\dir"))
            with mock.patch.object(safe_fs.os, "lstat", side_effect=FileNotFoundError(2, "missing")):
                self.assertFalse(safe_fs.is_link_or_junction("C:\\fake\\missing"))

    def test_supports_posix_dirfd_requires_os_mkdir(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX supports_dir_fd semantics")
        without_mkdir = {fn for fn in os.supports_dir_fd if fn is not os.mkdir}
        with mock.patch.object(safe_fs.os, "supports_dir_fd", without_mkdir):
            self.assertFalse(safe_fs._supports_posix_dirfd())
        if os.mkdir in os.supports_dir_fd and os.open in os.supports_dir_fd:
            self.assertTrue(safe_fs._supports_posix_dirfd())


class RelayUrlAndIpv6TlsHarnessTests(unittest.TestCase):
    def test_build_relay_ws_url_and_resolve_relay_http_base_url(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK 17 unavailable")
        svc_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        ma_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        cs_src = (JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        m_valid = _extract_method(cs_src, "static boolean isValidRelayWsUrl(String wsUrl)")
        m_build = _extract_method(svc_src, "static String buildRelayWsUrl(String rawUrl, String nickname, boolean sendReconnect)")
        m_build_subslot = _extract_method(svc_src, "static String buildRelayWsUrl(\n            String rawUrl,")
        m_http = _extract_method(ma_src, "static String resolveRelayHttpBaseUrl(String rawWsUrl)")
        m_keys = re.search(
            r"private static final Set<String> CANONICAL_RELAY_QUERY_KEYS =.*?;",
            svc_src,
            flags=re.S,
        )
        assert m_keys is not None, "CANONICAL_RELAY_QUERY_KEYS not found in ChaosRelayService.java"
        canonical_keys_decl = m_keys.group(0)
        self.assertIn("buildRelayWsUrl(candidate.wsUrl, nick, subslotId, connectParams.sendReconnect)", svc_src)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pkg = td_p / "src/org/automatest/chaoscontrol"
            pkg.mkdir(parents=True)
            (pkg / "ChaosConfigStore.java").write_text(
                "package org.automatest.chaoscontrol;\n"
                "import java.net.URI;\n"
                "import java.util.Locale;\n"
                "final class ChaosConfigStore {\n"
                f"    {m_valid}\n"
                "}\n",
                encoding="utf-8",
            )
            (pkg / "RelayUrlHarness.java").write_text(
                "package org.automatest.chaoscontrol;\n"
                "import java.net.URLDecoder;\n"
                "import java.net.URLEncoder;\n"
                "import java.nio.charset.StandardCharsets;\n"
                "import java.util.Arrays;\n"
                "import java.util.HashSet;\n"
                "import java.util.Locale;\n"
                "import java.util.Set;\n"
                "public final class RelayUrlHarness {\n"
                f"    {canonical_keys_decl}\n"
                f"    {m_build}\n"
                f"    {m_build_subslot}\n"
                f"    {m_http}\n"
                "    private static void eq(String got, String exp) {\n"
                '        if (!exp.equals(got)) throw new AssertionError("Expected [" + exp + "] got [" + got + "]");\n'
                "    }\n"
                "    private static void expectIAE(String url, String nick) {\n"
                "        boolean rejected = false;\n"
                "        try { buildRelayWsUrl(url, nick, false); } catch (IllegalArgumentException ok) { rejected = true; } catch (Exception e) { throw new AssertionError(e); }\n"
                '        if (!rejected) throw new AssertionError("expected IllegalArgumentException for " + url);\n'
                "    }\n"
                "    public static void main(String[] args) throws Exception {\n"
                '        eq(buildRelayWsUrl("wss://relay.example/ws", "phone ultra", false), "wss://relay.example/ws?role=phone&slot=mobile&nickname=phone+ultra&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws", null, false), "wss://relay.example/ws?role=phone&slot=mobile&nickname=&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws", "", false), "wss://relay.example/ws?role=phone&slot=mobile&nickname=&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws?", "phone", false), "wss://relay.example/ws?role=phone&slot=mobile&nickname=phone&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws?&", "phone", true), "wss://relay.example/ws?role=phone&slot=mobile&nickname=phone&platform=android&reconnect=1");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws?keep=1&role=evil&slot=desktop&%72ole=spoof&%73lot=pc&nickname=x&platform=win&reconnect=1&", "phone-1", false), "wss://relay.example/ws?keep=1&role=phone&slot=mobile&nickname=phone-1&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws?role%ZZ=1&keep=2", "phone-1", false), "wss://relay.example/ws?role%ZZ=1&keep=2&role=phone&slot=mobile&nickname=phone-1&platform=android");\n'
                '        eq(buildRelayWsUrl("wss://relay.example/ws?keep=1&role=evil", "phone-1", true), "wss://relay.example/ws?keep=1&role=phone&slot=mobile&nickname=phone-1&platform=android&reconnect=1");\n'
                '        expectIAE("wss://relay.example/ws#bad", "phone");\n'
                '        expectIAE(null, "phone");\n'
                '        expectIAE("   ", "phone");\n'
                '        eq(resolveRelayHttpBaseUrl("wss://relay.example/ws?role=phone"), "https://relay.example");\n'
                '        eq(resolveRelayHttpBaseUrl("https://relay.example/ws/"), "https://relay.example");\n'
                '        eq(resolveRelayHttpBaseUrl("ws://127.0.0.1:8765/ws"), "http://127.0.0.1:8765");\n'
                '        eq(resolveRelayHttpBaseUrl("http://localhost:8765/ws/"), "http://localhost:8765");\n'
                '        eq(resolveRelayHttpBaseUrl("ws://evil.example/ws"), "");\n'
                '        eq(resolveRelayHttpBaseUrl("wss://user:pass@example.com/ws"), "");\n'
                '        eq(resolveRelayHttpBaseUrl("wss://relay.example/ws#frag"), "");\n'
                '        System.out.println("RELAY_URL_OK");\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            subprocess.run(
                [
                    "javac",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(cls_dir),
                    str(pkg / "ChaosConfigStore.java"),
                    str(pkg / "RelayUrlHarness.java"),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            out = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.RelayUrlHarness"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertEqual(out, "RELAY_URL_OK")

    def test_rfc6455_live_ipv6_tls_connect(self) -> None:
        if not shutil.which("javac") or not shutil.which("java") or not shutil.which("keytool"):
            self.skipTest("JDK 17 / keytool unavailable")
        ws_java = JAVA_DIR / "Rfc6455TlsWebSocket.java"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ks_path = td_p / "test.p12"
            bad_ks_path = td_p / "bad-san.p12"
            for kp, san in ((ks_path, "SAN=IP:::1"), (bad_ks_path, "SAN=IP:127.0.0.1")):
                subprocess.run(
                    [
                        "keytool",
                        "-genkeypair",
                        "-alias",
                        "ipv6test",
                        "-keyalg",
                        "EC",
                        "-groupname",
                        "secp256r1",
                        "-validity",
                        "2",
                        "-storetype",
                        "PKCS12",
                        "-keystore",
                        str(kp),
                        "-storepass",
                        "changeit",
                        "-dname",
                        "CN=localhost",
                        "-ext",
                        san,
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            harness = td_p / "Ipv6TlsHarness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.*;

public final class Ipv6TlsHarness {
    private static final class HttpsVerifySocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        HttpsVerifySocketFactory(SSLSocketFactory delegate) { this.delegate = delegate; }
        private Socket enableHttpsId(Socket s) {
            if (s instanceof SSLSocket) {
                SSLSocket ssl = (SSLSocket) s;
                SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
            }
            return s;
        }
        @Override public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }
        @Override public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }
        @Override public Socket createSocket(Socket s, String h, int p, boolean a) throws IOException { return enableHttpsId(delegate.createSocket(s, h, p, a)); }
        @Override public Socket createSocket(String h, int p) throws IOException { return enableHttpsId(delegate.createSocket(h, p)); }
        @Override public Socket createSocket(String h, int p, InetAddress lh, int lp) throws IOException { return enableHttpsId(delegate.createSocket(h, p, lh, lp)); }
        @Override public Socket createSocket(InetAddress h, int p) throws IOException { return enableHttpsId(delegate.createSocket(h, p)); }
        @Override public Socket createSocket(InetAddress a, int p, InetAddress la, int lp) throws IOException { return enableHttpsId(delegate.createSocket(a, p, la, lp)); }
    }
    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int prev = -1;
        while (true) {
            int c = in.read();
            if (c < 0) return null;
            if (c == '\\n' && prev == '\\r') {
                byte[] b = bos.toByteArray();
                return new String(b, 0, b.length - 1, StandardCharsets.US_ASCII);
            }
            bos.write(c);
            prev = c;
        }
    }
    private static SSLContext loadCtx(String path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(path)) {
            ks.load(fis, "changeit".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "changeit".toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }
    private static void runCase(SSLContext ctx, boolean expectSanFailure) throws Exception {
        SSLServerSocket server;
        try {
            server = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(0, 1, InetAddress.getByName("::1"));
        } catch (IOException bindErr) {
            System.out.println("SKIP_IPV6:" + bindErr.getMessage());
            return;
        }
        server.setSoTimeout(5000);
        int port = server.getLocalPort();
        AtomicReference<String> serverSeenHost = new AtomicReference<>("");
        CountDownLatch gotMsg = new CountDownLatch(1);
        Thread srvThread = new Thread(() -> {
            try (SSLSocket s = (SSLSocket) server.accept()) {
                if (expectSanFailure) {
                    s.startHandshake();
                    return;
                }
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                String key = "";
                String line;
                while ((line = readLine(in)) != null && !line.isEmpty()) {
                    int idx = line.indexOf(':');
                    if (idx > 0) {
                        String h = line.substring(0, idx).trim().toLowerCase(Locale.ROOT);
                        String v = line.substring(idx + 1).trim();
                        if ("sec-websocket-key".equals(h)) key = v;
                        if ("host".equals(h)) serverSeenHost.set(v);
                    }
                }
                MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
                String accept = Base64.getEncoder().encodeToString(
                        sha1.digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
                String resp = "HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: " + accept + "\\r\\n\\r\\n";
                out.write(resp.getBytes(StandardCharsets.US_ASCII));
                byte[] msg = "ipv6-ok".getBytes(StandardCharsets.UTF_8);
                out.write(0x81);
                out.write(msg.length);
                out.write(msg);
                out.flush();
                gotMsg.await(5, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            } finally {
                try { server.close(); } catch (IOException ignored) {}
            }
        });
        srvThread.setDaemon(true);
        try {
            srvThread.start();
        } catch (Throwable t) {
            try { server.close(); } catch (IOException ignored) {}
            throw t;
        }
        SSLSocketFactory verifyingFactory = new HttpsVerifySocketFactory(ctx.getSocketFactory());
        if (expectSanFailure) {
            boolean rejected = false;
            try (Rfc6455TlsWebSocket ws = new Rfc6455TlsWebSocket(
                    URI.create("wss://[::1]:" + port + "/ws?role=phone"), verifyingFactory)) {
                ws.connect(5000);
            } catch (SSLHandshakeException ok) {
                rejected = true;
            } finally {
                srvThread.join(3000);
                try { server.close(); } catch (IOException ignored) {}
            }
            if (!rejected) throw new AssertionError("Mismatched IPv6 SAN was not rejected");
            return;
        }
        AtomicReference<String> received = new AtomicReference<>("");
        Thread reader = null;
        try (Rfc6455TlsWebSocket ws = new Rfc6455TlsWebSocket(
                URI.create("wss://[::1]:" + port + "/ws?role=phone"), verifyingFactory)) {
            ws.connect(5000);
            reader = new Thread(() -> ws.readLoop(new Rfc6455TlsWebSocket.Listener() {
                @Override public void onTextMessage(String text) { received.set(text); gotMsg.countDown(); ws.close(); }
                @Override public void onClosed(String reason) { gotMsg.countDown(); }
            }));
            reader.setDaemon(true);
            reader.start();
            if (!gotMsg.await(5, TimeUnit.SECONDS)) throw new AssertionError("Timed out awaiting IPv6 WS frame");
        } finally {
            if (reader != null) reader.join(3000);
            srvThread.join(3000);
            try { server.close(); } catch (IOException ignored) {}
        }
        if (!"ipv6-ok".equals(received.get())) throw new AssertionError("Bad payload: " + received.get());
        if (!("[::1]:" + port).equals(serverSeenHost.get())) throw new AssertionError("Bad Host header: " + serverSeenHost.get());
    }
    public static void main(String[] args) throws Exception {
        runCase(loadCtx(args[0]), false);
        runCase(loadCtx(args[1]), true);
        System.out.println("IPV6_TLS_OK");
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            subprocess.run(
                ["javac", "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir), str(ws_java), str(harness)],
                check=True,
                capture_output=True,
                text=True,
            )
            out = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.Ipv6TlsHarness", str(ks_path), str(bad_ks_path)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if out.startswith("SKIP_IPV6:"):
                self.skipTest(out)
            self.assertEqual(out, "IPV6_TLS_OK")


class CaliberAstBatchParityTests(unittest.TestCase):
    def test_single_shot_and_batch_mode_have_identical_output(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK 17 unavailable")
        gate = _load("check_caliber_ui_theme_parity", "scripts/ci/check_caliber_ui_theme.py")
        self.addCleanup(gate._cleanup_ast_helper)
        tp = JAVA_DIR / "ThemePalette.java"
        gm = JAVA_DIR / "ChaosGuideOverlayManager.java"
        ma = JAVA_DIR / "MainActivity.java"
        mr = JAVA_DIR / "LiveScreenMirrorActivity.java"
        with gate._AST_LOCK:
            helper_dir, java_bin, init_err = gate._ensure_ast_helper_locked()
        self.assertEqual(init_err, "")
        assert helper_dir is not None and java_bin is not None

        with tempfile.TemporaryDirectory() as td:
            orig_ma = ma.read_text(encoding="utf-8")
            bad_src = orig_ma.replace("gd.setStroke(Math.max(1, dp(1)), p.border);", "")
            self.assertNotEqual(bad_src, orig_ma)
            bad_ma = Path(td) / "MainActivity.java"
            bad_ma.write_text(bad_src, encoding="utf-8")
            for label, paths in (
                ("pass", (tp, gm, ma, mr)),
                ("fail", (tp, gm, bad_ma, mr)),
            ):
                single = subprocess.run(
                    [
                        java_bin,
                        "-cp",
                        str(helper_dir),
                        "CaliberThemeAstCheck",
                        "--palette",
                        str(paths[0]),
                        "--guide",
                        str(paths[1]),
                        "--main",
                        str(paths[2]),
                        "--mirror",
                        str(paths[3]),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                expected: dict[str, list[str]] = {}
                for line in single.stdout.splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        expected.setdefault(k, []).append(v)
                batch_out, batch_err = gate._run_ast_check(
                    tp_path=paths[0], gm_path=paths[1], ma_path=paths[2], mr_path=paths[3]
                )
                self.assertEqual(batch_err, "", label)
                self.assertEqual(batch_out, expected, label)


if __name__ == "__main__":
    unittest.main()
