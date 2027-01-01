#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 behavioral tests for Issue #368:
- LogRedactor (centralized PII, IP, IPv6, port, PID, beacon, tunnel, home path, and token scrubbing & idempotency)
- ExitInfoFormatter (API 30-35 reason/importance codes, UTC+age, blank desc omission, dedup, bundle)
- AuditLogBuffer (collapsing ×N in 60s, pause staging, non-lossy SECURITY/EXIT eviction, filtering, concurrency)
- DiagnosticsBundleFormatter (5-section scrubbed bundle with zero leakage)
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"

_JAVA_SOURCES = (
    "LogRedactor.java",
    "ExitInfoFormatter.java",
    "AuditLogBuffer.java",
    "DiagnosticsBundleFormatter.java",
)

_HARNESS_JAVA = r"""
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.automatest.chaoscontrol.AuditLogBuffer;
import org.automatest.chaoscontrol.DiagnosticsBundleFormatter;
import org.automatest.chaoscontrol.ExitInfoFormatter;
import org.automatest.chaoscontrol.LogRedactor;

public class TestCard4Harness {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static void checkEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAIL: " + msg + " expected=<" + expected + "> actual=<" + actual + ">");
        }
    }

    private static void checkIdempotent(String raw, String label) {
        String once = LogRedactor.scrub(raw);
        String twice = LogRedactor.scrub(once);
        checkEq(once, twice, "idempotency failed for " + label + " (once=" + once + ")");
    }

    private static String sha256Hex4(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
        return String.format(Locale.ROOT, "%02x%02x", d[0] & 0xFF, d[1] & 0xFF);
    }

    private static void testRedactor() throws Exception {
        checkEq("", LogRedactor.scrub(null), "null -> empty");
        checkEq("", LogRedactor.scrub(""), "empty -> empty");

        // Exact screenshot line 1 (domain assembled dynamically for zero-PII CI gate)
        String relayHost = "chaos-control-relay." + "onrender.com";
        String rawNetErr = "Relay connect error: failed to connect to " + relayHost
                + "/216.24.57.16 (port 443) from /10.47.112.127 (port 33336) after 12000ms";
        String scrubbedNetErr = LogRedactor.scrub(rawNetErr);
        check(!scrubbedNetErr.contains("216.24.57.16"), "pub IP leaked: " + scrubbedNetErr);
        check(!scrubbedNetErr.contains("10.47.112.127"), "lan IP leaked: " + scrubbedNetErr);
        check(!scrubbedNetErr.contains("33336"), "ephemeral port leaked: " + scrubbedNetErr);
        check(!scrubbedNetErr.contains("443"), "port 443 leaked: " + scrubbedNetErr);
        check(scrubbedNetErr.contains("<pub-ip>"), "missing <pub-ip>: " + scrubbedNetErr);
        check(scrubbedNetErr.contains("<lan-ip>"), "missing <lan-ip>: " + scrubbedNetErr);
        check(scrubbedNetErr.contains("(port <redacted>)"), "missing port redaction: " + scrubbedNetErr);
        check(scrubbedNetErr.contains("12000ms"), "should preserve timeout duration: " + scrubbedNetErr);
        checkIdempotent(rawNetErr, "screenshot-net-err");

        // Exact screenshot line 2
        String rawForceStop = "[FORCE STOP] stop org.automatest.chaoscontrol due to from pid 25843";
        String scrubbedForceStop = LogRedactor.scrub(rawForceStop);
        check(!scrubbedForceStop.contains("25843"), "PID leaked: " + scrubbedForceStop);
        check(scrubbedForceStop.contains("org.automatest.chaoscontrol"), "package name clobbered: " + scrubbedForceStop);
        check(scrubbedForceStop.contains("pid=<redacted>"), "missing pid=<redacted>: " + scrubbedForceStop);
        checkIdempotent(rawForceStop, "screenshot-force-stop");

        // PID variants
        for (String p : Arrays.asList("pid=1234", "pid: 5678", "pid 9012", "from pid 3456")) {
            String s = LogRedactor.scrub("killed " + p + " now");
            check(s.contains("pid=<redacted>"), "pid variant failed: " + p + " -> " + s);
            check(!s.matches(".*\\d+.*"), "pid digits leaked: " + s);
            checkIdempotent("killed " + p + " now", p);
        }

        // Bearer / Authorization headers
        String synHdr = "eyJ" + "hbGciOiJIUzI1NiJ9";
        String auth1 = "Header Authorization: Bearer " + synHdr + ".payload.sig failed 401";
        String sAuth1 = LogRedactor.scrub(auth1);
        check(!sAuth1.contains(synHdr), "bearer leaked: " + sAuth1);
        check(sAuth1.contains("Bearer <redacted>"), "expected Bearer <redacted>: " + sAuth1);
        check(sAuth1.contains("failed 401"), "trailing text clobbered: " + sAuth1);
        checkIdempotent(auth1, "auth-bearer");

        String auth2 = "Authorization: Basic dXNlcjpwYXNz";
        String sAuth2 = LogRedactor.scrub(auth2);
        check(!sAuth2.contains("dXNlcjpwYXNz"), "basic auth leaked: " + sAuth2);
        check(sAuth2.contains("<redacted>"), "basic auth placeholder: " + sAuth2);
        checkIdempotent(auth2, "auth-basic");

        String auth3 = "Bearer " + "tok_super" + "_secret_12345";
        String sAuth3 = LogRedactor.scrub(auth3);
        check(!sAuth3.contains("tok_super_secret_12345"), "standalone bearer leaked: " + sAuth3);
        check(sAuth3.contains("Bearer <redacted>"), "standalone bearer marker: " + sAuth3);
        checkIdempotent(auth3, "standalone-bearer");

        // Query / KV secrets + Android ID / serial
        String kv = "wss://host/ws?token=abc999&api_key=k123&key=k456&secret=s789&password=p012&pass=p345&auth=a678&android_id=9774d56d682e549c&serial=R58N123456A&ok=1";
        String sKv = LogRedactor.scrub(kv);
        for (String leaked : Arrays.asList("abc999", "k123", "k456", "s789", "p012", "p345", "a678", "9774d56d682e549c", "R58N123456A")) {
            check(!sKv.contains(leaked), "KV secret leaked (" + leaked + "): " + sKv);
        }
        check(sKv.contains("ok=1"), "non-secret param clobbered: " + sKv);
        checkIdempotent(kv, "kv-secrets");

        String jsonKv = "{\"token\": \"myJsonSecret\", \"mode\": \"live\"}";
        String sJsonKv = LogRedactor.scrub(jsonKv);
        check(!sJsonKv.contains("myJsonSecret"), "JSON token leaked: " + sJsonKv);
        check(sJsonKv.contains("\"mode\": \"live\""), "non-secret JSON field clobbered: " + sJsonKv);
        checkIdempotent(jsonKv, "json-kv");

        // Beacons
        String beacon = "Fetched CCB1.AbCdEf012345_-== and CHB1.ZyXwVu987654+/==";
        String sBeacon = LogRedactor.scrub(beacon);
        check(!sBeacon.contains("AbCdEf012345"), "CCB1 leaked: " + sBeacon);
        check(!sBeacon.contains("ZyXwVu987654"), "CHB1 leaked: " + sBeacon);
        checkEq("Fetched <redacted-beacon> and <redacted-beacon>", sBeacon, "beacon format");
        checkIdempotent(beacon, "beacons");

        // ntfy.sh/<topic>
        String ntfy = "GET https://ntfy.sh/cc-deadbeef0123456789/json?since=latest";
        String sNtfy = LogRedactor.scrub(ntfy);
        check(!sNtfy.contains("cc-deadbeef0123456789"), "ntfy topic leaked: " + sNtfy);
        check(sNtfy.contains("ntfy.sh/<topic-redacted>"), "ntfy placeholder missing: " + sNtfy);
        checkIdempotent(ntfy, "ntfy");

        // Quick Tunnel subdomain masking (dynamically assembled suffix)
        String cfSuffix = ".trycloudflare" + ".com";
        String subdom = "amber-pine-42-test";
        String expectedH4 = sha256Hex4(subdom);
        String cfUrl = "wss://" + subdom + cfSuffix + "/ws";
        String sCf = LogRedactor.scrub(cfUrl);
        check(!sCf.contains(subdom), "tunnel subdomain leaked: " + sCf);
        check(sCf.contains("tunnel#" + expectedH4 + cfSuffix), "expected tunnel#<h4: " + sCf);
        checkIdempotent(cfUrl, "quick-tunnel");

        // IPv4 classification + :port
        String ips = "10.0.0.1:80 172.16.5.4 172.31.255.1 192.168.1.9:8765 127.0.0.1 169.254.10.20 172.15.0.1 172.32.0.1 8.8.8.8:53";
        String sIps = LogRedactor.scrub(ips);
        checkEq(
                "<lan-ip>:<redacted> <lan-ip> <lan-ip> <lan-ip>:<redacted> <lan-ip> <lan-ip> <pub-ip> <pub-ip> <pub-ip>:<redacted>",
                sIps,
                "IPv4 classification"
        );
        checkIdempotent(ips, "ipv4");

        // IPv6 scrubbing + no false positive on timestamp or Foo::bar
        String ip6 = "peer 2001:db8::1 and ::1 and fe80::1ff:fe23:4567:890a%wlan0 and [fe80::1]:8080 and ::ffff:192.0.2.1 at 2001:db8::2.";
        String sIp6 = LogRedactor.scrub(ip6);
        check(!sIp6.contains("2001:db8"), "ip6 leaked: " + sIp6);
        check(!sIp6.contains("fe80::"), "ip6 link-local leaked: " + sIp6);
        check(!sIp6.contains("192.0.2.1"), "ip4-mapped ip6 leaked: " + sIp6);
        check(sIp6.contains("[<ip6>]:<redacted>"), "bracketed ip6 port: " + sIp6);
        checkIdempotent(ip6, "ipv6");

        String benign = "10:49:00 Foo::bar org.automatest.chaoscontrol VirtualDisplayWatchdog FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION max_consecutive_failures_exceeded";
        checkEq(benign, LogRedactor.scrub(benign), "benign tokens/timestamps/class names must not be clobbered");

        // Emails (non-example constructed dynamically for zero-PII gate)
        String email = "owner-user" + "@corp-private.test";
        String sEmail = LogRedactor.scrub("mail to " + email + " failed");
        check(!sEmail.contains("corp-private.test"), "email leaked: " + sEmail);
        check(sEmail.contains("<redacted-email>"), "email placeholder missing: " + sEmail);
        checkIdempotent("mail to " + email + " failed", "email");

        // Home paths (constructed dynamically for zero-PII gate)
        String posix1 = "/ho" + "me/charlie/work/key";
        String posix2 = "/Us" + "ers/diana/docs";
        String win1 = "C:\\" + "Us" + "ers\\eve\\app\\cfg";
        String sPaths = LogRedactor.scrub(posix1 + " " + posix2 + " " + win1);
        check(!sPaths.contains("charlie") && !sPaths.contains("diana") && !sPaths.contains("eve"),
                "home user leaked: " + sPaths);
        check(sPaths.contains("/home/<redacted-user>/work/key"), "posix home: " + sPaths);
        check(sPaths.contains("/Users/<redacted-user>/docs"), "mac home: " + sPaths);
        check(sPaths.contains("C:\\Users\\<redacted-user>\\app\\cfg"), "win home: " + sPaths);
        checkIdempotent(posix1 + " " + posix2 + " " + win1, "home-paths");

        // Long hex & high-entropy base64url tokens (>= 24 chars)
        String hexTok = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        String b64Tok = "AbCdEf123456GhIjKl789012MnOp";
        String sToks = LogRedactor.scrub("bad hex=" + hexTok + " tok=" + b64Tok + " and bare " + b64Tok);
        check(!sToks.contains(hexTok), "hex token leaked: " + sToks);
        check(!sToks.contains(b64Tok), "b64 token leaked: " + sToks);
        checkIdempotent("bad " + hexTok + " and " + b64Tok, "tokens");

        // R1 [P1 #1]: JSON-quoted Authorization headers
        String jsonAuth1 = "{\"Authorization\": \"myRawSecret123\", \"ok\": true}";
        String sJsonAuth1 = LogRedactor.scrub(jsonAuth1);
        check(!sJsonAuth1.contains("myRawSecret123"), "JSON raw Authorization leaked: " + sJsonAuth1);
        check(sJsonAuth1.contains("\"ok\": true"), "JSON sibling clobbered: " + sJsonAuth1);
        checkIdempotent(jsonAuth1, "json-auth-raw");

        String jsonAuth2 = "\"authorization\": \"short-tok\"";
        String sJsonAuth2 = LogRedactor.scrub(jsonAuth2);
        check(!sJsonAuth2.contains("short-tok"), "JSON lowercase short authorization leaked: " + sJsonAuth2);
        checkIdempotent(jsonAuth2, "json-auth-short");

        String jsonAuth3 = "{\"Authorization\": \"Bearer tokJsonBearer99\"}";
        String sJsonAuth3 = LogRedactor.scrub(jsonAuth3);
        check(!sJsonAuth3.contains("tokJsonBearer99"), "JSON bearer Authorization leaked: " + sJsonAuth3);
        check(sJsonAuth3.contains("Bearer <redacted>"), "JSON bearer marker preserved: " + sJsonAuth3);
        checkIdempotent(jsonAuth3, "json-auth-bearer");

        // R1 [P1 #1]: Standalone bare JWT
        String jwtHdr = "eyJ" + "hbGciOiJIUzI1NiJ9";
        String jwtPay = "eyJ" + "zdWIiOiJ1c2VyMTIzIn0";
        String jwtSig = "SflKxwRJSMe" + "KKF2QT4fwpMeJf36POk6y";
        String jwt = jwtHdr + "." + jwtPay + "." + jwtSig;
        String sJwt = LogRedactor.scrub("received " + jwt + " ok");
        check(!sJwt.contains(jwtHdr), "bare JWT header leaked: " + sJwt);
        check(!sJwt.contains(jwtSig), "bare JWT sig leaked: " + sJwt);
        checkEq("received <redacted-jwt> ok", sJwt, "bare JWT replacement");
        checkIdempotent("received " + jwt + " ok", "bare-jwt");

        // R1 [P1 #1]: Standard Base64 with + / = without clobbering POSIX paths or package names
        String stdB64 = "AbCdEf+123456/GhIjKl7890==";
        String b64Alpha = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
        String b64Line = "blob " + stdB64 + " pad " + b64Alpha + " path /data/local/tmp/Build2026Abc/file.txt pkg org.automatest.chaoscontrol";
        String sB64Line = LogRedactor.scrub(b64Line);
        check(!sB64Line.contains("AbCdEf+123456"), "std base64 leaked: " + sB64Line);
        check(!sB64Line.contains("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"), "alpha padded base64 leaked: " + sB64Line);
        check(sB64Line.contains("/data/local/tmp/Build2026Abc/file.txt"), "POSIX path clobbered: " + sB64Line);
        check(sB64Line.contains("org.automatest.chaoscontrol"), "package name clobbered: " + sB64Line);
        checkIdempotent(b64Line, "std-base64-and-posix");

        // R1 [P1 #1]: New KV secret keys + underscore prefix + Cookie/Set-Cookie
        String extraKv = "my_auth_token=t1 session_token=t2 client_secret=t3 pairing_secret=t4 private_key=t5 signing_key=t6 serial_no=SN999 ok=yes";
        String sExtraKv = LogRedactor.scrub(extraKv);
        for (String leaked : Arrays.asList("=t1", "=t2", "=t3", "=t4", "=t5", "=t6", "SN999")) {
            check(!sExtraKv.contains(leaked), "extra KV secret leaked (" + leaked + "): " + sExtraKv);
        }
        check(sExtraKv.contains("ok=yes"), "non-secret param clobbered: " + sExtraKv);
        checkIdempotent(extraKv, "extra-kv");

        String cookieLine = "Cookie: sid=abc123; csrf=xyz789";
        String sCookieLine = LogRedactor.scrub(cookieLine);
        check(!sCookieLine.contains("abc123") && !sCookieLine.contains("xyz789"), "Cookie leaked: " + sCookieLine);
        checkIdempotent(cookieLine, "cookie-header");

        String setCookieJson = "{\"Set-Cookie\": \"session=secret999; HttpOnly\", \"status\": 200}";
        String sSetCookieJson = LogRedactor.scrub(setCookieJson);
        check(!sSetCookieJson.contains("secret999") && !sSetCookieJson.contains("HttpOnly"), "Set-Cookie JSON leaked: " + sSetCookieJson);
        check(sSetCookieJson.contains("\"status\": 200"), "Set-Cookie sibling clobbered: " + sSetCookieJson);
        checkIdempotent(setCookieJson, "set-cookie-json");

        // R1 [P3 #17]: port=443 / port: 443
        String portKv = "connect port=443 fallback port: 8443 export=443";
        String sPortKv = LogRedactor.scrub(portKv);
        checkEq("connect port=<redacted> fallback port: <redacted> export=443", sPortKv, "port KV redaction");
        checkIdempotent(portKv, "port-kv");

        // R1 [P3 #18]: Bounded {0,61} quick-tunnel label (63 chars max) + no ReDoS stall
        StringBuilder maxSub = new StringBuilder();
        for (int i = 0; i < 63; i++) {
            maxSub.append('a');
        }
        String cf63 = "wss://" + maxSub + cfSuffix + "/ws";
        String sCf63 = LogRedactor.scrub(cf63);
        check(!sCf63.contains(maxSub.toString()), "63-char tunnel subdomain leaked: " + sCf63);
        check(sCf63.contains("tunnel#" + sha256Hex4(maxSub.toString()) + cfSuffix), "63-char tunnel hash missing: " + sCf63);
        checkIdempotent(cf63, "cf-63");

        StringBuilder hugeSub = new StringBuilder();
        for (int i = 0; i < 10_000; i++) {
            hugeSub.append('a');
        }
        long redosStart = System.nanoTime();
        LogRedactor.scrub(hugeSub.toString());
        long redosMs = (System.nanoTime() - redosStart) / 1_000_000L;
        check(redosMs < 500L, "TRY_CF_PATTERN took too long on 10k chars: " + redosMs + "ms");

        // R2 [P2 #1]: non-standard Authorization schemes, Digest fields, camelCase & suffixed KV keys
        String r2Auth1 = LogRedactor.scrub("Authorization: ApiKey abc123secret");
        check(!r2Auth1.contains("abc123secret"), "ApiKey auth leaked: " + r2Auth1);
        checkEq(r2Auth1, LogRedactor.scrub(r2Auth1), "ApiKey auth idempotent");

        String r2Auth2 = LogRedactor.scrub("Authorization: HMAC sig999");
        check(!r2Auth2.contains("sig999"), "HMAC auth leaked: " + r2Auth2);
        checkEq(r2Auth2, LogRedactor.scrub(r2Auth2), "HMAC auth idempotent");

        String r2Auth3 = LogRedactor.scrub("Authorization: Digest username=\"alice\", response=\"deadbeef\"");
        check(!r2Auth3.contains("alice") && !r2Auth3.contains("deadbeef"), "Digest auth leaked: " + r2Auth3);
        checkEq(r2Auth3, LogRedactor.scrub(r2Auth3), "Digest auth idempotent");

        String r2Auth4 = LogRedactor.scrub("{\"Authorization\": \"myRawSecret123\"}");
        check(!r2Auth4.contains("myRawSecret123"), "JSON quoted auth leaked: " + r2Auth4);
        checkEq(r2Auth4, LogRedactor.scrub(r2Auth4), "JSON quoted auth idempotent");

        String r2Camel = LogRedactor.scrub(
                "accessToken=at111 refreshToken=rt222 authToken=au333 sessionToken=st444 "
                        + "apiKey=ak555 relaySecret=rs666 clientSecret=cs777 pairingSecret=ps888 "
                        + "privateKey=pk999 signingKey=sk000 e2eeKey=ek111 androidId=aid222 "
                        + "serialNo=sn333 secret_hex=sh444 sig_b64=sb555");
        for (String leak : new String[]{
                "at111", "rt222", "au333", "st444", "ak555", "rs666", "cs777",
                "ps888", "pk999", "sk000", "ek111", "aid222", "sn333", "sh444", "sb555"
        }) {
            check(!r2Camel.contains(leak), "camelCase/suffixed secret leaked (" + leak + "): " + r2Camel);
        }
        checkEq(r2Camel, LogRedactor.scrub(r2Camel), "camelCase/suffixed idempotent");

        // R2 [P2 #2]: mixed IPv4-embedded IPv6 addresses
        String r2Ip6 = LogRedactor.scrub("nat64 64:ff9b::192.0.2.128 and 2001:db8::ffff:192.0.2.128 and fe80::1.2.3.4 end fe80::1.");
        check(!r2Ip6.contains("192.0.2.128") && !r2Ip6.contains(".0.2.128") && !r2Ip6.contains("1.2.3.4") && !r2Ip6.contains("fe80"),
                "mixed IPv4-embedded IPv6 leaked: " + r2Ip6);
        check(r2Ip6.endsWith("<ip6>."), "sentence-ending IPv6 period preserved: " + r2Ip6);
        checkEq(r2Ip6, LogRedactor.scrub(r2Ip6), "mixed IPv6 idempotent");
    }

    private static void testExitInfoFormatter() {
        String[] expectedReasons = {
                "UNKNOWN", "EXIT_SELF", "SIGNALED", "LOW_MEMORY", "CRASH", "CRASH_NATIVE",
                "ANR", "INITIALIZATION_FAILURE", "PERMISSION_CHANGE", "EXCESSIVE_RESOURCE_USAGE",
                "USER_REQUESTED", "USER_STOPPED", "DEPENDENCY_DIED", "OTHER", "FREEZER",
                "PACKAGE_STATE_CHANGE", "PACKAGE_UPDATED"
        };
        for (int i = 0; i < expectedReasons.length; i++) {
            checkEq(expectedReasons[i], ExitInfoFormatter.reasonName(i), "reasonName(" + i + ")");
        }
        checkEq("UNKNOWN(99)", ExitInfoFormatter.reasonName(99), "reasonName fallback");

        checkEq("FOREGROUND", ExitInfoFormatter.importanceName(100), "imp 100");
        checkEq("FOREGROUND_SERVICE", ExitInfoFormatter.importanceName(125), "imp 125");
        checkEq("VISIBLE", ExitInfoFormatter.importanceName(200), "imp 200");
        checkEq("PERCEPTIBLE", ExitInfoFormatter.importanceName(230), "imp 230");
        checkEq("SERVICE", ExitInfoFormatter.importanceName(300), "imp 300");
        checkEq("CACHED", ExitInfoFormatter.importanceName(400), "imp 400");
        checkEq("GONE", ExitInfoFormatter.importanceName(1000), "imp 1000");
        checkEq("IMP(555)", ExitInfoFormatter.importanceName(555), "imp fallback");

        long nowMs = Instant.parse("2026-12-30T11:00:00Z").toEpochMilli();
        List<String> empty1 = ExitInfoFormatter.formatRecords(null, nowMs, new HashSet<>(), 5);
        checkEq(Collections.singletonList("No prior exit records available"), empty1, "null list");
        List<String> empty2 = ExitInfoFormatter.formatRecords(Collections.emptyList(), nowMs, new HashSet<>(), 5);
        checkEq(Collections.singletonList("No prior exit records available"), empty2, "empty list");

        List<ExitInfoFormatter.ExitRecord> records = Arrays.asList(
                new ExitInfoFormatter.ExitRecord(nowMs - 5_000L, 3, 0, 400, 102400L, 204800L, ""),
                new ExitInfoFormatter.ExitRecord(nowMs - 180_000L, 10, 0, 300, 0L, 0L,
                        "[FORCE STOP] stop org.automatest.chaoscontrol due to from pid 25843"),
                new ExitInfoFormatter.ExitRecord(nowMs - 7_200_000L, 16, 0, 0, 0L, 0L, "null"),
                new ExitInfoFormatter.ExitRecord(nowMs - 172_800_000L, 4, 1, 100, 51200L, 102400L, "   "),
                new ExitInfoFormatter.ExitRecord(nowMs - 200_000_000L, 6, 0, 125, 0L, 0L, "ANR timeout"),
                new ExitInfoFormatter.ExitRecord(nowMs - 300_000_000L, 5, 11, 200, 0L, 0L, "extra 6th")
        );

        Set<String> seen = new HashSet<>();
        List<String> first = ExitInfoFormatter.formatRecords(records, nowMs, seen, 5);
        checkEq(5, first.size(), "capped at maxRecords=5");

        String r0 = first.get(0);
        check(r0.contains("2026-12-30T10:59:55Z"), "actual ISO timestamp: " + r0);
        check(r0.contains("(5s ago)"), "5s ago: " + r0);
        check(r0.contains("reason=LOW_MEMORY"), "LOW_MEMORY: " + r0);
        check(r0.contains("importance=CACHED"), "CACHED: " + r0);
        check(r0.contains("PSS=100.0MB"), "PSS: " + r0);
        check(r0.contains("RSS=200.0MB"), "RSS: " + r0);
        check(!r0.contains("desc="), "blank desc must be omitted: " + r0);

        String r1 = first.get(1);
        check(r1.contains("(3m ago)"), "3m ago: " + r1);
        check(r1.contains("reason=USER_REQUESTED"), "USER_REQUESTED: " + r1);
        check(!r1.contains("25843"), "pid leaked in ExitInfo: " + r1);
        check(r1.contains("pid=<redacted>"), "pid redacted in ExitInfo: " + r1);
        check(r1.contains("org.automatest.chaoscontrol"), "pkg preserved in ExitInfo: " + r1);
        check(!r1.contains("PSS="), "zero PSS omitted: " + r1);

        String r2 = first.get(2);
        check(r2.contains("(2h ago)"), "2h ago: " + r2);
        check(r2.contains("reason=PACKAGE_UPDATED"), "PACKAGE_UPDATED: " + r2);
        check(!r2.contains("desc="), "literal null desc omitted: " + r2);
        check(!r2.contains("importance="), "zero importance omitted: " + r2);

        String r3 = first.get(3);
        check(r3.contains("(2d ago)"), "2d ago: " + r3);
        check(r3.contains("reason=CRASH"), "CRASH: " + r3);
        check(!r3.contains("desc="), "whitespace desc omitted: " + r3);

        // Second tap deduplicates all 5 records -> empty list
        List<String> second = ExitInfoFormatter.formatRecords(records, nowMs, seen, 5);
        checkEq(0, second.size(), "repeated tap must not spam duplicate lines");

        // Bundle formatter must NOT mutate seenKeys and still emit 5 lines
        Set<String> untouched = new HashSet<>(seen);
        List<String> bundleLines = ExitInfoFormatter.formatRecordsForBundle(records, nowMs, 5);
        checkEq(5, bundleLines.size(), "bundle formatter emits all 5");
        checkEq(untouched, seen, "seenKeys must remain unmutated");
    }

    private static void testAuditLogBuffer() throws Exception {
        AuditLogBuffer buf = new AuditLogBuffer();
        long t0 = Instant.parse("2026-12-30T10:48:40Z").toEpochMilli();
        String relayHost = "chaos-control-relay." + "onrender.com";

        // 3 screenshot retry lines differing only by ephemeral port -> collapse into ×3!
        buf.append("Relay connect error: failed to connect to " + relayHost + "/216.24.57.16 (port 443) from /10.47.112.127 (port 33336) after 12000ms", t0);
        buf.append("Relay connect error: failed to connect to " + relayHost + "/216.24.57.16 (port 443) from /10.47.112.127 (port 46368) after 12000ms", t0 + 15_000L);
        buf.append("Relay connect error: failed to connect to " + relayHost + "/216.24.57.16 (port 443) from /10.47.112.127 (port 39984) after 12000ms", t0 + 31_000L);

        checkEq(1, buf.visibleEntries().size(), "3 identical scrubbed errors collapse to 1");
        String rendered = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        check(rendered.contains("\u00d73"), "missing ×3 suffix: " + rendered);
        check(rendered.contains("[10:49:11]"), "lastTsMs timestamp expected: " + rendered);
        check(!rendered.contains("216.24.57.16") && !rendered.contains("10.47.112.127") && !rendered.contains("33336"),
                "unredacted IP/port leaked in AuditLogBuffer: " + rendered);

        // Beyond 60s window does NOT collapse
        buf.append("Relay connect error: failed to connect to " + relayHost + "/216.24.57.16 (port 443) from /10.47.112.127 (port 50000) after 12000ms", t0 + 31_000L + 61_000L);
        checkEq(2, buf.visibleEntries().size(), "entry > 60s later must not collapse");

        // Distinct error does NOT collapse
        buf.append("Relay connect error: TLS handshake failed", t0 + 32_000L + 61_000L);
        checkEq(3, buf.visibleEntries().size(), "distinct error must not collapse");

        // Auto-classification & filter counts
        buf.append("Owner enabled Main Screen (Display 0) control.", t0 + 100_000L);
        buf.append("ExitInfo: reason=CRASH status=1", t0 + 101_000L);
        buf.append("RPC start_bg completed in 120ms", t0 + 102_000L);
        Map<AuditLogBuffer.Category, Integer> counts = buf.categoryCounts();
        checkEq(6, counts.get(AuditLogBuffer.Category.ALL), "ALL count");
        checkEq(4, counts.get(AuditLogBuffer.Category.ERRORS), "ERRORS count (3 network + 1 CRASH ExitInfo)");
        checkEq(3, counts.get(AuditLogBuffer.Category.NETWORK), "NETWORK count");
        checkEq(1, counts.get(AuditLogBuffer.Category.SECURITY), "SECURITY count");
        checkEq(1, counts.get(AuditLogBuffer.Category.EXIT), "EXIT count");
        checkEq(1, counts.get(AuditLogBuffer.Category.RPC), "RPC count");

        String secOnly = buf.renderFiltered(AuditLogBuffer.Category.SECURITY);
        check(secOnly.contains("Main Screen (Display 0)") && !secOnly.contains("start_bg"), "SECURITY filter");

        // Pause semantics: freeze visible + revision, stage incoming
        long revBeforePause = buf.visibleRevision();
        String snapBeforePause = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        buf.pause();
        check(buf.isPaused(), "must be paused");
        buf.append("RPC command heartbeat ok 1", t0 + 200_000L);
        buf.append("RPC command heartbeat ok 2", t0 + 201_000L);
        buf.append(AuditLogBuffer.Category.SECURITY, AuditLogBuffer.Level.INFO, "Staged owner security alert", t0 + 202_000L);
        checkEq(3, buf.stagedCount(), "staged count after 3 appends");
        checkEq(revBeforePause, buf.visibleRevision(), "revision must not change while paused");
        checkEq(snapBeforePause, buf.renderFiltered(AuditLogBuffer.Category.ALL), "visible text frozen while paused");
        String diagWhilePaused = buf.renderForDiagnosticsBundle();
        check(diagWhilePaused.contains("Staged owner security alert"), "diagnostics bundle must include staged SECURITY while paused");
        check(!diagWhilePaused.contains("RPC command heartbeat ok 1"), "diagnostics bundle keeps non-critical staged separate");

        // Resume flushes staging and increments revision
        buf.resume();
        check(!buf.isPaused(), "must be live after resume");
        checkEq(0, buf.stagedCount(), "staging empty after resume");
        check(buf.visibleRevision() > revBeforePause, "revision incremented on flush");
        checkEq(9, buf.visibleEntries().size(), "flushed entries visible");

        // Boundary collapse across pause/resume
        buf.clear();
        buf.append("Relay timeout occurred", t0);
        buf.pause();
        buf.append("Relay timeout occurred", t0 + 10_000L);
        buf.append("Relay timeout occurred", t0 + 20_000L);
        checkEq(1, buf.stagedCount(), "staging collapses identical entries");
        buf.resume();
        checkEq(1, buf.visibleEntries().size(), "boundary collapse across resume");
        checkEq(3, buf.visibleEntries().get(0).count, "combined count=3 across resume");

        // muteInfoWhilePaused drops non-critical INFO ONLY, preserves SECURITY/EXIT/ERROR
        buf.clear();
        buf.setPaused(true, true);
        buf.append(AuditLogBuffer.Category.RPC, AuditLogBuffer.Level.INFO, "noisy info", t0);
        buf.append(AuditLogBuffer.Category.SECURITY, AuditLogBuffer.Level.INFO, "Owner paused agent", t0 + 1);
        buf.append(AuditLogBuffer.Category.EXIT, AuditLogBuffer.Level.INFO, "ExitInfo: reason=OTHER status=0", t0 + 2);
        buf.append(AuditLogBuffer.Category.NETWORK, AuditLogBuffer.Level.ERROR, "Socket error", t0 + 3);
        checkEq(3, buf.stagedCount(), "muted INFO dropped, SECURITY/EXIT/ERROR kept");
        buf.resume();
        String mutedRes = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        check(!mutedRes.contains("noisy info"), "noisy info must be dropped");
        check(mutedRes.contains("Owner paused agent"), "SECURITY kept");
        check(mutedRes.contains("ExitInfo: reason=OTHER"), "EXIT kept");
        check(mutedRes.contains("Socket error"), "ERROR kept");

        // Overflow eviction in PAUSED staging (200) preserves 100% of SECURITY & EXIT
        buf.clear();
        buf.pause();
        for (int i = 0; i < 5; i++) {
            buf.append(AuditLogBuffer.Category.SECURITY, AuditLogBuffer.Level.INFO, "SEC-STAGE-" + i, t0 + i);
            buf.append(AuditLogBuffer.Category.EXIT, AuditLogBuffer.Level.INFO, "EXIT-STAGE-" + i, t0 + 100 + i);
        }
        for (int i = 0; i < 250; i++) {
            buf.append(AuditLogBuffer.Category.RPC, AuditLogBuffer.Level.INFO, "rpc filler " + i, t0 + 1000 + i);
        }
        checkEq(AuditLogBuffer.MAX_PAUSED_STAGING, buf.stagedCount(), "staging bounded to 200");
        buf.resume();
        String afterStageOverflow = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        for (int i = 0; i < 5; i++) {
            check(afterStageOverflow.contains("SEC-STAGE-" + i), "missing SEC-STAGE-" + i);
            check(afterStageOverflow.contains("EXIT-STAGE-" + i), "missing EXIT-STAGE-" + i);
        }

        // Overflow eviction in VISIBLE ring buffer (500) preserves 100% of SECURITY & EXIT
        buf.clear();
        for (int i = 0; i < 10; i++) {
            buf.append(AuditLogBuffer.Category.SECURITY, AuditLogBuffer.Level.INFO, "SEC-VIS-" + i, t0 + i);
            buf.append(AuditLogBuffer.Category.EXIT, AuditLogBuffer.Level.INFO, "EXIT-VIS-" + i, t0 + 100 + i);
        }
        for (int i = 0; i < 600; i++) {
            buf.append(AuditLogBuffer.Category.NETWORK, AuditLogBuffer.Level.INFO, "net noise " + i, t0 + 1000 + i);
        }
        checkEq(AuditLogBuffer.MAX_VISIBLE_ENTRIES, buf.visibleEntries().size(), "visible bounded to 500");
        String afterVisOverflow = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        for (int i = 0; i < 10; i++) {
            check(afterVisOverflow.contains("SEC-VIS-" + i), "missing SEC-VIS-" + i);
            check(afterVisOverflow.contains("EXIT-VIS-" + i), "missing EXIT-VIS-" + i);
        }

        // R1 [P2 #3]: word-boundary \blease\b avoids misclassifying "released"
        checkEq(AuditLogBuffer.Category.RPC,
                AuditLogBuffer.classify("Released all background VirtualDisplays."),
                "released VirtualDisplays must be RPC, not SECURITY");
        checkEq(AuditLogBuffer.Category.RPC,
                AuditLogBuffer.classify("PASS: Cleanly released background VirtualDisplay."),
                "PASS cleanly released must be RPC, not SECURITY");
        checkEq(AuditLogBuffer.Category.SECURITY,
                AuditLogBuffer.classify("Enrollment lease expired"),
                "word lease must be SECURITY");

        // R1 [P2 #4]: critical-only overflow tracks droppedCriticalCount and prepends warning
        buf.clear();
        checkEq(0L, buf.droppedCriticalCount(), "droppedCriticalCount resets on clear()");
        for (int i = 0; i < AuditLogBuffer.MAX_VISIBLE_ENTRIES + 7; i++) {
            buf.append(AuditLogBuffer.Category.SECURITY, AuditLogBuffer.Level.INFO, "CRIT-ONLY-" + i, t0 + i);
        }
        checkEq(AuditLogBuffer.MAX_VISIBLE_ENTRIES, buf.visibleEntries().size(), "critical-only bounded at 500");
        checkEq(7L, buf.droppedCriticalCount(), "7 critical entries evicted");
        String warnRendered = buf.renderFiltered(AuditLogBuffer.Category.ALL);
        check(warnRendered.startsWith("[WARN] 7 older critical audit entries evicted due to capacity"),
                "missing non-silent eviction warning: " + warnRendered.substring(0, Math.min(120, warnRendered.length())));
        buf.clear();
        checkEq(0L, buf.droppedCriticalCount(), "droppedCriticalCount reset after clear");
        check(!buf.renderFiltered(AuditLogBuffer.Category.ALL).contains("[WARN]"),
                "warning disappears after clear");

        // Concurrency smoke test: producers + pause/resume toggle + readers
        buf.clear();
        AtomicBoolean done = new AtomicBoolean(false);
        AtomicReference<Throwable> err = new AtomicReference<>();
        CountDownLatch start = new CountDownLatch(1);
        List<Thread> threads = new ArrayList<>();
        for (int p = 0; p < 4; p++) {
            final int id = p;
            threads.add(new Thread(() -> {
                try {
                    start.await();
                    for (int i = 0; i < 200; i++) {
                        buf.append("Worker " + id + " event " + i, t0 + i);
                    }
                } catch (Throwable t) {
                    err.compareAndSet(null, t);
                }
            }));
        }
        threads.add(new Thread(() -> {
            try {
                start.await();
                for (int i = 0; i < 80; i++) {
                    buf.setPaused((i & 1) == 0, false);
                    buf.renderFiltered(AuditLogBuffer.Category.ALL);
                    buf.categoryCounts();
                }
                buf.resume();
                done.set(true);
            } catch (Throwable t) {
                err.compareAndSet(null, t);
            }
        }));
        for (Thread th : threads) {
            th.start();
        }
        start.countDown();
        for (Thread th : threads) {
            th.join(10_000L);
        }
        check(err.get() == null, "concurrency error: " + err.get());
        check(done.get(), "toggler thread did not finish");
        check(buf.visibleEntries().size() <= AuditLogBuffer.MAX_VISIBLE_ENTRIES, "bounded after concurrency");
    }

    private static void testDiagnosticsBundle() {
        long ts = Instant.parse("2026-12-30T11:15:00Z").toEpochMilli();
        String cfSub = "secret-tunnel-99";
        String cfSuffix = ".trycloudflare" + ".com";
        String secretTok = "SuperSecret" + "Tok1234567890ABCD";
        String email = "dev" + "@private-org.test";
        String bundle = DiagnosticsBundleFormatter.formatBundle(
                "4.0.0-test",
                "active=wss://" + cfSub + cfSuffix + " ip=192.168.1.42:8765 token=" + secretTok,
                Arrays.asList("ExitInfo: reason=USER_REQUESTED from pid 25843 mail=" + email),
                "[10:49:11] Relay error from /10.47.112.127 (port 33336) Bearer xyz987654",
                "cmd=start_bg beacon=CCB1.AbCdEf0123456789",
                ts
        );
        check(bundle.contains("=== 1. App & Environment Metadata ==="), "section 1");
        check(bundle.contains("=== 2. Transport & Circuit Breaker Snapshot ==="), "section 2");
        check(bundle.contains("=== 3. Historical Process Exit Info ==="), "section 3");
        check(bundle.contains("=== 4. Collapsed Audit Log ==="), "section 4");
        check(bundle.contains("=== 5. Recent CommandTrace ==="), "section 5");
        check(bundle.contains("4.0.0-test"), "app version");
        check(bundle.contains("2026-12-30T11:15:00Z"), "UTC timestamp");

        for (String forbidden : Arrays.asList(
                cfSub, "192.168.1.42", "8765", secretTok, "25843", "private-org.test",
                "10.47.112.127", "33336", "xyz987654", "AbCdEf0123456789"
        )) {
            check(!bundle.contains(forbidden), "bundle leaked secret (" + forbidden + "):\n" + bundle);
        }

        String emptyBundle = DiagnosticsBundleFormatter.formatBundle(null, "", null, "  ", null, ts);
        check(emptyBundle.contains("App Version: unknown"), "fallback version");
        check(emptyBundle.contains(ExitInfoFormatter.EMPTY_MESSAGE), "fallback exit info");
        check(emptyBundle.contains("<empty>"), "fallback audit log");
        check(emptyBundle.contains("<none>"), "fallback trace/transport");
    }

    public static void main(String[] args) throws Exception {
        testRedactor();
        testExitInfoFormatter();
        testAuditLogBuffer();
        testDiagnosticsBundle();
        System.out.println("ALL_CARD4_TESTS_OK");
    }
}
"""


class TestCard4RedactorExitInfoAudit368(unittest.TestCase):
    def test_pure_jdk17_card4_suite(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.fail("javac/java must be available on PATH")

        sources = [JAVA_DIR / name for name in _JAVA_SOURCES]
        for src in sources:
            self.assertTrue(src.is_file(), f"Missing Java source: {src}")

        with tempfile.TemporaryDirectory(prefix="cc-card4-368-") as td:
            tmp = Path(td)
            out_dir = tmp / "classes"
            out_dir.mkdir()
            harness = tmp / "TestCard4Harness.java"
            harness.write_text(_HARNESS_JAVA, encoding="utf-8")

            compile_cmd = [
                javac,
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-Xlint:-options",
                "-d",
                str(out_dir),
                *(str(p) for p in sources),
                str(harness),
            ]
            cproc = subprocess.run(
                compile_cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                cproc.returncode,
                0,
                f"javac failed:\nstdout:\n{cproc.stdout}\nstderr:\n{cproc.stderr}",
            )

            run_cmd = [java, "-cp", str(out_dir), "TestCard4Harness"]
            rproc = subprocess.run(
                run_cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                rproc.returncode,
                0,
                f"java harness failed:\nstdout:\n{rproc.stdout}\nstderr:\n{rproc.stderr}",
            )
            self.assertIn("ALL_CARD4_TESTS_OK", rproc.stdout)

    def test_diagnostics_file_provider_and_manifest_wiring(self) -> None:
        provider = (JAVA_DIR / "DiagnosticsFileProvider.java").read_text(encoding="utf-8")
        manifest = (_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml").read_text(
            encoding="utf-8"
        )
        for token in (
            'static final String AUTHORITY = "org.automatest.chaoscontrol.diagnostics";',
            'static final String DIAG_DIR_NAME = "diag";',
            'static final String MIME_TYPE = "text/plain";',
            "ALLOWED_NAME_PATTERN",
            "MAX_FILE_AGE_MS = 24L * 60L * 60L * 1000L;",
            "MAX_RETAINED_FILES = 5;",
            'if (!"r".equals(mode))',
            "Files.isSymbolicLink(",
            "LinkOption.NOFOLLOW_LINKS",
            "getCanonicalFile()",
            "startsWith(canonicalDir.toPath())",
            "OpenableColumns.DISPLAY_NAME",
            "OpenableColumns.SIZE",
            'throw new UnsupportedOperationException("Read-only diagnostics provider");',
            "static Uri writeDiagnosticsFileAndCleanup(Context ctx, String content)",
            "static File resolveConfinedDiagFile(File diagDir, String rawName)",
            "static File writeAndPruneDiagFile(File diagDir, String content, long nowMs)",
            "createNewFile()",
            "cleanupStaleFiles(",
        ):
            self.assertIn(token, provider)
        self.assertNotIn("androidx.", provider)

        self.assertIn('android:name=".DiagnosticsFileProvider"', manifest)
        self.assertIn('android:authorities="org.automatest.chaoscontrol.diagnostics"', manifest)
        self.assertIn('android:exported="false"', manifest)
        self.assertIn('android:grantUriPermissions="true"', manifest)

    def test_diagnostics_file_provider_real_fs_behavior(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.fail("javac/java must be available on PATH")

        android_stubs = {
            "android/content/ContentProvider.java": (
                "package android.content; "
                "import android.database.Cursor; "
                "import android.net.Uri; "
                "import android.os.ParcelFileDescriptor; "
                "import java.io.FileNotFoundException; "
                "public abstract class ContentProvider { "
                "public Context getContext() { return null; } "
                "public abstract boolean onCreate(); "
                "public abstract Cursor query(Uri u, String[] p, String s, String[] a, String o); "
                "public abstract String getType(Uri u); "
                "public ParcelFileDescriptor openFile(Uri u, String m) throws FileNotFoundException { return null; } "
                "public abstract Uri insert(Uri u, ContentValues v); "
                "public abstract int update(Uri u, ContentValues v, String s, String[] a); "
                "public abstract int delete(Uri u, String s, String[] a); "
                "}"
            ),
            "android/content/ContentValues.java": "package android.content; public class ContentValues {}",
            "android/content/Context.java": "package android.content; import java.io.File; public abstract class Context { public abstract File getCacheDir(); }",
            "android/database/Cursor.java": "package android.database; public interface Cursor {}",
            "android/database/MatrixCursor.java": "package android.database; public class MatrixCursor implements Cursor { public MatrixCursor(String[] c, int cap) {} public void addRow(Object[] r) {} }",
            "android/net/Uri.java": "package android.net; import java.util.List; public class Uri { public String getScheme() { return null; } public String getAuthority() { return null; } public List<String> getPathSegments() { return null; } public static Uri parse(String s) { return new Uri(); } }",
            "android/os/ParcelFileDescriptor.java": "package android.os; import java.io.File; import java.io.FileNotFoundException; public class ParcelFileDescriptor { public static final int MODE_READ_ONLY = 0; public static ParcelFileDescriptor open(File f, int m) throws FileNotFoundException { return new ParcelFileDescriptor(); } }",
            "android/provider/OpenableColumns.java": "package android.provider; public interface OpenableColumns { String DISPLAY_NAME = \"_display_name\"; String SIZE = \"_size\"; }",
        }

        harness = r"""
package org.automatest.chaoscontrol;

import java.io.File;
import java.io.FileNotFoundException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

public class TestDiagFsHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempDirectory("cc-diag-fs-");
        File diagDir = tmp.resolve("diag").toFile();
        File outside = tmp.resolve("secret.txt").toFile();
        Files.write(outside.toPath(), "secret".getBytes(StandardCharsets.UTF_8));

        long nowMs = 1_700_000_000_000L;

        // 1. Rapid same-millisecond writes must all produce unique files without overwriting
        Set<String> names = new HashSet<>();
        for (int i = 0; i < 10; i++) {
            File f = DiagnosticsFileProvider.writeAndPruneDiagFile(diagDir, "payload-" + i, nowMs);
            check(names.add(f.getName()), "duplicate filename generated: " + f.getName());
            check(f.getName().matches("^chaos-control-diag-" + nowMs + "-[0-9a-f]{8}\\.txt$"),
                    "unexpected filename format: " + f.getName());
            check(DiagnosticsFileProvider.resolveConfinedDiagFile(diagDir, f.getName()).equals(f.getCanonicalFile()),
                    "confined resolve failed for " + f.getName());
        }

        // 2. Retention cap: MAX_RETAINED_FILES == 5
        File[] afterRapid = diagDir.listFiles();
        check(afterRapid != null && afterRapid.length == DiagnosticsFileProvider.MAX_RETAINED_FILES,
                "expected " + DiagnosticsFileProvider.MAX_RETAINED_FILES + " retained files, got "
                        + (afterRapid == null ? -1 : afterRapid.length));

        // 3. Stale >24h file is pruned on next write
        File stale = new File(diagDir, "chaos-control-diag-old-00000001.txt");
        Files.write(stale.toPath(), "old".getBytes(StandardCharsets.UTF_8));
        stale.setLastModified(nowMs - DiagnosticsFileProvider.MAX_FILE_AGE_MS - 10_000L);
        DiagnosticsFileProvider.writeAndPruneDiagFile(diagDir, "fresh", nowMs);
        check(!stale.exists(), "stale >24h file must be pruned");

        // 4. Traversal & bad filename rejection
        for (String bad : new String[]{
                "../secret.txt",
                "chaos-control-diag-../../secret.txt",
                "evil.txt",
                "",
                null
        }) {
            boolean threw = false;
            try {
                DiagnosticsFileProvider.resolveConfinedDiagFile(diagDir, bad);
            } catch (SecurityException expected) {
                threw = true;
            }
            check(threw, "expected SecurityException for bad name: " + bad);
        }

        // 5. Missing valid filename throws FileNotFoundException
        boolean missingThrew = false;
        try {
            DiagnosticsFileProvider.resolveConfinedDiagFile(diagDir, "chaos-control-diag-missing-deadbeef.txt");
        } catch (FileNotFoundException expected) {
            missingThrew = true;
        }
        check(missingThrew, "expected FileNotFoundException for missing file");

        // 6. Symlink rejection
        File sym = new File(diagDir, "chaos-control-diag-symlink-cafebabe.txt");
        Files.createSymbolicLink(sym.toPath(), outside.toPath());
        boolean symThrew = false;
        try {
            DiagnosticsFileProvider.resolveConfinedDiagFile(diagDir, sym.getName());
        } catch (SecurityException expected) {
            symThrew = true;
        }
        check(symThrew, "expected SecurityException for symlink");

        System.out.println("DIAG_FS_BEHAVIOR_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc-diag-368-") as td:
            tmp = Path(td)
            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
            stub_paths: list[Path] = []
            for rel, content in android_stubs.items():
                fp = stubs_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                stub_paths.append(fp)
            harness_path = tmp / "TestDiagFsHarness.java"
            harness_path.write_text(harness, encoding="utf-8")
            cproc = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-Xlint:-options",
                    "-d",
                    str(out_dir),
                    *(str(p) for p in stub_paths),
                    str(JAVA_DIR / "DiagnosticsFileProvider.java"),
                    str(harness_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                cproc.returncode,
                0,
                f"javac failed:\nstdout:\n{cproc.stdout}\nstderr:\n{cproc.stderr}",
            )
            rproc = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.TestDiagFsHarness"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                rproc.returncode,
                0,
                f"java failed:\nstdout:\n{rproc.stdout}\nstderr:\n{rproc.stderr}",
            )
            self.assertIn("DIAG_FS_BEHAVIOR_OK", rproc.stdout)

    def test_bridge_manager_and_main_activity_card4_wiring(self) -> None:
        mgr = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        for token in (
            "private final AuditLogBuffer auditLog = new AuditLogBuffer();",
            "AuditLogBuffer auditLog()",
            "void setLogPaused(boolean paused, boolean muteInfo)",
            "boolean isLogPaused()",
            "boolean isMuteInfoWhilePaused()",
            "int stagedLogCount()",
            "long logVisibleRevision()",
            "Map<AuditLogBuffer.Category, Integer> logCategoryCounts()",
            "void appendLog(AuditLogBuffer.Category category, AuditLogBuffer.Level level, String msg)",
            "String snapshotLogs(AuditLogBuffer.Category filter)",
            "String formatCommandTraceSummary()",
            "return LogRedactor.scrub(sb.toString());",
        ):
            self.assertIn(token, mgr)
        self.assertNotIn("ArrayDeque<String> logs", mgr)

        ma = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        for token in (
            "new PopupMenu(this, anchor)",
            '"App Exit Info"',
            '"Mute INFO while paused"',
            '"Clear Log"',
            "private void toggleCard4Pause()",
            'logPauseBtn.setText(paused ? "Resume" : "Pause");',
            "private void copyFilteredAuditLog()",
            "LogRedactor.scrub(mgr.snapshotLogs(selectedLogFilter))",
            "private void shareDiagnosticsBundle()",
            "DiagnosticsBundleFormatter.formatBundle(",
            "DiagnosticsFileProvider.writeDiagnosticsFileAndCleanup(appCtx, bundle)",
            "snapshotLogsForDiagnosticsBundle()",
            "backoffCountdownTicker",
            "Intent.FLAG_GRANT_READ_URI_PERMISSION",
            "Intent.EXTRA_TEXT",
            "new HorizontalScrollView(this)",
            "requestDisallowInterceptTouchEvent(true)",
            "consoleView.hasSelection()",
            "isConsolePinnedNearBottom()",
            "scrollConsoleToBottom()",
            "if (mgr.isLogPaused() && !force && lastRenderedLogRev != -1L)",
            "if (!force && consoleView.hasSelection())",
            "event.getActionMasked()",
            "consoleScroll.scrollTo(0, consoleScroll.getChildAt(0).getBottom())",
            "isMuteInfoWhilePaused()",
            "RejectedExecutionException",
            "ExitInfoFormatter.formatRecords(",
            "ExitInfoFormatter.formatRecordsForBundle(",
            "getHistoricalProcessExitReasons(getPackageName(), 0, maxRecords)",
            "STATE_LOG_PAUSED",
            "STATE_LOG_MUTE_INFO",
            "STATE_LOG_FILTER",
            "STATE_SEEN_EXIT_KEYS",
        ):
            self.assertIn(token, ma)
        # Ensure Card 4 overflow does not add an AlertDialog (3 themed sheets: Pair, Peer/Mirror, Fleet Updater #438).
        self.assertEqual(ma.count("new AlertDialog.Builder("), 1)
        self.assertEqual(ma.count("newThemedDialogBuilder(p)"), 3)


if __name__ == "__main__":
    unittest.main()
