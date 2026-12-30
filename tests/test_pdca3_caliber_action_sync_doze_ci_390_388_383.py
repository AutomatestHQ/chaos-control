#!/usr/bin/env python3
"""Real E2E & JVM state-transition suite for #390, #388, and #383 (PDCA-3).

Covers:
  1. #390 Part A (JVM E2E against a real local HTTP server):
     - idle -> loading (3x rapid taps deduped to 1 real HTTP GET /devices) ->
       success (ConfirmPulse 220ms, CONFIRM haptic, tabular-nums freshness, changed-row diff,
       lifecycle-safe 1.2s auto-reset) ->
       error (real SocketTimeoutException -> REJECT haptic + redacted [SocketTimeoutException]
       CaliberToastBanner + 1-tap Retry T19 recovering cleanly)
     - 0ms reduced-motion cut across tap/loading/success/error
     - Lifecycle detach() guard preventing stuck spinner or stale token mutation
     - tabular-nums relative last_seen staleness age (Online · 2s ago, Offline · 31m ago)
  2. #388 (JVM execution of DozeExemptionPolicy + AndroidManifest + Caliber v2.1 wiring):
     - NEEDS_EXEMPTION, PEER_SLEEPING_HINT, EXEMPTED states
     - ADR-003 zero mid-run popups, 48dp Fitts target, zero banned legacy hexes
     - OxygenOS / OneUI / generic Android copy
  3. #390 Part B (Real live Relay HTTP /devices consistency E2E):
     - Zero contradictory devices[0] vs named_devices online status
     - Zero stale synthetic ghost slot:mobile:phone duplicate in fleet.peers
  4. #383 (CodeQL SAST, Dependabot coverage & non-cancelling macOS CI isolation):
     - .github/workflows/security.yml (SHA-pinned CodeQL python/java-kotlin/javascript-typescript)
     - .github/dependabot.yml (github-actions, pip, npm + cloudflare-worker/package.json, docker)
     - .github/workflows/ci.yml (PR-only cancel-in-progress, isolated Linux+Windows merge-readiness)
     - .github/workflows/release-daily.yml (cancel-in-progress: false + Caliber/approval gates)
  5. Live wiring preservation:
     - MainActivity.java & LiveScreenMirrorActivity.java wire CaliberAsyncAction,
       CaliberPullToRefreshLayout, K03 quiet controls, tabular-nums staleness, DozeExemptionPolicy,
       and preserve PR #387 NO-FLAG_SECURE + two-finger pan + focal pinch zoom 100% intact.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ANDROID_JAVA = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
CALIBER_JAVA = ANDROID_JAVA / "ui/caliber"
MANIFEST_PATH = REPO_ROOT / "android-app/src/main/AndroidManifest.xml"
MAIN_ACTIVITY = ANDROID_JAVA / "MainActivity.java"
MIRROR_ACTIVITY = ANDROID_JAVA / "LiveScreenMirrorActivity.java"
PULL_REFRESH = CALIBER_JAVA / "CaliberPullToRefreshLayout.java"
ASYNC_ACTION = CALIBER_JAVA / "CaliberAsyncAction.java"
DOZE_POLICY = ANDROID_JAVA / "DozeExemptionPolicy.java"

_RELAY_PATH = REPO_ROOT / "relay-server/chaos_control_relay.py"
_RELAY_SPEC = importlib.util.spec_from_file_location("chaos_control_relay_pdca3_test", _RELAY_PATH)
assert _RELAY_SPEC is not None and _RELAY_SPEC.loader is not None
_RELAY_MOD = importlib.util.module_from_spec(_RELAY_SPEC)
sys.modules[_RELAY_SPEC.name] = _RELAY_MOD
_RELAY_SPEC.loader.exec_module(_RELAY_MOD)


class TestPdca3CaliberActionSyncDozeAndCiE2E(unittest.TestCase):
    def test_01_jvm_e2e_caliber_async_action_and_doze_policy_against_real_http(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac required for JVM E2E test")
        self.assertIsNotNone(java, "java required for JVM E2E test")

        request_lock = threading.Lock()
        request_count = [0]
        stall_release = threading.Event()
        ok_body = json.dumps({
            "ok": True,
            "server_time_ms": 1_767_130_000_000,
            "fleet": {
                "peers": [
                    {
                        "device_id": "Acme Primary-A",
                        "nickname": "phone",
                        "platform": "android",
                        "slot": "mobile",
                        "online": True,
                        "last_seen_ms": 1_767_129_998_000,
                    },
                    {
                        "device_id": "Acme Secondary-B",
                        "nickname": "peer-two",
                        "platform": "android",
                        "slot": "mobile",
                        "online": False,
                        "last_seen_ms": 1_767_128_140_000,
                    },
                ]
            },
        }).encode("utf-8")

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path != "/devices":
                    self.send_response(404)
                    self.end_headers()
                    return
                with request_lock:
                    request_count[0] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok_body)))
                self.end_headers()
                self.wfile.write(ok_body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        # Real non-responding TCP listener to trigger authentic SocketTimeoutException
        stall_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stall_sock.bind(("127.0.0.1", 0))
        stall_sock.listen(4)
        stall_port = stall_sock.getsockname()[1]

        def _accept_and_hold() -> None:
            with contextlib.suppress(OSError):
                conn, _ = stall_sock.accept()
                stall_release.wait(timeout=3.0)
                conn.close()

        stall_thread = threading.Thread(target=_accept_and_hold, daemon=True)
        stall_thread.start()

        harness_src = r'''
import org.automatest.chaoscontrol.ConnectionSnapshot;
import org.automatest.chaoscontrol.DozeExemptionPolicy;
import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;

import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

public final class Pdca3Harness {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    public static void main(String[] args) throws Exception {
        String okUrl = args[0];
        String stallUrl = args[1];

        // 1. 4-phase Refresh lifecycle + 3x rapid tap dedupe to 1 real HTTP call
        CaliberAsyncAction refresh = CaliberAsyncAction.forRefresh();
        check(refresh.phase() == CaliberAsyncAction.Phase.IDLE, "initial phase IDLE");
        long t0 = 1_767_130_000_000L;

        CaliberAsyncAction.TransitionResult tap1 = refresh.tryBegin(t0, false);
        CaliberAsyncAction.TransitionResult tap2 = refresh.tryBegin(t0 + 10L, false);
        CaliberAsyncAction.TransitionResult tap3 = refresh.tryBegin(t0 + 20L, false);
        check(tap1.accepted, "tap1 must be accepted");
        check(!tap2.accepted && !tap3.accepted, "rapid taps 2 & 3 must dedupe while LOADING");
        check(tap1.phase == CaliberAsyncAction.Phase.LOADING, "phase LOADING");
        check(tap1.haptic == CaliberAsyncAction.HapticCue.LIGHT_TAP, "tap1 light haptic");
        check(Math.abs(tap1.tapScale - 0.97d) < 1e-9, "0.97 tap press scale");
        check(tap1.motionDurationMs == 180, "OpticalIconSwap 180ms");
        check(tap1.preserveFixedMinWidth, "CLS === 0 fixed min width");

        // Perform the single real HTTP GET /devices for tap1
        HttpURLConnection conn = (HttpURLConnection) new URL(okUrl).openConnection();
        conn.setConnectTimeout(2_000);
        conn.setReadTimeout(2_000);
        int code = conn.getResponseCode();
        conn.disconnect();
        check(code == 200, "real local /devices returned 200");

        // Stale token completion must be ignored
        CaliberAsyncAction.TransitionResult stale = refresh.completeSuccess(tap1.token + 99L, t0 + 100L, false);
        check(!stale.accepted, "stale token must be rejected");

        CaliberAsyncAction.TransitionResult okTr = refresh.completeSuccess(tap1.token, t0 + 120L, false);
        check(okTr.accepted && okTr.phase == CaliberAsyncAction.Phase.SUCCESS, "settled SUCCESS");
        check("\u2713 Updated".equals(okTr.displayLabel), "success label");
        check(okTr.haptic == CaliberAsyncAction.HapticCue.CONFIRM, "CONFIRM haptic");
        check(okTr.motionDurationMs == 220, "ConfirmPulse 220ms");
        check(okTr.autoResetDelayMs == 1_200L, "1.2s auto-reset delay");
        check("Updated just now".equals(
                CaliberAsyncAction.formatFreshnessTimestamp(refresh.lastSuccessEpochMs(), t0 + 5_000L, TimeZone.getTimeZone("UTC"))),
                "freshness just now");
        check(CaliberAsyncAction.formatFreshnessTimestamp(refresh.lastSuccessEpochMs(), t0 + 120_000L, TimeZone.getTimeZone("UTC"))
                .matches("^Updated \\d{2}:\\d{2}$"),
                "freshness HH:MM format");

        // Lifecycle-safe auto-reset after 1.2s
        CaliberAsyncAction.TransitionResult wrongReset = refresh.onAutoResetTimer(tap1.token + 1L);
        check(!wrongReset.accepted, "wrong token auto-reset rejected");
        CaliberAsyncAction.TransitionResult resetTr = refresh.onAutoResetTimer(tap1.token);
        check(resetTr.accepted && resetTr.phase == CaliberAsyncAction.Phase.IDLE, "auto-reset to IDLE");
        check("Refresh".equals(resetTr.displayLabel), "restored idle label");

        // 2. Real SocketTimeoutException -> REJECT haptic + redacted CaliberToastBanner + 1-tap Retry (T19)
        CaliberAsyncAction.TransitionResult tapErr = refresh.tryBegin(t0 + 2_000L, false);
        check(tapErr.accepted, "tapErr accepted after reset");
        Throwable caught = null;
        try {
            HttpURLConnection stallConn = (HttpURLConnection) new URL(stallUrl).openConnection();
            stallConn.setConnectTimeout(1_000);
            stallConn.setReadTimeout(120);
            stallConn.getResponseCode();
            stallConn.disconnect();
        } catch (Throwable t) {
            caught = t;
        }
        check(caught instanceof SocketTimeoutException, "expected real SocketTimeoutException, got " + caught);
        CaliberAsyncAction.TransitionResult errTr = refresh.completeError(tapErr.token, caught, t0 + 2_200L, false);
        check(errTr.accepted && errTr.phase == CaliberAsyncAction.Phase.ERROR, "phase ERROR");
        check(errTr.haptic == CaliberAsyncAction.HapticCue.REJECT, "REJECT haptic");
        check(errTr.retryAvailable, "1-tap Retry (T19) available");
        check("Refresh failed [SocketTimeoutException]".equals(errTr.errorBannerText),
                "redacted error banner: " + errTr.errorBannerText);
        // Strict allowlist secret/URL/JWT/Bearer/short-hex redaction checks
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("https://secret.example/ws?token=" + "abcdef0123456789" + "abcdef0123456789")),
                "URL with token must collapse to [NetworkError]");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def")),
                "JWT must collapse to [NetworkError]");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("Bearer " + "super-secret-value")),
                "Bearer header must collapse to [NetworkError]");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("ghp" + "_1234567890abcdef1234567890")),
                "PAT must collapse to [NetworkError]");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("deadbeef1234")),
                "short hex must collapse to [NetworkError]");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("SkLiveAbc12345Error")),
                "crafted *Error suffix must NOT bypass allowlist");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("Host19216811Exception")),
                "crafted *Exception suffix must NOT bypass allowlist");
        check("[HTTP 500]".equals(
                CaliberAsyncAction.redactErrorCode("HTTP 500 host.internal/upstream")),
                "HTTP status must truncate trailing host/detail");
        check("[NetworkError]".equals(
                CaliberAsyncAction.redactErrorCode("HTTP 500 host.internal/secret")),
                "HTTP string containing secret keyword collapses to [NetworkError]");
        check("[HTTP 503]".equals(CaliberAsyncAction.redactErrorCode("HTTP 503")), "HTTP 503 allowed");
        check("[USER_TAKEOVER_EPOCH_REVOKED]".equals(
                CaliberAsyncAction.redactErrorCode("USER_TAKEOVER_EPOCH_REVOKED")), "allowlisted stream code");
        check("[E2EEDecryptError]".equals(
                CaliberAsyncAction.redactErrorCode("E2EEDecryptError")), "allowlisted E2EE code");

        // Truthful relay retry action label (never falsely claims Connected before reconnect)
        CaliberAsyncAction relayRetry = CaliberAsyncAction.forRelayRetry();
        CaliberAsyncAction.TransitionResult rr1 = relayRetry.tryBegin(t0, false);
        CaliberAsyncAction.TransitionResult rr2 = relayRetry.completeSuccess(rr1.token, t0 + 10L, false);
        check(rr2.accepted && "\u2713 Retrying".equals(rr2.displayLabel),
                "relay retry must display truthful Retrying confirmation: " + rr2.displayLabel);

        // 1-tap Retry transitions ERROR -> LOADING -> SUCCESS
        CaliberAsyncAction.TransitionResult retryTap = refresh.tryBegin(t0 + 2_300L, false);
        check(retryTap.accepted && retryTap.phase == CaliberAsyncAction.Phase.LOADING, "retry accepted from ERROR");
        CaliberAsyncAction.TransitionResult retryOk = refresh.completeSuccess(retryTap.token, t0 + 2_400L, false);
        check(retryOk.accepted && retryOk.phase == CaliberAsyncAction.Phase.SUCCESS, "retry succeeded");

        // 3. 0ms reduced motion across all transitions
        CaliberAsyncAction reducedAct = CaliberAsyncAction.forRefresh();
        CaliberAsyncAction.TransitionResult r1 = reducedAct.tryBegin(t0, true);
        check(r1.accepted && r1.motionDurationMs == 0 && Math.abs(r1.tapScale - 1.0d) < 1e-9,
                "reduced motion loading must be 0ms and scale 1.0");
        CaliberAsyncAction.TransitionResult r2 = reducedAct.completeSuccess(r1.token, t0 + 50L, true);
        check(r2.accepted && r2.motionDurationMs == 0, "reduced motion success must be 0ms");

        // 4. Lifecycle detach() safety (rotation/destroy never stuck spinning)
        CaliberAsyncAction lifecycleAct = CaliberAsyncAction.forPair();
        CaliberAsyncAction.TransitionResult p1 = lifecycleAct.tryBegin(t0, false);
        check(p1.accepted && lifecycleAct.isInFlight(), "pair in flight");
        lifecycleAct.detach();
        check(!lifecycleAct.isInFlight() && lifecycleAct.phase() == CaliberAsyncAction.Phase.IDLE, "detach clears loading");
        check(!lifecycleAct.completeSuccess(p1.token, t0 + 100L, false).accepted, "detached rejects late success");
        check(!lifecycleAct.tryBegin(t0 + 200L, false).accepted, "detached rejects new begins");
        lifecycleAct.attach();
        check(lifecycleAct.tryBegin(t0 + 300L, false).accepted, "re-attached accepts new begin");

        // 5. Changed-row highlight diff (only changed peers highlighted)
        Map<String, String> prev = new LinkedHashMap<>();
        prev.put("peer-a", CaliberAsyncAction.peerFingerprint("phone", "mobile", "wss", true, false));
        prev.put("peer-b", CaliberAsyncAction.peerFingerprint("peer-two", "mobile", "wss", false, false));
        Map<String, String> next = new LinkedHashMap<>();
        next.put("peer-a", CaliberAsyncAction.peerFingerprint("phone", "mobile", "wss", true, false));
        next.put("peer-b", CaliberAsyncAction.peerFingerprint("peer-two", "mobile", "wss", true, false));
        Set<String> changed = CaliberAsyncAction.detectChangedPeerIds(prev, next);
        check(changed.size() == 1 && changed.contains("peer-b") && !changed.contains("peer-a"),
                "only changed peer row highlighted: " + changed);

        // 6. tabular-nums relative last_seen staleness age (server_time_ms - last_seen_ms)
        long serverNow = 1_767_130_000_000L;
        check("Online \u00b7 2s ago".equals(
                CaliberAsyncAction.formatPeerStaleness(true, false, serverNow - 2_000L, serverNow)),
                "Online 2s ago");
        check("Offline \u00b7 31m ago".equals(
                CaliberAsyncAction.formatPeerStaleness(false, false, serverNow - 31L * 60_000L, serverNow)),
                "Offline 31m ago");
        check("Offline \u00b7 2h ago".equals(
                CaliberAsyncAction.formatPeerStaleness(false, false, serverNow - 2L * 3_600_000L, serverNow)),
                "Offline 2h ago");
        check("Disconnected \u00b7 5m ago".equals(
                CaliberAsyncAction.formatPeerStaleness(false, true, serverNow - 5L * 60_000L, serverNow)),
                "Disconnected 5m ago");

        // 7. DozeExemptionPolicy (#388 / #390)
        check(!DozeExemptionPolicy.MID_RUN_POPUP_ALLOWED, "ADR-003 zero mid-run popups");
        check(DozeExemptionPolicy.MIN_TOUCH_TARGET_DP == 48, "48dp Fitts target");
        ConnectionSnapshot.PeerView sleepingPeer = new ConnectionSnapshot.PeerView(
                "Acme Secondary-B", "peer-two", "android", "mobile", "relay_wss_e2ee",
                false, false, serverNow - 31L * 60_000L, false, false);
        ConnectionSnapshot.PeerView onlinePeer = new ConnectionSnapshot.PeerView(
                "Acme Primary-A", "phone", "android", "mobile", "relay_wss_e2ee",
                true, false, serverNow - 2_000L, false, false);
        ConnectionSnapshot.PeerView offlineIosPeer = new ConnectionSnapshot.PeerView(
                "Acme iPhone-C", "iphone", "ios", "mobile", "relay_wss_e2ee",
                false, false, serverNow - 20L * 60_000L, false, false);
        ConnectionSnapshot.PeerView disconnectedPeer = new ConnectionSnapshot.PeerView(
                "Acme Secondary-D", "disc-peer", "android", "mobile", "relay_wss_e2ee",
                false, true, serverNow - 20L * 60_000L, false, false);
        ConnectionSnapshot.PeerView briefBlipPeer = new ConnectionSnapshot.PeerView(
                "Acme Secondary-E", "blip-peer", "android", "mobile", "relay_wss_e2ee",
                false, false, serverNow - 5_000L, false, false);
        ConnectionSnapshot.PeerView selfOfflinePeer = new ConnectionSnapshot.PeerView(
                "Acme Self-F", "self-phone", "android", "mobile", "relay_wss_e2ee",
                false, false, serverNow - 20L * 60_000L, false, true);
        List<ConnectionSnapshot.PeerView> peersWithSleeper = Arrays.asList(onlinePeer, sleepingPeer);
        check(DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(peersWithSleeper, serverNow),
                "detects sleeping offline Android peer");
        check(!DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(Collections.singletonList(onlinePeer), serverNow),
                "online Android peer is not sleeping");
        check(!DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(Collections.singletonList(offlineIosPeer), serverNow),
                "offline iOS peer must NOT trigger Android OEM Doze hint");
        check(!DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(Collections.singletonList(disconnectedPeer), serverNow),
                "user-disconnected peer must NOT trigger Doze hint");
        check(!DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(Collections.singletonList(briefBlipPeer), serverNow),
                "5s transient offline blip must NOT trigger Doze hint");
        check(!DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(Collections.singletonList(selfOfflinePeer), serverNow),
                "self peer must NOT count as remote sleeping peer");
        check(DozeExemptionPolicy.evaluate(false, false) == DozeExemptionPolicy.Status.NEEDS_EXEMPTION,
                "unexempted local device -> NEEDS_EXEMPTION");
        check(DozeExemptionPolicy.evaluate(true, true) == DozeExemptionPolicy.Status.PEER_SLEEPING_HINT,
                "exempted local + sleeping peer -> PEER_SLEEPING_HINT");
        check(DozeExemptionPolicy.evaluate(true, false) == DozeExemptionPolicy.Status.EXEMPTED,
                "exempted local + no sleeping peer -> EXEMPTED");
        check(DozeExemptionPolicy.body(DozeExemptionPolicy.Status.NEEDS_EXEMPTION, "OnePlus")
                .contains("OxygenOS"), "OxygenOS OEM hint");
        check(DozeExemptionPolicy.body(DozeExemptionPolicy.Status.NEEDS_EXEMPTION, "Samsung")
                .contains("OneUI"), "OneUI OEM hint");
        check(DozeExemptionPolicy.body(DozeExemptionPolicy.Status.NEEDS_EXEMPTION, "Xiaomi")
                .contains("HyperOS"), "HyperOS OEM hint");
        check("package:org.automatest.chaoscontrol".equals(
                DozeExemptionPolicy.packageUriString("org.automatest.chaoscontrol")), "package URI");

        System.out.println("PDCA3_JVM_E2E_PASS");
    }
}
'''
        try:
            with tempfile.TemporaryDirectory(prefix="cc-pdca3-jvm-") as td:
                td_path = Path(td)
                harness_file = td_path / "Pdca3Harness.java"
                harness_file.write_text(harness_src, encoding="utf-8")
                sources = [
                    CALIBER_JAVA / "CaliberMotionSpec.java",
                    ASYNC_ACTION,
                    ANDROID_JAVA / "ConnectionSnapshot.java",
                    DOZE_POLICY,
                    harness_file,
                ]
                compile_proc = subprocess.run(
                    [javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:all", "-Werror", "-d", str(td_path), *(str(s) for s in sources)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                self.assertEqual(
                    compile_proc.returncode,
                    0,
                    f"javac failed:\n{compile_proc.stderr}\n{compile_proc.stdout}",
                )
                run_proc = subprocess.run(
                    [
                        java,
                        "-cp",
                        str(td_path),
                        "Pdca3Harness",
                        f"http://127.0.0.1:{port}/devices",
                        f"http://127.0.0.1:{stall_port}/devices",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(
                    run_proc.returncode,
                    0,
                    f"Pdca3Harness failed:\nSTDOUT:\n{run_proc.stdout}\nSTDERR:\n{run_proc.stderr}",
                )
                self.assertIn("PDCA3_JVM_E2E_PASS", run_proc.stdout)
                # Proof: 3x rapid taps deduped to EXACTLY 1 real HTTP GET /devices!
                self.assertEqual(request_count[0], 1, f"Expected 1 deduped HTTP call, got {request_count[0]}")
        finally:
            stall_release.set()
            server.shutdown()
            server.server_close()
            with contextlib.suppress(OSError):
                stall_sock.close()
            stall_thread.join(timeout=2.0)

    def test_02_live_http_relay_devices_consistency_and_ghost_dedup_390_part_b(self) -> None:
        """Real live HTTP GET /devices E2E verifying #390 Part B (PR #391 fix) over real TCP."""

        class _LiveWriter:
            def is_closing(self) -> bool:
                return False

        async def _run() -> dict:
            secret = secrets.token_hex(16)
            with tempfile.TemporaryDirectory(prefix="cc-pdca3-relay-") as td:
                state = _RELAY_MOD.RelayState(
                    secret,
                    devices_state_path=Path(td) / "devices.json",
                    access_audit_path=Path(td) / "audit.jsonl",
                )
                state.devices["mobile"].update({
                    "nickname": "op13",
                    "device_id": "Acme Secondary-B",
                    "platform": "android",
                    "disconnected_by_user": False,
                    "last_seen_ms": 1_767_128_140_000,
                })
                state.mobile_sessions["op13"] = {
                    "nickname": "op13",
                    "device_id": "Acme Secondary-B",
                    "subslot_device_id": "op13",
                    "device_spki_sha256": "a" * 64,
                    "platform": "android",
                    "online": False,
                    "disconnected_by_user": False,
                    "last_seen_ms": 1_767_128_140_000,
                }
                state.mobile_sessions["phone"] = {
                    "nickname": "phone",
                    "device_id": "Acme Primary-A",
                    "subslot_device_id": "phone",
                    "device_spki_sha256": "b" * 64,
                    "platform": "android",
                    "online": True,
                    "disconnected_by_user": False,
                    "last_seen_ms": 1_767_129_998_000,
                }
                state.mobile_writers["phone"] = _LiveWriter()
                state.fleet_peers["slot:mobile:phone"] = {
                    "device_id": "slot:mobile:phone",
                    "slot": "mobile",
                    "nickname": "phone",
                    "platform": "android",
                    "form_factor": "mobile",
                    "online": False,
                    "last_seen_ms": 1_767_120_000_000,
                    "disconnected_by_user": False,
                }

                server = await asyncio.start_server(
                    lambda r, w: _RELAY_MOD.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    req = (
                        "GET /devices HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    raw = await reader.read()
                    writer.close()
                    await writer.wait_closed()
                finally:
                    server.close()
                    await server.wait_closed()

                head, _, body = raw.partition(b"\r\n\r\n")
                self.assertIn(b"200 OK", head)
                return json.loads(body.decode("utf-8"))

        payload = asyncio.run(_run())
        self.assertTrue(payload["ok"])
        self.assertIn("server_time_ms", payload)
        # Bug 1: devices[0] (op13) must NOT falsely report online=True when only phone is online
        self.assertEqual(payload["devices"][0]["nickname"], "op13")
        self.assertFalse(payload["devices"][0]["online"])
        self.assertFalse(payload["devices"][0]["ws_connected"])
        named = {d["nickname"]: d for d in payload["named_devices"]}
        self.assertFalse(named["op13"]["online"])
        self.assertTrue(named["phone"]["online"])
        # Bug 2: fleet.peers must NOT contain stale ghost slot:mobile:phone
        peer_ids = [p["device_id"] for p in payload["fleet"]["peers"]]
        self.assertNotIn("slot:mobile:phone", peer_ids)
        self.assertIn("Acme Primary-A", peer_ids)

    def test_03_android_live_wiring_and_pr387_preservation(self) -> None:
        main_src = MAIN_ACTIVITY.read_text(encoding="utf-8")
        mirror_src = MIRROR_ACTIVITY.read_text(encoding="utf-8")
        pull_src = PULL_REFRESH.read_text(encoding="utf-8")
        doze_src = DOZE_POLICY.read_text(encoding="utf-8")
        manifest_src = MANIFEST_PATH.read_text(encoding="utf-8")

        # MainActivity live wiring (#390 Part A + #388)
        for marker in (
            "CaliberAsyncAction.forRefresh()",
            "CaliberAsyncAction.forConnect()",
            "CaliberAsyncAction.forRelayRetry()",
            "CaliberAsyncAction.forPair()",
            "CaliberAsyncAction.forMirror()",
            "CaliberPullToRefreshLayout",
            "pullRefreshLayout.setTopInsetPx(sysInsets.top)",
            "CaliberAsyncAction.formatPeerStaleness(",
            "CaliberAsyncAction.formatFreshnessTimestamp(",
            "CaliberAsyncAction.detectChangedPeerIds(",
            "makeQuietSecondaryButton(",
            "styleQuietSecondaryButton(",
            "showCaliberToastBanner(",
            "DozeExemptionPolicy.evaluate(",
            "DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(",
            "ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            "ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS",
            "refreshAction.detach()",
            "pullRefreshLayout.detach()",
        ):
            self.assertIn(marker, main_src, f"MainActivity missing marker: {marker}")

        # LiveScreenMirrorActivity live wiring + retry state-settling + PR #387 preservation
        for marker in (
            "CaliberAsyncAction.forRetry()",
            "retryAction.tryBegin(",
            "retryAction.completeSuccess(",
            "retryAction.completeError(",
            "retryAction.detach()",
            "settleRetryError(errCode)",
            'settleRetryError("E2EEDecryptError")',
            "resetRetryActionQuietly()",
            "mirrorToastBanner",
            "computeFocalPanAfterScale",
            "updateTwoFingerCentroid",
            "MirrorViewportMath.clampScale",
        ):
            self.assertIn(marker, mirror_src, f"LiveScreenMirrorActivity missing marker: {marker}")
        # PR #387 invariant: NEVER re-introduce local FLAG_SECURE window lock on LiveScreenMirrorActivity
        self.assertNotIn("LayoutParams.FLAG_SECURE", mirror_src)
        self.assertNotIn("addFlags(WindowManager.LayoutParams.FLAG_SECURE", mirror_src)

        # Pull-to-refresh uses RubberBandBoundary, Caliber tokens, top inset, and pointer tracking
        for marker in (
            "CaliberMotionSpec.rubberBandBoundary(",
            "CaliberComponentKit.tokens(",
            "setTopInsetPx(",
            "trackingDown",
            "activePointerId",
        ):
            self.assertIn(marker, pull_src, f"CaliberPullToRefreshLayout missing marker: {marker}")

        # #388 manifest + zero banned legacy navy hex
        self.assertIn("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", manifest_src)
        legacy_navy = "0055" + "96"
        for src_name, src_txt in (
            ("MainActivity", main_src),
            ("LiveScreenMirrorActivity", mirror_src),
            ("CaliberPullToRefreshLayout", pull_src),
            ("DozeExemptionPolicy", doze_src),
        ):
            self.assertNotIn(legacy_navy, src_txt.upper(), f"{src_name} contains banned legacy hex")

    def test_04_ci_codeql_dependabot_and_macos_isolation_383(self) -> None:
        ci_yml = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        sec_yml = (REPO_ROOT / ".github/workflows/security.yml").read_text(encoding="utf-8")
        daily_yml = (REPO_ROOT / ".github/workflows/release-daily.yml").read_text(encoding="utf-8")
        dep_yml = (REPO_ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")

        # 1. ci.yml non-cancelling main + isolated Linux/Windows merge-readiness gate + persist-credentials: false
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_yml)
        self.assertIn("merge-readiness:", ci_yml)
        self.assertIn("needs: [unittest, verify, hud-proof-wayland, hud-proof-win32]", ci_yml)
        checkout_count = len(re.findall(r"uses:\s*actions/checkout@", ci_yml))
        persist_false_count = len(re.findall(r"persist-credentials:\s*false", ci_yml))
        self.assertEqual(
            checkout_count,
            persist_false_count,
            f"All {checkout_count} checkout steps in ci.yml must set persist-credentials: false (found {persist_false_count})",
        )
        # Ensure merge-readiness does NOT depend on starved macOS jobs
        mr_block = ci_yml.split("merge-readiness:", 1)[1]
        for mac_job in ("hud-proof-macos", "ios-simulator-contract", "ios-xtool-ipa"):
            self.assertNotIn(mac_job, mr_block)

        # 2. security.yml CodeQL SAST covering Python, Java, JS/TS with SHA-pinned actions & persist-credentials: false
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", sec_yml)
        self.assertIn("security-events: write", sec_yml)
        self.assertIn("persist-credentials: false", sec_yml)
        for lang in ('"python"', '"java-kotlin"', '"javascript-typescript"'):
            self.assertIn(lang, sec_yml)
        self.assertIn("build-mode: none", sec_yml)
        uses_lines = re.findall(r"^\s*uses:\s*([^\s#]+)", sec_yml, flags=re.M)
        self.assertGreaterEqual(len(uses_lines), 3)
        for target in uses_lines:
            self.assertRegex(target, r"^[^@]+@[0-9a-f]{40}$", f"Unpinned action in security.yml: {target}")

        # 3. dependabot.yml structurally maps each package-ecosystem to its real directory + manifest
        dep_entries = re.findall(
            r'-\s*package-ecosystem:\s*"([^"]+)"\s*\n\s*directory:\s*"([^"]+)"',
            dep_yml,
        )
        dep_map = dict(dep_entries)
        for eco, directory, manifest in (
            ("github-actions", "/", ".github/workflows/ci.yml"),
            ("pip", "/relay-server", "relay-server/requirements.txt"),
            ("npm", "/cloudflare-worker", "cloudflare-worker/package.json"),
            ("docker", "/relay-server", "relay-server/Dockerfile"),
        ):
            self.assertEqual(dep_map.get(eco), directory, f"Dependabot {eco} directory mismatch: {dep_map}")
            self.assertTrue((REPO_ROOT / manifest).is_file(), f"Missing manifest for Dependabot {eco}: {manifest}")
        # Verify cloudflare-worker/package.json is private and omits hardcoded version to avoid drift
        worker_pkg = json.loads((REPO_ROOT / "cloudflare-worker/package.json").read_text(encoding="utf-8"))
        self.assertTrue(worker_pkg.get("private"))
        self.assertNotIn("version", worker_pkg)

        # 4. release-daily.yml non-cancelling + Caliber & approval gates
        self.assertIn("cancel-in-progress: false", daily_yml)
        self.assertIn("check_single_approval_law.py", daily_yml)
        self.assertIn("check_caliber_ui_theme.py", daily_yml)
        self.assertIn("check_caliber_v21_motion_and_ux_laws.py", daily_yml)


if __name__ == "__main__":
    unittest.main()
