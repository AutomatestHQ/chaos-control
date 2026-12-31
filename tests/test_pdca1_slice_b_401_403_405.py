#!/usr/bin/env python3
"""PDCA-1 Slice B verification tests for:
- #401: Button-click zero-deformation, press physics, zero-CLS width locking, optical alignment & K03 CTA hierarchy
- #403: Relay stream state integrity, honest error codes, epoch sync & 30s/50s mobile WS liveness reaper
- #405: OxygenOS / OEM OFreezer durability, remoteMessaging FGS, silent IMPORTANCE_DEFAULT & >45s freeze-gap detector
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402

JAVA_ROOT = REPO_ROOT / "android-app" / "src" / "main" / "java"
PKG_DIR = JAVA_ROOT / "org" / "automatest" / "chaoscontrol"


def _ws_client_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    mask = secrets.token_bytes(4)
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    hdr = bytearray([first])
    n = len(payload)
    if n <= 125:
        hdr.append(0x80 | n)
    elif n <= 65535:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    hdr.extend(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(hdr)


async def _ws_read_frame(reader: asyncio.StreamReader, *, timeout_s: float = 3.0) -> tuple[int, bytes]:
    b0, b1 = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_s)
    opcode = b0 & 0x0F
    ln = b1 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout_s))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=timeout_s))[0]
    data = await asyncio.wait_for(reader.readexactly(ln), timeout=timeout_s) if ln else b""
    return opcode, data


async def _open_ws(
    port: int,
    secret: str,
    *,
    slot: str,
    nickname: str,
    device_id: str,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=5.0)
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    writer.write(
        (
            f"GET /ws?slot={slot}&nickname={nickname}&device_id={device_id} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
    )
    await writer.drain()
    raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    if b"101 " not in raw_hdr.split(b"\r\n", 1)[0]:
        raise AssertionError(f"Expected 101 Switching Protocols, got {raw_hdr!r}")
    op, chal_raw = await _ws_read_frame(reader)
    assert op == 0x1
    chal = json.loads(chal_raw.decode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), chal["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
    writer.write(
        _ws_client_frame(
            0x1,
            json.dumps(
                {
                    "type": "auth",
                    "hmac": sig,
                    "slot": slot,
                    "nickname": nickname,
                    "device_id": device_id,
                    "platform": "android" if slot == "mobile" else "linux",
                }
            ).encode("utf-8"),
        )
    )
    await writer.drain()
    op2, ack_raw = await _ws_read_frame(reader)
    assert op2 == 0x1
    ack = json.loads(ack_raw.decode("utf-8"))
    assert ack.get("type") == "authed", ack
    return reader, writer, ack


async def _ws_read_json(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, timeout_s: float = 3.0
) -> dict:
    while True:
        op, raw = await _ws_read_frame(reader, timeout_s=timeout_s)
        if op == 0x9:
            writer.write(_ws_client_frame(0xA, raw))
            await writer.drain()
            continue
        if op == 0x1:
            return json.loads(raw.decode("utf-8"))


async def _ws_send_and_recv_json(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, msg: dict
) -> dict:
    writer.write(_ws_client_frame(0x1, json.dumps(msg).encode("utf-8")))
    await writer.drain()
    return await _ws_read_json(reader, writer)


class TestSliceB401ZeroDeformationAndAlignment(unittest.TestCase):
    def test_static_guards_no_parent_container_scale_or_post_release_finish_flash(self) -> None:
        main_src = (PKG_DIR / "MainActivity.java").read_text(encoding="utf-8")
        mirror_src = (PKG_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        press_src = (PKG_DIR / "ui" / "caliber" / "CaliberPressFeedback.java").read_text(encoding="utf-8")

        for forbidden in (
            r"applyMotionPulse\s*\(\s*fleetPeersContainer\b",
            r"applyMotionPulse\s*\(\s*box\b",
            r"applyMotionPulse\s*\(\s*rootLayout\b",
            r"applyMotionPulse\s*\(\s*card[A-Za-z0-9_]*\b",
        ):
            self.assertIsNone(re.search(forbidden, main_src), f"Forbidden container pulse in MainActivity: {forbidden}")
            self.assertIsNone(re.search(forbidden, mirror_src), f"Forbidden container pulse in LiveScreenMirrorActivity: {forbidden}")

        self.assertNotIn("applyMotionPulse(stopReleaseBtn", mirror_src)
        self.assertIn("sendStreamStop(false)", mirror_src)
        self.assertNotIn("sendStreamStop(true)", mirror_src)
        self.assertIn("topStatusBarScrim", main_src)
        self.assertIn("setStateListAnimator(null)", press_src)
        self.assertIn("MotionEvent.ACTION_DOWN", press_src)
        self.assertIn("MotionEvent.ACTION_UP", press_src)
        self.assertIn("MotionEvent.ACTION_CANCEL", press_src)
        self.assertIn("inFlightMirrorDeviceId", main_src)
        self.assertIn("reconcileCard3CtaHierarchy", main_src)

    def test_pure_jdk_caliber_layout_error_codes_doze_and_freeze_gap_suite(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac is required")
        self.assertIsNotNone(java, "java is required")

        harness = r"""
import org.automatest.chaoscontrol.*;
import org.automatest.chaoscontrol.ui.caliber.*;
import java.util.*;

public class SliceBHarness {
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) {
        // 1. #401 CaliberLayoutContract: press physics, zero-CLS width sizer, optical alignment, K03
        ok(CaliberLayoutContract.resolvePressDownMs(false) == 70, "press down 70ms");
        ok(CaliberLayoutContract.resolvePressReleaseMs(false) == 110, "press release 110ms");
        ok(CaliberLayoutContract.resolvePressDownMs(true) == 0, "reduced motion down 0ms");
        ok(CaliberLayoutContract.resolvePressReleaseMs(true) == 0, "reduced motion release 0ms");
        ok(CaliberLayoutContract.MAX_PRIMARY_CTA_PER_SURFACE == 1, "K03 max 1 primary CTA");

        float[] touchStates = new float[]{42.5f, 78.2f}; // Touch vs Trackpad at 1.30x fontScale
        int lockedTouch = CaliberLayoutContract.computeLockedMinWidthPx(touchStates, 24, 48);
        ok(lockedTouch >= Math.ceil(78.2f) + 24, "locked width covers max state: " + lockedTouch);
        ok(lockedTouch >= Math.ceil(42.5f) + 24, "locked width covers min state");

        ok(CaliberLayoutContract.isOpticallyAlignedDp(10.0, 58.0, 10.5, 58.5), "0.5dp midline aligned");
        ok(CaliberLayoutContract.isOpticallyAlignedDp(10.0, 58.0, 11.0, 59.0), "1.0dp midline boundary aligned");
        ok(!CaliberLayoutContract.isOpticallyAlignedDp(10.0, 58.0, 12.0, 60.0), "2.0dp midline misaligned");
        ok(CaliberLayoutContract.isOpticallyAlignedPx(0.0, 48.0, 1.5, 49.5), "1.5px midline aligned");
        ok(!CaliberLayoutContract.isOpticallyAlignedPx(0.0, 48.0, 2.0, 50.0), "2.0px midline misaligned");

        ok(CaliberLayoutContract.resolvePairDeviceCtaRole(true, false) == CaliberLayoutContract.Card3CtaRole.SECONDARY_OUTLINE,
                "P3: Pair Device demotes when peers exist");
        ok(CaliberLayoutContract.resolvePairDeviceCtaRole(false, true) == CaliberLayoutContract.Card3CtaRole.SECONDARY_OUTLINE,
                "P3: Pair Device demotes when another primary CTA visible");
        ok(CaliberLayoutContract.resolvePairDeviceCtaRole(false, false) == CaliberLayoutContract.Card3CtaRole.PRIMARY_ACCENT,
                "P3: Pair Device primary when no peers and no competing primary CTA");
        ok(CaliberLayoutContract.resolvePeerRowActionRole() == CaliberLayoutContract.Card3CtaRole.CALM_L2_PILL,
                "P3: Peer row action is calm L2 pill");

        // 2. #403 CaliberAsyncAction safe error code allowlist checked BEFORE substring heuristics
        String[] safeCodes = new String[]{
            "SHIZUKU_UNAVAILABLE", "SHIZUKU_PERMISSION_DENIED", "A11Y_UNSUPPORTED_CMD",
            "DISPLAY_EXPIRED_RELAUNCH_REQUIRED", "DISPLAY_GROUP_0_ASLEEP", "MAIN_DISPLAY_LOCKED",
            "CAPTURE_ERROR", "OWNER_PAUSED", "BLOCKED_APP_VISIBLE", "UNKNOWN_VISIBLE_PACKAGES",
            "ERR_CONTROL_LOCK_HELD", "ERR_TARGET_OFFLINE", "STREAM_POP_INVALID",
            "STREAM_AUTH_ERROR", "STREAM_CERT_VERIFY_FAILED", "OEM_FREEZE_DETECTED"
        };
        for (String code : safeCodes) {
            String redacted = CaliberAsyncAction.redactErrorCode(code);
            ok(("[" + code + "]").equals(redacted), "Expected exact enum [" + code + "] got " + redacted);
            String guidance = CaliberAsyncAction.guidanceForErrorCode(code);
            ok(guidance != null && !guidance.trim().isEmpty() && !guidance.contains("http"),
                    "Guidance missing/unsafe for " + code);
        }
        // Secrets/URLs/JWTs MUST still collapse to [NetworkError]
        ok("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode("https://relay.example.com/ws?token=abc")), "URL redacted");
        ok("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode("eyJhbGciOiJIUzI1NiJ9.payload.sig")), "JWT redacted");
        ok("[NetworkError]".equals(CaliberAsyncAction.redactErrorCode("Bearer secret_auth_value")), "Bearer redacted");

        // 3. #405 DozeExemptionPolicy OEM matrix & OemFreezeGapDetector
        ok(!DozeExemptionPolicy.MID_RUN_POPUP_ALLOWED, "ADR-003 zero popups");
        ok(DozeExemptionPolicy.detectOemFamily("OnePlus") == DozeExemptionPolicy.OemFamily.OXYGEN_COLOR_OS, "OnePlus -> OxygenOS");
        ok(DozeExemptionPolicy.detectOemFamily("OPPO") == DozeExemptionPolicy.OemFamily.OXYGEN_COLOR_OS, "OPPO -> ColorOS");
        ok(DozeExemptionPolicy.detectOemFamily("samsung") == DozeExemptionPolicy.OemFamily.ONE_UI, "Samsung -> OneUI");
        ok(DozeExemptionPolicy.detectOemFamily("Xiaomi") == DozeExemptionPolicy.OemFamily.HYPER_OS, "Xiaomi -> HyperOS");
        ok(DozeExemptionPolicy.detectOemFamily("GenericAosp") == DozeExemptionPolicy.OemFamily.AOSP, "Generic -> AOSP");

        ok(DozeExemptionPolicy.oemChecklist("OnePlus").size() == 3, "OxygenOS 3-step checklist");
        ok(!DozeExemptionPolicy.oemDeepLinkTargets("OnePlus").isEmpty(), "OxygenOS deep link targets");
        ok(DozeExemptionPolicy.oemChecklist("samsung").size() == 2, "OneUI 2-step checklist");
        ok(DozeExemptionPolicy.oemChecklist("Xiaomi").size() == 2, "HyperOS 2-step checklist");

        ok(DozeExemptionPolicy.evaluate(true, false, true) == DozeExemptionPolicy.Status.OEM_FREEZER_WARNING,
                "OEM freeze surfaces OEM_FREEZER_WARNING even when Doze-exempt");
        ok(DozeExemptionPolicy.shouldShowGuidanceCard(true, false, true), "OEM freeze shows inline card");

        OemFreezeGapDetector det = new OemFreezeGapDetector();
        det.reset(1_000_000L);
        ok(!det.recordTick(1_020_000L).freezeDetected, "20s normal tick no freeze");
        ok(!det.recordTick(1_065_000L).freezeDetected, "exact 45s boundary no freeze");
        OemFreezeGapDetector.GapResult frozen = det.recordTick(1_121_000L); // 56s jump (OFreezer)
        ok(frozen.freezeDetected, "56s jump triggers freeze detection");
        ok(frozen.gapMs == 56_000L, "exact gapMs recorded");
        ok("OEM_FREEZE_DETECTED".equals(frozen.errorCode), "OEM_FREEZE_DETECTED code");
        ok(det.freezeCount() == 1 && det.hasDetectedFreeze(), "freezeCount == 1");
        ok(!det.shouldClearFreezeWarning(), "freeze warning active right after freeze");
        // R2 regression: 0ms catch-up burst right after OFreezer wake MUST NOT clear warning!
        det.recordTick(1_121_000L);
        det.recordTick(1_121_001L);
        det.recordTick(1_121_002L);
        ok(!det.shouldClearFreezeWarning(), "0ms catch-up burst must NOT clear freeze warning");
        // 3 genuinely spaced >=10s ticks DO clear warning
        det.recordTick(1_141_002L);
        det.recordTick(1_161_002L);
        det.recordTick(1_181_002L);
        ok(det.shouldClearFreezeWarning(), "freeze warning clears after 3 healthy >=10s ticks");
        // Backward NTP adjustment must NOT trigger false freeze
        ok(!det.recordTick(1_000_000L).freezeDetected, "backward clock jump ignored");

        String auditLine = ExitInfoFormatter.formatOemFreezeAuditEntry(56_000L, "OnePlus");
        ok(auditLine.contains("OEM_FREEZE_DETECTED") && auditLine.contains("56s"), "audit entry: " + auditLine);
        List<String> exitLines = ExitInfoFormatter.formatRecords(
                Collections.singletonList(new ExitInfoFormatter.ExitRecord(1_000_000L, 14, 0, 125, 0, 0, "OFreezer")),
                1_010_000L, new HashSet<>());
        ok(exitLines.size() == 1 && exitLines.get(0).contains("FREEZER") && exitLines.get(0).contains("OEM_FREEZE_DETECTED"),
                "ExitInfo reason=14 hint: " + exitLines);

        System.out.println("SLICE_B_JDK_PASS");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_slice_b_jdk_") as td:
            tmp = Path(td)
            harness_path = tmp / "SliceBHarness.java"
            harness_path.write_text(harness, encoding="utf-8")
            classes_dir = tmp / "classes"
            classes_dir.mkdir()
            sources = [
                PKG_DIR / "ui" / "caliber" / "CaliberMotionSpec.java",
                PKG_DIR / "ui" / "caliber" / "CaliberAsyncAction.java",
                PKG_DIR / "ui" / "caliber" / "CaliberLayoutContract.java",
                PKG_DIR / "ConnectionSnapshot.java",
                PKG_DIR / "DozeExemptionPolicy.java",
                PKG_DIR / "OemFreezeGapDetector.java",
                PKG_DIR / "LogRedactor.java",
                PKG_DIR / "ExitInfoFormatter.java",
                harness_path,
            ]
            c = subprocess.run(
                [javac, "--release", "17", "-encoding", "UTF-8", "-d", str(classes_dir), *(str(s) for s in sources)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(c.returncode, 0, f"javac failed:\n{c.stderr}")
            r = subprocess.run(
                [java, "-cp", str(classes_dir), "SliceBHarness"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("SLICE_B_JDK_PASS", r.stdout)


class TestSliceB405ManifestAndServiceDurability(unittest.TestCase):
    def test_manifest_and_service_upgrade_to_remote_messaging_and_silent_default_channel(self) -> None:
        manifest = (REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        service = (PKG_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING", manifest)
        self.assertIn('android:foregroundServiceType="remoteMessaging|specialUse"', manifest)
        self.assertIn("FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING", service)
        self.assertIn("NotificationManager.IMPORTANCE_DEFAULT", service)
        self.assertIn("ch.setSound(null, null)", service)
        self.assertIn("scheduleWithFixedDelay", service)
        self.assertIn("elapsedRealtime()", service)
        self.assertIn("oemFreezeGapDetector.recordTick", service)
        self.assertIn("recordOemFreezeDetected", service)


class TestSliceB403RelayStreamIntegrityAndReaper(unittest.TestCase):
    def test_mobile_ws_reaper_defaults_30s_ping_50s_stale(self) -> None:
        self.assertEqual(relay.MOBILE_WS_PING_INTERVAL_S, 30.0)
        self.assertEqual(relay.MOBILE_WS_STALE_TIMEOUT_S, 50.0)
        for bad in ("nan", "inf", "-inf", "-5", "not-a-float"):
            old = os.environ.get("CHAOS_MOBILE_WS_PING_INTERVAL_S")
            try:
                os.environ["CHAOS_MOBILE_WS_PING_INTERVAL_S"] = bad
                self.assertEqual(
                    relay._parse_positive_finite_float_env("CHAOS_MOBILE_WS_PING_INTERVAL_S", 30.0),
                    30.0,
                )
            finally:
                if old is None:
                    os.environ.pop("CHAOS_MOBILE_WS_PING_INTERVAL_S", None)
                else:
                    os.environ["CHAOS_MOBILE_WS_PING_INTERVAL_S"] = old

    def test_live_loopback_offline_reject_host_error_reset_epoch_resync_and_reaper(self) -> None:
        secret = secrets.token_hex(24)

        async def _scenario() -> None:
            with tempfile.TemporaryDirectory(prefix="cc_403_relay_") as td:
                state = relay.RelayState(
                    secret,
                    devices_state_path=Path(td) / "devices.json",
                )
                state.mobile_ws_ping_interval_s = 0.08
                state.mobile_ws_stale_timeout_s = 0.22
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                writers: list[asyncio.StreamWriter] = []
                try:
                    r_viewer, w_viewer, _ = await _open_ws(
                        port, secret, slot="mobile", nickname="phone", device_id="dev-viewer-01"
                    )
                    writers.append(w_viewer)

                    # 1. Offline stream.start -> ERR_TARGET_OFFLINE, target_fps=0
                    res_off = await _ws_send_and_recv_json(
                        r_viewer,
                        w_viewer,
                        {"type": "stream.start", "host_device_id": "op13", "requested_fps": 30, "request_control": True},
                    )
                    self.assertFalse(res_off["ok"], res_off)
                    self.assertEqual(res_off["error_code"], "ERR_TARGET_OFFLINE")
                    self.assertEqual(res_off["target_fps"], 0)

                    # 2. Connect host op13 -> stream.start returns CONNECTING / 0 fps until host confirms
                    r_host, w_host, _ = await _open_ws(
                        port, secret, slot="mobile", nickname="op13", device_id="dev-host-02"
                    )
                    writers.append(w_host)

                    res_conn = await _ws_send_and_recv_json(
                        r_viewer,
                        w_viewer,
                        {"type": "stream.start", "host_device_id": "op13", "requested_fps": 30, "request_control": True},
                    )
                    self.assertTrue(res_conn["ok"], res_conn)
                    self.assertEqual(res_conn["state"], "CONNECTING")
                    self.assertEqual(res_conn["target_fps"], 0)
                    # Consume forwarded stream.start on host
                    op_h, raw_h = await _ws_read_frame(r_host)
                    self.assertEqual(op_h, 0x1)
                    fwd_start = json.loads(raw_h.decode("utf-8"))
                    self.assertEqual(fwd_start["type"], "stream.start")

                    # 3. Host confirms ok: true + epoch=3 (simulating relay restart while host stayed at epoch 3)
                    res_confirm = await _ws_send_and_recv_json(
                        r_host,
                        w_host,
                        {
                            "type": "stream.status",
                            "host_device_id": "op13",
                            "dst_device_id": fwd_start["viewer_device_id"],
                            "ok": True,
                            "target_fps": 30,
                            "generation_epoch": 3,
                        },
                    )
                    self.assertTrue(res_confirm["ok"], res_confirm)
                    self.assertEqual(res_confirm["state"], "STREAMING_ZERO_BFRAME")
                    self.assertEqual(res_confirm["target_fps"], 30)
                    self.assertEqual(res_confirm["generation_epoch"], 3)
                    # Viewer receives forwarded confirmation with synced epoch 3
                    v_status = await _ws_read_json(r_viewer, w_viewer)
                    self.assertEqual(v_status["generation_epoch"], 3)

                    # 4. Viewer sends stream.input at synced epoch 3 -> accepted & routed (no USER_TAKEOVER_EPOCH_REVOKED!)
                    res_in = await _ws_send_and_recv_json(
                        r_viewer,
                        w_viewer,
                        {
                            "type": "stream.input",
                            "host_device_id": "op13",
                            "generation_epoch": 3,
                            "ciphertext_b64": "YWJj",
                        },
                    )
                    self.assertTrue(res_in["ok"], res_in)
                    self.assertTrue(res_in["routed"])
                    h_in = await _ws_read_json(r_host, w_host)
                    self.assertEqual(h_in["type"], "stream.input")

                    # 4b. Host sends non-lifecycle cmd="stream.input" error -> MUST NOT tear down session
                    res_in_err = await _ws_send_and_recv_json(
                        r_host,
                        w_host,
                        {
                            "type": "stream.status",
                            "host_device_id": "op13",
                            "dst_device_id": fwd_start["viewer_device_id"],
                            "payload": {"ok": False, "cmd": "stream.input", "error_code": "A11Y_UNSUPPORTED_CMD"},
                        },
                    )
                    self.assertEqual(res_in_err["state"], "STREAMING_ZERO_BFRAME")
                    self.assertEqual(res_in_err["active_writer_device_id"], fwd_start["viewer_device_id"])
                    v_in_err = await _ws_read_json(r_viewer, w_viewer)
                    self.assertEqual(v_in_err["payload"]["error_code"], "A11Y_UNSUPPORTED_CMD")

                    # 4c. Multi-viewer isolation: viewer2 joins read-only; targeted error to viewer2 preserves viewer1 lock!
                    r_v2, w_v2, _ = await _open_ws(
                        port, secret, slot="mobile", nickname="tablet", device_id="dev-viewer-02"
                    )
                    writers.append(w_v2)
                    res_v2_start = await _ws_send_and_recv_json(
                        r_v2,
                        w_v2,
                        {"type": "stream.start", "host_device_id": "op13", "requested_fps": 30, "request_control": False},
                    )
                    self.assertTrue(res_v2_start["ok"])
                    fwd_v2 = await _ws_read_json(r_host, w_host)
                    res_v2_err = await _ws_send_and_recv_json(
                        r_host,
                        w_host,
                        {
                            "type": "stream.status",
                            "host_device_id": "op13",
                            "dst_device_id": fwd_v2["viewer_device_id"],
                            "ok": False,
                            "error_code": "CAPTURE_ERROR",
                        },
                    )
                    self.assertEqual(res_v2_err["active_writer_device_id"], fwd_start["viewer_device_id"])
                    self.assertIn(fwd_start["viewer_device_id"], res_v2_err["viewers"])
                    self.assertNotIn(fwd_v2["viewer_device_id"], res_v2_err["viewers"])
                    _ = await _ws_read_json(r_v2, w_v2)

                    # 4d. Host sends slow split inbound frame spanning mobile WS ping timeout -> zero framing corruption!
                    raw_status_frame = _ws_client_frame(
                        0x1,
                        json.dumps(
                            {
                                "type": "stream.status",
                                "host_device_id": "op13",
                                "payload": {"ok": True, "cmd": "stream.stop", "state": "IDLE_LINK_REST"},
                            }
                        ).encode("utf-8"),
                    )
                    split_at = len(raw_status_frame) // 2
                    w_host.write(raw_status_frame[:split_at])
                    await w_host.drain()
                    # Wait for relay ping 0x9 while first half of frame is buffered in reader
                    p_op, _ = await _ws_read_frame(r_host, timeout_s=1.0)
                    self.assertEqual(p_op, 0x9)
                    # Now send remaining half of the frame -> relay must decode intact without framing corruption!
                    w_host.write(raw_status_frame[split_at:])
                    await w_host.drain()
                    ack_after_split = await _ws_read_json(r_host, w_host, timeout_s=1.0)
                    self.assertTrue(ack_after_split["ok"], ack_after_split)

                    # 5. Host emits stream.status {ok: false, error_code: "SHIZUKU_UNAVAILABLE"} -> state=ERROR, fps=0, writer cleared, viewer gets exact code
                    res_err = await _ws_send_and_recv_json(
                        r_host,
                        w_host,
                        {
                            "type": "stream.status",
                            "host_device_id": "op13",
                            "dst_device_id": fwd_start["viewer_device_id"],
                            "ok": False,
                            "error_code": "SHIZUKU_UNAVAILABLE",
                        },
                    )
                    self.assertEqual(res_err["state"], "ERROR")
                    self.assertEqual(res_err["target_fps"], 0)
                    self.assertIsNone(res_err["active_writer_device_id"])
                    self.assertEqual(res_err["viewers"], [])
                    v_err = await _ws_read_json(r_viewer, w_viewer)
                    self.assertFalse(v_err["ok"])
                    self.assertEqual(v_err["error_code"], "SHIZUKU_UNAVAILABLE")
                    self.assertEqual(v_err["target_fps"], 0)

                    # 6. Start again, then host disconnects -> stream.input MUST return ERR_TARGET_OFFLINE
                    res_start2 = await _ws_send_and_recv_json(
                        r_viewer,
                        w_viewer,
                        {"type": "stream.start", "host_device_id": "op13", "requested_fps": 30, "request_control": True},
                    )
                    self.assertTrue(res_start2["ok"])
                    _ = await _ws_read_json(r_host, w_host)
                    w_host.close()
                    await w_host.wait_closed()
                    loop = asyncio.get_running_loop()
                    deadline = loop.time() + 3.0
                    while loop.time() < deadline and state.resolve_writer_for_device("op13") is not None:
                        ev = asyncio.Event()
                        loop.call_later(0.01, ev.set)
                        await ev.wait()
                    res_in_off = await _ws_send_and_recv_json(
                        r_viewer,
                        w_viewer,
                        {
                            "type": "stream.input",
                            "host_device_id": "op13",
                            "generation_epoch": 3,
                            "ciphertext_b64": "YWJj",
                        },
                    )
                    self.assertFalse(res_in_off["ok"], res_in_off)
                    self.assertEqual(res_in_off["error_code"], "ERR_TARGET_OFFLINE")
                    self.assertFalse(res_in_off["routed"])
                    self.assertEqual(res_in_off["target_fps"], 0)

                    # 7. Half-open mobile WS stall reaper: connect frozen mobile peer that never answers Ping -> evicted to OFFLINE
                    r_frozen, w_frozen, _ = await _open_ws(
                        port, secret, slot="mobile", nickname="frozenpeer", device_id="dev-frozen-03"
                    )
                    writers.append(w_frozen)
                    self.assertIn("frozenpeer", state._active_mobile_writer_map())
                    # Verify relay sends RFC 6455 Ping (opcode 0x9)
                    ping_op, ping_payload = await _ws_read_frame(r_frozen, timeout_s=1.0)
                    self.assertEqual(ping_op, 0x9, f"Expected RFC 6455 Ping 0x9, got {ping_op}")
                    self.assertEqual(ping_payload, b"cc-ping")
                    # Do NOT send Pong -> verify reaper evicts frozenpeer to OFFLINE
                    deadline2 = loop.time() + 2.0
                    while loop.time() < deadline2 and "frozenpeer" in state._active_mobile_writer_map():
                        ev = asyncio.Event()
                        loop.call_later(0.02, ev.set)
                        await ev.wait()
                    self.assertNotIn("frozenpeer", state._active_mobile_writer_map())
                finally:
                    for w in writers:
                        if not w.is_closing():
                            w.close()
                        with contextlib.suppress(OSError, Exception):
                            await w.wait_closed()
                    await relay._shutdown_relay_state(state)
                    server.close()
                    await server.wait_closed()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
