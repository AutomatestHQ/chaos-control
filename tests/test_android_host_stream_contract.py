#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for `[CC-MEDIA-ANDROID-E2]` Android Host Streamer, Idle Rest & 3-Tier Input."""
from __future__ import annotations

import unittest

from core.android_host_stream_contract import (
    AndroidHostCapabilities,
    AndroidHostStreamError,
    AndroidInteractiveStreamSession,
    MAX_IN_FLIGHT_FRAMES,
    MediaProjectionConsentTokenGuard,
    SingleInstanceUid2000Supervisor,
)

HOST_ID = "dev-android-222222222222"
LINUX_ID = "dev-linux-111111111111"
MAC_ID = "dev-macos-333333333333"


class AndroidHostStreamContractTests(unittest.TestCase):
    def test_three_tier_capability_matrix_and_strict_bool_flags(self) -> None:
        std = AndroidHostCapabilities(35, True, False, False, False, True)
        self.assertEqual(std.power_tier, "standard")
        self.assertFalse(std.build_capability_matrix()["input.inject.multi_touch_and_keys"]["supported"])
        self.assertEqual(std.virtual_display_flags(), [])

        elev = AndroidHostCapabilities(36, True, True, False, True, True)
        self.assertEqual(elev.power_tier, "elevated")
        mat = elev.build_capability_matrix()
        self.assertTrue(mat["mirror.host.per_app_virtual_display"]["supported"])
        self.assertIn("ALWAYS_UNLOCKED_ISOLATED", mat["mirror.host.per_app_virtual_display"]["flags"])
        self.assertEqual(mat["input.inject.multi_touch_and_keys"]["backend"], "uid2000_input_manager")

        with self.assertRaises(AndroidHostStreamError) as bad_bool:
            AndroidHostCapabilities(35, False, False, "false", False, False)  # type: ignore[arg-type]
        self.assertEqual(bad_bool.exception.code, "ERR_INVALID_CAPABILITY_FLAG")

    def test_android14_single_use_media_projection_token_and_newline_rejection(self) -> None:
        guard = MediaProjectionConsentTokenGuard()
        guard.consume_once("tok-api35-1", api_level=35)
        with self.assertRaises(AndroidHostStreamError) as ctx:
            guard.consume_once("tok-api35-1", api_level=35)
        self.assertEqual(ctx.exception.code, "ERR_SINGLE_USE_PROJECTION_TOKEN_REUSED")
        with self.assertRaises(AndroidHostStreamError) as nl_tok:
            guard.consume_once("tok-api35-2\n", api_level=35)
        self.assertEqual(nl_tok.exception.code, "ERR_MISSING_PROJECTION_TOKEN")

    def test_uid2000_supervisor_reaps_previous_helper_pid_and_validates_hex64(self) -> None:
        sup = SingleInstanceUid2000Supervisor()
        sup.spawn_or_replace(4101, "a" * 64)
        res = sup.spawn_or_replace(4299, "b" * 64)
        self.assertEqual(res["active_pid"], 4299)
        self.assertEqual(sup.reaped_pids, [4101])
        with self.assertRaises(AndroidHostStreamError) as bad_tok:
            sup.spawn_or_replace(4300, "a" * 64 + "\n")
        self.assertEqual(bad_tok.exception.code, "ERR_INVALID_HELPER_SPAWN")

    def test_idle_precedes_flag_secure_empty_vd_ignored_and_backpressure(self) -> None:
        caps = AndroidHostCapabilities(35, True, True, True, False, True)
        sess = AndroidInteractiveStreamSession(host_device_id=HOST_ID, capabilities=caps)
        idle_empty = sess.compute_adaptive_stream_profile(
            requested_fps=60, viewer_tab_visible=True, foreground_window_flag_secure=True
        )
        self.assertEqual(idle_empty["state"], "IDLE_LINK_REST")

        sess.attach_viewer(LINUX_ID, request_control=True, session_leased=True)
        sess.physical_screen_awake = False
        sess.virtual_display_app_pkg = "   "
        idle = sess.compute_adaptive_stream_profile(
            requested_fps=60, viewer_tab_visible=True, foreground_window_flag_secure=False
        )
        self.assertEqual(idle["state"], "IDLE_LINK_REST")

        sess.virtual_display_app_pkg = "com.example.pages"
        offscreen = sess.compute_adaptive_stream_profile(
            requested_fps=90, viewer_tab_visible=True, foreground_window_flag_secure=False
        )
        self.assertEqual(offscreen["state"], "STREAMING_ZERO_BFRAME")
        self.assertEqual(offscreen["surface_mode"], "per_app_virtual_display")

        sess.in_flight_frames = MAX_IN_FLIGHT_FRAMES
        bp = sess.compute_adaptive_stream_profile(
            requested_fps=90, viewer_tab_visible=True, foreground_window_flag_secure=False
        )
        self.assertEqual(bp["state"], "FRAME_BACKPRESSURE_DROP")
        sess.in_flight_frames = 0

        sec = sess.compute_adaptive_stream_profile(
            requested_fps=60, viewer_tab_visible=True, foreground_window_flag_secure=True
        )
        self.assertEqual(sec["state"], "SECURE_SURFACE_PROTECTED")
        self.assertTrue(sec["allow_blind_vault_inject"])

    def test_non_null_writer_lock_handoff_epoch_bump_and_takeover(self) -> None:
        caps = AndroidHostCapabilities(35, True, True, True, False, False)
        sess = AndroidInteractiveStreamSession(host_device_id=HOST_ID, capabilities=caps)
        with self.assertRaises(AndroidHostStreamError) as unleased_view:
            sess.attach_viewer(MAC_ID, request_control=False, session_leased=False)
        self.assertEqual(unleased_view.exception.code, "ERR_UNLEASED_REMOTE_CONTROL")

        sess.attach_viewer(LINUX_ID, request_control=True, session_leased=True)
        sess.attach_viewer(MAC_ID, request_control=False, session_leased=True)

        with self.assertRaises(AndroidHostStreamError) as steal:
            sess.attach_viewer(MAC_ID, request_control=True, session_leased=True)
        self.assertEqual(steal.exception.code, "ERR_CONTROL_LOCK_HELD")

        with self.assertRaises(AndroidHostStreamError) as sec_inp:
            sess.inject_input_event(
                LINUX_ID, {"generation_epoch": 1, "norm_x": 0.5, "norm_y": 0.5}, foreground_window_flag_secure=True
            )
        self.assertEqual(sec_inp.exception.code, "ERR_SECURE_SURFACE_INPUT_BLOCKED")

        res = sess.handoff_writer(MAC_ID, session_leased=True, expected_epoch=1)
        self.assertEqual(res["generation_epoch"], 2)
        with self.assertRaises(AndroidHostStreamError) as stale:
            sess.inject_input_event(MAC_ID, {"generation_epoch": 1, "norm_x": 0.2, "norm_y": 0.3})
        self.assertEqual(stale.exception.code, "USER_TAKEOVER_EPOCH_REVOKED")

        new_epoch = sess.trigger_local_physical_takeover()
        self.assertEqual(new_epoch, 3)
        with self.assertRaises(AndroidHostStreamError) as none_sender:
            sess.inject_input_event(None, {"generation_epoch": 3, "norm_x": 0.5, "norm_y": 0.5})  # type: ignore[arg-type]
        self.assertEqual(none_sender.exception.code, "ERR_NOT_ACTIVE_CONTROL_WRITER")

    def test_session_init_strict_types_and_huge_coord_overflow_guard(self) -> None:
        caps = AndroidHostCapabilities(35, True, True, True, False, True)
        with self.assertRaises(AndroidHostStreamError) as bad_awake:
            AndroidInteractiveStreamSession(
                host_device_id=HOST_ID, capabilities=caps, physical_screen_awake="false"  # type: ignore[arg-type]
            )
        self.assertEqual(bad_awake.exception.code, "ERR_INVALID_STREAM_FLAGS")

        sess = AndroidInteractiveStreamSession(host_device_id=HOST_ID, capabilities=caps)
        sess.attach_viewer(LINUX_ID, request_control=True, session_leased=True)
        with self.assertRaises(AndroidHostStreamError) as huge_coord:
            sess.inject_input_event(LINUX_ID, {"generation_epoch": 1, "norm_x": 10**400, "norm_y": 0.5})
        self.assertEqual(huge_coord.exception.code, "ERR_OUT_OF_BOUNDS_COORDS")

    def test_relay_stream_mux_and_desktop_mirror_takeover_wiring(self) -> None:
        import asyncio
        import base64
        import importlib.util
        import json
        import tempfile
        import urllib.error
        import urllib.request
        from pathlib import Path
        from core.device_registry import DeviceRegistry
        from security import chaos_crypto as cc

        repo_root = Path(__file__).resolve().parents[1]
        relay_path = repo_root / "relay-server" / "chaos_control_relay.py"
        spec = importlib.util.spec_from_file_location("chaos_relay_stream_test", relay_path)
        assert spec and spec.loader
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)

        secret = "b" * 64

        async def _exercise_stream() -> None:
            import hashlib
            import hmac as _hmac

            with tempfile.TemporaryDirectory(prefix="cc_stream_mux_") as td:
                state = relay.RelayState(secret, devices_state_path=Path(td) / "devices.json")
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w), "127.0.0.1", 0
                )
                port = server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"

                def _call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        base + path,
                        data=data,
                        method=method,
                        headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/json"},
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as he:
                        return he.code, json.loads(he.read().decode("utf-8"))

                import struct as _struct

                async def _ws_client_send(w: asyncio.StreamWriter, payload: bytes) -> None:
                    mkey = b"\x55\x66\x77\x88"
                    ln = len(payload)
                    hdr = bytearray([0x81])
                    if ln < 126:
                        hdr.append(0x80 | ln)
                    elif ln < 65536:
                        hdr.append(0x80 | 126)
                        hdr.extend(_struct.pack("!H", ln))
                    else:
                        hdr.append(0x80 | 127)
                        hdr.extend(_struct.pack("!Q", ln))
                    hdr.extend(mkey)
                    masked = bytes(b ^ mkey[i % 4] for i, b in enumerate(payload))
                    w.write(bytes(hdr) + masked)
                    await w.drain()

                async def _ws_auth(slot: str, did: str, nick: str, plat: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
                    r, w = await asyncio.open_connection("127.0.0.1", port)
                    key = base64.b64encode(b"0123456789abcdef").decode("ascii")
                    w.write(
                        (
                            f"GET /ws?slot={slot}&nickname={nick}&device_id={did} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    await w.drain()
                    await r.readuntil(b"\r\n\r\n")
                    _, _, ch_b = await relay._ws_read_frame(r)
                    ch = json.loads(ch_b.decode("utf-8"))
                    mac = _hmac.new(secret.encode("utf-8"), ch["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
                    await _ws_client_send(
                        w,
                        json.dumps({"type": "auth", "hmac": mac, "slot": slot, "nickname": nick, "platform": plat, "device_id": did}).encode("utf-8"),
                    )
                    _, _, au_b = await relay._ws_read_frame(r)
                    self.assertEqual(json.loads(au_b.decode("utf-8")).get("type"), "authed")
                    return r, w

                async def _ws_rpc(r: asyncio.StreamReader, w: asyncio.StreamWriter, payload: dict) -> dict:
                    await _ws_client_send(w, json.dumps(payload).encode("utf-8"))
                    _, _, rb = await relay._ws_read_frame(r)
                    return json.loads(rb.decode("utf-8"))

                try:
                    # P1-1: Unauthenticated HTTP mutating /stream/start & /stream/input fail closed with 403
                    code_http_deny, r_http_deny = await asyncio.to_thread(
                        _call, "POST", "/stream/start",
                        {"host_device_id": HOST_ID, "viewer_device_id": LINUX_ID, "requested_fps": 60, "request_control": True},
                    )
                    self.assertEqual(code_http_deny, 403)
                    self.assertEqual(r_http_deny["error_code"], "ERR_HTTP_STREAM_MUTATION_FORBIDDEN")

                    code_http_ro, r_http_ro = await asyncio.to_thread(_call, "GET", "/stream/status")
                    self.assertEqual(code_http_ro, 200)
                    self.assertTrue(r_http_ro["ok"])

                    # Connect authenticated WS peers: Android host + Linux viewer A + macOS viewer B
                    r_host, w_host = await _ws_auth("mobile", HOST_ID, "phone", "android")
                    r_lin, w_lin = await _ws_auth("desktop", LINUX_ID, "workstation", "linux")
                    r_mac, w_mac = await _ws_auth("desktop", MAC_ID, "macbook", "macos")
                    try:
                        # 1. Spoofed src_device_id / viewer_device_id rejected fail-closed (P1-1)
                        r_spoof = await _ws_rpc(
                            r_mac, w_mac,
                            {"type": "stream.start", "host_device_id": HOST_ID, "viewer_device_id": LINUX_ID, "requested_fps": 60},
                        )
                        self.assertFalse(r_spoof["ok"])
                        self.assertEqual(r_spoof["error_code"], "ERR_SENDER_IDENTITY_SPOOFED")

                        # 2. Invalid/bool requested_fps rejected with ERR_UNSUPPORTED_FPS (P2-7)
                        r_bfps = await _ws_rpc(
                            r_lin, w_lin,
                            {"type": "stream.start", "host_device_id": HOST_ID, "requested_fps": True},
                        )
                        self.assertFalse(r_bfps["ok"])
                        self.assertEqual(r_bfps["error_code"], "ERR_UNSUPPORTED_FPS")

                        # 3. Authenticated viewer A starts stream
                        r1 = await _ws_rpc(
                            r_lin, w_lin,
                            {"type": "stream.start", "host_device_id": HOST_ID, "requested_fps": 60, "request_control": True},
                        )
                        self.assertTrue(r1["ok"], r1)
                        self.assertEqual(r1["active_writer_device_id"], LINUX_ID)
                        self.assertEqual(r1["state"], "CONNECTING")
                        self.assertEqual(r1["target_fps"], 0)
                        self.assertEqual(r1["requested_fps"], 60)
                        # Consume forwarded stream.start on host
                        _, _, fwd_start = await relay._ws_read_frame(r_host)
                        self.assertEqual(json.loads(fwd_start.decode("utf-8"))["type"], "stream.start")

                        # 4. Competing viewer B blocked with ERR_CONTROL_LOCK_HELD
                        r2 = await _ws_rpc(
                            r_mac, w_mac,
                            {"type": "stream.start", "host_device_id": HOST_ID, "requested_fps": 60, "request_control": True},
                        )
                        self.assertFalse(r2["ok"])
                        self.assertEqual(r2["error_code"], "ERR_CONTROL_LOCK_HELD")

                        # 5. Non-host cannot emit stream.frame (P1-1)
                        r_bad_frame = await _ws_rpc(
                            r_lin, w_lin,
                            {"type": "stream.frame", "host_device_id": HOST_ID, "ciphertext_b64": "YWJj"},
                        )
                        self.assertFalse(r_bad_frame["ok"])
                        self.assertEqual(r_bad_frame["error_code"], "ERR_NOT_STREAM_HOST")

                        # 6. Plaintext jpeg_base64 / frame_b64 / image_b64 / raw_pixels rejected on blind relay (P1-1)
                        for leak_key in ("raw_pixels", "jpeg_base64", "frame_b64", "image_b64"):
                            rp = await _ws_rpc(
                                r_host, w_host,
                                {"type": "stream.frame", "host_device_id": HOST_ID, leak_key: "plaintext-leak"},
                            )
                            self.assertFalse(rp["ok"])
                            self.assertEqual(rp["error_code"], "ERR_PLAINTEXT_LEAK_TO_RELAY")

                        # 7. Host sets FLAG_SECURE -> SECURE_SURFACE_PROTECTED (0 fps), then clears with flag_secure=False (P2-7)
                        rf_sec = await _ws_rpc(
                            r_host, w_host,
                            {"type": "stream.frame", "host_device_id": HOST_ID, "flag_secure": True, "ciphertext_b64": "ZW5j"},
                        )
                        self.assertTrue(rf_sec["ok"])
                        self.assertEqual(rf_sec["state"], "SECURE_SURFACE_PROTECTED")
                        self.assertEqual(rf_sec["target_fps"], 0)
                        _, _, _ = await relay._ws_read_frame(r_lin)

                        rf_clr = await _ws_rpc(
                            r_host, w_host,
                            {"type": "stream.frame", "host_device_id": HOST_ID, "flag_secure": False, "ciphertext_b64": "ZW5j"},
                        )
                        self.assertTrue(rf_clr["ok"])
                        self.assertEqual(rf_clr["state"], "STREAMING_ZERO_BFRAME")
                        self.assertEqual(rf_clr["target_fps"], 60)
                        _, _, _ = await relay._ws_read_frame(r_lin)

                        # 8. Valid E2EE input accepted at epoch 1
                        ri = await _ws_rpc(
                            r_lin, w_lin,
                            {"type": "stream.input", "host_device_id": HOST_ID, "generation_epoch": 1, "ciphertext_b64": "YWJj"},
                        )
                        self.assertTrue(ri["ok"], ri)
                        _, _, _ = await relay._ws_read_frame(r_host)

                        # 9. Host takeover bumps epoch -> stale epoch 1 rejected with USER_TAKEOVER_EPOCH_REVOKED
                        rt = await _ws_rpc(
                            r_host, w_host,
                            {"type": "stream.status", "host_device_id": HOST_ID, "takeover": True},
                        )
                        self.assertTrue(rt["ok"])
                        self.assertEqual(rt["generation_epoch"], 2)

                        # 10. Stop stream returns to 0 fps IDLE_LINK_REST
                        rs = await _ws_rpc(
                            r_lin, w_lin,
                            {"type": "stream.stop", "host_device_id": HOST_ID},
                        )
                        self.assertTrue(rs["ok"])
                        self.assertEqual(rs["state"], "IDLE_LINK_REST")
                        self.assertEqual(rs["target_fps"], 0)
                    finally:
                        w_host.close()
                        w_lin.close()
                        w_mac.close()
                finally:
                    server.close()
                    await server.wait_closed()

        asyncio.run(_exercise_stream())

        # Desktop daemon mirror.* + input_takeover on_takeover -> GenerationEpochGuard.bump_takeover() (P1-5)
        daemon_path = repo_root / "desktop-agent" / "chaos_desktop_daemon.py"
        dspec = importlib.util.spec_from_file_location("chaos_desktop_daemon_stream_test", daemon_path)
        assert dspec and dspec.loader
        dmod = importlib.util.module_from_spec(dspec)
        dspec.loader.exec_module(dmod)

        with tempfile.TemporaryDirectory(prefix="cc_desk_mirror_") as td:
            root = Path(td)
            sec = root / "secrets"
            bus = root / "bus"
            ws = root / "workspace"
            sec.mkdir(mode=0o700)
            bus.mkdir(mode=0o700)
            ws.mkdir(mode=0o700)
            vault = cc.generate_owner_vault(sec, owner_identifier="owner@example.com")
            reg = DeviceRegistry(vault, registry_path=sec / "registry.json")
            _, desk_spki = cc.generate_p256_keypair()
            reg.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_spki).decode("ascii"),
            )
            daemon = dmod.StandaloneDesktopDaemon(
                secrets_dir=sec,
                bus_root=bus,
                nickname="workstation",
                workspace_roots=[ws],
                mock_backend=True,
            )
            try:
                # Unleased mirror.start with request_control=True fails closed (P1-5 / Adv R2 #1)
                unleased = daemon.handle_mirror_command("mirror.start", {"viewer_device_id": HOST_ID, "requested_fps": 60})
                self.assertFalse(unleased["ok"])
                self.assertEqual(unleased["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

                # Untrusted payload session_leased / empty campaign_lease MUST fail closed (no AttributeError!)
                spoof_leased = daemon.handle_mirror_command(
                    "mirror.start",
                    {"viewer_device_id": HOST_ID, "requested_fps": 60, "session_leased": True, "campaign_lease": {}},
                )
                self.assertFalse(spoof_leased["ok"])
                self.assertEqual(spoof_leased["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

                # Bool / unsupported requested_fps fails closed (P1-5)
                bad_fps = daemon.handle_mirror_command(
                    "mirror.start", {"viewer_device_id": HOST_ID, "requested_fps": True}, _verified_envelope=True
                )
                self.assertFalse(bad_fps["ok"])
                self.assertEqual(bad_fps["error_code"], "ERR_UNSUPPORTED_FPS")

                # Input before active control writer fails closed (P1-5)
                no_lock = daemon.handle_mirror_command(
                    "mirror.input", {"sender_device_id": HOST_ID, "norm_x": 0.5, "norm_y": 0.5, "generation_epoch": 1}
                )
                self.assertFalse(no_lock["ok"])
                self.assertEqual(no_lock["error_code"], "ERR_NOT_ACTIVE_CONTROL_WRITER")

                # Real owner-signed ChaosEnvelope v3 succeeds without AttributeError
                signed_env = cc.seal_task_envelope_v3(
                    {"steps": [{"cmd": "mirror.start", "viewer_device_id": HOST_ID, "requested_fps": 60}]},
                    vault,
                    target_nickname="workstation",
                    target_slot="desktop",
                    target_device_spki_sha256=str(daemon.device_entry["spki_sha256"]),
                    batch_preauthorized=True,
                )
                st = daemon.handle_mirror_command(
                    "mirror.start",
                    {"viewer_device_id": HOST_ID, "requested_fps": 60, "chaos_envelope_v3": signed_env},
                )
                self.assertTrue(st["ok"], st)
                self.assertEqual(st["generation_epoch"], 1)

                # Omitting sender_device_id or omitting generation_epoch fails closed (P1-5)
                no_sender = daemon.handle_mirror_command("mirror.input", {"norm_x": 0.5, "norm_y": 0.5, "generation_epoch": 1})
                self.assertFalse(no_sender["ok"])
                self.assertEqual(no_sender["error_code"], "ERR_NOT_ACTIVE_CONTROL_WRITER")

                no_epoch = daemon.handle_mirror_command("mirror.input", {"sender_device_id": HOST_ID, "norm_x": 0.5, "norm_y": 0.5})
                self.assertFalse(no_epoch["ok"])
                self.assertEqual(no_epoch["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

                ok_in = daemon.handle_mirror_command(
                    "mirror.input",
                    {"sender_device_id": HOST_ID, "norm_x": 0.5, "norm_y": 0.5, "generation_epoch": 1},
                )
                self.assertTrue(ok_in["ok"], ok_in)
                # Trigger physical takeover through arbiter hook -> bumps GenerationEpochGuard
                tk = daemon.mirror_arbiter.observe_host_os_input_hook(extra_info_tag=0, source="host_hid")
                self.assertTrue(tk["takeover_triggered"])
                self.assertEqual(daemon.epoch_guard.current(), 2)
                revoked = daemon.handle_mirror_command(
                    "mirror.input",
                    {"sender_device_id": HOST_ID, "norm_x": 0.5, "norm_y": 0.5, "generation_epoch": 1},
                )
                self.assertFalse(revoked["ok"])
                self.assertEqual(revoked["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")
                stopped = daemon.handle_mirror_command("mirror.stop", {"viewer_device_id": HOST_ID})
                self.assertTrue(stopped["ok"])
                self.assertEqual(stopped["target_fps"], 0)
            finally:
                daemon.close_clients()

        # Verify Android P1-4, P1-6, P2-2, P2-3, P2-4 security invariants
        mirror_java = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java"
        ).read_text(encoding="utf-8")
        for tok in (
            "stream.start", "stream.stop", "stream.input", "Disconnect mirror session",
            "SECURE_SURFACE_PROTECTED", "USER_TAKEOVER_EPOCH_REVOKED",
            "FLAG_SECURE", "decodeExec", "inSampleSize",
        ):
            self.assertIn(tok, mirror_java)

        relay_svc_java = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("dispatchAuthenticatedPayload(mgr, payloadToVerify)", relay_svc_java)
        self.assertIn("streamTxExec", relay_svc_java)

        bg_java = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        for tok in ("isDisplayFlagSecure(", "MAX_CONSUMED_PROJECTION_TOKENS", "local_host_origin", "queryDisplayMetrics(displayId)"):
            self.assertIn(tok, bg_java)

        owner_policy_java = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/OwnerPolicy.java"
        ).read_text(encoding="utf-8")
        self.assertIn("INTERNAL_LOCAL_ONLY", owner_policy_java)

        local_term_path = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/LocalHostTerminalActivity.java"
        )
        self.assertFalse(local_term_path.exists())
        manifest_src = (repo_root / "android-app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertNotIn("LocalHostTerminalActivity", manifest_src)

    def test_adv_r2_no_verify_campaign_lease_and_relay_fails_closed_without_spki(self) -> None:
        import importlib.util
        import os
        import tempfile
        from pathlib import Path
        from security import chaos_crypto as cc

        repo_root = Path(__file__).resolve().parents[1]
        # 1. Zero references to non-existent cc.verify_campaign_lease in runtime Python files
        for rel in (
            "relay-server/chaos_control_relay.py",
            "desktop-agent/chaos_desktop_daemon.py",
            "desktop-agent/shaft_mcp_bridge.py",
        ):
            src = (repo_root / rel).read_text(encoding="utf-8")
            self.assertNotIn("verify_campaign_lease(", src, f"Non-existent verify_campaign_lease found in {rel}")

        # 2. Relay fails closed when CHAOS_REQUIRE_E2EE_V2=1 and OWNER_ECDSA_SPKI_B64 is unset
        relay_path = repo_root / "relay-server" / "chaos_control_relay.py"
        spec = importlib.util.spec_from_file_location("chaos_relay_r2_test", relay_path)
        assert spec and spec.loader
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)

        old_req = os.environ.get("CHAOS_REQUIRE_E2EE_V2")
        old_spki = os.environ.get("OWNER_ECDSA_SPKI_B64")
        try:
            with tempfile.TemporaryDirectory(prefix="cc_r2_relay_") as td:
                state = relay.RelayState("c" * 64, devices_state_path=Path(td) / "devices.json")
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
                os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                ok_no_spki, code_no_spki, _ = relay._verify_stream_lease_if_sealed(
                    state, {"campaign_lease": {"campaign_id": "c1"}}, state.now_ms()
                )
                self.assertFalse(ok_no_spki)
                self.assertEqual(code_no_spki, "OWNER_SPKI_REQUIRED")

                # With OWNER_ECDSA_SPKI_B64 pinned: bare campaign_lease dict fails closed; real ChaosEnvelope v3 passes
                vault = cc.generate_owner_vault(Path(td) / "sec", owner_identifier="owner@example.com")
                os.environ["OWNER_ECDSA_SPKI_B64"] = vault["owner_pub_spki_b64"]
                ok_bare, code_bare, _ = relay._verify_stream_lease_if_sealed(
                    state, {"campaign_lease": {}}, state.now_ms()
                )
                self.assertFalse(ok_bare)
                self.assertEqual(code_bare, "UNLEASED_MUTATION_FORBIDDEN")

                signed_env = cc.seal_task_envelope_v3(
                    {"steps": [{"cmd": "stream.start", "host_device_id": HOST_ID}]},
                    vault,
                    target_nickname="phone",
                    target_slot="mobile",
                    target_device_spki_sha256="22" * 32,
                    batch_preauthorized=True,
                )
                ok_env, code_env, err_env = relay._verify_stream_lease_if_sealed(
                    state, {"chaos_envelope_v3": signed_env}, state.now_ms()
                )
                self.assertTrue(ok_env, f"{code_env}: {err_env}")
        finally:
            if old_req is None:
                os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
            else:
                os.environ["CHAOS_REQUIRE_E2EE_V2"] = old_req
            if old_spki is None:
                os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            else:
                os.environ["OWNER_ECDSA_SPKI_B64"] = old_spki

    def test_adv_r2_desktop_batch_executor_rejects_unverified_empty_lease_dict(self) -> None:
        import importlib.util
        import tempfile
        from pathlib import Path

        repo_root = Path(__file__).resolve().parents[1]
        bridge_path = repo_root / "desktop-agent" / "shaft_mcp_bridge.py"
        spec = importlib.util.spec_from_file_location("chaos_bridge_r2_test", bridge_path)
        assert spec and spec.loader
        bmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bmod)

        with tempfile.TemporaryDirectory(prefix="cc_r2_exec_") as td:
            ex = bmod.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="11" * 32,
                allowed_workspace_roots=[Path(td)],
                platform_name="linux",
                mock_backend=True,
            )
            # Untrusted {} campaign_lease / session_leased / batch_preauthorized MUST fail closed!
            res = ex._default_mirror_dispatch(
                "mirror.start",
                {
                    "viewer_device_id": HOST_ID,
                    "requested_fps": 60,
                    "request_control": True,
                    "campaign_lease": {},
                    "session_leased": True,
                    "batch_preauthorized": True,
                },
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

            # Internal _verified_envelope=True (set strictly post open_and_verify_envelope_v3_with_lease) succeeds
            ok_res = ex._default_mirror_dispatch(
                "mirror.start",
                {"viewer_device_id": HOST_ID, "requested_fps": 60, "request_control": True},
                _verified_envelope=True,
            )
            self.assertTrue(ok_res["ok"], ok_res)

    def test_adv_r2_android_flag_secure_parser_boundary_order_and_fail_closed(self) -> None:
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path

        repo_root = Path(__file__).resolve().parents[1]
        bg_src = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("OwnerPolicy.parseDumpsysDisplayFlagSecure", bg_src)
        self.assertIn("pr == null || pr.timedOut || pr.exitCode != 0 || pr.output == null || pr.output.trim().isEmpty()", bg_src)

        if not (shutil.which("javac") and shutil.which("java")):
            self.skipTest("JDK 17 not available")

        owner_policy = repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/OwnerPolicy.java"
        harness_src = """
package org.automatest.chaoscontrol;

public class FlagSecureTestHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    public static void main(String[] args) {
        // 1. Fail closed on null / empty / blank
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure(null, 0), "null must fail closed");
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure("", 0), "empty must fail closed");
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure("   \\n", 1), "blank must fail closed");

        // 2. Exact display boundary: displayId=10 must NOT match displayId=1
        String disp10Only =
            "  Window #0 Window{aaa u0 com.bank.app}:\\n" +
            "    mDisplayId=10 displayId=10\\n" +
            "    mAttrs={(0,0) fl=FLAG_SECURE}\\n" +
            "    mViewVisibility=0x0\\n";
        check(!OwnerPolicy.parseDumpsysDisplayFlagSecure(disp10Only, 1), "displayId=10 must not match displayId=1");
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure(disp10Only, 10), "displayId=10 must match displayId=10");

        // 3. FLAG_SECURE appearing BEFORE mViewVisibility=0x0 in same block (mid-file and EOF)
        String flagBeforeVisMid =
            "  Window #0 Window{bbb u0 com.bank.app}:\\n" +
            "    fl=FLAG_SECURE\\n" +
            "    displayId=2\\n" +
            "    mViewVisibility=0x0\\n" +
            "  Window #1 Window{ccc u0 com.safe.app}:\\n" +
            "    displayId=0\\n" +
            "    mViewVisibility=0x0\\n";
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure(flagBeforeVisMid, 2), "FLAG_SECURE before visibility mid-file must match");

        String flagBeforeVisEof =
            "  Window #0 Window{ccc u0 com.safe.app}:\\n" +
            "    displayId=0\\n" +
            "    mViewVisibility=0x0\\n" +
            "  Window #1 Window{ddd u0 com.bank.app}:\\n" +
            "    isSecure=true\\n" +
            "    displayId=3\\n" +
            "    isOnScreen=true\\n";
        check(OwnerPolicy.parseDumpsysDisplayFlagSecure(flagBeforeVisEof, 3), "FLAG_SECURE before visibility at EOF must match");

        // 4. Separate Window blocks must not bleed state
        String crossBlock =
            "  Window #0 Window{eee u0 com.bank.app}:\\n" +
            "    displayId=4\\n" +
            "    FLAG_SECURE\\n" +
            "    mViewVisibility=0x8\\n" +
            "  Window #1 Window{fff u0 com.safe.app}:\\n" +
            "    displayId=4\\n" +
            "    mViewVisibility=0x0\\n";
        check(!OwnerPolicy.parseDumpsysDisplayFlagSecure(crossBlock, 4), "invisible secure window must not bleed into next visible window");
        System.out.println("FLAG_SECURE_PARSER_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_r2_java_") as td:
            tdir = Path(td)
            pkg_dir = tdir / "org" / "automatest" / "chaoscontrol"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "OwnerPolicy.java").write_text(owner_policy.read_text(encoding="utf-8"), encoding="utf-8")
            (pkg_dir / "FlagSecureTestHarness.java").write_text(harness_src, encoding="utf-8")
            comp = subprocess.run(
                ["javac", "--release", "17", "-d", str(tdir), str(pkg_dir / "OwnerPolicy.java"), str(pkg_dir / "FlagSecureTestHarness.java")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stdout + comp.stderr)
            run = subprocess.run(
                ["java", "-cp", str(tdir), "org.automatest.chaoscontrol.FlagSecureTestHarness"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("FLAG_SECURE_PARSER_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
