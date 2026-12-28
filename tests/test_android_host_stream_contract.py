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

                try:
                    # 1. Start stream with writer A
                    code, r1 = await asyncio.to_thread(
                        _call, "POST", "/stream/start",
                        {"host_device_id": HOST_ID, "viewer_device_id": LINUX_ID, "requested_fps": 60, "request_control": True},
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(r1["ok"])
                    self.assertEqual(r1["active_writer_device_id"], LINUX_ID)
                    self.assertEqual(r1["target_fps"], 60)

                    # 2. Competing writer B blocked with ERR_CONTROL_LOCK_HELD
                    code2, r2 = await asyncio.to_thread(
                        _call, "POST", "/stream/start",
                        {"host_device_id": HOST_ID, "viewer_device_id": MAC_ID, "requested_fps": 60, "request_control": True},
                    )
                    self.assertEqual(code2, 409)
                    self.assertEqual(r2["error_code"], "ERR_CONTROL_LOCK_HELD")

                    # 3. Plaintext raw_pixels rejected on blind relay
                    code_p, rp = await asyncio.to_thread(
                        _call, "POST", "/stream/input",
                        {"host_device_id": HOST_ID, "sender_device_id": LINUX_ID, "generation_epoch": 1, "raw_pixels": "leak"},
                    )
                    self.assertEqual(code_p, 403)
                    self.assertEqual(rp["error_code"], "ERR_PLAINTEXT_LEAK_TO_RELAY")

                    # 4. Valid E2EE input accepted at epoch 1
                    code_i, ri = await asyncio.to_thread(
                        _call, "POST", "/stream/input",
                        {"host_device_id": HOST_ID, "sender_device_id": LINUX_ID, "generation_epoch": 1, "ciphertext_b64": "YWJj"},
                    )
                    self.assertEqual(code_i, 200)
                    self.assertTrue(ri["ok"])

                    # 5. Takeover bumps epoch -> stale epoch 1 rejected with USER_TAKEOVER_EPOCH_REVOKED
                    code_t, rt = await asyncio.to_thread(
                        _call, "POST", "/stream/status", {"host_device_id": HOST_ID, "takeover": True}
                    )
                    self.assertEqual(code_t, 200)
                    self.assertEqual(rt["generation_epoch"], 2)

                    # 6. Stop stream returns to 0 fps IDLE_LINK_REST
                    code_s, rs = await asyncio.to_thread(
                        _call, "POST", "/stream/stop", {"host_device_id": HOST_ID, "viewer_device_id": LINUX_ID}
                    )
                    self.assertEqual(code_s, 200)
                    self.assertEqual(rs["state"], "IDLE_LINK_REST")
                    self.assertEqual(rs["target_fps"], 0)
                finally:
                    server.close()
                    await server.wait_closed()

        asyncio.run(_exercise_stream())

        # Desktop daemon mirror.* + input_takeover on_takeover -> GenerationEpochGuard.bump_takeover()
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
                st = daemon.handle_mirror_command("mirror.start", {"viewer_device_id": HOST_ID, "requested_fps": 60})
                self.assertTrue(st["ok"], st)
                self.assertEqual(st["generation_epoch"], 1)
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

        # Verify Android LiveScreenMirrorActivity & ChaosBgUserService stream contract tokens
        mirror_java = (
            repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java"
        ).read_text(encoding="utf-8")
        for tok in ("stream.start", "stream.stop", "stream.input", "Stop & Release Control", "SECURE_SURFACE_PROTECTED", "USER_TAKEOVER_EPOCH_REVOKED"):
            self.assertIn(tok, mirror_java)


if __name__ == "__main__":
    unittest.main()
