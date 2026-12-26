#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for `[CC-MEDIA-DESKTOP-E3]` Cross-OS Desktop Capture, Cursor Plane & Input Arbiter."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

_MOD_PATH = Path(__file__).resolve().parents[1] / "desktop-agent" / "cross_os_media_input_bridge.py"
_SPEC = importlib.util.spec_from_file_location("cross_os_media_input_bridge", _MOD_PATH)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
sys.modules["cross_os_media_input_bridge"] = mod
_SPEC.loader.exec_module(mod)


class CrossOsMediaInputBridgeTests(unittest.TestCase):
    def test_negotiates_pipelines_strict_bools_and_blocks_copyleft_encoders(self) -> None:
        wl = mod.negotiate_desktop_pipeline(
            mod.DesktopHostEnvironment(
                os_name="linux",
                session_type="wayland",
                available_encoders=("nvenc_h264_ll", "openh264_bsd_sw"),
                has_screen_permission=True,
                has_input_permission=True,
                wayland_restore_token_sealed=True,
            )
        )
        self.assertTrue(wl["ready"])
        self.assertEqual(wl["capture_backend"], "xdg_portal_screencast_pipewire_dmabuf")
        self.assertEqual(wl["input_backend"], "xdg_portal_remotedesktop_libei")
        self.assertEqual(wl["b_frames"], 0)

        mac = mod.negotiate_desktop_pipeline(
            mod.DesktopHostEnvironment(
                os_name="macos",
                session_type="aqua",
                available_encoders=("videotoolbox_hevc_realtime",),
                has_screen_permission=False,
                has_input_permission=True,
            )
        )
        self.assertFalse(mac["ready"])
        self.assertIn("GRANT_SCREEN_CAPTURE_PERMISSION", mac["doctor_issues"])
        self.assertEqual(mac["hud_exclusion_mechanism"], "sccontentfilter_excluding_guide_hud")

        with self.assertRaises(mod.DesktopMediaBridgeError) as bad_bool:
            mod.DesktopHostEnvironment(
                os_name="macos",
                session_type="aqua",
                available_encoders=("videotoolbox_hevc_realtime",),
                has_screen_permission="false",
                has_input_permission=True,
            )
        self.assertEqual(bad_bool.exception.code, "ERR_INVALID_ENV_FLAG")

        win_uac = mod.negotiate_desktop_pipeline(
            mod.DesktopHostEnvironment(
                os_name="windows",
                session_type="winlogon_secure",
                available_encoders=("openh264_bsd_sw",),
                has_screen_permission=True,
                has_input_permission=True,
                has_winlogon_system_helper=False,
            )
        )
        self.assertFalse(win_uac["ready"])
        self.assertIn("WINLOGON_HELPER_REQUIRED_FOR_UAC_DESKTOP", win_uac["doctor_issues"])

        for bad_enc in ("libx264", "libx264rgb", "ffmpeg_gpl_v3", "rustdesk_scrap", "sunshine_gpl"):
            with self.assertRaises(mod.DesktopMediaBridgeError) as gpl:
                mod.negotiate_desktop_pipeline(
                    mod.DesktopHostEnvironment(
                        os_name="windows",
                        session_type="win32_user",
                        available_encoders=(bad_enc,),
                        has_screen_permission=True,
                        has_input_permission=True,
                    )
                )
            self.assertEqual(gpl.exception.code, "ERR_BANNED_COPYLEFT_ENCODER")

    def test_multi_monitor_1x1_mapping_and_lru_cursor_cache_bounds(self) -> None:
        monitors = [
            mod.MonitorDescriptor("mon-0", "Primary", 0, 0, 2560, 1600, 1.5, True),
            mod.MonitorDescriptor("mon-1", "External 4K", 2560, 0, 3840, 2160, 2.0, False),
            mod.MonitorDescriptor("mon-tiny", "Tiny", 10, 20, 1, 1, 1.0, False),
        ]
        px, py = mod.map_normalized_pointer_to_desktop(monitors, display_id="mon-1", norm_x=0.5, norm_y=1.0)
        self.assertEqual(px, 2560 + 1920)
        self.assertEqual(py, 2159)
        self.assertEqual(
            mod.map_normalized_pointer_to_desktop(monitors, display_id="mon-tiny", norm_x=1.0, norm_y=1.0),
            (10, 20),
        )
        with self.assertRaises(mod.DesktopMediaBridgeError):
            mod.map_normalized_pointer_to_desktop(monitors, display_id="mon-1", norm_x=float("nan"), norm_y=0.5)

        cache = mod.OutOfBandCursorCache()
        f1 = cache.encode_cursor_update(x=100, y=200, hotspot_x=1, hotspot_y=1, rgba_bytes=b"\xff" * 64, width=4, height=4)
        self.assertTrue(f1["bitmap_included"])
        self.assertEqual(f1["rgba_len"], 64)
        f2 = cache.encode_cursor_update(x=115, y=210, hotspot_x=1, hotspot_y=1, rgba_bytes=b"\x00" * 64, width=4, height=4)
        self.assertTrue(f2["bitmap_included"])
        # LRU hit on first shape even after another shape arrived
        f3 = cache.encode_cursor_update(x=120, y=220, hotspot_x=1, hotspot_y=1, rgba_bytes=b"\xff" * 64, width=4, height=4)
        self.assertFalse(f3["bitmap_included"])
        self.assertNotIn("rgba_len", f3)
        with self.assertRaises(mod.DesktopMediaBridgeError):
            cache.encode_cursor_update(x=0, y=0, hotspot_x=4, hotspot_y=0, rgba_bytes=b"\xff" * 64, width=4, height=4)

    def test_csprng_per_boot_marker_required_so_static_tag_cannot_suppress_takeover(self) -> None:
        events: list[tuple[int, str]] = []
        arb = mod.SyntheticInputTakeoverArbiter(
            generation_epoch=7,
            on_takeover=lambda epoch, reason: events.append((epoch, reason)),
        )
        with self.assertRaises(mod.DesktopMediaBridgeError) as stale_payload:
            arb.build_injected_event({"op": "click", "generation_epoch": 6})
        self.assertEqual(stale_payload.exception.code, "USER_TAKEOVER_EPOCH_REVOKED")

        synth = arb.build_injected_event({"op": "mouse_move", "x": 400, "y": 300})
        self.assertEqual(synth["extra_info_tag"], mod.CHAOS_SYNTHETIC_INPUT_TAG)
        self.assertEqual(synth["generation_epoch"], 7)

        obs_synth = arb.observe_host_os_input_hook(
            extra_info_tag=synth["extra_info_tag"],
            per_boot_marker=synth["per_boot_marker"],
            event_id=synth["event_id"],
        )
        self.assertTrue(obs_synth["synthetic"])
        self.assertFalse(obs_synth["takeover_triggered"])
        self.assertEqual(arb.generation_epoch, 7)

        with self.assertRaises(mod.DesktopMediaBridgeError) as bad_tag:
            arb.observe_host_os_input_hook(extra_info_tag=True)
        self.assertEqual(bad_tag.exception.code, "ERR_INVALID_INPUT_TAG")

        # Static public constant alone (without matching per_boot_marker + in-flight event_id) MUST trigger takeover.
        obs_spoof = arb.observe_host_os_input_hook(extra_info_tag=mod.CHAOS_SYNTHETIC_INPUT_TAG, source="spoof_app")
        self.assertTrue(obs_spoof["takeover_triggered"])
        self.assertEqual(obs_spoof["generation_epoch"], 8)
        self.assertEqual(events, [(8, "LOCAL_PHYSICAL_TAKEOVER:spoof_app")])
        with self.assertRaises(mod.DesktopMediaBridgeError) as blocked:
            arb.build_injected_event({"op": "click"})
        self.assertEqual(blocked.exception.code, "ERR_REMOTE_SESSION_PREEMPTED")

    def test_malformed_marker_and_unhashable_os_fail_closed(self) -> None:
        with self.assertRaises(mod.DesktopMediaBridgeError) as bad_init:
            mod.SyntheticInputTakeoverArbiter(per_boot_marker=1 << 64)
        self.assertEqual(bad_init.exception.code, "ERR_INVALID_INPUT_MARKER")

        arb = mod.SyntheticInputTakeoverArbiter(generation_epoch=3)
        obs = arb.observe_host_os_input_hook(
            extra_info_tag=mod.CHAOS_SYNTHETIC_INPUT_TAG,
            per_boot_marker="spoof",  # type: ignore[arg-type]
            source="malformed_marker",
        )
        self.assertFalse(obs["synthetic"])
        self.assertTrue(obs["takeover_triggered"])
        self.assertEqual(obs["generation_epoch"], 4)

        with self.assertRaises(mod.DesktopMediaBridgeError) as bad_os:
            mod.negotiate_desktop_pipeline(
                mod.DesktopHostEnvironment(
                    os_name=["linux"],  # type: ignore[arg-type]
                    session_type="wayland",
                    available_encoders=("openh264_bsd_sw",),
                    has_screen_permission=True,
                    has_input_permission=True,
                )
            )
        self.assertEqual(bad_os.exception.code, "ERR_UNSUPPORTED_DESKTOP_OS")


if __name__ == "__main__":
    unittest.main()
