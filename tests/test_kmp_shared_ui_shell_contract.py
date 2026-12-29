#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for `[CC-UI-KMP-E4]` Write-Once Shared Mobile + Desktop UI Shell & Gesture Synthesizer."""
from __future__ import annotations

import unittest

from core.kmp_shared_ui_shell_contract import (
    BANNED_CHAOS_UI_HEXES,
    CrossFormFactorGestureSynthesizer,
    SharedUiContractError,
    compute_adaptive_shell_layout,
    resolve_caliber_theme_in_place,
)


class KmpSharedUiShellContractTests(unittest.TestCase):
    def test_live_caliber_v2_theme_flip_preserves_sockets_full_blocklist_and_typography(self) -> None:
        dark = resolve_caliber_theme_in_place("system", os_dark=True)
        self.assertEqual(dark["display_name"], "Chaos Control")
        self.assertEqual(dark["effective_mode"], "dark")
        self.assertFalse(dark["requires_activity_recreate"])
        self.assertFalse(dark["drops_active_media_sockets"])
        self.assertEqual(dark["tokens"]["canvas"], "#0F172A")
        self.assertEqual(dark["tokens"]["accent_cta"], "#C4162A")
        self.assertEqual(dark["tokens"]["border_keyline"], "#526378")
        self.assertEqual(dark["tokens"]["interactive_focus_stroke"], "#64748B")
        self.assertEqual(dark["typography"]["mono_font"], "IBM Plex Mono")
        self.assertEqual(dark["typography"]["custom_display_asset"]["status"], "verified")
        self.assertEqual(dark["typography"]["custom_display_asset"]["bytes"], 3504)
        self.assertIn("#FFB547", BANNED_CHAOS_UI_HEXES)
        self.assertIn("#4CC2FF", BANNED_CHAOS_UI_HEXES)
        for val in dark["tokens"].values():
            self.assertNotIn(val.upper(), BANNED_CHAOS_UI_HEXES)

        light = resolve_caliber_theme_in_place("light", os_dark=True)
        self.assertEqual(light["tokens"]["canvas"], "#FFFFFF")
        self.assertEqual(light["tokens"]["surface_card"], "#FFFFFF")
        self.assertEqual(light["tokens"]["interactive_focus_stroke"], "#64748B")
        self.assertEqual(light["tokens"]["secondary_action"], "#00335C")

        with self.assertRaises(SharedUiContractError):
            resolve_caliber_theme_in_place(["dark"], os_dark=True)  # type: ignore[arg-type]

    def test_adaptive_shell_layout_maintains_feature_parity_on_phone_and_desktop(self) -> None:
        phone = compute_adaptive_shell_layout(viewport_width_dp=412, viewport_height_dp=915, enrolled_peer_count=4)
        self.assertEqual(phone["navigation_chrome"], "slide_over_fleet_drawer_plus_bottom_bar")
        self.assertTrue(phone["show_floating_modifier_strip"])
        self.assertTrue(phone["feature_parity_complete"])

        desktop = compute_adaptive_shell_layout(viewport_width_dp=1440, viewport_height_dp=900, enrolled_peer_count=4)
        self.assertEqual(desktop["navigation_chrome"], "persistent_left_fleet_rail")
        self.assertTrue(desktop["supports_multi_view_thumbnail_wall"])
        self.assertEqual(desktop["thumbnail_substream_fps"], 4)

        with self.assertRaises(SharedUiContractError):
            compute_adaptive_shell_layout(viewport_width_dp=True, viewport_height_dp=900, enrolled_peer_count=2)

    def test_bidirectional_gesture_synthesis_init_and_bounds_validation(self) -> None:
        with self.assertRaises(SharedUiContractError):
            CrossFormFactorGestureSynthesizer(mobile_pointer_mode="bad")

        synth = CrossFormFactorGestureSynthesizer()
        zoom = synth.translate_mobile_to_desktop({"kind": "local_pinch_zoom", "scale_factor": 1.8})
        self.assertEqual(zoom["target"], "local_canvas_only")
        self.assertFalse(zoom["remote_resize_triggered"])

        rel = synth.translate_mobile_to_desktop({"kind": "two_finger_tap", "delta_norm_x": 0.1, "delta_norm_y": -0.2})
        self.assertEqual(rel["remote_op"], "mouse_button_or_move")
        self.assertEqual(rel["button"], "right")
        self.assertAlmostEqual(rel["norm_x"], 0.6)
        self.assertAlmostEqual(rel["norm_y"], 0.3)

        back = synth.translate_desktop_to_mobile({"kind": "mouse_right_click"})
        self.assertEqual(back["remote_android_op"], "KEYCODE_BACK")

        pinch = synth.translate_desktop_to_mobile(
            {"kind": "alt_drag_pinch", "anchor_norm_x": 0.5, "anchor_norm_y": 0.5, "spread_delta": 0.15}
        )
        self.assertEqual(pinch["remote_android_op"], "SYNTHESIZED_TWO_POINTER_PINCH")
        self.assertEqual(pinch["pointer_a"], (0.35, 0.5))
        self.assertEqual(pinch["pointer_b"], (0.65, 0.5))

        with self.assertRaises(SharedUiContractError):
            synth.translate_desktop_to_mobile({"kind": "alt_drag_pinch", "spread_delta": -0.1})
        with self.assertRaises(SharedUiContractError):
            synth.translate_desktop_to_mobile({"kind": ["tap"]})
        with self.assertRaises(SharedUiContractError):
            synth.translate_mobile_to_desktop({"kind": "local_pinch_zoom", "scale_factor": float("nan")})
        with self.assertRaises(SharedUiContractError):
            synth.translate_mobile_to_desktop({"kind": "local_pinch_zoom", "scale_factor": 10**400})


if __name__ == "__main__":
    unittest.main()
