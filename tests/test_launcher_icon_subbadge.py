#!/usr/bin/env python3
"""
test_launcher_icon_subbadge.py - ChaosControl v3.1.1 Unified Chaos `CONTROL` Sub-Badge Launcher Icon
& Manifest Versioning Verification Suite.
"""

from __future__ import annotations

import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402

ANDROID_MAIN = REPO_ROOT / "android-app" / "src" / "main"
RES_DIR = ANDROID_MAIN / "res"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _extract_numbers(path_data: str) -> list[float]:
    return [float(tok) for tok in re.findall(r"[-+]?\d*\.?\d+", path_data)]


class LauncherIconSubBadgeTests(unittest.TestCase):
    def test_01_manifest_version_3_1_1_and_adaptive_launcher_wiring(self) -> None:
        manifest_path = ANDROID_MAIN / "AndroidManifest.xml"
        self.assertTrue(manifest_path.is_file())
        root = ET.parse(manifest_path).getroot()

        self.assertEqual(root.attrib.get("package"), "org.automatest.chaoscontrol")
        version_code = int(root.attrib.get(f"{ANDROID_NS}versionCode", "0"))
        version_name = root.attrib.get(f"{ANDROID_NS}versionName", "")
        self.assertEqual(version_code, APP_VERSION_CODE)
        self.assertEqual(version_code, 35)
        self.assertGreater(version_code, 20)
        self.assertEqual(version_name, APP_VERSION)
        self.assertEqual(version_name, "4.0.0")

        app_el = root.find("application")
        self.assertIsNotNone(app_el)
        assert app_el is not None
        self.assertEqual(app_el.attrib.get(f"{ANDROID_NS}icon"), "@mipmap/ic_launcher")
        self.assertEqual(app_el.attrib.get(f"{ANDROID_NS}roundIcon"), "@mipmap/ic_launcher_round")

    def test_02_adaptive_anydpi_v26_icons_include_monochrome_and_zero_raster_pngs(self) -> None:
        for mipmap_name in ("ic_launcher.xml", "ic_launcher_round.xml"):
            p = RES_DIR / "mipmap-anydpi-v26" / mipmap_name
            self.assertTrue(p.is_file(), f"Missing {p}")
            root = ET.parse(p).getroot()
            self.assertEqual(root.tag, "adaptive-icon")

            bg = root.find("background")
            fg = root.find("foreground")
            mono = root.find("monochrome")
            self.assertIsNotNone(bg)
            self.assertIsNotNone(fg)
            self.assertIsNotNone(mono)
            assert bg is not None and fg is not None and mono is not None

            self.assertEqual(bg.attrib.get(f"{ANDROID_NS}drawable"), "@drawable/ic_launcher_background")
            self.assertEqual(fg.attrib.get(f"{ANDROID_NS}drawable"), "@drawable/ic_launcher_foreground")
            self.assertEqual(mono.attrib.get(f"{ANDROID_NS}drawable"), "@drawable/ic_launcher_monochrome")

        # Verify zero legacy raster PNG/WebP launcher icons shadow the adaptive XML vectors
        raster_overrides = [
            *RES_DIR.glob("mipmap-*/ic_launcher*.png"),
            *RES_DIR.glob("mipmap-*/ic_launcher*.webp"),
        ]
        self.assertEqual(raster_overrides, [], f"Legacy raster mipmaps found: {raster_overrides}")

    def test_03_quantum_mandate_v4_symbol_and_control_subbadge_safe_zone_geometry(self) -> None:
        bg_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_background.xml").getroot()
        fg_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_foreground.xml").getroot()
        mono_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_monochrome.xml").getroot()

        for vec in (bg_root, fg_root, mono_root):
            self.assertEqual(vec.tag, "vector")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}width"), "108dp")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}height"), "108dp")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}viewportWidth"), "108")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}viewportHeight"), "108")

        # Background void color #06080D
        bg_paths = bg_root.findall("path")
        self.assertEqual(len(bg_paths), 1)
        self.assertEqual(bg_paths[0].attrib.get(f"{ANDROID_NS}fillColor"), "#06080D")

        # Foreground Quantum Mandate group transform + Cybernetic Amber #F59E0B CONTROL pill
        fg_group = fg_root.find("group")
        self.assertIsNotNone(fg_group)
        assert fg_group is not None
        scale_x = float(fg_group.attrib[f"{ANDROID_NS}scaleX"])
        scale_y = float(fg_group.attrib[f"{ANDROID_NS}scaleY"])
        tx = float(fg_group.attrib[f"{ANDROID_NS}translateX"])
        ty = float(fg_group.attrib[f"{ANDROID_NS}translateY"])
        self.assertAlmostEqual(scale_x, 0.043)
        self.assertAlmostEqual(scale_y, 0.043)

        # Verify scaled symbol coordinates fit strictly inside Android's 66dp safe zone [18.0, 90.0]
        group_paths = fg_group.findall("path")
        self.assertEqual(len(group_paths), 4)
        group_colors = {p.attrib.get(f"{ANDROID_NS}fillColor") for p in group_paths}
        self.assertEqual(group_colors, {"#F2F7FF", "#FF3B4D"})
        for gp in group_paths:
            nums = _extract_numbers(gp.attrib[f"{ANDROID_NS}pathData"])
            for n in nums:
                # 1024-grid coordinates transformed by 0.043 + translate (tx=31.941 or ty=19.2)
                self.assertGreaterEqual(min(tx + n * scale_x, ty + n * scale_y), 18.0)
                self.assertLessEqual(max(tx + n * scale_x, ty + n * scale_y), 90.0)

        # Verify direct sub-badge pill, slider micro-icon, and CONTROL wordmark stay inside [18.0, 90.0]
        direct_paths = fg_root.findall("path")
        self.assertEqual(len(direct_paths), 4)
        pill_path = direct_paths[0]
        self.assertEqual(pill_path.attrib.get(f"{ANDROID_NS}fillColor"), "#10141C")
        self.assertEqual(pill_path.attrib.get(f"{ANDROID_NS}strokeColor"), "#F59E0B")
        wordmark_path = direct_paths[3]
        self.assertEqual(wordmark_path.attrib.get(f"{ANDROID_NS}fillColor"), "#F2F7FF")
        self.assertEqual(wordmark_path.attrib.get(f"{ANDROID_NS}fillType"), "evenOdd")

        for dp in direct_paths:
            coords = _extract_numbers(dp.attrib[f"{ANDROID_NS}pathData"])
            self.assertTrue(all(18.0 <= c <= 90.0 for c in coords), f"Path escaped 66dp safe zone: {coords}")

        # Monochrome layer uses pure #FFFFFF strokes/fills
        mono_paths = [*mono_root.findall(".//path")]
        self.assertGreaterEqual(len(mono_paths), 4)
        for mp in mono_paths:
            fill = mp.attrib.get(f"{ANDROID_NS}fillColor", "")
            stroke = mp.attrib.get(f"{ANDROID_NS}strokeColor", "")
            self.assertIn(fill, ("#FFFFFF", "#00000000"))
            if stroke:
                self.assertEqual(stroke, "#FFFFFF")


if __name__ == "__main__":
    unittest.main()
