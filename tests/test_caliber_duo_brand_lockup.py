#!/usr/bin/env python3
"""Verify Caliber Duo v1.0.0 wide-header lockups, verified font subset, and pendingUpstream guard (#233)."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSETS_BRAND_DIR = REPO_ROOT / "assets" / "brand"
ASSETS_FONT_DIR = REPO_ROOT / "assets" / "fonts" / "caliber-duo"
ANDROID_FONT_DIR = REPO_ROOT / "android-app" / "src" / "main" / "res" / "font"
MANIFEST_PATH = ASSETS_FONT_DIR / "caliber-duo-font-manifest.json"
CSS_PATH = ASSETS_FONT_DIR / "caliber-duo.css"
README_PATH = REPO_ROOT / "README.md"

FORBIDDEN_HEXES = frozenset({"#005596", "#06080D", "#10141C", "#FF3B4D"})
_FORBIDDEN_SVG_TAGS = frozenset({"script", "foreignobject", "image", "iframe"})
_PATH_CMD_RE = re.compile(r"[A-Za-z]")
_HEX_RE = re.compile(r"(?<![0-9A-Za-z])#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{3})(?![0-9A-Fa-f])")
_EXT_URI_RE = re.compile(r"https?://", re.I)
_FONT_FACE_RE = re.compile(r"@font-face\s*\{([^}]*)\}", re.S)
_SRC_URL_RE = re.compile(r"url\(\s*['\"]?\./([^'\")\s]+)['\"]?\s*\)")
_WEIGHT_RE = re.compile(r"font-weight\s*:\s*(\d+)")
_DRIVE_KEY_RE = re.compile(r"(?:drive|folder)id", re.I)


def _extract_hex_colors(text: str) -> set[str]:
    out: set[str] = set()
    for match in _HEX_RE.finditer(text):
        val = match.group(1).upper()
        if len(val) == 3:
            val = "".join(c * 2 for c in val)
        elif len(val) == 8:
            val = val[-6:]
        out.add(f"#{val}")
    return out


class CaliberDuoBrandLockupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def _assert_no_drive_id_keys(self, obj: object) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                self.assertIsNone(_DRIVE_KEY_RE.search(key), f"Raw Drive ID key forbidden: {key}")
                self._assert_no_drive_id_keys(val)
        elif isinstance(obj, list):
            for item in obj:
                self._assert_no_drive_id_keys(item)

    def test_01_lockup_svgs_geometry_security_sha256_and_color_partition(self) -> None:
        expected = {
            "chaos-control-lockup-light.svg": ("#CBD5E1", "#181D27"),
            "chaos-control-lockup-dark.svg": ("#334155", "#F8FAFC"),
        }
        self.assertEqual(set(self.manifest["lockups"]), set(expected))
        for fname, (stroke_hex, wordmark_hex) in expected.items():
            entry = self.manifest["lockups"][fname]
            svg_path = REPO_ROOT / entry["path"]
            self.assertEqual(svg_path, ASSETS_BRAND_DIR / fname)
            self.assertTrue(svg_path.is_file(), f"Missing {svg_path}")
            raw = svg_path.read_bytes()
            self.assertEqual(len(raw), entry["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"])

            root = ET.fromstring(raw.decode("utf-8"))
            self.assertEqual(root.tag.rsplit("}", 1)[-1], "svg")
            self.assertEqual(root.attrib.get("width"), "1077.8")
            self.assertEqual(root.attrib.get("height"), "240")
            self.assertEqual(root.attrib.get("viewBox"), "0 0 1077.8 240")
            self.assertEqual(root.attrib.get("data-geometry"), "caliber-v1")
            self.assertEqual(root.attrib.get("role"), "img")
            self.assertEqual(root.attrib.get("aria-label"), "Chaos Control")

            color_chunks: list[str] = []
            for elem in root.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                self.assertNotIn(tag.casefold(), _FORBIDDEN_SVG_TAGS)
                if tag == "path":
                    cmds = set(_PATH_CMD_RE.findall(elem.attrib.get("d", "")))
                    self.assertTrue(cmds.issubset(set("MLHVZ")), f"Non-MLHVZ path cmds in {fname}: {cmds}")
                for k, v in elem.attrib.items():
                    self.assertFalse(k.rsplit("}", 1)[-1].casefold().startswith("on"))
                    self.assertNotIn("javascript:", v.casefold())
                    self.assertIsNone(_EXT_URI_RE.search(v))
                    color_chunks.append(v)

            colors = _extract_hex_colors("\n".join(color_chunks))
            self.assertEqual(colors & FORBIDDEN_HEXES, set(), f"Forbidden hex in {fname}: {colors & FORBIDDEN_HEXES}")
            self.assertIn(stroke_hex, colors)
            self.assertIn(wordmark_hex, colors)

    def test_02_manifest_contract_and_verified_woff2_subset(self) -> None:
        self.assertEqual(self.manifest["schema"], "caliber-font-manifest/v1")
        self.assertEqual(self.manifest["geometry"], "caliber-v1")
        self.assertEqual(self.manifest["fontSuiteId"], "caliber-duo-v1")
        self.assertEqual(self.manifest["license"], "MIT OR OFL-1.1")
        self.assertEqual(self.manifest["namingAndCasingRule"]["canonicalNames"]["chaos-control"], "Chaos Control")
        self._assert_no_drive_id_keys(self.manifest)

        pending = self.manifest["pendingUpstream"]
        corrupt_files = {item["file"] for item in pending["corruptWoff2"]}
        self.assertEqual(corrupt_files, {"CaliberDisplay-Bold.woff2"})
        bold_entry = pending["corruptWoff2"][0]
        self.assertEqual(bold_entry["observedBytes"], 3503)
        self.assertEqual(bold_entry["expectedBytes"], 3504)

        committed = sorted(p.name for p in ASSETS_FONT_DIR.glob("*.woff2"))
        expected_committed = [
            "CaliberDisplay-SemiBold.woff2",
            "CaliberText-Medium.woff2",
            "CaliberText-Regular.woff2",
        ]
        self.assertEqual(committed, expected_committed)
        self.assertFalse((ASSETS_FONT_DIR / "CaliberDisplay-Bold.woff2").exists())

        by_file = {f["woff2"]["file"]: f["woff2"] for f in self.manifest["fonts"]}
        for fname in expected_committed:
            raw = (ASSETS_FONT_DIR / fname).read_bytes()
            sig, _flavor, declared_len = struct.unpack(">4sII", raw[:12])
            self.assertEqual(sig, b"wOF2", f"{fname} missing wOF2 signature")
            self.assertEqual(declared_len, len(raw), f"{fname} length mismatch vs WOFF2 header")
            self.assertEqual(len(raw), by_file[fname]["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), by_file[fname]["sha256"])

        missing_ttfs = set(pending["missingTtfMasters"])
        self.assertEqual(
            missing_ttfs,
            {"CaliberDisplay-Bold.ttf", "CaliberDisplay-SemiBold.ttf", "CaliberText-Regular.ttf"},
        )
        self.assertEqual(pending["androidResFontStatus"], "omitted-pending-ttf-masters")
        if ANDROID_FONT_DIR.exists():
            self.assertEqual(list(ANDROID_FONT_DIR.iterdir()), [])

    def test_03_css_omits_corrupt_bold_and_external_urls(self) -> None:
        css = CSS_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT OR OFL-1.1", css)
        self.assertIsNone(_EXT_URI_RE.search(css))
        self.assertNotIn("IBM Plex Sans", css)

        blocks = _FONT_FACE_RE.findall(css)
        self.assertEqual(len(blocks), 3)
        seen_urls: list[str] = []
        seen_weights: set[int] = set()
        for block in blocks:
            urls = _SRC_URL_RE.findall(block)
            weights = [int(w) for w in _WEIGHT_RE.findall(block)]
            self.assertEqual(len(urls), 1)
            self.assertEqual(len(weights), 1)
            self.assertNotEqual(weights[0], 700, "Corrupt Bold 700 @font-face must stay omitted")
            self.assertTrue((ASSETS_FONT_DIR / urls[0]).is_file(), f"Missing CSS font target: {urls[0]}")
            seen_urls.append(urls[0])
            seen_weights.add(weights[0])

        self.assertEqual(
            sorted(seen_urls),
            ["CaliberDisplay-SemiBold.woff2", "CaliberText-Medium.woff2", "CaliberText-Regular.woff2"],
        )
        self.assertEqual(seen_weights, {400, 500, 600})

    def test_04_readme_hero_picture_and_title_case_header(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn('srcset="assets/brand/chaos-control-lockup-dark.svg"', readme)
        self.assertIn('srcset="assets/brand/chaos-control-lockup-light.svg"', readme)
        self.assertIn('src="assets/brand/chaos-control-lockup-light.svg"', readme)
        self.assertIn("# Chaos Control v4.0.2 (by Automatest)", readme)
        self.assertNotIn("# ChaosControl ", readme)


if __name__ == "__main__":
    unittest.main()
