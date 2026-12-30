#!/usr/bin/env python3
"""Verify full Caliber Duo v1.0.0 wide-header lockups, 4/4 WOFF2 + 4/4 TTF masters, and Android res/font (#233)."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import brotli as _brotli  # type: ignore[import-not-found]
except ImportError:
    _brotli = None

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
_FAMILY_RE = re.compile(r"font-family\s*:\s*['\"]?([^'\";]+)['\"]?")
_SRC_URL_RE = re.compile(r"url\(\s*['\"]?\./([^'\")\s]+)['\"]?\s*\)")
_WEIGHT_RE = re.compile(r"font-weight\s*:\s*(\d+)")
_DRIVE_KEY_RE = re.compile(r"(?:drive(?:_?file)?|folder)_?id|gdrive", re.I)
_DRIVE_URL_RE = re.compile(r"drive\.google\.com|1[a-zA-Z0-9_-]{27,}", re.I)


def _extract_hex_colors(text: str) -> set[str]:
    out: set[str] = set()
    for match in _HEX_RE.finditer(text):
        val = match.group(1).upper()
        if len(val) == 3:
            val = "".join(c * 2 for c in val)
        elif len(val) == 8:
            val = val[:6]
        out.add(f"#{val}")
    return out


class CaliberDuoBrandLockupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def _assert_no_drive_ids(self, obj: object) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                self.assertIsNone(_DRIVE_KEY_RE.search(key), f"Raw Drive ID key forbidden: {key}")
                self._assert_no_drive_ids(val)
        elif isinstance(obj, list):
            for item in obj:
                self._assert_no_drive_ids(item)
        elif isinstance(obj, str) and not re.fullmatch(r"[0-9a-f]{64}", obj):
            self.assertIsNone(_DRIVE_URL_RE.search(obj), f"Raw Drive ID/URL forbidden: {obj}")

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
                if elem.text:
                    self.assertIsNone(_EXT_URI_RE.search(elem.text))
                    color_chunks.append(elem.text)
                for k, v in elem.attrib.items():
                    self.assertFalse(k.rsplit("}", 1)[-1].casefold().startswith("on"))
                    self.assertNotIn("javascript:", v.casefold())
                    self.assertIsNone(_EXT_URI_RE.search(v))
                    color_chunks.append(v)

            colors = _extract_hex_colors("\n".join(color_chunks))
            self.assertEqual(colors & FORBIDDEN_HEXES, set(), f"Forbidden hex in {fname}: {colors & FORBIDDEN_HEXES}")
            self.assertIn(stroke_hex, colors)
            self.assertIn(wordmark_hex, colors)

    def test_02_manifest_contract_and_full_verified_font_suite(self) -> None:
        self.assertEqual(self.manifest["schema"], "caliber-font-manifest/v1")
        self.assertEqual(self.manifest["geometry"], "caliber-v1")
        self.assertEqual(self.manifest["fontSuiteId"], "caliber-duo-v1")
        self.assertEqual(self.manifest["license"], "MIT OR OFL-1.1")
        self.assertEqual(self.manifest["namingAndCasingRule"]["canonicalNames"]["chaos-control"], "Chaos Control")
        self.assertNotIn("pendingUpstream", self.manifest)
        self.assertNotIn("3503", MANIFEST_PATH.read_text(encoding="utf-8"))
        self._assert_no_drive_ids(self.manifest)

        expected_woff2 = [
            "CaliberDisplay-Bold.woff2",
            "CaliberDisplay-SemiBold.woff2",
            "CaliberText-Medium.woff2",
            "CaliberText-Regular.woff2",
        ]
        expected_ttf = [
            "CaliberDisplay-Bold.ttf",
            "CaliberDisplay-SemiBold.ttf",
            "CaliberText-Medium.ttf",
            "CaliberText-Regular.ttf",
        ]
        self.assertEqual(sorted(p.name for p in ASSETS_FONT_DIR.glob("*.woff2")), expected_woff2)
        self.assertEqual(sorted(p.name for p in ASSETS_FONT_DIR.glob("*.ttf")), expected_ttf)

        woff2_by_file = {f["woff2"]["file"]: f["woff2"] for f in self.manifest["fonts"]}
        ttf_by_file = {f["ttf"]["file"]: f["ttf"] for f in self.manifest["fonts"]}
        self.assertEqual(sorted(woff2_by_file), expected_woff2)
        self.assertEqual(sorted(ttf_by_file), expected_ttf)

        for fname in expected_woff2:
            raw = (ASSETS_FONT_DIR / fname).read_bytes()
            self.assertGreaterEqual(len(raw), 48, f"{fname} shorter than WOFF2 header")
            (
                sig,
                _flavor,
                declared_len,
                _num_tables,
                _reserved,
                total_sfnt,
                total_comp,
                _maj,
                _min,
                meta_off,
                meta_len,
                _meta_orig,
                priv_off,
                priv_len,
            ) = struct.unpack(">4sIIHHIIHHIIIII", raw[:48])
            self.assertEqual(sig, b"wOF2", f"{fname} missing wOF2 signature")
            self.assertEqual(declared_len, len(raw), f"{fname} length mismatch vs WOFF2 header")
            self.assertGreater(total_sfnt, 0)
            self.assertGreater(total_comp, 0)
            self.assertGreaterEqual(len(raw), 48 + total_comp, f"{fname} truncated compressed stream")
            self.assertEqual(len(raw), woff2_by_file[fname]["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), woff2_by_file[fname]["sha256"])
            self.assertEqual((meta_off, meta_len, priv_off, priv_len), (0, 0, 0, 0))
            pos = 48
            for _ in range(_num_tables):
                self.assertLess(pos, declared_len, f"{fname} truncated table directory")
                flags = raw[pos]
                pos += 1
                tag_idx = flags & 0x3F
                if tag_idx == 0x3F:
                    pos += 4
                    self.assertLessEqual(pos, declared_len, f"{fname} truncated custom table tag")
                tv = (flags >> 6) & 0x03
                has_xform_len = (tag_idx in (10, 11) and tv == 0) or (tag_idx not in (10, 11) and tv != 0)
                for _need in range(1 + int(has_xform_len)):
                    val = 0
                    terminated = False
                    for step in range(5):
                        self.assertLess(pos, declared_len, f"{fname} truncated UIntBase128")
                        b = raw[pos]
                        pos += 1
                        if step == 0:
                            self.assertNotEqual(b, 0x80, f"{fname} leading zero in UIntBase128")
                        self.assertFalse(step == 4 and (val & 0xFE000000), f"{fname} UIntBase128 overflow")
                        val = (val << 7) | (b & 0x7F)
                        if not (b & 0x80):
                            terminated = True
                            break
                    self.assertTrue(terminated, f"{fname} unterminated UIntBase128")
            pad = declared_len - (pos + total_comp)
            self.assertIn(pad, (0, 1, 2, 3), f"{fname} invalid WOFF2 padding {pad}")
            self.assertEqual(raw[pos + total_comp : declared_len], b"\x00" * pad, f"{fname} non-zero WOFF2 pad")
            if _brotli is not None:
                decomp = _brotli.decompress(raw[pos : pos + total_comp])
                self.assertGreater(len(decomp), 0, f"{fname} empty brotli payload")

        expected_android_fonts = {
            "caliber_display_bold.ttf": "CaliberDisplay-Bold.ttf",
            "caliber_display_semibold.ttf": "CaliberDisplay-SemiBold.ttf",
            "caliber_text_medium.ttf": "CaliberText-Medium.ttf",
            "caliber_text_regular.ttf": "CaliberText-Regular.ttf",
        }
        self.assertEqual(set(self.manifest["androidResFonts"]), set(expected_android_fonts))
        self.assertEqual(sorted(p.name for p in ANDROID_FONT_DIR.iterdir()), sorted(expected_android_fonts))
        for res_name, src_ttf in expected_android_fonts.items():
            src_raw = (ASSETS_FONT_DIR / src_ttf).read_bytes()
            res_raw = (ANDROID_FONT_DIR / res_name).read_bytes()
            self.assertEqual(len(src_raw), ttf_by_file[src_ttf]["bytes"])
            self.assertEqual(hashlib.sha256(src_raw).hexdigest(), ttf_by_file[src_ttf]["sha256"])
            self.assertEqual(res_raw, src_raw, f"Android font mismatch: {res_name} != {src_ttf}")
            self.assertIn(res_raw[:4], (b"\x00\x01\x00\x00", b"true", b"OTTO"), f"{res_name} bad SFNT header")
            entry = self.manifest["androidResFonts"][res_name]
            self.assertEqual(entry["path"], f"android-app/src/main/res/font/{res_name}")
            self.assertEqual(entry["bytes"], len(res_raw))
            self.assertEqual(entry["sha256"], hashlib.sha256(res_raw).hexdigest())

    def test_03_css_declares_all_four_weights_without_external_urls(self) -> None:
        css = CSS_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT OR OFL-1.1", css)
        self.assertIsNone(_EXT_URI_RE.search(css))
        self.assertNotIn("IBM Plex Sans", css)
        self.assertNotIn("3503", css)

        blocks = _FONT_FACE_RE.findall(css)
        self.assertEqual(len(blocks), 4)
        triples: set[tuple[str, int, str]] = set()
        for block in blocks:
            families = [f.strip() for f in _FAMILY_RE.findall(block)]
            urls = _SRC_URL_RE.findall(block)
            weights = [int(w) for w in _WEIGHT_RE.findall(block)]
            self.assertEqual(len(families), 1)
            self.assertEqual(len(urls), 1)
            self.assertEqual(len(weights), 1)
            self.assertTrue((ASSETS_FONT_DIR / urls[0]).is_file(), f"Missing CSS font target: {urls[0]}")
            triples.add((families[0], weights[0], urls[0]))

        self.assertEqual(
            triples,
            {
                ("Caliber Display", 700, "CaliberDisplay-Bold.woff2"),
                ("Caliber Display", 600, "CaliberDisplay-SemiBold.woff2"),
                ("Caliber Text", 500, "CaliberText-Medium.woff2"),
                ("Caliber Text", 400, "CaliberText-Regular.woff2"),
            },
        )

    def test_04_readme_hero_picture_and_title_case_header(self) -> None:
        # assert-justified: exact Caliber Design System v2.1 README anchor and submark contract
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertNotIn("<picture", readme)
        self.assertNotIn("<source", readme)
        self.assertIn('src="assets/brand/chaos-control-lockup-light.svg#gh-light-mode-only"', readme)
        self.assertIn('src="assets/brand/chaos-control-lockup-dark.svg#gh-dark-mode-only"', readme)
        self.assertIn('#gh-light-mode-only"><img src="assets/brand/chaos-control-lockup-light.svg#gh-light-mode-only"', readme)
        self.assertIn('#gh-dark-mode-only"><img src="assets/brand/chaos-control-lockup-dark.svg#gh-dark-mode-only"', readme)
        self.assertIn('width="323" height="72"', readme)
        self.assertIn('</a><a href="https://github.com/AutomatestHQ/chaos-control#gh-dark-mode-only">', readme)
        self.assertIn('<sub>by <a href="https://www.automatest.org/"><strong>Automatest</strong></a></sub>', readme)
        self.assertNotIn("# ChaosControl ", readme)


if __name__ == "__main__":
    unittest.main()
