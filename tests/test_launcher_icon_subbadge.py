#!/usr/bin/env python3
"""
test_launcher_icon_subbadge.py - ChaosControl Caliber Design System v2.0 (caliber-v1)
Android Adaptive/Monochrome/Status Icon, Brand Registry & Manifest Versioning Suite (#199).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import sys
import unittest
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402

ANDROID_MAIN = REPO_ROOT / "android-app" / "src" / "main"
RES_DIR = ANDROID_MAIN / "res"
BRAND_DIR = REPO_ROOT / "docs" / "brand"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

CANONICAL_PATHS: tuple[str, ...] = (
    "M 212 354 V 282 L 276 218 H 682 L 852 388 L 742 498 L 644 400 V 354 Z",
    "M 812 670 V 742 L 748 806 H 342 L 172 636 L 282 526 L 380 624 V 670 Z",
    "M 512 426 L 598 512 L 512 598 L 426 512 Z",
)

CANONICAL_SHA256: dict[str, str] = {
    "symbol-primary.svg": "a4e5d4d9bb3ae6dab85d7e1328dde8268985b69137d908f22e075d08329a02b8",
    "lockup-light.svg": "07db6420ddbf197cb8aba00530e3bd28d1848293798891515e10d5cc7380b3c2",
    "lockup-dark.svg": "4b3fced35c0e5c9f6edafcf594f23a4f4ab0307b8c5e8138afd53c4c783627d9",
}

FORBIDDEN_HEXES = frozenset({"#005596", "#06080D", "#10141C", "#FF3B4D"})
_PATH_CMD_RE = re.compile(r"[A-Za-z]")
_TOKEN_RE = re.compile(r"[A-Za-z]|[-+]?\d*\.?\d+")
_HEX_RE = re.compile(r"(?<![0-9A-Za-z])#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{3})(?![0-9A-Za-z])")
_FORBIDDEN_SVG_TAGS = frozenset({"script", "foreignobject", "image", "iframe"})
_EXT_URI_RE = re.compile(r"https?://", re.I)


def _path_vertices(path_data: str) -> list[tuple[float, float]]:
    """Extract (x, y) vertices from an absolute M/L/H/V/Z path."""
    tokens = _TOKEN_RE.findall(path_data)
    pts: list[tuple[float, float]] = []
    idx = 0
    cmd = ""
    cx = cy = 0.0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.isalpha():
            cmd = tok
            idx += 1
            if cmd == "Z":
                continue
        if cmd in ("M", "L"):
            cx, cy = float(tokens[idx]), float(tokens[idx + 1])
            pts.append((cx, cy))
            idx += 2
        elif cmd == "H":
            cx = float(tokens[idx])
            pts.append((cx, cy))
            idx += 1
        elif cmd == "V":
            cy = float(tokens[idx])
            pts.append((cx, cy))
            idx += 1
        else:
            raise AssertionError(f"Unsupported SVG path command: {cmd!r}")
    return pts


def _extract_hex_colors(text: str) -> set[str]:
    out: set[str] = set()
    for m in _HEX_RE.finditer(text):
        h = m.group(1).upper()
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        elif len(h) == 8:
            h = h[-6:]
        out.add(f"#{h}")
    return out


def _read_rgb_png_pixels(path: Path) -> tuple[int, int, int, bytes]:
    """Pure-stdlib PNG reader returning (width, height, color_type, raw_rgb_bytes)."""
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError(f"Invalid PNG signature: {path}")
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", chunk[:10])
        elif ctype == b"IDAT":
            idat_chunks.append(chunk)
        elif ctype == b"IEND":
            break
    if bit_depth != 8 or color_type != 2:
        return width, height, color_type, b""
    raw = zlib.decompress(b"".join(idat_chunks))
    bpp = 3
    stride = width * bpp
    out = bytearray(height * stride)
    prev = bytearray(stride)
    in_pos = 0
    for row in range(height):
        ftype = raw[in_pos]
        in_pos += 1
        line = bytearray(raw[in_pos : in_pos + stride])
        in_pos += stride
        if ftype == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 0xFF
        elif ftype != 0:
            raise AssertionError(f"Unsupported PNG filter type: {ftype}")
        out[row * stride : (row + 1) * stride] = line
        prev = line
    return width, height, color_type, bytes(out)


class LauncherIconSubBadgeTests(unittest.TestCase):
    def test_01_manifest_version_and_adaptive_launcher_wiring(self) -> None:
        manifest_path = ANDROID_MAIN / "AndroidManifest.xml"
        self.assertTrue(manifest_path.is_file())
        root = ET.parse(manifest_path).getroot()

        self.assertEqual(root.attrib.get("package"), "org.automatest.chaoscontrol")
        version_code = int(root.attrib.get(f"{ANDROID_NS}versionCode", "0"))
        version_name = root.attrib.get(f"{ANDROID_NS}versionName", "")
        self.assertEqual(version_code, APP_VERSION_CODE)
        self.assertGreaterEqual(version_code, 37)
        self.assertEqual(version_name, APP_VERSION)
        self.assertGreaterEqual(tuple(int(x) for x in version_name.split(".")), (4, 0, 2))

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

        raster_overrides = [
            *RES_DIR.glob("mipmap-*/ic_launcher*.png"),
            *RES_DIR.glob("mipmap-*/ic_launcher*.webp"),
        ]
        self.assertEqual(raster_overrides, [], f"Legacy raster mipmaps found: {raster_overrides}")

    def test_03_caliber_v1_adaptive_monochrome_and_status_icons(self) -> None:
        bg_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_background.xml").getroot()
        fg_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_foreground.xml").getroot()
        mono_root = ET.parse(RES_DIR / "drawable" / "ic_launcher_monochrome.xml").getroot()
        stat_root = ET.parse(RES_DIR / "drawable" / "ic_stat_chaoscontrol.xml").getroot()

        for vec in (bg_root, fg_root, mono_root):
            self.assertEqual(vec.tag, "vector")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}width"), "108dp")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}height"), "108dp")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}viewportWidth"), "108")
            self.assertEqual(vec.attrib.get(f"{ANDROID_NS}viewportHeight"), "108")

        # Pure #FFFFFF Calm Canvas background (0% legacy #06080D)
        bg_paths = bg_root.findall("path")
        self.assertEqual(len(bg_paths), 1)
        self.assertEqual(bg_paths[0].attrib.get(f"{ANDROID_NS}fillColor"), "#FFFFFF")

        # Foreground: exact 0.0703125 (72/1024) scale at (18, 18), 0 direct micro-text/pill paths
        self.assertEqual(fg_root.findall("path"), [])
        fg_group = fg_root.find("group")
        self.assertIsNotNone(fg_group)
        assert fg_group is not None
        scale_x = float(fg_group.attrib[f"{ANDROID_NS}scaleX"])
        scale_y = float(fg_group.attrib[f"{ANDROID_NS}scaleY"])
        tx = float(fg_group.attrib[f"{ANDROID_NS}translateX"])
        ty = float(fg_group.attrib[f"{ANDROID_NS}translateY"])
        self.assertEqual(scale_x, 0.0703125)
        self.assertEqual(scale_y, 0.0703125)
        self.assertEqual(tx, 18.0)
        self.assertEqual(ty, 18.0)

        fg_paths = fg_group.findall("path")
        self.assertEqual(len(fg_paths), 3)
        self.assertEqual(
            [p.attrib.get(f"{ANDROID_NS}fillColor") for p in fg_paths],
            ["#526378", "#00335C", "#C4162A"],
        )
        self.assertEqual(
            tuple(p.attrib.get(f"{ANDROID_NS}pathData") for p in fg_paths),
            CANONICAL_PATHS,
        )
        for gp in fg_paths:
            for x, y in _path_vertices(gp.attrib[f"{ANDROID_NS}pathData"]):
                px, py = tx + x * scale_x, ty + y * scale_y
                radius = math.hypot(px - 54.0, py - 54.0)
                self.assertLess(radius, 33.0, f"Vertex ({px:.2f}, {py:.2f}) escaped 66dp safe circle (r={radius:.2f})")

        # Monochrome layer: #000000 single-color Material You silhouette
        self.assertEqual(mono_root.findall("path"), [])
        mono_group = mono_root.find("group")
        self.assertIsNotNone(mono_group)
        assert mono_group is not None
        self.assertEqual(float(mono_group.attrib[f"{ANDROID_NS}scaleX"]), 0.0703125)
        self.assertEqual(float(mono_group.attrib[f"{ANDROID_NS}scaleY"]), 0.0703125)
        self.assertEqual(float(mono_group.attrib[f"{ANDROID_NS}translateX"]), 18.0)
        self.assertEqual(float(mono_group.attrib[f"{ANDROID_NS}translateY"]), 18.0)
        mono_paths = mono_group.findall("path")
        self.assertEqual(len(mono_paths), 3)
        self.assertEqual({p.attrib.get(f"{ANDROID_NS}fillColor") for p in mono_paths}, {"#000000"})
        self.assertEqual(tuple(p.attrib.get(f"{ANDROID_NS}pathData") for p in mono_paths), CANONICAL_PATHS)

        # Status-bar & Quick Settings 24dp glyph: transparent bg, #FFFFFF single-color
        self.assertEqual(stat_root.tag, "vector")
        self.assertEqual(stat_root.attrib.get(f"{ANDROID_NS}width"), "24dp")
        self.assertEqual(stat_root.attrib.get(f"{ANDROID_NS}height"), "24dp")
        self.assertEqual(stat_root.attrib.get(f"{ANDROID_NS}viewportWidth"), "24")
        self.assertEqual(stat_root.attrib.get(f"{ANDROID_NS}viewportHeight"), "24")
        self.assertEqual(stat_root.findall("path"), [])
        stat_group = stat_root.find("group")
        self.assertIsNotNone(stat_group)
        assert stat_group is not None
        s_sx = float(stat_group.attrib[f"{ANDROID_NS}scaleX"])
        s_sy = float(stat_group.attrib[f"{ANDROID_NS}scaleY"])
        s_tx = float(stat_group.attrib[f"{ANDROID_NS}translateX"])
        s_ty = float(stat_group.attrib[f"{ANDROID_NS}translateY"])
        stat_paths = stat_group.findall("path")
        self.assertEqual(len(stat_paths), 3)
        self.assertEqual({p.attrib.get(f"{ANDROID_NS}fillColor") for p in stat_paths}, {"#FFFFFF"})
        self.assertEqual(tuple(p.attrib.get(f"{ANDROID_NS}pathData") for p in stat_paths), CANONICAL_PATHS)
        for sp in stat_paths:
            for x, y in _path_vertices(sp.attrib[f"{ANDROID_NS}pathData"]):
                px, py = s_tx + x * s_sx, s_ty + y * s_sy
                self.assertGreaterEqual(px, 2.0)
                self.assertLessEqual(px, 22.0)
                self.assertGreaterEqual(py, 2.0)
                self.assertLessEqual(py, 22.0)

        # Zero forbidden Sapphire or legacy hexes in any Android icon XML
        for xml_path in (
            RES_DIR / "drawable" / "ic_launcher_background.xml",
            RES_DIR / "drawable" / "ic_launcher_foreground.xml",
            RES_DIR / "drawable" / "ic_launcher_monochrome.xml",
            RES_DIR / "drawable" / "ic_stat_chaoscontrol.xml",
        ):
            colors = _extract_hex_colors(xml_path.read_text(encoding="utf-8"))
            self.assertEqual(colors & FORBIDDEN_HEXES, set(), f"Forbidden hex in {xml_path}: {colors & FORBIDDEN_HEXES}")

    def test_04_docs_brand_caliber_v1_registry_parity_and_play_store_png(self) -> None:
        self.assertTrue((BRAND_DIR / "BRAND.md").is_file())
        manifest_path = BRAND_DIR / "brand-manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("geometry"), "caliber-v1")
        self.assertEqual(manifest.get("paletteVersion"), 4)

        cc = manifest["first_party"]["chaoscontrol"]
        assets = cc["assets"]

        # Exact byte-identical canonical SHA-256 parity with AutomatestHQ/chaos-engine#1270
        for fname, expected_sha in CANONICAL_SHA256.items():
            fpath = BRAND_DIR / fname
            self.assertTrue(fpath.is_file(), f"Missing canonical brand SVG: {fname}")
            actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"SHA-256 drift vs chaos-engine canonical: {fname}")

        # Bidirectional manifest coverage, SHA-256, viewBox, geometry, security & color-partition law
        manifest_svgs: set[str] = set()
        for key, entry in assets.items():
            rel = entry["path"]
            manifest_svgs.add(rel)
            svg_path = BRAND_DIR / rel
            self.assertTrue(svg_path.is_file(), f"Manifest asset missing: {rel}")
            raw = svg_path.read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"], f"SHA mismatch for {key}")
            text = raw.decode("utf-8")
            tree = ET.fromstring(text)
            self.assertEqual(tree.tag.rsplit("}", 1)[-1], "svg")
            self.assertEqual(tree.attrib.get("data-geometry"), "caliber-v1")
            self.assertEqual(tree.attrib.get("data-product"), "chaos-control")
            self.assertEqual(tree.attrib.get("viewBox"), entry["viewBox"])

            color_chunks: list[str] = []
            for elem in tree.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                self.assertNotIn(tag.casefold(), _FORBIDDEN_SVG_TAGS, f"Forbidden <{tag}> in {rel}")
                if tag == "path":
                    cmds = set(_PATH_CMD_RE.findall(elem.attrib.get("d", "")))
                    self.assertTrue(cmds.issubset(set("MLHVZ")), f"Non-MLHVZ path cmds in {rel}: {cmds}")
                for k, v in elem.attrib.items():
                    lk = k.rsplit("}", 1)[-1].casefold()
                    self.assertFalse(lk.startswith("on"), f"Event handler {lk} in {rel}")
                    self.assertNotIn("javascript:", v.casefold())
                    self.assertIsNone(_EXT_URI_RE.search(v), f"External URI in {rel}: {v}")
                    color_chunks.append(v)
                for chunk in (elem.text, elem.tail):
                    if chunk:
                        self.assertNotIn("javascript:", chunk.casefold())
                        self.assertIsNone(_EXT_URI_RE.search(chunk), f"External URI in {rel} text")
                        color_chunks.append(chunk)

            colors = _extract_hex_colors("\n".join(color_chunks))
            self.assertEqual(colors & FORBIDDEN_HEXES, set(), f"Forbidden hex in {rel}: {colors & FORBIDDEN_HEXES}")

        disk_svgs = {p.relative_to(BRAND_DIR).as_posix() for p in BRAND_DIR.rglob("*.svg")}
        self.assertEqual(disk_svgs, manifest_svgs, "Unlisted or missing SVGs vs brand-manifest.json")

        # Animated bridge diagram must guard animations with prefers-reduced-motion
        bridge_txt = (BRAND_DIR / "bridge-architecture.svg").read_text(encoding="utf-8")
        self.assertIn("@media (prefers-reduced-motion: no-preference)", bridge_txt)

        # Android icon manifest SHA-256 parity
        for icon_name, entry in cc["android_icons"].items():
            icon_path = REPO_ROOT / entry["path"]
            self.assertTrue(icon_path.is_file(), f"Missing android icon {icon_name}")
            self.assertEqual(hashlib.sha256(icon_path.read_bytes()).hexdigest(), entry["sha256"])

        # Play Store 512x512 opaque #FFFFFF RGB PNG (zero alpha / zero pre-baked rounded corners)
        ps_entry = cc["raster_assets"]["play_store_512"]
        ps_path = BRAND_DIR / ps_entry["path"]
        self.assertTrue(ps_path.is_file())
        self.assertEqual(hashlib.sha256(ps_path.read_bytes()).hexdigest(), ps_entry["sha256"])
        w, h, color_type, rgb = _read_rgb_png_pixels(ps_path)
        self.assertEqual((w, h, color_type), (512, 512, 2))

        def _px(x: int, y: int) -> tuple[int, int, int]:
            off = (y * w + x) * 3
            return (rgb[off], rgb[off + 1], rgb[off + 2])

        for corner in ((0, 0), (511, 0), (0, 511), (511, 511)):
            self.assertEqual(_px(*corner), (255, 255, 255), f"Corner {corner} is not opaque #FFFFFF")
        self.assertEqual(_px(256, 256), (196, 22, 42), "Center diamond is not #C4162A Cyber Garnet")


if __name__ == "__main__":
    unittest.main()
