# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Chaos Control custom artwork upload guard."""

from __future__ import annotations

import base64
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest import mock

from core import meshic_artwork_upload_guard as guard


def _png_header(w: int, h: int, *, bit_depth: int = 8, color_type: int = 6) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


def _webp_vp8x(w: int, h: int, *, flags: bytes = b"\x00\x00\x00\x00") -> bytes:
    w_bytes = (w - 1).to_bytes(3, "little")
    h_bytes = (h - 1).to_bytes(3, "little")
    return b"RIFF" + struct.pack("<I", 22) + b"WEBP" + b"VP8X" + struct.pack("<I", 10) + flags + w_bytes + h_bytes


class TestMeshicArtworkUploadGuard(unittest.TestCase):
    def test_valid_svg_allowed(self) -> None:
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512"><path d="M0,0h8v8z"/></svg>'
        v = guard.validate_svg_upload(svg)
        self.assertTrue(v.allowed)
        self.assertEqual((v.width, v.height), (512, 512))

    def test_valid_svg_with_xml_decl_viewbox_and_local_style(self) -> None:
        svg = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="-4 -4 64 32">'
            b'<style>.a{fill:#00E5FF;}</style>'
            b'<path id="p" class="a" d="M0,0h8v8z"/>'
            b'<use href="#p" fill="url(#p)"/>'
            b'</svg>'
        )
        v = guard.validate_svg_upload(svg)
        self.assertTrue(v.allowed)
        self.assertEqual((v.width, v.height), (64, 32))

    def test_xxe_doctype_entity_pi_cdata_and_custom_entity_blocked(self) -> None:
        cases = [
            b'<!DOCTYPE svg [<!ENTITY x "boom">]><svg/>',
            b'<!ENTITY x "boom"><svg/>',
            b'<!ELEMENT svg EMPTY><svg/>',
            b'<!ATTLIST svg id ID #IMPLIED><svg/>',
            b'<?xml-stylesheet type="text/xsl" href="evil.xsl"?><svg/>',
            b'<?xml version="1.0" encoding="UTF-16"?><svg/>',
            b'<svg><![CDATA[<script>1</script>]]></svg>',
            b'<svg><text>&lol;</text></svg>',
            b'<!-- <!DOCTYPE svg> --><svg/>',
            b'<svg>\x00</svg>',
            b'\xff\xfe<\x00s\x00v\x00g\x00/\x00>\x00',
            b'<svg><text>&#0;</text></svg>',
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(guard.validate_svg_upload(payload).allowed)

    def test_script_foreign_object_namespaced_and_smil_blocked(self) -> None:
        cases = [
            b'<svg><script>alert(1)</script></svg>',
            b'<svg><svg:script>alert(1)</svg:script></svg>',
            b'<svg><foreignObject/></svg>',
            b'<svg><x:foreignObject/></svg>',
            b'<svg><iframe src="#x"/></svg>',
            b'<svg><set attributeName="href" to="#x"/></svg>',
            b'<svg><set attributeName="onload" to="alert(1)"/></svg>',
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(guard.validate_svg_upload(payload).allowed)

    def test_event_handler_and_ssrf_and_css_blocked(self) -> None:
        cases = [
            b'<svg onload="evil()"/>',
            b'<svg/onload=evil()/>',
            b'<svg><image href="http://169.254.169.254/"/></svg>',
            b'<svg><image xlink:href="file:///etc/passwd"/></svg>',
            b'<svg><image href="data:image/svg+xml;base64,PHN2Zz4="/></svg>',
            b'<svg><image href="&#104;ttp://169.254.169.254/"/></svg>',
            b'<svg><image href="//169.254.169.254/x"/></svg>',
            b'<svg><style>@import "https://evil.example/a.css";</style></svg>',
            b'<svg><style>/* unclosed</style></svg>',
            b'<svg><path style="fill:\\75\\72\\6c(https://evil.example/x)"/></svg>',
            b'<svg><path fill="url(https://evil.example/x)"/></svg>',
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(guard.validate_svg_upload(payload).allowed)

    def test_svg_valid_and_bomb_data_uri(self) -> None:
        ok_b64 = base64.b64encode(_png_header(16, 16))
        bomb_b64 = base64.b64encode(_png_header(5000, 5000))
        self.assertTrue(
            guard.validate_svg_upload(
                b'<svg width="64" height="64"><image href="data:image/png;base64,' + ok_b64 + b'"/></svg>'
            ).allowed
        )
        v_bomb = guard.validate_svg_upload(
            b'<svg width="64" height="64"><image href="data:image/png;base64,' + bomb_b64 + b'"/></svg>'
        )
        self.assertFalse(v_bomb.allowed)
        self.assertEqual(v_bomb.reason, "exceeds_16mp_ceiling")

    def test_svg_over_16mp_and_non_finite_dims_blocked(self) -> None:
        svg = b'<svg width="5000" height="5000"><path d="M0,0"/></svg>'
        v = guard.validate_svg_upload(svg)
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason, "exceeds_16mp_ceiling")
        for bad in (
            b'<svg width="NaN" height="512"/>',
            b'<svg width="inf" height="512"/>',
            b'<svg width="1e400" height="512"/>',
            b'<svg width="-10" height="512"/>',
            b'<svg width="0" height="512"/>',
            b'<svg viewBox="0 0 NaN 100"/>',
            b'<svg viewBox="0 0 5000 5000"/>',
            b'<svg width="10" height="10"><svg width="5000" height="5000"/></svg>',
            b'<svg width="1000in" height="1000in"/>',
            b" " * (guard.MAX_SVG_BYTES + 1),
        ):
            with self.subTest(bad=bad[:60]):
                self.assertFalse(guard.validate_svg_upload(bad).allowed)

    def test_png_and_webp_16mp_and_malformed_headers(self) -> None:
        self.assertTrue(guard.validate_png_upload(_png_header(4000, 4000)).allowed)
        self.assertFalse(guard.validate_png_upload(_png_header(5000, 4000)).allowed)
        self.assertFalse(guard.validate_png_upload(_png_header(0, 10)).allowed)
        self.assertFalse(guard.validate_png_upload(_png_header(10, 10, bit_depth=3)).allowed)
        self.assertFalse(guard.validate_png_upload(_png_header(10, 10)[:26]).allowed)
        self.assertTrue(guard.validate_webp_upload(_webp_vp8x(2048, 2048)).allowed)
        self.assertFalse(guard.validate_webp_upload(_webp_vp8x(5000, 5000)).allowed)
        self.assertFalse(guard.validate_webp_upload(_webp_vp8x(64, 64, flags=b"\xc0\x00\x00\x00")).allowed)
        self.assertFalse(guard.validate_webp_upload(_webp_vp8x(64, 64) + b"\x00").allowed)
        self.assertFalse(guard.validate_webp_upload(b"RIFF" + struct.pack("<I", 22) + b"WEBPVP8 " + b"\x00" * 18).allowed)

    def test_magic_bytes_sniffing_and_mismatch(self) -> None:
        png = _png_header(32, 32)
        webp = _webp_vp8x(32, 32)
        svg = b'<svg width="32" height="32"/>'
        self.assertTrue(guard.validate_upload_bytes(png, expected_media_type="image/png").allowed)
        self.assertTrue(guard.validate_upload_bytes(webp, expected_media_type="image/webp").allowed)
        self.assertTrue(guard.validate_upload_bytes(svg, expected_media_type="image/svg+xml").allowed)
        self.assertEqual(guard.validate_upload_bytes(png, expected_media_type="image/svg+xml").reason, "media_type_mismatch")
        self.assertEqual(guard.validate_upload_bytes(b"GIF89a\x01\x00\x01\x00").reason, "unsupported_or_unknown_magic")
        self.assertFalse(guard.validate_upload_bytes("not-bytes").allowed)  # type: ignore[arg-type]

    def test_ssrf_remote_url_redirect_and_ip_pinning(self) -> None:
        self.assertTrue(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                resolved_ip="93.184.216.34",
                connect_ip="93.184.216.34",
            ).allowed
        )
        blocked_urls = [
            "http://cdn.example.com/art.png",
            "file:///etc/passwd",
            "https://127.0.0.1/a.png",
            "https://10.0.0.1/a.png",
            "https://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://localhost./a.png",
            "https://0x7f000001/a.png",
            "https://2130706433/a.png",
            "https://[::ffff:127.0.0.1]/a.png",
            "https://[fe80::1%25eth0]/a.png",
            "https://user:pass@cdn.example.com/a.png",
            "https://cdn.example.com:8080/a.png",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                self.assertFalse(guard.validate_remote_artwork_url(url).allowed)
        self.assertEqual(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                redirect_chain=["https://169.254.169.254/x"],
                max_redirects=0,
            ).reason,
            "blocked_redirect_limit",
        )
        self.assertFalse(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                redirect_chain=["https://169.254.169.254/x"],
                max_redirects=1,
            ).allowed
        )
        self.assertEqual(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                resolved_ip="93.184.216.34",
                connect_ip="93.184.216.35",
            ).reason,
            "blocked_dns_rebinding",
        )
        self.assertEqual(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                connect_ip="93.184.216.34",
            ).reason,
            "blocked_unpinned_connect_ip",
        )
        self.assertFalse(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                max_redirects=True,  # type: ignore[arg-type]
            ).allowed
        )

    def test_file_upload_escape_and_bool_cap_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            outside = Path(tmp) / "outside.png"
            outside.write_bytes(_png_header(16, 16))
            good = root / "ok.png"
            good.write_bytes(_png_header(16, 16))
            self.assertTrue(guard.validate_upload_file(root, "ok.png").allowed)
            self.assertFalse(guard.validate_upload_file(root, "../outside.png").allowed)
            self.assertFalse(guard.validate_upload_file(root, "ok.png", max_bytes=True).allowed)  # type: ignore[arg-type]

    def test_file_upload_symlink_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            outside = Path(tmp) / "outside.png"
            outside.write_bytes(_png_header(16, 16))
            link = root / "sym.png"
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink unsupported: {exc}")
            self.assertEqual(guard.validate_upload_file(root, "sym.png").reason, "blocked_symlink_or_open")

    def test_file_upload_fifo_blocked(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unsupported")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            fifo = root / "pipe.png"
            os.mkfifo(fifo)
            self.assertEqual(guard.validate_upload_file(root, "pipe.png").reason, "blocked_non_regular_file")

    def test_daemon_banner_tiers_and_sanitization(self) -> None:
        b1 = guard.render_daemon_banner(columns=100, stdout_is_tty=True)
        self.assertIn("tier=1", b1)
        b2 = guard.render_daemon_banner(columns=64, stdout_is_tty=True)
        self.assertIn("tier=2", b2)
        b3 = guard.render_daemon_banner(columns=40, stdout_is_tty=True)
        self.assertIn("tier=3", b3)
        b4 = guard.render_daemon_banner(columns=24, stdout_is_tty=True)
        self.assertIn("tier=4", b4)
        b5 = guard.render_daemon_banner(columns=100, screen_reader=True)
        self.assertIn("tier=5", b5)
        self.assertNotIn("\x1b[", b5)
        b5_nc = guard.render_daemon_banner(columns=100, no_color=True)
        self.assertIn("tier=5", b5_nc)
        b5_narrow = guard.render_daemon_banner(columns=12, stdout_is_tty=True)
        self.assertIn("tier=5", b5_narrow)

        dirty = "\x1b[31mＣｈａｏｓ\x1b]0;pwn\x07\u202e\r\nControl\x00"
        self.assertEqual(guard.sanitize_banner_text(dirty), "Chaos Control")
        sanitized_banner = guard.render_daemon_banner(columns=100, screen_reader=True, label=dirty)
        self.assertEqual(sanitized_banner, "[Chaos Control] Caliber v2.1 | tier=5 | semantic-header")

        with self.assertRaises(ValueError):
            guard.render_daemon_banner(columns=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            guard.render_daemon_banner(columns=float("nan"))  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            guard.render_daemon_banner(columns=float("inf"))  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            guard.render_daemon_banner(screen_reader=1)  # type: ignore[arg-type]

    def test_r1_css_redos_comments_and_url_functions(self) -> None:
        evil_css = b"<svg><style>" + (b"url(" * 8000) + b"</style></svg>"
        t0 = time.monotonic()
        v = guard.validate_svg_upload(evil_css)
        elapsed = time.monotonic() - t0
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason, "blocked_ssrf_css_url")
        self.assertLess(elapsed, 0.5)

        blocked_cases = [
            b'<svg><style>a{content:"/*";background:url(https://evil.example/x);content:"*/";}</style></svg>',
            b'<svg><style>a{content:"x\\"/*";background:url(https://evil.example/x);content:"*/";}</style></svg>',
            b'<svg><style>a{content:"unclosed}</style></svg>',
            b'<svg><style>a{content:"x";} */</style></svg>',
            b'<svg><style>.a{background-image:image-set("https://evil.example/a.png" 1x);}</style></svg>',
            b'<svg><style>.a{background-image:-webkit-image-set("https://evil.example/a.png" 1x);}</style></svg>',
            b'<svg><style>.a{background-image:image ("https://evil.example/a.png");}</style></svg>',
            b'<svg><style>.a{background-image:src("https://evil.example/a.png");}</style></svg>',
            b'<svg><style>.a{background-image:cross-fade(#a,#b);}</style></svg>',
            b'<svg><path style="background-image:image-set(\'x.png\' 1x)"/></svg>',
            b'<svg><path style="fill:cross-fade(#a,#b)"/></svg>',
            b'<svg><path style="fill:u\\\nrl(https://evil.example/x)"/></svg>',
            b'<svg><path cursor="url(https://evil.example/c.cur)"/></svg>',
            b'<svg><path marker="image(https://evil.example/m.png)"/></svg>',
            b'<svg><path mask-image="image-set(\'https://evil.example/m.png\' 1x)"/></svg>',
            b'<svg><path background-image="cross-fade(#a,#b)"/></svg>',
            b'<svg><a ping="https://evil.example/track"><path d="M0,0"/></a></svg>',
        ]
        for payload in blocked_cases:
            with self.subTest(payload=payload):
                self.assertFalse(guard.validate_svg_upload(payload).allowed)

    def test_r1_smil_duplicates_and_forbidden_targets(self) -> None:
        cases = [
            b'<svg><set attributeName="rx" attributeName="href" to="#x"/></svg>',
            b'<svg><set x:attributeName="rx" attributeName="href" to="#x"/></svg>',
            b'<svg><path xlink:href="#a" href="https://evil.example/x"/></svg>',
            b'<svg><set attributeName="fill" to="url(https://evil.example/x)"/></svg>',
            b'<svg><set attributeName="stroke" to="#x"/></svg>',
            b'<svg><set attributeName="filter" to="#x"/></svg>',
            b'<svg><set attributeName="clip-path" to="#x"/></svg>',
            b'<svg><set attributeName="mask" to="#x"/></svg>',
            b'<svg><set attributeName="marker" to="#x"/></svg>',
            b'<svg><set attributeName="marker-start" to="#x"/></svg>',
            b'<svg><set attributeName="marker-mid" to="#x"/></svg>',
            b'<svg><set attributeName="marker-end" to="#x"/></svg>',
            b'<svg><set attributeName="cursor" to="#x"/></svg>',
            b'<svg><set attributeName="background" to="#x"/></svg>',
            b'<svg><set attributeName="width" to="99999"/></svg>',
            b'<svg><set attributeName="height" to="99999"/></svg>',
            b'<svg><set attributeName="viewBox" to="0 0 9999 9999"/></svg>',
            b'<svg><set attributeName="style" to="fill:red"/></svg>',
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(guard.validate_svg_upload(payload).allowed)

    def test_r1_svg_one_sided_dims_css_dims_use_dag_and_multi_root(self) -> None:
        cases = [
            (b'<svg width="5000" height="100%"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="5000"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="100%" height="5000"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="2000" viewBox="0 0 100 500"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="64" height="64" style="width: 5000px; height: 5000px"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="64" height="64" style="width: 5000px"/>', "exceeds_16mp_ceiling"),
            (b'<svg width="4000" style="height: 4001px"/>', "exceeds_16mp_ceiling"),
            (b'<svg><style>.b{width:5000px;height:5000px;}</style></svg>', "exceeds_16mp_ceiling"),
            (
                b'<svg><defs><g id="a"><path d="M0,0"/></g><g id="b"><use href="#a"/></g></defs><use href="#b"/></svg>',
                "blocked_nested_use",
            ),
            (
                b'<svg><defs><symbol id="s"><use href="#a"/></symbol></defs><use href="#s"/></svg>',
                "blocked_nested_use",
            ),
            (b'<svg><use id="u1" href="#p"/><use href="#u1"/></svg>', "blocked_nested_use"),
            (
                b'<svg>' + (b'<use href="#p"/>' * (guard.MAX_USE_EXPANSIONS + 1)) + b'</svg>',
                "svg_too_complex",
            ),
            (b'<svg width="16" height="16"/><svg width="16" height="16"/>', "blocked_multiple_roots"),
            (b'<svg width="16" height="16"></svg><svg width="16" height="16"></svg>', "blocked_multiple_roots"),
        ]
        for payload, expected_reason in cases:
            with self.subTest(payload=payload[:80]):
                v = guard.validate_svg_upload(payload)
                self.assertFalse(v.allowed)
                self.assertEqual(v.reason, expected_reason)
        self.assertTrue(guard.validate_svg_upload(b'<svg width="512" height="100%"/>').allowed)
        self.assertTrue(guard.validate_svg_upload(b'<svg width="64" height="64" style="fill:#00E5FF;width:64px"/>').allowed)

    def test_r1_webp_reserved_bit01_and_trailing_chunks(self) -> None:
        def _riff(body: bytes) -> bytes:
            return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body

        def _chunk(ck_id: bytes, payload: bytes) -> bytes:
            pad = b"\x00" if (len(payload) & 1) else b""
            return ck_id + struct.pack("<I", len(payload)) + payload + pad

        vp8x_64 = _chunk(b"VP8X", b"\x00\x00\x00\x00" + (63).to_bytes(3, "little") + (63).to_bytes(3, "little"))
        self.assertFalse(
            guard.validate_webp_upload(
                _riff(_chunk(b"VP8X", b"\x01\x00\x00\x00" + (63).to_bytes(3, "little") + (63).to_bytes(3, "little")))
            ).allowed
        )
        vp8_bomb = _chunk(b"VP8 ", b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", 5000, 5000))
        self.assertEqual(guard.validate_webp_upload(_riff(vp8x_64 + vp8_bomb)).reason, "exceeds_16mp_ceiling")
        bits_bomb = (4999) | (4999 << 14)
        vp8l_bomb = _chunk(b"VP8L", b"\x2f" + struct.pack("<I", bits_bomb))
        self.assertEqual(guard.validate_webp_upload(_riff(vp8x_64 + vp8l_bomb)).reason, "exceeds_16mp_ceiling")
        anmf_hdr_bomb = b"\x00" * 6 + (4999).to_bytes(3, "little") + (4999).to_bytes(3, "little") + b"\x00" * 4
        self.assertEqual(
            guard.validate_webp_upload(_riff(vp8x_64 + _chunk(b"ANMF", anmf_hdr_bomb))).reason,
            "exceeds_16mp_ceiling",
        )
        anmf_nested_bomb = (
            b"\x00" * 6 + (63).to_bytes(3, "little") + (63).to_bytes(3, "little") + b"\x00" * 4 + vp8l_bomb
        )
        self.assertEqual(
            guard.validate_webp_upload(_riff(vp8x_64 + _chunk(b"ANMF", anmf_nested_bomb))).reason,
            "exceeds_16mp_ceiling",
        )
        bits_ok = (63) | (63 << 14)
        vp8l_ok = _chunk(b"VP8L", b"\x2f" + struct.pack("<I", bits_ok))
        self.assertTrue(guard.validate_webp_upload(_riff(vp8x_64 + vp8l_ok)).allowed)

    def test_r1_ssrf_pinning_ip_literal_and_cf_chars(self) -> None:
        self.assertEqual(
            guard.validate_remote_artwork_url(
                "https://cdn.example.com/art.png",
                resolved_ip="93.184.216.34",
            ).reason,
            "blocked_unpinned_resolved_ip",
        )
        self.assertEqual(
            guard.validate_remote_artwork_url(
                "https://93.184.216.34/art.png",
                resolved_ip="1.1.1.1",
                connect_ip="1.1.1.1",
            ).reason,
            "blocked_ip_literal_mismatch",
        )
        self.assertTrue(
            guard.validate_remote_artwork_url(
                "https://93.184.216.34/art.png",
                resolved_ip="93.184.216.34",
                connect_ip="93.184.216.34",
            ).allowed
        )
        self.assertEqual(
            guard.validate_remote_artwork_url("https://cdn.example.com\u200b/art.png").reason,
            "blocked_control_url",
        )
        self.assertEqual(
            guard.validate_remote_artwork_url("https://cdn.exa\u200bmple.com/art.png").reason,
            "blocked_control_url",
        )
        self.assertEqual(
            guard.validate_remote_artwork_url("https://cdn.example.com/a\u2028b.png").reason,
            "blocked_control_url",
        )

    def test_r1_banner_surrogate_and_ansi_cf_nfkc(self) -> None:
        self.assertEqual(guard.sanitize_banner_text("\ud800Hello\udfff!"), "Hello!")
        self.assertEqual(guard.sanitize_banner_text("\x1b\u200b[31mChaos"), "Chaos")
        self.assertEqual(guard.sanitize_banner_text("\x1b\uff3b31mChaos"), "Chaos")

    def test_r1_empty_root_dir_and_o_binary_flag(self) -> None:
        v = guard.validate_upload_file("", "ok.png")
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason, "blocked_path_escape")
        self.assertEqual(guard.validate_upload_file("   ", "ok.png").reason, "blocked_path_escape")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            good = root / "ok.png"
            good.write_bytes(_png_header(16, 16))
            seen_flags: list[int] = []
            real_open = os.open

            def _spy_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
                if path in ("ok.png", str(good)):
                    seen_flags.append(flags)
                return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(guard, "_O_BINARY", 0x8000), mock.patch.object(os, "open", side_effect=_spy_open):
                res = guard.validate_upload_file(root, "ok.png")
            self.assertTrue(res.allowed)
            self.assertTrue(seen_flags)
            self.assertTrue(all(f & 0x8000 for f in seen_flags))

    def test_r2_css_crlf_webp_dup_surrogate_and_calc(self) -> None:
        crlf_payloads = (
            b'<svg><path style="fill: \\75&#13;&#10;\\72&#13;&#10;\\6c(https://evil.example/x)"/></svg>',
            b'<svg><style>.a{background:\\75\r\n\\72\r\n\\6c(https://evil.example/x)}</style></svg>',
            b'<svg><style>@\\69&#13;&#10;\\6d&#13;&#10;port "https://evil.example/a.css";</style></svg>',
            b'<svg><style>.a{background-image:\\69\r\n\\6d\r\n\\61ge-set("https://evil.example/a.png" 1x)}</style></svg>',
            b'<svg><path style="fill: \\75\r\n\\72\r\n\\6c\r\n(https://evil.example/x)"/></svg>',
        )
        for payload in crlf_payloads:
            v = guard.validate_svg_upload(payload)
            self.assertFalse(v.allowed, f"bypassed: {payload!r}")

        # Duplicate trailing VP8X chunk must be rejected
        base_webp = bytearray(_webp_vp8x(64, 64))
        dup_vp8x = b"VP8X" + struct.pack("<I", 10) + b"\x00\x00\x00\x00" + (4999).to_bytes(3, "little") + (4999).to_bytes(3, "little")
        merged = bytes(base_webp) + dup_vp8x
        merged = b"RIFF" + struct.pack("<I", len(merged) - 8) + merged[8:]
        self.assertFalse(guard.validate_webp_upload(merged).allowed)

        # Lone surrogate inside URL rejected
        self.assertFalse(guard.validate_remote_artwork_url("https://cdn.example.com/\ud800.png").allowed)

        # CSS calc() dim rejected
        self.assertFalse(guard.validate_svg_upload(b"<svg><style>svg{width:calc(5000px + 1px)}</style></svg>").allowed)


if __name__ == "__main__":
    unittest.main()
