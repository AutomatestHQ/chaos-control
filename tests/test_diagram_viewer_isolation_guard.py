"""Unit tests for diagram viewer file:// storage isolation, SSRF firewall & browser-check guard (ARC-CTL-E1)."""
from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

from core.diagram_viewer_isolation_guard import (
    FROZEN_APP_VERSION,
    FROZEN_APP_VERSION_CODE,
    REQUIRED_VIEWPORTS,
    DiagramBrowserCheckLease,
    admit_headless_browser_check,
    derive_isolated_file_storage_namespace,
    verify_icon_or_font_fetch_target,
    write_sealed_finalize_receipt_0600,
)


class DiagramViewerIsolationGuardTests(unittest.TestCase):
    def test_per_artifact_file_origin_keys_prevent_cross_tab_clobber_and_motion_flip(self) -> None:
        ns_a = derive_isolated_file_storage_namespace("chaos-arch", b"<svg>v1</svg>", motion_default="still")
        ns_b = derive_isolated_file_storage_namespace("chaos-arch", b"<svg>v2</svg>", motion_default="live")
        self.assertNotEqual(ns_a["draft_key"], ns_b["draft_key"])
        self.assertNotEqual(ns_a["motion_key"], ns_b["motion_key"])
        self.assertEqual(ns_a["motion_explicit_default"], "still")
        self.assertEqual(len(ns_a["artifact_sha256"]), 64)

    def test_ssrf_and_airgap_firewall_blocks_egress_idna_zone_id_ports_ip_literals_and_svg(self) -> None:
        blocked = [
            ("https://cdn.example.com/icon.png", "93.184.216.34", "image/png", True, None),
            ("https://[::1%25eth0]/icon.png", "fe80::1%eth0", "image/png", False, None),
            ("https://cdn.example.com/icon.png", "169.254.169.254", "image/png", False, None),
            ("https://cdn.example.com/icon.png", "100.64.0.1", "image/png", False, None),
            ("https://cdn.example.com/icon.png", "::ffff:93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com/icon.svg", "93.184.216.34", "image/svg+xml", False, None),
            ("https://archify.si/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://cdn.archify.si/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://archify\uff0esi/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://sub.metadata.google.internal/x", "93.184.216.34", "image/png", False, None),
            ("https://user:pw@cdn.example.com/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com:8443/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com:0443/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com:/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://127.0.0.1/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://169.254.169.254/latest/meta-data", "93.184.216.34", "image/png", False, None),
            ("https://127.1/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://0177.0.0.1/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://0x7f.0.0.1/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://2130706433/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://169.254.43518/latest", "93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com/\u202eicon.png", "93.184.216.34", "image/png", False, None),
            ("https://[invalid/icon.png", "93.184.216.34", "image/png", False, None),
            ("http://cdn.example.com/icon.png", "93.184.216.34", "image/png", False, None),
            ("https://cdn.example.com/icon.png", "93.184.216.34", "image/png", False, "93.184.216.35"),
        ]
        for url, ip, mime, strict, cip in blocked:
            with self.subTest(url=url, ip=ip, mime=mime, strict=strict, cip=cip):
                with self.assertRaises(PermissionError):
                    verify_icon_or_font_fetch_target(
                        url, resolved_ip=ip, mime_type=mime, airgap_strict=strict, connect_ip=cip
                    )

        verify_icon_or_font_fetch_target(
            "https://cdn.example.com/icon.png",
            resolved_ip="93.184.216.34",
            mime_type="image/png; charset=binary",
            airgap_strict=False,
            connect_ip="93.184.216.34",
        )

    def test_lazy_browser_check_requires_static_pass_single_approval_epoch_and_strict_types(self) -> None:
        eager = DiagramBrowserCheckLease("c1", "a" * 64, static_nine_gates_passed=False, approvals_consumed=1, lease_epoch=4)
        with self.assertRaises(RuntimeError):
            admit_headless_browser_check(eager, active_takeover_epoch=4)

        revoked = DiagramBrowserCheckLease("c1", "a" * 64, static_nine_gates_passed=True, approvals_consumed=1, lease_epoch=3)
        with self.assertRaises(PermissionError):
            admit_headless_browser_check(revoked, active_takeover_epoch=4)

        good = DiagramBrowserCheckLease("c1", "a" * 64, static_nine_gates_passed=True, approvals_consumed=1, lease_epoch=4)
        dup_vp = (REQUIRED_VIEWPORTS[0], REQUIRED_VIEWPORTS[0], REQUIRED_VIEWPORTS[1], REQUIRED_VIEWPORTS[2], REQUIRED_VIEWPORTS[3])
        float_vp = ((1440.0, 900.0), REQUIRED_VIEWPORTS[1], REQUIRED_VIEWPORTS[2], REQUIRED_VIEWPORTS[3])  # type: ignore[arg-type]
        for bad_vp in (dup_vp, float_vp):
            with self.assertRaises(ValueError):
                admit_headless_browser_check(good, active_takeover_epoch=4, viewports=bad_vp)

        with self.assertRaises(ValueError):
            admit_headless_browser_check(good, active_takeover_epoch=4, measured_min_text_px=10**400)

        res = admit_headless_browser_check(good, active_takeover_epoch=4, measured_min_text_px=7.5)
        self.assertTrue(res["admitted"])
        self.assertEqual(res["app_version"], FROZEN_APP_VERSION)
        self.assertEqual(res["app_version_code"], FROZEN_APP_VERSION_CODE)
        self.assertEqual(len(res["viewports_checked"]), 4)

    def test_receipt_written_0600_rejects_symlinks_ancestors_and_nan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rec = Path(td) / "diagram.finalize.json"
            write_sealed_finalize_receipt_0600(rec, {"ok": True})
            mode = stat.S_IMODE(rec.stat().st_mode)
            self.assertEqual(mode, 0o600)

            with self.assertRaises(ValueError):
                write_sealed_finalize_receipt_0600(Path(td) / "nan.finalize.json", {"x": float("nan")})

            sym = Path(td) / "link.finalize.json"
            sym.symlink_to(rec)
            with self.assertRaises(PermissionError):
                write_sealed_finalize_receipt_0600(sym, {"ok": True})

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "symdir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(PermissionError):
                write_sealed_finalize_receipt_0600(sym_dir / "out.finalize.json", {"ok": True})
            with self.assertRaises(PermissionError):
                write_sealed_finalize_receipt_0600(sym_dir / "sub" / "out.finalize.json", {"ok": True})


if __name__ == "__main__":
    unittest.main()
