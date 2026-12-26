from __future__ import annotations

import io
import json
import os
import pathlib
import tempfile
import unittest
import zipfile

from core import lottie_dotlottie_and_creator_mcp_guard as guard


def _make_dotlottie(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, payload in entries.items():
            zf.writestr(name, payload)
    return buf.getvalue()


class LottieDotLottieAndCreatorMcpGuardTests(unittest.TestCase):
    def test_frozen_release_and_single_approval_lease_contract(self) -> None:
        self.assertEqual(guard.APP_VERSION, "4.0.3")
        self.assertEqual(guard.APP_VERSION_CODE, 38)
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)
        for bad_ep in (
            "https://creator.mcp.lottiefiles.com/mcp",
            "wss://evil.example/mcp",
            "file:///tmp/mcp",
            "local://ok?redirect=https://evil.example",
        ):
            with self.assertRaisesRegex(PermissionError, "HOSTED_CREATOR_MCP_OAUTH_POPUP_BLOCKED"):
                guard.LocalVectorMotionExportLease(campaign_id="c1", mcp_endpoint=bad_ep).validate()
        with self.assertRaisesRegex(PermissionError, "APPROVAL_BUDGET_EXCEEDED"):
            guard.LocalVectorMotionExportLease(campaign_id="c2", approvals_requested=2).validate()
        with self.assertRaisesRegex(PermissionError, "APPROVAL_BUDGET_EXCEEDED"):
            guard.LocalVectorMotionExportLease(campaign_id="c3", approvals_requested=True).validate()  # type: ignore[arg-type]
        with self.assertRaisesRegex(PermissionError, "LOTTIE_RUN_EXPRESSIONS_MUST_BE_DISABLED"):
            guard.LocalVectorMotionExportLease(campaign_id="c4", run_expressions_disabled=False).validate()

    def test_valid_dotlottie_v2_archive_passes(self) -> None:
        payload = _make_dotlottie(
            {
                "manifest.json": json.dumps({"version": "2", "animations": [{"id": "hero"}]}).encode(),
                "a/hero.json": json.dumps({"v": "5.12.2", "fr": 30, "ip": 0, "op": 45, "layers": []}).encode(),
            }
        )
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "clean.lottie"
            p.write_bytes(payload)
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p), [])

    def test_zip_slip_duplicate_symlink_and_compression_bomb_rejected(self) -> None:
        slip = _make_dotlottie({"../evil.json": b"{}"})
        bomb = _make_dotlottie(
            {
                "manifest.json": json.dumps({"version": "2", "animations": [{"id": "a"}]}).encode(),
                "a/a.json": (b"0" * 200_000),
            }
        )
        dup_buf = io.BytesIO()
        with zipfile.ZipFile(dup_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", b'{"version":"2","animations":[{"id":"a"}]}')
            zf.writestr("manifest.json", b'{"version":"2","animations":[{"id":"b"}]}')

        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as zf:
            zi = zipfile.ZipInfo("a/link.json")
            zi.create_system = 3
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"/etc/passwd")

        with tempfile.TemporaryDirectory() as td:
            p_slip = pathlib.Path(td) / "slip.lottie"
            p_slip.write_bytes(slip)
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_slip), ["DOTLOTTIE_ZIP_SLIP_ENTRY"])

            p_bomb = pathlib.Path(td) / "bomb.lottie"
            p_bomb.write_bytes(bomb)
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_bomb), ["DOTLOTTIE_COMPRESSION_RATIO_BOMB"])

            p_dup = pathlib.Path(td) / "dup.lottie"
            p_dup.write_bytes(dup_buf.getvalue())
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_dup), ["DOTLOTTIE_DUPLICATE_ENTRY"])

            p_sym = pathlib.Path(td) / "sym.lottie"
            p_sym.write_bytes(sym_buf.getvalue())
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_sym), ["DOTLOTTIE_ZIP_SLIP_ENTRY"])

            p_bad = pathlib.Path(td) / "corrupt.lottie"
            p_bad.write_bytes(b"not-a-zip")
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_bad), ["DOTLOTTIE_INVALID_ARCHIVE"])

    def test_cwe95_expression_ssrf_and_deep_nesting_blocked(self) -> None:
        malicious = {
            "v": "5.12.2",
            "assets": [
                {"id": "img0", "u": "ht\ttps://evil.example/track/", "p": "beacon.png"},
                {"id": "img1", "u": "data:image/svg+xml;base64,PHN2Zz4=", "p": ""},
            ],
            "layers": [{"ks": {"r": {"a": 0, "k": 0, "x": "var $bm_rt = [1]; location='javascript:alert(1)'"}}}],
        }
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bad.json"
            p.write_text(json.dumps(malicious), encoding="utf-8")
            findings = guard.inspect_lottie_or_dotlottie_file(p)
            self.assertIn("LOTTIE_CWE95_EXPRESSION_BLOCKED", findings)
            self.assertIn("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED", findings)

            # Deeply nested JSON must not crash with RecursionError
            deep: object = []
            for _ in range(150):
                deep = [deep]
            out: set[str] = set()
            guard._scan_lottie_json_tree(deep, out)
            self.assertEqual(out, set())

            # Inline safe raster data URI is permitted
            safe_img = {"v": "5.12.2", "assets": [{"id": "i", "u": "", "p": "data:image/png;base64,AAAA"}]}
            p_ok = pathlib.Path(td) / "safe.json"
            p_ok.write_text(json.dumps(safe_img), encoding="utf-8")
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_ok), [])

    def test_symlink_rejected_by_o_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_p = pathlib.Path(td) / "real.json"
            real_p.write_text('{"v":"5.12.2","layers":[]}', encoding="utf-8")
            sym_p = pathlib.Path(td) / "link.json"
            os.symlink(real_p, sym_p)
            with self.assertRaises(OSError):
                guard.inspect_lottie_or_dotlottie_file(sym_p)

    def test_android_animator_duration_scale_settle_budget(self) -> None:
        self.assertEqual(guard.compute_ui_settle_wait_ms(320, animator_duration_scale=0.0), 40)
        self.assertEqual(guard.compute_ui_settle_wait_ms(240, animator_duration_scale=1.0, has_spring_overshoot=False), 264)
        self.assertEqual(
            guard.compute_ui_settle_wait_ms(240, animator_duration_scale=1.0, has_spring_overshoot=True),
            300,
        )
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(100, animator_duration_scale=-1.0)
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(100, animator_duration_scale=float("nan"))
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
