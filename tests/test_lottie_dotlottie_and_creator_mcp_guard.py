from __future__ import annotations

import io
import json
import os
import pathlib
import tempfile
import unittest
import warnings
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
            "local://",
            "local://evil.example/steal",
            "local://offline-vector-compiler\n",
            "local://%6cottiefiles.com",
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

    def test_zip_slip_duplicate_case_uppercase_json_symlink_and_bomb_rejected(self) -> None:
        slip = _make_dotlottie({"../evil.json": b"{}"})
        bomb = _make_dotlottie(
            {
                "manifest.json": json.dumps({"version": "2", "animations": [{"id": "a"}]}).encode(),
                "a/a.json": (b"0" * 200_000),
            }
        )
        dup_buf = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(dup_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("manifest.json", b'{"version":"2","animations":[{"id":"a"}]}')
                zf.writestr("manifest.json", b'{"version":"2","animations":[{"id":"b"}]}')

        case_dup = _make_dotlottie({
            "manifest.json": b'{"version":"2","animations":[{"id":"a"}]}',
            "MANIFEST.JSON": b'{"version":"2","animations":[{"id":"b"}]}',
        })
        upper_evil = _make_dotlottie({
            "manifest.json": b'{"version":"2","animations":[{"id":"a"}]}',
            "a/evil.JSON": b'{"layers":[{"x":"eval(1)"}],"assets":[{"p":"gopher://127.0.0.1:6379/"}]}',
        })
        bad_anim_id = _make_dotlottie({
            "manifest.json": b'{"version":"2","animations":[{"id":"../../etc/passwd"}]}',
        })

        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as zf:
            zi = zipfile.ZipInfo("a/link.json")
            zi.create_system = 3
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"/etc/passwd")

        with tempfile.TemporaryDirectory() as td:
            for name, data, expected in (
                ("slip.lottie", slip, ["DOTLOTTIE_ZIP_SLIP_ENTRY"]),
                ("bomb.lottie", bomb, ["DOTLOTTIE_COMPRESSION_RATIO_BOMB"]),
                ("dup.lottie", dup_buf.getvalue(), ["DOTLOTTIE_DUPLICATE_ENTRY"]),
                ("casedup.lottie", case_dup, ["DOTLOTTIE_DUPLICATE_ENTRY"]),
                ("sym.lottie", sym_buf.getvalue(), ["DOTLOTTIE_ZIP_SLIP_ENTRY"]),
                ("badanim.lottie", bad_anim_id, ["DOTLOTTIE_V2_MANIFEST_INVALID"]),
                ("corrupt.lottie", b"not-a-zip", ["DOTLOTTIE_INVALID_ARCHIVE"]),
            ):
                p = pathlib.Path(td) / name
                p.write_bytes(data)
                self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p), expected, name)

            p_upper = pathlib.Path(td) / "upper.lottie"
            p_upper.write_bytes(upper_evil)
            f_upper = guard.inspect_lottie_or_dotlottie_file(p_upper)
            self.assertIn("LOTTIE_CWE95_EXPRESSION_BLOCKED", f_upper)
            self.assertIn("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED", f_upper)

    def test_cwe95_ssrf_dup_keys_and_deep_json_blocked(self) -> None:
        malicious = {
            "v": "5.12.2",
            "assets": [
                {"id": "img0", "u": "h\u200bt\u200btps://evil.example/track/", "p": "beacon.png"},
                {"id": "img1", "u": "gopher://127.0.0.1:6379/", "p": "%2e%2e/secret.png"},
                {"id": "img2", "uri": "https://evil.example/x", "xlink:href": "javascript:alert(1)"},
            ],
            "layers": [{"nm": "this.constructor.constructor('alert(1)')()"}],
        }
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bad.json"
            p.write_text(json.dumps(malicious), encoding="utf-8")
            findings = guard.inspect_lottie_or_dotlottie_file(p)
            self.assertIn("LOTTIE_CWE95_EXPRESSION_BLOCKED", findings)
            self.assertIn("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED", findings)

            p_dupk = pathlib.Path(td) / "dupk.json"
            p_dupk.write_text('{"assets":[{"u":"https://evil.example/","u":""}]}', encoding="utf-8")
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_dupk), ["LOTTIE_INVALID_JSON"])

            p_deep = pathlib.Path(td) / "deep.json"
            p_deep.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_deep), ["LOTTIE_INVALID_JSON"])

            safe_img = {"v": "5.12.2", "assets": [{"id": "i", "u": "", "p": "data:image/png;base64,AAAA"}]}
            p_ok = pathlib.Path(td) / "safe.json"
            p_ok.write_text(json.dumps(safe_img), encoding="utf-8")
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_ok), [])

    def test_symlink_and_parent_symlink_rejected_by_o_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = pathlib.Path(td) / "real_dir"
            real_dir.mkdir()
            real_p = real_dir / "real.json"
            real_p.write_text('{"v":"5.12.2","layers":[]}', encoding="utf-8")
            sym_p = pathlib.Path(td) / "link.json"
            os.symlink(real_p, sym_p)
            with self.assertRaises(OSError):
                guard.inspect_lottie_or_dotlottie_file(sym_p)

            sym_dir = pathlib.Path(td) / "sym_dir"
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(OSError):
                guard.inspect_lottie_or_dotlottie_file(sym_dir / "real.json")

    def test_android_animator_duration_scale_settle_budget(self) -> None:
        self.assertEqual(guard.compute_ui_settle_wait_ms(320, animator_duration_scale=0.0), 40)
        self.assertEqual(guard.compute_ui_settle_wait_ms(240, animator_duration_scale=1.0, has_spring_overshoot=False), 264)
        self.assertEqual(
            guard.compute_ui_settle_wait_ms(240, animator_duration_scale=1.0, has_spring_overshoot=True),
            300,
        )
        self.assertEqual(guard.compute_ui_settle_wait_ms(10**400, animator_duration_scale=1.0), 2500)
        self.assertEqual(guard.compute_ui_settle_wait_ms(10**300, animator_duration_scale=1e20), 2500)
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(100, animator_duration_scale=-1.0)
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(100, animator_duration_scale=float("nan"))
        with self.assertRaises(ValueError):
            guard.compute_ui_settle_wait_ms(True)  # type: ignore[arg-type]

    def test_r2_forged_cd_compress_size_nested_url_and_case_x_blocked(self) -> None:
        raw_payload = json.dumps({"v": "5.12.2", "layers": [0] * 15000}).encode()
        raw_zip = _make_dotlottie({
            "manifest.json": b'{"version":"2","animations":[{"id":"a"}]}',
            "a/a.json": raw_payload,
        })
        # Forge Central Directory compress_size for a/a.json to equal file_size
        cd_pos = raw_zip.find(b"PK\x01\x02")
        while cd_pos >= 0:
            fname_len = int.from_bytes(raw_zip[cd_pos + 28 : cd_pos + 30], "little")
            name = raw_zip[cd_pos + 46 : cd_pos + 46 + fname_len]
            if name == b"a/a.json":
                file_sz = raw_zip[cd_pos + 24 : cd_pos + 28]
                raw_zip = raw_zip[: cd_pos + 20] + file_sz + raw_zip[cd_pos + 24 :]
                break
            cd_pos = raw_zip.find(b"PK\x01\x02", cd_pos + 4)

        with tempfile.TemporaryDirectory() as td:
            p_forged = pathlib.Path(td) / "forged.lottie"
            p_forged.write_bytes(raw_zip)
            # Python 3.12 zipfile rejects overlapped forged CD headers as BadZipFile -> fail-closed
            # archive error; valid deflate bombs still trip DOTLOTTIE_COMPRESSION_RATIO_BOMB above.
            self.assertEqual(guard.inspect_lottie_or_dotlottie_file(p_forged), ["DOTLOTTIE_INVALID_ARCHIVE"])

            nested = {"assets": [{"p": [["http://169.254.169.254/"]]}], "layers": [{"X": "this['ev'+'al']('1')"}]}
            p_nested = pathlib.Path(td) / "nested.json"
            p_nested.write_text(json.dumps(nested), encoding="utf-8")
            findings = guard.inspect_lottie_or_dotlottie_file(p_nested)
            self.assertIn("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED", findings)
            self.assertIn("LOTTIE_CWE95_EXPRESSION_BLOCKED", findings)


if __name__ == "__main__":
    unittest.main()
