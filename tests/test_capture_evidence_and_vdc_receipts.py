"""Tests for [FFM-CTL-E1]: safe_fs media I/O guard, FFmpeg HW fallback, capture_look/trim, S:M receipts, MCP tiering."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

from core.receipt_journal import (
    ReceiptJournal,
    compute_output_identity,
    compute_sha256_head_tail,
    verify_receipt_evidence,
)
from core.safe_fs import MediaIoGuardError, assert_safe_distinct_media_io
import capture_evidence
import gpu_readiness
import mcp_server


class TestSafeMediaIoGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "allowed"
        self.root.mkdir(mode=0o700)
        self.outside = Path(self._tmp.name) / "outside"
        self.outside.mkdir(mode=0o700)
        self.src = self.root / "clip.mkv"
        self.src.write_bytes(b"fake-mkv-payload-1234567890")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_refuses_samefile_hardlink_and_symlink_output_is_input(self) -> None:
        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io([self.src], self.src, allowed_roots=[self.root], overwrite=True)
        self.assertEqual(ctx.exception.code, "output_is_input")

        hard = self.root / "clip_hard.mkv"
        os.link(self.src, hard)
        with self.assertRaises(MediaIoGuardError) as ctx2:
            assert_safe_distinct_media_io([self.src], hard, allowed_roots=[self.root], overwrite=True)
        self.assertEqual(ctx2.exception.code, "output_is_input")

        sym = self.root / "clip_sym.mkv"
        os.symlink(self.src, sym)
        with self.assertRaises(MediaIoGuardError) as ctx3:
            assert_safe_distinct_media_io([self.src], sym, allowed_roots=[self.root], overwrite=True)
        self.assertEqual(ctx3.exception.code, "output_is_input")

    def test_refuses_url_playlist_option_outside_roots_and_fifo(self) -> None:
        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io(["http://example.com/a.mp4"], self.root / "out.mp4", allowed_roots=[self.root])
        self.assertEqual(ctx.exception.code, "media_path_is_url")

        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io([self.root / "list.m3u8"], self.root / "out.mp4", allowed_roots=[self.root])
        self.assertEqual(ctx.exception.code, "media_path_is_playlist")

        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io(["-i"], self.root / "out.mp4", allowed_roots=[self.root])
        self.assertEqual(ctx.exception.code, "media_path_invalid_option")

        out_outside = self.outside / "escaped.mkv"
        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io([self.src], out_outside, allowed_roots=[self.root])
        self.assertEqual(ctx.exception.code, "path_outside_roots")

        if hasattr(os, "mkfifo"):
            fifo = self.root / "pipe.mkv"
            os.mkfifo(fifo)
            with self.assertRaises(MediaIoGuardError) as ctx:
                assert_safe_distinct_media_io([fifo], self.root / "out.mkv", allowed_roots=[self.root])
            self.assertEqual(ctx.exception.code, "media_path_not_a_file")

    def test_overwrite_guard_and_happy_path(self) -> None:
        dst = self.root / "trimmed.mkv"
        res = assert_safe_distinct_media_io([self.src], dst, allowed_roots=[self.root], overwrite=False)
        self.assertTrue(res["ok"])
        dst.write_bytes(b"existing")
        with self.assertRaises(MediaIoGuardError) as ctx:
            assert_safe_distinct_media_io([self.src], dst, allowed_roots=[self.root], overwrite=False)
        self.assertEqual(ctx.exception.code, "output_exists")
        res2 = assert_safe_distinct_media_io([self.src], dst, allowed_roots=[self.root], overwrite=True)
        self.assertTrue(res2["ok"])


class TestGpuHwFallbackAndCaptureEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "work"
        self.root.mkdir(mode=0o700)
        self.cache = Path(self._tmp.name) / "cache" / "look"
        self.clip = self.root / "sample.mkv"
        self.clip.write_bytes(b"\x1a\x45\xdf\xa3" + b"0" * 4096)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_probe_ffmpeg_hw_encoders_and_fallback_rules(self) -> None:
        missing = gpu_readiness.probe_ffmpeg_hw_encoders(ffmpeg_bin="")
        self.assertEqual(missing["ffmpeg_status"], "missing")
        self.assertFalse(missing["gpu_compute_woken"])
        self.assertEqual(missing["encoders"]["h264_nvenc"], "missing")

        def fake_runner(cmd, **_kwargs):
            if "-encoders" in cmd:
                return SimpleNamespace(returncode=0, stdout=" V..... h264_nvenc NVIDIA\n V..... libx264 H.264\n", stderr="")
            return SimpleNamespace(returncode=0, stdout=" ... zscale V->V\n ... tonemap V->V\n", stderr="")

        probed = gpu_readiness.probe_ffmpeg_hw_encoders(ffmpeg_bin="/usr/bin/ffmpeg", runner=fake_runner)
        self.assertEqual(probed["ffmpeg_status"], "available")
        self.assertEqual(probed["encoders"]["h264_nvenc"], "available")
        self.assertEqual(probed["filters"]["drawtext"], "missing")
        self.assertEqual(probed["filters"]["tonemap"], "available")

        ok_hw = gpu_readiness.select_ffmpeg_encoder(
            prefer_hw=True,
            pixel_transfer="sdr_8bit",
            estimated_vram_mib=256,
            telemetry={"vram_used_mib": 1000, "gpu_temp_c": 60},
            probe=probed,
        )
        self.assertEqual(ok_hw["encoder"], "h264_nvenc")
        self.assertFalse(ok_hw["hw_fallback"]["occurred"])

        hdr_fb = gpu_readiness.select_ffmpeg_encoder(
            prefer_hw=True,
            pixel_transfer="smpte2084",
            telemetry={"vram_used_mib": 1000, "gpu_temp_c": 60},
            probe=probed,
        )
        self.assertEqual(hdr_fb["encoder"], "libx264")
        self.assertTrue(hdr_fb["hw_fallback"]["occurred"])
        self.assertIn("hdr", hdr_fb["hw_fallback"]["reason"])

        hot_fb = gpu_readiness.select_ffmpeg_encoder(
            prefer_hw=True,
            pixel_transfer="sdr_8bit",
            telemetry={"vram_used_mib": 1000, "gpu_temp_c": 91},
            probe=probed,
        )
        self.assertEqual(hot_fb["encoder"], "libx264")
        self.assertTrue(hot_fb["hw_fallback"]["occurred"])

    def test_capture_look_hdr_no_timecode_and_raw_filter_rejection(self) -> None:
        with self.assertRaises(capture_evidence.CaptureEvidenceError) as ctx:
            capture_evidence.capture_look(
                self.clip,
                allowed_roots=[self.root],
                cache_root=self.cache,
                extra_params={"filter_complex": "null"},
            )
        self.assertEqual(ctx.exception.code, "RAW_FILTER_FORBIDDEN")

        seen_cmds: list[list[str]] = []

        def fake_exec(cmd, *, timeout_s, env, allowed_roots):
            seen_cmds.append(list(cmd))
            self.assertEqual(env["MALLOC_ARENA_MAX"], "2")
            self.assertEqual(env["RAYON_NUM_THREADS"], "7")
            self.assertIn("-protocol_whitelist", cmd)
            self.assertIn("file", cmd)
            if any("ffprobe" in part for part in cmd):
                return {
                    "ok": True,
                    "stdout": json.dumps({
                        "format": {"duration": "6.0"},
                        "streams": [{"codec_type": "video", "width": 128, "height": 192, "color_transfer": "smpte2084", "pix_fmt": "yuv420p10le"}],
                    }),
                    "stderr": "",
                }
            out_file = Path(cmd[-1])
            out_file.write_bytes(b"\x89PNG\r\n\x1a\nfake-contact-sheet")
            return {"ok": True, "stdout": "", "stderr": ""}

        probe = {
            "ffmpeg_status": "available",
            "encoders": {"libx264": "available"},
            "filters": {"drawtext": "missing", "zscale": "available", "tonemap": "available"},
        }
        res = capture_evidence.capture_look(
            self.clip,
            allowed_roots=[self.root],
            cache_root=self.cache,
            tiles="3x2",
            width=1280,
            encoder_probe=probe,
            exec_fn=fake_exec,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["phase0_readonly"])
        self.assertTrue(res["hdr_tonemapped"])
        self.assertFalse(res["timecode_rendered"])
        self.assertTrue(Path(res["output_path"]).is_file())
        self.assertEqual(res["output_identity"], compute_output_identity(res["output_path"]))
        ffmpeg_cmd = seen_cmds[-1]
        vf_val = ffmpeg_cmd[ffmpeg_cmd.index("-vf") + 1]
        self.assertIn("tonemap=tonemap=hable", vf_val)
        self.assertNotIn("drawtext", vf_val)

    def test_capture_trim_timeout_cleans_partial_file_with_exit_124(self) -> None:
        out_path = self.root / "trimmed.mkv"
        created_partials: list[Path] = []

        def timing_out_exec(cmd, *, timeout_s, env, allowed_roots):
            partial = Path(cmd[-1])
            partial.write_bytes(b"partial-incomplete-data")
            created_partials.append(partial)
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout_s)

        res = capture_evidence.capture_trim(
            self.clip,
            out_path,
            start_s=0.5,
            duration_s=2.0,
            allowed_roots=[self.root],
            step_timeout_s=5.0,
            exec_fn=timing_out_exec,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["error"]["kind"], "timeout")
        self.assertEqual(res["error"]["exit_code"], 124)
        self.assertTrue(created_partials)
        self.assertFalse(created_partials[0].exists())
        self.assertFalse(out_path.exists())

    def test_capture_look_and_trim_refuse_symlink_temp_outputs(self) -> None:
        secret_file = Path(self._tmp.name) / "secret.txt"
        secret_file.write_bytes(b"TOP-SECRET-DATA")

        # capture_look: fake ffmpeg replaces tmp_render_dst with a symlink -> refused & unlinked
        def symlink_look_exec(cmd, *, timeout_s, env, allowed_roots):
            if any("ffprobe" in part for part in cmd):
                return {
                    "ok": True,
                    "stdout": json.dumps({
                        "format": {"duration": "2.0"},
                        "streams": [{"codec_type": "video", "width": 128, "height": 192, "color_transfer": "bt709", "pix_fmt": "yuv420p"}],
                    }),
                    "stderr": "",
                }
            os.symlink(secret_file, Path(cmd[-1]))
            return {"ok": True, "stdout": "", "stderr": ""}

        probe = {
            "ffmpeg_status": "available",
            "encoders": {"libx264": "available"},
            "filters": {"drawtext": "missing", "zscale": "missing", "tonemap": "missing"},
        }
        look_res = capture_evidence.capture_look(
            self.clip,
            allowed_roots=[self.root],
            cache_root=self.cache,
            encoder_probe=probe,
            exec_fn=symlink_look_exec,
        )
        self.assertFalse(look_res["ok"])
        self.assertEqual(look_res["error"]["kind"], "output_invalid")

        # capture_trim: fake ffmpeg creates a symlink at tmp_output -> refused & unlinked, real_output untouched
        out_path = self.root / "safe_out.mkv"
        created_links: list[Path] = []

        def symlink_trim_exec(cmd, *, timeout_s, env, allowed_roots):
            tmp_out = Path(cmd[-1])
            os.symlink(secret_file, tmp_out)
            created_links.append(tmp_out)
            return {"ok": True, "stdout": "", "stderr": ""}

        trim_res = capture_evidence.capture_trim(
            self.clip,
            out_path,
            start_s=0.0,
            duration_s=1.0,
            allowed_roots=[self.root],
            exec_fn=symlink_trim_exec,
        )
        self.assertFalse(trim_res["ok"])
        self.assertEqual(trim_res["error"]["kind"], "output_invalid")
        self.assertFalse(out_path.exists())
        self.assertTrue(created_links and not created_links[0].is_symlink())

    def test_bridge_capture_allowed_roots_strict_narrowing_and_secrets_denied(self) -> None:
        from security import chaos_crypto as cc
        import shaft_mcp_bridge as smb

        sub = self.root / "subdir"
        sub.mkdir()
        stub = object.__new__(smb.DesktopBatchExecutor)
        stub.allowed_workspace_roots = [self.root]

        # Default never includes ~/.chaos-control or ~/.chaos-control/secrets
        defaults = stub._resolve_capture_allowed_roots({})
        home_cc = str((Path.home() / ".chaos-control").resolve())
        self.assertNotIn(home_cc, defaults)
        self.assertIn(str((Path.home() / ".chaos-control" / "captures").resolve()), defaults)

        # Narrowing inside trusted workspace succeeds
        self.assertEqual(stub._resolve_capture_allowed_roots({"allowed_roots": [str(sub)]}), [str(sub.resolve())])

        # String "/etc", outside root ["/etc"], and ~/.chaos-control/secrets all fail closed
        for bad_val in (
            "/etc",
            ["/etc"],
            [str(Path.home() / ".chaos-control" / "secrets")],
            [str(Path.home() / ".chaos-control")],
            [],
        ):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                stub._resolve_capture_allowed_roots({"allowed_roots": bad_val})
            self.assertEqual(ctx.exception.code, "PATH_OUTSIDE_ROOTS")

        # Explicit allowed_workspace_roots=[] must NOT fall back to Path.cwd()
        stub_empty = object.__new__(smb.DesktopBatchExecutor)
        stub_empty.allowed_workspace_roots = []
        empty_defaults = stub_empty._resolve_capture_allowed_roots({})
        self.assertNotIn(str(Path.cwd().resolve()), empty_defaults)

        # Symlinked ~/.chaos-control/captures -> ~/.chaos-control must NOT be added to trusted_roots
        from unittest import mock

        fake_home = Path(self._tmp.name) / "fake_home"
        fake_cc = fake_home / ".chaos-control"
        fake_cc.mkdir(parents=True, mode=0o700)
        os.symlink(fake_cc, fake_cc / "captures")
        with mock.patch.object(Path, "home", return_value=fake_home):
            sym_defaults = stub_empty._resolve_capture_allowed_roots({})
            self.assertEqual(sym_defaults, [])
            with self.assertRaises(cc.ChaosSecurityError) as ctx_sym:
                stub_empty._resolve_capture_allowed_roots({"allowed_roots": [str(fake_cc)]})
            self.assertEqual(ctx_sym.exception.code, "PATH_OUTSIDE_ROOTS")

    def test_capture_trim_unlinks_tmp_on_replace_failure(self) -> None:
        from unittest import mock

        out_path = self.root / "fail_replace.mkv"
        created: list[Path] = []

        def fake_exec(cmd, *, timeout_s, env, allowed_roots):
            tmp_out = Path(cmd[-1])
            tmp_out.write_bytes(b"valid-temp-bytes")
            created.append(tmp_out)
            return {"ok": True, "stdout": "", "stderr": ""}

        with mock.patch.object(os, "replace", side_effect=OSError("simulated replace failure")):
            with self.assertRaises(OSError):
                capture_evidence.capture_trim(
                    self.clip,
                    out_path,
                    start_s=0.0,
                    duration_s=1.0,
                    allowed_roots=[self.root],
                    exec_fn=fake_exec,
                )
        self.assertTrue(created)
        self.assertFalse(created[0].exists())


class TestVdcReceiptsAndMcpTiering(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_output_identity_and_epoch_precedence(self) -> None:
        inp = self.root / "in.mkv"
        out = self.root / "out.mkv"
        inp.write_bytes(b"input-v1")
        out.write_bytes(b"output-v1")
        inp_fp = compute_sha256_head_tail(inp)
        out_id = compute_output_identity(out)

        ok = verify_receipt_evidence(
            output_path=out,
            expect_identity=out_id,
            input_plan_fingerprints={str(inp): inp_fp},
            current_epoch=3,
            recorded_epoch=3,
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["vdc_status"], "measured")

        # Mutate output on disk -> fail closed
        out.write_bytes(b"output-v2-mutated-size")
        stale = verify_receipt_evidence(
            output_path=out,
            expect_identity=out_id,
            on_fail="skip_and_record",
            current_epoch=3,
            recorded_epoch=3,
        )
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error_code"], "output_identity_mismatch")
        self.assertEqual(stale["vdc_status"], "not_measured")
        self.assertEqual(stale["attribution"], "unresolved")
        self.assertEqual(stale["unexpected_finding"]["code"], "SKIPPED_LEFT_UNTOUCHED")

        # Epoch revocation strictly wins over everything else
        revoked = verify_receipt_evidence(
            output_path=out,
            expect_identity=out_id,
            current_epoch=4,
            recorded_epoch=3,
        )
        self.assertFalse(revoked["ok"])
        self.assertEqual(revoked["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

        # ReceiptJournal persists output_identity & vdc_verification
        jpath = self.root / "receipts.jsonl"
        journal = ReceiptJournal(jpath)
        sha = "a" * 64
        journal.record_completed(
            campaign_lease_id="lease-1",
            task_id="t1",
            steps_sha256=sha,
            plan_digest_sha256="b" * 64,
            generation_epoch=3,
            result_digest="c" * 64,
            output_identity=out_id,
            output_sha256_head_tail=compute_sha256_head_tail(out),
            input_fingerprints={str(inp): inp_fp},
            vdc_verification=ok["vdc_verification"],
        )
        rep = journal.check_replay("lease-1", sha, 3)
        self.assertEqual(rep["action"], "replay")
        self.assertEqual(rep["receipt"]["output_identity"], out_id)

    def test_mcp_tool_tiering_and_tool_index_v1_1(self) -> None:
        idx_doc = {
            "schemaVersion": "1.1",
            "shaftVersion": "10.4.0",
            "tools": [
                {"name": "shaft.custom_probe", "description": "Indexed probe", "mutability": "READ_ONLY"},
            ],
        }
        idx_bytes = json.dumps(idx_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        idx_sha = hashlib.sha256(idx_bytes).hexdigest()
        idx_path = self.root / "tool-index.json"
        idx_path.write_bytes(idx_bytes)

        old_env = {k: os.environ.get(k) for k in ("CHAOS_MCP_FULL", "CHAOS_MCP_TOOLS", "CHAOS_MCP_TOOL_INDEX", "CHAOS_MCP_TOOL_INDEX_SHA256")}
        try:
            for k in old_env:
                os.environ.pop(k, None)
            disp = mcp_server.ChaosMcpDispatcher(slot="desktop")
            compact = disp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            compact_names = {t["name"] for t in compact["result"]["tools"]}
            self.assertIn("shaft.list_toolsets", compact_names)
            self.assertNotIn("desktop.capture_trim", compact_names)

            os.environ["CHAOS_MCP_FULL"] = "1"
            os.environ["CHAOS_MCP_TOOL_INDEX"] = str(idx_path)
            os.environ["CHAOS_MCP_TOOL_INDEX_SHA256"] = idx_sha
            full = disp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            full_names = {t["name"] for t in full["result"]["tools"]}
            self.assertIn("desktop.capture_look", full_names)
            self.assertIn("desktop.capture_trim", full_names)
            self.assertIn("shaft.custom_probe", full_names)

            os.environ.pop("CHAOS_MCP_FULL", None)
            os.environ["CHAOS_MCP_TOOLS"] = "desktop.capture_look,shaft.custom_probe"
            filtered = disp.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
            filt_names = {t["name"] for t in filtered["result"]["tools"]}
            self.assertEqual(filt_names, {"desktop.capture_look", "shaft.custom_probe"})
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
