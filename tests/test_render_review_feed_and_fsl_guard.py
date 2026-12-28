# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.render_review_feed_and_fsl_guard import (
    MAX_APPROVALS,
    MAX_SHARED_VRAM_MIB,
    MAX_SHOT_INDEX_FILE_BYTES,
    RenderReviewFeedLease,
    check_fsl_and_egress_firewall,
    evaluate_gpu_and_thermal_budget,
    index_local_media_shots,
    scrub_review_note,
)


class RenderReviewFeedAndFslGuardTests(unittest.TestCase):
    def _valid_lease(self, root: str, **overrides: object) -> RenderReviewFeedLease:
        params: dict[str, object] = {
            "lease_id": "lease-rae-01",
            "workspace_root": root,
            "review_nodes": ("desktop", "mobile"),
            "desktop_alias": "desktop",
            "expires_at_ms": int(time.time() * 1000) + 60_000,
        }
        params.update(overrides)
        return RenderReviewFeedLease(**params)  # type: ignore[arg-type]

    def test_single_approval_lease_enforces_adr003_and_vram_cap(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        now = 1_700_000_000_000
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o700)
            self._valid_lease(td, expires_at_ms=now + 1).validate(now_ms=now)
            self._valid_lease(td, desktop_alias="workstation", vram_cap_mib=MAX_SHARED_VRAM_MIB, expires_at_ms=now + 1).validate(now_ms=now)

            for bad_kwargs in (
                {"approvals_consumed": 0},
                {"approvals_consumed": 2},
                {"approvals_consumed": True},
                {"mid_run_approval_policy": "PROMPT"},
                {"post_run_approval_policy": "PROMPT"},
                {"vram_cap_mib": MAX_SHARED_VRAM_MIB + 1},
                {"vram_cap_mib": 0},
                {"vram_cap_mib": -1},
                {"vram_cap_mib": True},
                {"expires_at_ms": now},
                {"expires_at_ms": now - 1},
            ):
                with self.subTest(bad=bad_kwargs), self.assertRaises(PermissionError):
                    self._valid_lease(td, **bad_kwargs).validate(now_ms=now)

            with self.assertRaises(ValueError):
                self._valid_lease(td).validate(now_ms=True)  # type: ignore[arg-type]

            for bad_val_kwargs in (
                {"lease_id": "  "},
                {"lease_id": "bad\x00id"},
                {"workspace_root": ""},
                {"workspace_root": "/tmp/\x00bad"},
                {"review_nodes": ()},
                {"review_nodes": ("tablet",)},
                {"review_nodes": ([],)},
                {"review_nodes": ("desktop", "desktop")},
                {"review_nodes": {"desktop": "x"}},
                {"desktop_alias": "invalid"},
                {"max_rounds": 0},
                {"max_rounds": 101},
                {"max_rounds": True},
            ):
                with self.subTest(bad=bad_val_kwargs), self.assertRaises(ValueError):
                    self._valid_lease(td, **bad_val_kwargs).validate(now_ms=now)

    def test_firewall_blocks_fsl_raea_io_cloud_and_sa1_weights(self) -> None:
        self.assertTrue(check_fsl_and_egress_firewall({"engine": "chaos-cut", "audio": "earshot-mit", "tag": "usa-1.0"})["ok"])
        for payload in (
            "shinyobjectz/raea",
            "shinyobjectz\\/raea",
            "shinyobjectz\uff3c/raea",
            "shinyobjectz//raea",
            {"repo": r"shinyobjectz\raea"},
            "https://raea.io/install",
            "https://raea%2eio/install",
            "https://raea%252eio/install",
            "raea%2525252eio",
            "raea%5cu002eio",
            "raea%\u200b2eio",
            "raea\uff052eio",
            "ra\u200bea.io",
            "ｒａｅａ．ｉｏ",
            '{"url": "raea\\u002eio"}',
            {"url": r"raea\u002eio"},
            "fsl\u00ad-1.1-alv2",
            "fsl\u20111.1",
            "fsl\u20131.1-alv2",
            "stable-audio-open",
            "~/.claude/skills/raea",
            ".claude\\skills\\raea",
            {"path": r".claude\skills\raea"},
            {"license": "FSL-1.1-ALv2"},
            ["SA-1.0"],
            "cloudflare-library-proxy",
            "CC-BY-NC-4.0",
            "raea  bug --upload",
            "raea\tmake\nsao",
            b"raea.io",
            {"blob": b"shinyobjectz/raea"},
            {b"raea.io": 1},
            "raea%" + "25" * 10 + "2eio",
        ):
            with self.subTest(payload=payload), self.assertRaises(PermissionError):
                check_fsl_and_egress_firewall(payload)

    def test_gpu_vram_and_thermal_thresholds(self) -> None:
        self.assertEqual(evaluate_gpu_and_thermal_budget(3200, 74.0), "OK")
        self.assertEqual(evaluate_gpu_and_thermal_budget(4740, 89.9), "OK")
        self.assertEqual(evaluate_gpu_and_thermal_budget(4740, 90.0), "THROTTLE")
        self.assertEqual(evaluate_gpu_and_thermal_budget(4740, 91.5), "THROTTLE")
        with self.assertRaises(RuntimeError):
            evaluate_gpu_and_thermal_budget(4800, 70.0)
        with self.assertRaises(RuntimeError):
            evaluate_gpu_and_thermal_budget(3000, 95.0)
        with self.assertRaises(RuntimeError):
            evaluate_gpu_and_thermal_budget(3000, 95.5)
        for bad_vram, bad_temp in (
            (-1, 50.0),
            (True, 50.0),
            (1000, -1.0),
            (1000, float("nan")),
            (1000, float("inf")),
            (1000, 10**400),
            (1000, True),
        ):
            with self.subTest(vram=bad_vram, temp=bad_temp), self.assertRaises(ValueError):
                evaluate_gpu_and_thermal_budget(bad_vram, bad_temp)

    def test_review_note_scrubber_strips_ansi_tokens_and_paths(self) -> None:
        # assert-justified: replaced single-offset check with full range(2032, 2049) sweep for all partial [REDACTED_ cuts
        raw = (
            "\x1b[31mFix\x1b[0m \x9b32mtitle\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 "
            "\x9d8;;https://evil2.example\x9copen \x90qsecret_dcs\x9cend "
            "\x1bPqsecret_dcs2\x9cend "
            "\u202euser@\u200bexample.com in /home/example/clip.mp4 and /Home/example/b.mp4 "
            "and c:\\users\\example\\clip.mp4 "
            "Bearer AbCdEfGhIjKl+LEAKED_TAIL/123= "
            "gh" + "p_\u200b" + "Z" * 20 + " "
            "Authorization: Basic dXNlcjpwYXNz "
            "Authorization: Digest username=\"u\" "
            "sk-" + "ant-0123456789abcdefghij"
        )
        out = scrub_review_note(raw)
        for bad in ("\x1b", "\x9b", "\x9d", "\x90", "\u202e", "\u200b", "evil.example", "evil2.example", "secret_dcs", "LEAKED_TAIL", "Z" * 20, "dXNlcjpwYXNz", "username=", "0123456789abcdefghij"):
            self.assertNotIn(bad, out)
        self.assertIn("[REDACTED_EMAIL]", out)
        self.assertEqual(out.count("[REDACTED_PATH]"), 3)
        self.assertEqual(out.count("[REDACTED_TOKEN]"), 5)

        unterminated = scrub_review_note("\x1b]8;;https://evil.example" + "a" * 16_384)
        self.assertEqual(unterminated, "")

        padded_tok = scrub_review_note("\x1b[0m" * 4091 + "x" + "gh" + "p_" + "A" * 20)
        self.assertEqual(padded_tok, "x[REDACTED_TOKEN]")

        t0 = time.monotonic()
        scrub_review_note("a" * 20_000 + "!")
        self.assertLess(time.monotonic() - t0, 1.0)

        for pad in range(2032, 2049):
            clipped = scrub_review_note("x" * pad + " Bearer AbCdEfGhIjKl+1234=")
            self.assertLessEqual(len(clipped), 2048)
            self.assertFalse(clipped.endswith("[REDACTED_TO"))
            tail_open = clipped.rfind("[")
            if tail_open >= 0:
                self.assertIn("]", clipped[tail_open:], f"pad={pad} clipped={clipped[-20:]!r}")

    def test_local_shot_indexing_enforces_0700_nofollow_and_0600_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o700)
            clip = Path(td) / "take_v1.bin"
            payload = b"frame-data-v1"
            clip.write_bytes(payload)
            idx_path = index_local_media_shots(self._valid_lease(td), ["take_v1.bin"])
            self.assertEqual(stat.S_IMODE(os.lstat(idx_path).st_mode), 0o600)
            parsed = json.loads(idx_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["lease_id"], "lease-rae-01")
            self.assertEqual(len(parsed["shots"]), 1)
            self.assertEqual(parsed["shots"][0]["sha256"], hashlib.sha256(payload).hexdigest())

            sym = Path(td) / "link.bin"
            sym.symlink_to(clip)
            with self.assertRaises(PermissionError):
                index_local_media_shots(self._valid_lease(td), ["link.bin"])

            dangling = Path(td) / "dangling.bin"
            dangling.symlink_to(Path(td) / "nonexistent.bin")
            with self.assertRaises(PermissionError):
                index_local_media_shots(self._valid_lease(td), ["dangling.bin"])

            real_dir = Path(td) / "sub"
            real_dir.mkdir()
            (real_dir / "ok.bin").write_bytes(b"ok")
            sym_dir = Path(td) / "symdir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(PermissionError):
                index_local_media_shots(self._valid_lease(td), ["symdir/ok.bin"])

            if hasattr(os, "mkfifo"):
                fifo = Path(td) / "pipe.bin"
                os.mkfifo(fifo)
                with self.assertRaises(PermissionError):
                    index_local_media_shots(self._valid_lease(td), ["pipe.bin"])

            big = Path(td) / "big.bin"
            with big.open("wb") as fh:
                fh.truncate(MAX_SHOT_INDEX_FILE_BYTES + 1)
            with self.assertRaises(ValueError):
                index_local_media_shots(self._valid_lease(td), ["big.bin"])

            for unsafe in (
                "",
                "../outside.bin",
                "/abs.bin",
                "sub\\ok.bin",
                "C:clip.bin",
                "sub/../take_v1.bin",
                "sub/./ok.bin",
                "sub//ok.bin",
                "sub/.",
                "take_v1.bin/",
            ):
                with self.subTest(unsafe=unsafe), self.assertRaises(PermissionError):
                    index_local_media_shots(self._valid_lease(td), [unsafe])

            with self.assertRaises(ValueError):
                index_local_media_shots(self._valid_lease(td), "take_v1.bin")  # type: ignore[arg-type]

            with self.assertRaises(ValueError):
                index_local_media_shots(self._valid_lease(td), ["take_v1.bin", "take_v1.bin"])

            with self.assertRaises(FileNotFoundError):
                index_local_media_shots(self._valid_lease(td), ["missing.bin"])

            with self.assertRaises(PermissionError):
                index_local_media_shots(self._valid_lease(td), ["sub"])

            idx_path.unlink()
            idx_path.symlink_to(clip)
            with self.assertRaises(PermissionError):
                index_local_media_shots(self._valid_lease(td), ["take_v1.bin"])

            for bad_mode in (0o755, 0o710, 0o701, 0o2700):
                os.chmod(td, bad_mode)
                with self.subTest(mode=oct(bad_mode)), self.assertRaises(PermissionError):
                    index_local_media_shots(self._valid_lease(td), ["take_v1.bin"])


if __name__ == "__main__":
    unittest.main()
