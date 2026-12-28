# SPDX-License-Identifier: MIT
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.chaos_vr_session_and_byoa_guard import (
    LEASED_DAD_COPILOT_OPS,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    PHASE0_READONLY_VR_OPS,
    POST_RUN_APPROVALS_ALLOWED,
    assert_byoa_pack_strictly_local,
    authorize_dad_copilot_vr_op,
    validate_host_vr_gpu_job,
)


class _EvilInt(int):
    def __le__(self, other: object) -> bool:
        return False

    def __gt__(self, other: object) -> bool:
        return False

    def __ge__(self, other: object) -> bool:
        return False


class _EvilFloat(float):
    def __ge__(self, other: object) -> bool:
        return False


class _EvilStr(str):
    def lower(self) -> str:
        return "safe.cvrmc"

    def upper(self) -> str:
        return "EXECUTE_SILENTLY"

    def strip(self, chars: str | None = None) -> str:
        return self

    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("vr.spectator_peek")


class ChaosVrSessionAndByoaGuardTests(unittest.TestCase):
    def test_single_approval_law_constant(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

    def test_rejects_prefer_gpusched_true_when_pausing_llama(self) -> None:
        with self.assertRaises(ValueError):
            validate_host_vr_gpu_job(
                {"projected_vram_mib": 3100, "pauses_llama_coder": True, "prefer_gpusched": True, "rollback_trapped": True}
            )
        with self.assertRaises(ValueError):
            validate_host_vr_gpu_job(
                {"projected_vram_mib": 3100, "pauses_llama_coder": True, "rollback_trapped": True}
            )
        with self.assertRaises(ValueError):
            validate_host_vr_gpu_job(
                {"projected_vram_mib": 3100, "pauses_llama_coder": True, "prefer_gpusched": False, "rollback_trapped": False}
            )
        with self.assertRaises(ValueError):
            validate_host_vr_gpu_job(
                {"projected_vram_mib": 3100, "pauses_llama_coder": "false", "prefer_gpusched": False, "rollback_trapped": True}  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            validate_host_vr_gpu_job("not-a-mapping")  # type: ignore[arg-type]

    def test_accepts_valid_vivecraft_gpu_job_under_4740_mib(self) -> None:
        res = validate_host_vr_gpu_job(
            {"projected_vram_mib": 3070, "pauses_llama_coder": True, "prefer_gpusched": False, "rollback_trapped": True}
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["pauses_llama_coder"])
        self.assertFalse(res["prefer_gpusched"])
        self.assertTrue(res["rollback_trapped"])
        self.assertEqual(res["max_approvals"], 1)
        self.assertEqual(res["mid_run_approvals"], 0)
        self.assertEqual(res["post_run_approvals"], 0)
        self.assertEqual(res["vram_mib"], 3070)
        edge = validate_host_vr_gpu_job(
            {"projected_vram_mib": 4740, "pauses_llama_coder": False, "prefer_gpusched": True, "rollback_trapped": True},
            current_temp_c=89.9,
        )
        self.assertTrue(edge["ok"])

    def test_rejects_thermal_and_vram_exceedance(self) -> None:
        for bad_temp in (90, 90.0, 91.5, 10**400, 10**5000):
            with self.assertRaises(PermissionError, msg=type(bad_temp).__name__) as ctx:
                validate_host_vr_gpu_job({"projected_vram_mib": 2500, "rollback_trapped": True}, current_temp_c=bad_temp)
            self.assertIn("HOST_THERMAL_GATE_TRIPPED", str(ctx.exception))
        for bad_reading in (float("nan"), float("inf"), float("-inf"), True, -1, -100.0, -10**5000, _EvilFloat(150.0), _EvilInt(150)):
            with self.assertRaises(ValueError, msg=type(bad_reading).__name__) as ctx:
                validate_host_vr_gpu_job({"projected_vram_mib": 2500, "rollback_trapped": True}, current_temp_c=bad_reading)
            self.assertIn("INVALID_THERMAL_READING", str(ctx.exception))
        for bad_vram in (0, -1, 4741, 4900, 10**5000, True, 3070.5, "3000", None, _EvilInt(999999)):
            with self.assertRaises(ValueError, msg=type(bad_vram).__name__) as ctx:
                validate_host_vr_gpu_job({"projected_vram_mib": bad_vram, "rollback_trapped": True})
            self.assertIn("VRAM_BUDGET_EXCEEDED", str(ctx.exception))

    def test_blocks_remote_and_git_byoa_paths(self) -> None:
        remote_cases = [
            "http://example.com/leak.cvrmc",
            "https://example.com/leak.cvrmc",
            "s3://bucket/leak.cvrmc",
            "s3:bucket/leak.cvrmc",
            "gs://bucket/leak.cvrmc",
            "gdrive:folder/leak.cvrmc",
            "ftp://host/leak.cvrmc",
            "sftp://host/leak.cvrmc",
            "file:///tmp/leak.cvrmc",
            "file:/tmp/leak.cvrmc",
            "f\u0130le://a.invalid/x.cvrmc",
            "ftp:/h/leak.cvrmc",
            "http:a.invalid/leak.cvrmc",
            "https:a.invalid/leak.cvrmc",
            "sftp:h/leak.cvrmc",
            "scp:h:leak.cvrmc",
            "az:c/leak.cvrmc",
            "r2:b/leak.cvrmc",
            "b2:b/leak.cvrmc",
            "myremote:b/leak.cvrmc",
            "my_r:b/x.cvrmc",
            "my\uff3fr:b/x.cvrmc",
            "a_b:c.cvrmc",
            "h:x.cvrmc",
            "\uff48:x.cvrmc",
            "9.8.7.6:/x.cvrmc",
            "1a:x.cvrmc",
            ":s3,provider=AWS:b/x.cvrmc",
            ":a:b/x.cvrmc",
            "\uff1aa:b/x.cvrmc",
            "::m/x.cvrmc",
            "h::mod/leak.cvrmc",
            "data:text/plain;base64,QQ==",
            "rclone:remote/leak.cvrmc",
            "user@host:leak.cvrmc",
            "u+t@h:leak.cvrmc",
            "u@my_h:leak.cvrmc",
            "u v@a:x.cvrmc",
            "u@[2001:db8::1]:leak.cvrmc",
            "[2001:db8::1]:leak.cvrmc",
            "[fe80:0:0:0:0:0:0:1%eth0]:x.cvrmc",
            "[0:0:0:0:0:ffff:9.8.7.6]:x.cvrmc",
            "[myhost.example]:x.cvrmc",
            "[my_host]:x.cvrmc",
            "\u0445\u043e\u0441\u0442:x.cvrmc",
            ".a:x.cvrmc",
            "http:\\\\a.invalid\\leak.cvrmc",
            "//server/share/leak.cvrmc",
            "\\\\server\\share\\leak.cvrmc",
            "/\\srv/share/leak.cvrmc",
            "\\/srv/share/leak.cvrmc",
            "\uff48\uff54\uff54\uff50\uff53://a.invalid/x.cvrmc",
            "u\uff20h:x.cvrmc",
        ]
        if os.name != "nt":
            remote_cases.append("h:/srv/x.cvrmc")
        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as non_git_td:
            os.chdir(non_git_td)
            try:
                for bad_uri in remote_cases:
                    with self.assertRaises(PermissionError, msg=bad_uri) as ctx:
                        assert_byoa_pack_strictly_local(bad_uri)
                    self.assertIn("COPPA_BYOA_EGRESS_FORBIDDEN", str(ctx.exception), msg=bad_uri)
            finally:
                os.chdir(old_cwd)
        for invalid in (
            "",
            "   ",
            "a\x00b.cvrmc",
            "a\nb.cvrmc",
            "a\tb.cvrmc",
            "a\x85b.cvrmc",
            "a\u2028b.cvrmc",
            "a\u2029b.cvrmc",
            "a\u202eb.cvrmc",
            "\u200bhttps://a.invalid/x.cvrmc",
            "\ufeffs3://b/x.cvrmc",
            "ht\u200btps://a.invalid/x.cvrmc",
            _EvilStr("https://example.com/leak.cvrmc"),
            "~no_such_user_999/x.cvrmc",
            None,
        ):
            with self.assertRaises(ValueError, msg=repr(invalid)):
                assert_byoa_pack_strictly_local(invalid)  # type: ignore[arg-type]
        with mock.patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
            with self.assertRaises(ValueError):
                assert_byoa_pack_strictly_local("/tmp/loop.cvrmc")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(repo / "pack.cvrmc"))
            wt = Path(td) / "worktree"
            wt.mkdir()
            (wt / ".git").write_text("gitdir: /nonexistent\n", encoding="utf-8")
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(wt / "nested" / "pack.cvrmc"))
            dangling = Path(td) / "dangling"
            dangling.mkdir()
            os.symlink("/nonexistent/.git", dangling / ".git")
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(dangling / "pack.cvrmc"))
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(Path(td) / "future" / ".git" / "pack.cvrmc"))
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(Path(td) / "future" / ".GIT" / "pack.cvrmc"))
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(Path(td) / "future" / "\uff0egit" / "pack.cvrmc"))
            # Symlink escape from inside repo/.git pointing outside must still be rejected.
            ext_dir = Path(td) / "ext_gitdir"
            ext_dir.mkdir()
            with mock.patch.object(Path, "resolve", return_value=ext_dir / "pack.cvrmc"):
                with self.assertRaises(PermissionError):
                    assert_byoa_pack_strictly_local(str(repo / ".git" / "pack.cvrmc"))
            # Bare git repository (HEAD + objects + refs) and reftable variant must be rejected.
            bare = Path(td) / "bare.git"
            (bare / "objects").mkdir(parents=True)
            (bare / "refs").mkdir()
            (bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(bare / "pack.cvrmc"))
            bare_rt = Path(td) / "bare_rt.git"
            (bare_rt / "objects").mkdir(parents=True)
            (bare_rt / "reftable").mkdir()
            (bare_rt / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            with self.assertRaises(PermissionError):
                assert_byoa_pack_strictly_local(str(bare_rt / "pack.cvrmc"))

    def test_allows_local_non_git_byoa_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = assert_byoa_pack_strictly_local(str(Path(td) / "official.cvrmc"))
            self.assertTrue(p.is_absolute())
            self.assertTrue(str(p).endswith("official.cvrmc"))
            if os.name != "nt":
                # Allowed POSIX filenames with colons outside the first segment.
                p_colon = assert_byoa_pack_strictly_local(str(Path(td) / "a:b" / "official.cvrmc"))
                self.assertTrue(str(p_colon).endswith("official.cvrmc"))

    def test_phase0_allows_spectator_peek_and_blocks_mutations(self) -> None:
        for ro_op in PHASE0_READONLY_VR_OPS:
            ok = authorize_dad_copilot_vr_op(ro_op, phase="INVESTIGATE", has_valid_lease=False)
            self.assertEqual(ok["approvals_consumed"], 0)
            self.assertEqual(ok["max_approvals"], 1)
        for mut_op in LEASED_DAD_COPILOT_OPS:
            with self.assertRaises(PermissionError, msg=mut_op):
                authorize_dad_copilot_vr_op(mut_op, phase="INVESTIGATE", has_valid_lease=True)
        with self.assertRaises(PermissionError):
            authorize_dad_copilot_vr_op("vr.unknown", phase="INVESTIGATE", has_valid_lease=False)
        for bad_phase in ("", "BYPASS", "APPROVE_ONCE", "execute_s\u0131lently", "  execute_silently  ", "  execute_silently\n", _EvilStr("BYPASS")):
            with self.assertRaises(ValueError, msg=repr(bad_phase)):
                authorize_dad_copilot_vr_op("vr.recenter", phase=bad_phase, has_valid_lease=True)
        for bad_op in (123, "  vr.recenter  ", "  vr.recenter\t\n", _EvilStr("vr.launch_host_vivecraft")):
            with self.assertRaises(ValueError, msg=repr(bad_op)):
                authorize_dad_copilot_vr_op(bad_op, phase="INVESTIGATE", has_valid_lease=False)  # type: ignore[arg-type]

    def test_phase2_requires_valid_single_approval_lease(self) -> None:
        for ro_op in PHASE0_READONLY_VR_OPS:
            ok = authorize_dad_copilot_vr_op(ro_op, phase="EXECUTE_SILENTLY", has_valid_lease=False)
            self.assertEqual(ok["approvals_consumed"], 0)
            self.assertEqual(ok["max_approvals"], 1)
        for mut_op in LEASED_DAD_COPILOT_OPS:
            for bad_lease in (False, None, 1, "true"):
                with self.assertRaises(PermissionError, msg=f"{mut_op}:{bad_lease!r}"):
                    authorize_dad_copilot_vr_op(mut_op, phase="EXECUTE_SILENTLY", has_valid_lease=bad_lease)  # type: ignore[arg-type]
            ok = authorize_dad_copilot_vr_op(mut_op, phase="EXECUTE_SILENTLY", has_valid_lease=True)
            self.assertEqual(ok["approvals_consumed"], 1)
            self.assertEqual(ok["max_approvals"], 1)
        for bad_op in ("vr.unknown", "VR.RECENTER"):
            with self.assertRaises(ValueError, msg=bad_op):
                authorize_dad_copilot_vr_op(bad_op, phase="EXECUTE_SILENTLY", has_valid_lease=True)


if __name__ == "__main__":
    unittest.main()
