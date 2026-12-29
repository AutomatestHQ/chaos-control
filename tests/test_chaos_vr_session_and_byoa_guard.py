# SPDX-License-Identifier: MIT
from __future__ import annotations

import math
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.chaos_vr_session_and_byoa_guard import (
    HOST_DECK_AUTO_WALK_BLOCKED_WORLDS,
    HOST_DECK_FORBIDDEN_PERMISSIONS,
    HOST_DECK_LIBRARY_TABS,
    HOST_DECK_NEW_PERMISSIONS_ALLOWED,
    HOST_DECK_PAGE1_ACTIONS,
    HOST_DECK_PAGES,
    HOST_DECK_PILLARS,
    HOST_DECK_REST_MODES,
    HOST_DECK_SEEK_STEP_MS,
    HOST_DECK_STEREO_MODES,
    HOST_DECK_TRANSPORT_ACTIONS,
    LEASED_DAD_COPILOT_OPS,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    PHASE0_READONLY_VR_OPS,
    POST_RUN_APPROVALS_ALLOWED,
    assert_byoa_pack_strictly_local,
    authorize_dad_copilot_vr_op,
    validate_host_vr_deck_action,
    validate_host_vr_deck_telemetry,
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


class _SneakyDict(dict):
    def __contains__(self, key: object) -> bool:
        return False


class _SneakyList(list):
    def __len__(self) -> int:
        return 0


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

    def test_deck_constants_and_disjoint_ops(self) -> None:
        self.assertEqual(HOST_DECK_PAGES, (0, 1))
        self.assertEqual(HOST_DECK_PILLARS, frozenset({"LOOK", "EXPERIENCE", "CINEMA"}))
        self.assertEqual(HOST_DECK_LIBRARY_TABS, frozenset({"WORLDS", "RIDES", "MOVIES"}))
        self.assertEqual(HOST_DECK_SEEK_STEP_MS, 15_000)
        self.assertEqual(HOST_DECK_NEW_PERMISSIONS_ALLOWED, 0)
        self.assertIn("android.permission.RECORD_AUDIO", HOST_DECK_FORBIDDEN_PERMISSIONS)
        self.assertEqual(len(HOST_DECK_FORBIDDEN_PERMISSIONS), 9)
        self.assertEqual(
            HOST_DECK_STEREO_MODES,
            frozenset({
                "REALTIME_2D_TO_3D",
                "FULL_SBS",
                "HALF_SBS",
                "FULL_OU",
                "HALF_OU",
                "ANAGLYPH_RC",
                "VR180_SBS",
                "VR360_MONO",
                "VR360_OU",
                "VR360_SBS",
                "FLAT_2D",
            }),
        )
        self.assertEqual(
            HOST_DECK_AUTO_WALK_BLOCKED_WORLDS,
            frozenset({
                "10-emerald-sky-coaster",
                "01-caliber-obsidian-cinema",
                "experience-360-player",
                "09-zen-lantern-courtyard",
            }),
        )
        self.assertEqual(HOST_DECK_REST_MODES, frozenset({"ACTIVE", "REST_BREAK_20S", "SESSION_CAP_REACHED"}))
        self.assertEqual(HOST_DECK_TRANSPORT_ACTIONS, frozenset({"PLAY_PAUSE", "SEEK_BACK_15S", "SEEK_FWD_15S"}))
        self.assertTrue(
            {
                "LOOK",
                "EXPERIENCE",
                "CINEMA",
                "HALL_FULL_3D",
                "AUTO_WALK",
                "STEREO_MODE",
                "RECLINE",
                "RECENTER",
                "PLAY_PAUSE",
                "SEEK_BACK_15S",
                "SEEK_FWD_15S",
                "EXIT_VR",
            }.issubset(HOST_DECK_PAGE1_ACTIONS)
        )
        self.assertIn("vr.deck_state", PHASE0_READONLY_VR_OPS)
        self.assertFalse(PHASE0_READONLY_VR_OPS & LEASED_DAD_COPILOT_OPS)

    def test_deck_telemetry_valid_and_safety_guards(self) -> None:
        base = {
            "page": 0,
            "active_pillar": "LOOK",
            "immersive_fullscreen": False,
            "auto_walk_enabled": True,
            "stereo_mode": "REALTIME_2D_TO_3D",
            "recline_enabled": True,  # Saved preference may stay true while isolated to CINEMA in IMU.
            "cinema_playing": False,
            "library_tab": "WORLDS",
            "library_page": 0,
            "library_page_count": 2,
            "world_count": 10,
            "ride_count": 10,
            "movie_count": 3,
            "ipd_mm": 54.0,
            "parallax_deg": 1.0,
            "audio_cap_dba": 82,
        }
        res = validate_host_vr_deck_telemetry(base)
        self.assertTrue(res["ok"])
        self.assertEqual(res["approvals_consumed"], 0)
        self.assertEqual(res["max_approvals"], 1)
        self.assertEqual(res["new_permissions"], 0)
        self.assertEqual(res["audio_cap_dba"], 82.0)

        p2 = validate_host_vr_deck_telemetry({**base, "page": 1, "active_pillar": "CINEMA", "auto_walk_enabled": False, "cinema_playing": True, "library_tab": "MOVIES", "library_page": 0, "library_page_count": 1, "movie_count": 3})
        self.assertEqual(p2["page"], 1)
        self.assertEqual(p2["library_tab"], "MOVIES")

        # Exact pagination on Page 2 (8 movies -> 1 page, 9 movies -> 2 pages) and lazy Page 1 default (0 movies, 1 page).
        self.assertEqual(
            validate_host_vr_deck_telemetry({**base, "page": 1, "library_tab": "MOVIES", "movie_count": 8, "library_page_count": 1, "library_page": 0})["library_page_count"],
            1,
        )
        self.assertEqual(
            validate_host_vr_deck_telemetry({**base, "page": 1, "library_tab": "MOVIES", "movie_count": 9, "library_page_count": 2, "library_page": 1})["library_page"],
            1,
        )
        self.assertEqual(
            validate_host_vr_deck_telemetry({**base, "page": 0, "library_tab": "MOVIES", "movie_count": 0, "library_page_count": 1, "library_page": 0})["movie_count"],
            0,
        )
        # Canonical -0.0 and exact lower/upper comfort boundaries.
        bounds_lo = validate_host_vr_deck_telemetry({**base, "ipd_mm": 50.0, "parallax_deg": -0.0, "audio_cap_dba": 50.0})
        self.assertEqual(bounds_lo["ipd_mm"], 50.0)
        self.assertEqual(math.copysign(1.0, bounds_lo["parallax_deg"]), 1.0)
        self.assertEqual(bounds_lo["audio_cap_dba"], 50.0)
        bounds_hi = validate_host_vr_deck_telemetry({**base, "ipd_mm": 70.0, "parallax_deg": 1.5, "audio_cap_dba": 82.0})
        self.assertEqual((bounds_hi["ipd_mm"], bounds_hi["parallax_deg"], bounds_hi["audio_cap_dba"]), (70.0, 1.5, 82.0))
        # Optional safety context allowed when safe.
        safe_ctx = validate_host_vr_deck_telemetry({**base, "active_world": "voxel-bastion", "rest_mode": "ACTIVE", "parent_drawer_open": False})
        self.assertEqual(safe_ctx["active_world"], "voxel-bastion")
        self.assertEqual(safe_ctx["rest_mode"], "ACTIVE")
        self.assertFalse(safe_ctx["parent_drawer_open"])

        for bad_auto_walk in (
            {**base, "active_pillar": "CINEMA", "auto_walk_enabled": True},
            {**base, "active_pillar": "EXPERIENCE", "auto_walk_enabled": True},
            {**base, "active_pillar": "LOOK", "auto_walk_enabled": True, "cinema_playing": True},
            {**base, "active_world": "09-zen-lantern-courtyard", "auto_walk_enabled": True},
            {**base, "active_world": "10-emerald-sky-coaster", "auto_walk_enabled": True},
            {**base, "active_world": "01-caliber-obsidian-cinema", "auto_walk_enabled": True},
            {**base, "active_world": "experience-360-player", "auto_walk_enabled": True},
            {**base, "rest_mode": "REST_BREAK_20S", "auto_walk_enabled": True},
            {**base, "rest_mode": "SESSION_CAP_REACHED", "auto_walk_enabled": True},
            {**base, "parent_drawer_open": True, "auto_walk_enabled": True},
        ):
            with self.assertRaises(ValueError, msg=repr(bad_auto_walk)):
                validate_host_vr_deck_telemetry(bad_auto_walk)

        for bad_perm in (
            {**base, "new_permissions_requested": 1},
            {**base, "new_permissions_requested": -1},
            {**base, "requested_permissions": ["android.permission.RECORD_AUDIO"]},
            {**base, "requested_permissions": ("android.permission.CAMERA",)},
            {**base, "requested_permissions": [123]},
            {**base, "requested_permissions": [{"unhashable": 1}]},
        ):
            with self.assertRaises(PermissionError, msg=repr(bad_perm)) as ctx:
                validate_host_vr_deck_telemetry(bad_perm)
            self.assertIn("NEW_PERMISSION_FORBIDDEN", str(ctx.exception))

        sneaky_t = _SneakyDict(base, new_permissions_requested=1)
        missing_key = {k: v for k, v in base.items() if k != "stereo_mode"}
        for idx, bad_telem in enumerate((
            "not-a-mapping",
            sneaky_t,
            missing_key,
            {**base, "permissions": ["android.permission.RECORD_AUDIO"]},
            {**base, "requested_permission": "android.permission.CAMERA"},
            {**base, **{f"extra_key_{i}_" + "x" * 40: 1 for i in range(10)}},
            {**base, 123: "bad-key"},
            {**base, "page": -1},
            {**base, "page": 2},
            {**base, "page": True},
            {**base, "page": _EvilInt(0)},
            {**base, "active_pillar": "GAMES"},
            {**base, "active_pillar": " LOOK "},
            {**base, "active_pillar": _EvilStr("LOOK")},
            {**base, "library_tab": "SETTINGS"},
            {**base, "stereo_mode": "2D->3D"},
            {**base, "stereo_mode": "UNKNOWN"},
            {**base, "immersive_fullscreen": 1},
            {**base, "auto_walk_enabled": "yes"},
            {**base, "recline_enabled": 0},
            {**base, "cinema_playing": "false"},
            {**base, "library_page": -1},
            {**base, "library_page": 2},
            {**base, "library_page_count": 0},
            {**base, "page": 0, "library_tab": "MOVIES", "movie_count": 0, "library_page_count": 999, "library_page": 998},
            {**base, "page": 1, "library_tab": "MOVIES", "movie_count": 0, "library_page_count": 5, "library_page": 4},
            {**base, "page": 1, "library_tab": "MOVIES", "movie_count": 0, "library_page_count": 10**5000, "library_page": 0},
            {**base, "page": 1, "library_tab": "WORLDS", "world_count": 10, "library_page_count": 1, "library_page": 0},
            {**base, "page": 1, "library_tab": "RIDES", "ride_count": 10, "library_page_count": 1, "library_page": 0},
            {**base, "world_count": -1},
            {**base, "ride_count": -1},
            {**base, "movie_count": -1},
            {**base, "ipd_mm": 49.9},
            {**base, "ipd_mm": 75.0},
            {**base, "ipd_mm": _EvilFloat(54.0)},
            {**base, "parallax_deg": -0.1},
            {**base, "parallax_deg": 1.6},
            {**base, "audio_cap_dba": 49.9},
            {**base, "audio_cap_dba": 82.1},
            {**base, "audio_cap_dba": float("nan")},
            {**base, "audio_cap_dba": float("inf")},
            {**base, "audio_cap_dba": float("-inf")},
            {**base, "audio_cap_dba": 10**5000},
            {**base, "audio_cap_dba": -10**5000},
            {**base, "audio_cap_dba": True},
            {**base, "active_world": "../escape"},
            {**base, "active_world": "local:09-zen-lantern-courtyard"},
            {**base, "rest_mode": "SKIPPED"},
            {**base, "parent_drawer_open": "no"},
            {**base, "new_permissions_requested": False},
            {**base, "requested_permissions": _SneakyList(["android.permission.RECORD_AUDIO"])},
            {**base, "requested_permissions": "android.permission.RECORD_AUDIO"},
        )):
            with self.assertRaises(ValueError, msg=f"case-{idx}"):
                validate_host_vr_deck_telemetry(bad_telem)  # type: ignore[arg-type]
        with self.assertRaises(ValueError) as huge_pg:
            validate_host_vr_deck_telemetry({**base, "page": 1, "library_tab": "MOVIES", "movie_count": 0, "library_page_count": 10**5000, "library_page": 0})
        self.assertIn("INVALID_DECK_PAGINATION", str(huge_pg.exception))

    def test_deck_actions_phase0_and_leased_contracts(self) -> None:
        read = validate_host_vr_deck_action("vr.deck_state", None, phase="INVESTIGATE", has_valid_lease=False)
        self.assertEqual(read["approvals_consumed"], 0)
        self.assertEqual(read["new_permissions"], 0)

        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action("vr.switch_pillar", {"pillar": "CINEMA"}, phase="INVESTIGATE", has_valid_lease=True)
        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action("vr.exit_vr", {}, phase="EXECUTE_SILENTLY", has_valid_lease=False)

        self.assertEqual(
            validate_host_vr_deck_action("vr.exit_vr", {}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["approvals_consumed"],
            1,
        )
        self.assertEqual(
            validate_host_vr_deck_action("vr.recenter", None, phase="EXECUTE_SILENTLY", has_valid_lease=True)["approvals_consumed"],
            1,
        )

        for pillar in HOST_DECK_PILLARS:
            r = validate_host_vr_deck_action("vr.switch_pillar", {"pillar": pillar}, phase="EXECUTE_SILENTLY", has_valid_lease=True)
            self.assertEqual(r["approvals_consumed"], 1)
            self.assertEqual(r["payload"]["pillar"], pillar)

        self.assertEqual(
            validate_host_vr_deck_action("vr.media_transport", {"action": "SEEK_BACK_15S"}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"]["seek_step_ms"],
            -15_000,
        )
        self.assertEqual(
            validate_host_vr_deck_action("vr.media_transport", {"action": "SEEK_FWD_15S"}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"]["seek_step_ms"],
            15_000,
        )
        self.assertEqual(
            validate_host_vr_deck_action("vr.media_transport", {"action": "PLAY_PAUSE"}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"]["seek_step_ms"],
            0,
        )

        for tab in HOST_DECK_LIBRARY_TABS:
            t = validate_host_vr_deck_action("vr.select_library_tab", {"tab": tab}, phase="EXECUTE_SILENTLY", has_valid_lease=True)
            self.assertEqual(t["payload"]["tab"], tab)
        max_id = "a" * 128
        for ok_id in ("Toy Story 3D.mp4", "local:Toy Story 3D.mp4", "01-caliber-obsidian-cinema", max_id):
            item = validate_host_vr_deck_action(
                "vr.launch_library_item",
                {"tab": "MOVIES", "item_id": ok_id},
                phase="EXECUTE_SILENTLY",
                has_valid_lease=True,
            )
            self.assertEqual(item["payload"], {"tab": "MOVIES", "item_id": ok_id})

        exp = validate_host_vr_deck_action(
            "vr.switch_experience",
            {"experience_id": "10-emerald-sky-coaster"},
            phase="EXECUTE_SILENTLY",
            has_valid_lease=True,
        )
        self.assertEqual(exp["payload"], {"experience_id": "10-emerald-sky-coaster"})

        gpu = validate_host_vr_deck_action(
            "vr.launch_host_vivecraft",
            {
                "projected_vram_mib": 3070,
                "pauses_llama_coder": True,
                "prefer_gpusched": False,
                "rollback_trapped": True,
                "current_temp_c": 65.0,
            },
            phase="EXECUTE_SILENTLY",
            has_valid_lease=True,
        )
        self.assertEqual(gpu["payload"]["vram_mib"], 3070)
        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action(
                "vr.launch_host_vivecraft",
                {
                    "projected_vram_mib": 3070,
                    "pauses_llama_coder": True,
                    "prefer_gpusched": False,
                    "rollback_trapped": True,
                    "current_temp_c": 91.0,
                },
                phase="EXECUTE_SILENTLY",
                has_valid_lease=True,
            )
        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action(
                "vr.launch_host_vivecraft",
                {
                    "projected_vram_mib": 3070,
                    "pauses_llama_coder": True,
                    "prefer_gpusched": False,
                    "rollback_trapped": True,
                    "current_temp_c": 65.0,
                    "new_permissions_requested": 1,
                },
                phase="EXECUTE_SILENTLY",
                has_valid_lease=True,
            )
        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action("vr.launch_host_vivecraft", "not-a-dict", phase="INVESTIGATE", has_valid_lease=True)  # type: ignore[arg-type]

        for mode in HOST_DECK_STEREO_MODES:
            m = validate_host_vr_deck_action("vr.cycle_stereo_mode", {"stereo_mode": mode}, phase="EXECUTE_SILENTLY", has_valid_lease=True)
            self.assertEqual(m["payload"]["stereo_mode"], mode)
        self.assertEqual(
            validate_host_vr_deck_action("vr.cycle_stereo_mode", None, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"],
            {},
        )
        for toggle_op in ("vr.toggle_cinema_view", "vr.toggle_auto_walk", "vr.toggle_recline"):
            self.assertEqual(
                validate_host_vr_deck_action(toggle_op, {"enabled": True}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"],
                {"enabled": True},
            )
            self.assertEqual(
                validate_host_vr_deck_action(toggle_op, {}, phase="EXECUTE_SILENTLY", has_valid_lease=True)["payload"],
                {},
            )
        comfort = validate_host_vr_deck_action(
            "vr.pause_comfort",
            {"ipd_mm": 54, "parallax_deg": -0.0, "audio_cap_dba": 80},
            phase="EXECUTE_SILENTLY",
            has_valid_lease=True,
        )
        self.assertEqual(comfort["payload"], {"ipd_mm": 54.0, "parallax_deg": 0.0, "audio_cap_dba": 80.0})
        self.assertEqual(math.copysign(1.0, comfort["payload"]["parallax_deg"]), 1.0)

        with self.assertRaises(PermissionError):
            validate_host_vr_deck_action(
                "vr.deck_state",
                {"requested_permissions": ["android.permission.RECORD_AUDIO"]},
                phase="INVESTIGATE",
                has_valid_lease=False,
            )
        for op, bad_payload in (
            ("vr.switch_pillar", "bad"),
            ("vr.switch_pillar", None),
            ("vr.switch_pillar", {}),
            ("vr.switch_pillar", {"pillar": "GAMES"}),
            ("vr.switch_pillar", _SneakyDict(pillar="CINEMA")),
            ("vr.media_transport", None),
            ("vr.media_transport", {"action": "SEEK_60S"}),
            ("vr.media_transport", {"action": "PLAY_PAUSE", "seek_step_ms": 999999}),
            ("vr.select_library_tab", {}),
            ("vr.select_library_tab", {"tab": "AUDIO"}),
            ("vr.cycle_stereo_mode", {"stereo_mode": "2D->3D"}),
            ("vr.deck_state", {"shell": "id"}),
            ("vr.exit_vr", {"permissions": ["android.permission.RECORD_AUDIO"]}),
            ("vr.switch_experience", {"experience_id": "../evil"}),
            ("vr.switch_experience", {"experience_id": "local:10-emerald-sky-coaster"}),
            ("vr.switch_experience", {}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "rollback_trapped": True}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "pauses_llama_coder": False, "prefer_gpusched": True, "rollback_trapped": True}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "prefer_gpusched": False, "rollback_trapped": True, "current_temp_c": 65.0}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "pauses_llama_coder": True, "prefer_gpusched": False, "rollback_trapped": True, "current_temp_c": _EvilFloat(150.0)}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 99999, "pauses_llama_coder": False, "prefer_gpusched": True, "rollback_trapped": False, "current_temp_c": 65.0}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "pauses_llama_coder": True, "prefer_gpusched": True, "rollback_trapped": True, "current_temp_c": 65.0}),
            ("vr.launch_host_vivecraft", {"projected_vram_mib": 3070, "pauses_llama_coder": False, "prefer_gpusched": True, "rollback_trapped": False, "current_temp_c": 65.0}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": "local:movie.mp4"}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": ""}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": "."}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": ".."}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": "../evil"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local: foo.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:.hidden"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:foo."}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:."}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:.."}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:a/../b.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:a\\b.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:a%20b.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:../evil.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:http://evil/a.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "local:a:b.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "https://evil/a.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "%2e%2e%2fetc%2fpasswd"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "movie.mp4?redirect=evil"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "movie.mp4#frag"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "a;id"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "caf\u00e9.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": "a\x00b.mp4"}),
            ("vr.launch_library_item", {"tab": "MOVIES", "item_id": " movie.mp4 "}),
            ("vr.launch_library_item", {"tab": "WORLDS", "item_id": "a" * 129}),
            ("vr.toggle_auto_walk", {"enabled": "true"}),
            ("vr.pause_comfort", {"ipd_mm": 49.0}),
            ("vr.pause_comfort", {"parallax_deg": float("nan")}),
            ("vr.pause_comfort", {"audio_cap_dba": True}),
            ("vr.pause_comfort", {"audio_cap_dba": 95}),
        ):
            with self.assertRaises(ValueError, msg=f"{op}:{bad_payload!r}"):
                validate_host_vr_deck_action(op, bad_payload, phase="EXECUTE_SILENTLY", has_valid_lease=True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
