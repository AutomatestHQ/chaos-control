"""Deterministic unittest suite for voice_worker_and_mcp_guard ([VST-CTL-E1])."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from core import voice_worker_and_mcp_guard as vwg


class VoiceWorkerAndMcpGuardTests(unittest.TestCase):
    def test_single_approval_lease_and_disconnect_abort_contract(self) -> None:
        lease = vwg.mint_voice_batch_dub_lease(campaign_id="  dub-ep-01  ", job_ids=["job-1", "job-2"])
        self.assertEqual(lease.campaign_id, "dub-ep-01")
        self.assertEqual(lease.approvals_consumed, 1)
        self.assertEqual((lease.mid_run_approvals, lease.post_run_approvals), (0, 0))
        self.assertTrue(lease.cancel_on_disconnect)
        self.assertFalse(lease.persist_aborted_take)
        self.assertTrue(lease.verify())
        lease2 = vwg.mint_voice_batch_dub_lease(campaign_id="dub-ep-01", job_ids=["job-1", "job-2"])
        self.assertEqual(lease.plan_digest_sha256, lease2.plan_digest_sha256)
        for bad_req in (2, True):
            with self.assertRaises(PermissionError):
                vwg.mint_voice_batch_dub_lease(
                    campaign_id="dub-ep-01",
                    job_ids=["job-1"],
                    approvals_requested=bad_req,  # type: ignore[arg-type]
                )
        with self.assertRaises(ValueError):
            vwg.mint_voice_batch_dub_lease(campaign_id="dub-ep-01", job_ids=[None])  # type: ignore[list-item]
        with self.assertRaises(PermissionError):
            vwg.VoiceBatchDubLease(
                campaign_id="dub-ep-01",
                job_ids=("job-1",),
                approvals_consumed=1,
                mid_run_approvals=0,
                post_run_approvals=0,
                cancel_on_disconnect=True,
                persist_aborted_take=False,
                plan_digest_sha256="0" * 64,
            )

    def test_lan_pin_wildcard_cors_truthiness_and_proxy_admin_firewall(self) -> None:
        ok = vwg.validate_voice_service_exposure(bind_host="127.0.0.1")
        self.assertTrue(ok["allowed"])
        ok_v6 = vwg.validate_voice_service_exposure(bind_host="[::1]")
        self.assertTrue(ok_v6["allowed"])

        for bad_cors in ("*", "https://example.com, *", "https://*.example.com", '"null"', "https://a.example null", "https://a.example\r\nX: 1", "https://a.example\x00", ["*"]):
            res = vwg.validate_voice_service_exposure(bind_host="127.0.0.1", cors_allow_origin=bad_cors)  # type: ignore[arg-type]
            self.assertFalse(res["allowed"], msg=repr(bad_cors))
            self.assertIn(vwg.WILDCARD_CORS_TTS_SERVER_FORBIDDEN, res["violations"])

        bad = vwg.validate_voice_service_exposure(
            bind_host="0.0.0.0",
            tls_or_mtls_active="false",  # type: ignore[arg-type]
            has_spki_or_session_ticket="false",  # type: ignore[arg-type]
            lan_pin_header_enabled=True,
            cors_allow_origin="https://example.com, *",
            trusts_unverified_x_forwarded_for_admin=True,
        )
        self.assertFalse(bad["allowed"])
        self.assertIn(vwg.CLEARTEXT_LAN_PIN_FORBIDDEN, bad["violations"])
        self.assertIn(vwg.WILDCARD_CORS_TTS_SERVER_FORBIDDEN, bad["violations"])
        self.assertIn(vwg.UNAUTHENTICATED_PROXY_ADMIN_BYPASS_FORBIDDEN, bad["violations"])
        self.assertIn("NON_LOOPBACK_VOICE_WORKER_REQUIRES_MTLS_SPKI", bad["violations"])

    def test_install_dir_wipe_guard_apfs_dangling_symlink_manifest_and_watermark(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            install_dir = root / "AppInstall"
            install_dir.mkdir()
            nested_data = install_dir / "user_voices"
            external_data = root / "voicestudio_data"
            external_data.mkdir()

            bad = vwg.validate_voice_storage_and_watch_dir(
                app_install_dir=install_dir, storage_dir=nested_data
            )
            self.assertFalse(bad["allowed"])
            self.assertIn(f"{vwg.STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN}:storage_dir", bad["violations"])

            with mock.patch.object(vwg.sys, "platform", "darwin"):
                bad_case = vwg.validate_voice_storage_and_watch_dir(
                    app_install_dir=install_dir,
                    storage_dir=str(root / "appinstall" / "user_voices"),
                )
                self.assertFalse(bad_case["allowed"])

            empty_bad = vwg.validate_voice_storage_and_watch_dir(
                app_install_dir=install_dir, storage_dir=""
            )
            self.assertFalse(empty_bad["allowed"])

            good = vwg.validate_voice_storage_and_watch_dir(
                app_install_dir=install_dir, storage_dir=external_data
            )
            self.assertTrue(good["allowed"])

            if os.name == "posix":
                dangling = root / "dangling_watch"
                dangling.symlink_to(root / "does_not_exist")
                bad_link = vwg.validate_voice_storage_and_watch_dir(
                    app_install_dir=install_dir,
                    storage_dir=external_data,
                    watch_dir=dangling,
                )
                self.assertFalse(bad_link["allowed"])
                self.assertIn(f"{vwg.UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN}:watch_dir", bad_link["violations"])

                # evil_link/../pwned.json must be rejected (POSIX O_NOFOLLOW bypass prevention)
                with tempfile.TemporaryDirectory() as victim:
                    vsub = Path(victim) / "sub"
                    vsub.mkdir()
                    evil_link = external_data / "evil_link"
                    evil_link.symlink_to(vsub)
                    with self.assertRaises(PermissionError):
                        vwg.write_resumable_dub_manifest_0600(evil_link / ".." / "pwned.json", {"ok": False})
                    self.assertFalse((Path(victim) / "pwned.json").exists())

            mpath = external_data / "resume_job_01.json"
            vwg.write_resumable_dub_manifest_0600(mpath, {"job_id": "job-01", "done_chapters": [0, 1]})
            if os.name == "posix":
                mode = stat.S_IMODE(os.lstat(mpath).st_mode)
                self.assertEqual(mode, 0o600)
            with self.assertRaises(ValueError):
                vwg.write_resumable_dub_manifest_0600(external_data / "bad.json", {"x": float("nan")})

        # Post-init mutation via object.__setattr__ must fail verify()
        lease_m = vwg.mint_voice_batch_dub_lease(campaign_id="c1", job_ids=["j1"])
        object.__setattr__(lease_m, "cancel_on_disconnect", False)
        self.assertFalse(lease_m.verify())

        # Extreme finite overflow age_s stays JSON-finite
        ev_ov = vwg.reconcile_progress_watermark(
            last_heartbeat_monotonic_s=-1e308, now_monotonic_s=1e308, worker_alive=True
        )
        self.assertTrue(ev_ov["evicted"])
        self.assertEqual(ev_ov["age_s"], -1.0)

        for kwargs in (
            {"last_heartbeat_monotonic_s": 10.0, "now_monotonic_s": 400.0, "worker_alive": True},
            {"last_heartbeat_monotonic_s": 500.0, "now_monotonic_s": 400.0, "worker_alive": True},
            {"last_heartbeat_monotonic_s": 10.0, "now_monotonic_s": 20.0, "worker_alive": "false"},
            {"last_heartbeat_monotonic_s": float("nan"), "now_monotonic_s": 10.0, "worker_alive": True},
            {"last_heartbeat_monotonic_s": 10**400, "now_monotonic_s": 10.0, "worker_alive": True},
        ):
            ev = vwg.reconcile_progress_watermark(**kwargs)  # type: ignore[arg-type]
            self.assertTrue(ev["evicted"], msg=repr(kwargs))
            self.assertEqual(ev["code"], vwg.STALE_PROGRESS_WATERMARK_EVICTED)


if __name__ == "__main__":
    unittest.main()
