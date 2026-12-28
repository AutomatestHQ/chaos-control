#!/usr/bin/env python3
"""Unit tests for GpuJobBroker, desktop.gpu_job, desktop.self_update, and TimeoutExpired teardown."""
from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP = REPO_ROOT / "desktop-agent"
for p in (REPO_ROOT, DESKTOP):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from gpu_job_broker import GpuJobBroker
from security import chaos_crypto as cc
from security.jws_bundle import sign_bundle_manifest
from shaft_mcp_bridge import DesktopBatchExecutor, ScopedCliRunner


class GpuJobBrokerAndTimeoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir(parents=True)
        self.job_dir = self.ws / "ar_eg_train"
        self.job_dir.mkdir()
        self.script = self.job_dir / "run_job.sh"
        self.script.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_requires_rollback_md_and_workspace_confinement(self) -> None:
        broker = GpuJobBroker([self.ws])
        no_rb = broker.submit(script_path=str(self.script), prefer_gpusched=False)
        self.assertFalse(no_rb["ok"])
        self.assertEqual(no_rb["error_code"], "ROLLBACK_REQUIRED")

        outside = Path(self.tmp.name) / "outside.sh"
        outside.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        esc = broker.submit(script_path=str(outside), prefer_gpusched=False)
        self.assertFalse(esc["ok"])
        self.assertEqual(esc["error_code"], "GPU_JOB_PATH_ESCAPE")

    def test_enforces_vram_and_thermal_gates(self) -> None:
        (self.job_dir / "ROLLBACK.md").write_text("# Rollback\nrm -rf .\n", encoding="utf-8")
        broker = GpuJobBroker([self.ws])

        over_vram = broker.submit(script_path=str(self.script), vram_mib=5000, prefer_gpusched=False)
        self.assertFalse(over_vram["ok"])
        self.assertEqual(over_vram["error_code"], "VRAM_BUDGET_EXCEEDED")

        hot = broker.submit(
            script_path=str(self.script),
            vram_mib=3800,
            prefer_gpusched=False,
            telemetry={"gpu_temp_c": 96.0, "vram_used_mib": 200},
        )
        self.assertFalse(hot["ok"])
        self.assertEqual(hot["error_code"], "ABORT_THERMAL")

    def test_gpusched_and_detached_session_lifecycle(self) -> None:
        (self.job_dir / "ROLLBACK.md").write_text("# Rollback\nrestore service\n", encoding="utf-8")
        fake_sched = Path(self.tmp.name) / "gpusched"
        fake_sched.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        fake_sched.chmod(0o755)

        def fake_run(argv, **_kw):
            if "submit" in argv:
                return subprocess.CompletedProcess(argv, 0, "job-991a\n", "")
            if "list" in argv:
                return subprocess.CompletedProcess(argv, 0, '{"jobs":["job-991a"]}', "")
            if "cancel" in argv:
                return subprocess.CompletedProcess(argv, 0, "cancelled", "")
            return subprocess.CompletedProcess(argv, 1, "", "")

        broker_sched = GpuJobBroker(
            [self.ws],
            which_fn=lambda name: str(fake_sched) if name == "gpusched" else None,
            run_fn=fake_run,
        )
        sub = broker_sched.submit(
            script_path=str(self.script),
            job_name="ar-eg-3arch",
            vram_mib=4600,
            telemetry={"gpu_temp_c": 52.0, "vram_used_mib": 5100},
            pause_resident_llm=True,
        )
        self.assertTrue(sub["ok"])
        self.assertEqual(sub["backend"], "gpusched")
        self.assertEqual(sub["gpusched_id"], "job-991a")

        st = broker_sched.status(job_id=sub["job_id"])
        self.assertTrue(st["ok"])
        self.assertTrue(st["running"])

        cn = broker_sched.cancel(job_id=sub["job_id"])
        self.assertTrue(cn["ok"])

        # Detached fallback when gpusched is absent
        killed: list[tuple[int, int]] = []

        class _FakeProc:
            pid = 42424

        broker_det = GpuJobBroker(
            [self.ws],
            which_fn=lambda _n: None,
            popen_fn=lambda *_a, **_kw: _FakeProc(),
            getpgid_fn=lambda pid: pid,
            pid_alive_fn=lambda pid: pid == 42424,
            killpg_fn=lambda pgid, sig: killed.append((pgid, sig)),
        )
        det = broker_det.submit(
            script_path=str(self.script),
            job_name="ar-eg-detached",
            vram_mib=4200,
            prefer_gpusched=False,
            telemetry={"gpu_temp_c": 48.0, "vram_used_mib": 100},
        )
        self.assertTrue(det["ok"])
        self.assertEqual(det["backend"], "detached_session")
        self.assertEqual(det["pid"], 42424)
        st_det = broker_det.status(job_id=det["job_id"])
        self.assertTrue(st_det["running"])
        broker_det.cancel(job_id=det["job_id"])
        self.assertEqual(len(killed), 1)

    def test_executor_denies_unleased_gpu_job_and_self_update(self) -> None:
        executor = DesktopBatchExecutor(
            nickname="rog",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[str(self.ws)],
            mock_backend=True,
        )
        res_gpu = executor.execute_step({"cmd": "desktop.gpu_job", "script_path": str(self.script)})
        self.assertFalse(res_gpu["ok"])
        self.assertEqual(res_gpu["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        res_upd = executor.execute_step({"cmd": "desktop.self_update", "artifact_path": "pkg.zip", "jws_token": "a.b.c"})
        self.assertFalse(res_upd["ok"])
        self.assertEqual(res_upd["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

    def test_leased_self_update_verifies_jws_and_swaps_active_dir(self) -> None:
        priv_pem, spki_der = cc.generate_p256_keypair()
        pub_spki_b64 = base64.b64encode(spki_der).decode('ascii')
        active_dir = Path(self.tmp.name) / "active_install"
        (active_dir / "desktop-agent").mkdir(parents=True)
        (active_dir / "security").mkdir(parents=True)
        (active_dir / "desktop-agent" / "chaos_desktop_daemon.py").write_text("# old\n", encoding="utf-8")
        (active_dir / "security" / "chaos_crypto.py").write_text("# old\n", encoding="utf-8")

        pkg_zip = self.ws / "chaos-control-update.zip"
        with zipfile.ZipFile(pkg_zip, "w") as zf:
            zf.writestr("desktop-agent/chaos_desktop_daemon.py", "# upgraded\n")
            zf.writestr("security/chaos_crypto.py", "# upgraded\n")
        sha = hashlib.sha256(pkg_zip.read_bytes()).hexdigest()
        now_s = int(time.time())
        jws = sign_bundle_manifest(
            {"version": "4.20261228.2", "sha256": sha, "nbf": now_s - 60, "exp": now_s + 3600},
            priv_pem=priv_pem,
            spki_der=spki_der,
        )

        executor = DesktopBatchExecutor(
            nickname="rog",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[str(self.ws)],
            mock_backend=True,
        )
        steps = [{"cmd": "desktop.self_update", "artifact_path": str(pkg_zip), "jws_token": jws, "active_dir": str(active_dir)}]
        sd = cc.compute_steps_sha256(steps)
        now_ms = int(time.time() * 1000)
        executor._batch_preauthorized = True
        executor._active_owner_pub_spki_b64 = pub_spki_b64
        executor._active_lease = cc.CampaignApprovalLease(
            schema_version="3.2",
            campaign_id="camp-upd-test",
            issued_at_ms=now_ms - 1000,
            expires_at_ms=now_ms + 60000,
            max_approval_budget=1,
            approvals_consumed=1,
            max_waves=1,
            wave_index=0,
            mid_run_approval_policy="FORBIDDEN",
            post_run_approval_policy="FORBIDDEN",
            unexpected_policy="SKIP_AND_DEFER_TO_END_REPORT",
            steps_sha256=sd,
            plan_digest_sha256=sd,
            target_slot="desktop",
        )
        out = executor.execute_step(steps[0])
        self.assertTrue(out["ok"], out)
        self.assertEqual((active_dir / "desktop-agent" / "chaos_desktop_daemon.py").read_text(encoding="utf-8"), "# upgraded\n")

    def test_run_scoped_timeout_tears_down_supervisor_without_pipe_deadlock(self) -> None:
        runner = ScopedCliRunner([self.ws])
        torn_down: list[float] = []
        closed_pipes: list[str] = []

        class _FakePipe:
            def __init__(self, name: str) -> None:
                self.name = name

            def close(self) -> None:
                closed_pipes.append(self.name)

        class _FakeSupervisor:
            def teardown(self, *, timeout_s: float = 0.5):
                torn_down.append(timeout_s)
                return {"ok": True}

        class _HangingPipeProc:
            pid = 55111
            returncode = -9
            stdout = _FakePipe("stdout")
            stderr = _FakePipe("stderr")
            stdin = None

            def communicate(self, timeout: float | None = None):
                raise subprocess.TimeoutExpired(cmd=["python3"], timeout=timeout or 1.0)

            def kill(self) -> None:
                pass

        class _FakeSandbox:
            render_supervisor = _FakeSupervisor()

            def __init__(self, *_a, **_kw) -> None:
                pass

            def spawn(self, *_a, **_kw):
                return _HangingPipeProc()

        with mock.patch("kernel_sandbox_runner.KernelSandboxRunner", _FakeSandbox), mock.patch(
            "sandbox_runner.SandboxProfileRunner", _FakeSandbox
        ):
            t0 = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                runner.run_scoped({"cmd": "cli.exec_scoped", "argv": ["python3", "--version"], "timeout_s": 240})
            elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)
        self.assertEqual(len(torn_down), 1)
        self.assertIn("stdout", closed_pipes)
        self.assertIn("stderr", closed_pipes)


if __name__ == "__main__":
    unittest.main()
