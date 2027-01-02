# SPDX-License-Identifier: Apache-2.0
"""Real E2E & behavioral tests for #468 (ScopedCliRunner cap/reap, MemorySwapMax=256M, readiness pool)
and #461 (systemd user unit test isolation + ephemeral /tmp/* install_dir fail-closed guard)."""
from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DAEMON_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DAEMON_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chaos_desktop_daemon as daemon_mod  # noqa: E402
import install_service  # noqa: E402
import shaft_mcp_bridge as bridge_mod  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from scripts.ci import verify_desktop_bundle  # noqa: E402
from scripts.release import release_contract  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _zombie_children_of_self() -> list[int]:
    """Return PIDs of any direct child processes currently in zombie ('Z') state on Linux."""
    if not sys.platform.startswith("linux"):
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    me = os.getpid()
    zombies: list[int] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
            rparen = stat_txt.rfind(")")
            if rparen < 0:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) >= 2 and fields[0] == "Z" and int(fields[1]) == me:
                zombies.append(int(entry.name))
        except (OSError, ValueError):
            continue
    return zombies


def _enroll_desktop(secrets_dir: Path, nickname: str = "workstation") -> None:
    vault = cc.generate_owner_vault(secrets_dir)
    reg = DeviceRegistry(vault)
    _priv, pub_der = cc.generate_p256_keypair()
    spki_b64 = base64.b64encode(pub_der).decode("ascii")
    reg.enroll_device(slot="desktop", nickname=nickname, platform="linux", device_spki_b64=spki_b64)


def _live_desktop_unit_snapshot() -> tuple[bool, int | None, bytes | None]:
    live_unit = install_service._real_live_systemd_user_dir() / "chaos-control-desktop.service"
    try:
        st = os.lstat(live_unit)
    except FileNotFoundError:
        return (False, None, None)
    try:
        data = live_unit.read_bytes() if live_unit.is_file() and not live_unit.is_symlink() else None
    except OSError:
        data = None
    return (True, st.st_mtime_ns, data)


class TestScopedCliRunnerBoundedCaptureAndReap468(unittest.TestCase):
    def test_noisy_10mib_stdout_and_stderr_bounded_scrubbed_and_zero_zombies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-noisy-") as td:
            root = Path(td)
            noisy_out_py = root / "noisy_out.py"
            noisy_out_py.write_text(
                "import sys\n"
                "sys.stdout.write('A' * 16370 + 'ghp_' + 'Z' * 30 + 'B' * 1000)\n"
                "chunk = 'C' * 65536\n"
                "for _ in range(180):\n"  # > 11 MiB
                "    sys.stdout.write(chunk)\n"
                "    sys.stdout.flush()\n",
                encoding="utf-8",
            )
            noisy_err_py = root / "noisy_err.py"
            noisy_err_py.write_text(
                "import sys\n"
                "sys.stderr.write('E' * 16370 + 'ghp_' + 'Z' * 30 + 'F' * 1000)\n"
                "chunk = 'G' * 65536\n"
                "for _ in range(180):\n"  # > 11 MiB
                "    sys.stderr.write(chunk)\n"
                "    sys.stderr.flush()\n",
                encoding="utf-8",
            )

            runner = bridge_mod.ScopedCliRunner([root])
            t0 = time.monotonic()
            res_out = runner.run_scoped(
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(noisy_out_py)], "timeout_s": 15.0}
            )
            elapsed_out = time.monotonic() - t0
            self.assertLess(elapsed_out, 10.0)
            self.assertFalse(res_out["ok"])
            self.assertTrue(res_out["output_cap_exceeded"])
            self.assertTrue(res_out["stdout_truncated"])
            self.assertLessEqual(len(res_out["stdout"]), bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS)
            self.assertLessEqual(res_out["stdout_total_bytes"], runner._max_pipe_capture_bytes + 4096)
            self.assertNotIn("ghp_", res_out["stdout"])
            self.assertEqual(_zombie_children_of_self(), [])

            res_err = runner.run_scoped(
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(noisy_err_py)], "timeout_s": 15.0}
            )
            self.assertFalse(res_err["ok"])
            self.assertTrue(res_err["output_cap_exceeded"])
            self.assertTrue(res_err["stderr_truncated"])
            self.assertLessEqual(len(res_err["stderr"]), bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS)
            self.assertLessEqual(res_err["stderr_total_bytes"], runner._max_pipe_capture_bytes + 4096)
            self.assertNotIn("ghp_", res_err["stderr"])
            self.assertEqual(_zombie_children_of_self(), [])

    def test_truncate_before_scrub_preserves_valid_large_output_and_redacts_split_secrets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-scrub-") as td:
            root = Path(td)
            # 80 KiB output (> learning_engine._MAX_SCRUB_CHARS=65536, < 256 KiB pipe cap)
            big_py = root / "big_valid.py"
            big_py.write_text(
                "import sys\n"
                "sys.stdout.write('X' * 16370 + 'ghp_' + 'Q' * 30 + ' ' + 'Y' * 66000)\n",
                encoding="utf-8",
            )
            runner = bridge_mod.ScopedCliRunner([root])
            res = runner.run_scoped(
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(big_py)], "timeout_s": 15.0}
            )
            self.assertTrue(res["ok"])
            self.assertFalse(res["output_cap_exceeded"])
            self.assertTrue(res["stdout_truncated"])
            self.assertEqual(len(res["stdout"]), bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS)
            # Must NOT collapse whole output to "[REDACTED]" despite >64 KiB raw size
            self.assertTrue(res["stdout"].startswith("X" * 100))
            self.assertNotIn("ghp_", res["stdout"])
            self.assertIn("[REDACTED_TOKE", res["stdout"])

            # Unclosed PEM private key AFTER an earlier closed certificate MUST still be redacted (R1 P1 #2)
            cert_blk = "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----\n"
            pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----\n"
            raw_pem = (cert_blk + "P" * 16200 + pem_hdr + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj" * 400).encode("utf-8")
            out_txt, truncated, _, _ = bridge_mod.ScopedCliRunner._truncate_and_scrub(
                raw_pem,
                cap_exceeded=False,
                max_chars=bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS,
                tail_overlap=bridge_mod.ScopedCliRunner.SCRUB_TAIL_OVERLAP,
                scrub_placeholders_fn=None,
                secret_values={},
            )
            self.assertTrue(truncated)
            self.assertNotIn("MIIEvQIBADAN", out_txt)
            self.assertIn("[REDACTED_PRIVATE_KEY]", out_txt)

            # Heavy redaction shrink MUST NOT pull an unguarded partial secret across window_chars into stdout (R1 P1 #3)
            closed_pem = (
                "-----BEGIN " + "PRIVATE KEY-----\n"
                + ("K" * 2500) + "\n"
                + "-----END " + "PRIVATE KEY-----\n"
            )
            window_chars = bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS + bridge_mod.ScopedCliRunner.SCRUB_TAIL_OVERLAP
            prefix_two_pems = closed_pem + closed_pem
            filler_len = window_chars - len(prefix_two_pems) - 18
            split_pat_raw = (prefix_two_pems + ("M" * filler_len) + "ghp_" + ("W" * 30) + ("Z" * 500)).encode("utf-8")
            shrink_out, shrink_trunc, _, _ = bridge_mod.ScopedCliRunner._truncate_and_scrub(
                split_pat_raw,
                cap_exceeded=False,
                max_chars=bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS,
                tail_overlap=bridge_mod.ScopedCliRunner.SCRUB_TAIL_OVERLAP,
                scrub_placeholders_fn=None,
                secret_values={},
            )
            self.assertTrue(shrink_trunc)
            self.assertNotIn("ghp_", shrink_out)
            self.assertNotIn("WWWWWWWW", shrink_out)

    def test_parent_exit_with_grandchild_holding_stdout_does_not_deadlock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-grandchild-") as td:
            root = Path(td)
            parent_py = root / "spawn_and_exit.py"
            parent_py.write_text(
                "import subprocess, sys\n"
                "subprocess.Popen([sys.executable, '-c', 'import threading; threading.Event().wait(30)'])\n"
                "sys.stdout.write('parent-done\\n')\n"
                "sys.stdout.flush()\n",
                encoding="utf-8",
            )
            runner = bridge_mod.ScopedCliRunner([root])
            t0 = time.monotonic()
            res = runner.run_scoped(
                {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(parent_py)], "timeout_s": 10.0}
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 4.0, f"parent exit with open grandchild pipe deadlocked ({elapsed:.2f}s)")
            self.assertTrue(res["ok"])
            self.assertIn("parent-done", res["stdout"])
            self.assertEqual(_zombie_children_of_self(), [])

    def test_timeout_tears_down_process_group_and_leaves_zero_zombies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-timeout-") as td:
            root = Path(td)
            hang_py = root / "hang_with_child.py"
            hang_py.write_text(
                "import subprocess, sys, threading\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import threading; threading.Event().wait(30)'])\n"
                "sys.stdout.write('started\\n')\n"
                "sys.stdout.flush()\n"
                "threading.Event().wait(30)\n",
                encoding="utf-8",
            )
            runner = bridge_mod.ScopedCliRunner([root])
            t0 = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                runner.run_scoped(
                    {"cmd": "cli.exec_scoped", "argv": [sys.executable, str(hang_py)], "timeout_s": 1.0}
                )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 6.0)
            self.assertEqual(_zombie_children_of_self(), [])


class TestDecoupledReadinessPool468(unittest.TestCase):
    def test_get_readiness_non_blocking_while_exec_pool_saturated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-ready-") as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            bus_dir = root / "bus"
            ws_dir = root / "ws"
            secrets_dir.mkdir(mode=0o700)
            bus_dir.mkdir(mode=0o700)
            ws_dir.mkdir(mode=0o700)
            _enroll_desktop(secrets_dir, "workstation")

            daemon = daemon_mod.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_dir,
                workspace_roots=[ws_dir],
                mock_backend=True,
                allow_pure_python_test_crypto=True,
            )
            started = threading.Event()
            release = threading.Event()

            def _saturate_exec_pool() -> str:
                started.set()
                release.wait(timeout=10.0)
                return "done"

            try:
                fut = daemon._exec_pool.submit(_saturate_exec_pool)
                self.assertTrue(started.wait(timeout=3.0), "_exec_pool worker failed to start")

                ws_client = daemon_mod.DesktopRelayWsClient(
                    daemon,
                    relay_ws_url="ws://127.0.0.1:10000/ws",
                    relay_secret="a" * 64,
                )
                t0 = time.monotonic()
                readiness = asyncio.run(ws_client._resolve_ws_auth_readiness())
                elapsed = time.monotonic() - t0

                self.assertLess(elapsed, 1.5, f"readiness blocked on saturated _exec_pool ({elapsed:.2f}s)")
                self.assertIsInstance(readiness, dict)
                self.assertNotIn("busy_exec_pool", readiness)
                self.assertIn("platform", readiness)
                self.assertIn("driver", readiness)
            finally:
                release.set()
                fut.result(timeout=5.0)
                daemon.close_clients()


class TestSystemdMemorySwapAndIsolation468And461(unittest.TestCase):
    def test_rendered_and_refreshed_systemd_unit_enforces_memory_swap_and_oom_policy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-468-unit-") as td:
            home = Path(td)
            sec = home / "secrets"
            ws = home / "ws"
            sec.mkdir(mode=0o700)
            ws.mkdir(mode=0o700)

            rendered = install_service.render_service_manifest(
                "linux",
                nickname="workstation",
                secrets_dir=sec,
                workspace_root=ws,
            )
            self.assertIn("MemoryHigh=512M", rendered)
            self.assertIn("MemoryMax=1G", rendered)
            self.assertIn("MemorySwapMax=256M", rendered)
            self.assertIn("OOMPolicy=kill", rendered)

            unit_dir = home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True)
            unit_path = unit_dir / "chaos-control-desktop.service"
            unit_path.write_text(
                "[Unit]\n"
                "Description=ChaosControl Legacy\n\n"
                "[Service]\n"
                'ExecStart="/usr/bin/python3" "/opt/chaos/daemon.py" --nickname "workstation"\n'
                "MemorySwapMax=4G\n"
                "OOMPolicy=continue\n\n"
                "[Install]\n"
                "WantedBy=default.target\n",
                encoding="utf-8",
            )
            res = install_service.refresh_systemd_user_unit(home, home_dir=home, run_systemctl=False)
            self.assertTrue(res["ok"])
            updated = unit_path.read_text(encoding="utf-8")
            self.assertIn("MemorySwapMax=256M", updated)
            self.assertIn("OOMPolicy=kill", updated)
            self.assertNotIn("MemorySwapMax=4G", updated)
            self.assertNotIn("OOMPolicy=continue", updated)

    def test_live_systemd_guard_fails_closed_and_leaves_real_unit_untouched(self) -> None:
        before_snap = _live_desktop_unit_snapshot()
        live_dir = install_service._real_live_systemd_user_dir()

        with tempfile.TemporaryDirectory(prefix="cc-461-guard-") as td:
            root = Path(td)
            sec = root / "secrets"
            ws = root / "ws"
            sec.mkdir(mode=0o700)
            ws.mkdir(mode=0o700)

            with mock.patch.dict(os.environ, {"CHAOS_TEST_FORBID_LIVE_SYSTEMD": "1"}):
                with self.assertRaises(PermissionError) as ctx1:
                    install_service.write_service_manifest(
                        "linux",
                        nickname="workstation",
                        secrets_dir=sec,
                        workspace_root=ws,
                        output_path=live_dir / "chaos-control-desktop.service",
                    )
                self.assertIn("LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST", str(ctx1.exception))

                with self.assertRaises(PermissionError):
                    install_service.write_workstation_relay_services(
                        secrets_dir=sec,
                        relay_secret="b" * 64,
                        unit_dir=live_dir,
                        run_systemctl=False,
                    )

                with self.assertRaises(PermissionError):
                    install_service.refresh_systemd_user_unit(
                        root / "install",
                        home_dir=live_dir.parents[2],
                        run_systemctl=False,
                    )

                with self.assertRaises(PermissionError):
                    install_service.enable_workstation_relay_service(
                        home_dir=live_dir.parents[2],
                        run_systemctl=False,
                    )

                with self.assertRaises(PermissionError):
                    install_service.migrate_legacy_v1_artifacts(
                        home_dir=live_dir.parents[2],
                        dry_run=False,
                        run_systemctl=False,
                    )

                # Live systemctl --user execution MUST also fail closed in tests without mock or CHAOS_SKIP_SYSTEMCTL=1 (R1 P1 #4)
                with mock.patch.dict(os.environ, {"CHAOS_SKIP_SYSTEMCTL": "0"}):
                    with self.assertRaises(PermissionError) as ctx_sc:
                        install_service._invoke_systemctl(
                            ["systemctl", "--user", "daemon-reload"],
                            systemctl_runner=None,
                        )
                    self.assertIn("LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST", str(ctx_sc.exception))

            # detect_legacy_v1_artifacts and migrate_legacy_v1_artifacts must honor XDG_CONFIG_HOME consistently (R1 P2 #3)
            xdg_home = root / "xdg_home"
            xdg_cfg = root / "custom_xdg_cfg"
            xdg_units = xdg_cfg / "systemd" / "user"
            xdg_units.mkdir(parents=True)
            (xdg_units / "chaos-control-relay.service").write_text("[Unit]\nDescription=Old\n", encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {"HOME": str(xdg_home), "XDG_CONFIG_HOME": str(xdg_cfg), "CHAOS_SKIP_SYSTEMCTL": "1"},
            ):
                det = install_service.detect_legacy_v1_artifacts()
                self.assertTrue(det["detected"])
                self.assertIn("chaos-control-relay.service", det["unit_names"])

            # Even outside test guard & WITHOUT a venv, refresh_systemd_user_unit refuses ephemeral /tmp/* install_home against live unit (R1 P2 #2)
            sim_live_home = root / "sim_live_home"
            sim_live_unit_dir = sim_live_home / ".config" / "systemd" / "user"
            sim_live_unit_dir.mkdir(parents=True)
            sim_unit = sim_live_unit_dir / "chaos-control-desktop.service"
            sim_unit.write_text(
                '[Unit]\nDescription=ChaosControl Live\n\n[Service]\nExecStart="/usr/bin/python3" "/opt/d.py"\n',
                encoding="utf-8",
            )
            fake_install = root / "ephemeral_install_no_venv"
            fake_install.mkdir(parents=True)

            env_override = {
                "CHAOS_TEST_FORBID_LIVE_SYSTEMD": "0",
                "CHAOS_LIVE_SYSTEMD_USER_DIR": str(sim_live_unit_dir),
            }
            with mock.patch.dict(os.environ, env_override):
                os.environ.pop("PYTEST_CURRENT_TEST", None)
                with self.assertRaises(ValueError) as ctx_ephem:
                    install_service.refresh_systemd_user_unit(
                        fake_install,
                        home_dir=sim_live_home,
                        run_systemctl=False,
                    )
                self.assertIn("ephemeral install/venv path", str(ctx_ephem.exception))

        after_snap = _live_desktop_unit_snapshot()
        self.assertEqual(before_snap, after_snap, "Live ~/.config/systemd/user/chaos-control-desktop.service mutated!")

    def test_upgrade_local_rejects_ephemeral_tmp_dir_by_default_and_isolates_systemd(self) -> None:
        before_snap = _live_desktop_unit_snapshot()
        with tempfile.TemporaryDirectory(prefix="cc-461-upg-") as td:
            root = Path(td)
            bundle_dir = root / "bundle"
            dest_dir = root / "install"
            bin_dir = root / "bin"
            fake_home = root / "fake_home"
            fake_xdg = fake_home / ".config"
            fake_home.mkdir()
            fake_xdg.mkdir()
            verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)

            with self.assertRaises(ValueError) as ctx:
                release_contract.upgrade_local_desktop(
                    bundle_dir,
                    install_dir=dest_dir,
                    bin_dir=bin_dir,
                    restart_service=False,
                    dry_run=False,
                )
            self.assertIn("--allow-ephemeral-install-dir", str(ctx.exception))

            iso_env = dict(os.environ)
            iso_env["HOME"] = str(fake_home)
            iso_env["XDG_CONFIG_HOME"] = str(fake_xdg)
            iso_env["CHAOS_SKIP_SYSTEMCTL"] = "1"
            iso_env["CHAOS_TEST_FORBID_LIVE_SYSTEMD"] = "1"
            res = release_contract.upgrade_local_desktop(
                bundle_dir,
                install_dir=dest_dir,
                bin_dir=bin_dir,
                restart_service=False,
                dry_run=False,
                allow_ephemeral_install_dir=True,
                env=iso_env,
            )
            self.assertTrue(res["ok"])
            self.assertTrue((dest_dir / "chaos-control").is_file())
            self.assertTrue((bin_dir / "chaos-control").is_symlink())

            # restart_service=True WITHOUT CHAOS_SKIP_SYSTEMCTL=1 under CHAOS_TEST_FORBID_LIVE_SYSTEMD=1 MUST fail closed (R1 P1 #4)
            bad_env = dict(iso_env)
            bad_env["CHAOS_SKIP_SYSTEMCTL"] = "0"
            with self.assertRaises(PermissionError) as ctx_rs:
                release_contract.upgrade_local_desktop(
                    bundle_dir,
                    install_dir=dest_dir,
                    bin_dir=bin_dir,
                    restart_service=True,
                    dry_run=False,
                    allow_ephemeral_install_dir=True,
                    env=bad_env,
                )
            self.assertIn("LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST", str(ctx_rs.exception))

            # PR #472 P3: custom empty env={} inside pytest MUST still hit os.environ fallback
            # for PYTEST_CURRENT_TEST and CHAOS_TEST_FORBID_LIVE_SYSTEMD, while honoring CHAOS_SKIP_SYSTEMCTL=1.
            fake_ok = subprocess.CompletedProcess(args=["bash"], returncode=0, stdout="", stderr="")
            with mock.patch.object(release_contract.subprocess, "run", return_value=fake_ok) as m_run:
                with mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": "test::case"}, clear=False):
                    os.environ.pop("CHAOS_TEST_FORBID_LIVE_SYSTEMD", None)
                    with self.assertRaises(PermissionError) as ctx_empty_pytest:
                        release_contract.upgrade_local_desktop(
                            bundle_dir,
                            install_dir=dest_dir,
                            bin_dir=bin_dir,
                            restart_service=True,
                            dry_run=False,
                            allow_ephemeral_install_dir=True,
                            env={},
                        )
                    self.assertIn("LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST", str(ctx_empty_pytest.exception))

                with mock.patch.dict(os.environ, {"CHAOS_TEST_FORBID_LIVE_SYSTEMD": "1"}, clear=False):
                    os.environ.pop("PYTEST_CURRENT_TEST", None)
                    with self.assertRaises(PermissionError) as ctx_empty_forbid:
                        release_contract.upgrade_local_desktop(
                            bundle_dir,
                            install_dir=dest_dir,
                            bin_dir=bin_dir,
                            restart_service=True,
                            dry_run=False,
                            allow_ephemeral_install_dir=True,
                            env={},
                        )
                    self.assertIn("LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST", str(ctx_empty_forbid.exception))

                m_run.reset_mock()
                with mock.patch.dict(
                    os.environ,
                    {"PYTEST_CURRENT_TEST": "test::case", "CHAOS_TEST_FORBID_LIVE_SYSTEMD": "1"},
                    clear=False,
                ):
                    skip_res = release_contract.upgrade_local_desktop(
                        bundle_dir,
                        install_dir=dest_dir,
                        bin_dir=bin_dir,
                        restart_service=True,
                        dry_run=False,
                        allow_ephemeral_install_dir=True,
                        env={"CHAOS_SKIP_SYSTEMCTL": "1"},
                    )
                self.assertTrue(skip_res["ok"])
                self.assertFalse(skip_res["service_restarted"])
                self.assertEqual(m_run.call_count, 1)

        after_snap = _live_desktop_unit_snapshot()
        self.assertEqual(before_snap, after_snap, "Live ~/.config/systemd/user/chaos-control-desktop.service mutated!")


class TestPr472P3FollowUps(unittest.TestCase):
    def test_truncate_and_scrub_applies_tail_guard_on_small_custom_cap(self) -> None:
        # Cut mid-secret at small custom pipe cap: truncated_before_scrub is False, cap_exceeded is True.
        raw_small = b"OK_PREFIX_" + b"ghp_" + b"Q" * 16
        out_small, trunc_small, _, _ = bridge_mod.ScopedCliRunner._truncate_and_scrub(
            raw_small,
            cap_exceeded=True,
            max_chars=bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS,
            tail_overlap=bridge_mod.ScopedCliRunner.SCRUB_TAIL_OVERLAP,
            scrub_placeholders_fn=None,
            secret_values={},
        )
        self.assertTrue(trunc_small)
        self.assertEqual(out_small, "")
        self.assertNotIn("ghp_", out_small)

        # Output slightly larger than the 512-char default tail_guard keeps prefix and trims split tail.
        raw_medium = (b"SAFE_" * 40) + (b"X" * 400) + b"ghp_" + (b"Z" * 12)
        out_med, trunc_med, _, _ = bridge_mod.ScopedCliRunner._truncate_and_scrub(
            raw_medium,
            cap_exceeded=True,
            max_chars=bridge_mod.ScopedCliRunner.MAX_OUTPUT_CHARS,
            tail_overlap=bridge_mod.ScopedCliRunner.SCRUB_TAIL_OVERLAP,
            scrub_placeholders_fn=None,
            secret_values={},
        )
        self.assertTrue(trunc_med)
        self.assertTrue(out_med.startswith("SAFE_"))
        self.assertEqual(len(out_med), len(raw_medium) - 512)
        self.assertNotIn("ghp_", out_med)

    def test_close_win32_job_handle_sets_argtypes_and_restype(self) -> None:
        import ctypes

        calls: list[int] = []

        class _FakeCloseHandle:
            argtypes = None
            restype = None

            def __call__(self, handle: int) -> int:
                calls.append(handle)
                return 1

        fake_close = _FakeCloseHandle()
        fake_kernel32 = mock.Mock()
        fake_kernel32.CloseHandle = fake_close
        fake_proc = mock.Mock()
        fake_proc._chaos_job = 0x123456789ABC

        with (
            mock.patch.object(bridge_mod.os, "name", "nt"),
            mock.patch.object(ctypes, "WinDLL", create=True, return_value=fake_kernel32) as m_windll,
        ):
            bridge_mod.ScopedCliRunner._close_win32_job_handle(fake_proc)

        m_windll.assert_called_once_with("kernel32", use_last_error=True)
        self.assertEqual(fake_close.argtypes, [ctypes.c_void_p])
        self.assertIs(fake_close.restype, ctypes.c_int)
        self.assertEqual(calls, [0x123456789ABC])
        self.assertIsNone(fake_proc._chaos_job)


if __name__ == "__main__":
    unittest.main()
