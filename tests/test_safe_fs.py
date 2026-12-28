#!/usr/bin/env python3
"""Tests for core.safe_fs (#20) and live desktop OS adapter contracts (#17)."""

from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import safe_fs  # noqa: E402
from core.campaign_runner import evaluate_item_preconditions  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from core.learning_engine import LearningEngine  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bridge_mod = _load_mod("test_safe_fs_bridge", REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py")
daemon_mod = _load_mod("test_safe_fs_daemon", REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py")


class SafeFsHardeningTests(unittest.TestCase):
    def test_symlink_rejected_without_following(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "secret.txt"
            outside.write_text("TOP_SECRET_DATA", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(outside)

            self.assertIsNone(safe_fs.read_regular_file(link))
            with self.assertRaises(OSError) as ctx:
                safe_fs.open_regular_write(link)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertEqual(outside.read_text(encoding="utf-8"), "TOP_SECRET_DATA")

    def test_fifo_returns_immediately_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable on platform")
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "pipe.ctl"
            os.mkfifo(fifo, 0o600)
            t0 = time.monotonic()
            res = safe_fs.read_regular_file(fifo, limit=1024)
            elapsed = time.monotonic() - t0
            self.assertIsNone(res)
            self.assertLess(elapsed, 0.5)

    def test_oversized_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.json"
            p.write_bytes(b"a" * 101)
            self.assertIsNone(safe_fs.read_regular_file(p, limit=100))
            p.write_bytes(b"a" * 100)
            self.assertEqual(safe_fs.read_regular_file(p, limit=100), b"a" * 100)
            with self.assertRaises(ValueError):
                safe_fs.read_regular_file(p, limit=-1)

    def test_atomic_write_0600_and_parent_dir_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "nested" / "state.json"
            with mock.patch("os.fsync", wraps=os.fsync) as spy:
                safe_fs.atomic_write_regular_file(dest, b'{"ok":true}\n', mode=0o600)
                if os.name == "posix":
                    self.assertGreaterEqual(spy.call_count, 2)
                else:
                    self.assertGreaterEqual(spy.call_count, 1)
            self.assertEqual(dest.read_bytes(), b'{"ok":true}\n')
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(dest.parent.stat().st_mode), 0o700)

    def test_atomic_write_parent_mode_opt_in_and_symlink_parent_rejected(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX dirfd/chmod semantics")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = root / "shared"
            existing.mkdir(mode=0o755)
            os.chmod(existing, 0o755)

            # Default parent_mode=None MUST NOT chmod existing parent directory
            safe_fs.atomic_write_regular_file(existing / "a.txt", b"hello", mode=0o600)
            self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((existing / "a.txt").stat().st_mode), 0o600)

            # parent_mode=0o700 MUST NOT chmod pre-existing parent directory either
            safe_fs.atomic_write_regular_file(existing / "b.txt", b"secret", mode=0o600, parent_mode=0o700)
            self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o755)

            # Newly created nested parent dirs receive parent_mode regardless of umask
            old_umask = os.umask(0o022)
            try:
                nested_new = root / "fresh_a" / "fresh_b" / "c.txt"
                safe_fs.atomic_write_regular_file(nested_new, b"new", mode=0o600, parent_mode=0o700)
                self.assertEqual(stat.S_IMODE((root / "fresh_a").stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((root / "fresh_a" / "fresh_b").stat().st_mode), 0o700)

                # Non-dirfd fallback also creates missing parents with parent_mode without chmodding existing dirs
                with mock.patch("core.safe_fs._supports_posix_dirfd", return_value=False):
                    safe_fs.atomic_write_regular_file(existing / "fb.txt", b"fb", mode=0o600, parent_mode=0o700)
                    self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o755)
                    fb_new = root / "fb_new" / "sub" / "d.txt"
                    safe_fs.atomic_write_regular_file(fb_new, b"fb2", mode=0o600, parent_mode=0o700)
                    self.assertEqual(stat.S_IMODE((root / "fb_new").stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE((root / "fb_new" / "sub").stat().st_mode), 0o700)
            finally:
                os.umask(old_umask)

            # Symlinked parent directory fails closed with ELOOP/ENOTDIR without chmod or file creation
            target_dir = root / "target_dir"
            target_dir.mkdir(mode=0o755)
            os.chmod(target_dir, 0o755)
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(target_dir)
            for use_dirfd in (True, False):
                with mock.patch("core.safe_fs._supports_posix_dirfd", return_value=use_dirfd):
                    with self.assertRaises(OSError) as ctx:
                        safe_fs.atomic_write_regular_file(sym_parent / "pwn.txt", b"x", mode=0o600, parent_mode=0o700)
                    self.assertIn(ctx.exception.errno, (errno.ELOOP, errno.ENOTDIR))
                    with self.assertRaises(OSError) as ctx2:
                        safe_fs.atomic_write_regular_file(
                            sym_parent / "new_sub" / "pwn.txt", b"x", mode=0o600, parent_mode=0o700
                        )
                    self.assertIn(ctx2.exception.errno, (errno.ELOOP, errno.ENOTDIR))
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o755)
            self.assertFalse((target_dir / "pwn.txt").exists())
            self.assertFalse((target_dir / "new_sub").exists())

    def test_task_file_nfkc_normalizes_fullwidth_keys(self) -> None:
        from core.task_file import reject_bypass_flags, scan_task_payload

        for key in (
            "\uff41\uff50\uff49\uff3f\uff4b\uff45\uff59",  # fullwidth api_key
            "\uff41\u200b\uff50\uff49_\uff4b\uff45\uff59",  # fullwidth + ZWSP api_key
            "\uff54\uff4f\uff4b\uff45\uff4e",  # fullwidth token
            "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44",  # fullwidth password
            "\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff3f\uff52\uff49\uff53\uff4b\uff59",  # confirm_risky
        ):
            with self.assertRaises(ValueError, msg=f"Allowed fullwidth key: {key!r}"):
                scan_task_payload({key: "x"}, "task")

        with self.assertRaises(ValueError):
            reject_bypass_flags({"\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d_\uff52\uff49\uff53\uff4b\uff59": True})
        with self.assertRaises(ValueError):
            scan_task_payload({"\uff4d\uff41\uff58\uff3f\uff53\uff54\uff45\uff50\uff53": 999}, "task")

    def test_consume_control_marker_valid_stale_symlink_fifo_and_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Valid marker matching epoch and lease_id
            m_ok = root / "ok.marker"
            safe_fs.atomic_write_regular_file(
                m_ok,
                json.dumps({"generation_epoch": 3, "lease_id": "camp-1"}).encode("utf-8"),
            )
            self.assertTrue(
                safe_fs.consume_control_marker(m_ok, expected_epoch=3, expected_lease_id="camp-1")
            )
            self.assertFalse(m_ok.exists())

            # Stale epoch marker dropped and unlinked
            m_stale = root / "stale.marker"
            safe_fs.atomic_write_regular_file(
                m_stale,
                json.dumps({"generation_epoch": 2, "lease_id": "camp-1"}).encode("utf-8"),
            )
            self.assertFalse(
                safe_fs.consume_control_marker(m_stale, expected_epoch=3, expected_lease_id="camp-1")
            )
            self.assertFalse(m_stale.exists())

            # Bool epoch rejected and unlinked
            m_bool = root / "bool.marker"
            safe_fs.atomic_write_regular_file(
                m_bool,
                json.dumps({"generation_epoch": True, "lease_id": "camp-1"}).encode("utf-8"),
            )
            self.assertFalse(safe_fs.consume_control_marker(m_bool, expected_epoch=1))
            self.assertFalse(m_bool.exists())

            # Symlink unlinked without touching target
            target = root / "keep.txt"
            target.write_text("KEEP", encoding="utf-8")
            m_link = root / "link.marker"
            m_link.symlink_to(target)
            self.assertFalse(safe_fs.consume_control_marker(m_link))
            self.assertFalse(os.path.lexists(m_link))
            self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")

            # FIFO unlinked immediately
            if hasattr(os, "mkfifo"):
                m_fifo = root / "fifo.marker"
                os.mkfifo(m_fifo, 0o600)
                self.assertFalse(safe_fs.consume_control_marker(m_fifo))
                self.assertFalse(os.path.lexists(m_fifo))

            # Directory left untouched
            m_dir = root / "dir.marker"
            m_dir.mkdir()
            self.assertFalse(safe_fs.consume_control_marker(m_dir))
            self.assertTrue(m_dir.is_dir())

            # Lease mismatch rejected and unlinked
            m_lease = root / "lease.marker"
            safe_fs.atomic_write_regular_file(
                m_lease,
                json.dumps({"generation_epoch": 3, "lease_id": "camp-other"}).encode("utf-8"),
            )
            self.assertFalse(
                safe_fs.consume_control_marker(m_lease, expected_epoch=3, expected_lease_id="camp-1")
            )
            self.assertFalse(m_lease.exists())

            # Corrupt JSON, non-dict JSON, and oversized marker rejected and unlinked
            for name, payload in (
                ("corrupt.marker", b"{not-json"),
                ("array.marker", b"[1,2,3]"),
                ("empty.marker", b""),
                ("big.marker", b"{" + b"a" * 5000 + b"}"),
            ):
                mp = root / name
                safe_fs.atomic_write_regular_file(mp, payload)
                self.assertFalse(safe_fs.consume_control_marker(mp, limit=4096))
                self.assertFalse(mp.exists())

            # Atomic claim ensures concurrent consumers yield exactly one winner
            m_race = root / "race.marker"
            safe_fs.atomic_write_regular_file(
                m_race,
                json.dumps({"generation_epoch": 9, "lease_id": "camp-race"}).encode("utf-8"),
            )
            barrier = threading.Barrier(6)
            wins: list[bool] = []
            win_lock = threading.Lock()

            def _compete() -> None:
                barrier.wait()
                got = safe_fs.consume_control_marker(m_race, expected_epoch=9, expected_lease_id="camp-race")
                with win_lock:
                    wins.append(got)

            threads = [threading.Thread(target=_compete) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(wins.count(True), 1)
            self.assertFalse(m_race.exists())
            self.assertEqual([p.name for p in root.glob(".claimed-*")], [])

            # Symlinked parent rejected without unlinking target marker
            if os.name == "posix":
                real_dir = root / "real_markers"
                real_dir.mkdir()
                real_marker = real_dir / "keep.marker"
                safe_fs.atomic_write_regular_file(real_marker, b'{"generation_epoch": 1}')
                sym_dir = root / "sym_markers"
                sym_dir.symlink_to(real_dir)
                self.assertFalse(safe_fs.consume_control_marker(sym_dir / "keep.marker", expected_epoch=1))
                self.assertTrue(real_marker.exists())

            # TOCTOU swap to directory between os.stat and os.replace (ENOTDIR on Linux) returns False cleanly
            m_swap = root / "swap.marker"
            safe_fs.atomic_write_regular_file(m_swap, b'{"generation_epoch": 1}')
            real_replace = os.replace

            def _swap_to_dir(src, dst, *args, **kwargs):
                if str(src) == "swap.marker" or Path(src) == m_swap:
                    dir_fd = kwargs.get("src_dir_fd")
                    if dir_fd is not None:
                        os.unlink(src, dir_fd=dir_fd)
                        os.mkdir(src, dir_fd=dir_fd)
                    else:
                        os.unlink(m_swap)
                        os.mkdir(m_swap)
                return real_replace(src, dst, *args, **kwargs)

            with mock.patch("core.safe_fs.os.replace", side_effect=_swap_to_dir):
                self.assertFalse(safe_fs.consume_control_marker(m_swap, expected_epoch=1))
            self.assertTrue(m_swap.is_dir())
            self.assertEqual([p.name for p in root.glob(".claimed-*")], [])

    def test_daemon_task_id_traversal_sanitized_and_contained(self) -> None:
        self.assertNotIn("/", daemon_mod._sanitize_task_id("../../pwned"))
        self.assertNotIn("\\", daemon_mod._sanitize_task_id("..\\..\\pwned"))
        for bad in ("", ".", "..", "   "):
            cleaned = daemon_mod._sanitize_task_id(bad)
            self.assertNotIn(cleaned, ("", ".", ".."))
            self.assertTrue(cleaned.startswith("invalid-"))
        self.assertEqual(daemon_mod._sanitize_task_id("..", fallback="safe_1"), "safe_1")
        self.assertLessEqual(len(daemon_mod._sanitize_task_id("a" * 300)), 128)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sec_dir = root / "secrets"
            bus_root = root / "bus"
            ws_root = root / "ws"
            ws_root.mkdir()
            vault = cc.generate_owner_vault(sec_dir)
            reg = DeviceRegistry(vault)
            reg.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=vault["owner_pub_spki_b64"],
            )
            daemon = daemon_mod.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=sec_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
            )
            bad_task = daemon.queue_dir / "task-evil.json"
            bad_task.write_text(json.dumps({"task_id": "../../escaped", "cmd": "ping"}), encoding="utf-8")
            results = daemon.process_queue_once()
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0]["ok"])
            self.assertFalse((root / "escaped.json").exists())
            self.assertFalse((bus_root / "result-escaped.json").exists())
            written = list(daemon.results_dir.glob("result-*.json"))
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0].resolve().parent, daemon.results_dir.resolve())

            # Symlinked desktop_relay_config.json does not trigger vault URL auto-load
            outside = root / "outside_cfg.json"
            outside.write_text(json.dumps({"relay_http_url": "https://evil.example"}), encoding="utf-8")
            (sec_dir / "desktop_relay_config.json").symlink_to(outside)
            (sec_dir / "mobile_pairing_vault_v2.json").write_text(
                json.dumps({"relay_http_url": "https://vault.example", "relay_secret_hex": "ab" * 32}),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=True):
                url, _sec = daemon_mod.resolve_desktop_relay_credentials(sec_dir)
            self.assertEqual(url, "")

    def test_daemon_registry_learning_and_portal_reject_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside.json"
            outside.write_text(json.dumps({"relay_secret_hex": "deadbeef" * 8}), encoding="utf-8")
            sec_dir = root / "secrets"
            sec_dir.mkdir(mode=0o700)
            (sec_dir / "mobile_pairing_vault_v2.json").symlink_to(outside)
            url, sec = daemon_mod.resolve_desktop_relay_credentials(sec_dir, explicit_relay_url="__DISABLE__")
            self.assertEqual(url, "__DISABLE__")
            self.assertEqual(sec, "")

            # WaylandPortalTokenStore ignores symlinked token file
            tok_dir = root / "portal"
            tok_dir.mkdir(mode=0o700)
            (tok_dir / "wayland_portal_restore.token").symlink_to(outside)
            store = bridge_mod.WaylandPortalTokenStore(tok_dir)
            self.assertEqual(store.load_token(), "")

            # DeviceRegistry rejects symlinked registry.json
            reg_dir = root / "reg"
            vault = cc.generate_owner_vault(reg_dir)
            reg_file = reg_dir / "registry.json"
            reg_file.unlink(missing_ok=True)
            reg_file.symlink_to(outside)
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                DeviceRegistry(vault)
            self.assertEqual(ctx.exception.code, "REGISTRY_MALFORMED")

            # LearningEngine skips symlinked prefs and playbook
            le_dir = root / "learn"
            le_dir.mkdir(mode=0o700)
            (le_dir / "routing_preferences.json").symlink_to(outside)
            le = LearningEngine(le_dir)
            self.assertEqual(le.get_preferred_device_map(), {})

    def test_preconditions_empty_node_selectors_fail_closed(self) -> None:
        ok, reason, _, _ = evaluate_item_preconditions({"expect_node_present": "   "}, {"nodes": [{"text": "Hi"}]})
        self.assertFalse(ok)
        self.assertEqual(reason, "PRECONDITION_MISMATCH:expect_node_present")
        ok2, reason2, _, _ = evaluate_item_preconditions({"expect_node_absent": ""}, {"nodes": []})
        self.assertFalse(ok2)
        self.assertEqual(reason2, "PRECONDITION_MISMATCH:expect_node_absent")


class DesktopAdapterLiveContractTests(unittest.TestCase):
    def test_all_three_os_adapters_invoke_static_scripts_with_stdin_json(self) -> None:
        for plat, expected_exe in (
            ("linux", "python3"),
            ("windows", "powershell.exe"),
            ("macos", "osascript"),
        ):
            recorded: list[tuple[list[str], str]] = []

            def _runner(argv: list[str], *, stdin_text: str | None = None) -> dict[str, Any]:
                recorded.append((list(argv), stdin_text or ""))
                req = json.loads(stdin_text or "{}")
                if req.get("op") == "window_list":
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "windows": [{"title": "Editor"}]}), "stderr": ""}
                if req.get("op") == "ui_tree":
                    return {
                        "returncode": 0,
                        "stdout": json.dumps({"ok": True, "nodes": [{"text": "Inbox", "id": "hdr"}, {"text": "secret", "password": True, "id": "pw"}]}),
                        "stderr": "",
                    }
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "focus_stolen": False, "click_through": True}), "stderr": ""}

            adapter = bridge_mod.select_os_ui_adapter(plat, runner=_runner)
            self.assertEqual(adapter.window_list()["windows"][0]["title"], "Editor")
            self.assertEqual(recorded[0][0][0], expected_exe)
            if plat == "linux":
                self.assertIn("-I", recorded[0][0])
            # Untrusted selector payload travels via stdin JSON, never interpolated into argv script
            evil = "'); import os; os.system('id') #"
            rep = adapter.ui_replace_text(evil, selector=evil)
            self.assertTrue(rep["ok"])
            self.assertNotIn(evil, " ".join(recorded[-1][0]))
            self.assertEqual(json.loads(recorded[-1][1])["text"], evil)

            # PowerShell single-dict normalization for window_list and ui_tree
            single_adapter = bridge_mod.select_os_ui_adapter(
                plat,
                runner=lambda _argv, stdin_text=None: {
                    "returncode": 0,
                    "stdout": json.dumps({"ok": True, "windows": {"title": "Solo"}, "nodes": {"name": "Btn"}}),
                    "stderr": "",
                },
            )
            self.assertEqual(single_adapter.window_list()["windows"], [{"title": "Solo"}])
            self.assertEqual(single_adapter.ui_tree()["nodes"], [{"name": "Btn"}])

            # Non-zero exit and malformed JSON fail closed
            bad_adapter = bridge_mod.select_os_ui_adapter(
                plat,
                runner=lambda _argv, stdin_text=None: {"returncode": 1, "stdout": "", "stderr": "boom"},
            )
            bad_res = bad_adapter.window_list()
            self.assertFalse(bad_res["ok"])
            self.assertEqual(bad_res["error_code"], "BACKEND_EXEC_FAILED")

            malformed_adapter = bridge_mod.select_os_ui_adapter(
                plat,
                runner=lambda _argv, stdin_text=None: {"returncode": 0, "stdout": "not-json", "stderr": ""},
            )
            self.assertEqual(malformed_adapter.ui_tree()["error_code"], "BACKEND_EXEC_FAILED")

            # Live readiness probe truthfully reports ops matching _supported_ops and host availability
            live_adapter = bridge_mod.select_os_ui_adapter(plat, which_fn=lambda b: f"/usr/bin/{b}")
            host_ok = plat == bridge_mod.detect_desktop_platform()
            with mock.patch.object(live_adapter, "_probe_live_runtime_ready", return_value=True):
                r = live_adapter.readiness_probe()
            self.assertIs(r["background_ready"], host_ok)
            self.assertIs(r["foreground_ready"], host_ok)
            self.assertIs(r["guide_ready"], False)
            self.assertIs(r["runtime_ready"], host_ok)
            with mock.patch.object(live_adapter, "_probe_live_runtime_ready", return_value=False):
                r_down = live_adapter.readiness_probe()
            self.assertFalse(r_down["background_ready"])
            self.assertFalse(r_down["foreground_ready"])
            self.assertFalse(r_down["guide_ready"])
            self.assertFalse(r_down["runtime_ready"])
            self.assertEqual(r_down["supported_ops"], [])

    def test_runner_typeerror_not_swallowed_and_observe_state_propagates_error(self) -> None:
        calls = {"n": 0}

        def _buggy_runner(_argv: list[str], *, stdin_text: str | None = None) -> dict[str, Any]:
            calls["n"] += 1
            raise TypeError("internal runner bug")

        adapter = bridge_mod.select_os_ui_adapter("linux", runner=_buggy_runner)
        res = adapter.window_list()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "BACKEND_EXEC_FAILED")
        self.assertIn("internal runner bug", res["error"])
        self.assertEqual(calls["n"], 1)

        # Positional-only stdin_text is NOT passed as keyword argument
        pos_only_calls = {"n": 0}

        def _pos_only_runner(argv: list[str], stdin_text: str | None = None, /) -> dict[str, Any]:
            pos_only_calls["n"] += 1
            return {"returncode": 0, "stdout": json.dumps({"ok": True, "windows": []}), "stderr": ""}

        pos_adapter = bridge_mod.select_os_ui_adapter("linux", runner=_pos_only_runner)
        self.assertTrue(pos_adapter.window_list()["ok"])
        self.assertEqual(pos_only_calls["n"], 1)

        with tempfile.TemporaryDirectory() as td:
            sec_dir = Path(td) / "secrets"
            ws_dir = Path(td) / "ws"
            ws_dir.mkdir()
            vault = cc.generate_owner_vault(sec_dir)
            dev_spki = cc.spki_sha256_hex(vault["owner_pub_spki_b64"])
            exe = bridge_mod.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=dev_spki,
                allowed_workspace_roots=[ws_dir],
                platform_name="linux",
                ui_runner=lambda _argv, stdin_text=None: {
                    "returncode": 0,
                    "stdout": json.dumps({"ok": False, "error_code": "UNSUPPORTED_BACKEND", "error": "no atspi token=" + "ghp_" + "1234567890" * 2}),
                    "stderr": "",
                },
            )
            obs = exe.execute_step({"cmd": "ui.observe_state"})
            self.assertFalse(obs["ok"])
            self.assertEqual(obs["error_code"], "UNSUPPORTED_BACKEND")
            self.assertNotIn("ghp_" + "1234567890" * 2, json.dumps(obs))

            # execute_verified_envelope_v3 propagates failed step status (Phase 0 and steps[])
            now_ms = int(time.time() * 1000)
            p0_env = cc.seal_task_envelope_v3(
                {"steps": [{"cmd": "ui.observe_state"}]},
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                phase="INVESTIGATE",
                now_ms=now_ms,
            )
            p0_res = exe.execute_verified_envelope_v3(
                p0_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
                now_ms=now_ms,
            )
            self.assertFalse(p0_res["ok"])
            self.assertEqual(p0_res["status"], "error")

            batch_steps = [{"cmd": "ui.observe_state"}]
            batch_env = cc.seal_task_envelope_v3(
                {"steps": batch_steps},
                vault,
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=True,
                now_ms=now_ms,
            )
            batch_res = exe.execute_verified_envelope_v3(
                batch_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
                now_ms=now_ms,
            )
            self.assertFalse(batch_res["ok"])
            self.assertEqual(batch_res["status"], "error")

            # Verify scripts/chaos_control.py _safe_bus_task_path blocks traversal
            sealer = _load_mod("test_safe_fs_sealer", REPO_ROOT / "scripts" / "chaos_control.py")
            with self.assertRaises(ValueError):
                sealer._safe_bus_task_path(ws_dir, "../../evil", "t1")
            with self.assertRaises(ValueError):
                sealer._safe_bus_task_path(ws_dir, "queue/desktop/workstation", "..")
            safe_p = sealer._safe_bus_task_path(ws_dir, "queue/desktop/workstation", "../../x")
            self.assertEqual(safe_p.resolve().parent, (ws_dir / "queue/desktop/workstation").resolve())

    def test_secret_env_scrubbing_and_linux_atspi_script_syntax_and_fault_isolation(self) -> None:
        fake_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "CHAOS_CONTROL_SECRET": "topsecret-control",
            "SIGNING_KS_PASS": "topsecret-ks",
            "CHAOS_OWNER_PBKDF2_SALT_B64": "topsecret-salt",
            "CHAOS_RELAY_SECRET": "topsecret-relay",
            "MY_CUSTOM_RELAY_ENV": "topsecret-custom",
            "BENIGN_FLAG": "keep-me",
        }
        with mock.patch.dict(os.environ, fake_env, clear=True):
            cleaned = bridge_mod.ScopedCliRunner._sanitized_env(extra_scrub_env=("MY_CUSTOM_RELAY_ENV",))
        for secret_key in (
            "CHAOS_CONTROL_SECRET",
            "SIGNING_KS_PASS",
            "CHAOS_OWNER_PBKDF2_SALT_B64",
            "CHAOS_RELAY_SECRET",
            "MY_CUSTOM_RELAY_ENV",
        ):
            self.assertNotIn(secret_key, cleaned)
        self.assertEqual(cleaned["BENIGN_FLAG"], "keep-me")

        # Real Python compile check on _LINUX_ATSPI_SCRIPT (zero SyntaxError / SyntaxWarning)
        compile(bridge_mod._LINUX_ATSPI_SCRIPT, "<_LINUX_ATSPI_SCRIPT>", "exec")

        # Run real _LINUX_ATSPI_SCRIPT under python3 -I with stubbed gi/Atspi verifying fault isolation
        harness = (
            "import sys, types\n"
            "class _State:\n"
            "    def contains(self, _s): return True\n"
            "class _Node:\n"
            "    def __init__(self, name, role='panel', children=(), fail_ext=False, fail_state=False, fail_text=False, fail_role=False, secret_text='', protected=False):\n"
            "        self._name, self._role, self._children = name, role, list(children)\n"
            "        self._fail_ext, self._fail_state, self._fail_text, self._fail_role = fail_ext, fail_state, fail_text, fail_role\n"
            "        self._secret_text, self._protected = secret_text, protected\n"
            "    def get_name(self): return self._name\n"
            "    def get_role_name(self):\n"
            "        if self._fail_role: raise RuntimeError('role fail')\n"
            "        return self._role\n"
            "    def get_text_iface(self):\n"
            "        if self._fail_text: raise RuntimeError('text fail')\n"
            "        if self._secret_text:\n"
            "            s = self._secret_text\n"
            "            return types.SimpleNamespace(get_character_count=lambda: len(s), get_text=lambda _a, _b: s)\n"
            "        return None\n"
            "    def get_extents(self, _c):\n"
            "        if self._fail_ext: raise RuntimeError('ext fail')\n"
            "        return types.SimpleNamespace(x=1, y=2, width=10, height=20)\n"
            "    def get_state_set(self):\n"
            "        if self._fail_state: raise RuntimeError('state fail')\n"
            "        prot = self._protected\n"
            "        return types.SimpleNamespace(contains=lambda st: True if st == 1 else prot)\n"
            "    def get_child_count(self): return len(self._children)\n"
            "    def get_child_at_index(self, i): return self._children[i]\n"
            "class _BadApp:\n"
            "    def get_name(self): raise RuntimeError('dead app')\n"
            "    def get_child_count(self): return 1\n"
            "    def get_child_at_index(self, _i): raise RuntimeError('dead')\n"
            "good_win = _Node('Main Window', 'frame')\n"
            "good_app = _Node('Editor', 'application', [good_win])\n"
            "broken_role_pw = _Node('PwFallback', 'text', fail_role=True, secret_text='SUPER_SECRET_PW')\n"
            "protected_pw = _Node('ProtField', 'text', secret_text='PROTECTED_SECRET', protected=True)\n"
            "protected_fail_state = _Node('ProtFail', 'text', secret_text='STATE_FAIL_SECRET', protected=True, fail_state=True)\n"
            "broken_child = _Node('Inner', 'label', fail_ext=True, fail_state=True, fail_text=True)\n"
            "parent_node = _Node('Outer', 'panel', [broken_child, broken_role_pw, protected_pw, protected_fail_state], fail_ext=True)\n"
            "desk = _Node('desk', 'desktop frame', [_BadApp(), good_app, parent_node])\n"
            "atspi = types.SimpleNamespace(CoordType=types.SimpleNamespace(SCREEN=0), StateType=types.SimpleNamespace(ENABLED=1, PROTECTED=2), get_desktop=lambda _i: desk)\n"
            "gi = types.ModuleType('gi')\n"
            "gi.require_version = lambda _a, _b: None\n"
            "repo = types.ModuleType('gi.repository')\n"
            "repo.Atspi = atspi\n"
            "sys.modules['gi'] = gi\n"
            "sys.modules['gi.repository'] = repo\n"
        ) + bridge_mod._LINUX_ATSPI_SCRIPT
        wl_proc = subprocess.run(
            [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", harness],
            input=json.dumps({"op": "window_list"}),
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=10,
            check=True,
        )
        wl = json.loads(wl_proc.stdout)
        self.assertTrue(wl["ok"])
        self.assertTrue(any(w["title"] == "Main Window" and w["app"] == "Editor" for w in wl["windows"]))

        tr_proc = subprocess.run(
            [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", harness],
            input=json.dumps({"op": "ui_tree", "max_nodes": 20}),
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=10,
            check=True,
        )
        tr = json.loads(tr_proc.stdout)
        self.assertTrue(tr["ok"])
        names = [n["name"] for n in tr["nodes"]]
        self.assertIn("Outer", names)
        self.assertNotIn("Inner", names)
        self.assertNotIn("Inner", tr_proc.stdout)
        masked_labels = [n for n in tr["nodes"] if n.get("role") == "label"]
        self.assertEqual(len(masked_labels), 1)
        self.assertEqual(masked_labels[0]["name"], "")
        self.assertEqual(masked_labels[0]["text"], "")
        self.assertTrue(masked_labels[0]["masked"])
        self.assertNotIn("SUPER_SECRET_PW", tr_proc.stdout)
        self.assertNotIn("PROTECTED_SECRET", tr_proc.stdout)
        self.assertNotIn("STATE_FAIL_SECRET", tr_proc.stdout)
        self.assertNotIn("PwFallback", tr_proc.stdout)
        self.assertIn("[Console]::InputEncoding = [System.Text.Encoding]::UTF8", bridge_mod._WINDOWS_UIA_SCRIPT)

        # Atspi.get_desktop(0) failure returns structured UNSUPPORTED_BACKEND JSON (exit 0)
        desk_fail_harness = (
            "import sys, types\n"
            "def _boom(_i): raise RuntimeError('dbus down')\n"
            "atspi = types.SimpleNamespace(get_desktop=_boom)\n"
            "gi = types.ModuleType('gi')\n"
            "gi.require_version = lambda _a, _b: None\n"
            "repo = types.ModuleType('gi.repository')\n"
            "repo.Atspi = atspi\n"
            "sys.modules['gi'] = gi\n"
            "sys.modules['gi.repository'] = repo\n"
        ) + bridge_mod._LINUX_ATSPI_SCRIPT
        df_proc = subprocess.run(
            [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", desk_fail_harness],
            input=json.dumps({"op": "window_list"}),
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=10,
            check=True,
        )
        df = json.loads(df_proc.stdout)
        self.assertFalse(df["ok"])
        self.assertEqual(df["error_code"], "UNSUPPORTED_BACKEND")

    def test_desktop_macro_dsl_steps_use_live_ui_tree_and_skip_password_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            poll_count = {"n": 0}
            scroll_trees = [
                [{"text": "Header Chat", "role": "header"}],
                [{"text": "Header Chat", "role": "header"}, {"text": "Load More", "id": "more", "enabled": True}],
                [{"text": "Header Chat", "role": "header"}, {"text": "Load More", "id": "more", "enabled": True}],
            ]

            def _runner(_argv: list[str], *, stdin_text: str | None = None) -> dict[str, Any]:
                req = json.loads(stdin_text or "{}")
                if req.get("op") == "ui_tree":
                    idx = min(poll_count["n"], len(scroll_trees) - 1)
                    poll_count["n"] += 1
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "nodes": scroll_trees[idx]}), "stderr": ""}
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "focus_stolen": False}), "stderr": ""}

            exe = bridge_mod.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
                ui_runner=_runner,
            )
            self.assertTrue(exe.execute_step({"cmd": "ui.assert_header", "header": "Header Chat"})["ok"])
            self.assertEqual(exe.execute_step({"cmd": "ui.assert_header", "header": "Missing"})["error_code"], "ASSERT_HEADER_FAILED")
            poll_count["n"] = 0
            scr = exe.execute_step({"cmd": "ui.scroll_until_visible", "text": "Load More", "max_scrolls": 3})
            self.assertTrue(scr["ok"])
            self.assertTrue(scr["found"])
            self.assertEqual(scr["scrolls_performed"], 1)

            miss_tap = exe.execute_step({"cmd": "ui.if_present_tap", "text": "Ghost Button"})
            self.assertTrue(miss_tap["ok"])
            self.assertFalse(miss_tap["tapped"])
            self.assertTrue(miss_tap["skipped"])

            hit_tap = exe.execute_step({"cmd": "ui.if_present_tap", "text": "Load More"})
            self.assertTrue(hit_tap["ok"])
            self.assertTrue(hit_tap["tapped"])

            settle = exe.execute_step({"cmd": "ui.wait_tree_settle", "timeout_ms": 500, "poll_ms": 20, "settle_polls": 2})
            self.assertTrue(settle["ok"])
            self.assertTrue(settle["settled"])

            # Password and disabled nodes skipped for tap
            nodes = [
                {"text": "Secret", "id": "pw", "password": True, "enabled": True},
                {"text": "DisabledBtn", "id": "dis", "enabled": False},
            ]
            self.assertIsNone(bridge_mod._find_desktop_node(nodes, {"id": "pw"}, for_tap=True))
            self.assertIsNone(bridge_mod._find_desktop_node(nodes, {"id": "dis"}, for_tap=True))
            # Qualified resource_id does not cross-package hijack short id
            self.assertIsNone(bridge_mod._find_desktop_node([{"id": "ok"}], {"resource_id": "com.bank:id/ok"}))


class CrossOsSafeFilenameAndDaclTests(unittest.TestCase):
    def test_rejects_windows_reserved_stems_ads_control_trailing_and_over_240_utf8(self) -> None:
        from core.safe_fs import (
            UnsafeFilenameError,
            validate_safe_export_path,
            validate_safe_filename,
        )

        self.assertEqual(validate_safe_filename("task-001.json"), "task-001.json")
        self.assertEqual(validate_safe_filename("a" * 240), "a" * 240)

        for bad in (
            "CON",
            "prn",
            "AUX.txt",
            "NUL.json",
            "CONIN$",
            "conout$.log",
            "CLOCK$",
            "com1.log",
            "LPT9.bin",
            "evil\u202egnp.exe",
            "bidi\u202afile.txt",
            "iso\u2066name.json",
            "mark\u200fname.txt",
            "alm\u061cname.txt",
            "file.txt:ads",
            "trailing.",
            "trailing ",
            "bad\x01name.json",
            "a" * 241,
            "é" * 121,  # 242 UTF-8 bytes > 240
        ):
            with self.assertRaises(UnsafeFilenameError, msg=bad):
                validate_safe_filename(bad)

        with tempfile.TemporaryDirectory() as td:
            ok_path = validate_safe_export_path("subdir/result-1.json", td)
            self.assertTrue(str(ok_path).startswith(str(Path(td).resolve())))
            with self.assertRaises(UnsafeFilenameError):
                validate_safe_export_path("subdir/NUL.json", td)
            with self.assertRaises(UnsafeFilenameError):
                validate_safe_export_path("../escape.json", td)
            # P1-5: intermediate symlink directory pointing INSIDE base_dir still rejected before .resolve()
            real_sub = Path(td) / "real_sub"
            real_sub.mkdir()
            (Path(td) / "link_sub").symlink_to(real_sub)
            with self.assertRaises(UnsafeFilenameError):
                validate_safe_export_path("link_sub/result-1.json", td)

    def test_verify_private_file_permissions_posix_and_windows_dacl(self) -> None:
        from core.safe_fs import verify_private_file_permissions

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "secret.json"
            f.write_text("{}", encoding="utf-8")
            if os.name == "posix":
                os.chmod(f, 0o600)
                self.assertTrue(verify_private_file_permissions(f, platform_name="posix")["ok"])
                os.chmod(f, 0o644)
                with self.assertRaises(PermissionError):
                    verify_private_file_permissions(f, platform_name="posix")

            ok_win = verify_private_file_permissions(
                f,
                platform_name="windows",
                current_user="alice",
                windows_dacl_inspector=lambda _p: [
                    {"principal": "OWNER", "perms": "(F)"},
                    {"principal": "BUILTIN\\Administrators", "perms": "(F)"},
                    {"principal": "ALICE", "perms": "(F)"},
                ],
            )
            self.assertTrue(ok_win["ok"])

            # P2-5: DOMAIN\USERNAME accepted when matching resolved current user
            from unittest import mock

            with mock.patch.dict(os.environ, {"USERDOMAIN": "WORKSTATION", "USERNAME": "alice"}, clear=False):
                ok_dom = verify_private_file_permissions(
                    f,
                    platform_name="windows",
                    windows_dacl_inspector=lambda _p: [
                        {"principal": "WORKSTATION\\alice", "perms": "(F)"},
                        {"principal": "NT AUTHORITY\\SYSTEM", "perms": "(F)"},
                    ],
                )
                self.assertTrue(ok_dom["ok"])

            with self.assertRaises(PermissionError):
                verify_private_file_permissions(
                    f,
                    platform_name="windows",
                    windows_dacl_inspector=lambda _p: [
                        {"principal": "OWNER", "perms": "(F)"},
                        {"principal": "Everyone", "perms": "(R)"},
                    ],
                )


if __name__ == "__main__":
    unittest.main()
