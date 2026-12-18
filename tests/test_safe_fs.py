#!/usr/bin/env python3
"""Tests for core.safe_fs (#20) and live desktop OS adapter contracts (#17)."""

from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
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
            with mock.patch("core.safe_fs.fsync_parent_dir", wraps=safe_fs.fsync_parent_dir) as spy:
                safe_fs.atomic_write_regular_file(dest, b'{"ok":true}\n', mode=0o600)
                spy.assert_called_once()
            self.assertEqual(dest.read_bytes(), b'{"ok":true}\n')
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(dest.parent.stat().st_mode), 0o700)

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
    def test_all_three_os_adapters_invoke_static_scripts_with_env_json(self) -> None:
        for plat, expected_exe in (
            ("linux", "python3"),
            ("windows", "powershell.exe"),
            ("macos", "osascript"),
        ):
            recorded: list[tuple[list[str], dict[str, str]]] = []

            def _runner(argv: list[str], *, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
                recorded.append((list(argv), dict(env_extra or {})))
                req = json.loads((env_extra or {}).get("CHAOS_UI_REQ", "{}"))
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
            # Untrusted selector payload travels via CHAOS_UI_REQ env, never interpolated into argv script
            evil = "'); import os; os.system('id') #"
            rep = adapter.ui_replace_text(evil, selector=evil)
            self.assertTrue(rep["ok"])
            self.assertNotIn(evil, " ".join(recorded[-1][0]))
            self.assertEqual(json.loads(recorded[-1][1]["CHAOS_UI_REQ"])["text"], evil)

            # Non-zero exit and malformed JSON fail closed
            bad_adapter = bridge_mod.select_os_ui_adapter(
                plat,
                runner=lambda _argv, env_extra=None: {"returncode": 1, "stdout": "", "stderr": "boom"},
            )
            bad_res = bad_adapter.window_list()
            self.assertFalse(bad_res["ok"])
            self.assertEqual(bad_res["error_code"], "BACKEND_EXEC_FAILED")

            malformed_adapter = bridge_mod.select_os_ui_adapter(
                plat,
                runner=lambda _argv, env_extra=None: {"returncode": 0, "stdout": "not-json", "stderr": ""},
            )
            self.assertEqual(malformed_adapter.ui_tree()["error_code"], "BACKEND_EXEC_FAILED")

    def test_desktop_macro_dsl_steps_use_live_ui_tree_and_skip_password_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            poll_count = {"n": 0}
            scroll_trees = [
                [{"text": "Header Chat", "role": "header"}],
                [{"text": "Header Chat", "role": "header"}, {"text": "Load More", "id": "more", "enabled": True}],
                [{"text": "Header Chat", "role": "header"}, {"text": "Load More", "id": "more", "enabled": True}],
            ]

            def _runner(_argv: list[str], *, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
                req = json.loads((env_extra or {}).get("CHAOS_UI_REQ", "{}"))
                if req.get("op") == "ui_tree":
                    idx = min(poll_count["n"], len(scroll_trees) - 1)
                    poll_count["n"] += 1
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "nodes": scroll_trees[idx]}), "stderr": ""}
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "focus_stolen": False}), "stderr": ""}

            exe = bridge_mod.DesktopBatchExecutor(
                nickname="rog",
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


if __name__ == "__main__":
    unittest.main()
