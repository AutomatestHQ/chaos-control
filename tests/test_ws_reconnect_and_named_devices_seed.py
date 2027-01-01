# SPDX-License-Identifier: MIT
"""Unit tests for 8 MiB WS rpc_result parity, non-blocking WS auth readiness & named_devices seeding (#455)."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WsReconnectAndNamedDevicesSeedTest(unittest.TestCase):
    def test_ws_cap_matches_relay_and_oversize_rpc_result_falls_back(self) -> None:
        relay_mod = _load_module("cc_relay_test_mod", "relay-server/chaos_control_relay.py")
        daemon_mod = _load_module("cc_daemon_test_mod", "desktop-agent/chaos_desktop_daemon.py")
        self.assertEqual(daemon_mod._MAX_WS_MESSAGE_BYTES, relay_mod.MAX_MESSAGE_BYTES)
        self.assertEqual(daemon_mod._MAX_WS_MESSAGE_BYTES, 8 * 1024 * 1024)

        sent_frames: list[tuple[int, bytes]] = []

        class DummyClient:
            auth_timeout_s = 1.0

            async def _send_frame(self, writer: Any, opcode: int, payload: bytes) -> None:
                sent_frames.append((opcode, payload))

        dummy = DummyClient()
        # Normal payload passes through intact
        asyncio.run(daemon_mod.DesktopRelayWsClient._send_rpc_result_safe(dummy, None, "req-ok", {"ok": True}))
        self.assertEqual(len(sent_frames), 1)
        ok_decoded = json.loads(sent_frames[0][1].decode("utf-8"))
        self.assertEqual(ok_decoded["id"], "req-ok")
        self.assertTrue(ok_decoded["result"]["ok"])

        # Oversized payload converts into bounded RPC_RESULT_TOO_LARGE instead of dropping WS
        oversized = {"stdout": "x" * (daemon_mod._MAX_WS_MESSAGE_BYTES + 1024)}
        asyncio.run(daemon_mod.DesktopRelayWsClient._send_rpc_result_safe(dummy, None, "req-1", oversized))
        self.assertEqual(len(sent_frames), 2)
        decoded = json.loads(sent_frames[1][1].decode("utf-8"))
        self.assertEqual(decoded["id"], "req-1")
        self.assertFalse(decoded["result"]["ok"])
        self.assertEqual(decoded["result"]["error"], "RPC_RESULT_TOO_LARGE")
        self.assertEqual(decoded["result"]["error_code"], "RPC_RESULT_TOO_LARGE")
        self.assertEqual(decoded["result"]["max_bytes"], 8 * 1024 * 1024)

    def test_ws_auth_readiness_non_blocking_cached_and_busy_fallback(self) -> None:
        daemon_mod = _load_module("cc_daemon_ready_mod", "desktop-agent/chaos_desktop_daemon.py")

        class SlowExecutor:
            def get_readiness(self) -> dict[str, Any]:
                return {"ok": True, "platform": "linux"}

        class DummyDaemon:
            def __init__(self, *, slow: bool = False) -> None:
                self.executor = SlowExecutor()
                self._slow = slow

            async def _run_on_exec_thread(self, fn: Any, *args: Any) -> Any:
                if self._slow:
                    await asyncio.Event().wait()
                return fn(*args)

        class DummyClient:
            def __init__(self, daemon: Any) -> None:
                self.daemon = daemon
                self.auth_timeout_s = 1.25  # wait_cap = 0.25s

        # 1. Fresh readiness caches on daemon
        d_fast = DummyDaemon(slow=False)
        c_fast = DummyClient(d_fast)
        res_fresh = asyncio.run(daemon_mod.DesktopRelayWsClient._resolve_ws_auth_readiness(c_fast))
        self.assertEqual(res_fresh, {"ok": True, "platform": "linux"})
        self.assertEqual(getattr(d_fast, "_cached_ws_readiness"), {"ok": True, "platform": "linux"})

        # 2. Saturated exec pool returns cached readiness within wait_cap
        d_fast._slow = True
        res_cached = asyncio.run(daemon_mod.DesktopRelayWsClient._resolve_ws_auth_readiness(c_fast))
        self.assertEqual(res_cached, {"ok": True, "platform": "linux"})

        # 3. Cold saturated exec pool returns bounded busy_exec_pool fallback
        d_cold = DummyDaemon(slow=True)
        c_cold = DummyClient(d_cold)
        res_busy = asyncio.run(daemon_mod.DesktopRelayWsClient._resolve_ws_auth_readiness(c_cold))
        self.assertEqual(res_busy, {"ok": True, "busy_exec_pool": True})

    def test_named_devices_seed_from_nofollow_file_and_reject_symlink(self) -> None:
        relay_mod = _load_module("cc_relay_seed_mod", "relay-server/chaos_control_relay.py")
        with tempfile.TemporaryDirectory() as td:
            seed_file = Path(td) / "named-devices.json"
            seed_file.write_text(
                json.dumps(
                    [
                        {
                            "nickname": "primary-mobile",
                            "device_id": "dev-mobile-alpha",
                            "platform": "android",
                            "hardware_model": "Android Flagship A",
                        },
                        {
                            "nickname": "secondary-mobile",
                            "device_id": "dev-mobile-beta",
                            "platform": "android",
                            "hardware_model": "Android Flagship B",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            old_file = os.environ.get("CHAOS_NAMED_DEVICES_FILE")
            old_json = os.environ.get("CHAOS_NAMED_DEVICES_JSON")
            os.environ.pop("CHAOS_NAMED_DEVICES_JSON", None)
            os.environ["CHAOS_NAMED_DEVICES_FILE"] = str(seed_file)
            try:
                st = relay_mod.RelayState("a" * 64)
                snap = st.snapshot_named_mobile_devices()
                nicks = {d["nickname"] for d in snap}
                self.assertIn("primary-mobile", nicks)
                self.assertIn("secondary-mobile", nicks)
                # Verify seeded sessions include task_lock parity with _ensure_mobile_session
                self.assertIn("task_lock", st.mobile_sessions["primary-mobile"])
                self.assertFalse(st.mobile_sessions["primary-mobile"]["online"])

                # Primary mobile nickname seeded must share st.task_lock (not a fresh Lock)
                os.environ.pop("CHAOS_NAMED_DEVICES_FILE", None)
                os.environ["CHAOS_NAMED_DEVICES_JSON"] = json.dumps(
                    [{"nickname": "phone", "device_id": "dev-prim", "platform": "android"}]
                )
                st_prim = relay_mod.RelayState("a" * 64)
                self.assertIs(st_prim.mobile_sessions["phone"]["task_lock"], st_prim.task_lock)

                # Explicit empty named_devices key must not fall through to devices key
                os.environ["CHAOS_NAMED_DEVICES_JSON"] = json.dumps(
                    {"named_devices": [], "devices": [{"nickname": "fallback-mob"}]}
                )
                st_empty = relay_mod.RelayState("a" * 64)
                self.assertNotIn("fallback-mob", st_empty.mobile_sessions)

                # Symlink target must be rejected via O_NOFOLLOW
                os.environ.pop("CHAOS_NAMED_DEVICES_JSON", None)
                sym = Path(td) / "seed-link.json"
                os.symlink(seed_file, sym)
                os.environ["CHAOS_NAMED_DEVICES_FILE"] = str(sym)
                st_sym = relay_mod.RelayState("a" * 64)
                self.assertNotIn("primary-mobile", st_sym.mobile_sessions)
                self.assertNotIn("secondary-mobile", st_sym.mobile_sessions)
            finally:
                if old_file is None:
                    os.environ.pop("CHAOS_NAMED_DEVICES_FILE", None)
                else:
                    os.environ["CHAOS_NAMED_DEVICES_FILE"] = old_file
                if old_json is None:
                    os.environ.pop("CHAOS_NAMED_DEVICES_JSON", None)
                else:
                    os.environ["CHAOS_NAMED_DEVICES_JSON"] = old_json


if __name__ == "__main__":
    unittest.main()
