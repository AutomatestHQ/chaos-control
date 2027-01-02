"""Regression tests for MOB-18: post-claim asyncio.CancelledError receipt flush."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
import sys
from typing import Any
import unittest
from unittest import mock

RELAY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = RELAY_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(RELAY_DIR))

SPEC = importlib.util.spec_from_file_location("chaos_control_relay_mob18", RELAY_DIR / "chaos_control_relay.py")
assert SPEC is not None and SPEC.loader is not None
relay = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = relay
SPEC.loader.exec_module(relay)


class _FakeDriveClient:
    def __init__(
        self,
        file_meta: dict[str, Any],
        task_doc: dict[str, Any],
        *,
        upload_exc: BaseException | None = None,
    ) -> None:
        self.file_meta = file_meta
        self.task_doc = task_doc
        self.upload_exc = upload_exc
        self.claimed: list[tuple[str, str]] = []
        self.unclaimed: list[str] = []
        self.results: list[tuple[str, dict[str, Any]]] = []
        self.heartbeats: list[tuple[str, dict[str, Any]]] = []

    def get_access_token(self, _cid: str, _csec: str, _rtok: str) -> str:
        return "tok-test"

    def list_unclaimed_tasks(self, _tok: str, _folder_id: str) -> list[dict[str, Any]]:
        return [self.file_meta]

    def claim_file(self, _tok: str, file_id: str, file_name: str) -> dict[str, Any]:
        self.claimed.append((file_id, file_name))
        return {"id": file_id, "name": f"DONE_{file_name}"}

    def download_json(self, _tok: str, _file_id: str) -> dict[str, Any]:
        return dict(self.task_doc)

    def upload_running_heartbeat(
        self,
        _tok: str,
        _results_folder_id: str,
        task_id: str,
        payload: dict[str, Any],
    ) -> None:
        self.heartbeats.append((task_id, payload))

    def upload_result(
        self,
        _tok: str,
        _results_folder_id: str,
        task_id: str,
        payload: dict[str, Any],
    ) -> None:
        if self.upload_exc is not None:
            raise self.upload_exc
        self.results.append((task_id, payload))


class TestMob18CancelledErrorReceipt(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.state = relay.RelayState("0" * 64)
        self.state.devices["desktop"]["enrolled"] = True
        self.state.devices["desktop"]["last_seen_ms"] = self.state.now_ms()
        self.ws_patch = mock.patch.object(self.state, "is_desktop_ws_online", return_value=True)
        self.ws_patch.start()
        self.addCleanup(self.ws_patch.stop)
        self.env_patch = mock.patch.dict(
            "os.environ",
            {
                "GDRIVE_QUEUE_FOLDER_ID": "queue-folder-test",
                "GDRIVE_RESULTS_FOLDER_ID": "results-folder-test",
            },
            clear=False,
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.creds_patch = mock.patch.object(relay, "_drive_credentials", return_value=("cid", "csec", "rtok"))
        self.creds_patch.start()
        self.addCleanup(self.creds_patch.stop)

    async def test_cancelled_after_claim_flushes_receipt_and_reraises(self) -> None:
        file_meta = {
            "id": "file-mob18-1",
            "name": "task-mob18-pub1.json",
            "shared": False,
            "ownedByMe": True,
            "appProperties": {"target_slot": "desktop"},
        }
        task_doc = {"task_id": "mob18-pub1", "cmd": "ping"}
        fake = _FakeDriveClient(file_meta, task_doc)
        exec_started = asyncio.Event()
        hold_open = asyncio.Event()

        async def _slow_exec(_st: Any, _tid: str, _doc: dict[str, Any]) -> dict[str, Any]:
            exec_started.set()
            await hold_open.wait()
            return {"status": "completed"}

        with (
            mock.patch.object(relay, "DRIVE_TASK_HEARTBEAT_INTERVAL_S", 0.02),
            mock.patch.object(relay, "_execute_drive_task_payload", side_effect=_slow_exec),
        ):
            worker = asyncio.create_task(relay.process_drive_queue_once(self.state, drive_client=fake))
            await asyncio.wait_for(exec_started.wait(), timeout=2.0)
            worker.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await worker

        self.assertEqual(fake.claimed, [("file-mob18-1", "task-mob18-pub1.json")])
        self.assertEqual(fake.unclaimed, [])
        self.assertEqual(len(fake.results), 1)
        tid, payload = fake.results[0]
        self.assertEqual(tid, "mob18-pub1")
        self.assertEqual(payload["status"], "error")
        self.assertEqual(payload["error_code"], "RELAY_SHUTDOWN_INTERRUPTED")
        self.assertEqual(payload["dispatch_stage"], "DISPATCHED_IN_FLIGHT")
        self.assertFalse(payload["safe_to_retry"])
        self.assertTrue(payload["unknown_outcome_no_retry"])
        self.assertEqual(payload["outcome_class"], "UNKNOWN_NO_RETRY")
        self.assertEqual(payload["steps_executed"], 0)
        self.assertFalse(payload["output"]["ok"])
        self.assertEqual(payload["output"]["error_code"], "RELAY_SHUTDOWN_INTERRUPTED")
        self.assertTrue(payload["output"]["unknown_outcome_no_retry"])
        self.assertIn("UNKNOWN_NO_RETRY", payload["summary"])
        self.assertTrue(str(payload.get("completed_at") or "").endswith("Z"))

    async def test_cancelled_during_download_emits_safe_pre_dispatch_receipt(self) -> None:
        file_meta = {
            "id": "file-mob18-pre",
            "name": "task-mob18-pre.json",
            "shared": False,
            "ownedByMe": True,
            "appProperties": {"target_slot": "desktop"},
        }
        fake = _FakeDriveClient(file_meta, {"task_id": "mob18-pre", "cmd": "ping"})
        download_started = asyncio.Event()
        hold_open = asyncio.Event()
        real_to_thread = asyncio.to_thread

        async def _intercept_to_thread(fn: Any, *args: Any, **kwargs: Any) -> Any:
            if fn == fake.download_json:
                download_started.set()
                await hold_open.wait()
            return await real_to_thread(fn, *args, **kwargs)

        with mock.patch.object(relay.asyncio, "to_thread", side_effect=_intercept_to_thread):
            worker = asyncio.create_task(relay.process_drive_queue_once(self.state, drive_client=fake))
            await asyncio.wait_for(download_started.wait(), timeout=2.0)
            worker.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await worker

        self.assertEqual(len(fake.results), 1)
        tid, payload = fake.results[0]
        self.assertEqual(tid, "mob18-pre")
        self.assertEqual(payload["dispatch_stage"], "CLAIMED_PRE_DOWNLOAD")
        self.assertTrue(payload["safe_to_retry"])
        self.assertFalse(payload["unknown_outcome_no_retry"])
        self.assertEqual(payload["outcome_class"], "SAFE_PRE_DISPATCH_RETRY")

    async def test_cancelled_receipt_upload_error_still_reraises(self) -> None:
        file_meta = {
            "id": "file-mob18-2",
            "name": "task-mob18-err.json",
            "shared": False,
            "ownedByMe": True,
            "appProperties": {"target_slot": "desktop"},
        }
        task_doc = {"task_id": "mob18-err", "cmd": "ping"}
        fake = _FakeDriveClient(file_meta, task_doc, upload_exc=RuntimeError("network down"))
        exec_started = asyncio.Event()
        hold_open = asyncio.Event()

        async def _slow_exec(_st: Any, _tid: str, _doc: dict[str, Any]) -> dict[str, Any]:
            exec_started.set()
            await hold_open.wait()
            return {"status": "completed"}

        with (
            mock.patch.object(relay, "DRIVE_TASK_HEARTBEAT_INTERVAL_S", 0.02),
            mock.patch.object(relay, "_execute_drive_task_payload", side_effect=_slow_exec),
        ):
            worker = asyncio.create_task(relay.process_drive_queue_once(self.state, drive_client=fake))
            await asyncio.wait_for(exec_started.wait(), timeout=2.0)
            worker.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(worker, timeout=5.0)

        self.assertEqual(fake.claimed, [("file-mob18-2", "task-mob18-err.json")])
        self.assertEqual(fake.results, [])


if __name__ == "__main__":
    unittest.main()
