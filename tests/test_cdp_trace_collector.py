#!/usr/bin/env python3
"""#149 zero-leak CDP trace collector (#3078, #3692, GHSA-3pvj-jv98-qhjq)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import cdp_trace_collector as ctc  # noqa: E402

RUNS = 10
CHUNK_EVENTS = 100
EVENT_PAD = "x" * 1024


class CdpTraceCollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name) / "traces"
        self.dir.mkdir(mode=0o700)
        os.chmod(self.dir, 0o700)
        self.sent: list[tuple[str, dict]] = []

    def tearDown(self) -> None:
        self._td.cleanup()

    def _send(self, method: str, params: dict) -> dict:
        self.sent.append((method, params))
        return {}

    def test_async_depth_only_inside_window_and_valid_json(self) -> None:
        col = ctc.CdpTraceCollector(self._send, self.dir)
        path = col.start("t1")
        self.assertEqual(self.sent[0], ("Debugger.setAsyncCallStackDepth", {"maxDepth": 32}))
        col.on_data_collected({"value": [{"name": "a"}, {"name": "b"}]})
        res = col.stop()
        self.assertEqual(self.sent[-1], ("Debugger.setAsyncCallStackDepth", {"maxDepth": 0}))
        self.assertEqual(res["async_depth"], 0)
        doc = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in doc["traceEvents"]], ["a", "b"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_error_path_resets_depth(self) -> None:
        def failing(method: str, params: dict) -> dict:
            self.sent.append((method, params))
            if method == "Tracing.start":
                raise RuntimeError("cdp gone")
            return {}

        col = ctc.CdpTraceCollector(failing, self.dir)
        with self.assertRaises(RuntimeError):
            col.start("t2")
        self.assertEqual(self.sent[-1], ("Debugger.setAsyncCallStackDepth", {"maxDepth": 0}))
        self.assertFalse(col.active)

    def test_world_writable_or_symlink_dir_refused(self) -> None:
        loose = Path(self._td.name) / "loose"
        loose.mkdir()
        os.chmod(loose, 0o777)
        with self.assertRaises(ctc.TraceCollectorError):
            ctc.CdpTraceCollector(self._send, loose)
        link = Path(self._td.name) / "link"
        link.symlink_to(self.dir)
        with self.assertRaises(ctc.TraceCollectorError):
            ctc.CdpTraceCollector(self._send, link)

    def test_existing_or_symlinked_output_never_followed(self) -> None:
        victim = Path(self._td.name) / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        (self.dir / "t3.trace.json").symlink_to(victim)
        col = ctc.CdpTraceCollector(self._send, self.dir)
        with self.assertRaises(OSError):
            col.start("t3")
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_byte_cap_truncates(self) -> None:
        col = ctc.CdpTraceCollector(self._send, self.dir, max_bytes=4096)
        col.start("cap")
        col.on_data_collected({"value": [{"p": EVENT_PAD} for _ in range(20)]})
        res = col.stop()
        self.assertTrue(res["truncated"])
        self.assertLessEqual(res["bytes"], 4096)
        json.loads(Path(res["path"]).read_text(encoding="utf-8"))

    def test_repeated_large_traces_keep_memory_flat(self) -> None:
        """10 consecutive ~2 MiB streamed traces: Python heap peak stays flat (no #3078 growth)."""
        tracemalloc.start()
        try:
            peaks = []
            for run in range(RUNS):
                col = ctc.CdpTraceCollector(self._send, self.dir)
                col.start(f"run{run}")
                for _ in range(20):
                    col.on_data_collected({"value": [{"p": EVENT_PAD, "i": i} for i in range(CHUNK_EVENTS)]})
                res = col.stop()
                self.assertGreater(res["bytes"], 2 * 1000 * 1000)
                os.unlink(res["path"])
                peaks.append(tracemalloc.get_traced_memory()[1])
                tracemalloc.reset_peak()
        finally:
            tracemalloc.stop()
        self.assertLess(max(peaks), 2 * 1024 * 1024)
        self.assertLess(max(peaks) - min(peaks), 512 * 1024)

    def test_live_browser_manager_exposes_trace_window(self) -> None:
        import shaft_mcp_bridge as smb

        mgr = smb.BrowserSessionManager(mock_backend=True)
        mgr._backend_kind = "playwright"
        mgr._page = object()
        handlers: dict = {}

        class CDP:
            def on(self, name, cb):
                handlers[name] = cb

            def send(self, method, params):
                return {}

        class Ctx:
            def new_cdp_session(self, page):
                return CDP()

        mgr._context = Ctx()
        res = mgr.trace_start(self.dir, "live")
        self.assertTrue(res["ok"])
        self.assertEqual(res["cmd"], "browser.trace_start")
        self.assertIn("Tracing.dataCollected", handlers)
        handlers["Tracing.dataCollected"]({"value": [{"name": "unit"}]})
        mgr._teardown_playwright()
        self.assertIsNone(getattr(mgr, "_trace", None))
        self.assertIn("unit", Path(res["path"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
