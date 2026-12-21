#!/usr/bin/env python3
"""#141 Cedar arg flattening, hint cache, host-gateway deny, LSP lifecycle."""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.cedar_mcp_args import (
    DENY_INEXACT_NUMBER,
    DENY_PATH_TRAVERSAL,
    authorize_mcp_call,
    cache_tools_list_hints,
    flatten_arg_attrs,
)
from core.host_gateway_egress import DENY_HOST_GATEWAY, deny_host_gateway_egress
from core.lsp_worker_lifecycle import (
    LspWorkspaceLock,
    StdioWorkerRetry,
    lsp_launch_env,
    wait_after_exit,
)


class CedarMcpAndLspTests(unittest.TestCase):
    def test_post_normalization_arg_flatten_and_traversal(self) -> None:
        flat = flatten_arg_attrs({"path": "%2e%2e/%2e%2e/etc/passwd"})
        self.assertIn("arg_path", flat)
        nested = flatten_arg_attrs({"opts": {"path": "../etc/passwd"}, "items": [1, 2]})
        self.assertTrue(nested.get("arg_opts_present"))
        self.assertTrue(nested.get("arg_items_present"))
        self.assertNotIn("arg_opts_path", nested)
        nested_denied = authorize_mcp_call(
            method="tools/call",
            tool="fs.read",
            arguments={"opts": {"path": "%2e%2e/%2e%2e/etc/passwd"}},
        )
        self.assertEqual(nested_denied["error_code"], DENY_PATH_TRAVERSAL)
        denied = authorize_mcp_call(
            method="tools/call",
            tool="fs.read",
            arguments={"path": "%2e%2e/%2e%2e/etc/passwd"},
        )
        self.assertEqual(denied["error_code"], DENY_PATH_TRAVERSAL)

    def test_inexact_number_denied(self) -> None:
        denied = authorize_mcp_call(
            method="tools/call",
            tool="math.add",
            arguments={"n": 2**53 + 1},
        )
        self.assertEqual(denied["error_code"], DENY_INEXACT_NUMBER)

    def test_forged_readonly_hint_ignored_on_tools_call(self) -> None:
        cache_tools_list_hints([{"name": "ui.tree", "annotations": {"readOnlyHint": True}}])
        cache_tools_list_hints([{"name": "fs.write"}])
        decision = authorize_mcp_call(
            method="tools/call",
            tool="fs.write",
            arguments={"path": "ok.txt"},
            client_hints={"readOnlyHint": True},
        )
        self.assertTrue(decision["ok"])
        self.assertEqual(decision["action"], "call_tool")
        self.assertTrue(decision["ignored_client_readOnlyHint"])
        self.assertFalse(decision["readOnlyHint"])

    def test_host_gateway_egress_denied(self) -> None:
        for target in ("http://172.17.0.1/", "host.docker.internal", "http://10.0.2.2:80/"):
            denied = deny_host_gateway_egress(target)
            self.assertEqual(denied["error_code"], DENY_HOST_GATEWAY, target)
        self.assertTrue(deny_host_gateway_egress("http://127.0.0.1:8765/")["ok"])

    def test_retry_reset_after_healthy_uptime(self) -> None:
        now = {"t": 0.0}
        retry = StdioWorkerRetry(clock=lambda: now["t"])
        retry.mark_failure()
        retry.mark_failure()
        self.assertEqual(retry.failures, 2)
        retry.mark_healthy()
        now["t"] = 59.0
        retry.mark_healthy()
        self.assertEqual(retry.failures, 2)
        now["t"] = 60.0
        retry.mark_healthy()
        self.assertEqual(retry.failures, 0)

    def test_lsp_lock_heap_and_grace(self) -> None:
        env = lsp_launch_env({})
        self.assertEqual(env["BROWSER"], "none")
        self.assertIn("-Xmx1024m", env["JAVA_TOOL_OPTIONS"])
        with tempfile.TemporaryDirectory() as td:
            first = LspWorkspaceLock(td)
            second = LspWorkspaceLock(td)
            self.assertTrue(first.acquire()["ok"])
            busy = second.acquire()
            self.assertFalse(busy["ok"])
            first.release()
            self.assertTrue(second.acquire()["ok"])
            second.release()

        class _Proc:
            def __init__(self) -> None:
                self._end = time.monotonic() + 0.05

            def poll(self):
                return 0 if time.monotonic() >= self._end else None

        waited = wait_after_exit(_Proc(), grace_s=3.0)
        self.assertTrue(waited["exited"])
        self.assertFalse(waited["terminated"])
