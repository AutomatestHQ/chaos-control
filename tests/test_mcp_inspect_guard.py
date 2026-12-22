#!/usr/bin/env python3
"""#156 Host + bearer inspect guard and 2k preview cap."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP = REPO_ROOT / "desktop-agent"
for p in (REPO_ROOT, DESKTOP):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from mcp_inspect_guard import (  # noqa: E402
    cap_inspect_response,
    guard_inspect_request,
    preview_untrusted_state,
)


class McpInspectGuardTests(unittest.TestCase):
    def test_rejects_bad_host_and_missing_bearer(self) -> None:
        with self.assertRaises(PermissionError):
            guard_inspect_request({"host": "evil.example", "authorization": "Bearer tok"}, "tok")
        with self.assertRaises(PermissionError):
            guard_inspect_request({"host": "127.0.0.1", "authorization": "Bearer nope"}, "tok")

    def test_accepts_loopback_bearer(self) -> None:
        result = guard_inspect_request({"host": "127.0.0.1:8765", "authorization": "Bearer tok"}, "tok")
        self.assertIsNone(result)

    def test_preview_caps_at_2000(self) -> None:
        preview = preview_untrusted_state("x" * 2500)
        self.assertTrue(preview["truncated"])
        self.assertEqual(len(str(preview["preview"])), 2000)
        self.assertTrue(preview["untrusted_user_state"])

    def test_caps_session_status_preview(self) -> None:
        resp = {
            "result": {
                "structuredContent": {"cmd": "session.status", "state": "S" * 2500},
            }
        }
        capped = cap_inspect_response(resp)
        preview = capped["result"]["structuredContent"]["state"]
        self.assertEqual(len(preview["preview"]), 2000)


if __name__ == "__main__":
    unittest.main()
