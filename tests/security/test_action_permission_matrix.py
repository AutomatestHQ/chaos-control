#!/usr/bin/env python3
"""#157 per-sub-action lease matrix."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.action_permission_matrix import enforce_sub_action
from security.token_audience_guard import (
    reject_unauthenticated_forwarded_user,
    strip_ambient_auth_headers,
)


class ActionPermissionMatrixTests(unittest.TestCase):
    def test_observe_without_input(self) -> None:
        allowed = ["desktop.observe"]
        enforce_sub_action({"cmd": "desktop.observe"}, allowed)
        with self.assertRaises(PermissionError):
            enforce_sub_action({"cmd": "desktop.input"}, allowed)

    def test_empty_matrix_is_unenforced(self) -> None:
        self.assertFalse(enforce_sub_action({"cmd": "ping"}, ())["enforced"])

    def test_strips_ambient_auth_unless_audience_bound(self) -> None:
        headers = {"Authorization": "Bearer secret", "Accept": "application/json", "X-Forwarded-User": "alice"}
        stripped = strip_ambient_auth_headers(headers, audience_bound=False)
        self.assertNotIn("Authorization", stripped)
        self.assertNotIn("X-Forwarded-User", stripped)
        kept = strip_ambient_auth_headers(headers, audience_bound=True)
        self.assertEqual(kept["Authorization"], "Bearer secret")
        with self.assertRaises(PermissionError):
            reject_unauthenticated_forwarded_user(headers, mtls_or_hmac=False)


if __name__ == "__main__":
    unittest.main()
