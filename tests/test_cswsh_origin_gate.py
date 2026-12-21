#!/usr/bin/env python3
"""#145 CSWSH Origin/Host/secret gate and 64-frame cap."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.cswsh_origin_gate import CSWSH_DENIED, FrameCap, authorize_upgrade


class CswshOriginGateTests(unittest.TestCase):
    def test_cross_origin_rebind_and_empty_secret_denied(self) -> None:
        evil = authorize_upgrade(host="127.0.0.1:8765", origin="https://evil.example", secret="tok")
        self.assertEqual(evil["error_code"], CSWSH_DENIED)
        rebound = authorize_upgrade(host="attacker.tld", origin="http://127.0.0.1", secret="tok")
        self.assertEqual(rebound["error_code"], CSWSH_DENIED)
        empty = authorize_upgrade(host="127.0.0.1", origin="http://127.0.0.1", secret="")
        self.assertEqual(empty["error_code"], CSWSH_DENIED)
        ok = authorize_upgrade(host="127.0.0.1:8765", origin="http://127.0.0.1", secret="tok")
        self.assertTrue(ok["ok"])

    def test_stream_keeps_last_64_frames(self) -> None:
        cap = FrameCap()
        last = None
        for i in range(70):
            last = cap.push(i)
        self.assertEqual(len(cap.frames), 64)
        self.assertEqual(cap.frames[0], 6)
        self.assertFalse(last["ok"])
