#!/usr/bin/env python3
"""WORM hash-chained audit records and denial-layer separation."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.audit_log import CampaignAuditLog


class WormAccessAuditTests(unittest.TestCase):
    def test_hash_chain_mode_and_denial_layers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "audit.jsonl"
            log = CampaignAuditLog(path)
            first = log.append("access", {"decision": "DENY", "denial_layer": "PERIMETER_TRANSPORT"})
            second = log.append("access", {"decision": "DENY", "denial_layer": "LEASE_POLICY"})
            third = log.append("access", {"decision": "DENY", "denial_layer": "CONTENT_SCANNER"})
            self.assertEqual(first["prev_record_sha256"], "0" * 64)
            self.assertEqual(second["prev_record_sha256"], first["record_sha256"])
            self.assertEqual(third["prev_record_sha256"], second["record_sha256"])
            self.assertEqual(first["denial_layer"], "PERIMETER_TRANSPORT")
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            self.assertEqual(mode, 0o600)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            rec = json.loads(lines[1])
            self.assertEqual(rec["prev_record_sha256"], first["record_sha256"])
            resumed = CampaignAuditLog(path)
            fourth = resumed.append("access", {"decision": "DENY", "denial_layer": "LEASE_POLICY"})
            self.assertEqual(fourth["prev_record_sha256"], third["record_sha256"])


if __name__ == "__main__":
    unittest.main()
