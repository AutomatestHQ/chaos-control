#!/usr/bin/env python3
"""#109 timeout fingerprint reconciliation and process-group reap."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.timeout_reconcile import browser_miss, reap_process_group, reconcile_after_timeout


class TimeoutReconcileTests(unittest.TestCase):
    def test_mutation_drift_latches_unknown_no_retry(self) -> None:
        same = reconcile_after_timeout(
            surface="desktop",
            pre={"root_id": "r"},
            live={"root_id": "r"},
            mutating=True,
        )
        self.assertEqual(same["status"], "UNCHANGED")
        drifted = reconcile_after_timeout(
            surface="desktop",
            pre={"root_id": "r"},
            live={"root_id": "other"},
            mutating=True,
        )
        self.assertEqual(drifted["status"], "UNCERTAIN_RECONCILE_REQUIRED")
        self.assertEqual(drifted["latch"], "UNKNOWN_NO_RETRY")
        self.assertTrue(drifted["invalidate_reviewing"])

    def test_pgid_reap_and_browser_miss(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        try:
            reaped = reap_process_group(proc.pid, grace_s=0.2)
            self.assertTrue(reaped["children_reaped"])
        finally:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait(timeout=5)
        miss = browser_miss()
        self.assertTrue(miss["ok"])
        self.assertFalse(miss["present"])
        self.assertEqual(miss["http_status"], 200)


if __name__ == "__main__":
    unittest.main()
