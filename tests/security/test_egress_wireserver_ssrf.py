#!/usr/bin/env python3
"""#159 WireServer / IMDS / DNS-rebinding egress classifier."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.attachment_handle_quarantine import assert_safe_upload_path
from security.egress_url_classifier import classify_egress_url


class EgressWireserverTests(unittest.TestCase):
    def test_blocks_metadata_and_private(self) -> None:
        for url in (
            "http://168.63.129.16/metadata",
            "http://169.254.169.254/latest/meta-data",
            "http://100.100.100.200/",
            "http://10.0.0.8/",
            "http://[fd00:ec2::254]/",
        ):
            decision = classify_egress_url(url)
            self.assertFalse(decision["ok"], url)

    def test_dns_rebinding_to_private_is_blocked(self) -> None:
        decision = classify_egress_url(
            "https://public.example/path",
            resolver=lambda _name: ["10.1.2.3"],
        )
        self.assertFalse(decision["ok"])
        self.assertEqual(decision["reason"], "non_public")

    def test_upload_rejects_ssh_key_outside_staging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                assert_safe_upload_path(str(Path.home() / ".ssh" / "id_rsa"), staging_root=td)


if __name__ == "__main__":
    unittest.main()
