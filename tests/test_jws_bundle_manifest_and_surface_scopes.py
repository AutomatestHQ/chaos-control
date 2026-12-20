#!/usr/bin/env python3
"""#110 detached ES256 JWS bundle manifests and per-surface leases."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.surface_leases import authorize_surface, confine_transfer_path, mint_surface_lease, revoke_on_unlink
from security.chaos_crypto import generate_p256_keypair
from security.jws_bundle import sign_bundle_manifest, verify_bundle_manifest


class JwsAndSurfaceLeaseTests(unittest.TestCase):
    def test_jws_roundtrip_and_cli_flag(self) -> None:
        priv, spki = generate_p256_keypair()
        token = sign_bundle_manifest(
            {"archive_name": "chaos-control-desktop.zip", "sha256": "ab" * 32, "platform": "linux"},
            priv_pem=priv,
            spki_der=spki,
        )
        payload = verify_bundle_manifest(token, spki_der=spki)
        self.assertEqual(payload["archive_name"], "chaos-control-desktop.zip")
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "ci" / "verify_desktop_bundle.py"), "--verify-jws"],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_surface_scopes_unlink_and_transfer_confine(self) -> None:
        lease = mint_surface_lease(campaign_id="c1", surfaces=["desktop", "cli"], generation_epoch=1)
        self.assertTrue(authorize_surface(lease, "desktop"))
        self.assertFalse(authorize_surface(lease, "browser"))
        revoked = revoke_on_unlink(lease, generation_epoch=2)
        self.assertFalse(authorize_surface(revoked, "desktop"))
        path = confine_transfer_path("/tmp/workspace", "task1", "out.bin")
        self.assertIn(".chaos-transfers/task1/out.bin", path.replace("\\", "/"))
        with self.assertRaises(ValueError):
            confine_transfer_path("/tmp/workspace", "task1", "../escape.bin")


if __name__ == "__main__":
    unittest.main()
