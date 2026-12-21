#!/usr/bin/env python3
"""PAM entitlement vs etag grant and pre-seal capability scanner."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.entitlements import EntitlementError, EntitlementProfile, mint_grant
from scripts.ci.derive_envelope_capabilities import CapabilityScanError, derive_capabilities


class PamEntitlementGrantTests(unittest.TestCase):
    def test_grant_etag_ttl_and_max_approvals(self) -> None:
        profile = EntitlementProfile("ent-1", ["mobile"], ["ui."], 60_000)
        grant = mint_grant(profile, ttl_ms=10_000, now_ms=1_000)
        grant.authorize(profile, "mobile", "ui.tap", now_ms=2_000)
        with self.assertRaises(EntitlementError):
            mint_grant(profile, ttl_ms=10_000, approvals_consumed=1)
        etag = grant.etag
        grant.revoke(etag)
        with self.assertRaises(EntitlementError):
            grant.authorize(profile, "mobile", "ui.tap", now_ms=2_000)
        grant2 = mint_grant(profile, ttl_ms=10_000, now_ms=1_000)
        with self.assertRaises(EntitlementError) as ctx:
            grant2.revoke("deadbeef")
        self.assertEqual(ctx.exception.status, 412)

    def test_capability_scanner_rejects_undeclared_and_overprivilege(self) -> None:
        plan = {"target_slot": "mobile", "steps": [{"cmd": "ui.tree"}, {"cmd": "ui.tap"}]}
        out = derive_capabilities(plan, lease_slots=["mobile"], lease_prefixes=["ui."])
        self.assertIn("ui.tap", out["mutating_commands"])
        with self.assertRaises(CapabilityScanError):
            derive_capabilities({"steps": [{"cmd": "not.a.real.cmd"}]})
        with self.assertRaises(CapabilityScanError):
            derive_capabilities(plan, lease_prefixes=["desktop."])

    def test_seal_lease_enforces_entitlement_permits(self) -> None:
        from core.campaign_runner import CampaignRunner
        from security.chaos_crypto import ChaosSecurityError

        plan = {
            "campaign_id": "camp-ent-deny",
            "steps": [{"cmd": "desktop.act", "action": "click"}],
            "entitlement": {
                "entitlement_id": "ent-mobile",
                "allowed_slots": ["mobile"],
                "allowed_command_prefixes": ["ui."],
                "max_request_duration_ms": 60_000,
            },
        }
        with self.assertRaises(ChaosSecurityError) as ctx:
            CampaignRunner().seal_lease(plan, target_slot="desktop", now_ms=1_800_000_000_000)
        self.assertEqual(ctx.exception.code, "ENTITLEMENT_DENIED")


if __name__ == "__main__":
    unittest.main()
