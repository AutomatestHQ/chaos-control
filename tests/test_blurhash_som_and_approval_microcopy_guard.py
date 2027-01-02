# SPDX-License-Identifier: MIT
"""Unit tests for core.blurhash_som_and_approval_microcopy_guard."""

from __future__ import annotations

import time
import unittest

from core import blurhash_som_and_approval_microcopy_guard as g


class TestChaosControlUiUx101Guard(unittest.TestCase):
    def test_blurhash_and_hidpi_som_verification(self) -> None:
        bh = "L" + "0" * 27  # flag 'L' = 21 -> nx=(21%9)+1=4, ny=(21//9)+1=3 -> 4 + 24 = 28 chars
        res = g.verify_fleet_thumbnail_blurhash(bh, 1080, 2400)
        self.assertTrue(res["ok"])
        self.assertEqual((res["nx"], res["ny"]), (4, 3))
        self.assertFalse(g.verify_fleet_thumbnail_blurhash(bh, True, 2400)["ok"])  # type: ignore[arg-type]
        # R1 P2-7: sizeFlag 81/82 ('}'/'~') yields ny=10 and must be rejected
        self.assertFalse(g.verify_fleet_thumbnail_blurhash("}" + "0" * 23, 1080, 2400)["ok"])
        self.assertFalse(g.verify_fleet_thumbnail_blurhash("~" + "0" * 43, 1080, 2400)["ok"])

        som = g.verify_hidpi_som_capture(1080, 2400, 2160, 4800, 2.5)
        self.assertTrue(som["ok"])
        self.assertFalse(g.verify_hidpi_som_capture(1080, 2400, 1080, 2400, 2.0)["ok"])
        with self.assertRaises(ValueError):
            g.verify_hidpi_som_capture(1080, 2400, 2160, 4800, float("nan"))

    def test_single_approval_front_loaded_microcopy(self) -> None:
        ok = g.audit_single_approval_card_microcopy(
            title="Publish 10 GitHub Epics on desktop",
            primary_cta="Approve campaign",
            cancel_cta="Cancel batch",
            error_remedy="Relay offline; verify chaos-control-relay.service on desktop.",
        )
        self.assertTrue(ok["ok"])

        bad = g.audit_single_approval_card_microcopy(
            title="Are you sure you want to proceed?",
            primary_cta="Submit",
            cancel_cta="OK",
            error_remedy="Failed",
            approval_budget=2,
            hit_target_dp=36,
        )
        self.assertFalse(bad["ok"])
        self.assertIn("APPROVAL_BUDGET_VIOLATION", bad["issues"])
        self.assertIn("UN_FRONT_LOADED_TITLE", bad["issues"])
        self.assertIn("NON_VERB_OBJECT_PRIMARY_CTA", bad["issues"])

        # Bidi/Cf control and PII/secret in card copy must be rejected
        synth_pat = "ghp" + "_12345678901234567890abcd"
        dirty = g.audit_single_approval_card_microcopy(
            title="Publish\u202e batch on desktop",
            primary_cta="Approve campaign",
            cancel_cta="Cancel batch",
            error_remedy=f"Relay failed with token {synth_pat} contact user@example.com",
        )
        self.assertFalse(dirty["ok"])
        self.assertIn("BIDI_OR_CONTROL_IN_CARD_COPY", dirty["issues"])
        self.assertIn("PII_OR_SECRET_IN_CARD_COPY", dirty["issues"])

        # R2 P1-3: linear-time ReDoS check on 50k chars without '@' domain (< 0.1s)
        t0 = time.monotonic()
        g.audit_single_approval_card_microcopy(
            title="Approve batch",
            primary_cta="Approve batch",
            cancel_cta="Cancel batch",
            error_remedy="Retry later " + ("a" * 50_000) + "@",
        )
        self.assertLess(time.monotonic() - t0, 0.1)


if __name__ == "__main__":
    unittest.main()
