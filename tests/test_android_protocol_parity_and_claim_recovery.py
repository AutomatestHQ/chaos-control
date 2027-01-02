"""Tests for ADR-MOB-ARCH-006 parity gate and ADR-MOB-ARCH-007 claim recovery."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from core.drive_claim_recovery import (
    SHUTDOWN_ERROR_CODE,
    UNKNOWN_OUTCOME_CODE,
    ActiveClaimKeepaliveGovernor,
    ClaimDispatchStage,
    build_shutdown_interrupted_receipt,
)
from scripts.ci.check_android_protocol_parity import audit_parity


def _fx(tmp: str, cmds: list[str], java: str) -> tuple[Path, Path, Path]:
    t = Path(tmp)
    m = t / "m.json"
    m.write_text(json.dumps({"sets": {"SHARED_V3_COMMANDS": cmds}}), encoding="utf-8")
    bg = t / "ChaosBgUserService.java"
    bg.write_text(java, encoding="utf-8")
    return m, bg, t


class TestAndroidProtocolParityAndClaimRecovery(unittest.TestCase):
    def test_parity_48_shared_commands_and_strict_selector_aliases(self) -> None:
        r = audit_parity(strict_selector_aliases=True)
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["shared_count"], r["registry_matched"], r["java_matched"]), (48, 48, 48))
        self.assertEqual(r["missing_alias_pairs"], [])

    def test_parity_detects_missing_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m, bg, t = _fx(tmp, ["ping", "ui.ghost"], 'case "ping": break;')
            r = audit_parity(manifest_path=m, bg_service_path=bg, java_dir=t)
            self.assertFalse(r["ok"])
            self.assertIn("ui.ghost", r["missing_in_java"])

    def test_strict_aliases_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m, bg, t = _fx(
                tmp,
                ["ping"],
                'case "ping": resolveAliasedStrictSelector(req,"desc","content_desc"); '
                'resolveAliasedStrictSelector(req,"ref","node_ref");',
            )
            self.assertTrue(
                audit_parity(manifest_path=m, bg_service_path=bg, java_dir=t, strict_selector_aliases=True)["ok"]
            )

    def test_strict_aliases_fail_when_missing_or_split_or_commented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m, bg, t = _fx(tmp, ["ping"], 'case "ping": req.optString("resource_id");')
            r = audit_parity(manifest_path=m, bg_service_path=bg, java_dir=t, strict_selector_aliases=True)
            self.assertFalse(r["ok"])
            self.assertEqual(len(r["missing_alias_pairs"]), 2)

            # Split raw req.optString without resolveAliasedStrictSelector MUST fail strict mode
            m2, bg2, t2 = _fx(
                tmp,
                ["ping"],
                'case "ping": req.optString("desc"); req.optString("content_desc"); '
                'req.optString("ref"); req.optString("node_ref"); '
                '// resolveAliasedStrictSelector(req,"desc","content_desc");',
            )
            r2 = audit_parity(manifest_path=m2, bg_service_path=bg2, java_dir=t2, strict_selector_aliases=True)
            self.assertFalse(r2["ok"])
            self.assertEqual(len(r2["missing_alias_pairs"]), 2)

            # Commented-out command case must not satisfy parity
            m3, bg3, t3 = _fx(tmp, ["ping", "ui.ghost"], 'case "ping": break; /* case "ui.ghost": break; */')
            r3 = audit_parity(manifest_path=m3, bg_service_path=bg3, java_dir=t3, strict_selector_aliases=False)
            self.assertFalse(r3["ok"])
            self.assertIn("ui.ghost", r3["missing_in_java"])

    def test_pre_dispatch_receipt_retryable(self) -> None:
        for st in (ClaimDispatchStage.CLAIMED_PRE_DOWNLOAD, ClaimDispatchStage.DOWNLOADED_PRE_DISPATCH):
            r = build_shutdown_interrupted_receipt("t1", "f.json", st)
            self.assertEqual(
                (r["error_code"], r["safe_to_retry"], r["unknown_outcome_no_retry"]),
                (SHUTDOWN_ERROR_CODE, True, False),
            )

    def test_in_flight_receipt_no_retry(self) -> None:
        for st, n in (
            (ClaimDispatchStage.DISPATCHED_IN_FLIGHT, 0),
            (ClaimDispatchStage.DOWNLOADED_PRE_DISPATCH, 1),
        ):
            r = build_shutdown_interrupted_receipt("t2", "f.json", st, steps_executed=n)
            self.assertEqual(
                (r["safe_to_retry"], r["unknown_outcome_no_retry"], r["outcome_class"]),
                (False, True, UNKNOWN_OUTCOME_CODE),
            )

    def test_keepalive_scale_to_zero(self) -> None:
        g = ActiveClaimKeepaliveGovernor(max_hold_idle_s=60.0)
        self.assertFalse(g.should_hold_container_awake(0, 0.0))
        self.assertTrue(g.should_hold_container_awake(1, 0.0))
        self.assertTrue(g.should_hold_container_awake(2, 59.9))
        self.assertFalse(g.should_hold_container_awake(1, 60.0))


if __name__ == "__main__":
    unittest.main()
