#!/usr/bin/env python3
"""Unit tests for core.adaptive_cascade and LearningEngine portfolio variants."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from core.adaptive_cascade import (
    CoarseToFineStageCascade,
    MAX_PORTFOLIO_VARIANTS,
    OrderedRecoveryPortfolio,
    RecoveryVariant,
    ResidualIntentSieve,
    SieveEvalMode,
)
from core.learning_engine import LearningEngine


class AdaptiveCascadeTests(unittest.TestCase):
    def test_residual_intent_sieve_savings_and_0600_roundtrip(self) -> None:
        keys = ("mobile:app:a1b2c3d4:open", "mobile:app:a1b2c3d4:pay", "mobile:app:a1b2c3d4:receipt")
        sieve = ResidualIntentSieve()
        sieve.record_outcomes({keys[0]: True, keys[1]: True, keys[2]: False}, mode=SieveEvalMode.ADAPTIVE_RESIDUAL)
        chosen = sieve.choose_intents(keys, SieveEvalMode.ADAPTIVE_RESIDUAL)
        self.assertEqual(chosen, [keys[2]])
        stats = sieve.record_outcomes({keys[2]: True}, mode=SieveEvalMode.ADAPTIVE_RESIDUAL)
        self.assertEqual(stats["evals_saved"], 2)
        self.assertGreater(stats["savings_ratio"], 0.3)
        self.assertEqual(len(sieve.choose_intents(keys, SieveEvalMode.PROMOTION_GATE)), 3)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sieve.json"
            sieve.save_0600(p)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(p)[0]), 0o600)
            loaded = ResidualIntentSieve.load_0600(p)
            self.assertEqual(loaded.witness_set_sha256, sieve.witness_set_sha256)

            if os.name == "posix":
                os.chmod(p, 0o644)
                with self.assertRaises(ValueError):
                    ResidualIntentSieve.load_0600(p)
                link = Path(tmp) / "sieve_link.json"
                link.symlink_to(p)
                with self.assertRaises(ValueError):
                    ResidualIntentSieve.load_0600(link)

    def test_two_part_witness_rejects_noop_and_logs_intermediate_minimum_zero_prompts(self) -> None:
        portfolio = OrderedRecoveryPortfolio([
            RecoveryVariant("v2_oculix", 2, {"method": "oculix_anchor"}),
            RecoveryVariant("v1_a11y", 0, {"method": "a11y_id"}),
        ])
        res = CoarseToFineStageCascade.run_portfolio(
            portfolio,
            lambda v: (
                {"a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "same", "post_tree_sha256": "same", "intermediate_screen_sig": "deadbeef"}
                if v.variant_id == "v1_a11y"
                else {"a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "h1", "post_tree_sha256": "h2"}
            ),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["winning_variant"], "v2_oculix")
        self.assertEqual(res["tried"], ["v1_a11y", "v2_oculix"])
        self.assertEqual(res["unexpected_findings"][0]["status"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertEqual(res["unexpected_findings"][0]["mid_run_approvals_requested"], 0)

    def test_portfolio_cap_and_non_finite_confidence_rejected(self) -> None:
        many = [RecoveryVariant(f"v{i}", i, {"idx": i}) for i in range(MAX_PORTFOLIO_VARIANTS + 2)]
        portfolio = OrderedRecoveryPortfolio(many)
        self.assertEqual(len(portfolio.variants), MAX_PORTFOLIO_VARIANTS)
        bad = CoarseToFineStageCascade.run_portfolio(
            OrderedRecoveryPortfolio([RecoveryVariant("v0", 0, {})]),
            lambda _v: {"confidence": float("nan"), "a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "a", "post_tree_sha256": "b"},
        )
        self.assertFalse(bad["ok"])

    def test_learning_engine_portfolio_variants_scrub_pii_and_cap_at_four(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = LearningEngine(tmp)
            eng.record_execution_trace(
                nickname="phone",
                slot="mobile",
                app_or_domain="shop_app",
                goal_key="checkout_submit",
                attempts=[{"ok": True, "method": "a11y_primary"}],
                verified_success=True,
            )
            for idx in range(5):
                eng.record_portfolio_variant(
                    nickname="phone",
                    app_or_domain="shop_app",
                    goal_key="checkout_submit",
                    variant_id=f"var_{idx}",
                    cost_tier=idx,
                    strategy={"note": "user@example.com Bearer eyJhbGciOiJIUzI1NiJ9.secret"},
                )
            saved = eng.lookup_portfolio_variants("phone", "shop_app", "checkout_submit")
            self.assertEqual(len(saved), 4)
            dumped = str(saved)
            self.assertNotIn("user@example.com", dumped)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", dumped)
            pb = eng.lookup_playbook("phone", "shop_app", "checkout_submit")
            self.assertIsNotNone(pb)
            self.assertEqual(pb["primary_strategy"]["strategy"]["method"], "a11y_primary")
            with self.assertRaises(ValueError):
                eng.record_portfolio_variant(
                    nickname="phone",
                    app_or_domain="shop_app",
                    goal_key="checkout_submit",
                    variant_id="bad_bool",
                    cost_tier=True,  # type: ignore[arg-type]
                    strategy={},
                )


if __name__ == "__main__":
    unittest.main()
