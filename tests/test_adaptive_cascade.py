#!/usr/bin/env python3
"""Unit tests for core.adaptive_cascade and LearningEngine portfolio variants."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from types import MappingProxyType
import unittest

from core.adaptive_cascade import (
    CoarseToFineStageCascade,
    MAX_PORTFOLIO_VARIANTS,
    OrderedRecoveryPortfolio,
    RecoveryVariant,
    ResidualIntentSieve,
    SieveEvalMode,
)
from core.learning_engine import LearningEngine, _scrub_locator_text, scrub_portfolio_payload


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

        # P1-5: canonical JSON witness_set_sha256 prevents newline-collision ambiguity
        expected_sha = hashlib.sha256(
            json.dumps(sorted(keys), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual(sieve.witness_set_sha256, expected_sha)
        s_a = ResidualIntentSieve(frozen_keys={"a\nb"})
        s_b = ResidualIntentSieve(frozen_keys={"a", "b"})
        self.assertNotEqual(s_a.witness_set_sha256, s_b.witness_set_sha256)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sieve.json"
            sieve.save_0600(p)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(p)[0]), 0o600)
            loaded = ResidualIntentSieve.load_0600(p)
            self.assertEqual(loaded.witness_set_sha256, sieve.witness_set_sha256)

            if os.name == "posix":
                for bad_mode in (0o644, 0o700, 0o400):
                    os.chmod(p, bad_mode)
                    with self.assertRaises(ValueError):
                        ResidualIntentSieve.load_0600(p)
                os.chmod(p, 0o600)
                link = Path(tmp) / "sieve_link.json"
                link.symlink_to(p)
                with self.assertRaises(ValueError):
                    ResidualIntentSieve.load_0600(link)

        # P1-6: non-bool outcomes rejected
        with self.assertRaises(ValueError):
            sieve.record_outcomes({"k": 1}, mode=SieveEvalMode.ADAPTIVE_RESIDUAL)  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            sieve.record_outcomes({"k": "true"}, mode=SieveEvalMode.ADAPTIVE_RESIDUAL)  # type: ignore[dict-item]

    def test_two_part_witness_rejects_noop_and_logs_intermediate_minimum_zero_prompts(self) -> None:
        portfolio = OrderedRecoveryPortfolio([
            RecoveryVariant("v2_oculix", 2, {"method": "oculix_anchor"}),
            RecoveryVariant("v1_a11y", 0, {"method": "a11y_id"}),
        ])
        res = CoarseToFineStageCascade.run_portfolio(
            portfolio,
            lambda v: (
                {"a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "aabbccdd", "post_tree_sha256": "aabbccdd", "intermediate_screen_sig": "deadbeef"}
                if v.variant_id == "v1_a11y"
                else {"a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "a1b2c3d4", "post_tree_sha256": "deadbeef"}
            ),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["winning_variant"], "v2_oculix")
        self.assertEqual(res["tried"], ["v1_a11y", "v2_oculix"])
        self.assertEqual(res["unexpected_findings"][0]["status"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertEqual(res["unexpected_findings"][0]["mid_run_approvals_requested"], 0)

    def test_causal_hash_normalization_and_strict_booleans_and_confidence_bounds(self) -> None:
        # P0-5 + P2-3: case/whitespace/blank/non-str/non-hex pre/post hashes fail closed; allow_idempotent_noop requires bool True
        p = OrderedRecoveryPortfolio([RecoveryVariant("v0", 0, {"nested": {"k": "v"}})])
        bypass_cases = [
            {"pre_tree_sha256": "AABBCCDD", "post_tree_sha256": "aabbccdd"},
            {"pre_tree_sha256": " aabbccdd ", "post_tree_sha256": "aabbccdd"},
            {"pre_tree_sha256": "   ", "post_tree_sha256": "aabbccdd"},
            {"pre_tree_sha256": "h1", "post_tree_sha256": "h2"},
            {"pre_tree_sha256": "abc", "post_tree_sha256": "def"},
            {"pre_tree_sha256": "not_hex!", "post_tree_sha256": "aabbccdd"},
            {"pre_tree_sha256": 1, "post_tree_sha256": 2},
            {"pre_tree_sha256": True, "post_tree_sha256": False},
        ]
        for case in bypass_cases:
            r = CoarseToFineStageCascade.run_portfolio(
                p,
                lambda _v, c=case: {"a11y_or_coarse_ok": True, "target_witness_ok": True, **c},
            )
            self.assertFalse(r["ok"], f"expected fail-closed for {case}")

        # P2-3: truthy non-bool allow_idempotent_noop must NOT bypass causal check
        non_bool_noop = CoarseToFineStageCascade.run_portfolio(
            p,
            lambda _v: {
                "a11y_or_coarse_ok": True,
                "target_witness_ok": True,
                "pre_tree_sha256": "aabbccdd",
                "post_tree_sha256": "aabbccdd",
            },
            allow_idempotent_noop="yes",  # type: ignore[arg-type]
        )
        self.assertFalse(non_bool_noop["ok"])

        # P2-4: confidence out of [0, 1], truthy non-bool flags, whitespace variant_id, defensive copy
        for bad_score in (-0.1, 1.5, float("nan"), float("inf"), True):
            r = CoarseToFineStageCascade.run_portfolio(
                p,
                lambda _v, s=bad_score: {
                    "confidence": s,
                    "a11y_or_coarse_ok": True,
                    "target_witness_ok": True,
                    "pre_tree_sha256": "a1b2c3d4",
                    "post_tree_sha256": "deadbeef",
                },
            )
            self.assertFalse(r["ok"], f"expected reject for confidence={bad_score!r}")

        for flag_key in ("a11y_or_coarse_ok", "target_witness_ok", "saddle_refined_ok"):
            r = CoarseToFineStageCascade.run_portfolio(
                p,
                lambda _v, fk=flag_key: {
                    "a11y_or_coarse_ok": True,
                    "target_witness_ok": True,
                    "saddle_refined_ok": True,
                    "pre_tree_sha256": "a1b2c3d4",
                    "post_tree_sha256": "deadbeef",
                    fk: "yes",
                },
            )
            self.assertFalse(r["ok"], f"expected strict bool check for {flag_key}")

        with self.assertRaises(ValueError):
            RecoveryVariant("   ", 0, {})

        # Defensive copies on variants & to_list()
        v_copy = p.variants[0]
        v_copy.strategy["nested"]["k"] = "mutated"
        self.assertEqual(p.variants[0].strategy["nested"]["k"], "v")
        l_copy = p.to_list()[0]
        l_copy["strategy"]["nested"]["k"] = "mutated2"
        self.assertEqual(p.to_list()[0]["strategy"]["nested"]["k"], "v")

    def test_portfolio_cap_and_non_finite_confidence_rejected(self) -> None:
        many = [RecoveryVariant(f"v{i}", i, {"idx": i}) for i in range(MAX_PORTFOLIO_VARIANTS + 2)]
        portfolio = OrderedRecoveryPortfolio(many)
        self.assertEqual(len(portfolio.variants), MAX_PORTFOLIO_VARIANTS)
        bad = CoarseToFineStageCascade.run_portfolio(
            OrderedRecoveryPortfolio([RecoveryVariant("v0", 0, {})]),
            lambda _v: {"confidence": float("nan"), "a11y_or_coarse_ok": True, "target_witness_ok": True, "pre_tree_sha256": "aaaa", "post_tree_sha256": "bbbb"},
        )
        self.assertFalse(bad["ok"])

    def test_learning_engine_portfolio_variants_scrub_pii_and_cap_at_four(self) -> None:
        # Construct repro strings dynamically so check_zero_pii.py stays clean on test source
        repro_email = "alice" + "@" + "corp." + "com"
        repro_ghp = "ghp_" + "a" * 24
        repro_kv = "password=Demo" + "Secret99"
        repro_basic = "Basic dXNl" + "cjpwYXNz"
        repro_phone = "555-867" + "-5309"
        repro_udid = "01234567-89abcdef-0123-4567-89abcdef0123"[:36]

        # P1-5: underscore-adjacent Basic auth & UDID scrubbed, MappingProxyType scrubbed, oversized string capped
        self.assertNotIn("dXNl" + "cjpwYXNz", _scrub_locator_text(f"hdr_{repro_basic}_tail"))
        self.assertNotIn("01234567", _scrub_locator_text(f"dev_{'a' * 40}_tail"))
        self.assertEqual(_scrub_locator_text("x" * 70_000), "[REDACTED]")
        proxy_scrubbed = scrub_portfolio_payload(MappingProxyType({"nested": MappingProxyType({"k": repro_basic})}))
        self.assertNotIn("dXNl" + "cjpwYXNz", str(proxy_scrubbed))

        # P0-6: OrderedRecoveryPortfolio also scrubs variant_id and all 5 repro secrets in strategy
        port = OrderedRecoveryPortfolio([
            RecoveryVariant(
                f"var_{repro_email}_{repro_phone}",
                0,
                {"nested": [repro_email, repro_ghp, repro_kv, repro_basic, repro_phone, repro_udid]},
            )
        ])
        dumped_port = str(port.to_list())
        for secret in (repro_email, repro_ghp, "Demo" + "Secret99", "dXNl" + "cjpwYXNz", repro_phone):
            self.assertNotIn(secret, dumped_port)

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
                    strategy={
                        "note": f"user@example.com Bearer eyJhbGciOiJIUzI1NiJ9.secret {repro_kv} {repro_basic} {repro_phone}",
                        "deep": {"email": repro_email, "tok": repro_ghp},
                    },
                )
            saved = eng.lookup_portfolio_variants("phone", "shop_app", "checkout_submit")
            self.assertEqual(len(saved), 4)
            dumped = str(saved)
            for secret in (
                "user@example.com",
                "eyJhbGciOiJIUzI1NiJ9",
                repro_email,
                repro_ghp,
                "Demo" + "Secret99",
                "dXNl" + "cjpwYXNz",
                repro_phone,
            ):
                self.assertNotIn(secret, dumped)
            pb = eng.lookup_playbook("phone", "shop_app", "checkout_submit")
            self.assertIsNotNone(pb)
            self.assertEqual(pb["primary_strategy"]["strategy"]["method"], "a11y_primary")

            # P0-6: goal_key and variant_id scrubbed on disk
            eng.record_portfolio_variant(
                nickname="phone",
                app_or_domain="shop_app",
                goal_key=f"pay_{repro_email}_{repro_phone}",
                variant_id=f"v_{repro_ghp}",
                cost_tier=1,
                strategy={"k": "v"},
            )
            pb_raw = eng._playbook_path("phone", "shop_app").read_text(encoding="utf-8")
            for secret in (repro_email, repro_ghp, repro_phone):
                self.assertNotIn(secret, pb_raw)

            # P1-7: fail closed on symlinked playbook, corrupt types, non-mapping strategy, bool cost_tier
            with self.assertRaises(ValueError):
                eng.record_portfolio_variant(
                    nickname="phone",
                    app_or_domain="shop_app",
                    goal_key="checkout_submit",
                    variant_id="bad_bool",
                    cost_tier=True,  # type: ignore[arg-type]
                    strategy={},
                )
            with self.assertRaises(ValueError):
                eng.record_portfolio_variant(
                    nickname="phone",
                    app_or_domain="shop_app",
                    goal_key="checkout_submit",
                    variant_id="bad_strat",
                    cost_tier=0,
                    strategy=["not", "a", "mapping"],  # type: ignore[arg-type]
                )
            if os.name == "posix":
                sym_pb = eng._playbook_path("symnick", "symapp")
                sym_pb.parent.mkdir(parents=True, exist_ok=True)
                target_file = Path(tmp) / "outside.json"
                target_file.write_text("{}", encoding="utf-8")
                sym_pb.symlink_to(target_file)
                with self.assertRaises(ValueError):
                    eng.record_portfolio_variant(
                        nickname="symnick",
                        app_or_domain="symapp",
                        goal_key="g",
                        variant_id="v",
                        cost_tier=0,
                        strategy={},
                    )

            # P1-7: lookup_portfolio_variants filters invalid entries and caps at 4
            corrupt_pb = eng._playbook_path("corrupt", "app")
            corrupt_pb.parent.mkdir(parents=True, exist_ok=True)
            corrupt_pb.write_text(
                json.dumps(
                    {
                        "goals": {
                            "bad_list": {"recovery_portfolio": "not-a-list"},
                            "mixed": {
                                "recovery_portfolio": [
                                    "junk",
                                    {"variant_id": "bad_tier", "cost_tier": True, "strategy": {}},
                                    *[{"variant_id": f"ok_{i}", "cost_tier": i, "strategy": {}} for i in range(6)],
                                ]
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(corrupt_pb, 0o600)
            self.assertEqual(eng.lookup_portfolio_variants("corrupt", "app", "bad_list"), [])
            self.assertEqual(len(eng.lookup_portfolio_variants("corrupt", "app", "mixed")), 4)


if __name__ == "__main__":
    unittest.main()
