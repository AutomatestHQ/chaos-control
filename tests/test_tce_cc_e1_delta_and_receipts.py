#!/usr/bin/env python3
"""Tests for [TCE-CC-E1] (#169): AXTree delta-diffing, spill ring, receipt journals, and actCache ROI."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from core.campaign_runner import CampaignRunner
from core.observation_delta import (
    ObservationSpillRing,
    compute_tree_sha256,
    encode_observation_delta,
)
from core.receipt_journal import ReceiptJournal, compute_result_digest
from security import chaos_crypto as cc
import chaos_control_relay as relay


def _make_nodes(count: int = 40, *, changed_idx: int | None = None, focused_idx: int = 0) -> list[dict]:
    nodes = []
    for i in range(count):
        lbl = f"Item {i}" if changed_idx != i else f"Item {i} UPDATED"
        nodes.append({
            "node_id": f"@n{i}",
            "role": "Button" if i % 2 == 0 else "TextView",
            "bounds_norm": [0, i * 10, 100, i * 10 + 10],
            "state_flags": ["enabled", "clickable"] if i % 2 == 0 else ["enabled"],
            "label": lbl,
            "focused": (i == focused_idx),
            "parent_id": "@root" if i > 0 else "",
        })
    return nodes


class ObservationDeltaAndSpillTests(unittest.TestCase):
    def test_95pct_static_delta_compression_and_modal_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ring = ObservationSpillRing(td)
            base = _make_nodes(40, focused_idx=2)
            base.append({
                "node_id": "@modal",
                "role": "AlertDialog",
                "bounds_norm": [10, 10, 90, 50],
                "state_flags": ["modal"],
                "label": "Confirm deletion",
                "modal": True,
            })
            first = encode_observation_delta(base, window_id="win-1", max_inline_bytes=16384, spill_ring=ring)
            self.assertEqual(first["mode"], "full")
            cur = _make_nodes(40, changed_idx=5, focused_idx=2)
            cur.append(base[-1])
            delta = encode_observation_delta(
                cur,
                since_tree_sha256=first["tree_sha256"],
                window_id="win-1",
                max_inline_bytes=16384,
                spill_ring=ring,
            )
            self.assertEqual(delta["mode"], "delta")
            self.assertIn("[unchanged subtree sha256=", delta["unchanged_summary"])
            self.assertLess(delta["delta_compression_ratio"], 0.35)
            self.assertGreater(delta["tokens_saved_estimate"], 0)
            changed_ids = {n["node_id"] for n in delta["changed_nodes"]}
            self.assertIn("@n5", changed_ids)
            self.assertIn("@n2", changed_ids)
            self.assertIn("@modal", changed_ids)

            # Window change forces full/spill fallback
            switched = encode_observation_delta(
                cur,
                since_tree_sha256=first["tree_sha256"],
                window_id="win-2",
                max_inline_bytes=16384,
                spill_ring=ring,
            )
            self.assertEqual(switched["mode"], "full")

    def test_redact_before_hash_and_spill_ring_eviction_rehydrate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ring = ObservationSpillRing(td, max_total_bytes=12000)
            n_a = [{"node_id": "@n1", "role": "Text", "label": "Bearer secret_token_value_111111 alice@example.com 482910"}]
            n_b = [{"node_id": "@n1", "role": "Text", "label": "Bearer other_token_value_2222222 bob@example.org 991234"}]
            sha_a, c_a = compute_tree_sha256(n_a)
            sha_b, _ = compute_tree_sha256(n_b)
            self.assertEqual(sha_a, sha_b)
            self.assertNotIn("secret_token_value", c_a[0]["label"])
            self.assertNotIn("alice@example.com", c_a[0]["label"])
            self.assertNotIn("482910", c_a[0]["label"])
            _, c_pw = compute_tree_sha256([{"node_id": "@p", "role": "EditText", "isPassword": True, "label": "hunter2"}])
            self.assertEqual(c_pw[0]["label"], "[REDACTED_PASSWORD]")

            big1 = _make_nodes(35)
            env1 = encode_observation_delta(big1, window_id="w1", max_inline_bytes=512, spill_ring=ring)
            self.assertEqual(env1["mode"], "spill")
            spill_sha1 = env1["spill_ref"]["spill_sha256"]
            spill_file = Path(td) / f"{spill_sha1}.json"
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(spill_file.lstat().st_mode), 0o600)

            bad = ring.rehydrate_observation("../escape")
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error_code"], "INVALID_SPILL_ID")

            ok = ring.rehydrate_observation(spill_sha1, subtree_root_id="@n1", max_depth=1)
            self.assertTrue(ok["ok"])
            self.assertEqual([n["node_id"] for n in ok["nodes"]], ["@n1"])

            # Spill more entries to evict oldest
            big2 = _make_nodes(35, changed_idx=1)
            big3 = _make_nodes(35, changed_idx=2)
            encode_observation_delta(big2, window_id="w1", max_inline_bytes=512, spill_ring=ring)
            encode_observation_delta(big3, window_id="w1", max_inline_bytes=512, spill_ring=ring)
            evicted = ring.rehydrate_observation(spill_sha1)
            self.assertFalse(evicted["ok"])
            self.assertEqual(evicted["error_code"], "SPILL_EVICTED")


class ReceiptJournalAndRunnerTests(unittest.TestCase):
    def test_journal_replay_in_flight_and_takeover_epoch_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jpath = Path(td) / "receipts.jsonl"
            journal = ReceiptJournal(jpath)
            sha = "a" * 64
            journal.record_in_flight(
                campaign_lease_id="camp-1",
                task_id="t1",
                steps_sha256=sha,
                plan_digest_sha256="b" * 64,
                generation_epoch=1,
            )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(jpath.lstat().st_mode), 0o600)
            # Never replay in_flight
            inf = journal.check_replay("camp-1", sha, 1)
            self.assertEqual(inf["action"], "conflict_in_flight")
            self.assertEqual(inf["error_code"], "RECEIPT_IN_FLIGHT_NO_REPLAY")

            journal.record_completed(
                campaign_lease_id="camp-1",
                task_id="t1",
                steps_sha256=sha,
                plan_digest_sha256="b" * 64,
                generation_epoch=1,
                result_digest=compute_result_digest({"ok": True}),
                receipt_summary={"status": "COMPLETED"},
            )
            # Append truncated line to simulate crash
            with jpath.open("ab") as fh:
                fh.write(b'{"truncated":')

            reloaded = ReceiptJournal(jpath)
            rep = reloaded.check_replay("camp-1", sha, 1)
            self.assertEqual(rep["action"], "replay")
            self.assertTrue(rep["idempotent_replay"])

            # USER_TAKEOVER_EPOCH_REVOKED strictly wins on BOTH upgrade and downgrade
            rev = reloaded.check_replay("camp-1", sha, 2)
            self.assertEqual(rev["action"], "revoked")
            self.assertEqual(rev["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")
            down = reloaded.check_replay("camp-1", sha, 0)
            self.assertEqual(down["action"], "revoked")
            self.assertEqual(down["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

    def test_relay_pure_stdlib_receipt_journal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jpath = Path(td) / "relay_receipts.jsonl"
            rj = relay._RelayReceiptJournal(jpath)
            sha = "c" * 64
            rj.record(
                campaign_lease_id="rel-1",
                steps_sha256=sha,
                plan_digest_sha256="d" * 64,
                generation_epoch=3,
                status="in_flight",
            )
            self.assertEqual(rj.check_replay("rel-1", sha, 3)["error_code"], "RECEIPT_IN_FLIGHT_NO_REPLAY")
            rj.record(
                campaign_lease_id="rel-1",
                steps_sha256=sha,
                plan_digest_sha256="d" * 64,
                generation_epoch=3,
                status="completed",
                result_digest="e" * 64,
            )
            self.assertTrue(rj.check_replay("rel-1", sha, 3)["idempotent_replay"])
            self.assertEqual(rj.check_replay("rel-1", sha, 4)["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

    def test_campaign_runner_idempotent_replay_and_roi_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            journal = ReceiptJournal(Path(td) / "cr.jsonl")
            plan = {
                "steps": [{"cmd": "ping"}],
                "approved_items": [{"cmd": "ping"}],
            }
            runner = CampaignRunner()
            lease = runner.seal_lease(
                plan,
                campaign_id="camp-roi",
                target_slot="mobile",
                target_nickname="phone",
                ttl_ms=60_000,
            )
            calls = {"exec": 0, "stop": 0}
            guard = cc.GenerationEpochGuard(initial_epoch=1)

            def _exec(step, _w, _s):
                calls["exec"] += 1
                return {"ok": True, "tokens_saved_estimate": 420, "delta_compression_ratio": 0.25, "act_cache_tier": "tier1_a11y"}

            def _stop():
                calls["stop"] += 1

            r1 = runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=_exec,
                stop_bg_fn=_stop,
                epoch_guard=guard,
                receipt_journal=journal,
            )
            self.assertTrue(r1["ok"])
            self.assertFalse(r1["idempotent_replay"])
            self.assertEqual(calls["exec"], 1)
            self.assertEqual(r1["telemetry"]["tokens_saved_estimate"], 420)
            self.assertEqual(r1["telemetry"]["tier1_act_cache_hit_rate"], 1.0)
            self.assertAlmostEqual(r1["telemetry"]["delta_compression_ratio"], 0.25)

            # Duplicate replay after compaction executes 0 mutations
            runner2 = CampaignRunner()
            r2 = runner2.run_preapproved_campaign(
                plan,
                lease,
                step_executor=_exec,
                stop_bg_fn=_stop,
                epoch_guard=guard,
                receipt_journal=journal,
            )
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["idempotent_replay"])
            self.assertEqual(calls["exec"], 1)
            self.assertEqual(r2["approvals_during_execution"], 0)

            # After USER_STOPPED_GUIDE bumps epoch, replay MUST fail closed
            guard.bump("USER_STOPPED_GUIDE")
            with self.assertRaises(cc.ChaosSecurityError) as exc:
                CampaignRunner().run_preapproved_campaign(
                    plan,
                    lease,
                    step_executor=_exec,
                    stop_bg_fn=_stop,
                    epoch_guard=guard,
                    receipt_journal=journal,
                )
            self.assertEqual(exc.exception.code, "USER_TAKEOVER_EPOCH_REVOKED")
