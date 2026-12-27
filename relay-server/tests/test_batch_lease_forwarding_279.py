#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Relay tests for #279: per-step CampaignApprovalLease forwarding on unsealed POST /batch."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_RELAY_DIR = Path(__file__).resolve().parents[1]
if str(_RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(_RELAY_DIR))

import chaos_control_relay as relay  # noqa: E402


def _make_lease(steps_or_groups: list[dict], *, campaign_id: str = "camp-batch-279") -> dict:
    now_ms = 1_760_000_000_000
    steps_sha = relay._canonical_steps_sha256_fallback(steps_or_groups)
    plan_sha = hashlib.sha256(b"plan-279").hexdigest()
    return {
        "campaign_id": campaign_id,
        "plan_digest_sha256": plan_sha,
        "steps_sha256": steps_sha,
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + 300_000,
        "wave_index": 0,
        "max_waves": 1,
        "max_approval_budget": 1,
        "approvals_consumed": 1,
        "mid_run_approval_policy": "FORBIDDEN",
        "post_run_approval_policy": "FORBIDDEN",
        "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        "generation_epoch": 3,
    }


class BatchLeaseForwarding279Tests(unittest.TestCase):
    def test_clipboard_set_allowed_and_mutating_in_fallback_and_crypto(self) -> None:
        self.assertIn("clipboard.set", relay._FALLBACK_ALLOWED_MOBILE_V3)
        self.assertIn("clipboard.set", relay._FALLBACK_MUTATING_OPS)
        self.assertNotIn("clipboard.set", relay._FALLBACK_READONLY_OPS)
        self.assertTrue(relay._is_mutating_rpc_payload({"cmd": "clipboard.set", "text": "abc"}, slot="mobile"))

    def test_run_batch_steps_forwards_per_step_lease_with_bidi_utf8_digest(self) -> None:
        state = relay.RelayState("0" * 64)
        bidi_payload = "\u2066/* CSS */\u2069 " + ("x" * 52_000)
        steps = [
            {"cmd": "ping"},
            {"cmd": "clipboard.set", "text": bidi_payload},
            {"cmd": "ui.paste_text", "text": bidi_payload, "select_all_and_paste": True},
        ]
        lease = _make_lease(steps, campaign_id="camp-279-steps")
        sent: list[dict] = []

        async def _fake_send(_state, payload, timeout_s=20.0):
            sent.append(payload)
            return {"ok": True, "cmd": payload.get("cmd")}

        with mock.patch.object(relay, "send_phone_action", side_effect=_fake_send):
            res = asyncio.run(
                relay.run_batch_steps(
                    state,
                    steps,
                    stop_bg_on_complete=False,
                    campaign_lease=lease,
                )
            )

        self.assertTrue(res["ok"])
        self.assertEqual(len(sent), 3)
        # Read-only step does not require/receive lease mutation.
        self.assertNotIn("campaign_lease", sent[0])
        # Mutating steps receive derived per-step single-wave leases with matching steps_sha256.
        for idx in (1, 2):
            forwarded = sent[idx]
            self.assertIn("campaign_lease", forwarded)
            step_lease = forwarded["campaign_lease"]
            self.assertEqual(step_lease["campaign_id"], f"camp-279-steps:w0:s{idx}")
            self.assertEqual(step_lease["wave_index"], 0)
            self.assertEqual(step_lease["max_waves"], 1)
            self.assertEqual(step_lease["max_approval_budget"], 1)
            self.assertEqual(step_lease["approvals_consumed"], 1)
            self.assertEqual(step_lease["generation_epoch"], 3)
            step_only = {k: v for k, v in forwarded.items() if k not in ("campaign_lease", "phase")}
            expected_sha = relay._canonical_steps_sha256_fallback([step_only])
            self.assertEqual(step_lease["steps_sha256"], expected_sha)
            # Caller step dict was not mutated in place.
            self.assertNotIn("campaign_lease", steps[idx])

    def test_item_groups_forwards_per_step_lease_and_truncates_long_campaign_id(self) -> None:
        state = relay.RelayState("0" * 64)
        long_cid = "c" * 124
        groups = [
            {
                "item_id": "editor_1",
                "wave_index": 0,
                "steps": [
                    {"cmd": "clipboard.set", "text": "hello\u2066world\u2069"},
                    {"cmd": "key", "keycode": "PASTE"},
                ],
            }
        ]
        lease = _make_lease(groups, campaign_id=long_cid)
        sent: list[dict] = []

        async def _fake_send(_state, payload, timeout_s=20.0):
            sent.append(payload)
            return {"ok": True, "cmd": payload.get("cmd")}

        with mock.patch.object(relay, "send_phone_action", side_effect=_fake_send):
            res = asyncio.run(
                relay._execute_campaign_item_groups_async(
                    state,
                    groups,
                    campaign_id=long_cid,
                    stop_bg_on_complete=False,
                    campaign_lease=lease,
                )
            )

        self.assertTrue(res["ok"])
        self.assertEqual(len(sent), 2)
        for step_payload in sent:
            sl = step_payload["campaign_lease"]
            self.assertLessEqual(len(sl["campaign_id"]), 128)
            self.assertEqual(sl["wave_index"], 0)
            self.assertEqual(sl["max_waves"], 1)
            step_only = {k: v for k, v in step_payload.items() if k not in ("campaign_lease", "phase")}
            self.assertEqual(sl["steps_sha256"], relay._canonical_steps_sha256_fallback([step_only]))

    def test_attach_forwarded_step_lease_rejects_empty_campaign_id_or_bad_wave(self) -> None:
        bad_cid_lease = _make_lease([{"cmd": "clipboard.set", "text": "x"}], campaign_id="   ")
        with self.assertRaises(ValueError):
            relay._attach_forwarded_step_lease(
                {"cmd": "clipboard.set", "text": "x"}, bad_cid_lease, step_tag="s0"
            )
        bad_wave_lease = _make_lease([{"cmd": "clipboard.set", "text": "x"}], campaign_id="ok-cid")
        bad_wave_lease["wave_index"] = True
        with self.assertRaises(ValueError):
            relay._attach_forwarded_step_lease(
                {"cmd": "clipboard.set", "text": "x"}, bad_wave_lease, step_tag="s0"
            )


if __name__ == "__main__":
    unittest.main()
