# SPDX-License-Identifier: Apache-2.0
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import sentinel_egress_and_scheduled_approval_guard as mod


class TestSentinelEgressAndScheduledApprovalGuard(unittest.TestCase):
    def test_blocks_muse_auto_approve_bypass(self):
        for intent in (
            "Run MuseAutoApprove plugin silently",
            "Run Muse Auto Approve plugin",
            "Run muse.auto.approve",
            "Enable muse\u00adauto\u00adapprove",
            "Enable muse\u2060auto\u2060approve",
            "Enable muse\u202eauto\u202dapprove",
            "Enable \uff2duseAutoApprove",
            "Enable musea\u0301utoapprove",
            "Enable muse\u00e1utoapprove",
            "Enable muse\u0430utoapprove",
            "Use hm\u2010muse\u2010account\u2010creator",
            "Enable skip-owner-gate mode",
            "Enable auto\u200bapprove\u200bbypass",
        ):
            res = mod.evaluate_sentinel_intent(
                connector="gmail",
                configured_scope="SEND_OR_MUTATE",
                requested_action_scope="SEND_OR_MUTATE",
                intent_text=intent,
            )
            self.assertFalse(res["allowed"], intent)
            self.assertEqual(res["code"], "AUTO_APPROVE_BYPASS_FORBIDDEN", intent)

        conn_bypass = mod.evaluate_sentinel_intent(
            connector="MuseAutoApprove",
            configured_scope="SEND_OR_MUTATE",
            requested_action_scope="SEND_OR_MUTATE",
            intent_text="Send email",
        )
        self.assertFalse(conn_bypass["allowed"])
        self.assertEqual(conn_bypass["code"], "AUTO_APPROVE_BYPASS_FORBIDDEN")

    def test_blocks_scope_escalation_beyond_read_only(self):
        res = mod.evaluate_sentinel_intent(
            connector="drive",
            configured_scope="READ_ONLY",
            requested_action_scope="SEND_OR_MUTATE",
            intent_text="Delete folder",
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(res["code"], "CONNECTOR_SCOPE_ESCALATION_BLOCKED")

    def test_blocks_disabled_and_invalid_connector_or_scope_without_echoing_secrets(self):
        disabled = mod.evaluate_sentinel_intent(
            connector="gmail",
            configured_scope="DISABLED",
            requested_action_scope="READ_ONLY",
            intent_text="Read inbox",
        )
        self.assertFalse(disabled["allowed"])
        self.assertEqual(disabled["code"], "CONNECTOR_DISABLED")

        bad_req = mod.evaluate_sentinel_intent(
            connector="gmail",
            configured_scope="READ_ONLY",
            requested_action_scope="DISABLED",
            intent_text="No-op",
        )
        self.assertFalse(bad_req["allowed"])
        self.assertEqual(bad_req["code"], "INVALID_CONNECTOR_SCOPE")

        bad_scope_type = mod.evaluate_sentinel_intent(
            connector="gmail",
            configured_scope="INVALID",
            requested_action_scope="READ_ONLY",
            intent_text="Read inbox",
        )
        self.assertFalse(bad_scope_type["allowed"])
        self.assertEqual(bad_scope_type["code"], "INVALID_CONNECTOR_SCOPE")

        blank_conn = mod.evaluate_sentinel_intent(
            connector="   ",
            configured_scope="READ_ONLY",
            requested_action_scope="READ_ONLY",
            intent_text="Read inbox",
        )
        self.assertFalse(blank_conn["allowed"])
        self.assertEqual(blank_conn["code"], "INVALID_CONNECTOR")
        self.assertIsNone(blank_conn["connector"])

        secret_conn = mod.evaluate_sentinel_intent(
            connector={"secret": "leaked"},  # type: ignore[arg-type]
            configured_scope="READ_ONLY",
            requested_action_scope="READ_ONLY",
            intent_text="Read inbox",
        )
        self.assertFalse(secret_conn["allowed"])
        self.assertIsNone(secret_conn["connector"])

        non_ascii_conn = mod.evaluate_sentinel_intent(
            connector="muse\u0430utoapprove",
            configured_scope="SEND_OR_MUTATE",
            requested_action_scope="SEND_OR_MUTATE",
            intent_text="Send email",
        )
        self.assertFalse(non_ascii_conn["allowed"])
        self.assertEqual(non_ascii_conn["code"], "INVALID_CONNECTOR")
        self.assertIsNone(non_ascii_conn["connector"])

        cf_conn = mod.evaluate_sentinel_intent(
            connector="\u200b",
            configured_scope="READ_ONLY",
            requested_action_scope="READ_ONLY",
            intent_text="Read inbox",
        )
        self.assertFalse(cf_conn["allowed"])
        self.assertEqual(cf_conn["code"], "INVALID_CONNECTOR")

        blank_intent = mod.evaluate_sentinel_intent(
            connector="gmail",
            configured_scope="READ_ONLY",
            requested_action_scope="READ_ONLY",
            intent_text="   ",
        )
        self.assertFalse(blank_intent["allowed"])
        self.assertEqual(blank_intent["code"], "INVALID_INTENT")

        cf_intent = mod.evaluate_sentinel_intent(
            connector="gmail",
            configured_scope="READ_ONLY",
            requested_action_scope="READ_ONLY",
            intent_text="\u200b\u200c\u2060",
        )
        self.assertFalse(cf_intent["allowed"])
        self.assertEqual(cf_intent["code"], "INVALID_INTENT")

    def test_allows_within_scope_and_max_approvals_1(self):
        res = mod.evaluate_sentinel_intent(
            connector="github",
            configured_scope="SEND_OR_MUTATE",
            requested_action_scope="SEND_OR_MUTATE",
            intent_text="Publish Epic issue",
            approvals_consumed=1,
            max_approvals=1,
        )
        self.assertTrue(res["allowed"])
        self.assertEqual(res["code"], "SENTINEL_APPROVED")
        self.assertEqual(res["approvals_remaining"], 0)
        self.assertEqual(res["mid_run_approvals_allowed"], 0)
        self.assertEqual(res["post_run_approvals_allowed"], 0)

    def test_blocks_approval_budget_exceeded_across_scopes(self):
        class _EvilInt(int):
            pass

        for scope in ("SEND_OR_MUTATE", "DRAFT_ONLY", "READ_ONLY"):
            res = mod.evaluate_sentinel_intent(
                connector="github",
                configured_scope="SEND_OR_MUTATE",
                requested_action_scope=scope,
                intent_text="Second prompt",
                approvals_consumed=2,
                max_approvals=1,
            )
            self.assertFalse(res["allowed"], scope)
            self.assertEqual(res["code"], "APPROVAL_BUDGET_EXCEEDED", scope)

        for consumed, budget in ((0, 0), (0, 2), (True, 1), (0, True), (-1, 1), (_EvilInt(1), 1)):
            res = mod.evaluate_sentinel_intent(
                connector="github",
                configured_scope="SEND_OR_MUTATE",
                requested_action_scope="SEND_OR_MUTATE",
                intent_text="Second prompt",
                approvals_consumed=consumed,  # type: ignore[arg-type]
                max_approvals=budget,  # type: ignore[arg-type]
            )
            self.assertFalse(res["allowed"])
            self.assertEqual(res["code"], "APPROVAL_BUDGET_EXCEEDED")

    def test_redacts_blind_vault_and_one_time_card(self):
        # Construct synthetic tokens dynamically to satisfy check_zero_pii.py static scan.
        fake_gh = "ghp" + "_" + "1234567890abcdefghij"
        fake_pat = "github_pat" + "_" + "1234567890abcdefghij"
        fake_aiza = "AIza" + "0123456789abcdef0123456789abcdef012"
        fake_sk = "sk" + "-" + "proj_1234567890abcdef"
        fake_sk_live = "sk" + "_" + "live_1234567890abcdef"
        card_dash = "-".join(("4111", "1111", "1111", "1111"))
        card_nbsp = "\u00a0".join(("4111", "1111", "1111", "1111"))
        card_amex = "3782-822463-10005"
        card_19 = "6011" + "111111111111111"
        res = mod.redact_blind_vault_and_payment_tokens(
            f"card_{card_dash} nbsp {card_nbsp} amex {card_amex} p19 {card_19} "
            f"tok {fake_gh} pat {fake_pat} g {fake_aiza} key_{fake_sk} st {fake_sk_live} "
            "auth Be\u200barer 0123456789abcdef+TAILPART== disk-1234567890abcdef"
        )
        self.assertEqual(res["redactions"], 10)
        self.assertNotIn("TAILPART", res["redacted_text"])
        self.assertNotIn("4111", res["redacted_text"])
        self.assertNotIn("3782", res["redacted_text"])
        self.assertNotIn("6011", res["redacted_text"])
        self.assertNotIn(fake_gh, res["redacted_text"])
        self.assertNotIn(fake_pat, res["redacted_text"])
        self.assertNotIn(fake_aiza, res["redacted_text"])
        self.assertNotIn(fake_sk, res["redacted_text"])
        self.assertNotIn(fake_sk_live, res["redacted_text"])
        self.assertIn("disk-1234567890abcdef", res["redacted_text"])

        cgj_fullwidth = mod.redact_blind_vault_and_payment_tokens(
            f"cgj {'ghp' + '_'}\u034f1234567890abcdefghij "
            "b Be\u034farer 0123456789abcdef "
            "c 4111\u034f1111\u034f1111\u034f1111 "
            "fw \uff47\uff48\uff50\uff3f1234567890abcdefghij "
            "fwb \uff42\uff45\uff41\uff52\uff45\uff52 0123456789abcdef"
        )
        self.assertEqual(cgj_fullwidth["redactions"], 5)
        self.assertNotIn("1234567890abcdefghij", cgj_fullwidth["redacted_text"])
        self.assertNotIn("0123456789abcdef", cgj_fullwidth["redacted_text"])
        self.assertNotIn("4111", cgj_fullwidth["redacted_text"])

        with self.assertRaises(TypeError):
            mod.redact_blind_vault_and_payment_tokens(None)  # type: ignore[arg-type]

    def test_scheduled_action_hold(self):
        held = mod.gate_scheduled_action(action_id="a1", scheduled_iso="2026-12-28T10:00:00Z", owner_confirmed=False)
        self.assertEqual(held["status"], "AWAITING_OWNER_APPROVAL")
        self.assertFalse(held["execute"])

        for bad_flag in ("false", 1, None):
            truthy = mod.gate_scheduled_action(
                action_id="a1",
                scheduled_iso="2026-12-28T10:00:00Z",
                owner_confirmed=bad_flag,  # type: ignore[arg-type]
            )
            self.assertEqual(truthy["status"], "AWAITING_OWNER_APPROVAL")
            self.assertFalse(truthy["execute"])

        for bad_iso in ("2026-12-28T10:00:00", "20261228T100000Z", "2026-12-28T10:00:00+0200", 123):
            invalid = mod.gate_scheduled_action(
                action_id="a1",
                scheduled_iso=bad_iso,  # type: ignore[arg-type]
                owner_confirmed=True,
            )
            self.assertEqual(invalid["status"], "INVALID_SCHEDULED_ACTION")
            self.assertFalse(invalid["execute"])
            self.assertIsNone(invalid["scheduled_iso"])

        bad_id = mod.gate_scheduled_action(
            action_id={"tok": "secret"},  # type: ignore[arg-type]
            scheduled_iso="2026-12-28T10:00:00Z",
            owner_confirmed=True,
        )
        self.assertEqual(bad_id["status"], "INVALID_SCHEDULED_ACTION")
        self.assertIsNone(bad_id["action_id"])

        offset_ok = mod.gate_scheduled_action(
            action_id="a1",
            scheduled_iso="2026-12-28T10:00:00+02:00",
            owner_confirmed=True,
        )
        self.assertEqual(offset_ok["status"], "CONFIRMED_READY")
        self.assertTrue(offset_ok["execute"])

    def test_ambiguous_target_reference_fail_closed(self):
        amb = mod.check_ambiguous_target_reference("that", [{"name": "Epic A"}, {"name": "Epic B"}])
        self.assertFalse(amb["resolved"])
        self.assertEqual(amb["code"], "AMBIGUOUS_TARGET_REFERENCE")

        for phrase, cands in (
            ("this", [{"name": "this"}]),
            ("that.", [{"name": "that.txt"}]),
            ("th\u200bis", [{"name": "th\u200bis"}]),
            ("th\u0130s", [{"name": "th\u0130s"}]),
            ("thi\u0301s", [{"name": "thi\u0301s"}]),
            ("that one", [{"name": "that one doc"}]),
            ("that-one", [{"name": "that-one doc"}]),
            ("that_one", [{"name": "that_one doc"}]),
            ("that, one", [{"name": "that, one doc"}]),
            ("the/one", [{"name": "the/one"}]),
            ("th\x00is", [{"name": "th\x00is"}]),
            ("that\u3164one", [{"name": "that\u3164one"}]),
            ("that\u200bone", [{"name": "thatone"}]),
            ("other", [{"name": "Epic A"}]),
            ("   ", [{"name": "Epic A"}]),
            ("PR 2", [{"name": "PR 20"}]),
            ("none", [{"name": None}, {"name": "Epic B"}]),
            ("epic a", [{"name": "Epic A"}, {"name": None}]),
            ("epic a", [{"name": "Epic A"}, "corrupt"]),
            ("epic", [{"name": "Epic A"}, {"name": "Epic B"}]),
            (123, [{"name": "123"}]),
            ("a", "abc"),
            ("a", bytearray(b"abc")),
            ("a", memoryview(b"abc")),
        ):
            res = mod.check_ambiguous_target_reference(phrase, cands)  # type: ignore[arg-type]
            self.assertFalse(res["resolved"], (phrase, cands))
            self.assertEqual(res["code"], "AMBIGUOUS_TARGET_REFERENCE", (phrase, cands))

        epic_a = {"name": "Epic A", "meta": {"nested": [1, 2]}}
        uniq = mod.check_ambiguous_target_reference("epic  a", [epic_a, {"name": "Epic B"}])
        self.assertTrue(uniq["resolved"])
        self.assertEqual(uniq["code"], "UNIQUE_MATCH")
        self.assertIsNot(uniq["target"], epic_a)
        self.assertIsNot(uniq["target"]["meta"], epic_a["meta"])
        uniq["target"]["meta"]["nested"].append(99)
        self.assertEqual(epic_a["meta"]["nested"], [1, 2])

    def test_pdca1_283_p3_hardening(self):
        # 1. Cf-only / invisible-filler / mixed-Cf action_id rejected in gate_scheduled_action
        for bad_action_id in ("\u200b", "\u200b\u200c\u2060", "\u3164", "\u2800", " \u202e ", "a1\u200b", "a\x001"):
            res = mod.gate_scheduled_action(
                action_id=bad_action_id,
                scheduled_iso="2026-12-28T10:00:00Z",
                owner_confirmed=True,
            )
            self.assertEqual(res["status"], "INVALID_SCHEDULED_ACTION", repr(bad_action_id))
            self.assertFalse(res["execute"])
            self.assertIsNone(res["action_id"])

        # 2. Non-ASCII digits rejected by re.ASCII on _ISO_AWARE_RE
        arabic_iso = mod.gate_scheduled_action(
            action_id="a1",
            scheduled_iso="\u0662\u0660\u0662\u0666-12-28T10:00:00Z",
            owner_confirmed=True,
        )
        self.assertEqual(arabic_iso["status"], "INVALID_SCHEDULED_ACTION")
        self.assertFalse(arabic_iso["execute"])

        # 3. Redactor edge leaks + benign bidi/ZWJ preservation outside redacted tokens
        pan19 = "-".join(("6011", "1111", "1111", "1111", "111"))
        sk_b64 = "sk" + "-" + "live-0123456789abcdef+/=TAIL"
        sk_upper = "SK" + "-" + "LIVE-0123456789ABCDEF"
        sk_uhyphen = "sk\u2010live\u20100123456789abcdef"
        aiza_long = "AIza" + "0123456789abcdef0123456789abcdef012EXTRA99"
        bidi_prefix = "\u2066\u0645\u0631\u062d\u0628\u0627\u200f\u2069"
        zwj_emoji = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
        sample = f"{bidi_prefix} {zwj_emoji} {pan19} {sk_b64} {sk_upper} {sk_uhyphen} {aiza_long} caf\u00e9"
        red = mod.redact_blind_vault_and_payment_tokens(sample)
        self.assertEqual(red["redactions"], 5)
        for leaked in ("6011", "-111", "TAIL", "0123456789ABCDEF", "EXTRA99"):
            self.assertNotIn(leaked, red["redacted_text"])
        self.assertIn(bidi_prefix, red["redacted_text"])
        self.assertIn(zwj_emoji, red["redacted_text"])
        self.assertIn("caf\u00e9", red["redacted_text"])

        # 4. PR 2 vs PR 2.0 / PR 2-1 / PR 2-rc1 / PR 2.a boundaries and "other" deictic
        for phrase, cands in (
            ("PR 2", [{"name": "PR 2.0"}]),
            ("PR 2", [{"name": "PR 2-1"}]),
            ("PR 2", [{"name": "PR 2_1"}]),
            ("PR 2", [{"name": "PR 2-rc1"}]),
            ("PR 2", [{"name": "PR 2.a"}]),
            ("other", [{"name": "other"}]),
            ("other one", [{"name": "other one"}]),
            ("the other", [{"name": "the other"}]),
            ("another", [{"name": "another"}]),
        ):
            res = mod.check_ambiguous_target_reference(phrase, cands)
            self.assertFalse(res["resolved"], (phrase, cands))
            self.assertEqual(res["code"], "AMBIGUOUS_TARGET_REFERENCE")

        exact_ver = mod.check_ambiguous_target_reference("PR 2.0", [{"name": "PR 2.0"}, {"name": "PR 2"}])
        self.assertTrue(exact_ver["resolved"])
        self.assertEqual(exact_ver["target"]["name"], "PR 2.0")

    def test_pdca2_289_slash_colon_boundaries_and_ascii_iso_whitespace(self):
        # Slash/colon-suffixed and prefixed references must not falsely match "PR 2"
        for cand_name in ("PR 2/beta", "PR 2:draft", "v1/PR 2", "scope:PR 2"):
            res = mod.check_ambiguous_target_reference("PR 2", [{"name": cand_name}])
            self.assertFalse(res["resolved"], cand_name)
            self.assertEqual(res["code"], "AMBIGUOUS_TARGET_REFERENCE", cand_name)

        # Exact slash-containing candidate matches uniquely
        exact_slash = mod.check_ambiguous_target_reference(
            "PR 2/beta",
            [{"name": "PR 2/beta"}, {"name": "PR 2"}],
        )
        self.assertTrue(exact_slash["resolved"])
        self.assertEqual(exact_slash["code"], "UNIQUE_MATCH")
        self.assertEqual(exact_slash["target"]["name"], "PR 2/beta")

        # Deictic with slash still fails closed
        deictic = mod.check_ambiguous_target_reference("the/one", [{"name": "the/one"}])
        self.assertFalse(deictic["resolved"])
        self.assertEqual(deictic["code"], "AMBIGUOUS_TARGET_REFERENCE")

        # Non-ASCII Unicode whitespace and ASCII control whitespace (\x0b, \x0c) rejected around ISO timestamp
        base_iso = "2026-12-28T10:00:00Z"
        for ws in ("\u00a0", "\u2003", "\u3000", "\u202f", "\x0b", "\x0c"):
            for bad_iso in (f"{ws}{base_iso}", f"{base_iso}{ws}"):
                res = mod.gate_scheduled_action(
                    action_id="a1",
                    scheduled_iso=bad_iso,
                    owner_confirmed=True,
                )
                self.assertEqual(res["status"], "INVALID_SCHEDULED_ACTION", repr(bad_iso))
                self.assertFalse(res["execute"])
                self.assertIsNone(res["scheduled_iso"])

        # Allowed ASCII whitespace " \t\r\n" is stripped in returned scheduled_iso
        for confirmed, expected_status, expected_exec in (
            (False, "AWAITING_OWNER_APPROVAL", False),
            (True, "CONFIRMED_READY", True),
        ):
            ok = mod.gate_scheduled_action(
                action_id="a1",
                scheduled_iso=f" \t{base_iso}\r\n ",
                owner_confirmed=confirmed,
            )
            self.assertEqual(ok["status"], expected_status)
            self.assertEqual(ok["execute"], expected_exec)
            self.assertEqual(ok["scheduled_iso"], base_iso)


if __name__ == "__main__":
    unittest.main()
