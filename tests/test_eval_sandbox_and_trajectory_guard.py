import unittest
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
import eval_sandbox_and_trajectory_guard as mod


class TestEvalSandboxAndTrajectoryGuard(unittest.TestCase):
    def test_valid_bwrap_loopback_default_privacy(self):
        cfg = mod.SandboxConfig(driver="bwrap", driver_available=True)
        ok, v = mod.validate_eval_sandbox(cfg)
        self.assertTrue(ok)
        self.assertEqual(v, [])

    def test_rejects_rce_fallback_non_loopback_and_unmasked(self):
        cfg = mod.SandboxConfig(
            driver="nsjail",
            driver_available=False,
            privileged=True,
            network_enabled=True,
            bind_host="0.0.0.0",
            allow_plain_subprocess_fallback=True,
            hide_inputs=False,
            pii_redaction=False,
        )
        ok, v = mod.validate_eval_sandbox(cfg)
        self.assertFalse(ok)
        for token in (
            "sandbox_privileged_forbidden",
            "sandbox_network_forbidden",
            "non_loopback_bind_rejected:0.0.0.0",
            "plain_subprocess_fallback_forbidden",
            "sandbox_driver_unavailable_fail_closed:nsjail",
            "privacy_default_violation:hide_inputs_must_be_true",
            "privacy_default_violation:pii_redaction_must_be_true",
        ):
            self.assertIn(token, v)

    def test_active_second_lease_metering_zero_idle_burn(self):
        res = mod.compute_active_second_lease(
            [("active", 12000), ("paused_approval", 60000), ("active", 8000)],
            rate_usd_per_active_hour=3.6,
        )
        self.assertEqual(res["max_approvals"], 1)
        self.assertEqual(res["active_ms"], 20000)
        self.assertEqual(res["paused_approval_ms"], 60000)
        self.assertEqual(res["active_seconds"], 20.0)
        self.assertEqual(res["active_ratio"], 0.25)
        self.assertEqual(res["estimated_cost_usd"], 0.02)

        res_unk = mod.compute_active_second_lease([("active", 5000)])
        self.assertEqual(res_unk["cost_kind"], "unknown")
        self.assertIsNone(res_unk["estimated_cost_usd"])


if __name__ == "__main__":
    unittest.main()
