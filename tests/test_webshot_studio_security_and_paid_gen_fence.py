import unittest

from core import webshot_studio_security_and_paid_gen_fence as sec


class TestWebShotStudioSecurityAndPaidGenFence(unittest.TestCase):
    def test_rejects_query_param_api_key_including_blank_value(self):
        for bad_url in (
            "http://127.0.0.1:4123/api?key=abc",
            "http://127.0.0.1:4123/api?token=",
            "http://127.0.0.1:4123/api?API_KEY=xyz",
        ):
            res = sec.verify_header_only_loopback_auth(
                bad_url,
                {"Authorization": "Bearer tok"},
                "tok",
            )
            self.assertFalse(res["ok"], bad_url)
            self.assertEqual(res["reason"], "query_param_secret_forbidden")

    def test_accepts_valid_loopback_bearer_header_and_handles_utf8(self):
        res = sec.verify_header_only_loopback_auth(
            "http://127.0.0.1:4123/api/status",
            {"Authorization": "Bearer secret-123"},
            "secret-123",
        )
        self.assertTrue(res["ok"])

        bad_utf8 = sec.verify_header_only_loopback_auth(
            "http://127.0.0.1:4123/api/status",
            {"Authorization": "Bearer café-token"},
            "secret-123",
        )
        self.assertFalse(bad_utf8["ok"])
        self.assertEqual(bad_utf8["reason"], "invalid_bearer_token")

        non_loopback = sec.verify_header_only_loopback_auth(
            "http://10.0.0.5:4123/api/status",
            {"Authorization": "Bearer secret-123"},
            "secret-123",
        )
        self.assertFalse(non_loopback["ok"])
        self.assertEqual(non_loopback["reason"], "non_loopback_host_forbidden")

    def test_rejects_plaintext_providers_json(self):
        res = sec.check_key_storage_policy("plaintext", "/home/user/.openfilm/providers.json")
        self.assertFalse(res["ok"])
        self.assertTrue(sec.check_key_storage_policy("os_keychain", "keyring://chaos")["ok"])
        self.assertTrue(sec.check_key_storage_policy("vault_envelope_v3", "vault://chaos/keys")["ok"])

    def test_ssrf_and_telemetry_fence(self):
        self.assertFalse(sec.check_ssrf_and_offline_route_fence("https://openfilm.dev/share")["ok"])
        self.assertFalse(sec.check_ssrf_and_offline_route_fence("https://api.openfilm.dev/v1")["ok"])
        self.assertFalse(
            sec.check_ssrf_and_offline_route_fence("http://169.254.169.254/latest", allow_external=True)["ok"]
        )
        self.assertFalse(
            sec.check_ssrf_and_offline_route_fence("http://[::ffff:169.254.169.254]/latest", allow_external=True)["ok"]
        )
        self.assertFalse(
            sec.check_ssrf_and_offline_route_fence("http://0.0.0.0:8080/health", allow_external=True)["ok"]
        )
        for bypass_url in (
            "http://evil.com\\@127.0.0.1/api",
            "http://user@127.0.0.1/api",
            "http://2852039166/latest/meta-data",
            "http://0x7f000001/admin",
            "http://168.63.129.16/machine",
            "http://100.100.100.200/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[::1/bad",
            "http://0251.0376.0251.0376/latest/meta-data",
            "http://0177.0.0.1/admin",
            "http://012.0.0.1/internal",
            "http://0177.1/admin",
            "http://017700000001/admin",
            "http://openfilm.dev /share",
            "http://metadata.google.internal /v1",
            "http://localhost /admin",
            "http://[64:ff9b::169.254.169.254]/latest",
            "http://[::169.254.169.254]/latest",
            "http://[::ffff:0:169.254.169.254]/latest",
            "http://[fe80::1%25eth0]/latest",
        ):
            self.assertFalse(
                sec.check_ssrf_and_offline_route_fence(bypass_url, allow_external=True)["ok"],
                bypass_url,
            )
            self.assertFalse(
                sec.verify_header_only_loopback_auth(bypass_url, {"Authorization": "Bearer secret-123"}, "secret-123")["ok"],
                bypass_url,
            )
        crlf_auth = sec.verify_header_only_loopback_auth(
            "http://127.0.0.1:4123/api/status",
            {"Authorization": "Bearer secret-123\r\nX-Injected: 1"},
            "secret-123",
        )
        self.assertFalse(crlf_auth["ok"])
        self.assertTrue(sec.check_ssrf_and_offline_route_fence("http://127.0.0.1:8080/health")["ok"])

    def test_single_approval_law_for_paid_generation_and_numeric_hardening(self):
        bad = sec.PaidGenRequest("r1", "veo", 1.25, 0, None)
        self.assertFalse(sec.enforce_paid_generation_lease(bad)["ok"])
        bad2 = sec.PaidGenRequest("r2", "veo", 1.25, 2, "lease-1")
        self.assertFalse(sec.enforce_paid_generation_lease(bad2)["ok"])
        bad_bool = sec.PaidGenRequest("r2b", "veo", 1.25, True, "lease-1")  # type: ignore[arg-type]
        self.assertFalse(sec.enforce_paid_generation_lease(bad_bool)["ok"])
        bad_nan = sec.PaidGenRequest("r2c", "veo", float("nan"), 1, "lease-1")
        self.assertFalse(sec.enforce_paid_generation_lease(bad_nan)["ok"])
        bad_neg = sec.PaidGenRequest("r2d", "veo", -1.0, 1, "lease-1")
        self.assertFalse(sec.enforce_paid_generation_lease(bad_neg)["ok"])
        free_local = sec.PaidGenRequest("r2e", "local", 0.0, 0, None)
        self.assertTrue(sec.enforce_paid_generation_lease(free_local)["ok"])
        for bad_free_count in (5, -1, True):
            bad_free = sec.PaidGenRequest("r2f", "local", 0.0, bad_free_count, None)  # type: ignore[arg-type]
            self.assertFalse(sec.enforce_paid_generation_lease(bad_free)["ok"], repr(bad_free_count))
        good = sec.PaidGenRequest("r3", "veo", 1.25, 1, "lease-1")
        self.assertTrue(sec.enforce_paid_generation_lease(good)["ok"])


if __name__ == "__main__":
    unittest.main()
