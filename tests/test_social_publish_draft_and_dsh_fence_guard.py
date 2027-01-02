import unittest

from core import social_publish_draft_and_dsh_fence_guard as mod


class TestSocialPublishDraftAndDshFenceGuard(unittest.TestCase):
    def test_clamps_public_release_and_unlisted_without_lease(self) -> None:
        for vis in ("public_release", "unlisted", "unknown_mode"):
            res = mod.enforce_publish_visibility_ceiling(vis, None)
            self.assertEqual(res["effective_visibility"], "private_draft", vis)
            self.assertTrue(res["clamped"], vis)
        draft = mod.enforce_publish_visibility_ceiling("private_draft", None)
        self.assertEqual(draft["effective_visibility"], "private_draft")
        self.assertFalse(draft["clamped"])

    def test_allows_public_release_with_valid_single_approval_lease(self) -> None:
        res = mod.enforce_publish_visibility_ceiling("public_release", {
            "owner_signed": True,
            "allows_public_release": True,
            "approvals_consumed": 1,
        })
        self.assertEqual(res["effective_visibility"], "public_release")
        self.assertFalse(res["clamped"])

    def test_rejects_lease_exceeding_max_approvals_zero_or_bool_approvals(self) -> None:
        for bad_approvals in (0, 2, -1, True, "1"):
            res = mod.enforce_publish_visibility_ceiling("public_release", {
                "owner_signed": True,
                "allows_public_release": True,
                "approvals_consumed": bad_approvals,
            })
            self.assertEqual(res["effective_visibility"], "private_draft", repr(bad_approvals))
            self.assertTrue(res["clamped"])

    def test_detects_bearer_token_leak_in_argv(self) -> None:
        flagged = mod.detect_bearer_in_argv(["upload", "--auth", "Bearer abcdef1234567890", "--draft"])
        self.assertEqual(flagged, [2])

    def test_unknown_no_retry_on_504_and_timeout(self) -> None:
        r1 = mod.reconcile_upload_outcome("k-1", 504, False, {})
        self.assertEqual(r1["action"], "UNKNOWN_NO_RETRY")
        self.assertFalse(r1["safe_to_retry"])

        r2 = mod.reconcile_upload_outcome("k-2", None, True, {})
        self.assertEqual(r2["action"], "UNKNOWN_NO_RETRY")
        self.assertFalse(r2["safe_to_retry"])

        r3 = mod.reconcile_upload_outcome("k-3", 200, False, {"k-3": "COMMITTED"})
        self.assertEqual(r3["action"], "ALREADY_PUBLISHED")

        r3_ws = mod.reconcile_upload_outcome(" k-3 ", 200, False, {"k-3": "COMMITTED"})
        self.assertEqual(r3_ws["action"], "ALREADY_PUBLISHED")

        r4 = mod.reconcile_upload_outcome("   ", 200, False, {})
        self.assertEqual(r4["action"], "BLOCK_MISSING_KEY")

    def test_egress_denylist_and_ssrf(self) -> None:
        for url in [
            "https://mcp.hiapi.sh/mcp",
            "https://dsh-plugin.org/install",
            "https://api.upload-post.com/v1/upload",
            "https://cdn.freesound.org/previews/1.mp3",
            "https://remotion.media/chrome",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]:8080/admin",
            "http://[::ffff:169.254.169.254]/latest",
            "http://10.0.0.1/internal",
            "http://0.0.0.0:9000/",
            "http://api.upload-post.com/v1/upload",
            "https://api.upload-post.com\\@example.com/",
            "http://2852039166/latest/meta-data",
            "http://168.63.129.16/metadata",
            "http://100.100.100.200/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[::1/bad",
            "http://0251.0376.0251.0376/latest/meta-data",
            "http://0177.0.0.1/admin",
            "http://012.0.0.1/internal",
            "http://0177.1/admin",
            "http://017700000001/admin",
            "http://api.upload-post.com /v1",
            "http://metadata.google.internal /v1",
            "http://localhost /admin",
            "http://[64:ff9b::169.254.169.254]/latest",
            "http://[::169.254.169.254]/latest",
            "http://[::ffff:0:169.254.169.254]/latest",
            "http://[fe80::1%25eth0]/latest",
        ]:
            self.assertFalse(mod.check_egress_url(url)["allowed"], url)

        self.assertFalse(mod.check_egress_url("http://api.upload-post.com/v1/upload", has_upload_lease=True)["allowed"])
        self.assertTrue(mod.check_egress_url("https://api.upload-post.com/v1/upload", has_upload_lease=True)["allowed"])
        self.assertTrue(mod.check_egress_url("https://api.github.com/repos/AutomatestHQ/docs")["allowed"])


if __name__ == "__main__":
    unittest.main()
