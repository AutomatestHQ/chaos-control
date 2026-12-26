"""Unit tests for YouTubeStudioDraftLease & O_NOFOLLOW Media Guard (MDS-CTL-E1)."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from core.motion_creator_studio_guard import (
    CreatorStudioSecurityError,
    YouTubeStudioDraftLease,
    assert_offline_asset_url_allowed,
    read_confined_media_asset,
)


class MotionCreatorStudioGuardTests(unittest.TestCase):
    def test_draft_only_lease_blocks_public_publish_and_budget_overflow(self) -> None:
        lease = YouTubeStudioDraftLease(
            lease_id="lease-mds-01",
            channel_handle="@Automatest",
            issued_at_ms=1_000,
            expires_at_ms=60_000,
            allowed_ops=("youtube.studio.save_private_draft", "youtube.chapters.validate_timestamps"),
        )
        lease.authorize("youtube.studio.save_private_draft", now_ms=5_000)
        with self.assertRaises(CreatorStudioSecurityError) as ctx:
            lease.authorize("youtube.studio.publish_public", requested_visibility="public", now_ms=5_000)
        self.assertEqual(ctx.exception.code, "ADR008_DRAFT_ONLY_VIOLATION")

        public_ceiling = YouTubeStudioDraftLease(
            lease_id="lease-mds-02",
            channel_handle="@Automatest",
            issued_at_ms=1_000,
            expires_at_ms=60_000,
            allowed_ops=("youtube.studio.save_private_draft",),
            visibility_ceiling="public",
        )
        with self.assertRaises(CreatorStudioSecurityError) as ctx2:
            public_ceiling.authorize("youtube.studio.save_private_draft", now_ms=5_000)
        self.assertEqual(ctx2.exception.code, "ADR008_DRAFT_ONLY_VIOLATION")

        with self.assertRaises(CreatorStudioSecurityError) as ctx_early:
            lease.authorize("youtube.studio.save_private_draft", now_ms=500)
        self.assertEqual(ctx_early.exception.code, "CREATOR_LEASE_NOT_YET_VALID")

        zero_budget = YouTubeStudioDraftLease(
            lease_id="lease-mds-03",
            channel_handle="@Automatest",
            issued_at_ms=1_000,
            expires_at_ms=60_000,
            allowed_ops=("youtube.studio.save_private_draft",),
            approvals_consumed=0,
        )
        with self.assertRaises(CreatorStudioSecurityError) as ctx_b:
            zero_budget.authorize("youtube.studio.save_private_draft", now_ms=5_000)
        self.assertEqual(ctx_b.exception.code, "APPROVAL_BUDGET_EXCEEDED")

        mutable_ops = YouTubeStudioDraftLease(
            lease_id="lease-mds-04",
            channel_handle="@Automatest",
            issued_at_ms=1_000,
            expires_at_ms=60_000,
            allowed_ops=["youtube.studio.save_private_draft"],  # type: ignore[arg-type]
        )
        with self.assertRaises(CreatorStudioSecurityError) as ctx_m:
            mutable_ops.authorize("youtube.studio.save_private_draft", now_ms=5_000)
        self.assertEqual(ctx_m.exception.code, "CREATOR_LEASE_INVALID")

    def test_telemetry_cdn_firewall_and_o_nofollow_asset_confinement(self) -> None:
        for bad_url in (
            "https://raw.githack.com/pmndrs/drei-assets/master/hdri.hdr",
            "https://raw.githack.com./pmndrs/drei-assets/master/hdri.hdr",
            "https://raw%2egithack%2ecom/pmndrs/drei-assets/master/hdri.hdr",
            "https://raw\uff0egithack\uff0ecom/pmndrs/drei-assets/master/hdri.hdr",
            "https://analytics.tldraw.com/v1/events",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8080/internal",
            "https://127.0.0.1.nip.io/",
            "https://@example.com/a",
            "file://attacker.example/share/scene.excalidraw",
            "file:////attacker.example/share/scene.excalidraw",
            "file:///%2f%2fattacker.example/share/scene.excalidraw",
            "file:///workspace/../../etc/passwd",
            "file:///workspace/%2e%2e%5cetc/passwd",
            "file:///workspace/a%0d%0ab",
            "\r\nfile:///workspace/a\r\n",
        ):
            with self.assertRaises(CreatorStudioSecurityError, msg=bad_url):
                assert_offline_asset_url_allowed(bad_url)
        self.assertEqual(
            assert_offline_asset_url_allowed("file:///workspace/scene.excalidraw"),
            "file:///workspace/scene.excalidraw",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            real_ws = root / "ws"
            real_ws.mkdir()
            real_file = real_ws / "peaks.json"
            real_file.write_bytes(b'{"peaks":[0.25,0.75]}')
            self.assertEqual(read_confined_media_asset(real_file, real_ws), b'{"peaks":[0.25,0.75]}')

            sym_ws = root / "sym_ws"
            sym_ws.symlink_to(real_ws)
            with self.assertRaises(CreatorStudioSecurityError) as ws_ctx:
                read_confined_media_asset("peaks.json", sym_ws)
            self.assertEqual(ws_ctx.exception.code, "SYMLINK_ASSET_REJECTED")

            with self.assertRaises(CreatorStudioSecurityError) as ads_ctx:
                read_confined_media_asset("peaks.json:stream", real_ws)
            self.assertEqual(ads_ctx.exception.code, "ASSET_ROOT_ESCAPE")
            sym = real_ws / "link.json"
            sym.symlink_to(real_file)
            with self.assertRaises(CreatorStudioSecurityError) as sctx:
                read_confined_media_asset(sym, real_ws)
            self.assertEqual(sctx.exception.code, "SYMLINK_ASSET_REJECTED")

            sub = real_ws / "sub"
            sub.mkdir()
            inner = sub / "item.json"
            inner.write_bytes(b"{}")
            sym_dir = real_ws / "sym_dir"
            sym_dir.symlink_to(sub)
            with self.assertRaises(CreatorStudioSecurityError) as dctx:
                read_confined_media_asset(sym_dir / "item.json", real_ws)
            self.assertEqual(dctx.exception.code, "SYMLINK_ASSET_REJECTED")


if __name__ == "__main__":
    unittest.main()
