"""Unit tests for core.nvme_kv_slot_guard."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest

from core.nvme_kv_slot_guard import (
    CLUSTER_3FS_SINGLE_NODE_FORBIDDEN,
    KV_SCOPE_ISOLATION_FORBIDDEN,
    KV_SLOT_PATH_FORBIDDEN,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    NVME_FREE_SPACE_FLOOR_BREACHED,
    NVME_TBW_BUDGET_EXCEEDED,
    POST_RUN_APPROVALS_ALLOWED,
    KvSlotGuardError,
    KvSlotPersistenceLease,
    redact_slot_text,
    write_kv_slot_file,
)


class TestNvmeKvSlotGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.scope = hashlib.sha256(b"repo-a").hexdigest()
        self.lease = KvSlotPersistenceLease(
            project_scope_sha256=self.scope,
            slot_root=str(self.root),  # type: ignore[arg-type]
            max_daily_write_bytes=20 * 1024**3,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_single_approval_constants_redaction_and_happy_path(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)
        rec = write_kv_slot_file(
            self.lease,
            request_scope_sha256=self.scope,
            rel_filename="disk-0.bin",
            payload=b"kv-bytes",
            metadata={"token=abc": "bearer supersecret123", "api_key": "raw_secret_val"},
            free_bytes=32 * 1024**3,
            total_bytes=100 * 1024**3,
        )
        self.assertEqual(rec["bytes_written"], 8)
        meta = rec["metadata"]
        self.assertIsInstance(meta, dict)
        meta_str = repr(meta)
        self.assertIn("[REDACTED]", meta_str)
        self.assertNotIn("supersecret123", meta_str)
        self.assertNotIn("raw_secret_val", meta_str)
        self.assertNotIn("abc", meta_str)
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(rec["path"]).st_mode)  # type: ignore[arg-type]
            self.assertEqual(mode, 0o600)

    def test_scope_isolation_and_bad_lease(self) -> None:
        other = hashlib.sha256(b"repo-b").hexdigest()
        with self.assertRaises(KvSlotGuardError) as ctx:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=other,
                rel_filename="slot_0.bin",
                payload=b"x",
                free_bytes=32 * 1024**3,
                total_bytes=100 * 1024**3,
            )
        self.assertEqual(ctx.exception.code, KV_SCOPE_ISOLATION_FORBIDDEN)
        for bad_approvals in (2, True):
            with self.assertRaises(KvSlotGuardError):
                KvSlotPersistenceLease(
                    project_scope_sha256=self.scope,
                    slot_root=self.root,
                    approvals_used=bad_approvals,  # type: ignore[arg-type]
                )
        with self.assertRaises(KvSlotGuardError):
            KvSlotPersistenceLease(project_scope_sha256=self.scope + "\n", slot_root=self.root)

    def test_path_symlink_intermediate_and_secret_rejection(self) -> None:
        for bad_name in ("../escape.bin", "/etc/passwd", "api_key_slot.bin", "CON.bin", "slot:ads", "sk-proj-1.bin"):
            with self.assertRaises(KvSlotGuardError) as ctx:
                write_kv_slot_file(
                    self.lease,
                    request_scope_sha256=self.scope,
                    rel_filename=bad_name,
                    payload=b"x",
                    free_bytes=32 * 1024**3,
                    total_bytes=100 * 1024**3,
                )
            self.assertEqual(ctx.exception.code, KV_SLOT_PATH_FORBIDDEN)
        if os.name == "posix":
            target = self.root / "real.bin"
            target.write_bytes(b"r")
            link = self.root / "link.bin"
            link.symlink_to(target)
            with self.assertRaises(KvSlotGuardError) as ctx:
                write_kv_slot_file(
                    self.lease,
                    request_scope_sha256=self.scope,
                    rel_filename="link.bin",
                    payload=b"x",
                    free_bytes=32 * 1024**3,
                    total_bytes=100 * 1024**3,
                )
            self.assertEqual(ctx.exception.code, KV_SLOT_PATH_FORBIDDEN)
            real_sub = self.root / "real_sub"
            real_sub.mkdir()
            sub_link = self.root / "sub_link"
            sub_link.symlink_to(real_sub)
            with self.assertRaises(KvSlotGuardError) as ctx_sub:
                write_kv_slot_file(
                    self.lease,
                    request_scope_sha256=self.scope,
                    rel_filename="sub_link/slot_1.bin",
                    payload=b"x",
                    free_bytes=32 * 1024**3,
                    total_bytes=100 * 1024**3,
                )
            self.assertEqual(ctx_sub.exception.code, KV_SLOT_PATH_FORBIDDEN)
        self.assertEqual(redact_slot_text("secret=xyz"), "secret=[REDACTED]")
        self.assertNotIn("abc_123", redact_slot_text("ghp_abc_123"))
        self.assertNotIn("abc_123", redact_slot_text("sk-proj-abc_123"))
        self.assertNotIn("s3cr3t", redact_slot_text("my_token=s3cr3t"))
        self.assertNotIn("xyz", redact_slot_text("[REDACTED] password_xyz"))
        self.assertNotIn("supersecret123", redact_slot_text("token=abc my_api_key=supersecret123"))
        self.assertNotIn("a b", redact_slot_text('api_key="a b"'))
        self.assertNotIn("dXNlcjpwYXNz", redact_slot_text("Authorization: Basic dXNlcjpwYXNz"))
        self.assertNotIn(".def", redact_slot_text("sk-proj-abc.def"))
        self.assertEqual(redact_slot_text("disk-0.bin"), "disk-0.bin")

    def test_post_write_free_space_tbw_bool_and_3fs_block(self) -> None:
        with self.assertRaises(KvSlotGuardError) as ctx:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=self.scope,
                rel_filename="s.bin",
                payload=b"x",
                free_bytes=16 * 1024**3,
                total_bytes=100 * 1024**3,
            )
        self.assertEqual(ctx.exception.code, NVME_FREE_SPACE_FLOOR_BREACHED)
        with self.assertRaises(KvSlotGuardError) as ctx_ratio:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=self.scope,
                rel_filename="s.bin",
                payload=b"x",
                free_bytes=20 * 1024**3,
                total_bytes=200 * 1024**3,
            )
        self.assertEqual(ctx_ratio.exception.code, NVME_FREE_SPACE_FLOOR_BREACHED)
        with self.assertRaises(KvSlotGuardError) as ctx_bool:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=self.scope,
                rel_filename="s.bin",
                payload=b"x",
                free_bytes=True,  # type: ignore[arg-type]
                total_bytes=100 * 1024**3,
            )
        self.assertEqual(ctx_bool.exception.code, NVME_FREE_SPACE_FLOOR_BREACHED)
        with self.assertRaises(KvSlotGuardError) as ctx:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=self.scope,
                rel_filename="s.bin",
                payload=b"x" * 100,
                free_bytes=32 * 1024**3,
                total_bytes=100 * 1024**3,
                daily_written_bytes=20 * 1024**3,
            )
        self.assertEqual(ctx.exception.code, NVME_TBW_BUDGET_EXCEEDED)
        with self.assertRaises(KvSlotGuardError) as ctx:
            write_kv_slot_file(
                self.lease,
                request_scope_sha256=self.scope,
                rel_filename="s.bin",
                payload=b"x",
                free_bytes=32 * 1024**3,
                total_bytes=100 * 1024**3,
                mount_type="hf3fs-fuse",
            )
        self.assertEqual(ctx.exception.code, CLUSTER_3FS_SINGLE_NODE_FORBIDDEN)

    def test_3fs_regex_ignores_random_mkdtemp_substrings_and_blocks_real_mounts(self) -> None:
        from core.nvme_kv_slot_guard import assert_single_node_not_3fs_mount

        for benign in (
            "/tmp/tmp3fs8x9a",
            "/tmp/tmp_3fs_x1",
            "/tmp/tmp_fdb_1",
            "/tmp/tmp3fs123",
            "/tmp/tmp_rdma",
            "/tmp/tmprdma__",
            "/tmp/test_3fs_foo",
            "/tmp/tmprdma12a",
            "/tmp/tmpfdb99xz",
            "/tmp/pytest-of-user/pytest-0/test_slot_3fs0",
            "/tmp/tmprdmaxyz/slot_0.bin",
            "/mnt/s3fs/data",
        ):
            assert_single_node_not_3fs_mount(benign)
        assert_single_node_not_3fs_mount("/tmp/nvme-slots", mount_type="ext4")
        assert_single_node_not_3fs_mount("/tmp/nvme-slots", mount_type="fuse.s3fs")

        for blocked_path, mount_type in (
            ("/mnt/hf3fs", ""),
            ("/mnt/hf3fs-fuse/slots", ""),
            ("/mnt/3fs", ""),
            ("/mnt/3fs_data/kv", ""),
            ("/mnt/my-3fs", ""),
            ("/mnt/nvme-rdma/kv", ""),
            ("/mnt/fuse.hf3fs", ""),
            ("/mnt/fuse.3fs", ""),
            ("/mnt/rdma0/kv", ""),
            ("/mnt/3fs:data", ""),
            ("/mnt/ 3fs/kv", ""),
            ("C:3fs", ""),
            ("C:\\mnt\\my-3fs\\slots", ""),
            ("/mnt/3fs\x00x/kv", ""),
            ("/dev/infiniband/uverbs0", ""),
            ("/var/lib/fdb/data", ""),
            ("/mnt/foundationdb/data", ""),
            ("/tmp/safe", "rdma"),
            ("/tmp/safe", "rdma0"),
            ("/tmp/safe", "nvme-rdma0"),
            ("/tmp/safe", "hf3fs"),
            ("/tmp/safe", "3fs"),
            ("/tmp/safe", "3fs0"),
            ("/tmp/safe", "infiniband"),
            ("/tmp/safe", "fdb"),
            ("/tmp/safe", "fdb1"),
            ("/tmp/safe", "foundationdb"),
        ):
            with self.assertRaises(KvSlotGuardError, msg=f"{blocked_path!r} {mount_type!r}") as ctx:
                assert_single_node_not_3fs_mount(blocked_path, mount_type=mount_type)
            self.assertEqual(ctx.exception.code, CLUSTER_3FS_SINGLE_NODE_FORBIDDEN)


if __name__ == "__main__":
    unittest.main()
