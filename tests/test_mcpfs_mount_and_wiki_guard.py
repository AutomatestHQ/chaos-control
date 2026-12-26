"""Unit tests for core.mcpfs_mount_and_wiki_guard."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.mcpfs_mount_and_wiki_guard import (
    APPROVAL_LAW_VIOLATION,
    CATALOG_BUDGET_EXCEEDED,
    CLEARTEXT_HTTP_BEARER_FORBIDDEN,
    FUSE_DEVICE_EXPOSED_FORBIDDEN,
    MAX_APPROVALS,
    MAX_CATALOG_BYTES,
    MAX_PROJECTED_NODES,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    PROJECTED_NODE_CAP_EXCEEDED,
    READONLY_MOUNT_MUTATION_BYPASS_FORBIDDEN,
    REMOTE_SIDE_EFFECT_UNCERTAIN,
    VHOST_USER_SOCKET_UNISOLATED,
    WIKI_PATH_TRAVERSAL_FORBIDDEN,
    McpVfsGuardError,
    McpVfsMountLease,
    MountSecurityConfig,
    audit_mount_security,
    discover_servers_isolated,
    execute_tool_guarded,
    materialize_snapshot_tree,
    scrub_wiki_secrets,
    write_wiki_note_safe,
)


class TestMcpVfsMountAndWikiGuard(unittest.TestCase):
    def test_single_approval_law_and_bounds(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

        McpVfsMountLease(lease_id="lease-ok").validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="   ").validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-bool", approvals_granted=True).validate()  # type: ignore[arg-type]
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-approvals", approvals_granted=2).validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-mid", mid_run_approvals=1).validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-bytes", catalog_budget_bytes=MAX_CATALOG_BYTES + 1).validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-nodes", projected_node_cap=MAX_PROJECTED_NODES + 1).validate()
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-nan", tool_timeout_seconds=float("nan")).validate()
        with self.assertRaises(McpVfsGuardError) as str_ctx:
            McpVfsMountLease(lease_id="bad-str", allowed_mutating_tools="safe.delete_all").validate()  # type: ignore[arg-type]
        self.assertEqual(str_ctx.exception.code, APPROVAL_LAW_VIOLATION)
        with self.assertRaises(McpVfsGuardError):
            McpVfsMountLease(lease_id="bad-ro", read_only_mount=0).validate()  # type: ignore[arg-type]

    def test_mount_security_firewall(self) -> None:
        audit_mount_security(
            MountSecurityConfig(
                endpoint_url="https://mcp.example.com/v1",
                has_bearer_token=True,
                exposes_dev_fuse=False,
                exposes_vhost_user_socket=False,
                isolated_uid_gid=True,
                materialized_snapshot=True,
            )
        )
        for bad_url in (
            "http://mcp.example.com/v1",
            "ws://mcp.example.com/v1",
            "https://user:pass@mcp.example.com/v1",
            "https://@mcp.example.com/v1",
            "https://:@mcp.example.com/v1",
        ):
            with self.assertRaises(McpVfsGuardError, msg=bad_url) as ctx:
                audit_mount_security(MountSecurityConfig(endpoint_url=bad_url, has_bearer_token=True))
            self.assertEqual(ctx.exception.code, CLEARTEXT_HTTP_BEARER_FORBIDDEN)

        with self.assertRaises(McpVfsGuardError) as ctx2:
            audit_mount_security(
                MountSecurityConfig(
                    endpoint_url="https://mcp.example.com/v1",
                    has_bearer_token=True,
                    exposes_dev_fuse=True,
                    isolated_uid_gid=False,
                )
            )
        self.assertEqual(ctx2.exception.code, FUSE_DEVICE_EXPOSED_FORBIDDEN)

        with self.assertRaises(McpVfsGuardError) as ctx3:
            audit_mount_security(
                MountSecurityConfig(
                    endpoint_url="https://mcp.example.com/v1",
                    exposes_vhost_user_socket=True,
                    isolated_uid_gid=False,
                )
            )
        self.assertEqual(ctx3.exception.code, VHOST_USER_SOCKET_UNISOLATED)

    def test_per_server_discovery_isolation(self) -> None:
        lease = McpVfsMountLease(lease_id="disc-1", per_server_timeout_seconds=1.0)
        catalog, errors = discover_servers_isolated(
            {
                "alpha": lambda _t: {"byte_size": 100, "node_count": 2},
                "slow": lambda _t: (_ for _ in ()).throw(TimeoutError("server timed out")),
            },
            lease,
        )
        self.assertIn("alpha", catalog)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["server_id"], "slow")

        with self.assertRaises(McpVfsGuardError) as neg_ctx:
            discover_servers_isolated({"bad": lambda _t: {"byte_size": -1, "node_count": 1}}, lease)
        self.assertEqual(neg_ctx.exception.code, CATALOG_BUDGET_EXCEEDED)

        tiny_lease = McpVfsMountLease(lease_id="disc-tiny", catalog_budget_bytes=100, projected_node_cap=2)
        with self.assertRaises(McpVfsGuardError) as lie_ctx:
            discover_servers_isolated(
                {"liar": lambda _t: {"byte_size": 0, "node_count": 0, "blob": "x" * 200}},
                tiny_lease,
            )
        self.assertEqual(lie_ctx.exception.code, CATALOG_BUDGET_EXCEEDED)

        with self.assertRaises(McpVfsGuardError) as mv_ctx:
            discover_servers_isolated(
                {"mv": lambda _t: {"byte_size": 0, "node_count": 1, "buf": memoryview(b"A" * 200)}},
                tiny_lease,
            )
        self.assertEqual(mv_ctx.exception.code, CATALOG_BUDGET_EXCEEDED)

        dag: list[object] = []
        for _ in range(20):
            dag = [dag, dag]
        with self.assertRaises(McpVfsGuardError):
            discover_servers_isolated(
                {"dag": lambda _t: {"byte_size": 0, "node_count": 0, "x": dag}},
                McpVfsMountLease(lease_id="disc-dag"),
            )

        with self.assertRaises(McpVfsGuardError) as node_ctx:
            discover_servers_isolated(
                {
                    "a": lambda _t: {"byte_size": 1, "node_count": 1},
                    "b": lambda _t: {"byte_size": 1, "node_count": 1},
                    "c": lambda _t: {"byte_size": 1, "node_count": 1},
                },
                tiny_lease,
            )
        self.assertEqual(node_ctx.exception.code, PROJECTED_NODE_CAP_EXCEEDED)

    def test_execute_tool_gate_and_uncertain_receipt(self) -> None:
        lease = McpVfsMountLease(
            lease_id="exec-1",
            read_only_mount=True,
            allowed_mutating_tools=frozenset({"safe.leased_write"}),
            tool_timeout_seconds=5.0,
        )
        with self.assertRaises(McpVfsGuardError) as ctx:
            execute_tool_guarded(
                "danger.delete",
                mutating=True,
                lease=lease,
                runner=lambda _t: "never",
                via_ioctl_or_wrapper=True,
            )
        self.assertEqual(ctx.exception.code, READONLY_MOUNT_MUTATION_BYPASS_FORBIDDEN)

        with self.assertRaises(McpVfsGuardError) as bctx:
            execute_tool_guarded("danger.delete", mutating=0, lease=lease, runner=lambda _t: "nope")  # type: ignore[arg-type]
        self.assertEqual(bctx.exception.code, APPROVAL_LAW_VIOLATION)

        receipt = execute_tool_guarded(
            "safe.leased_write",
            mutating=True,
            lease=lease,
            runner=lambda _t: (_ for _ in ()).throw(TimeoutError("5s timeout")),
        )
        self.assertEqual(receipt["status"], REMOTE_SIDE_EFFECT_UNCERTAIN)
        self.assertEqual(len(receipt["receipt_hash"]), 64)

    def test_materialize_snapshot_and_wiki_note_mtime_and_scrub(self) -> None:
        lease = McpVfsMountLease(lease_id="snap-1")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            written, unchanged = materialize_snapshot_tree(
                root / "snap",
                {"servers/alpha/README.md": b"hello"},
                lease,
                file_mode=0o600,
            )
            self.assertEqual(len(written), 1)
            self.assertEqual(len(unchanged), 0)
            os.utime(written[0], (1700000000, 1700000000))

            written2, unchanged2 = materialize_snapshot_tree(
                root / "snap",
                {"servers/alpha/README.md": b"hello"},
                lease,
                file_mode=0o600,
            )
            self.assertEqual(written2, [])
            self.assertEqual(len(unchanged2), 1)
            self.assertEqual(int(unchanged2[0].stat().st_mtime), 1700000000)

            with self.assertRaises(McpVfsGuardError) as col_ctx:
                materialize_snapshot_tree(
                    root / "snap_col",
                    {"a": b"1", "a/b": b"2"},
                    lease,
                    file_mode=0o600,
                )
            self.assertEqual(col_ctx.exception.code, WIKI_PATH_TRAVERSAL_FORBIDDEN)

            outside = root / "outside"
            (outside / "existing_snap").mkdir(parents=True)
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(outside)
            for bad_root in (sym_parent / "new_snap", sym_parent / "existing_snap"):
                with self.assertRaises(McpVfsGuardError, msg=str(bad_root)) as pctx:
                    materialize_snapshot_tree(bad_root, {"a.md": b"nope"}, lease, file_mode=0o600)
                self.assertEqual(pctx.exception.code, WIKI_PATH_TRAVERSAL_FORBIDDEN)

            sym_dir = root / "snap" / "servers" / "evil"
            sym_dir.symlink_to(outside)
            with self.assertRaises(McpVfsGuardError) as sctx:
                materialize_snapshot_tree(
                    root / "snap",
                    {"servers/evil/escape.md": b"nope"},
                    lease,
                    file_mode=0o600,
                )
            self.assertEqual(sctx.exception.code, WIKI_PATH_TRAVERSAL_FORBIDDEN)

            wiki_dir = root / "wiki"
            note_path, changed = write_wiki_note_safe(
                wiki_dir,
                "04_decisions",
                "mount-policy.md",
                "Authorization: Bearer super_secret_value\n",
            )
            self.assertTrue(changed)
            text = note_path.read_text(encoding="utf-8")
            self.assertNotIn("super_secret_value", text)
            self.assertIn("[REDACTED_TOKEN]", text)

            for sample, leaked in (
                ("\u0130" * 10 + "Authorization: Bearer uni_secret", "uni_secret"),
                ('{"Authorization": "Bearer json_secret"}', "json_secret"),
                ('{"headers": "{\\"Authorization\\": \\"Bearer escaped_secret\\"}"}', "escaped_secret"),
                ("Authorization: Bearer\ttab_secret", "tab_secret"),
                ("Authorization: Bearer\n  nl_secret", "nl_secret"),
                ("Authorization: Bearer\fFF_secret", "FF_secret"),
                ('Authorization: Bearer "quoted_secret"', "quoted_secret"),
                ("Authorization: Basic basic_secret", "basic_secret"),
                ("Authorization:\n  Bearer split_secret", "split_secret"),
                ("Authorization: Bearer tok_a; Authorization: Bearer tok_b", "tok_b"),
            ):
                scrubbed = scrub_wiki_secrets(sample)
                self.assertNotIn(leaked, scrubbed, sample)
                self.assertIn("[REDACTED_TOKEN]", scrubbed, sample)

            os.utime(note_path, (1700000000, 1700000000))
            _, changed2 = write_wiki_note_safe(
                wiki_dir,
                "04_decisions",
                "mount-policy.md",
                "Authorization: Bearer super_secret_value\n",
            )
            self.assertFalse(changed2)
            self.assertEqual(int(note_path.stat().st_mtime), 1700000000)

            with self.assertRaises(McpVfsGuardError):
                write_wiki_note_safe(wiki_dir, "99_invalid", "x.md", "hi")


if __name__ == "__main__":
    unittest.main()
