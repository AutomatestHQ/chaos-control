#!/usr/bin/env python3
"""Unit tests for host-brokered GitHub RPC (#178 / Wave CC-W5) outside #148 bwrap."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import github_broker as gb  # noqa: E402
import github_host_broker as ghb  # noqa: E402
import kernel_sandbox_runner as ksr  # noqa: E402

SEALER_PATH = REPO_ROOT / "gemini-client" / "offline_drive_sealer.py"


def _load_sealer():
    spec = importlib.util.spec_from_file_location("chaos_offline_drive_sealer_gh", SEALER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _valid_lease(repos: list[str] | None = None, max_ops: int = 10) -> dict:
    return {
        "signature_b64": "signed_p256_stub_fixture",
        "steps_sha256": "a" * 64,
        "max_approval_budget": 1,
        "allowed_repos": repos or ["AutomatestHQ/*"],
        "max_operations": max_ops,
        "expires_at_ms": int(time.time() * 1000) + 60_000,
    }


class GitHubHostBrokerTests(unittest.TestCase):
    def test_compat_shim_exports_broker(self) -> None:
        self.assertIs(ghb.GitHubHostBroker, gb.GitHubHostBroker)

    def test_repo_metadata_allowlist_and_readonly_sections(self) -> None:
        calls: list[tuple[str, str]] = []
        fake_pat = "test_fake_secret_token_xyz_987654321"

        def transport(method: str, path: str, body, headers):
            calls.append((method, path))
            if path == "/graphql":
                return 200, {"data": {"repository": {"issueTypes": {"nodes": [{"id": "IT_1", "name": "Task"}]}}}}
            return 200, {"name": "chaos-control", "echo_leak": fake_pat}

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: fake_pat,
                transport=transport,
            )
            res = broker.repo_metadata(
                owner="AutomatestHQ",
                repo="chaos-control",
                include=("repo", "issues", "pulls", "labels", "issue_types"),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["phase0_readonly"])
            self.assertEqual(res["max_approvals"], 1)
            self.assertNotIn(fake_pat, json.dumps(res))
            self.assertIn(("GET", "/repos/AutomatestHQ/chaos-control"), calls)
            self.assertIn(("POST", "/graphql"), calls)

            with self.assertRaises(gb.GitHubBrokerError) as denied:
                broker.repo_metadata(owner="evil-org", repo="other")
            self.assertEqual(denied.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)
            self.assertEqual(denied.exception.status_code, 403)

    def test_issue_batch_requires_verified_lease_and_denies_forbidden_ops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            broker_no_verifier = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_abc_1234567890",
                transport=lambda m, p, b, h: (200, {"archived": False, "fork": False}),
            )
            # No lease -> 403 UNLEASED_MUTATION_FORBIDDEN
            with self.assertRaises(gb.GitHubBrokerError) as unleased:
                broker_no_verifier.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "create_issue", "title": "Test"}],
                    lease=None,
                )
            self.assertEqual(unleased.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)
            self.assertEqual(unleased.exception.status_code, 403)

            # Even with a lease dict, missing verifier fails closed!
            with self.assertRaises(gb.GitHubBrokerError) as no_ver:
                broker_no_verifier.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "create_issue", "title": "Test"}],
                    lease=_valid_lease(),
                )
            self.assertEqual(no_ver.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_abc_1234567890",
                transport=lambda m, p, b, h: (200, {"archived": False, "fork": False}),
                lease_verifier=lambda lease: lease.get("signature_b64") == "signed_p256_stub_fixture",
            )
            # Forbidden raw paths (/git/*, /contents/*, /pulls/1/merge, /actions/*, /hooks/*)
            for bad_path in (
                "/repos/AutomatestHQ/chaos-control/git/refs/heads/main",
                "/repos/AutomatestHQ/chaos-control/contents/README.md",
                "/repos/AutomatestHQ/chaos-control/pulls/1/merge",
                "/repos/AutomatestHQ/chaos-control/actions/workflows",
                "/repos/AutomatestHQ/chaos-control/hooks",
            ):
                with self.assertRaises(gb.GitHubBrokerError) as forb:
                    gb.assert_path_not_forbidden(bad_path)
                self.assertEqual(forb.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)
                self.assertEqual(forb.exception.status_code, 403)

                with self.assertRaises(gb.GitHubBrokerError) as op_forb:
                    broker.issue_batch(
                        owner="AutomatestHQ",
                        repo="chaos-control",
                        operations=[{"op": "create_issue", "path": bad_path, "title": "bad"}],
                        lease=_valid_lease(),
                    )
                self.assertEqual(op_forb.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)

            # Forbidden GraphQL mutation
            with self.assertRaises(gb.GitHubBrokerError) as gql_forb:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "graphql_issue_op", "mutation": "mergePullRequest", "variables": {}}],
                    lease=_valid_lease(),
                )
            self.assertEqual(gql_forb.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)

            # Repo outside lease allowed_repos
            with self.assertRaises(gb.GitHubBrokerError) as scope_err:
                broker.issue_batch(
                    owner="ShaftHQ",
                    repo="shafthq.github.io",
                    operations=[{"op": "create_issue", "title": "x"}],
                    lease=_valid_lease(repos=["AutomatestHQ/*"]),
                )
            self.assertEqual(scope_err.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

    def test_issue_batch_update_writes_0600_backup_and_audit_receipt(self) -> None:
        seen: list[tuple[str, str]] = []

        def transport(method: str, path: str, body, headers):
            seen.append((method, path))
            if method == "GET" and path == "/repos/AutomatestHQ/chaos-control":
                return 200, {"archived": False, "fork": False}
            if method == "GET" and path.endswith("/issues/178"):
                return 200, {"number": 178, "body": "original body"}
            if method == "POST" and path == "/graphql" and isinstance(body, dict) and "node(id:$id)" in str(body.get("query")):
                return 200, {"data": {"node": {"repository": {"nameWithOwner": "AutomatestHQ/chaos-control", "isArchived": False, "isFork": False}}}}
            return 200, {"ok": True}

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_secret_value_123456",
                transport=transport,
                lease_verifier=lambda _lease: True,
            )
            res = broker.issue_batch(
                owner="AutomatestHQ",
                repo="chaos-control",
                operations=[
                    {"op": "update_issue", "issue_number": 178, "body": "updated body"},
                    {"op": "set_labels", "issue_number": 178, "labels": ["security"]},
                    {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I1", "blockingIssueId": "I2"}},
                ],
                lease=_valid_lease(),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["results"]), 3)
            self.assertEqual(len(res["backups"]), 1)
            backup_path = Path(res["backups"][0])
            receipt_path = Path(res["receipt_path"])
            self.assertTrue(backup_path.is_file())
            self.assertTrue(receipt_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(backup_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(receipt_path).st_mode), 0o600)
            self.assertIn("original body", backup_path.read_text(encoding="utf-8"))
            self.assertIn(("PATCH", "/repos/AutomatestHQ/chaos-control/issues/178"), seen)
            self.assertIn(("PUT", "/repos/AutomatestHQ/chaos-control/issues/178/labels"), seen)

    def test_archived_repo_write_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_secret_value_123456",
                transport=lambda m, p, b, h: (200, {"archived": True, "fork": False}),
                lease_verifier=lambda _lease: True,
            )
            with self.assertRaises(gb.GitHubBrokerError) as err:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "create_issue", "title": "x"}],
                    lease=_valid_lease(),
                )
            self.assertEqual(err.exception.code, gb.GITHUB_REPO_NOT_WRITABLE)

    def test_offline_sealer_build_github_issue_batch_and_zero_network_imports(self) -> None:
        sealer = _load_sealer()
        tree = ast.parse(SEALER_PATH.read_text(encoding="utf-8"))
        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        }
        self.assertFalse(imported & {"socket", "ssl", "http", "urllib", "requests", "httpx"})

        batch = sealer.build_github_issue_batch(
            "AutomatestHQ",
            "chaos-control",
            [{"op": "update_issue", "issue_number": 178, "body": "clean"}],
            target_nickname="rog-1",
            batch_timeout_ms=30_000,
        )
        self.assertEqual(batch["steps"][0]["cmd"], "github.issue_batch")
        self.assertEqual(batch["steps"][0]["owner"], "AutomatestHQ")
        with self.assertRaises(ValueError):
            sealer.build_github_issue_batch(
                "AutomatestHQ",
                "chaos-control",
                [{"op": "update_issue", "issue_number": 178, "body": "x" * 62_001}],
            )
        with self.assertRaises(ValueError):
            sealer.build_github_issue_batch("AutomatestHQ/../evil", "chaos-control", [{"op": "create_issue", "title": "a"}])

    def test_kernel_sandbox_preserves_config_gh_mask(self) -> None:
        self.assertIn(".config/gh", ksr.DANGEROUS_HOME_ENTRIES)
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as ws:
            gh_dir = Path(home) / ".config" / "gh"
            gh_dir.mkdir(parents=True)
            (gh_dir / "hosts.yml").write_text("github.com:\n  oauth_token: secret\n", encoding="utf-8")
            r = ksr.KernelSandboxRunner([ws], platform="linux", which=lambda n: f"/usr/bin/{n}", read_text=lambda _p: "0", home=home)
            masks = {str(p): kind for kind, p in r.deny_masks()}
            self.assertEqual(masks.get(str(gh_dir.resolve())), "dir")

    def test_p0_4_p1_2_p2_1_graphql_cross_repo_smuggling_non200_partial_receipt_and_bridge_wiring(self) -> None:
        # Path smuggling & dot-slug checks (P0-4 + CC-205-R2 P0-1 multi-encoded & %3f)
        for bad_path in (
            "repos/AutomatestHQ/chaos-control/issues",
            "/repos/AutomatestHQ/chaos-control//git/refs",
            "/repos/AutomatestHQ/chaos-control/%67it/refs",
            "/repos/AutomatestHQ/chaos-control/%2567it/refs",
            "/repos/AutomatestHQ/chaos-control/%252e%252e/git/refs",
            "/repos/AutomatestHQ/chaos-control/issues%3fstate=all",
            "/repos/AutomatestHQ/chaos-control/issues%253fstate=all",
            "/repos/AutomatestHQ/chaos-control/%252525252567it/refs",
            "/repos/AutomatestHQ/chaos-control/issues?a=1",
            "/repos/AutomatestHQ\\chaos-control/issues",
        ):
            with self.assertRaises(gb.GitHubBrokerError, msg=bad_path):
                gb.assert_path_not_forbidden(bad_path)
        with self.assertRaises(gb.GitHubBrokerError):
            gb.assert_path_not_forbidden("/repos/AutomatestHQ/chaos-control/issues%3fextra=1", allow_query=True)
        for bad_owner, bad_repo in ((".", "repo"), ("AutomatestHQ", "."), ("AutomatestHQ", ".hidden"), ("a.b", "repo")):
            with self.assertRaises(gb.GitHubBrokerError):
                gb.validate_repo_slug(bad_owner, bad_repo)

        # Cross-repo GraphQL node ownership pre-query rejects foreign repo & unexpected variable keys
        with tempfile.TemporaryDirectory() as td:
            def foreign_transport(method, path, body, headers):
                if method == "GET" and path == "/repos/AutomatestHQ/chaos-control":
                    return 200, {"archived": False, "fork": False}
                if method == "POST" and path == "/graphql" and "node(id:$id)" in str((body or {}).get("query")):
                    return 200, {"data": {"node": {"repository": {"nameWithOwner": "OtherOrg/secret-repo", "isArchived": False, "isFork": False}}}}
                return 200, {"ok": True}

            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_secret_value_123456",
                transport=foreign_transport,
                lease_verifier=lambda _l: True,
            )
            with self.assertRaises(gb.GitHubBrokerError) as extra_var:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I1", "blockingIssueId": "I2", "extra": "bad"}}],
                    lease=_valid_lease(),
                )
            self.assertEqual(extra_var.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)

            with self.assertRaises(gb.GitHubBrokerError) as cross_repo:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I1", "blockingIssueId": "I_FOREIGN"}}],
                    lease=_valid_lease(),
                )
            self.assertEqual(cross_repo.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)
            # Audit receipt written even on failure (P2-1)
            self.assertTrue((Path(td) / "github_broker_audit.jsonl").is_file())

            # Non-200 repo status fails closed (P0-4)
            broker_404 = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_secret_value_123456",
                transport=lambda m, p, b, h: (404, {"message": "Not Found"}),
                lease_verifier=lambda _l: True,
            )
            with self.assertRaises(gb.GitHubBrokerError) as not_writable:
                broker_404.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "create_issue", "title": "hi"}],
                    lease=_valid_lease(),
                )
            self.assertEqual(not_writable.exception.code, gb.GITHUB_REPO_NOT_WRITABLE)

            # Upfront bool issue_number rejected (P2-1)
            with self.assertRaises(gb.GitHubBrokerError):
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "update_issue", "issue_number": True, "body": "x"}],
                    lease=_valid_lease(),
                )

            # Non-200 pre-edit GET fails closed (P2-1)
            broker_pre_err = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_secret_value_123456",
                transport=lambda m, p, b, h: (200, {"archived": False, "fork": False}) if p == "/repos/AutomatestHQ/chaos-control" else (500, {"error": "boom"}),
                lease_verifier=lambda _l: True,
            )
            with self.assertRaises(gb.GitHubBrokerError) as pre_err:
                broker_pre_err.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-control",
                    operations=[{"op": "update_issue", "issue_number": 42, "body": "new"}],
                    lease=_valid_lease(),
                )
            self.assertEqual(pre_err.exception.code, "GITHUB_PRE_EDIT_FETCH_FAILED")

        # Bridge input type validation & verified lease propagation (P1-2)
        import shaft_mcp_bridge as bridge
        from security import chaos_crypto as cc
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            exe = bridge.DesktopBatchExecutor(
                nickname="rog-1",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            with self.assertRaises(cc.ChaosSecurityError):
                exe.execute_step({"cmd": "github.repo_metadata", "owner": "AutomatestHQ", "repo": "chaos-control", "include": "repo"})
            with self.assertRaises(cc.ChaosSecurityError):
                exe.execute_step({"cmd": "github.repo_metadata", "owner": "AutomatestHQ", "repo": "chaos-control", "per_page": True})
            with self.assertRaises(cc.ChaosSecurityError):
                exe.execute_step({"cmd": "github.issue_batch", "owner": "AutomatestHQ", "repo": "chaos-control", "operations": [{"op": "create_issue", "title": "x"}]})

            # Active verified CampaignApprovalLease propagates cleanly into GitHubHostBroker dry_run
            step = {
                "cmd": "github.issue_batch",
                "owner": "AutomatestHQ",
                "repo": "chaos-control",
                "operations": [{"op": "create_issue", "title": "leased"}],
                "dry_run": True,
            }
            now_ms = int(time.time() * 1000)
            lease = cc.CampaignApprovalLease(
                campaign_id="camp-gh-1",
                plan_digest_sha256="b" * 64,
                steps_sha256=cc.compute_steps_sha256([step]),
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 60_000,
                target_nickname="rog-1",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
            with mock.patch.object(
                gb.GitHubHostBroker,
                "_request_json",
                return_value=(200, {"archived": False, "fork": False}),
            ):
                leased_res = exe.execute_rpc_checked(step, campaign_lease=lease, now_ms=now_ms)
            self.assertTrue(leased_res["ok"])
            self.assertTrue(leased_res["dry_run"])
            # CC-205-R2 P1-1: _active_lease cleaned up after RPC and _batch_preauthorized required
            self.assertIsNone(exe._active_lease)
            exe._active_lease = lease
            exe._batch_preauthorized = False
            try:
                self.assertEqual(exe._build_verified_github_broker_lease(step), (None, None))
                # execute_rpc_checked with campaign_lease=None clears stale _active_lease inside call
                with self.assertRaises(cc.ChaosSecurityError):
                    exe.execute_rpc_checked(step, campaign_lease=None, now_ms=now_ms)
            finally:
                exe._active_lease = None


if __name__ == "__main__":
    unittest.main()
