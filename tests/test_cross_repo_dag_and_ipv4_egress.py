"""Unit and regression tests for cross-repo allowlisted addBlockedBy DAG validation
and IPv4-first bounded-timeout sandbox egress proxy fallback."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DESKTOP_AGENT = _REPO_ROOT / "desktop-agent"
for _p in (str(_REPO_ROOT), str(_DESKTOP_AGENT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import github_broker as gb  # noqa: E402
import sandbox_egress_proxy as sep  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
import shaft_mcp_bridge as bridge  # noqa: E402


def _lease(
    *,
    allowed_repos: list[str] | None = None,
    allowed_peer_repos: Any = None,
    include_peer_key: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "signature_b64": "sig-valid",
        "max_approval_budget": 1,
        "expires_at_ms": int(time.time() * 1000) + 60_000,
        "allowed_repos": allowed_repos if allowed_repos is not None else ["AutomatestHQ/chaos-cut"],
        "max_operations": 10,
    }
    if include_peer_key or allowed_peer_repos is not None:
        out["allowed_peer_repos"] = allowed_peer_repos
    return out


class TestCrossRepoDagAndIpv4Egress(unittest.TestCase):
    def test_cross_repo_add_blocked_by_allows_allowlisted_peer_and_pins_mutated_issue(self) -> None:
        node_repos = {
            "I_CUT_82": {"nameWithOwner": "AutomatestHQ/chaos-cut", "isArchived": False, "isFork": False},
            "I_CE_1334": {"nameWithOwner": "AutomatestHQ/chaos-engine", "isArchived": False, "isFork": False},
            "I_HUB_226": {"nameWithOwner": "MohabMohie/chaos-hub", "isArchived": False, "isFork": False},
            "I_DOC_1457": {"nameWithOwner": "ShaftHQ/shafthq.github.io", "isArchived": False, "isFork": False},
        }
        mutations_sent: list[dict[str, Any]] = []

        def transport(method: str, path: str, body: Any, headers: dict[str, str]) -> tuple[int, Any]:
            if method == "GET" and path == "/repos/AutomatestHQ/chaos-cut":
                return 200, {"archived": False, "fork": False}
            if method == "POST" and path == "/graphql":
                q = str((body or {}).get("query") or "")
                vars_d = (body or {}).get("variables") or {}
                if "node(id:$id)" in q:
                    meta = node_repos.get(str(vars_d.get("id")))
                    return 200, {"data": {"node": {"repository": meta} if meta else None}}
                if "addBlockedBy" in q:
                    mutations_sent.append(dict(vars_d))
                    return 200, {"data": {"addBlockedBy": {"issue": {"id": vars_d["issueId"]}}}}
            return 404, {"message": "unexpected"}

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=transport,
                lease_verifier=lambda _l: True,
            )
            res = broker.issue_batch(
                owner="AutomatestHQ",
                repo="chaos-cut",
                operations=[
                    {
                        "op": "graphql_issue_op",
                        "mutation": "addBlockedBy",
                        "variables": {"issueId": "I_CUT_82", "blockingIssueId": " I_CE_1334 "},
                    },
                    {
                        "op": "graphql_issue_op",
                        "mutation": "addBlockedBy",
                        "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_HUB_226"},
                    },
                ],
                lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(mutations_sent), 2)
            # Stripped node IDs are forwarded verbatim to the mutation.
            self.assertEqual(mutations_sent[0]["blockingIssueId"], "I_CE_1334")

            # Mutated issueId itself MUST still match the leased destination repo slug.
            with self.assertRaises(gb.GitHubBrokerError) as wrong_target:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_DOC_1457", "blockingIssueId": "I_CE_1334"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(wrong_target.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)

            # addSubIssue subIssueId remains strictly pinned to destination repo slug.
            with self.assertRaises(gb.GitHubBrokerError) as cross_sub:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addSubIssue",
                            "variables": {"issueId": "I_CUT_82", "subIssueId": "I_CE_1334"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(cross_sub.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)

    def test_cross_repo_peer_denies_unallowlisted_invalid_archived_fork_toctou_or_unscoped_lease(self) -> None:
        node_repos: dict[str, Any] = {
            "I_CUT_82": {"nameWithOwner": "AutomatestHQ/chaos-cut", "isArchived": False, "isFork": False},
            "I_CE_1334": {"nameWithOwner": "AutomatestHQ/chaos-engine", "isArchived": False, "isFork": False},
            "I_HUB_226": {"nameWithOwner": "MohabMohie/chaos-hub", "isArchived": False, "isFork": False},
            "I_EXT": {"nameWithOwner": "ThirdPartyOrg/outside-repo", "isArchived": False, "isFork": False},
            "I_TRAV": {"nameWithOwner": "AutomatestHQ/../outside-repo", "isArchived": False, "isFork": False},
            "I_WILD": {"nameWithOwner": "AutomatestHQ/chaos-*", "isArchived": False, "isFork": False},
            "I_WS": {"nameWithOwner": "AutomatestHQ / chaos-engine", "isArchived": False, "isFork": False},
            "I_PAD": {"nameWithOwner": " AutomatestHQ/chaos-engine ", "isArchived": False, "isFork": False},
            "I_NONSTR": {"nameWithOwner": ["AutomatestHQ/chaos-engine"], "isArchived": False, "isFork": False},
            "I_ARCH": {"nameWithOwner": "AutomatestHQ/retired-repo", "isArchived": True, "isFork": False},
            "I_FORK": {"nameWithOwner": "ShaftHQ/forked-repo", "isArchived": False, "isFork": True},
            "I_MISSING_ARCH": {"nameWithOwner": "AutomatestHQ/chaos-engine", "isFork": False},
            "I_NULL_FORK": {"nameWithOwner": "AutomatestHQ/chaos-engine", "isArchived": False, "isFork": None},
        }
        mutate_on_fetch: dict[str, Any] | None = None

        def transport(method: str, path: str, body: Any, headers: dict[str, str]) -> tuple[int, Any]:
            if method == "GET" and path == "/repos/AutomatestHQ/chaos-cut":
                if mutate_on_fetch is not None:
                    mutate_on_fetch["allowed_peer_repos"].append("MohabMohie/chaos-hub")
                return 200, {"archived": False, "fork": False}
            if method == "POST" and path == "/graphql":
                vars_d = (body or {}).get("variables") or {}
                nid = str(vars_d.get("id"))
                if nid == "I_NON_ISSUE":
                    return 200, {"data": {"node": {}}}
                meta = node_repos.get(nid)
                return 200, {"data": {"node": {"repository": meta} if meta else None}}
            return 404, {}

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=transport,
                lease_verifier=lambda _l: True,
            )
            # Without allowed_peer_repos on lease, peer defaults to strict same-repo only.
            with self.assertRaises(gb.GitHubBrokerError) as unscoped:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_CE_1334"},
                        }
                    ],
                    lease=_lease(),
                )
            self.assertEqual(unscoped.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)

            # Malformed or explicit None allowed_peer_repos fails closed in _verify_mutation_lease.
            for bad_peers in ([], None, "AutomatestHQ/*"):
                with self.assertRaises(gb.GitHubBrokerError) as bad_lease:
                    broker.issue_batch(
                        owner="AutomatestHQ",
                        repo="chaos-cut",
                        operations=[
                            {
                                "op": "graphql_issue_op",
                                "mutation": "addBlockedBy",
                                "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_CE_1334"},
                            }
                        ],
                        lease=_lease(allowed_peer_repos=bad_peers, include_peer_key=True),
                    )
                self.assertEqual(bad_lease.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

            # TOCTOU: mutating allowed_peer_repos inside _lease_verifier fails closed.
            def _mutating_verifier(cand: dict[str, Any]) -> bool:
                cand["allowed_peer_repos"].append("MohabMohie/chaos-hub")
                return True

            toctou_broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=transport,
                lease_verifier=_mutating_verifier,
            )
            with self.assertRaises(gb.GitHubBrokerError) as toctou_err:
                toctou_broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_HUB_226"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=["AutomatestHQ/chaos-cut"]),
                )
            self.assertEqual(toctou_err.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

            # TOCTOU: deleting allowed_peer_repos or mutating allowed_repos inside _lease_verifier fails closed.
            def _deleting_peer_verifier(cand: dict[str, Any]) -> bool:
                cand.pop("allowed_peer_repos", None)
                return True

            del_broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=transport,
                lease_verifier=_deleting_peer_verifier,
            )
            with self.assertRaises(gb.GitHubBrokerError) as del_err:
                del_broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_CE_1334"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(del_err.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

            def _mutating_repos_verifier(cand: dict[str, Any]) -> bool:
                cand["allowed_repos"].clear()
                return True

            repo_toctou_broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=transport,
                lease_verifier=_mutating_repos_verifier,
            )
            with self.assertRaises(gb.GitHubBrokerError) as repo_toctou_err:
                repo_toctou_broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_CE_1334"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(repo_toctou_err.exception.code, gb.UNLEASED_MUTATION_FORBIDDEN)

            # TOCTOU: mutating allowed_peer_repos after verification cannot widen immutable peer_patterns snapshot.
            live_lease = _lease(allowed_peer_repos=["AutomatestHQ/chaos-cut"])
            mutate_on_fetch = live_lease
            try:
                with self.assertRaises(gb.GitHubBrokerError) as post_toctou:
                    broker.issue_batch(
                        owner="AutomatestHQ",
                        repo="chaos-cut",
                        operations=[
                            {
                                "op": "graphql_issue_op",
                                "mutation": "addBlockedBy",
                                "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_HUB_226"},
                            }
                        ],
                        lease=live_lease,
                    )
                self.assertEqual(post_toctou.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)
            finally:
                mutate_on_fetch = None

            # Non-Issue node on blockingIssueId rejected with GITHUB_OPERATION_FORBIDDEN.
            with self.assertRaises(gb.GitHubBrokerError) as non_issue:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="chaos-cut",
                    operations=[
                        {
                            "op": "graphql_issue_op",
                            "mutation": "addBlockedBy",
                            "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_NON_ISSUE"},
                        }
                    ],
                    lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(non_issue.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)

            # External unallowlisted org and malformed/wildcard/whitespace/non-str slugs rejected even with wildcard lease.
            for bad_id in ("I_EXT", "I_TRAV", "I_WILD", "I_WS", "I_PAD", "I_NONSTR"):
                with self.assertRaises(gb.GitHubBrokerError, msg=bad_id) as ext_err:
                    broker.issue_batch(
                        owner="AutomatestHQ",
                        repo="chaos-cut",
                        operations=[
                            {
                                "op": "graphql_issue_op",
                                "mutation": "addBlockedBy",
                                "variables": {"issueId": "I_CUT_82", "blockingIssueId": bad_id},
                            }
                        ],
                        lease=_lease(allowed_peer_repos=["*/*"]),
                    )
                self.assertEqual(ext_err.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)

            # Archived, fork, missing, or null isArchived/isFork rejected with GITHUB_REPO_NOT_WRITABLE.
            for bad_peer in ("I_ARCH", "I_FORK", "I_MISSING_ARCH", "I_NULL_FORK"):
                with self.assertRaises(gb.GitHubBrokerError, msg=bad_peer) as wf_err:
                    broker.issue_batch(
                        owner="AutomatestHQ",
                        repo="chaos-cut",
                        operations=[
                            {
                                "op": "graphql_issue_op",
                                "mutation": "addBlockedBy",
                                "variables": {"issueId": "I_CUT_82", "blockingIssueId": bad_peer},
                            }
                        ],
                        lease=_lease(allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                    )
                self.assertEqual(wf_err.exception.code, gb.GITHUB_REPO_NOT_WRITABLE)

    def test_bridge_lease_wires_cross_repo_peer_targets_and_enriched_blocked_by_query(self) -> None:
        captured_queries: list[str] = []

        def meta_transport(method: str, path: str, body: Any, headers: dict[str, str]) -> tuple[int, Any]:
            if path == "/graphql":
                captured_queries.append(str((body or {}).get("query") or ""))
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "issue": {
                                    "blockedBy": {
                                        "totalCount": 1,
                                        "nodes": [
                                            {
                                                "id": "I_CE_1334",
                                                "number": 1334,
                                                "title": "[SCU-CE-E1]",
                                                "repository": {"nameWithOwner": "AutomatestHQ/chaos-engine"},
                                            }
                                        ],
                                    }
                                }
                            }
                        }
                    },
                )
            return 200, {}

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=meta_transport,
            )
            meta = broker.repo_metadata(
                owner="AutomatestHQ",
                repo="chaos-cut",
                include=("blocked_by",),
                issue_number=82,
            )
            self.assertTrue(meta["ok"])
            self.assertEqual(len(captured_queries), 1)
            self.assertIn("totalCount", captured_queries[0])
            self.assertIn("repository{nameWithOwner}", captured_queries[0])
            blocked_by = meta["data"]["blocked_by"]["body"]["data"]["repository"]["issue"]["blockedBy"]
            self.assertEqual(blocked_by["totalCount"], 1)
            self.assertEqual(blocked_by["nodes"][0]["id"], "I_CE_1334")
            self.assertEqual(blocked_by["nodes"][0]["repository"]["nameWithOwner"], "AutomatestHQ/chaos-engine")

            exe = bridge.DesktopBatchExecutor(
                nickname="workstation-1",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
            )
            step = {
                "cmd": "github.issue_batch",
                "owner": "AutomatestHQ",
                "repo": "chaos-cut",
                "operations": [
                    {
                        "op": "graphql_issue_op",
                        "mutation": "addBlockedBy",
                        "variables": {"issueId": "I_CUT_82", "blockingIssueId": "I_CE_1334"},
                    }
                ],
            }
            now_ms = int(time.time() * 1000)
            camp_lease = cc.CampaignApprovalLease(
                campaign_id="camp-dag-1",
                plan_digest_sha256="b" * 64,
                steps_sha256=cc.compute_steps_sha256([step]),
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 60_000,
                target_nickname="workstation-1",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
            # End-to-end execute_rpc_checked wiring for cross-repo addBlockedBy.
            def rpc_request_json(self_b: Any, method: str, path: str, **kwargs: Any) -> tuple[int, Any]:
                if method == "GET" and path == "/repos/AutomatestHQ/chaos-cut":
                    return 200, {"archived": False, "fork": False}
                body = kwargs.get("body") or {}
                q = str(body.get("query") or "")
                vars_d = body.get("variables") or {}
                if "node(id:$id)" in q:
                    slug_map = {
                        "I_CUT_82": "AutomatestHQ/chaos-cut",
                        "I_CE_1334": "AutomatestHQ/chaos-engine",
                    }
                    return 200, {
                        "data": {
                            "node": {
                                "repository": {
                                    "nameWithOwner": slug_map[str(vars_d["id"])],
                                    "isArchived": False,
                                    "isFork": False,
                                }
                            }
                        }
                    }
                return 200, {"data": {"addBlockedBy": {"issue": {"id": vars_d["issueId"]}}}}

            with mock.patch.object(gb.GitHubHostBroker, "_request_json", new=rpc_request_json):
                rpc_res = exe.execute_rpc_checked(step, campaign_lease=camp_lease, now_ms=now_ms)
            self.assertTrue(rpc_res["ok"])
            self.assertEqual(rpc_res["results"][0]["mutation"], "addBlockedBy")
            self.assertIsNone(exe._active_lease)

            exe._active_lease = camp_lease
            exe._batch_preauthorized = True
            try:
                lease_dict, verifier = exe._build_verified_github_broker_lease(step)
                assert lease_dict is not None
                self.assertEqual(lease_dict["allowed_repos"], ["AutomatestHQ/chaos-cut"])
                self.assertEqual(lease_dict["allowed_peer_repos"], list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS))
                self.assertTrue(verifier(lease_dict))
                self.assertFalse(verifier(dict(lease_dict, allowed_peer_repos=["*/*"])))
                self.assertFalse(verifier(dict(lease_dict, max_operations=99)))
                self.assertFalse(verifier(dict(lease_dict, max_approval_budget=True)))
                self.assertFalse(verifier(dict(lease_dict, expires_at_ms=now_ms + 999_999)))
                self.assertFalse(verifier(dict(lease_dict, steps_sha256="c" * 64)))
                # In-place list mutation MUST NOT bypass _verify_live.
                lease_dict["allowed_peer_repos"].append("*/*")
                self.assertFalse(verifier(lease_dict))

                # Non-sized operations fails closed.
                self.assertEqual(exe._build_verified_github_broker_lease(dict(step, operations=42)), (None, None))

                # Non-list/tuple or non-str allowed_repos fails closed.
                camp_lease.allowed_repos = "AutomatestHQ/chaos-cut"  # type: ignore[attr-defined]
                self.assertEqual(exe._build_verified_github_broker_lease(step), (None, None))
                camp_lease.allowed_repos = (123,)  # type: ignore[attr-defined]
                self.assertEqual(exe._build_verified_github_broker_lease(step), (None, None))

                # Explicit empty allowed_repos on active lease fails closed (does not widen to defaults).
                camp_lease.allowed_repos = ()  # type: ignore[attr-defined]
                narrow_empty, _ = exe._build_verified_github_broker_lease(step)
                assert narrow_empty is not None
                self.assertEqual(narrow_empty["allowed_repos"], [])
                self.assertEqual(narrow_empty["allowed_peer_repos"], [])

                # Explicit narrowed allowed_repos pins both allowed_repos and allowed_peer_repos.
                camp_lease.allowed_repos = ("AutomatestHQ/chaos-cut",)  # type: ignore[attr-defined]
                narrow_lease, narrow_ver = exe._build_verified_github_broker_lease(step)
                assert narrow_lease is not None
                self.assertEqual(narrow_lease["allowed_repos"], ["AutomatestHQ/chaos-cut"])
                self.assertEqual(narrow_lease["allowed_peer_repos"], ["AutomatestHQ/chaos-cut"])
                self.assertTrue(narrow_ver(narrow_lease))
                narrow_lease["allowed_repos"].append("AutomatestHQ/other")
                self.assertFalse(narrow_ver(narrow_lease))
            finally:
                exe._active_lease = None
                exe._batch_preauthorized = False

    def test_egress_policy_sorts_ipv4_ahead_of_ipv6_after_full_rebind_validation(self) -> None:
        def dual_stack_public(host: str, port: int, type: int = 0) -> list[Any]:
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2607:f8b0:4004:c07::5f", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.16.95", port)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2607:f8b0:4004:c07::5e", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.16.96", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.16.95", port)),
            ]

        pol = sep.EgressPolicy(["api.example.com"], resolver=dual_stack_public)
        verdict = pol.check("api.example.com", 443)
        self.assertTrue(verdict["ok"])
        self.assertEqual(
            [fam for fam, _sa in verdict["addrs"]],
            [socket.AF_INET, socket.AF_INET, socket.AF_INET6, socket.AF_INET6],
        )
        self.assertEqual(verdict["addrs"][0][1], ("142.251.16.95", 443))
        self.assertEqual(verdict["addrs"][1][1], ("142.251.16.96", 443))

        # prefer_ipv4=False preserves libc order while still deduplicating.
        pol_orig = sep.EgressPolicy(["api.example.com"], resolver=dual_stack_public, prefer_ipv4=False)
        verdict_orig = pol_orig.check("api.example.com", 443)
        self.assertTrue(verdict_orig["ok"])
        self.assertEqual(
            [fam for fam, _sa in verdict_orig["addrs"]],
            [socket.AF_INET6, socket.AF_INET, socket.AF_INET6, socket.AF_INET],
        )

        # Security invariant: poison IPv6 / IPv4-mapped / zoned records alongside public IPv4 fail closed.
        for bad_ip, expected_reason in (
            ("::1", "rebind_internal"),
            ("::ffff:127.0.0.1", "rebind_internal"),
            ("::ffff:169.254.169.254", "rebind_internal"),
            ("::ffff:172.17.0.1", "rebind_internal"),
            ("fe80::1%eth0", "ipv6_zone"),
        ):
            def poison_resolver(host: str, port: int, type: int = 0, _ip: str = bad_ip) -> list[Any]:
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.16.95", port)),
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (_ip, port, 0, 0)),
                ]

            denied = sep.EgressPolicy(["api.example.com"], resolver=poison_resolver).check("api.example.com", 443)
            self.assertFalse(denied["ok"], bad_ip)
            self.assertEqual(denied["reason"], expected_reason, bad_ip)

    def test_egress_proxy_fast_failover_deadline_cleanup_and_eafnosupport_safety(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        good_port = srv.getsockname()[1]
        accept_errors: list[OSError] = []

        def accept_once() -> None:
            try:
                conn, _ = srv.accept()
                data = conn.recv(64)
                conn.sendall(b"PONG:" + data)
                conn.close()
            except OSError as exc:
                accept_errors.append(exc)

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()

        def fake_resolver(host: str, port: int, type: int = 0) -> list[Any]:
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", good_port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", good_port)),
            ]

        real_socket = socket.socket
        seen_timeouts: list[float | None] = []

        class _TimeoutSpySocket:
            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def settimeout(self, val: float | None) -> None:
                seen_timeouts.append(val)
                self._inner.settimeout(val)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

        def controlled_socket(
            family: int = socket.AF_INET,
            socktype: int = socket.SOCK_STREAM,
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            if family == socket.AF_INET6:
                raise OSError(97, "Address family not supported by protocol")
            return _TimeoutSpySocket(real_socket(family, socktype, *args, **kwargs))

        try:
            for bad_timeout in (0, -1, True, float("nan"), float("inf"), 30.1, 1e300, 10**400):
                with self.assertRaises(ValueError, msg=repr(bad_timeout)):
                    sep.EgressProxy([f"localhost:{good_port}"], connect_timeout_s=bad_timeout)  # type: ignore[arg-type]
            # Upper bound 30.0 is accepted.
            self.assertEqual(sep.EgressProxy([f"localhost:{good_port}"], connect_timeout_s=30.0).connect_timeout_s, 30.0)

            with mock.patch("sandbox_egress_proxy.socket.socket", side_effect=controlled_socket):
                with sep.EgressProxy(
                    [f"localhost:{good_port}"],
                    resolver=fake_resolver,
                    prefer_ipv4=False,
                    connect_timeout_s=0.5,
                ) as proxy:
                    phost, pport = proxy.address[:2]
                    with real_socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
                        cli.settimeout(3.0)
                        cli.connect((phost, pport))
                        cli.sendall(
                            f"CONNECT localhost:{good_port} HTTP/1.1\r\nHost: localhost:{good_port}\r\n\r\n".encode("ascii")
                        )
                        head = cli.recv(1024)
                        self.assertIn(b"200 Connection Established", head)
                        cli.sendall(b"HELLO")
                        reply = cli.recv(1024)
                        self.assertEqual(reply, b"PONG:HELLO")
            self.assertIn(0.5, seen_timeouts)
            self.assertIn(None, seen_timeouts)
            self.assertEqual(accept_errors, [])
        finally:
            srv.close()
            t.join(timeout=1.0)

        # Aggregate connect deadline halts retrying after budget is exhausted and clamps remaining timeout.
        attempts: list[Any] = []
        deadline_timeouts: list[float | None] = []
        sent_by_proxy: list[bytes] = []
        clock_val = [100.0]

        def many_dead_resolver(host: str, port: int, type: int = 0) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port + i)) for i in range(5)]

        class _FailConnectSock:
            def settimeout(self, val: float | None) -> None:
                deadline_timeouts.append(val)

            def connect(self, addr: Any) -> None:
                attempts.append(addr)
                clock_val[0] += 4.5
                raise TimeoutError("timed out")

            def close(self) -> None:
                pass

        class _CaptureClient:
            def __init__(self) -> None:
                self._sent = False

            def settimeout(self, _v: float | None) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                if self._sent:
                    return b""
                self._sent = True
                return b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"

            def sendall(self, data: bytes) -> None:
                sent_by_proxy.append(data)

        deadline_srv = mock.Mock()
        deadline_srv.policy = sep.EgressPolicy(["example.com"], resolver=many_dead_resolver)
        deadline_srv.connect_timeout_s = 4.0
        deadline_srv.denials = []
        deadline_srv.allowed = []
        deadline_handler = sep._Handler.__new__(sep._Handler)
        deadline_handler.request = _CaptureClient()
        deadline_handler.server = deadline_srv
        with (
            mock.patch("sandbox_egress_proxy.time.monotonic", side_effect=lambda: clock_val[0]),
            mock.patch("sandbox_egress_proxy.socket.socket", return_value=_FailConnectSock()),
        ):
            deadline_handler.handle()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(deadline_timeouts, [4.0, 3.5])
        self.assertTrue(any(b"502 Bad Gateway" in chunk for chunk in sent_by_proxy))

        # Client disconnect before 200 Connection Established closes upstream cleanly (no fd leak).
        closed_flag: list[bool] = []
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(2)
        port2 = srv2.getsockname()[1]

        class _CloseSpySock:
            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def close(self) -> None:
                closed_flag.append(True)
                self._inner.close()

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

        class _DropOnSendClient:
            def __init__(self) -> None:
                self._sent = False

            def settimeout(self, _v: float | None) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                if self._sent:
                    return b""
                self._sent = True
                return f"CONNECT localhost:{port2} HTTP/1.1\r\nHost: localhost:{port2}\r\n\r\n".encode("ascii")

            def sendall(self, _data: bytes) -> None:
                raise BrokenPipeError("client gone")

        fake_srv = mock.Mock()
        fake_srv.policy = sep.EgressPolicy(
            [f"localhost:{port2}"],
            resolver=lambda _h, p, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))],
        )
        fake_srv.connect_timeout_s = 1.0
        fake_srv.denials = []
        fake_srv.allowed = []
        handler = sep._Handler.__new__(sep._Handler)
        handler.request = _DropOnSendClient()
        handler.server = fake_srv
        try:
            with mock.patch("sandbox_egress_proxy.socket.socket", side_effect=lambda *a, **kw: _CloseSpySock(real_socket(*a, **kw))):
                handler.handle()
        finally:
            srv2.close()
        self.assertEqual(len(closed_flag), 1)
        self.assertEqual(fake_srv.allowed, [])

    def test_per_batch_graphql_node_memoization_cuts_multi_edge_dag_calls_over_60_percent(self) -> None:
        node_repos: dict[str, dict[str, Any]] = {
            "I_DOC_1595": {"nameWithOwner": "AutomatestHQ/docs", "isArchived": False, "isFork": False},
        }
        for idx in range(1, 12):
            peer_repo = "MohabMohie/chaos-hub" if idx == 9 else f"AutomatestHQ/repo-{idx}"
            node_repos[f"I_PEER_{idx}"] = {"nameWithOwner": peer_repo, "isArchived": False, "isFork": False}

        gql_calls: list[str] = []
        inject_mismatch = False

        def batched_transport(method: str, path: str, body: Any, headers: dict[str, str]) -> tuple[int, Any]:
            if method == "GET" and path == "/repos/AutomatestHQ/docs":
                return 200, {"archived": False, "fork": False}
            if method == "POST" and path == "/graphql":
                q = str((body or {}).get("query") or "")
                vars_d = (body or {}).get("variables") or {}
                gql_calls.append(q)
                if "nodes(ids:$ids)" in q:
                    req_ids = list(vars_d.get("ids") or ())
                    if inject_mismatch:
                        return 200, {"data": {"nodes": [{"id": "I_SWAPPED", "repository": node_repos["I_DOC_1595"]}] * len(req_ids)}}
                    out_nodes: list[Any] = []
                    for nid in req_ids:
                        meta = node_repos.get(str(nid))
                        out_nodes.append({"id": str(nid), "repository": dict(meta)} if meta else {})
                    return 200, {"data": {"nodes": out_nodes}}
                if "node(id:$id)" in q:
                    meta = node_repos.get(str(vars_d.get("id")))
                    return 200, {"data": {"node": {"repository": dict(meta)} if meta else {}}}
                return 200, {"data": {"ok": True}}
            return 404, {}

        ops: list[dict[str, Any]] = [
            {"op": "graphql_issue_op", "mutation": "updateIssue", "variables": {"id": "I_DOC_1595", "issueTypeId": "IT_TASK"}},
        ]
        for idx in range(1, 12):
            ops.append(
                {
                    "op": "graphql_issue_op",
                    "mutation": "addBlockedBy",
                    "variables": {"issueId": "I_DOC_1595", "blockingIssueId": f" I_PEER_{idx} "},
                }
            )

        with tempfile.TemporaryDirectory() as td:
            broker = gb.GitHubHostBroker(
                state_dir=td,
                token_resolver=lambda: "tok_test_value_12345",
                transport=batched_transport,
                lease_verifier=lambda _l: True,
            )
            res = broker.issue_batch(
                owner="AutomatestHQ",
                repo="docs",
                operations=ops,
                lease=dict(_lease(allowed_repos=["AutomatestHQ/docs"], allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)), max_operations=25),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(gql_calls), 13)
            self.assertEqual(sum(1 for q in gql_calls if "nodes(ids:$ids)" in q), 1)
            self.assertEqual(sum(1 for q in gql_calls if "node(id:$id)" in q), 0)

            inject_mismatch = True
            gql_calls.clear()
            fallback_res = broker.issue_batch(
                owner="AutomatestHQ",
                repo="docs",
                operations=[
                    {"op": "graphql_issue_op", "mutation": "updateIssue", "variables": {"id": "I_DOC_1595", "issueTypeId": "IT_TASK"}},
                    {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PEER_1"}},
                    {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": " I_PEER_2 "}},
                ],
                lease=_lease(allowed_repos=["AutomatestHQ/docs"], allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
            )
            inject_mismatch = False
            self.assertTrue(fallback_res["ok"])
            self.assertEqual(sum(1 for q in gql_calls if "node(id:$id)" in q), 3)

            with self.assertRaises(gb.GitHubBrokerError) as role_err:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="docs",
                    operations=[
                        {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PEER_1"}},
                        {"op": "graphql_issue_op", "mutation": "updateIssue", "variables": {"id": "I_PEER_1", "issueTypeId": "IT_TASK"}},
                    ],
                    lease=_lease(allowed_repos=["AutomatestHQ/docs"], allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(role_err.exception.code, gb.GITHUB_REPO_NOT_ALLOWLISTED)

            with self.assertRaises(gb.GitHubBrokerError) as non_issue_err:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="docs",
                    operations=[
                        {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PEER_2"}},
                        {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PR_NOT_ISSUE"}},
                    ],
                    lease=_lease(allowed_repos=["AutomatestHQ/docs"], allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(non_issue_err.exception.code, gb.GITHUB_OPERATION_FORBIDDEN)

            node_repos["I_PEER_1"]["isArchived"] = True
            with self.assertRaises(gb.GitHubBrokerError) as stale_err:
                broker.issue_batch(
                    owner="AutomatestHQ",
                    repo="docs",
                    operations=[
                        {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PEER_1"}},
                        {"op": "graphql_issue_op", "mutation": "addBlockedBy", "variables": {"issueId": "I_DOC_1595", "blockingIssueId": "I_PEER_2"}},
                    ],
                    lease=_lease(allowed_repos=["AutomatestHQ/docs"], allowed_peer_repos=list(gb.DEFAULT_ALLOWED_GITHUB_TARGETS)),
                )
            self.assertEqual(stale_err.exception.code, gb.GITHUB_REPO_NOT_WRITABLE)


if __name__ == "__main__":
    unittest.main()
