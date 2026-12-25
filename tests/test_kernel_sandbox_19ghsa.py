#!/usr/bin/env python3
"""Unit tests for CC-3 (19-GHSA sandbox/env/lease/scripted-batch hardening) & CC-6 (ephemeral DAST profile)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import kernel_sandbox_runner as ksr  # noqa: E402
from core.lease_verifier import (  # noqa: E402
    MCP_ARG_DIGEST_MISMATCH,
    UNLEASED_MUTATION_FORBIDDEN,
    LeaseVerificationError,
    compute_mcp_args_digest,
    reject_forged_imported_approval,
    verify_mcp_call_against_lease,
    verify_scripted_shaft_batch,
)
from sandbox_runner import SandboxError  # noqa: E402


class KernelSandbox19GhsaTests(unittest.TestCase):
    def test_hazardous_env_scrubbed_and_invalid_key_rejected(self) -> None:
        env = {
            "PATH": "/usr/bin",
            "PAGER": "evil",
            "GIT_PAGER": "evil",
            "LESSOPEN": "|evil",
            "GIT_SSH_COMMAND": "evil",
            "GIT_EXTERNAL_DIFF": "evil",
            "PROMPT_COMMAND": "evil",
            "BASH_ENV": "/tmp/evil.sh",
            "ENV": "/tmp/evil.sh",
            "LD_PRELOAD": "/tmp/evil.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        }
        cleaned = ksr.sanitize_sandbox_env(env)
        self.assertEqual(cleaned["PATH"], "/usr/bin")
        for bad in (
            "PAGER", "GIT_PAGER", "LESSOPEN", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF",
            "PROMPT_COMMAND", "BASH_ENV", "ENV", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
        ):
            self.assertNotIn(bad, cleaned)
        self.assertEqual(cleaned["DOTENV_CONFIG_PATH"], "/dev/null")
        self.assertEqual(cleaned["PYTHON_DOTENV_DISABLED"], "1")

        with self.assertRaises(SandboxError) as bad_key:
            ksr.sanitize_sandbox_env({"BAD-KEY;id": "1"})
        self.assertEqual(bad_key.exception.code, ksr.SANDBOX_INVALID_ENV_KEY)

    def test_git_fsmonitor_disabled_and_dotenv_flag_blocked(self) -> None:
        self.assertEqual(ksr.harden_sandbox_argv(["git", "status"]), ["git", "-c", "core.fsmonitor=false", "status"])
        self.assertEqual(
            ksr.harden_sandbox_argv(["git", "-c", "core.fsmonitor=false", "status"]),
            ["git", "-c", "core.fsmonitor=false", "status"],
        )
        with self.assertRaises(SandboxError) as err:
            ksr.harden_sandbox_argv(["node", "--env-file=.env", "index.js"])
        self.assertEqual(err.exception.code, ksr.SANDBOX_DOTENV_FORBIDDEN)

    def test_forged_imported_approval_and_mcp_arg_digest_lease(self) -> None:
        with self.assertRaises(LeaseVerificationError) as forged:
            reject_forged_imported_approval({"approved": True, "steps": [{"cmd": "desktop.act"}]})
        self.assertEqual(forged.exception.code, UNLEASED_MUTATION_FORBIDDEN)
        self.assertEqual(forged.exception.status_code, 403)

        with self.assertRaises(LeaseVerificationError) as nested_forged:
            reject_forged_imported_approval({"waves": [{"steps": [{"approved": True}]}]})
        self.assertEqual(nested_forged.exception.code, UNLEASED_MUTATION_FORBIDDEN)

        ok = reject_forged_imported_approval(
            {"approved": True, "campaign_lease": {"signature_b64": "valid_sig"}},
            verify_signature=lambda lease: lease.get("signature_b64") == "valid_sig",
        )
        self.assertTrue(ok["approved"])

        digest = compute_mcp_args_digest("browser.click", {"selector": "#submit", "x": 10})
        future_ms = 9_999_999_999_999
        lease = {
            "max_approval_budget": 1,
            "expires_at_ms": future_ms,
            "signature_b64": "valid_sig",
            "mcp_arg_digests": [digest],
        }
        verifier = lambda l: l.get("signature_b64") == "valid_sig"
        self.assertTrue(
            verify_mcp_call_against_lease(
                "browser.click", {"x": 10, "selector": "#submit"}, lease, verify_signature=verifier
            )["ok"]
        )
        with self.assertRaises(LeaseVerificationError) as tampered:
            verify_mcp_call_against_lease("browser.click", {"selector": "#delete"}, lease, verify_signature=verifier)
        self.assertEqual(tampered.exception.code, MCP_ARG_DIGEST_MISMATCH)
        # Missing verifier, bool budget, bool expiry, or expired lease fail closed
        with self.assertRaises(LeaseVerificationError):
            verify_mcp_call_against_lease("browser.click", {"selector": "#submit", "x": 10}, lease, verify_signature=None)
        with self.assertRaises(LeaseVerificationError):
            verify_mcp_call_against_lease(
                "browser.click", {"selector": "#submit", "x": 10}, {**lease, "max_approval_budget": True}, verify_signature=verifier
            )
        with self.assertRaises(LeaseVerificationError):
            verify_mcp_call_against_lease(
                "browser.click", {"selector": "#submit", "x": 10}, {**lease, "expires_at_ms": 1}, verify_signature=verifier, now_ms=100
            )

    def test_scripted_shaft_batch_evaluates_each_call_individually(self) -> None:
        tool_index = {
            "ui_inspect": {"mutability": "READ_ONLY", "destructiveHint": False},
            "db_query": {"mutability": "READ_ONLY", "destructiveHint": False},
            "file_delete": {"mutability": "MUTATING", "destructiveHint": True},
        }
        ro = verify_scripted_shaft_batch(
            [
                {"tool": "ui_inspect", "args": {"depth": 2}},
                {"tool": "db_query", "args": {"sql": "SELECT count(*) FROM items"}},
            ],
            tool_index=tool_index,
        )
        self.assertTrue(ro["ok"])
        self.assertEqual(ro["count"], 2)

        # Mutating sub-call inside scripted batch fails closed without lease
        with self.assertRaises(LeaseVerificationError) as unleased:
            verify_scripted_shaft_batch(
                [
                    {"tool": "ui_inspect", "args": {}},
                    {"tool": "file_delete", "args": {"path": "/tmp/a"}},
                ],
                tool_index=tool_index,
                lease=None,
            )
        self.assertEqual(unleased.exception.code, UNLEASED_MUTATION_FORBIDDEN)
        self.assertEqual(unleased.exception.status_code, 403)

        # Mutating / unsafe SQL on db_query fails closed without lease (P0-3)
        for bad_sql_q in (
            "DROP TABLE users",
            "PRAGMA table_info(users)",
            "SELECT * INTO evil FROM users",
            "CALL pwn()",
            "EXECUTE stmt",
            "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN DELETE",
            "VACUUM",
            "SELECT load_extension('/tmp/x.so')",
            "EXPLAIN ANALYZE SELECT 1",
            "SELECT /*!50000 1 */",
            "SELECT /*M!100001 1 */",
            "SELECT /*m!100001 1 */",
            "SELECT 1; SELECT 2",
        ):
            with self.assertRaises(LeaseVerificationError, msg=bad_sql_q) as bad_sql:
                verify_scripted_shaft_batch(
                    [{"tool": "db_query", "arguments": {"sql": bad_sql_q}}],
                    tool_index=tool_index,
                    lease=None,
                )
            self.assertEqual(bad_sql.exception.code, UNLEASED_MUTATION_FORBIDDEN)

        # Non-mapping args & dual-key args+arguments (even when one is None) rejected fail closed (P1-3)
        with self.assertRaises(LeaseVerificationError):
            verify_scripted_shaft_batch([{"tool": "ui_inspect", "args": ["not-a-dict"]}], tool_index=tool_index)
        with self.assertRaises(LeaseVerificationError):
            verify_scripted_shaft_batch(
                [{"tool": "ui_inspect", "arguments": None, "args": {"depth": 1}}],
                tool_index=tool_index,
            )

        # Leased exact digest succeeds with live verifier and supports "arguments"
        digest = compute_mcp_args_digest("file_delete", {"path": "/tmp/a"})
        leased_ok = verify_scripted_shaft_batch(
            [{"tool": "file_delete", "arguments": {"path": "/tmp/a"}}],
            tool_index=tool_index,
            lease={
                "max_approval_budget": 1,
                "expires_at_ms": 9_999_999_999_999,
                "signature_b64": "sig_ok",
                "mcp_arg_digests": [digest],
            },
            verify_signature=lambda l: l.get("signature_b64") == "sig_ok",
        )
        self.assertTrue(leased_ok["ok"])

    def test_ephemeral_dast_loopback_profile_bans_sudo_root_and_non_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sock = Path(td) / "egress.sock"
            prof = ksr.build_ephemeral_dast_profile(
                [td],
                leased_loopback_port=18080,
                proxy_socket=sock,
                cmd=["python3", "-m", "dast_probe"],
                platform="linux",
                which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0",
                home=td,
            )
            self.assertTrue(prof["ok"])
            self.assertTrue(prof["unshare_net"])
            self.assertEqual(prof["leased_target"], "127.0.0.1:18080")

            with self.assertRaises(SandboxError) as non_lb:
                ksr.build_ephemeral_dast_profile(
                    [td],
                    leased_loopback_port=18080,
                    proxy_socket=sock,
                    cmd=["python3", "probe.py"],
                    target_host="10.0.0.5",
                )
            self.assertEqual(non_lb.exception.code, ksr.DAST_NON_LOOPBACK_FORBIDDEN)

            for bad_cmd in (["sudo", "nmap"], ["docker", "run", "--privileged", "kali"], ["probe", "--user=0"]):
                with self.assertRaises(SandboxError) as priv:
                    ksr.build_ephemeral_dast_profile(
                        [td],
                        leased_loopback_port=18080,
                        proxy_socket=sock,
                        cmd=bad_cmd,
                    )
                self.assertEqual(priv.exception.code, ksr.DAST_PRIVILEGE_ESCALATION_FORBIDDEN)

    def test_p1_1_and_p2_4_git_overrides_extra_env_dotenv_egress_port_and_dangling_symlink(self) -> None:
        import sandbox_egress_proxy as sep

        # Extra hazardous env vars scrubbed
        cleaned = ksr.sanitize_sandbox_env({
            "PATH": "/usr/bin",
            "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=evil'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_GLOBAL": "/tmp/evil",
            "LD_AUDIT": "/tmp/evil.so",
            "LD_LIBRARY_PATH": "/tmp/evil",
            "NODE_OPTIONS": "--require /tmp/evil.js",
            "PYTHONSTARTUP": "/tmp/evil.py",
        })
        for k in ("GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "LD_AUDIT", "LD_LIBRARY_PATH", "NODE_OPTIONS", "PYTHONSTARTUP"):
            self.assertNotIn(k, cleaned)

        # Git config override bypasses rejected (P1-1 + CC-205-R2 P1-2)
        for bad_git in (
            ["git", "-c", "core.fsmonitor=true", "status"],
            ["git", "-ccore.sshcommand=evil", "fetch"],
            ["git", "--config", "core.fsmonitor=true", "status"],
            ["git", "--config=core.sshcommand=evil", "fetch"],
            ["git", "--config-env=core.hookspath=EVIL", "commit"],
            ["git", "-c", "core.fsmonitor=false", "-c", "core.fsmonitor=true", "status"],
            ["git", "-c", "credential.helper=!evil", "push"],
            ["git", "-c", "credential.https://github.com.helper=!evil", "push"],
            ["node", "--env-file-if-exists=.env.local", "app.js"],
            ["node", "--env-file", "/tmp/.env.production", "app.js"],
        ):
            with self.assertRaises(SandboxError, msg=str(bad_git)):
                ksr.harden_sandbox_argv(bad_git)

        # EgressPolicy aligns exact host:port allowlist with DAST profile & rejects bool port (P2-2)
        pol = sep.EgressPolicy(["127.0.0.1:18080"])
        self.assertTrue(pol.check("127.0.0.1", 18080)["ok"])
        self.assertFalse(pol.check("127.0.0.1", 9999)["ok"])
        self.assertFalse(pol.check("127.0.0.1", True)["ok"])  # type: ignore[arg-type]

        # Dangling mandatory sensitive symlink inside writable mount fails closed (P2-4)
        with tempfile.TemporaryDirectory() as ws:
            (Path(ws) / ".config").mkdir()
            (Path(ws) / ".config" / "gh").symlink_to(Path(ws) / "nonexistent_target")
            r = ksr.KernelSandboxRunner(
                [ws],
                platform="linux",
                which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0",
                home=ws,
            )
            r._seccomp_fd = 9
            with self.assertRaises(SandboxError):
                r.bwrap_argv(["true"])


if __name__ == "__main__":
    unittest.main()
