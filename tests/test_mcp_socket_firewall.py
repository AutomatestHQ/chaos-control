#!/usr/bin/env python3
"""Unit tests for CVE-2026-10688 MCP socket firewall (#179) & daemon Proactor/loopback hardening (#181)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import chaos_desktop_daemon as daemon_mod  # noqa: E402
from core.mcp_exec_guard import DENY_MCP_RAW_EXEC_SOCKET, McpSocketExecPolicyGuard  # noqa: E402
from core.mcp_socket_firewall import (  # noqa: E402
    MCP_CAPABILITY_TOKEN_INVALID,
    MCP_MOUNTINFO_MASK_VIOLATION,
    MCP_PEERCRED_MISMATCH,
    MCP_RAW_EVAL_TOOL_FORBIDDEN,
    MCP_STDIO_BINARY_UNPINNED,
    McpSocketFirewallError,
    validate_mcp_tool_name,
    validate_stdio_binary_sha256,
    verify_session_capability_token,
    verify_tmpfs_mask_mountinfo,
    verify_unix_socket_peer_uid,
)
from core.tool_registry import validate_mcp_tool_schema_name  # noqa: E402


class _FakeSock:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def getsockopt(self, level: int, optname: int, buflen: int = 0) -> bytes:
        return self._payload


class McpSocketFirewallTests(unittest.TestCase):
    def test_so_peercred_and_local_peercred_uid_equality(self) -> None:
        linux_ok = _FakeSock(struct.pack("iII", 1234, 1000, 1000))
        res = verify_unix_socket_peer_uid(linux_ok, expected_uid=1000, platform_name="linux")
        self.assertTrue(res["ok"])
        self.assertEqual(res["peer_uid"], 1000)

        # Unsigned UID > 2^31 - 1 unpacked cleanly via iII (P2-3)
        high_uid = 3_000_000_000
        linux_hi = _FakeSock(struct.pack("iII", 1234, high_uid, high_uid))
        self.assertEqual(verify_unix_socket_peer_uid(linux_hi, expected_uid=high_uid, platform_name="linux")["peer_uid"], high_uid)

        linux_bad = _FakeSock(struct.pack("iII", 1234, 2000, 2000))
        with self.assertRaises(McpSocketFirewallError) as err:
            verify_unix_socket_peer_uid(linux_bad, expected_uid=1000, platform_name="linux")
        self.assertEqual(err.exception.code, MCP_PEERCRED_MISMATCH)

        mac_ok = _FakeSock(struct.pack("II", 0, 501) + b"\x00" * 68)
        res_mac = verify_unix_socket_peer_uid(mac_ok, expected_uid=501, platform_name="darwin")
        self.assertTrue(res_mac["ok"])
        self.assertEqual(res_mac["peer_uid"], 501)

    def test_0600_session_capability_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_file = Path(td) / "mcp.token"
            tok = "cap_session_token_0123456789abcdef"
            tok_file.write_text(tok + "\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)
            self.assertTrue(verify_session_capability_token(tok, tok_file)["ok"])

            with self.assertRaises(McpSocketFirewallError) as bad_tok:
                verify_session_capability_token("wrong_token_0123456789abcdef", tok_file)
            self.assertEqual(bad_tok.exception.code, MCP_CAPABILITY_TOKEN_INVALID)

            if os.name == "posix":
                os.chmod(tok_file, 0o644)
                with self.assertRaises(McpSocketFirewallError) as bad_mode:
                    verify_session_capability_token(tok, tok_file)
                self.assertEqual(bad_mode.exception.code, MCP_CAPABILITY_TOKEN_INVALID)

    def test_stdio_binary_sha256_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "mcp-helper"
            data = b"#!/bin/sh\necho safe\n"
            bin_path.write_bytes(data)
            sha = hashlib.sha256(data).hexdigest()

            res = validate_stdio_binary_sha256(bin_path, {str(bin_path): sha})
            self.assertTrue(res["ok"])
            self.assertEqual(res["sha256"], sha)

            with self.assertRaises(McpSocketFirewallError) as bad:
                validate_stdio_binary_sha256(bin_path, {str(bin_path): "0" * 64})
            self.assertEqual(bad.exception.code, MCP_STDIO_BINARY_UNPINNED)

            sym = Path(td) / "mcp-link"
            sym.symlink_to(bin_path)
            with self.assertRaises(McpSocketFirewallError) as bad_sym:
                validate_stdio_binary_sha256(sym, {str(sym): sha})
            self.assertEqual(bad_sym.exception.code, MCP_STDIO_BINARY_UNPINNED)

    def test_raw_eval_mcp_tool_names_denied(self) -> None:
        guard = McpSocketExecPolicyGuard()
        for name in (
            "execute_blender_code",
            "execute_code",
            "eval_script",
            "run_python_code",
            "eval",
            "blender:execute_code",
            "mcp__dcc__run_python_code",
            "pkg.eval_script",
            "ns/eval",
        ):
            with self.assertRaises(McpSocketFirewallError, msg=name) as err:
                validate_mcp_tool_name(name)
            self.assertEqual(err.exception.code, MCP_RAW_EVAL_TOOL_FORBIDDEN)
            with self.assertRaises(McpSocketFirewallError, msg=name):
                validate_mcp_tool_schema_name(name)
            verdict = guard.validate({"tool": name})
            self.assertFalse(verdict["ok"], msg=name)
            self.assertEqual(verdict["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        self.assertTrue(validate_mcp_tool_name("execute_code", leased_broker_action=True)["ok"])

    def test_mountinfo_tmpfs_mask_invariant_pre_and_post_exec(self) -> None:
        mountinfo = "\n".join([
            "101 22 0:45 / /home/user/.config/gh ro,nosuid,nodev - tmpfs tmpfs rw",
            "102 22 0:46 / /home/user/.ssh ro,nosuid,nodev - tmpfs tmpfs rw",
            "103 22 0:47 / /home/user/.aws ro,nosuid,nodev - tmpfs tmpfs rw",
        ])
        required = ("/home/user/.config/gh", "/home/user/.ssh", "/home/user/.aws")
        pre = verify_tmpfs_mask_mountinfo(mountinfo, required)
        self.assertTrue(pre["ok"])
        post = verify_tmpfs_mask_mountinfo(mountinfo, required, baseline_mount_ids=pre["mount_ids"])
        self.assertTrue(post["ok"])

        drifted = mountinfo.replace("101 22", "199 22")
        with self.assertRaises(McpSocketFirewallError) as err_drift:
            verify_tmpfs_mask_mountinfo(drifted, required, baseline_mount_ids=pre["mount_ids"])
        self.assertEqual(err_drift.exception.code, MCP_MOUNTINFO_MASK_VIOLATION)

        writable = mountinfo.replace("/home/user/.ssh ro,", "/home/user/.ssh rw,")
        with self.assertRaises(McpSocketFirewallError) as err_rw:
            verify_tmpfs_mask_mountinfo(writable, required)
        self.assertEqual(err_rw.exception.code, MCP_MOUNTINFO_MASK_VIOLATION)

        # Empty required_masked_paths fails closed (P2-3)
        with self.assertRaises(McpSocketFirewallError) as err_empty:
            verify_tmpfs_mask_mountinfo(mountinfo, ())
        self.assertEqual(err_empty.exception.code, MCP_MOUNTINFO_MASK_VIOLATION)

    def test_proactor_reset_shield_epipe_and_loopback_capability_split(self) -> None:
        loop = asyncio.new_event_loop()
        try:
            stats = daemon_mod.install_proactor_accept_reset_shield(loop)
            err = ConnectionResetError("forcibly closed")
            err.winerror = 10054  # type: ignore[attr-defined]
            loop.call_exception_handler({"message": "accept", "exception": err})
            self.assertEqual(stats["suppressed_resets"], 1)
        finally:
            loop.close()

        class _BrokenPipeStream(io.StringIO):
            def write(self, s: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        self.assertFalse(daemon_mod.safe_stdio_write(_BrokenPipeStream(), "hello\n"))

        with self.assertRaises(ValueError):
            daemon_mod.LoopbackCapabilityGate(consume_token="same_token_0123456789", admin_token="same_token_0123456789")

        gate = daemon_mod.LoopbackCapabilityGate(
            consume_token="consume_tok_0123456789ab",
            admin_token="admin_tok_fedcba9876543210",
        )
        hdrs = {"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:8765", "x-chaos-csrf": "1"}
        self.assertTrue(
            gate.authorize(capability="consume", bearer_token="consume_tok_0123456789ab", headers=hdrs, expected_port=8765)["ok"]
        )
        # Consume token cannot elevate to admin
        elev = gate.authorize(capability="admin", bearer_token="consume_tok_0123456789ab", headers=hdrs, expected_port=8765)
        self.assertFalse(elev["ok"])
        self.assertEqual(elev["error_code"], "LOOPBACK_CAPABILITY_FORBIDDEN")
        # Missing x-chaos-csrf rejected
        no_csrf = gate.authorize(
            capability="admin",
            bearer_token="admin_tok_fedcba9876543210",
            headers={"Host": "127.0.0.1:8765"},
            expected_port=8765,
        )
        self.assertFalse(no_csrf["ok"])
        self.assertEqual(no_csrf["error_code"], "LOOPBACK_CSRF_HEADER_REQUIRED")
        # Cross-origin drive-by rejected
        bad_orig = gate.authorize(
            capability="admin",
            bearer_token="admin_tok_fedcba9876543210",
            headers={"Host": "127.0.0.1:8765", "Origin": "https://evil.example.com", "x-chaos-csrf": "1"},
            expected_port=8765,
        )
        self.assertFalse(bad_orig["ok"])
        self.assertEqual(bad_orig["error_code"], "LOOPBACK_ORIGIN_DENIED")

        # P1-3: Host enforced even when expected_port is None; bool port & Origin smuggling rejected
        no_port_bad_host = gate.authorize(
            capability="consume",
            bearer_token="consume_tok_0123456789ab",
            headers={"Host": "evil.example.com", "x-chaos-csrf": "1"},
            expected_port=None,
        )
        self.assertFalse(no_port_bad_host["ok"])
        self.assertEqual(no_port_bad_host["error_code"], "LOOPBACK_HOST_DENIED")

        bool_port = gate.authorize(
            capability="consume",
            bearer_token="consume_tok_0123456789ab",
            headers=hdrs,
            expected_port=True,  # type: ignore[arg-type]
        )
        self.assertFalse(bool_port["ok"])
        self.assertEqual(bool_port["error_code"], "LOOPBACK_INVALID_PORT")

        smuggled_orig = gate.authorize(
            capability="consume",
            bearer_token="consume_tok_0123456789ab",
            headers={"Host": "127.0.0.1:8765", "Origin": "http://user@127.0.0.1:8765/path", "x-chaos-csrf": "1"},
            expected_port=8765,
        )
        self.assertFalse(smuggled_orig["ok"])
        self.assertEqual(smuggled_orig["error_code"], "LOOPBACK_ORIGIN_DENIED")


if __name__ == "__main__":
    unittest.main()
