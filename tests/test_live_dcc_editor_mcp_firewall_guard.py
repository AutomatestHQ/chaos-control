# SPDX-License-Identifier: MIT
"""Unit tests for live_dcc_editor_mcp_firewall_guard."""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from core import live_dcc_editor_mcp_firewall_guard as guard


def _valid_session(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "package": "safe-dcc-bridge==1.0.0",
        "spdx": "MIT",
        "bind_host": "127.0.0.1",
        "bind_port": 18421,
        "authenticated": True,
        "enabled_tools": ["get_scene_info", "list_objects"],
    }
    base.update(overrides)
    return base


class TestLiveDccEditorMcpFirewallGuard(unittest.TestCase):
    def _write_checkpoint(self, path: str, data: bytes, mode: int = 0o600) -> str:
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        return hashlib.sha256(data).hexdigest()

    def test_scene_transaction_lease_0600_nofollow_and_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ckpt = os.path.join(td, "scene_undo.bin")
            data = b"scene-state-v1"
            sha = self._write_checkpoint(ckpt, data, 0o600)
            res = guard.DccSceneTransactionLease("lease-1", ckpt, sha).verify()
            self.assertTrue(res["ok"])
            st = os.stat(ckpt)
            self.assertEqual(res["pin"], (int(st.st_dev), int(st.st_ino), len(data)))

            bad_mode = os.path.join(td, "scene_open.bin")
            self._write_checkpoint(bad_mode, data, 0o644)
            bad = guard.DccSceneTransactionLease("lease-2", bad_mode, sha).verify()
            self.assertFalse(bad["ok"])
            self.assertIn("checkpoint_permissions_too_open", bad["errors"])
            self.assertIsNone(bad["pin"])

    def test_scene_transaction_lease_rejects_exact_mode_variants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = b"scene-state-v2"
            for mode in (0o4600, 0o2600, 0o1600, 0o700, 0o400, 0o640, 0o666):
                p = os.path.join(td, f"ckpt_{oct(mode)}.bin")
                sha = self._write_checkpoint(p, data, mode)
                res = guard.DccSceneTransactionLease("lease-m", p, sha).verify()
                self.assertFalse(res["ok"], f"mode {oct(mode)} must fail")
                self.assertIn("checkpoint_permissions_too_open", res["errors"])

    def test_scene_transaction_lease_rejects_leaf_and_parent_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = os.path.join(td, "real")
            os.mkdir(real_dir, 0o700)
            real_file = os.path.join(real_dir, "scene.bin")
            sha = self._write_checkpoint(real_file, b"payload", 0o600)

            leaf_link = os.path.join(real_dir, "leaf_link.bin")
            os.symlink(real_file, leaf_link)
            leaf_res = guard.DccSceneTransactionLease("lease-leaf", leaf_link, sha).verify()
            self.assertFalse(leaf_res["ok"])
            self.assertTrue(any(e.startswith("checkpoint_open_failed:") for e in leaf_res["errors"]))

            parent_link = os.path.join(td, "parent_link")
            os.symlink(real_dir, parent_link)
            parent_target = os.path.join(parent_link, "scene.bin")
            parent_res = guard.DccSceneTransactionLease("lease-parent", parent_target, sha).verify()
            self.assertFalse(parent_res["ok"])
            self.assertTrue(any(e.startswith("checkpoint_open_failed:") for e in parent_res["errors"]))

    def test_scene_transaction_lease_rejects_uid_fifo_dir_sha_size_and_posix_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ckpt = os.path.join(td, "scene.bin")
            data = b"scene-data"
            sha = self._write_checkpoint(ckpt, data, 0o600)

            # SHA mismatch and malformed SHA
            bad_sha = hashlib.sha256(b"other").hexdigest()
            res_mismatch = guard.DccSceneTransactionLease("lease-sha", ckpt, bad_sha).verify()
            self.assertFalse(res_mismatch["ok"])
            self.assertIn("checkpoint_sha256_mismatch", res_mismatch["errors"])

            res_bad_hex = guard.DccSceneTransactionLease("lease-hex", ckpt, "not-hex").verify()
            self.assertFalse(res_bad_hex["ok"])
            self.assertIn("invalid_checkpoint_sha256", res_bad_hex["errors"])

            # Null byte, non-str path, empty lease_id, traversal
            for bad_path in ("", "/tmp/a\x00b", "../scene.bin", None, 123):
                res_p = guard.DccSceneTransactionLease("lease-p", bad_path, sha).verify()  # type: ignore[arg-type]
                self.assertFalse(res_p["ok"])
                self.assertIn("invalid_checkpoint_path", res_p["errors"])
            for bad_id in ("", "   ", "a\x00b", None):
                res_id = guard.DccSceneTransactionLease(bad_id, ckpt, sha).verify()  # type: ignore[arg-type]
                self.assertFalse(res_id["ok"])
                self.assertIn("invalid_lease_id", res_id["errors"])

            # FIFO and directory rejected
            fifo = os.path.join(td, "pipe.bin")
            os.mkfifo(fifo, 0o600)
            res_fifo = guard.DccSceneTransactionLease("lease-fifo", fifo, sha).verify()
            self.assertFalse(res_fifo["ok"])
            self.assertIn("checkpoint_not_regular_file", res_fifo["errors"])

            subdir = os.path.join(td, "subdir")
            os.mkdir(subdir, 0o600)
            res_dir = guard.DccSceneTransactionLease("lease-dir", subdir, sha).verify()
            self.assertFalse(res_dir["ok"])
            self.assertIn("checkpoint_not_regular_file", res_dir["errors"])

            # UID mismatch
            with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
                res_uid = guard.DccSceneTransactionLease("lease-uid", ckpt, sha).verify()
            self.assertFalse(res_uid["ok"])
            self.assertIn("checkpoint_uid_mismatch", res_uid["errors"])

            # Bounded max read size
            with mock.patch.object(guard, "MAX_CHECKPOINT_BYTES", 4):
                res_big = guard.DccSceneTransactionLease("lease-big", ckpt, sha).verify()
            self.assertFalse(res_big["ok"])
            self.assertIn("checkpoint_too_large", res_big["errors"])

            # Fail closed when O_NOFOLLOW is missing (no 0 fallback)
            with mock.patch.object(os, "O_NOFOLLOW", 0):
                res_nf = guard.DccSceneTransactionLease("lease-nf", ckpt, sha).verify()
            self.assertFalse(res_nf["ok"])
            self.assertIn("posix_o_nofollow_required", res_nf["errors"])

    def test_scene_transaction_lease_strict_int_counters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ckpt = os.path.join(td, "scene.bin")
            sha = self._write_checkpoint(ckpt, b"ok", 0o600)
            for bad_val in (True, 1.0, "1", 0, 2, None):
                res = guard.DccSceneTransactionLease(
                    "lease-c1", ckpt, sha, approvals_used=bad_val  # type: ignore[arg-type]
                ).verify()
                self.assertFalse(res["ok"])
                self.assertIn("single_approval_law_violated", res["errors"])
            for bad_zero in (False, 0.0, "0", 1, -1, None):
                res_mid = guard.DccSceneTransactionLease(
                    "lease-c2", ckpt, sha, mid_run_approvals=bad_zero  # type: ignore[arg-type]
                ).verify()
                self.assertFalse(res_mid["ok"])
                self.assertIn("mid_run_approval_forbidden", res_mid["errors"])
                res_post = guard.DccSceneTransactionLease(
                    "lease-c3", ckpt, sha, post_run_approvals=bad_zero  # type: ignore[arg-type]
                ).verify()
                self.assertFalse(res_post["ok"])
                self.assertIn("post_run_approval_forbidden", res_post["errors"])

    def test_valid_session_passes_ipv4_and_ipv6_loopback(self) -> None:
        self.assertTrue(guard.audit_dcc_editor_mcp_session(_valid_session(bind_host="127.0.0.1"))["ok"])
        self.assertTrue(guard.audit_dcc_editor_mcp_session(_valid_session(bind_host="::1"))["ok"])
        self.assertTrue(guard.audit_dcc_editor_mcp_session(_valid_session(bind_host="[::1]"))["ok"])
        self.assertTrue(
            guard.audit_dcc_editor_mcp_session(_valid_session(spdx="(MIT OR Apache-2.0)"))["ok"]
        )

    def test_firewall_blocks_blender_rce_and_alltoolsets(self) -> None:
        res = guard.audit_dcc_editor_mcp_session({
            "package": "ahujasid/mcp-for-blender",
            "spdx": "GPL-3.0",
            "bind_host": "0.0.0.0",
            "bind_port": 9876,
            "authenticated": False,
            "enabled_tools": ["exec", "AllToolsets"],
        })
        self.assertFalse(res["ok"])
        self.assertIn("unauthenticated_blender_socket_9876", res["violations"])
        self.assertIn("blocked_raw_exec_port:9876", res["violations"])
        self.assertIn("blocked_rce_tool:exec", res["violations"])
        self.assertIn("blocked_rce_tool:AllToolsets", res["violations"])

    def test_firewall_rejects_non_loopback_ipv6_lan_hostname_and_zone_ids(self) -> None:
        for bad_host in (
            "0.0.0.0",
            "::",
            "[::]",
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
            "192.168.1.50",
            "10.0.0.1",
            "127.0.0.2",
            "8.8.8.8",
            "localhost",
            "example.com",
            "::1%eth0",
            "[::1%eth0]",
            "",
            "   ",
            " 127.0.0.1",
            None,
            127001,
        ):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(bind_host=bad_host))
            self.assertFalse(res["ok"], f"host {bad_host!r} must be rejected")
            self.assertTrue(
                any(v.startswith("non_loopback_bind:") for v in res["violations"]),
                f"unexpected violations for {bad_host!r}: {res['violations']}",
            )

    def test_firewall_auth_strict_bool_and_unconditional_port_9876(self) -> None:
        for bad_auth in (False, "false", "true", 1, 0, None, []):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(authenticated=bad_auth))
            self.assertFalse(res["ok"], f"authenticated={bad_auth!r} must fail")
            self.assertIn("unauthenticated_dcc_socket", res["violations"])

        res_9876 = guard.audit_dcc_editor_mcp_session(_valid_session(bind_port=9876, authenticated=True))
        self.assertFalse(res_9876["ok"])
        self.assertIn("blocked_raw_exec_port:9876", res_9876["violations"])

        for bad_port in (True, False, 8080.0, "8080", "9876", 0, -1, 65536, None):
            res_p = guard.audit_dcc_editor_mcp_session(_valid_session(bind_port=bad_port))
            self.assertFalse(res_p["ok"], f"port={bad_port!r} must fail")
            self.assertIn("invalid_bind_port", res_p["violations"])

    def test_firewall_enabled_tools_container_and_namespace_evasions(self) -> None:
        for bad_tools in ("AllToolsets", b"exec", {"exec": True}, None, 123):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(enabled_tools=bad_tools))
            self.assertFalse(res["ok"], f"enabled_tools={bad_tools!r} must fail")
            self.assertIn("invalid_enabled_tools", res["violations"])

        for bad_tool in (
            "execute_code",
            "eval_script",
            "run_python_code",
            "execute_blender_code",
            "alltoolsets",
            "all_toolsets",
            "all-toolsets",
            "mcp__blender__execute_code",
            "blender::AllToolsets",
            "server.all_toolsets",
            "dcc/all-toolsets",
            "AllToolsets::list",
            "exec\u200b",
        ):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(enabled_tools=[bad_tool]))
            self.assertFalse(res["ok"], f"tool={bad_tool!r} must fail")
            self.assertIn(f"blocked_rce_tool:{bad_tool}", res["violations"])

    def test_firewall_spdx_copyleft_and_compound_expressions(self) -> None:
        for bad_spdx in (
            None,
            "",
            "   ",
            123,
            "AND",
            "MIT AND GPL-3.0-only",
            "(Apache-2.0 OR BSD-3-Clause) AND LGPL-2.1-only",
            "AGPL-3.0-or-later",
            "SSPL-1.0",
            "CC-BY-SA-4.0",
            "CC-BY-NC-4.0",
            "CC-BY-NC-SA-4.0",
            "GPL\u200b-3.0",
            "GPL\u180e-3.0",
            "\uff27\uff30\uff2c-3.0",
            "LicenseRef-GPL-3.0",
            "MIT/GPL-2.0",
        ):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(spdx=bad_spdx))
            self.assertFalse(res["ok"], f"spdx={bad_spdx!r} must fail")
            self.assertTrue(
                any(
                    v.startswith("blocked_copyleft_license:") or v == "missing_or_invalid_spdx"
                    for v in res["violations"]
                ),
                f"unexpected violations for {bad_spdx!r}: {res['violations']}",
            )

    def test_firewall_blocked_mcp_package_variants_and_bad_session(self) -> None:
        for bad_pkg in (
            "mcp-for-blender==1.2.3",
            "git+https://github.com/ahujasid/mcp-for-blender.git",
            "git@example.com:ahujasid/mcp-for-blender.git",
            "https://github.com/example/fork.git#egg=mcp_for_blender",
            "mcp_for_blender",
            "blender_mcp",
            "blender-mcp",
            "blender-mcp[cli]>=0.5",
            "ahujasid/mcp-for-blender@main",
        ):
            res = guard.audit_dcc_editor_mcp_session(_valid_session(package=bad_pkg))
            self.assertFalse(res["ok"], f"package={bad_pkg!r} must fail")
            self.assertTrue(any(v.startswith("blocked_mcp_package:") for v in res["violations"]))

        for bad_session in (None, "session", ["a"], 42):
            res = guard.audit_dcc_editor_mcp_session(bad_session)  # type: ignore[arg-type]
            self.assertFalse(res["ok"])
            self.assertIn("invalid_session_container", res["violations"])

    def test_build_hook_audit_blocks_cleartext_extractors_and_reloadserver(self) -> None:
        bad = guard.audit_engine_build_hooks([
            {"name": "PRE_BUILD.bat", "command": "curl http://example.com/Art.zip && 7z x -y Art.zip"},
            {"name": "ReloadServer", "command": "./ReloadServer --listen"},
        ])
        self.assertFalse(bad["ok"])
        self.assertGreaterEqual(len(bad["violations"]), 3)
        self.assertTrue(
            guard.audit_engine_build_hooks([
                {"name": "build", "command": "cmake --build build"},
                {"name": "fetch", "command": "curl https://example.com/Art.zip", "args": ["-o", "Art.zip"]},
            ])["ok"]
        )

        # Container & entry validation
        for bad_hooks in (None, "echo hi", {"name": "a", "command": "b"}, 123):
            res = guard.audit_engine_build_hooks(bad_hooks)  # type: ignore[arg-type]
            self.assertFalse(res["ok"])
            self.assertIn("invalid_hooks_container", res["violations"])
        self.assertFalse(guard.audit_engine_build_hooks(["not-a-dict"])["ok"])  # type: ignore[list-item]
        self.assertFalse(guard.audit_engine_build_hooks([{"name": "x", "command": "y", "args": [1]}])["ok"])

        # Obfuscation, protocols, extractors, and ReloadServer variants
        cases = [
            ({"name": "dl", "command": "curl", "args": ["h^t^t^p://example.com/a.zip"]}, "cleartext_http_download:dl"),
            ({"name": "dl", "command": "curl \"//example.com/a.zip\""}, "cleartext_http_download:dl"),
            ({"name": "dl", "command": "wget ftp://example.com/a.zip"}, "cleartext_http_download:dl"),
            ({"name": "dl", "command": "wscat -c ws://example.com/sock"}, "cleartext_http_download:dl"),
            ({"name": "dl", "command": "tftp tftp://example.com/a.bin"}, "cleartext_http_download:dl"),
            ({"name": "x", "command": "7^z x -aoa art.zip"}, "unverified_prebuild_archive_overwrite:x"),
            ({"name": "x", "command": "7z x /y art.zip"}, "unverified_prebuild_archive_overwrite:x"),
            ({"name": "x", "command": "7z", "args": ["x", "-y", "art.zip"]}, "unverified_prebuild_archive_overwrite:x"),
            ({"name": "x", "command": "unzip -o art.zip"}, "unverified_prebuild_archive_overwrite:x"),
            ({"name": "x", "command": "powershell Expand-Archive -Path a.zip -Force"}, "unverified_prebuild_archive_overwrite:x"),
            ({"name": "prebuild.bat", "command": "echo ok"}, "unverified_prebuild_archive_overwrite:prebuild.bat"),
            ({"name": "pre_build.bat", "command": "echo ok"}, "unverified_prebuild_archive_overwrite:pre_build.bat"),
            ({"name": "reload_server", "command": "echo ok"}, "rogue_reloadserver_daemon:reload_server"),
            ({"name": "reload-server", "command": "echo ok"}, "rogue_reloadserver_daemon:reload-server"),
            ({"name": "svc", "command": "./R^e^l^o^a^d\u200bServer --listen"}, "rogue_reloadserver_daemon:svc"),
        ]
        for hook, expected in cases:
            res = guard.audit_engine_build_hooks([hook])
            self.assertFalse(res["ok"], f"hook={hook!r} must fail")
            self.assertIn(expected, res["violations"], f"hook={hook!r}: {res['violations']}")

    def test_r2_delimiters_url_encoding_7zz_and_bazel_false_positive_safety(self) -> None:
        # SPDX delimiter, Unicode hyphen, LicenseRef, and non-permissive variants
        for bad_spdx in (
            "MIT|GPL-3.0",
            "MIT&GPL-3.0",
            '"GPL-3.0"',
            "[GPL-3.0]",
            "SPDX:GPL-3.0",
            "LicenseRef-Vendor-GPL-3.0",
            "GNU-GPL-3.0",
            "CC\u2010BY\u2010SA-4.0",
            "NOASSERTION",
            "MPL-2.0",
        ):
            self.assertFalse(guard.audit_dcc_editor_mcp_session(_valid_session(spdx=bad_spdx))["ok"], bad_spdx)

        # URL-encoded, wheel, tarball, quoted egg, and query param MCP packages
        for bad_pkg in (
            "git+https://github.com/ahujasid/mcp%2dfor%2dblender.git",
            "https://files.pythonhosted.org/packages/xx/mcp_for_blender-1.2.3-py3-none-any.whl",
            "mcp-for-blender-1.2.3.tar.gz",
            "safe-alias @ https://example.com/blender-mcp.whl",
            'https://github.com/example/fork.git#egg="mcp-for-blender"',
            "https://example.com/pkg?package=mcp-for-blender",
        ):
            self.assertFalse(guard.audit_dcc_editor_mcp_session(_valid_session(package=bad_pkg))["ok"], bad_pkg)

        # Wide tool namespace delimiters
        for bad_tool in ("blender-exec", "blender exec", "blender|exec", "mcp-blender-execute_code", "mcp__server__all__toolsets"):
            self.assertFalse(guard.audit_dcc_editor_mcp_session(_valid_session(enabled_tools=[bad_tool]))["ok"], bad_tool)

        # Shell delimiter terminators and 7zz
        for bad_cmd in (
            'powershell -c "Expand-Archive -Path a.zip -Force;Write-Host ok"',
            'cmd /c "7z x -y&echo ok"',
            'cmd /c "7z x -aoa&&echo ok"',
            'sh -c "(7z x -aoa)"',
            'sh -c "(unzip -o)"',
            "7zz x -y art.zip",
            '7z x -y"art.zip"',
        ):
            self.assertFalse(guard.audit_engine_build_hooks([{"name": "h", "command": bad_cmd}])["ok"], bad_cmd)

        # Non-URL // tokens must NOT false-positive
        self.assertTrue(
            guard.audit_engine_build_hooks([
                {"name": "bazel", "command": "bazel build //src:app"},
                {"name": "cscript", "command": "cscript //nologo build.vbs"},
            ])["ok"]
        )

        # Trailing /. rejected on lease checkpoint path
        res_dot = guard.DccSceneTransactionLease("l1", "/tmp/ok.bin/.", "a" * 64).verify()
        self.assertFalse(res_dot["ok"])
        self.assertIn("invalid_checkpoint_path", res_dot["errors"])


if __name__ == "__main__":
    unittest.main()
