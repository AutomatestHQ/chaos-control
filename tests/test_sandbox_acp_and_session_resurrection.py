#!/usr/bin/env python3
"""CC-W2 sandbox carveouts, ACP mux, resurrection, PTY, watchers, ConPTY, snapshots."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENT = REPO_ROOT / "desktop-agent"
for p in (str(REPO_ROOT), str(AGENT)):
    if p not in sys.path:
        sys.path.insert(0, p)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


sandbox_runner = _load("sandbox_runner", "desktop-agent/sandbox_runner.py")
desktop_daemon = _load("chaos_desktop_daemon_mux", "desktop-agent/chaos_desktop_daemon.py")
acp_worker_mux = _load("acp_worker_mux", "desktop-agent/acp_worker_mux.py")
session_resurrection = _load("session_resurrection", "desktop-agent/session_resurrection.py")
ipc_socket = _load("ipc_socket", "desktop-agent/ipc_socket.py")
pty_backpressure = _load("pty_backpressure", "desktop-agent/pty_backpressure.py")
watcher_tokens = _load("watcher_tokens", "desktop-agent/watcher_tokens.py")
wave_snapshot = _load("wave_snapshot", "desktop-agent/wave_snapshot.py")
pty_win32 = _load("pty_win32", "desktop-agent/pty_win32.py")
permission_subset = __import__("core.permission_subset", fromlist=["*"])


class FakeTransport:
    def __init__(self) -> None:
        self.sent: list[dict] = []
        self.inbox: list[bytes] = []
        self.closed = False
        self._cv = threading.Condition()

    def send(self, line: bytes) -> None:
        msg = json.loads(line.decode("utf-8"))
        self.sent.append(msg)
        method = msg.get("method")
        rid = msg.get("id")
        if method == "initialize":
            self._push({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1}})
        elif method == "session/new":
            self._push({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "sess-1"}})
        elif method == "session/prompt":
            self._push({"jsonrpc": "2.0", "id": rid, "result": {"ok": True}})
        elif method == "thread/start":
            self._push({"jsonrpc": "2.0", "id": rid, "result": {"thread": {"id": "th-1"}}})
        elif method == "thread/unsubscribe":
            self._push({"jsonrpc": "2.0", "id": rid, "result": {}})

    def _push(self, msg: dict) -> None:
        with self._cv:
            self.inbox.append((json.dumps(msg) + "\n").encode("utf-8"))
            self._cv.notify_all()

    def read_line(self, timeout: float) -> bytes | None:
        deadline = time.time() + timeout
        with self._cv:
            while not self.inbox:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                self._cv.wait(remaining)
            return self.inbox.pop(0)

    def close_stdin(self) -> None:
        self.closed = True

    def wait(self, timeout: float) -> int | None:
        return 0

    def kill(self) -> None:
        self.closed = True


class Wave2Tests(unittest.TestCase):
    def test_sandbox_carveouts_symlink_and_userns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            (root / ".agents").mkdir()
            runner = sandbox_runner.SandboxProfileRunner(
                [root],
                platform="linux",
                which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
                read_text=lambda path: "0\n",
            )
            argv = runner.bwrap_argv(["true"], bwrap="/usr/bin/bwrap")
            joined = " ".join(argv)
            self.assertIn("--ro-bind", joined)
            self.assertIn(str((root / ".git").resolve()), argv)
            profile = runner.seatbelt_profile()
            self.assertIn(".git", profile)
            restricted = sandbox_runner.SandboxProfileRunner(
                [root],
                platform="linux",
                which=lambda name: "/usr/bin/bwrap",
                read_text=lambda path: "1\n",
                userns_probe=lambda _bwrap: False,
            )
            diag = restricted.doctor()
            self.assertFalse(diag["ok"])
            self.assertEqual(diag["code"], sandbox_runner.SANDBOX_USERNS_RESTRICTED)
            allowed = sandbox_runner.SandboxProfileRunner(
                [root],
                platform="linux",
                which=lambda name: "/usr/bin/bwrap",
                read_text=lambda path: "1\n",
                userns_probe=lambda _bwrap: True,
            )
            allowed_diag = allowed.doctor()
            self.assertTrue(allowed_diag["ok"])
            outside = Path(td).parent / "escape-target"
            link = root / ".codex"
            try:
                outside.mkdir(exist_ok=True)
                link.symlink_to(outside)
                with self.assertRaises(sandbox_runner.SandboxError) as ctx:
                    runner.carveouts()
                self.assertEqual(ctx.exception.code, sandbox_runner.SANDBOX_CARVEOUT_ESCAPE)
            finally:
                if link.is_symlink() or link.exists():
                    link.unlink()
                if outside.exists():
                    outside.rmdir()

    def test_acp_session_lease_digest_and_unsandboxed_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lease = acp_worker_mux.BatchLease("L1", frozenset({"read", "edit"}), (td,))
            transport = FakeTransport()
            mux = acp_worker_mux.AcpWorkerMux(
                "opencode",
                transport,
                lease,
                log_path=Path(td) / "mux.jsonl",
                blob_dir=Path(td) / "blobs",
            )
            sid = mux.start(td)
            self.assertEqual(sid, "sess-1")
            with self.assertRaises(acp_worker_mux.WorkerError) as stale:
                mux.prompt("hi", lease_digest="deadbeef")
            self.assertEqual(stale.exception.code, acp_worker_mux.LEASE_DIGEST_STALE)
            mux.prompt("hi", lease_digest=lease.digest())
            with self.assertRaises(acp_worker_mux.WorkerError) as retry:
                mux.retry_unsandboxed()
            self.assertEqual(retry.exception.code, acp_worker_mux.UNSANDBOXED_RETRY_FORBIDDEN)
            mux.teardown()
            self.assertTrue(transport.closed)

    def test_child_permission_subset_and_external_directory(self) -> None:
        perms = permission_subset.effective_child_perms(
            ["read", "edit", "external_directory"],
            ["read", "external_directory"],
            ["edit"],
            allowed_roots=["/tmp"],
        )
        permission_subset.assert_child_subset({"toolCallId": "c1:1", "tool": "read"}, perms)
        with self.assertRaises(permission_subset.PermissionEscalation):
            permission_subset.assert_child_subset({"toolCallId": "c1:2", "tool": "edit"}, perms)
        with self.assertRaises(permission_subset.PermissionEscalation):
            permission_subset.assert_child_subset(
                {"toolCallId": "c1:3", "tool": "external_directory", "path": "/etc"},
                perms,
            )

    def test_resurrection_pty_watcher_conpty_snapshot_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            idx = session_resurrection.SessionIndex(Path(td) / "session_index.sqlite3")
            spawned = idx.record_spawn(
                "../etc/passwd",
                argv=["bash", "-lc", "echo hi"],
                cwd=td,
                env_profile_id="default",
                runtime_dir=td,
            )
            self.assertRegex(spawned["session_id"], r"^[0-9a-f]{12}$")
            self.assertNotIn("passwd", spawned["socket_path"])
            sock = ipc_socket.session_socket_path(td, spawned["session_id"])
            self.assertLessEqual(len(str(sock).encode("utf-8")), 96)
            revived = idx.resurrect("../etc/passwd")
            self.assertEqual(revived["state"], "SUSPENDED_AWAITING_SEAL")
            self.assertFalse(revived["inherited_by_new_tabs"])
            idx.close()

            lane = pty_backpressure.PtyLane(max_bytes=4096)
            started = time.perf_counter()
            lane.push_pty(b"x" * 200_000)
            lane.push_control("STOP")
            msg = lane.pop_control(0.012)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.assertIsNotNone(msg)
            self.assertEqual(msg["kind"], "STOP")
            self.assertLess(elapsed_ms, 12.0)
            lane.push_pty(b"\x1b]133;C\x07out\x1b]133;D;0\x07")
            self.assertEqual(lane.command_receipts[-1]["exit_code"], 0)

            raw, digest = watcher_tokens.mint_watcher_token(spawned["session_id"])
            self.assertTrue(watcher_tokens.verify_watcher_token(spawned["session_id"], raw, digest))
            with self.assertRaises(watcher_tokens.WatcherTokenError):
                watcher_tokens.authorize_watcher_action("READ_ONLY_WATCHER", "WriteToStdin")

            applied: list[tuple[int, int]] = []
            pty = pty_win32.ConPtySession(resize_fn=lambda c, r: applied.append((c, r)), clock_ms=lambda: 1000.0)
            first = pty.resize(80, 24)
            second = pty.resize(100, 30)
            self.assertTrue(first["applied"])
            self.assertTrue(second["debounced"])
            pty.flush_resize()
            order = pty.shutdown(close_stdin=lambda: None, wait_child=lambda: None, drain=lambda: None)
            self.assertEqual(order["order"][-1], "ClosePseudoConsole")
            with self.assertRaises(pty_win32.ConPtyError):
                pty_win32.validate_browser_open_url("https://example.test/$(reboot)")
            self.assertTrue(pty_win32.validate_browser_open_url("https://example.test/ok"))

            def runner(argv, cwd=None, capture_output=True, text=True, check=False):
                class R:
                    returncode = 128 if argv[:2] == ["git", "add"] else 0
                    stdout = "abc123\n"

                return R()

            with self.assertRaises(wave_snapshot.WaveSnapshotError):
                wave_snapshot.snapshot_workspace(td, runner=runner)

    def test_daemon_starts_acp_worker_mux_runtime(self) -> None:
        from core.device_registry import DeviceRegistry
        from security import chaos_crypto as cc
        import base64

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            bus_root = td_p / "bus"
            ws_root = td_p / "ws"
            mux_dir = td_p / "acp-mux"
            ws_root.mkdir()
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            registry = DeviceRegistry(vault)
            _, desk_spki = cc.generate_p256_keypair()
            registry.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_spki).decode("ascii"),
            )
            previous = os.environ.get("CHAOS_ACP_MUX_DIR")
            os.environ["CHAOS_ACP_MUX_DIR"] = str(mux_dir)
            daemon = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
            )
            try:
                started = daemon.start_worker_mux()
                self.assertTrue(started["ok"], started)
                self.assertTrue(daemon.acp_mux_started)
                self.assertTrue((mux_dir / "blobs").is_dir())
                self.assertIn("opencode", started["profiles"])
                self.assertIs(daemon.executor.acp_runtime, daemon)
                self.assertEqual(daemon.executor._acp_profile_for_argv(["opencode", "acp"]), "opencode")

                class FakeTransport:
                    def send(self, line: bytes) -> None:
                        return None

                    def read_line(self, timeout: float) -> bytes | None:
                        return None

                    def close_stdin(self) -> None:
                        return None

                    def wait(self, timeout: float) -> int | None:
                        return 0

                    def kill(self) -> None:
                        return None

                mux = daemon.open_acp_worker("opencode", None, transport=FakeTransport())
                self.assertIs(daemon.acp_mux, mux)
            finally:
                daemon.close_clients()
                daemon._exec_pool.shutdown(wait=True)
                if previous is None:
                    os.environ.pop("CHAOS_ACP_MUX_DIR", None)
                else:
                    os.environ["CHAOS_ACP_MUX_DIR"] = previous

    def test_live_cli_exec_scoped_starts_acp_session(self) -> None:
        from core.device_registry import DeviceRegistry
        from security import chaos_crypto as cc
        import base64

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            bus_root = td_p / "bus"
            ws_root = td_p / "ws"
            mux_dir = td_p / "acp-mux"
            ws_root.mkdir()
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            registry = DeviceRegistry(vault)
            _, desk_spki = cc.generate_p256_keypair()
            registry.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_spki).decode("ascii"),
            )
            previous = os.environ.get("CHAOS_ACP_MUX_DIR")
            os.environ["CHAOS_ACP_MUX_DIR"] = str(mux_dir)
            daemon = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
            )
            fake = FakeTransport()
            orig = daemon.open_acp_worker

            def wrapped(profile, lease, *, transport=None):
                return orig(profile, lease, transport=fake)

            daemon.open_acp_worker = wrapped
            daemon.executor.acp_runtime = daemon
            try:
                daemon.start_worker_mux()
                result = daemon.executor.execute_step({"cmd": "cli.exec_scoped", "argv": ["opencode", "acp"]})
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["status"], "ACTIVE")
                self.assertEqual(result["session_id"], "sess-1")
                self.assertEqual(daemon.acp_mux.state.status, "ACTIVE")
                self.assertTrue(fake.sent)
                self.assertTrue((mux_dir / "mux.jsonl").is_file())
            finally:
                daemon.close_clients()
                daemon._exec_pool.shutdown(wait=True)
                if previous is None:
                    os.environ.pop("CHAOS_ACP_MUX_DIR", None)
                else:
                    os.environ["CHAOS_ACP_MUX_DIR"] = previous


if __name__ == "__main__":
    unittest.main()
