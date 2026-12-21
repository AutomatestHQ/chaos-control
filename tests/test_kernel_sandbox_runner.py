#!/usr/bin/env python3
"""#148 layered bwrap + always-on seccomp-bpf confinement for cli.exec_scoped."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import kernel_sandbox_runner as ksr  # noqa: E402
from sandbox_runner import SandboxError  # noqa: E402


def _bwrap_usable() -> bool:
    exe = shutil.which("bwrap")
    if not exe or not shutil.which("prlimit") or not sys.platform.startswith("linux"):
        return False
    try:
        return subprocess.run([exe, "--unshare-user", "--ro-bind", "/", "/", "--", "true"],
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


LIVE = _bwrap_usable()
PROBE = r"""
import ctypes, errno, os, socket, sys
out = {}
try:
    socket.socket(40, socket.SOCK_STREAM); out["vsock"] = "allowed"
except OSError as e:
    out["vsock"] = errno.errorcode.get(e.errno, str(e.errno))
libc = ctypes.CDLL(None, use_errno=True)
nr = {"x86_64": (425, 101, 317), "aarch64": (425, 117, 277)}[os.uname().machine]
for name, num in zip(("io_uring_setup", "ptrace", "seccomp"), nr):
    rc = libc.syscall(num, 0, 0, 0, 0)
    out[name] = errno.errorcode.get(ctypes.get_errno(), "ok") if rc == -1 else "ok"
import fcntl, termios
try:
    fcntl.ioctl(0, termios.TIOCSTI, b"x"); out["tiocsti"] = "ok"
except OSError as e:
    out["tiocsti"] = errno.errorcode.get(e.errno, str(e.errno))
try:
    socket.create_connection(("1.1.1.1", 53), timeout=2); out["net"] = "open"
except OSError:
    out["net"] = "blocked"
print(sorted(out.items()))
"""


class SeccompProgramTests(unittest.TestCase):
    def test_program_shape_and_arch(self) -> None:
        for arch in ("x86_64", "aarch64", "amd64", "arm64"):
            prog = ksr.seccomp_program(arch)
            self.assertEqual(len(prog) % 8, 0)
            self.assertLess(len(prog) // 8, 255)
        with self.assertRaises(SandboxError):
            ksr.seccomp_program("mips")

    def test_argv_full_namespaces_seccomp_and_rlimits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = ksr.KernelSandboxRunner([td], platform="linux", which=lambda n: f"/usr/bin/{n}",
                                        read_text=lambda _p: "0", home=td)
            r._seccomp_fd = 9
            argv = r.bwrap_argv(["echo", "hi"])
            for flag in ("--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
                         "--unshare-cgroup", "--unshare-net", "--die-with-parent", "--new-session"):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index("--seccomp") + 1], "9")
            self.assertIn("--core=0:0", argv)
            self.assertEqual(argv[-2:], ["echo", "hi"])
            r._seccomp_fd = None
            with self.assertRaises(SandboxError):
                r.bwrap_argv(["echo"])

    def test_empty_allowlist_never_lifts_unshare_net(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = ksr.KernelSandboxRunner([td], network=True, allowed_domains=[], platform="linux",
                                        which=lambda n: f"/usr/bin/{n}", read_text=lambda _p: "0", home=td)
            self.assertFalse(r.egress_enabled)
            self.assertEqual(r.network_denied_reason, ksr.SANDBOX_NETWORK_DENIED_EMPTY_ALLOWLIST)
            r._seccomp_fd = 3
            self.assertIn("--unshare-net", r.bwrap_argv(["true"]))
            with self.assertRaises(SandboxError):
                ksr.KernelSandboxRunner([td], network=True, allowed_domains=["example.com"], platform="linux",
                                        which=lambda n: f"/usr/bin/{n}", read_text=lambda _p: "0", home=td)

    def test_symlinked_dotfiles_masked_by_target(self) -> None:
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as ws, \
                tempfile.TemporaryDirectory() as store:
            real_rc = Path(store) / "dotfiles-bashrc"
            real_rc.write_text("export TOKEN=x\n", encoding="utf-8")
            (Path(home) / ".bashrc").symlink_to(real_rc)
            real_ssh = Path(store) / "ssh"
            real_ssh.mkdir()
            (Path(home) / ".ssh").symlink_to(real_ssh)
            (Path(home) / ".netrc").write_text("machine x\n", encoding="utf-8")
            (Path(home) / ".aws").symlink_to(Path(store) / "missing")  # dangling: skipped
            r = ksr.KernelSandboxRunner([ws], platform="linux", which=lambda n: f"/usr/bin/{n}",
                                        read_text=lambda _p: "0", home=home)
            masks = {str(p): kind for kind, p in r.deny_masks()}
            self.assertEqual(masks.get(str(real_rc.resolve())), "file")
            self.assertEqual(masks.get(str(real_ssh.resolve())), "dir")
            self.assertEqual(masks.get(str((Path(home) / ".netrc").resolve())), "file")
            self.assertEqual(len(masks), 3)

    def test_mask_that_would_hide_workspace_refused(self) -> None:
        with tempfile.TemporaryDirectory() as home:
            ws = Path(home) / "proj"
            ws.mkdir()
            (Path(home) / ".ssh").symlink_to(ws)
            r = ksr.KernelSandboxRunner([ws], platform="linux", which=lambda n: f"/usr/bin/{n}",
                                        read_text=lambda _p: "0", home=home)
            with self.assertRaises(SandboxError):
                r.deny_masks()

    def test_scoped_cli_runner_uses_kernel_sandbox_on_linux(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("linux kernel sandbox path")
        from unittest import mock

        import shaft_mcp_bridge as bridge

        captured: dict = {}

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return ("ok", "")

        class FakeRunner:
            def __init__(self, roots, network=False, allowed_domains=None, proxy_socket=None):
                captured["network"] = network
                captured["domains"] = list(allowed_domains or [])
                captured["proxy"] = proxy_socket

            def spawn(self, argv, **kwargs):
                captured["argv"] = list(argv)
                return FakeProc()

        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            ksr, "KernelSandboxRunner", FakeRunner
        ):
            result = bridge.ScopedCliRunner([td]).run_scoped({"argv": ["/usr/bin/true"]})
        self.assertTrue(result["ok"])
        self.assertEqual(result["stdout"], "ok")
        self.assertIs(captured["network"], False)
        self.assertEqual(captured["domains"], [])
        self.assertIsNone(captured["proxy"])
        self.assertEqual(captured["argv"], ["/usr/bin/true"])


@unittest.skipUnless(LIVE, "bwrap with unprivileged userns + prlimit required")
class KernelSandboxLiveTests(unittest.TestCase):
    def test_live_seccomp_blocks_and_netns(self) -> None:
        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as home:
            r = ksr.KernelSandboxRunner([ws], home=home)
            proc = r.spawn([sys.executable, "-c", PROBE], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, text=True)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            res = dict(eval(out.strip()))  # noqa: S307 - our own probe output (sorted tuple list)
            self.assertEqual(res["vsock"], "EPERM")
            self.assertEqual(res["io_uring_setup"], "EPERM")
            self.assertEqual(res["ptrace"], "EPERM")
            self.assertEqual(res["seccomp"], "EPERM")
            self.assertIn(res["tiocsti"], {"EPERM", "ENOTTY", "EBADF"})
            self.assertEqual(res["net"], "blocked")

    def test_live_symlinked_dotfile_unreadable_and_workspace_writable(self) -> None:
        # home/store live outside /tmp: the sandbox mounts a private tmpfs over /tmp.
        with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as home, \
                tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as store:
            real = Path(store) / "rc"
            real.write_text("SECRET_MARKER\n", encoding="utf-8")
            (Path(home) / ".bashrc").symlink_to(real)
            r = ksr.KernelSandboxRunner([ws], home=home)
            rc_path = str(Path(home) / ".bashrc")
            script = (
                "import pathlib\n"
                f"try:\n    print(repr(pathlib.Path({rc_path!r}).read_text()))\n"
                "except OSError as e:\n    print('DENIED', type(e).__name__)\n"
                f"pathlib.Path({ws!r}, 'out.txt').write_text('ok')\n"
            )
            proc = r.spawn([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, text=True)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            self.assertNotIn("SECRET_MARKER", out)
            self.assertEqual((Path(ws) / "out.txt").read_text(), "ok")


if __name__ == "__main__":
    unittest.main()
