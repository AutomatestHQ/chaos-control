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
import sandbox_runner as sr_mod  # noqa: E402
from sandbox_runner import (  # noqa: E402
    SandboxError,
    SandboxProfileRunner,
    _default_userns_probe,
    _norm_abs,
    linux_root_mount_plan,
    linux_userns_probe_mount_args,
    parse_hazardous_mounts,
)


def _bwrap_usable() -> bool:
    exe = shutil.which("bwrap")
    if not exe or not shutil.which("prlimit") or not sys.platform.startswith("linux"):
        return False
    try:
        return subprocess.run(
            [exe, "--unshare-user", *linux_userns_probe_mount_args(), "--", "true"],
            capture_output=True,
            timeout=10,
        ).returncode == 0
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

    def test_live_isolated_media_mnt_run_and_leased_media_subpath(self) -> None:
        with tempfile.TemporaryDirectory() as ws:
            r = ksr.KernelSandboxRunner([ws], home=ws)
            probe = (
                "import errno, os\n"
                "for d in ('/media', '/mnt'):\n"
                "    print(d, 'EMPTY', os.listdir(d))\n"
                "    try:\n"
                "        open(d + '/evil.txt', 'w').write('x')\n"
                "        print(d, 'WRITE_OK')\n"
                "    except OSError as e:\n"
                "        print(d, 'ERR', errno.errorcode.get(e.errno))\n"
            )
            proc = r.spawn([sys.executable, "-c", probe], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, text=True)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("/media EMPTY []", out)
            self.assertIn("/mnt EMPTY []", out)
            self.assertIn("/media ERR EROFS", out)
            self.assertIn("/mnt ERR EROFS", out)

        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "stub-resolv.conf"
            stub.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
            cmd = [
                shutil.which("bwrap"),
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--die-with-parent",
                *linux_userns_probe_mount_args(),
                "--tmpfs", "/run",
                "--ro-bind-try", str(stub), "/run/systemd/resolve/stub-resolv.conf",
                "--remount-ro", "/run",
                "--",
                sys.executable, "-c",
                "import os; print(open('/run/systemd/resolve/stub-resolv.conf').read().strip())",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "nameserver 127.0.0.53")


    def test_live_root_ro_while_tmp_and_workspace_rw_and_opt_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as ws:
            r = ksr.KernelSandboxRunner([ws], home=ws)
            opt_exists = os.path.isdir("/opt")
            probe = (
                "import errno, os, pathlib\n"
                "st = os.statvfs('/')\n"
                "print('ROOT_RDONLY', bool(st.f_flag & os.ST_RDONLY))\n"
                "for label, fn in (\n"
                "    ('WRITE_ROOT', lambda: open('/pwned', 'w').write('x')),\n"
                "    ('UNLINK_BIN', lambda: os.unlink('/bin')),\n"
                "):\n"
                "    try:\n"
                "        fn(); print(label, 'OK')\n"
                "    except OSError as e:\n"
                "        print(label, errno.errorcode.get(e.errno, str(e.errno)))\n"
                "pathlib.Path('/tmp/probe_rw.txt').write_text('tmp_ok')\n"
                "print('TMP_RW', pathlib.Path('/tmp/probe_rw.txt').read_text())\n"
                f"pathlib.Path({ws!r}, 'ws_rw.txt').write_text('ws_ok')\n"
                f"print('WS_RW', pathlib.Path({ws!r}, 'ws_rw.txt').read_text())\n"
                "print('OPT_DIR', os.path.isdir('/opt'))\n"
            )
            proc = r.spawn([sys.executable, "-c", probe], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, text=True)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("ROOT_RDONLY True", out)
            self.assertIn("WRITE_ROOT EROFS", out)
            self.assertIn("UNLINK_BIN EROFS", out)
            self.assertIn("TMP_RW tmp_ok", out)
            self.assertIn("WS_RW ws_ok", out)
            self.assertIn(f"OPT_DIR {opt_exists}", out)
            self.assertEqual((Path(ws) / "ws_rw.txt").read_text(), "ws_ok")

    def test_live_two_level_hazardous_submount_under_allowed_root(self) -> None:
        # Must live outside /tmp so private /tmp tmpfs does not shadow the bound workspace.
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as ws:
            stale = Path(ws) / "sub" / "stale"
            stale.mkdir(parents=True)
            (stale / "secret.txt").write_text("HIDDEN\n", encoding="utf-8")
            mi = f"99 1 0:99 / {stale.resolve()} rw - fuse.sshfs remote:/ rw\n"
            r = ksr.KernelSandboxRunner([ws], home=ws, read_mountinfo=lambda: mi)
            probe = (
                "import errno, os, pathlib\n"
                f"sub = pathlib.Path({str((Path(ws) / 'sub').resolve())!r})\n"
                f"stale = pathlib.Path({str(stale.resolve())!r})\n"
                "(sub / 'ok.txt').write_text('sub_rw')\n"
                "print('SUB_RW', (sub / 'ok.txt').read_text())\n"
                "print('STALE_EMPTY', os.listdir(stale))\n"
                "try:\n"
                "    (stale / 'x').write_text('no'); print('STALE_WRITE OK')\n"
                "except OSError as e:\n"
                "    print('STALE_WRITE', errno.errorcode.get(e.errno))\n"
                "print('ROOT_RDONLY', bool(os.statvfs('/').f_flag & os.ST_RDONLY))\n"
            )
            proc = r.spawn([sys.executable, "-c", probe], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, text=True)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("SUB_RW sub_rw", out)
            self.assertIn("STALE_EMPTY []", out)
            self.assertIn("STALE_WRITE EROFS", out)
            self.assertIn("ROOT_RDONLY True", out)
            self.assertEqual((Path(ws) / "sub" / "ok.txt").read_text(), "sub_rw")


class RootMountIsolationTests(unittest.TestCase):
    def test_parse_hazardous_mounts_escapes_and_system_roots(self) -> None:
        mi = "\n".join([
            "1 0 0:1 / / rw - overlay overlay rw",
            "2 1 0:2 / /usr rw - ext4 /dev/sda1 rw",
            "3 1 0:3 / /media/user/Data rw - autofs systemd-1 rw",
            "4 1 0:4 / /mnt/offline\\040nas rw - nfs4 server:/export rw",
            "5 1 0:5 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw",
            "6 1 0:6 / /home/user/remote_sshfs rw - fuse.sshfs user@host:/ rw",
            "7 1 0:7 / /data rw - autofs systemd-1 rw",
            "8 1 0:8 / /mnt/tab\\011name rw - nfs4 server:/t rw",
            "9 1 0:9 / /mnt/nl\\012name rw - nfs4 server:/n rw",
            "10 1 0:10 / /mnt/bs\\134name rw - nfs4 server:/b rw",
            "11 1 0:11 / /mnt/lit\\134040space rw - nfs4 server:/l rw",
            "12 1 0:12 / //usr rw - autofs evil rw",
            "13 1 0:13 / /mnt/nul\\000bad rw - nfs4 server:/z rw",
            "14 1 0:14 / /mnt/raw_fuse rw - fuse myfs rw",
            "15 1 0:15 / /mnt/ntfs_blk rw - fuseblk /dev/sdb1 rw",
            "16 1 0:16 / /mnt/custom_fuse rw - fuse.customfs custom rw",
            "17 1 0:17 / /proc/sys/fs/binfmt_misc rw - autofs systemd-1 rw",
            "18 1 0:18 / /dev/mqueue rw - autofs systemd-1 rw",
        ])
        got = parse_hazardous_mounts(mi, extra_isolate=["/custom/stale", "/bad\x00extra", "//usr"])
        self.assertNotIn("/", got)
        self.assertNotIn("/usr", got)
        self.assertNotIn("//usr", got)
        self.assertNotIn("/proc/sys/fs/binfmt_misc", got)
        self.assertNotIn("/dev/mqueue", got)
        self.assertFalse(any("\x00" in p for p in got))
        self.assertIn("/media/user/Data", got)
        self.assertIn("/mnt/offline nas", got)
        self.assertIn("/run/user/1000/gvfs", got)
        self.assertIn("/home/user/remote_sshfs", got)
        self.assertIn("/data", got)
        self.assertIn("/mnt/tab\tname", got)
        self.assertIn("/mnt/nl\nname", got)
        self.assertIn("/mnt/bs\\name", got)
        self.assertIn("/mnt/lit\\040space", got)
        self.assertIn("/mnt/raw_fuse", got)
        self.assertIn("/mnt/ntfs_blk", got)
        self.assertIn("/mnt/custom_fuse", got)
        self.assertIn("/custom/stale", got)

    def test_norm_abs_posix_neutrality_and_leading_slashes(self) -> None:
        self.assertEqual(_norm_abs("//usr"), "/usr")
        self.assertEqual(_norm_abs("///a//b/../c"), "/a/c")
        self.assertEqual(_norm_abs("//"), "/")
        self.assertEqual(_norm_abs("/mnt/a\\b"), "/mnt/a\\b")
        self.assertEqual(_norm_abs("rel/path"), "/rel/path")

    def test_fakeroot_mount_plan_avoids_ro_bind_root_and_skips_broken_mounts(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            fr = Path(td)
            for d in ("usr", "etc", "var", "opt/hostedtoolcache/Python/3.12.16/x64/bin", "opt/stale_nfs",
                      "media/user/Data", "media/user/OS/workspace",
                      "mnt/offline_nas", "run/systemd/resolve", "boot/efi", "data",
                      "home/user/workspace", "home/user/remote_sshfs"):
                (fr / d).mkdir(parents=True, exist_ok=True)
            (fr / "opt/hostedtoolcache/Python/3.12.16/x64/bin/python3").write_text("#!/bin/sh\n", encoding="utf-8")
            (fr / "bin").symlink_to("usr/bin")
            (fr / "run/systemd/resolve/stub-resolv.conf").write_text("nameserver 127.0.0.53\n", encoding="utf-8")
            (fr / "etc/resolv.conf").symlink_to("../run/systemd/resolve/stub-resolv.conf")
            mi = "\n".join([
                "10 1 0:10 / /media/user/Data rw - autofs systemd-1 rw",
                "11 1 0:11 / /mnt/offline_nas rw - nfs4 server:/share rw",
                "12 1 0:12 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw",
                "13 1 0:13 / /boot/efi rw - vfat /dev/nvme0n1p1 rw",
                "14 1 0:14 / /data rw - autofs systemd-1 rw",
                "15 1 0:15 / /home/user/remote_sshfs rw - fuse.sshfs remote:/ rw",
                "16 1 0:16 / /opt/stale_nfs rw - nfs4 server:/opt rw",
            ])
            ws_media = fr / "media/user/OS/workspace"
            ws_home = fr / "home/user/workspace"
            fr_resolved = fr.resolve()
            bad_targets = {
                os.path.normpath(str(fr_resolved / p))
                for p in (
                    "media", "media/user/Data", "mnt", "mnt/offline_nas",
                    "boot", "data", "home/user/remote_sshfs", "opt/stale_nfs",
                )
            }
            real_lstat = os.lstat
            real_listdir = os.listdir

            def guarded_lstat(path, *a, **kw):
                if os.path.normpath(str(path)) in bad_targets:
                    raise AssertionError(f"must not lstat isolated mount: {path}")
                return real_lstat(path, *a, **kw)

            def guarded_listdir(path="."):
                if os.path.normpath(str(path)) in bad_targets:
                    raise AssertionError(f"must not listdir isolated mount: {path}")
                return real_listdir(path)

            sr = SandboxProfileRunner(
                [ws_media, ws_home], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0", read_mountinfo=lambda: mi, host_root=fr,
            )
            kr = ksr.KernelSandboxRunner(
                [ws_media, ws_home], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0", read_mountinfo=lambda: mi, host_root=fr,
                home=fr / "home/user",
            )
            kr._seccomp_fd = 7

            with mock.patch.object(sr_mod.os, "lstat", side_effect=guarded_lstat), \
                    mock.patch.object(sr_mod.os, "listdir", side_effect=guarded_listdir):
                s_argv = sr.bwrap_argv(["true"])
                k_argv = kr.bwrap_argv(["true"])

            for argv in (s_argv, k_argv):
                joined = " ".join(argv)
                self.assertNotIn("--ro-bind / /", joined)
                self.assertIn("--symlink usr/bin /bin", joined)
                self.assertIn("--tmpfs /media", joined)
                self.assertIn("--tmpfs /mnt", joined)
                self.assertIn("--tmpfs /data", joined)
                self.assertIn("--tmpfs /home/user/remote_sshfs", joined)
                self.assertIn("--tmpfs /opt/stale_nfs", joined)
                self.assertIn(f"--ro-bind {fr_resolved / 'opt/hostedtoolcache'} /opt/hostedtoolcache", joined)
                self.assertIn(f"--bind {ws_media.resolve()} /media/user/OS/workspace", joined)
                self.assertIn(f"--bind {ws_home.resolve()} /home/user/workspace", joined)
                self.assertIn("--ro-bind-try", joined)
                self.assertIn("/run/systemd/resolve/stub-resolv.conf", joined)
                self.assertGreater(argv.index("--remount-ro"), argv.index("--bind"))
                sep_idx = argv.index("--")
                remount_tail = argv[sep_idx - 2:sep_idx] if "--seccomp" not in argv else argv[argv.index("--seccomp") - 2:argv.index("--seccomp")]
                self.assertEqual(remount_tail, ["--remount-ro", "/"])

    def test_symlinked_fakeroot_resolves_like_macos_var_private_var(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_fr = Path(td) / "real"
            link_fr = Path(td) / "link"
            for d in ("usr", "etc", "home/user/ws"):
                (real_fr / d).mkdir(parents=True, exist_ok=True)
            try:
                link_fr.symlink_to(real_fr, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks unavailable on this host")
            sr = SandboxProfileRunner(
                [link_fr / "home/user/ws"], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0", read_mountinfo=lambda: "", host_root=link_fr,
            )
            argv = sr.bwrap_argv(["true"])
            joined = " ".join(argv)
            self.assertIn(f"--bind {(real_fr / 'home/user/ws').resolve()} /home/user/ws", joined)
            self.assertEqual(argv[argv.index("--") - 2:argv.index("--")], ["--remount-ro", "/"])

    def test_resolv_conf_into_hazardous_mount_skips_ro_bind_try(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fr = Path(td)
            for d in ("usr", "etc", "run/user/1000/gvfs", "mnt/offline_nas", "home/user/ws"):
                (fr / d).mkdir(parents=True, exist_ok=True)
            (fr / "etc/resolv.conf").symlink_to("/run/user/1000/gvfs/resolv.conf")
            mi = "12 1 0:12 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw\n"
            mount_args, _ = linux_root_mount_plan(
                [fr / "home/user/ws"], writable_paths=[fr / "home/user/ws"],
                mountinfo_text=mi, host_root=fr,
            )
            self.assertNotIn("--ro-bind-try", mount_args)

            (fr / "etc/resolv.conf").unlink()
            (fr / "etc/resolv.conf").symlink_to("/mnt/offline_nas/resolv.conf")
            mount_args2, _ = linux_root_mount_plan(
                [fr / "home/user/ws"], writable_paths=[fr / "home/user/ws"],
                mountinfo_text=mi, host_root=fr,
            )
            self.assertNotIn("--ro-bind-try", mount_args2)

    def test_userns_probe_and_doctor_never_use_ro_bind_root(self) -> None:
        from unittest import mock

        seen: list[list[str]] = []

        class FakeProc:
            returncode = 0

        def fake_run(argv, **_kw):
            seen.append(list(argv))
            return FakeProc()

        with mock.patch.object(sr_mod.subprocess, "run", side_effect=fake_run):
            self.assertTrue(_default_userns_probe("/usr/bin/bwrap"))
        self.assertEqual(len(seen), 1)
        self.assertNotIn("--ro-bind / /", " ".join(seen[0]))
        self.assertNotIn("/media", seen[0])

        with mock.patch.object(sr_mod.sys, "platform", "linux"), \
                mock.patch.object(sr_mod, "_default_read_mountinfo", return_value="9 1 0:9 / /opt/stale rw - nfs4 s:/ rw\n"), \
                mock.patch.object(sr_mod.os.path, "islink", return_value=False), \
                mock.patch.object(sr_mod.os.path, "isdir", return_value=True):
            probe_args = linux_userns_probe_mount_args()
            self.assertNotIn("/opt", probe_args)
            self.assertIn("/usr", probe_args)

        with mock.patch.object(sr_mod.sys, "platform", "linux"), \
                mock.patch.object(sr_mod, "_default_read_mountinfo", return_value=""), \
                mock.patch.object(sr_mod.os.path, "islink", side_effect=lambda p: p == "/bin"), \
                mock.patch.object(sr_mod.os.path, "isdir", return_value=True), \
                mock.patch.object(sr_mod.os, "readlink", side_effect=OSError("race")):
            probe_args2 = linux_userns_probe_mount_args()
            self.assertNotIn("/bin", probe_args2)
            self.assertIn("/opt", probe_args2)

        with tempfile.TemporaryDirectory() as td:
            r = SandboxProfileRunner(
                [td], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "1", userns_probe=lambda _b: True,
            )
            self.assertTrue(r.doctor()["ok"])

    def test_allowed_root_containing_hazardous_submount_stays_writable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fr = Path(td)
            for d in ("usr", "etc", "home/user/remote_sshfs", "home/user/sub/deep_stale",
                      "home/user/a/b", "home/user/proj"):
                (fr / d).mkdir(parents=True, exist_ok=True)
            mi = "\n".join([
                "15 1 0:15 / /home/user/remote_sshfs rw - fuse.sshfs remote:/ rw",
                "16 1 0:16 / /home/user/sub/deep_stale rw - nfs4 server:/d rw",
                "17 1 0:17 / /home/user/a rw - autofs systemd-1 rw",
                "18 1 0:18 / /home/user/a/b rw - nfs4 server:/b rw",
            ])
            home_dir = fr / "home/user"
            sr = SandboxProfileRunner(
                [home_dir], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0", read_mountinfo=lambda: mi, host_root=fr,
            )
            s_argv = sr.bwrap_argv(["true"])
            kr = ksr.KernelSandboxRunner(
                [home_dir], platform="linux", which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0", read_mountinfo=lambda: mi, host_root=fr,
                home=home_dir,
            )
            kr._seccomp_fd = 7
            k_argv = kr.bwrap_argv(["true"])

            for argv in (s_argv, k_argv):
                joined = " ".join(argv)
                self.assertNotIn("--remount-ro /home/user ", joined + " ")
                self.assertNotIn("--remount-ro /home/user/sub ", joined + " ")
                bind_str = f"--bind {home_dir.resolve()} /home/user"
                mask_sshfs = "--tmpfs /home/user/remote_sshfs --remount-ro /home/user/remote_sshfs"
                mask_deep = "--tmpfs /home/user/sub/deep_stale --remount-ro /home/user/sub/deep_stale"
                mask_parent = "--tmpfs /home/user/a --remount-ro /home/user/a"
                self.assertIn(bind_str, joined)
                self.assertIn(mask_sshfs, joined)
                self.assertIn(mask_deep, joined)
                self.assertIn(mask_parent, joined)
                # Child hazardous mount under /home/user/a must be pruned (never traversed).
                self.assertNotIn("/home/user/a/b", joined)
                self.assertGreater(joined.index(mask_sshfs), joined.index(bind_str))
                self.assertGreater(joined.index(mask_deep), joined.index(bind_str))
                self.assertGreater(joined.index(mask_parent), joined.index(bind_str))
                # Shallowest-first ordering: /home/user/a precedes deeper /home/user/sub/deep_stale.
                self.assertLess(joined.index(mask_parent), joined.index(mask_deep))
                self.assertIn("--remount-ro /", joined)

    def test_non_linux_fallback_remounts_root_ro_and_masks_home_hazardous_mounts(self) -> None:
        from unittest import mock

        mi = "\n".join([
            "15 1 0:15 / /home/user/remote_sshfs rw - fuse.sshfs remote:/ rw",
            "16 1 0:16 / /ws/a rw - autofs systemd-1 rw",
            "17 1 0:17 / /ws/a/b rw - nfs4 server:/b rw",
        ])
        with mock.patch.object(sr_mod.sys, "platform", "darwin"):
            mount_args, remount_ro = linux_root_mount_plan(
                ["/ws"], writable_paths=["/ws"], mountinfo_text=mi, host_root="/",
            )
        joined = " ".join(remount_ro)
        self.assertIn("--ro-bind /opt /opt", " ".join(mount_args))
        self.assertIn("--tmpfs /ws/a --remount-ro /ws/a", joined)
        self.assertNotIn("/ws/a/b", joined)
        self.assertIn("--tmpfs /home/user/remote_sshfs --remount-ro /home/user/remote_sshfs", joined)
        self.assertEqual(remount_ro[-2:], ["--remount-ro", "/"])

    def test_mid_command_creation_in_absent_sensitive_dirs_masked_ro_erofs(self) -> None:
        with tempfile.TemporaryDirectory() as ws:
            r = ksr.KernelSandboxRunner(
                [ws],
                platform="linux",
                which=lambda n: f"/usr/bin/{n}",
                read_text=lambda _p: "0",
                home=ws,
            )
            r._seccomp_fd = 9
            argv = r.bwrap_argv(["true"])
            joined = " ".join(argv)
            for rel in (".config/gh", ".config/gcloud", ".chaos-control/secrets", ".chaos-control/vault"):
                vp = str((Path(ws).resolve() / rel))
                self.assertIn(f"--tmpfs {vp} --remount-ro {vp}", joined)

        if LIVE:
            with tempfile.TemporaryDirectory() as ws:
                r = ksr.KernelSandboxRunner([ws], home=ws)
                probe = (
                    "import errno, os, pathlib\n"
                    f"base = pathlib.Path({ws!r})\n"
                    "for rel in ('.config/gh', '.config/gcloud', '.chaos-control/secrets', '.chaos-control/vault'):\n"
                    "    p = base / rel / 'planted.txt'\n"
                    "    try:\n"
                    "        p.parent.mkdir(parents=True, exist_ok=True)\n"
                    "        p.write_text('secret')\n"
                    "        print(rel, 'WRITE_OK')\n"
                    "    except OSError as e:\n"
                    "        print(rel, 'ERR', errno.errorcode.get(e.errno))\n"
                )
                proc = r.spawn(
                    [sys.executable, "-c", probe],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    text=True,
                )
                out, err = proc.communicate(timeout=60)
                self.assertEqual(proc.returncode, 0, err)
                for rel in (".config/gh", ".config/gcloud", ".chaos-control/secrets", ".chaos-control/vault"):
                    self.assertIn(f"{rel} ERR EROFS", out)


if __name__ == "__main__":
    unittest.main()
