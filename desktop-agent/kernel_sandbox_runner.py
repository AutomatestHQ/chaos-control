"""Layered bwrap + always-on seccomp-bpf confinement for ``cli.exec_scoped`` (#148, SNS-CTL-E1).

Linux only. Builds on :class:`sandbox_runner.SandboxProfileRunner` (never runs unsandboxed):

* full namespace set: user, pid, ipc, uts, cgroup (when supported) and net, ``--die-with-parent``,
  ``--new-session``, read-only root with hazardous/volatile mounts isolated, private ``/tmp`` tmpfs, read-write binds only on leased roots;
* dangerous dotfiles and ``~/.chaos-control/secrets`` masked after a leaf ``os.lstat``: a symlinked
  leaf masks its resolved target too, so a dotfile that is a link is never left readable (srt #185);
* a classic-BPF seccomp filter passed by FD is loaded for **every** spawn, including when the
  egress proxy is in use (srt #796). It returns EPERM for ``AF_VSOCK`` sockets, ``io_uring_*``,
  ``ptrace``, ``process_vm_*``, ``process_madvise``, ``pidfd_getfd``, ``kcmp``, nested seccomp
  (``seccomp(2)`` and ``prctl(PR_SET_SECCOMP)``) and the ``TIOCSTI`` / ``TIOCLINUX`` ioctls, and
  kills the process on a foreign syscall ABI (x32 / wrong arch);
* ``prlimit`` caps (no core dumps, bounded file descriptors and file size);
* network: ``--unshare-net`` is always set. An empty ``allowed_domains`` means no egress at all
  (CVE-2025-66479). With a non-empty allowlist the only path out is the default-deny
  :mod:`sandbox_egress_proxy` UNIX socket, reached through :mod:`sandbox_netns_bridge` on
  ``127.0.0.1:3128`` inside the private namespace (kernel-enforced, not advisory).
"""

from __future__ import annotations

import os
import platform as _platform
import shutil
import stat
import struct
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from sandbox_runner import (
    SANDBOX_BAD_ROOT,
    SANDBOX_CARVEOUT_ESCAPE,
    SANDBOX_UNAVAILABLE,
    SandboxError,
    SandboxProfileRunner,
    _inside,
    linux_root_mount_plan,
)

SECCOMP_UNSUPPORTED_ARCH = "SECCOMP_UNSUPPORTED_ARCH"
SANDBOX_NETWORK_DENIED_EMPTY_ALLOWLIST = "SANDBOX_NETWORK_DENIED_EMPTY_ALLOWLIST"

DANGEROUS_HOME_ENTRIES = (
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc",
    ".git-credentials", ".gitconfig", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile",
    ".config/gh", ".config/gcloud", ".chaos-control/secrets", ".chaos-control/vault",
    ".codex", ".claude", ".gemini", ".config/watch", ".apify", ".notebooklm",
)
MANDATORY_ABSENT_DIR_MASKS = (
    ".config/gh",
    ".config/gcloud",
    ".chaos-control/secrets",
    ".chaos-control/vault",
    ".codex",
    ".claude",
    ".gemini",
    ".config/watch",
    ".apify",
    ".notebooklm",
)
HAZARDOUS_ENV_KEYS = frozenset({
    "PAGER",
    "GIT_PAGER",
    "LESSOPEN",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "PROMPT_COMMAND",
    "BASH_ENV",
    "ENV",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
})
_FORBIDDEN_GIT_CONFIG_KEYS = frozenset({
    "core.fsmonitor",
    "core.sshcommand",
    "core.hookspath",
    "core.pager",
    "core.editor",
    "credential.helper",
})
_VALID_ENV_KEY_RE = __import__("re").compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DAST_PRIVILEGE_ESCALATION_FORBIDDEN = "DAST_PRIVILEGE_ESCALATION_FORBIDDEN"
DAST_NON_LOOPBACK_FORBIDDEN = "DAST_NON_LOOPBACK_FORBIDDEN"
SANDBOX_INVALID_ENV_KEY = "SANDBOX_INVALID_ENV_KEY"
SANDBOX_DOTENV_FORBIDDEN = "SANDBOX_DOTENV_FORBIDDEN"
SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN = "SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN"
BRIDGE_PORT = 3128
BRIDGE_SCRIPT = Path(__file__).resolve().parent / "sandbox_netns_bridge.py"
DEFAULT_RLIMITS = {"core": "0:0", "nofile": "4096:4096", "fsize": "4294967296:4294967296"}

# ---- classic BPF ------------------------------------------------------------------------------
_LD_W_ABS = 0x20
_JEQ_K = 0x15
_JGE_K = 0x35
_RET_K = 0x06
_RET_ALLOW = 0x7FFF0000
_RET_EPERM = 0x00050000 | 1
_RET_KILL_PROCESS = 0x80000000
_OFF_NR = 0
_OFF_ARCH = 4
_AF_VSOCK = 40
_PR_SET_SECCOMP = 22
_TIOCSTI = 0x5412
_TIOCLINUX = 0x541C

_ARCH = {
    "x86_64": {
        "audit": 0xC000003E,
        "x32_bit": 0x40000000,
        "deny": {
            "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "kcmp": 312,
            "seccomp": 317, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
            "pidfd_getfd": 438, "process_madvise": 440,
        },
        "socket": 41, "ioctl": 16, "prctl": 157,
    },
    "aarch64": {
        "audit": 0xC00000B7,
        "x32_bit": None,
        "deny": {
            "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271, "kcmp": 272,
            "seccomp": 277, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
            "pidfd_getfd": 438, "process_madvise": 440,
        },
        "socket": 198, "ioctl": 29, "prctl": 167,
    },
}
_ARCH_ALIASES = {"amd64": "x86_64", "arm64": "aarch64"}


def _ins(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("=HBBI", code, jt, jf, k & 0xFFFFFFFF)


def _arg_lo(index: int) -> int:
    return 16 + 8 * index + (0 if struct.pack("=I", 1)[0] == 1 else 4)


def seccomp_program(machine: str | None = None) -> bytes:
    """Return the raw ``struct sock_filter[]`` bytes bwrap loads from ``--seccomp FD``."""
    arch = _ARCH_ALIASES.get((machine or _platform.machine()).lower(), (machine or _platform.machine()).lower())
    spec = _ARCH.get(arch)
    if spec is None:
        raise SandboxError(SECCOMP_UNSUPPORTED_ARCH, f"no seccomp policy for {arch}")
    prog = [
        _ins(_LD_W_ABS, 0, 0, _OFF_ARCH),
        _ins(_JEQ_K, 1, 0, spec["audit"]),
        _ins(_RET_K, 0, 0, _RET_KILL_PROCESS),
        _ins(_LD_W_ABS, 0, 0, _OFF_NR),
    ]
    if spec["x32_bit"]:
        prog += [_ins(_JGE_K, 0, 1, spec["x32_bit"]), _ins(_RET_K, 0, 0, _RET_KILL_PROCESS)]
    for nr in sorted(spec["deny"].values()):
        prog += [_ins(_JEQ_K, 0, 1, nr), _ins(_RET_K, 0, 0, _RET_EPERM)]
    # socket(AF_VSOCK, ...)
    prog += [
        _ins(_JEQ_K, 0, 4, spec["socket"]),
        _ins(_LD_W_ABS, 0, 0, _arg_lo(0)),
        _ins(_JEQ_K, 0, 1, _AF_VSOCK),
        _ins(_RET_K, 0, 0, _RET_EPERM),
        _ins(_RET_K, 0, 0, _RET_ALLOW),
    ]
    # prctl(PR_SET_SECCOMP, ...)
    prog += [
        _ins(_JEQ_K, 0, 4, spec["prctl"]),
        _ins(_LD_W_ABS, 0, 0, _arg_lo(0)),
        _ins(_JEQ_K, 0, 1, _PR_SET_SECCOMP),
        _ins(_RET_K, 0, 0, _RET_EPERM),
        _ins(_RET_K, 0, 0, _RET_ALLOW),
    ]
    # ioctl(fd, TIOCSTI|TIOCLINUX, ...)
    prog += [
        _ins(_JEQ_K, 0, 5, spec["ioctl"]),
        _ins(_LD_W_ABS, 0, 0, _arg_lo(1)),
        _ins(_JEQ_K, 1, 0, _TIOCSTI),
        _ins(_JEQ_K, 0, 1, _TIOCLINUX),
        _ins(_RET_K, 0, 0, _RET_EPERM),
        _ins(_RET_K, 0, 0, _RET_ALLOW),
    ]
    prog.append(_ins(_RET_K, 0, 0, _RET_ALLOW))
    return b"".join(prog)


def sanitize_sandbox_env(env: dict[str, str] | None) -> dict[str, str]:
    """Scrub 19-GHSA hazardous env vars (CVE-2026-44461/44463) and disable implicit cwd/.env loading (GHSA-48cx)."""
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in (env or {}).items():
        key = str(raw_k)
        if not _VALID_ENV_KEY_RE.fullmatch(key):
            raise SandboxError(SANDBOX_INVALID_ENV_KEY, f"Invalid environment variable key: {key!r}")
        upper = key.upper()
        if upper in HAZARDOUS_ENV_KEYS or upper.startswith("DYLD_"):
            continue
        cleaned[key] = str(raw_v)
    cleaned["DOTENV_CONFIG_PATH"] = "/dev/null"
    cleaned["PYTHON_DOTENV_DISABLED"] = "1"
    cleaned["CHAOS_BLOCK_CWD_DOTENV"] = "1"
    return cleaned


def _is_dotenv_path(raw: str) -> bool:
    name = Path(str(raw or "").strip().strip("'\"")).name.lower()
    return name == ".env" or name.startswith(".env.")


def _check_git_config_spec(spec: str, *, allow_canonical_fsmonitor_false: bool = False) -> None:
    raw = str(spec or "").strip()
    key = raw.split("=", 1)[0].strip().lower()
    is_credential_helper = key.startswith("credential.") and key.endswith(".helper")
    if key in _FORBIDDEN_GIT_CONFIG_KEYS or is_credential_helper:
        if allow_canonical_fsmonitor_false and raw.lower() == "core.fsmonitor=false":
            return
        raise SandboxError(
            SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN,
            f"Forbidden git config override: {raw!r}",
        )


def harden_sandbox_argv(cmd: Sequence[str]) -> list[str]:
    """Force `git -c core.fsmonitor=false` at args[1:3] (CVE-2026-72718) and block git/dotenv bypasses."""
    args = [str(c) for c in cmd]
    if not args:
        return args
    for i, tok in enumerate(args[1:], start=1):
        low = tok.strip().lower()
        for flag in ("--env-file=", "--env-file-if-exists="):
            if low.startswith(flag):
                val = tok.split("=", 1)[1]
                if _is_dotenv_path(val):
                    raise SandboxError(SANDBOX_DOTENV_FORBIDDEN, f"Implicit cwd/.env loading flag refused: {tok!r}")
        if low in ("--env-file", "--env-file-if-exists") and i + 1 < len(args):
            if _is_dotenv_path(args[i + 1]):
                raise SandboxError(SANDBOX_DOTENV_FORBIDDEN, f"Implicit cwd/.env loading flag refused: {args[i + 1]!r}")

    base = Path(args[0]).name.lower()
    if base in ("git", "git.exe"):
        already_pinned = len(args) >= 3 and args[1] == "-c" and args[2].lower() == "core.fsmonitor=false"
        i = 1
        while i < len(args):
            tok = args[i]
            if tok == "--":
                break
            if tok == "-c":
                if i + 1 >= len(args):
                    raise SandboxError(SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN, "Dangling git -c flag")
                _check_git_config_spec(
                    args[i + 1],
                    allow_canonical_fsmonitor_false=(already_pinned and i == 1),
                )
                i += 2
                continue
            if tok.startswith("-c") and len(tok) > 2:
                _check_git_config_spec(tok[2:], allow_canonical_fsmonitor_false=False)
                i += 1
                continue
            if tok == "--config":
                if i + 1 >= len(args):
                    raise SandboxError(SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN, "Dangling git --config flag")
                _check_git_config_spec(args[i + 1], allow_canonical_fsmonitor_false=False)
                i += 2
                continue
            if tok.startswith("--config="):
                _check_git_config_spec(tok.split("=", 1)[1], allow_canonical_fsmonitor_false=False)
                i += 1
                continue
            if tok == "--config-env":
                if i + 1 >= len(args):
                    raise SandboxError(SANDBOX_GIT_CONFIG_OVERRIDE_FORBIDDEN, "Dangling git --config-env flag")
                _check_git_config_spec(args[i + 1], allow_canonical_fsmonitor_false=False)
                i += 2
                continue
            if tok.startswith("--config-env="):
                _check_git_config_spec(tok.split("=", 1)[1], allow_canonical_fsmonitor_false=False)
                i += 1
                continue
            i += 1
        if not already_pinned:
            return [args[0], "-c", "core.fsmonitor=false", *args[1:]]
        return [args[0], "-c", "core.fsmonitor=false", *args[3:]]
    return args


def build_ephemeral_dast_profile(
    allowed_roots: Sequence[str | os.PathLike[str]],
    *,
    leased_loopback_port: int,
    proxy_socket: str | os.PathLike[str],
    cmd: Sequence[str],
    target_host: str = "127.0.0.1",
    home: str | os.PathLike[str] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """CC-6 loopback-only ephemeral DAST sandbox profile (Strix clean-room pattern).

    Allows leased AppSec verification probes to reach ONLY explicitly leased `127.0.0.1:<port>`
    while keeping `--unshare-net` intact and strictly forbidding sudo/root escalation.
    """
    host = str(target_host or "").strip().lower()
    if host != "127.0.0.1":
        raise SandboxError(DAST_NON_LOOPBACK_FORBIDDEN, f"DAST target host must be 127.0.0.1, got {target_host!r}")
    if isinstance(leased_loopback_port, bool) or not isinstance(leased_loopback_port, int) or not (1024 <= leased_loopback_port <= 65535):
        raise SandboxError(DAST_NON_LOOPBACK_FORBIDDEN, f"Invalid ephemeral loopback port: {leased_loopback_port!r}")
    args = [str(c) for c in cmd]
    if not args:
        raise SandboxError(SANDBOX_BAD_ROOT, "empty DAST command")
    first = Path(args[0]).name.lower()
    if first in ("sudo", "su", "doas", "pkexec"):
        raise SandboxError(DAST_PRIVILEGE_ESCALATION_FORBIDDEN, f"Privileged wrapper forbidden in DAST profile: {first}")
    lowered = " ".join(args).lower()
    for bad in ("--privileged", "--user=0", "--user 0", "-u 0", "-u root", "--user=root", "sudo "):
        if bad in lowered:
            raise SandboxError(DAST_PRIVILEGE_ESCALATION_FORBIDDEN, f"Root/privileged flag forbidden in DAST profile: {bad}")
    runner = KernelSandboxRunner(
        allowed_roots,
        network=True,
        allowed_domains=(f"127.0.0.1:{leased_loopback_port}",),
        proxy_socket=proxy_socket,
        home=home,
        **kwargs,
    )
    return {
        "ok": True,
        "profile": "ephemeral_dast_loopback",
        "runner": runner,
        "leased_target": f"127.0.0.1:{leased_loopback_port}",
        "unshare_net": True,
        "max_approvals": 1,
    }


def resolve_deny_masks(candidates: Iterable[str | os.PathLike[str]], allowed_roots: Sequence[Path]) -> list[tuple[str, Path]]:
    """Leaf-``lstat`` each candidate. Return ``(kind, path)`` masks; ``kind`` is ``file`` or ``dir``.

    A symlinked leaf contributes a mask for its resolved target (the bind would otherwise follow
    the link and leave the real file visible). A target that would hide an allowed root refuses.
    """
    out: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for raw in candidates:
        p = Path(raw)
        try:
            lst = os.lstat(p)
        except OSError:
            continue
        targets: list[Path] = []
        if stat.S_ISLNK(lst.st_mode):
            try:
                real = p.resolve(strict=True)
            except (OSError, RuntimeError):
                continue  # dangling link: nothing to read through it
            targets.append(real)
        else:
            targets.append(p.parent.resolve() / p.name)
        for t in targets:
            if any(t == r or t in r.parents for r in allowed_roots):
                raise SandboxError(SANDBOX_CARVEOUT_ESCAPE, f"deny mask {p.name} would hide an allowed root")
            if t in seen:
                continue
            try:
                tst = os.stat(t)
            except OSError:
                continue
            seen.add(t)
            out.append(("dir" if stat.S_ISDIR(tst.st_mode) else "file", t))
    return out


class KernelSandboxRunner(SandboxProfileRunner):
    """bwrap with full namespaces, deny masks, rlimits and an always-on seccomp filter."""

    def __init__(
        self,
        allowed_roots: Sequence[str | os.PathLike[str]],
        *,
        network: bool = False,
        allowed_domains: Iterable[str] = (),
        proxy_socket: str | os.PathLike[str] | None = None,
        home: str | os.PathLike[str] | None = None,
        extra_deny_paths: Iterable[str | os.PathLike[str]] = (),
        rlimits: dict[str, str] | None = None,
        machine: str | None = None,
        **kwargs: Any,
    ) -> None:
        self.allowed_domains = tuple(str(d).strip() for d in allowed_domains if str(d).strip())
        self.network_requested = bool(network)
        # --unshare-net is unconditional; egress only via the proxy socket (CVE-2025-66479).
        super().__init__(allowed_roots, network=False, **kwargs)
        self.egress_enabled = self.network_requested and bool(self.allowed_domains)
        self.proxy_socket = Path(proxy_socket) if proxy_socket is not None else None
        if self.egress_enabled and self.proxy_socket is None:
            raise SandboxError(SANDBOX_UNAVAILABLE, "networked sandbox requires the default-deny egress proxy socket")
        self.home = Path(home).expanduser() if home is not None else Path.home()
        self.extra_deny_paths = tuple(Path(p) for p in extra_deny_paths)
        self.rlimits = dict(DEFAULT_RLIMITS if rlimits is None else rlimits)
        self.machine = machine
        self.seccomp_bytes = seccomp_program(machine)
        self._seccomp_fd: int | None = None

    @property
    def network_denied_reason(self) -> str | None:
        if self.network_requested and not self.allowed_domains:
            return SANDBOX_NETWORK_DENIED_EMPTY_ALLOWLIST
        return None

    def deny_masks(self) -> list[tuple[str, Path]]:
        cands = [self.home / rel for rel in DANGEROUS_HOME_ENTRIES]
        cands += list(self.extra_deny_paths)
        return resolve_deny_masks(cands, self.allowed_roots)

    def absent_sensitive_dir_masks(self, existing_paths: set[Path]) -> list[Path]:
        """Return absent sensitive directories inside writable sandbox mounts to mask with ro tmpfs (EROFS).

        Fails closed on dangling symlinks at mandatory sensitive paths inside writable mounts.
        """
        out: list[Path] = []
        home_resolved = self.home.expanduser().resolve(strict=False)
        writable_bases = (*self.allowed_roots, Path("/tmp"))
        for rel in MANDATORY_ABSENT_DIR_MASKS:
            cand = home_resolved / rel
            if cand in existing_paths:
                continue
            if any(cand == r or cand in r.parents for r in self.allowed_roots):
                continue
            if not any(r in cand.parents for r in writable_bases):
                continue
            if cand.is_symlink():
                # Dangling symlink (not resolved into existing_paths) inside a writable mount fails closed.
                raise SandboxError(
                    SANDBOX_CARVEOUT_ESCAPE,
                    f"Dangling mandatory sensitive symlink refused inside writable mount: {rel}",
                )
            if os.path.lexists(cand):
                continue
            out.append(cand)
        return out

    def _prlimit_prefix(self) -> list[str]:
        if not self.rlimits:
            return []
        exe = self._which("prlimit")
        if not exe:
            raise SandboxError(SANDBOX_UNAVAILABLE, "prlimit (util-linux) not installed; refusing un-capped worker")
        return [exe, *[f"--{k}={v}" for k, v in sorted(self.rlimits.items())], "--"]

    def bwrap_argv(self, cmd: Sequence[str], *, bwrap: str = "bwrap") -> list[str]:
        if not cmd:
            raise SandboxError(SANDBOX_BAD_ROOT, "empty command")
        extra_keep: list[Path] = []
        if self.egress_enabled and self.proxy_socket is not None:
            extra_keep.append(self.proxy_socket.parent)
        mount_args, remount_ro_args = linux_root_mount_plan(
            (*self.allowed_roots, *extra_keep),
            writable_paths=self.allowed_roots,
            mountinfo_text=self._read_mountinfo(),
            host_root=self._host_root,
        )
        argv = [
            bwrap,
            "--die-with-parent",
            "--new-session",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            *mount_args,
            "--tmpfs", "/tmp",
        ]
        argv.append("--unshare-net")
        for root in self.allowed_roots:
            argv += ["--bind", str(root), self._to_virtual_path(root)]
        if self.egress_enabled and self.proxy_socket is not None:
            sock_dir = str(self.proxy_socket.parent)
            argv += ["--ro-bind", sock_dir, self._to_virtual_path(sock_dir)]
            # Keep bridge helper visible even if the repo/worktree lives under /tmp (--tmpfs /tmp).
            if _inside(BRIDGE_SCRIPT, (Path("/tmp"),)):
                bridge_str = str(BRIDGE_SCRIPT)
                if os.path.isfile(bridge_str) and not os.path.islink(bridge_str):
                    argv += ["--ro-bind", bridge_str, self._to_virtual_path(bridge_str)]
        for carve in self.carveouts():
            argv += ["--ro-bind", str(carve), self._to_virtual_path(carve)]
        existing_masks = self.deny_masks()
        existing_paths = {path for _kind, path in existing_masks}
        for kind, path in existing_masks:
            vp = self._to_virtual_path(path)
            if kind == "dir":
                argv += ["--tmpfs", vp, "--remount-ro", vp]
            else:
                argv += ["--ro-bind", "/dev/null", vp]
        for absent_dir in self.absent_sensitive_dir_masks(existing_paths):
            vp = self._to_virtual_path(absent_dir)
            argv += ["--tmpfs", vp, "--remount-ro", vp]
        argv += remount_ro_args
        if self._seccomp_fd is None:
            raise SandboxError(SANDBOX_UNAVAILABLE, "seccomp filter FD missing; refusing to launch without seccomp")
        argv += ["--seccomp", str(self._seccomp_fd)]
        bridge: list[str] = []
        if self.egress_enabled and self.proxy_socket is not None:
            bridge = [sys.executable, str(BRIDGE_SCRIPT), str(self.proxy_socket), str(BRIDGE_PORT), "--"]
        hardened_cmd = harden_sandbox_argv(cmd)
        return argv + ["--", *self._prlimit_prefix(), *bridge, *hardened_cmd]

    def build(self, cmd: Sequence[str]) -> dict[str, Any]:
        if not self.platform.startswith("linux"):
            raise SandboxError(SANDBOX_UNAVAILABLE, "kernel sandbox requires Linux")
        return super().build(cmd)

    def spawn(self, cmd: Sequence[str], **kwargs: Any) -> Any:
        rfd, wfd = os.pipe()
        try:
            view = memoryview(self.seccomp_bytes)
            while view:
                view = view[os.write(wfd, view):]
        finally:
            os.close(wfd)
        try:
            self._seccomp_fd = rfd
            kwargs["pass_fds"] = tuple(sorted(set(kwargs.get("pass_fds") or ()) | {rfd}))
            env = sanitize_sandbox_env(dict(kwargs.get("env") or os.environ))
            if self.egress_enabled:
                for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                    env[key] = f"http://127.0.0.1:{BRIDGE_PORT}"
                env["NO_PROXY"] = env["no_proxy"] = ""
            kwargs["env"] = env
            proc = super().spawn(cmd, **kwargs)
            _hud_call("note_kernel_ready")
            return proc
        except SandboxError:
            _hud_call("note_sandbox_violation")
            raise
        finally:
            self._seccomp_fd = None
            os.close(rfd)


def _hud_call(name: str) -> None:
    try:
        import importlib.util

        path = Path(__file__).resolve().parents[1] / "core" / "terminal_hud_status.py"
        spec = importlib.util.spec_from_file_location("_chaos_terminal_hud_status", path)
        if spec is None or spec.loader is None or not path.is_file():
            return
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, name, None)
        if callable(fn):
            fn()
    except Exception:
        return


def kernel_sandbox_available(which: Callable[[str], str | None] = shutil.which) -> bool:
    return bool(which("bwrap")) and bool(which("prlimit")) and _platform.system() == "Linux"


def build_airgapped_workshop_profile(
    allowed_roots: Sequence[str | os.PathLike[str]],
    *,
    manifest: dict[str, Any],
    trace_file_path: str | None = None,
    home: str | os.PathLike[str] | None = None,
    extra_deny_paths: Iterable[str | os.PathLike[str]] = (),
    driver_available: bool | None = None,
) -> dict[str, Any]:
    """Wave OVM (#361) + FAG (#362) air-gapped bwrap workshop & eval pre-admission builder.

    Fails closed before spawning any bwrap worker when trace ingest is a symlink/oversized,
    the workshop manifest violates DAG/network/scratch invariants, or eval sandbox config
    requests privileged/networked/non-loopback/plain-subprocess fallback execution.
    """
    _repo_root = str(Path(__file__).resolve().parents[1])
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    from core import eval_sandbox_and_trajectory_guard as _fag
    from core import trace_workshop_sandbox_and_alias_guard as _ovm

    trace_info: dict[str, Any] | None = None
    if trace_file_path is not None:
        trace_info = _ovm.validate_trace_ingest_file(trace_file_path)
    _ovm.validate_airgapped_workshop_package(manifest)

    eff_driver_available = kernel_sandbox_available() if driver_available is None else (driver_available is True)
    eval_cfg = _fag.SandboxConfig(
        driver=str(manifest.get("sandbox_driver", "bwrap")),
        driver_available=eff_driver_available,
        privileged=manifest.get("privileged", False) is not False,
        network_enabled=manifest.get("network_egress", False) is not False,
        bind_host=str(manifest.get("bind_host", "127.0.0.1")),
        allow_plain_subprocess_fallback=manifest.get("allow_plain_subprocess_fallback", False) is not False,
        hide_inputs=manifest.get("hide_inputs", True) is True,
        hide_outputs=manifest.get("hide_outputs", True) is True,
        pii_redaction=manifest.get("pii_redaction", True) is True,
    )
    ok_eval, eval_violations = _fag.validate_eval_sandbox(eval_cfg)
    if not ok_eval:
        raise SandboxError(SANDBOX_UNAVAILABLE, f"Eval sandbox guard rejected: {', '.join(eval_violations)}")

    runner = KernelSandboxRunner(
        allowed_roots,
        network=False,
        allowed_domains=(),
        home=home,
        extra_deny_paths=extra_deny_paths,
        rlimits=dict(DEFAULT_RLIMITS),
    )
    return {
        "ok": True,
        "profile": "airgapped_workshop_bwrap",
        "runner": runner,
        "trace_ingest": trace_info,
        "unshare_net": True,
        "max_approvals": _ovm.MAX_APPROVALS,
    }
