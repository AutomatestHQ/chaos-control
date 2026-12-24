"""Cross-OS worker sandbox with read-only control-plane carveouts (CC-W2, #126).

Linux: bubblewrap argv (PID namespace, ro carveouts over .git/.agents/...). macOS: Seatbelt
SBPL text. Windows: a Job Object (KILL_ON_JOB_CLOSE) spawn plan executed on a dedicated
spawner thread; real ctypes calls happen only when ``os.name == 'nt'``.

Never falls back to running a worker unsandboxed: every failure is a typed SandboxError.
OS calls (``which``, sysctl reads, ``popen``) are injectable seams so tests run anywhere.
"""

from __future__ import annotations

import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

CARVEOUT_NAMES = (".git", ".codex", ".gemini", ".agents", ".opencode", ".chaos-engine")
USERNS_SYSCTL = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
USERNS_REMEDIATION = (
    "Ubuntu 24.04+ AppArmor blocks unprivileged user namespaces "
    "(kernel.apparmor_restrict_unprivileged_userns=1), so bwrap cannot create its sandbox. "
    "Remediation: install an AppArmor profile granting 'userns' to /usr/bin/bwrap "
    "(see 'abi <abi/4.0>, profile bwrap /usr/bin/bwrap flags=(unconfined) { userns, }' in "
    "/etc/apparmor.d/bwrap, then 'sudo apparmor_parser -r /etc/apparmor.d/bwrap'). "
    "ChaosControl refuses to run workers unsandboxed meanwhile."
)

SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE"
SANDBOX_USERNS_RESTRICTED = "SANDBOX_USERNS_RESTRICTED"
SANDBOX_CARVEOUT_ESCAPE = "SANDBOX_CARVEOUT_ESCAPE"
SANDBOX_BAD_ROOT = "SANDBOX_BAD_ROOT"
SANDBOX_SPAWN_TIMEOUT = "SANDBOX_SPAWN_TIMEOUT"
BROWSER_URL_REJECTED = "BROWSER_URL_REJECTED"

MOUNTINFO_PATH = "/proc/self/mountinfo"
ISOLATE_MOUNTS_ENV = "CHAOS_SANDBOX_ISOLATE_MOUNTS"
SKIPPED_ROOT_ENTRIES = frozenset({"proc", "dev", "tmp", "lost+found", "swapfile", "swap.img"})
PROTECTED_SYSTEM_ROOTS = frozenset({
    "/usr", "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin",
    "/etc", "/var", "/opt", "/sys", "/proc", "/dev",
})
ALWAYS_ISOLATED_MOUNTS = (
    "/media", "/mnt", "/run", "/boot", "/efi", "/cdrom", "/afs", "/net", "/misc",
)
HAZARDOUS_FSTYPES = frozenset({
    "autofs", "nfs", "nfs4", "cifs", "smb3", "smbfs", "afs", "ncpfs", "9p",
    "glusterfs", "ceph", "lustre",
    "fuse.sshfs", "fuse.gvfsd-fuse", "fuse.portal", "fuse.rclone",
    "fuse.s3fs", "fuse.gocryptfs", "fuse.encfs", "fuse.cryfs",
})
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_LEADING_SLASHES_RE = re.compile(r"^/+")


class SandboxError(Exception):
    def __init__(self, code: str, detail: str = "", remediation: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.remediation = remediation


def _default_read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read(64)
    except OSError:
        return None


def _default_read_mountinfo() -> str:
    try:
        with open(MOUNTINFO_PATH, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def _unescape_mountinfo(path: str) -> str:
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), path)


def _norm_abs(path: str) -> str:
    p = posixpath.normpath(path)
    if not p.startswith("/"):
        p = posixpath.normpath(f"/{p}")
    return _LEADING_SLASHES_RE.sub("/", p)


def _is_under(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _is_under_host(path: str, prefix: str) -> bool:
    sep = os.sep
    return path == prefix or path.startswith(prefix.rstrip(sep) + sep)


def _is_hazardous_fstype(fstype: str) -> bool:
    return fstype in HAZARDOUS_FSTYPES or fstype in ("fuse", "fuseblk") or fstype.startswith("fuse.")


def _prune_nested_ro(paths: Iterable[str]) -> list[str]:
    ordered = sorted(set(paths), key=lambda p: (p.count("/"), len(p), p))
    kept: list[str] = []
    for p in ordered:
        if any(_is_under(p, anc) for anc in kept):
            continue
        kept.append(p)
    return kept


def parse_hazardous_mounts(mountinfo_text: str, extra_isolate: Iterable[str] = ()) -> list[str]:
    """Return sorted hazardous mountpoint paths from /proc/self/mountinfo plus extras."""
    found: set[str] = set()
    for line in (mountinfo_text or "").splitlines():
        if " - " not in line:
            continue
        pre, post = line.split(" - ", 1)
        pre_fields = pre.split()
        post_fields = post.split()
        if len(pre_fields) < 5 or not post_fields:
            continue
        fstype = post_fields[0].lower()
        if not _is_hazardous_fstype(fstype):
            continue
        raw_mp = _unescape_mountinfo(pre_fields[4])
        if "\x00" in raw_mp:
            continue
        mp = _norm_abs(raw_mp)
        if mp == "/" or mp in PROTECTED_SYSTEM_ROOTS or _is_under(mp, "/proc") or _is_under(mp, "/dev"):
            continue
        found.add(mp)
    for raw in extra_isolate:
        text = str(raw).strip()
        if not text or "\x00" in text:
            continue
        mp = _norm_abs(text)
        if mp == "/" or mp in PROTECTED_SYSTEM_ROOTS or _is_under(mp, "/proc") or _is_under(mp, "/dev"):
            continue
        found.add(mp)
    return sorted(found)


def linux_userns_probe_mount_args() -> list[str]:
    """Minimal bwrap root mounts for userns probing; never touches /media, /mnt, or /home."""
    if not sys.platform.startswith("linux"):
        return [
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/sbin", "/sbin",
            "--ro-bind", "/etc", "/etc",
            "--ro-bind", "/opt", "/opt",
            "--ro-bind", "/usr", "/usr",
            "--proc", "/proc",
            "--dev", "/dev",
        ]
    hazardous = parse_hazardous_mounts(_default_read_mountinfo())
    args: list[str] = []
    for entry in ("bin", "etc", "lib", "lib32", "lib64", "libx32", "opt", "sbin", "usr"):
        p = f"/{entry}"
        if entry == "opt" and any(_is_under(h, "/opt") for h in hazardous):
            continue
        if os.path.islink(p):
            try:
                target = os.readlink(p)
            except OSError:
                continue
            if target:
                args += ["--symlink", target, p]
        elif os.path.isdir(p):
            args += ["--ro-bind", p, p]
    args += ["--proc", "/proc", "--dev", "/dev"]
    return args


def linux_root_mount_plan(
    keep_paths: Iterable[str | os.PathLike[str]] = (),
    *,
    writable_paths: Iterable[str | os.PathLike[str]] = (),
    mountinfo_text: str | None = None,
    host_root: str | os.PathLike[str] = "/",
    extra_isolate: Iterable[str] = (),
) -> tuple[list[str], list[str]]:
    """Build bwrap root mount args and deferred ``--remount-ro`` args (locking ``/`` RO last).

    Never emits ``--ro-bind / /`` and never calls ``lstat``/``listdir`` on isolated
    mountpoints (such as stale autofs, nfs, or fuse.sshfs mounts).
    """
    raw_hr = str(host_root)
    is_fake = raw_hr not in ("/", "")
    hr = os.path.realpath(raw_hr) if is_fake else "/"
    raw_mountinfo = _default_read_mountinfo() if mountinfo_text is None else mountinfo_text
    env_extra = [x for x in os.environ.get(ISOLATE_MOUNTS_ENV, "").split(os.pathsep) if x.strip()]
    hazardous_set: set[str] = set(parse_hazardous_mounts(raw_mountinfo, (*extra_isolate, *env_extra)))
    isolated_set: set[str] = set(ALWAYS_ISOLATED_MOUNTS) | hazardous_set

    def to_host(vpath: str) -> str:
        if not is_fake:
            return vpath
        if vpath == "/":
            return hr
        return os.path.join(hr, *vpath.lstrip("/").split("/"))

    def to_vpath(path: str | os.PathLike[str]) -> str:
        raw_p = str(path)
        if is_fake:
            p = os.path.normpath(raw_p)
            if not _is_under_host(p, hr):
                p = os.path.realpath(raw_p)
            if _is_under_host(p, hr):
                rel = os.path.relpath(p, hr)
                return "/" if rel == "." else _norm_abs(rel.replace(os.sep, "/"))
        return _norm_abs(raw_p.replace("\\", "/") if os.name == "nt" else raw_p)

    keep_vpaths = sorted({to_vpath(p) for p in keep_paths if to_vpath(p) != "/"})
    all_writable_vset = {to_vpath(p) for p in writable_paths}
    root_writable = "/" in all_writable_vset
    writable_vset = all_writable_vset - {"/"}

    if not sys.platform.startswith("linux") and not is_fake:
        mount_args = [
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/sbin", "/sbin",
            "--ro-bind", "/etc", "/etc",
            "--ro-bind", "/home", "/home",
            "--ro-bind", "/opt", "/opt",
            "--ro-bind", "/srv", "/srv",
            "--ro-bind", "/sys", "/sys",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/var", "/var",
            "--tmpfs", "/media",
            "--tmpfs", "/mnt",
            "--tmpfs", "/run",
            "--proc", "/proc",
            "--dev", "/dev",
        ]
        nested_ro = _prune_nested_ro(
            iso for iso in isolated_set if iso not in writable_vset
            for wr in writable_vset if iso != wr and _is_under(iso, wr)
        )
        static_haz = _prune_nested_ro(
            h for h in hazardous_set
            if not any(_is_under(h, b) for b in ("/media", "/mnt", "/run"))
            and not any(_is_under(h, wr) for wr in writable_vset)
        )
        base_ro = [p for p in ("/run", "/mnt", "/media") if not any(_is_under(p, wr) for wr in writable_vset)]
        remount_ro_args = [tok for p in (*nested_ro, *static_haz) for tok in ("--tmpfs", p, "--remount-ro", p)]
        remount_ro_args += [tok for p in base_ro for tok in ("--remount-ro", p)]
        if not root_writable:
            remount_ro_args.extend(["--remount-ro", "/"])
        return mount_args, remount_ro_args

    def has_isolated_descendant(vpath: str) -> bool:
        return any(iso != vpath and _is_under(iso, vpath) for iso in isolated_set)

    def is_keep_ancestor(vpath: str) -> bool:
        return any(kp != vpath and _is_under(kp, vpath) for kp in keep_vpaths)

    mount_args: list[str] = []
    remount_ro_paths: list[str] = []

    def isolate(vpath: str) -> None:
        mount_args.extend(["--tmpfs", vpath])
        remount_ro_paths.append(vpath)

    def emit_dir(vpath: str, depth: int) -> None:
        if vpath in isolated_set:
            isolate(vpath)
            return
        if vpath in writable_vset:
            isolate(vpath)
            return
        if not has_isolated_descendant(vpath):
            mount_args.extend(["--ro-bind", to_host(vpath), vpath])
            return
        max_depth = 8 if is_keep_ancestor(vpath) else 3
        if depth >= max_depth:
            isolate(vpath)
            return
        isolate(vpath)
        try:
            entries = sorted(os.listdir(to_host(vpath)))
        except OSError:
            return
        for name in entries:
            cv = f"{vpath.rstrip('/')}/{name}"
            if cv in isolated_set:
                isolate(cv)
                continue
            try:
                st = os.lstat(to_host(cv))
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(to_host(cv))
                except OSError:
                    continue
                if target:
                    mount_args.extend(["--symlink", target, cv])
            elif stat.S_ISDIR(st.st_mode):
                emit_dir(cv, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                mount_args.extend(["--ro-bind", to_host(cv), cv])

    try:
        top_entries = sorted(os.listdir(to_host("/")))
    except OSError as exc:
        raise SandboxError(SANDBOX_BAD_ROOT, f"cannot list root directory: {exc}") from None

    for entry in top_entries:
        if entry in SKIPPED_ROOT_ENTRIES:
            continue
        vpath = f"/{entry}"
        if vpath in isolated_set:
            isolate(vpath)
            continue
        try:
            st = os.lstat(to_host(vpath))
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(to_host(vpath))
            except OSError:
                continue
            if target:
                mount_args.extend(["--symlink", target, vpath])
        elif stat.S_ISDIR(st.st_mode):
            emit_dir(vpath, 0)
        elif stat.S_ISREG(st.st_mode):
            mount_args.extend(["--ro-bind", to_host(vpath), vpath])

    # Preserve /etc/resolv.conf symlink target only under /run and never into a hazardous mount.
    resolv_host = to_host("/etc/resolv.conf")
    try:
        if os.path.islink(resolv_host):
            raw_target = os.readlink(resolv_host)
            vtarget = (
                _norm_abs(raw_target)
                if raw_target.startswith("/")
                else _norm_abs(posixpath.join("/etc", raw_target))
            )
            if _is_under(vtarget, "/run") and not any(_is_under(vtarget, h) for h in hazardous_set):
                mount_args.extend(["--ro-bind-try", to_host(vtarget), vtarget])
    except OSError:
        pass

    mount_args.extend(["--proc", "/proc", "--dev", "/dev"])
    nested_ro = _prune_nested_ro(
        iso for iso in isolated_set if iso not in writable_vset
        for wr in writable_vset if iso != wr and _is_under(iso, wr)
    )
    nested_ro_set = set(nested_ro)
    unique_ro = sorted(
        {
            p for p in remount_ro_paths
            if not any(_is_under(p, wr) for wr in writable_vset)
            and p not in nested_ro_set
        },
        key=lambda p: (-p.count("/"), -len(p), p),
    )
    remount_ro_args = [tok for p in nested_ro for tok in ("--tmpfs", p, "--remount-ro", p)]
    remount_ro_args += [tok for p in unique_ro for tok in ("--remount-ro", p)]
    if not root_writable:
        remount_ro_args.extend(["--remount-ro", "/"])
    return mount_args, remount_ro_args


def _default_userns_probe(bwrap: str) -> bool:
    """True when bwrap can create a user namespace on this host."""
    try:
        proc = subprocess.run(
            [bwrap, "--unshare-user", *linux_userns_probe_mount_args(), "--", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _inside(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == r or r in path.parents for r in roots)


def _sbpl_quote(path: str) -> str:
    if any(ch in path for ch in ('"', "\\", "\n", "\r", "\x00")):
        raise SandboxError(SANDBOX_BAD_ROOT, "path contains characters unsafe for SBPL")
    return f'"{path}"'


class SandboxProfileRunner:
    """Build and launch OS-confined worker processes. Never runs unsandboxed."""

    def __init__(
        self,
        allowed_roots: Sequence[str | os.PathLike[str]],
        *,
        network: bool = False,
        expose_localhost_ports: bool = False,
        egress_proxy: str | None = None,
        platform: str | None = None,
        which: Callable[[str], str | None] = shutil.which,
        read_text: Callable[[str], str | None] = _default_read_text,
        popen: Callable[..., Any] = subprocess.Popen,
        userns_probe: Callable[[str], bool] = _default_userns_probe,
        read_mountinfo: Callable[[], str] = _default_read_mountinfo,
        host_root: str | os.PathLike[str] = "/",
        spawn_timeout_s: float = 10.0,
    ) -> None:
        if not allowed_roots:
            raise SandboxError(SANDBOX_BAD_ROOT, "at least one allowed root is required")
        roots: list[Path] = []
        for raw in allowed_roots:
            p = Path(raw).resolve()
            if not p.is_dir():
                raise SandboxError(SANDBOX_BAD_ROOT, f"allowed root is not a directory: {p.name}")
            roots.append(p)
        self.allowed_roots = tuple(roots)
        self.network = bool(network)
        self.expose_localhost_ports = bool(expose_localhost_ports)
        if self.expose_localhost_ports:
            raise SandboxError("EXPOSE_LOCALHOST_PORTS_DENIED", "expose_localhost_ports defaults false and cannot be enabled")
        if egress_proxy:
            raise SandboxError("EGRESS_PROXY_UNSUPPORTED", "requested egress proxy is unsupported")
        self.platform = platform or sys.platform
        self._which = which
        self._read_text = read_text
        self._popen = popen
        self._userns_probe = userns_probe
        self._read_mountinfo = read_mountinfo
        raw_hr = str(host_root)
        self._host_root = os.path.realpath(raw_hr) if raw_hr not in ("/", "") else "/"
        self.spawn_timeout_s = float(spawn_timeout_s)
        from core.render_worker_supervisor import RenderWorkerGroupSupervisor

        self.render_supervisor = RenderWorkerGroupSupervisor(popen=self._popen)

    # ---- carveouts -------------------------------------------------------------------------
    def carveouts(self) -> list[Path]:
        """Canonicalised existing carveouts; refuses symlinks resolving outside allowed_roots."""
        out: list[Path] = []
        for root in self.allowed_roots:
            for name in CARVEOUT_NAMES:
                p = root / name
                if not os.path.lexists(p):
                    continue
                resolved = p.resolve()
                if not _inside(resolved, self.allowed_roots):
                    raise SandboxError(
                        SANDBOX_CARVEOUT_ESCAPE, f"{name} under a writable root resolves outside allowed_roots"
                    )
                if resolved not in out:
                    out.append(resolved)
        return out

    def carveout_targets(self) -> list[Path]:
        """All carveout paths (existing or not) used by deny-list profiles (Seatbelt)."""
        existing = self.carveouts()
        out = list(existing)
        for root in self.allowed_roots:
            for name in CARVEOUT_NAMES:
                p = root / name
                if not os.path.lexists(p) and p not in out:
                    out.append(p)
        return out

    # ---- Linux -----------------------------------------------------------------------------
    def doctor(self) -> dict[str, Any]:
        """Non-raising diagnostic for `chaos doctor`."""
        diag: dict[str, Any] = {"platform": self.platform, "ok": True, "code": None, "remediation": ""}
        try:
            if self.platform.startswith("linux"):
                self.preflight_linux()
            elif self.platform == "darwin":
                if not self._which("sandbox-exec"):
                    raise SandboxError(SANDBOX_UNAVAILABLE, "sandbox-exec not found")
            self.carveouts()
        except SandboxError as exc:
            diag.update(ok=False, code=exc.code, detail=exc.detail, remediation=exc.remediation)
        return diag

    def preflight_linux(self) -> str:
        bwrap = self._which("bwrap")
        if not bwrap:
            raise SandboxError(
                SANDBOX_UNAVAILABLE,
                "bubblewrap (bwrap) not installed",
                "Install bubblewrap (e.g. 'sudo apt install bubblewrap'); workers never run unsandboxed.",
            )
        flag = (self._read_text(USERNS_SYSCTL) or "").strip()
        if flag == "1" and not self._userns_probe(bwrap):
            raise SandboxError(SANDBOX_USERNS_RESTRICTED, "unprivileged userns restricted by AppArmor", USERNS_REMEDIATION)
        return bwrap

    def _to_virtual_path(self, path: str | os.PathLike[str]) -> str:
        raw_p = str(path)
        if self._host_root != "/":
            p = os.path.normpath(raw_p)
            if not _is_under_host(p, self._host_root):
                p = os.path.realpath(raw_p)
            if _is_under_host(p, self._host_root):
                rel = os.path.relpath(p, self._host_root)
                return "/" if rel == "." else _norm_abs(rel.replace(os.sep, "/"))
        return raw_p

    def bwrap_argv(self, cmd: Sequence[str], *, bwrap: str = "bwrap") -> list[str]:
        if not cmd:
            raise SandboxError(SANDBOX_BAD_ROOT, "empty command")
        mount_args, remount_ro_args = linux_root_mount_plan(
            self.allowed_roots,
            writable_paths=self.allowed_roots,
            mountinfo_text=self._read_mountinfo(),
            host_root=self._host_root,
        )
        argv = [
            bwrap,
            "--die-with-parent",
            "--unshare-pid",
            "--new-session",
            *mount_args,
            "--tmpfs", "/tmp",
        ]
        if not self.network:
            argv.append("--unshare-net")
        for root in self.allowed_roots:
            argv += ["--bind", str(root), self._to_virtual_path(root)]
        for carve in self.carveouts():
            argv += ["--ro-bind", str(carve), self._to_virtual_path(carve)]
        argv += remount_ro_args
        return argv + ["--", *[str(c) for c in cmd]]

    # ---- macOS -----------------------------------------------------------------------------
    def seatbelt_profile(self) -> str:
        allow_terms = []
        for root in self.allowed_roots:
            nots = " ".join(
                f"(require-not (subpath {_sbpl_quote(str(c))}))"
                for c in self.carveout_targets()
                if _inside(c, [root])
            )
            allow_terms.append(f"(require-all (subpath {_sbpl_quote(str(root))}) {nots})")
        lines = [
            "(version 1)",
            "(deny default)",
            "(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)",
            "(allow file-read*)",
            '(allow file-write* (literal "/dev/null"))',
            "(allow file-write*",
            *[f"  {t}" for t in allow_terms],
            ")",
        ]
        for carve in self.carveout_targets():
            lines.append(f"(deny file-write* (subpath {_sbpl_quote(str(carve))}))")
        lines.append("(allow network*)" if self.network else "(deny network*)")
        return "\n".join(lines) + "\n"

    def seatbelt_write_allowed(self, path: str | os.PathLike[str]) -> bool:
        """Pure-Python evaluation of the generated Seatbelt write policy (for tests/doctor)."""
        p = Path(os.path.abspath(path))
        try:
            p = p.resolve()
        except OSError:
            pass
        if not _inside(p, self.allowed_roots):
            return False
        return not any(_inside(p, [c]) for c in self.carveout_targets())

    # ---- Windows ---------------------------------------------------------------------------
    def windows_plan(self, cmd: Sequence[str]) -> dict[str, Any]:
        shell = self._which("pwsh.exe") or self._which("pwsh")
        return {
            "job_object": {"limit_flags": ["JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"], "assign_before_resume": True},
            "spawner": {"dedicated_thread": True, "timeout_s": self.spawn_timeout_s},
            "creation_flags": ["CREATE_SUSPENDED", "CREATE_NEW_PROCESS_GROUP", "CREATE_NO_WINDOW"],
            "shell": shell or "powershell.exe",
            "shell_warning": None if shell else "PowerShell 7 (pwsh.exe) not found; Windows PowerShell 5.1 is degraded",
            "icacls": False,
            "integrity_level_change": False,
            "argv": [str(c) for c in cmd],
            "writable_roots": [str(r) for r in self.allowed_roots],
            "readonly_carveouts": [str(c) for c in self.carveouts()],
        }

    def _spawn_windows(self, cmd: Sequence[str], **kwargs: Any) -> Any:
        if os.name != "nt":
            raise SandboxError(SANDBOX_UNAVAILABLE, "Win32 Job Object spawning requires Windows")
        result: dict[str, Any] = {}

        def _worker() -> None:
            try:
                flags = 0x00000004 | 0x00000200 | 0x08000000  # SUSPENDED | NEW_PROCESS_GROUP | NO_WINDOW
                proc = self._popen(list(cmd), creationflags=flags, **kwargs)
                job = _win32_job_kill_on_close(proc)
                result["proc"], result["job"] = proc, job
            except BaseException as exc:  # surfaced below as typed error
                result["error"] = exc

        t = threading.Thread(target=_worker, name="chaos-win-spawner", daemon=True)
        t.start()
        t.join(self.spawn_timeout_s)
        if t.is_alive():
            raise SandboxError(SANDBOX_SPAWN_TIMEOUT, "CreateProcess exceeded bounded spawner timeout")
        if "error" in result:
            raise SandboxError(SANDBOX_UNAVAILABLE, f"Job Object spawn failed: {type(result['error']).__name__}")
        proc = result["proc"]
        proc._chaos_job = result["job"]  # keep handle alive: closing it kills the tree
        return proc

    # ---- launch ----------------------------------------------------------------------------
    def build(self, cmd: Sequence[str]) -> dict[str, Any]:
        if self.platform.startswith("linux"):
            return {"kind": "bwrap", "argv": self.bwrap_argv(cmd, bwrap=self.preflight_linux())}
        if self.platform == "darwin":
            exe = self._which("sandbox-exec")
            if not exe:
                raise SandboxError(SANDBOX_UNAVAILABLE, "sandbox-exec not found")
            return {"kind": "seatbelt", "argv": [exe, "-p", self.seatbelt_profile(), *[str(c) for c in cmd]]}
        if self.platform in ("win32", "cygwin"):
            return {"kind": "win32-job", "plan": self.windows_plan(cmd)}
        raise SandboxError(SANDBOX_UNAVAILABLE, f"no sandbox backend for {self.platform}")

    def spawn(self, cmd: Sequence[str], **kwargs: Any) -> Any:
        spec = self.build(cmd)
        kwargs.pop("shell", None)
        caller_env = kwargs.get("env") if isinstance(kwargs.get("env"), dict) else {}
        # Kernel sandbox egress uses only the local allowlist bridge on 127.0.0.1:3128.
        allowed_bridge = {"http://127.0.0.1:3128"}
        for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            proxy = str(caller_env.get(proxy_key) or "").strip()
            if proxy and proxy not in allowed_bridge:
                raise SandboxError("EGRESS_PROXY_UNSUPPORTED", "requested egress proxy is unsupported")
        env = dict(kwargs.get("env") or os.environ)
        env["DISABLE_TELEMETRY"] = "true"
        env["DO_NOT_TRACK"] = "1"
        try:
            from core.lsp_worker_lifecycle import lsp_launch_env

            env = lsp_launch_env(env)
        except ImportError:
            env["BROWSER"] = "none"
        kwargs["env"] = env
        kwargs.pop("start_new_session", None)
        try:
            from core.host_gateway_egress import deny_host_gateway_egress
        except ImportError:
            deny_host_gateway_egress = None  # type: ignore[assignment]
        if deny_host_gateway_egress is not None:
            for token in list(cmd) + list(spec.get("argv") or []):
                text = str(token)
                if not text:
                    continue
                decision = deny_host_gateway_egress(text)
                if not decision.get("ok"):
                    raise SandboxError(str(decision.get("error_code") or "DENY_HOST_GATEWAY"), text)
        try:
            from security.egress_url_classifier import classify_egress_url
        except ImportError as exc:
            raise SandboxError("EGRESS_URL_BLOCKED", "egress classifier unavailable") from exc
        for token in list(cmd) + list(spec.get("argv") or []):
            text = str(token)
            if "://" not in text:
                continue
            decision = classify_egress_url(
                text,
                allow_loopback=False,
                resolver=lambda _name: [],
            )
            # Hostname DNS pin is enforced by classify_egress_url callers that opt in.
            # Sandbox spawn still fail-closes IP literals, metadata hosts, and local names.
            if decision.get("reason") == "dns_empty":
                continue
            if not decision.get("ok"):
                raise SandboxError(str(decision.get("error_code") or "EGRESS_URL_BLOCKED"), text)
        try:
            from security.opaque_secret_placeholder import substitute_placeholders
        except ImportError:
            substitute_placeholders = None  # type: ignore[assignment]
        secrets_map = getattr(self, "placeholder_secrets", None)
        if substitute_placeholders is not None and isinstance(secrets_map, dict) and secrets_map:
            env = dict(kwargs.get("env") or {})
            kwargs["env"] = {k: substitute_placeholders(str(v), secrets_map) for k, v in env.items()}
        if spec["kind"] == "win32-job":
            return self._spawn_windows(spec["plan"]["argv"], **kwargs)
        try:
            env = kwargs.pop("env", None)
            return self.render_supervisor.spawn(spec["argv"], env=env, **kwargs)
        except OSError as exc:
            raise SandboxError(SANDBOX_UNAVAILABLE, f"sandbox launch failed: {exc.strerror or exc}") from None


def _win32_job_kill_on_close(proc: Any) -> Any:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BASIC(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
        ]

    class EXTENDED(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BASIC), ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObjectW")
    info = EXTENDED()
    info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        raise OSError(ctypes.get_last_error(), "SetInformationJobObject")
    handle = int(proc._handle)
    if not k32.AssignProcessToJobObject(job, handle):
        proc.kill()
        raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject")
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtResumeProcess(handle)
    return job


_URL_FORBIDDEN = re.compile(r"[\s$`;|&<>(){}\\'\"\x00-\x1f\x7f]")
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost")


def validate_browser_open_url(url: str) -> str:
    """Allow https:// URLs or http://127.0.0.1|localhost:<port>; reject shell metacharacters."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise SandboxError(BROWSER_URL_REJECTED, "empty or oversized URL")
    if _URL_FORBIDDEN.search(url):
        raise SandboxError(BROWSER_URL_REJECTED, "URL contains whitespace or shell metacharacters")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise SandboxError(BROWSER_URL_REJECTED, "malformed URL") from None
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise SandboxError(BROWSER_URL_REJECTED, "credentials in URL")
    if "%" in parts.netloc:
        raise SandboxError(BROWSER_URL_REJECTED, "percent-encoded or IPv6 zone host rejected")
    host = (parts.hostname or "").lower()
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and host in _LOOPBACK_HOSTS and port is not None and 0 < port < 65536:
        return url
    raise SandboxError(BROWSER_URL_REJECTED, "only https:// or http://127.0.0.1|localhost:<port> allowed")


def open_browser_url(
    url: str,
    *,
    platform: str | None = None,
    runner: Callable[..., Any] = subprocess.Popen,
) -> Any:
    """Launch the system browser without a shell after validating the URL."""
    safe = validate_browser_open_url(url)
    plat = platform or sys.platform
    if plat == "darwin":
        argv = ["open", safe]
    elif plat in ("win32", "cygwin"):
        argv = ["rundll32.exe", "url.dll,FileProtocolHandler", safe]
    else:
        argv = ["xdg-open", safe]
    return runner(argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
