#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
headed_terminal_launcher.py - Remote Headed ChaosTerminal Window Launcher (ADR-006 / #309).

Launches visible, interactive OS terminal windows (Linux, macOS, Windows) backed by tmux or a
POSIX PTY with strict `shell=False` scoped argv validation, `ready_marker` detection,
`initial_input` delivery, `GenerationEpochGuard` takeover fencing (`USER_TAKEOVER_EPOCH_REVOKED`),
and `systemd`-preserving launch/input policy (the launcher never invokes or signals `systemd`
units and rejects forbidden unit-control invocations in argv, shell `-c` payloads, and inputs;
host-level OS MAC/user permissions still provide the ultimate enforcement boundary once an
interactive user shell is open).

Pure stdlib. Zero interactive `input()`, zero outbound network calls, zero PII.
"""

from __future__ import annotations

import base64
import hashlib
import os
import platform
import pty
import re
import select
import shutil
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from security.chaos_crypto import GenerationEpochGuard

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
PRESERVES_SYSTEMD: bool = True

MAX_CAPTURE_LINES: int = 500
MAX_BUFFER_CHARS: int = 131_072
MAX_INPUT_CHARS: int = 16_384
MAX_ARGV_LEN: int = 64
MAX_CLOSED_SESSIONS: int = 64

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_SAFE_TITLE_RE = re.compile(r"^[A-Za-z0-9 _.:/()\[\]-]{1,80}$")
_WIN_SHELL_METACHAR_RE = re.compile(r"[;|&$`%\r\n<>()^!]")

# Binaries that must never be invoked via headed terminal launcher (preserves systemd & host safety).
FORBIDDEN_BINARIES: frozenset[str] = frozenset({
    "systemctl",
    "service",
    "launchctl",
    "init",
    "telinit",
    "shutdown",
    "reboot",
    "poweroff",
    "halt",
    "killall",
    "pkill",
    "sudo",
    "su",
    "doas",
    "mkfs",
    "fdisk",
    "parted",
    "dd",
})

_FORBIDDEN_UNIT_CONTROL_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:systemctl|service|launchctl|telinit|shutdown|reboot|poweroff|halt)(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)
_SHELL_EXEC_FLAGS: frozenset[str] = frozenset({
    "-c",
    "-lc",
    "-ic",
    "-ec",
    "-xc",
    "-ce",
    "/c",
    "/k",
    "-command",
    "--command",
    "-encodedcommand",
    "-enc",
})
_EXACT_GENERIC_EXEC_FLAGS: frozenset[str] = frozenset({
    "-command",
    "--command",
    "-encodedcommand",
    "-enc",
})
_INTERPRETER_EXEC_FLAGS: frozenset[str] = frozenset({"-c", "-e"})
_INTERPRETER_BASENAMES: frozenset[str] = frozenset({
    "python",
    "python3",
    "python.exe",
    "py",
    "py.exe",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "osascript",
})
_POSIX_SHELL_BASENAMES: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "mksh",
    "fish",
    "csh",
    "tcsh",
    "busybox",
})
_CMD_BASENAMES: frozenset[str] = frozenset({"cmd", "cmd.exe"})
_POWERSHELL_BASENAMES: frozenset[str] = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_POSIX_SHORT_FLAG_CLUSTER_RE = re.compile(r"^-[A-Za-z]{1,16}$")
_POSIX_ATTACHED_C_RE = re.compile(r"^-[A-Za-z]*?c(.+)$")
_WS_STRIP_RE = re.compile(r"\s+")
_SHELL_INLINE_EXEC_PREFIXES: tuple[str, ...] = ("--command=", "-command=", "-encodedcommand=", "-enc=")


def _classify_powershell_flag(arg: str) -> tuple[bool, bool, str | None]:
    """Return (is_exec_flag, is_encoded, inline_script_or_None) for PowerShell prefix/separator flags."""
    if not arg or arg[0] not in ("-", "/"):
        return False, False, None
    body = arg[1:]
    sep_idx = -1
    for sep in (":", "="):
        i = body.find(sep)
        if i != -1 and (sep_idx == -1 or i < sep_idx):
            sep_idx = i
    flag_name = (body[:sep_idx] if sep_idx != -1 else body).lower()
    inline = body[sep_idx + 1 :] if sep_idx != -1 else None
    if not flag_name:
        return False, False, None
    if flag_name in ("e", "ec") or (len(flag_name) >= 2 and "encodedcommand".startswith(flag_name)):
        return True, True, inline
    if flag_name == "c" or (len(flag_name) >= 2 and "command".startswith(flag_name)):
        return True, False, inline
    return False, False, None


def _script_invokes_forbidden_unit_control(script_arg: str, *, allow_b64_decode: bool = False) -> bool:
    if _FORBIDDEN_UNIT_CONTROL_RE.search(script_arg):
        return True
    if allow_b64_decode:
        cleaned = _WS_STRIP_RE.sub("", script_arg)
        if cleaned and len(cleaned) <= 16_384:
            try:
                raw = base64.b64decode(cleaned, validate=True)
            except Exception:
                raw = b""
            if raw:
                for enc in ("utf-16-le", "utf-8"):
                    try:
                        decoded = raw.decode(enc)
                    except UnicodeDecodeError:
                        continue
                    if _FORBIDDEN_UNIT_CONTROL_RE.search(decoded):
                        return True
    return False

LINUX_EMULATORS: tuple[str, ...] = (
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "alacritty",
    "kitty",
    "wezterm",
    "x-terminal-emulator",
    "xterm",
)
MACOS_EMULATORS: tuple[str, ...] = (
    "Terminal",
    "iTerm",
    "alacritty",
    "kitty",
    "wezterm",
)
WINDOWS_EMULATORS: tuple[str, ...] = (
    "wt.exe",
    "powershell.exe",
    "cmd.exe",
)
ALL_KNOWN_EMULATORS: frozenset[str] = frozenset(LINUX_EMULATORS + MACOS_EMULATORS + WINDOWS_EMULATORS)


class HeadedTerminalError(RuntimeError):
    """Fail-closed error raised by HeadedTerminalLauncher."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_ctl_chars(text: str, *, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if code < 0x20 or code == 0x7F:
            return True
    return False


def detect_os_name() -> str:
    sys_name = platform.system().strip().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name.startswith("win"):
        return "windows"
    return "linux"


def validate_session_id(session_id: str | None) -> str:
    if session_id is None or not str(session_id).strip():
        return f"term-{uuid.uuid4().hex[:12]}"
    clean = str(session_id).strip()
    if not _SESSION_ID_RE.fullmatch(clean):
        raise HeadedTerminalError("INVALID_SESSION_ID", f"Invalid terminal session_id: {session_id!r}")
    return clean


def validate_scoped_argv(
    argv: Sequence[str] | None,
    *,
    allowed_binaries: frozenset[str] | None = None,
) -> list[str]:
    """Validate `shell=False` scoped argv; reject empty, control chars, or forbidden binaries."""
    if argv is None:
        return ["/bin/sh"] if detect_os_name() != "windows" else ["cmd.exe"]
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise HeadedTerminalError("INVALID_ARGV", "argv must be a non-empty sequence of strings (shell=False)")
    items = list(argv)
    if not items or len(items) > MAX_ARGV_LEN:
        raise HeadedTerminalError("INVALID_ARGV", f"argv length must be in 1..{MAX_ARGV_LEN}")
    out: list[str] = []
    for idx, raw in enumerate(items):
        if not isinstance(raw, str) or not raw or _has_ctl_chars(raw):
            raise HeadedTerminalError("INVALID_ARGV", f"argv[{idx}] must be a non-empty printable string")
        out.append(raw)
    base = Path(out[0]).name.lower()
    if base in FORBIDDEN_BINARIES or any(base.startswith(f"{fb}.") for fb in FORBIDDEN_BINARIES):
        raise HeadedTerminalError(
            "FORBIDDEN_BINARY",
            f"Binary {base!r} is forbidden by systemd-preserving terminal policy",
        )
    # Inspect shell -c / combined short flags (e.g. -ec, -euxc) / cmd /c / PowerShell prefixes & encoded payloads.
    is_posix_shell = base in _POSIX_SHELL_BASENAMES
    is_cmd_shell = base in _CMD_BASENAMES
    is_powershell = base in _POWERSHELL_BASENAMES
    for idx, arg in enumerate(out[1:], start=1):
        low_arg = arg.lower()
        # 1. PowerShell prefix flags (-e/-en/-enc/-enco/-ec/-encodedcommand, -c/-co/-command) with = or :
        if is_powershell:
            ps_exec, ps_enc, ps_inline = _classify_powershell_flag(arg)
            if ps_exec:
                if ps_inline is not None:
                    tail = ps_inline if ps_enc else " ".join([ps_inline, *out[idx + 1 :]])
                    if _script_invokes_forbidden_unit_control(tail, allow_b64_decode=ps_enc):
                        raise HeadedTerminalError(
                            "FORBIDDEN_BINARY",
                            "Shell command argument invokes a forbidden unit-control/system-control binary",
                        )
                    continue
                if idx + 1 < len(out):
                    script_idx = idx + 2 if (out[idx + 1] == "--" and idx + 2 < len(out)) else idx + 1
                    candidate_script = out[script_idx] if ps_enc else " ".join(out[script_idx:])
                    if _script_invokes_forbidden_unit_control(candidate_script, allow_b64_decode=ps_enc):
                        raise HeadedTerminalError(
                            "FORBIDDEN_BINARY",
                            "Shell command argument invokes a forbidden unit-control/system-control binary",
                        )
                continue

        # 2. Inline long flags (--command=, -command=, -encodedcommand=, -enc=)
        inline_script: str | None = None
        inline_encoded = False
        for pref in _SHELL_INLINE_EXEC_PREFIXES:
            if low_arg.startswith(pref):
                inline_script = arg[len(pref):]
                inline_encoded = pref in ("-encodedcommand=", "-enc=")
                break
        if inline_script is not None:
            if _script_invokes_forbidden_unit_control(inline_script, allow_b64_decode=inline_encoded):
                raise HeadedTerminalError(
                    "FORBIDDEN_BINARY",
                    "Shell command argument invokes a forbidden unit-control/system-control binary",
                )
            continue

        # 3. cmd.exe /c, /k (and inline /creboot, /kshutdown) concatenate all remaining tokens
        if is_cmd_shell and (low_arg.startswith("/c") or low_arg.startswith("/k")):
            if len(arg) > 2:
                combined_cmd = " ".join([arg[2:], *out[idx + 1 :]])
                if _script_invokes_forbidden_unit_control(combined_cmd):
                    raise HeadedTerminalError(
                        "FORBIDDEN_BINARY",
                        "Shell command argument invokes a forbidden unit-control/system-control binary",
                    )
                continue
            if idx + 1 < len(out) and _script_invokes_forbidden_unit_control(" ".join(out[idx + 1 :])):
                raise HeadedTerminalError(
                    "FORBIDDEN_BINARY",
                    "Shell command argument invokes a forbidden unit-control/system-control binary",
                )
            continue

        # 4. POSIX shells: combined short-flag clusters (-ec, -euxc, -ilc) & attached suffix (-c"...", -ecreboot)
        if is_posix_shell:
            matched_posix = False
            if _POSIX_SHORT_FLAG_CLUSTER_RE.fullmatch(arg) and "c" in arg[1:]:
                matched_posix = True
                if idx + 1 < len(out):
                    script_idx = idx + 2 if (out[idx + 1] == "--" and idx + 2 < len(out)) else idx + 1
                    if _script_invokes_forbidden_unit_control(out[script_idx]):
                        raise HeadedTerminalError(
                            "FORBIDDEN_BINARY",
                            "Shell command argument invokes a forbidden unit-control/system-control binary",
                        )
            m_att = _POSIX_ATTACHED_C_RE.fullmatch(arg)
            if m_att is not None:
                matched_posix = True
                if _script_invokes_forbidden_unit_control(m_att.group(1)):
                    raise HeadedTerminalError(
                        "FORBIDDEN_BINARY",
                        "Shell command argument invokes a forbidden unit-control/system-control binary",
                    )
            if matched_posix:
                continue

        # 5. Long command/encoded flags globally; -c/-e (including combined short flags like python3 -uc/-Oc/-c"...") scoped to known script interpreters
        is_interpreter = base in _INTERPRETER_BASENAMES or base.startswith(("python3.", "python2."))
        if is_interpreter:
            if _POSIX_SHORT_FLAG_CLUSTER_RE.fullmatch(arg) and ("c" in arg[1:] or "e" in arg[1:]):
                if idx + 1 < len(out):
                    script_idx = idx + 2 if (out[idx + 1] == "--" and idx + 2 < len(out)) else idx + 1
                    if _script_invokes_forbidden_unit_control(out[script_idx]):
                        raise HeadedTerminalError(
                            "FORBIDDEN_BINARY",
                            "Shell command argument invokes a forbidden unit-control/system-control binary",
                        )
            m_interp_att = _POSIX_ATTACHED_C_RE.fullmatch(arg)
            if m_interp_att is not None and _script_invokes_forbidden_unit_control(m_interp_att.group(1)):
                raise HeadedTerminalError(
                    "FORBIDDEN_BINARY",
                    "Shell command argument invokes a forbidden unit-control/system-control binary",
                )
        if low_arg in _EXACT_GENERIC_EXEC_FLAGS and idx + 1 < len(out):
            script_idx = idx + 2 if (out[idx + 1] == "--" and idx + 2 < len(out)) else idx + 1
            is_enc = low_arg in ("-encodedcommand", "-enc")
            if _script_invokes_forbidden_unit_control(out[script_idx], allow_b64_decode=is_enc):
                raise HeadedTerminalError(
                    "FORBIDDEN_BINARY",
                    "Shell command argument invokes a forbidden unit-control/system-control binary",
                )
    if allowed_binaries is not None and base not in allowed_binaries and out[0] not in allowed_binaries:
        raise HeadedTerminalError("BINARY_NOT_ALLOWLISTED", f"Binary {out[0]!r} not in allowed_binaries")
    return out


def _check_input_preserves_systemd(text: str) -> None:
    if _FORBIDDEN_UNIT_CONTROL_RE.search(text):
        raise HeadedTerminalError(
            "FORBIDDEN_SYSTEMD_MUTATION",
            "Terminal input blocked by systemd-preserving unit-control policy",
        )


def _sanitize_title(title: str) -> str:
    return title.strip() if isinstance(title, str) and _SAFE_TITLE_RE.fullmatch(title.strip()) else "ChaosTerminal"


def _build_tmux_session_name(session_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", session_id)[:24]
    digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:8]
    return f"cc_{safe}_{digest}"


def validate_cwd(cwd: str | Path | None, *, allowed_roots: Sequence[Path] = ()) -> str:
    target = Path(cwd).expanduser().resolve() if cwd else Path.cwd().resolve()
    if _has_ctl_chars(str(target)):
        raise HeadedTerminalError("INVALID_CWD", "cwd contains control characters")
    if allowed_roots:
        resolved_roots = [Path(r).expanduser().resolve() for r in allowed_roots]
        ok = False
        for root in resolved_roots:
            try:
                target.relative_to(root)
                ok = True
                break
            except ValueError:
                continue
        if not ok:
            raise HeadedTerminalError("CWD_OUTSIDE_WORKSPACE", f"cwd {target} is outside allowed workspace roots")
    return str(target)


def select_terminal_emulator(
    *,
    preferred: str | None = None,
    os_name: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> str:
    eff_os = (os_name or detect_os_name()).strip().lower()
    if eff_os not in ("linux", "macos", "windows"):
        raise HeadedTerminalError("UNSUPPORTED_OS", f"Unsupported OS: {eff_os!r}")
    candidates = (
        LINUX_EMULATORS
        if eff_os == "linux"
        else (MACOS_EMULATORS if eff_os == "macos" else WINDOWS_EMULATORS)
    )
    if preferred:
        clean = preferred.strip()
        if clean not in ALL_KNOWN_EMULATORS:
            raise HeadedTerminalError("UNSUPPORTED_EMULATOR", f"Unsupported terminal emulator: {preferred!r}")
        if eff_os == "macos" and clean in ("Terminal", "iTerm"):
            return clean
        if which_fn(clean):
            return clean
        raise HeadedTerminalError("EMULATOR_NOT_FOUND", f"Requested emulator {clean!r} not installed")
    for cand in candidates:
        if eff_os == "macos" and cand in ("Terminal", "iTerm"):
            return cand
        if which_fn(cand):
            return cand
    return "pty-headless"


def build_emulator_argv(
    *,
    emulator: str,
    inner_argv: Sequence[str],
    title: str = "ChaosTerminal",
    cwd: str | None = None,
    os_name: str | None = None,
) -> list[str]:
    """Build deterministic `shell=False` argv for a headed terminal emulator across Linux/macOS/Windows."""
    clean_title = _sanitize_title(title)
    cmd = list(inner_argv)
    if emulator == "gnome-terminal":
        base = ["gnome-terminal", f"--title={clean_title}"]
        if cwd:
            base.append(f"--working-directory={cwd}")
        return [*base, "--", *cmd]
    if emulator == "konsole":
        base = ["konsole", "--new-tab"]
        if cwd:
            base.extend(["--workdir", cwd])
        return [*base, "-e", *cmd]
    if emulator == "xfce4-terminal":
        base = ["xfce4-terminal", f"--title={clean_title}"]
        if cwd:
            base.append(f"--working-directory={cwd}")
        return [*base, "-x", *cmd]
    if emulator == "alacritty":
        base = ["alacritty", "--title", clean_title]
        if cwd:
            base.extend(["--working-directory", cwd])
        return [*base, "-e", *cmd]
    if emulator == "kitty":
        base = ["kitty", "--title", clean_title]
        if cwd:
            base.extend(["--directory", cwd])
        return [*base, "--", *cmd]
    if emulator == "wezterm":
        base = ["wezterm", "start"]
        if cwd:
            base.extend(["--cwd", cwd])
        return [*base, "--", *cmd]
    if emulator in ("xterm", "x-terminal-emulator"):
        return [emulator, "-T", clean_title, "-e", *cmd]
    if emulator in ("Terminal", "iTerm"):
        return ["open", "-a", emulator, "--args", *cmd]
    if emulator == "wt.exe":
        base = ["wt.exe", "--title", clean_title]
        if cwd:
            base.extend(["-d", cwd])
        return [*base, "--", *cmd]
    if emulator in ("powershell.exe", "cmd.exe"):
        for idx, tok in enumerate(cmd):
            if _WIN_SHELL_METACHAR_RE.search(tok):
                raise HeadedTerminalError(
                    "SHELL_METACHAR_FORBIDDEN",
                    f"Windows {emulator} argument[{idx}] contains forbidden shell metacharacters",
                )
        if emulator == "powershell.exe":
            return ["powershell.exe", "-NoProfile", "-NoExit", "-Command", "&", *cmd]
        return ["cmd.exe", "/K", *cmd]
    return cmd


@dataclass
class HeadedTerminalSession:
    session_id: str
    os_name: str
    emulator: str
    backend: str
    argv: list[str]
    launch_argv: list[str]
    cwd: str
    title: str
    ready_marker: str | None
    initial_input: str | None
    generation_epoch: int
    created_at_ms: int
    preserves_systemd: bool = True
    state: str = "running"
    pid: int | None = None
    tmux_session: str | None = None
    ready_marker_seen: bool = False
    initial_input_sent: bool = False
    output_buffer: str = ""
    input_history: list[str] = field(default_factory=list)
    _pty_master_fd: int | None = field(default=None, repr=False)
    _proc: subprocess.Popen[bytes] | None = field(default=None, repr=False)

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "os_name": self.os_name,
            "emulator": self.emulator,
            "backend": self.backend,
            "argv": list(self.argv),
            "launch_argv": list(self.launch_argv),
            "cwd": self.cwd,
            "title": self.title,
            "pid": self.pid,
            "tmux_session": self.tmux_session,
            "state": self.state,
            "ready_marker": self.ready_marker,
            "ready_marker_seen": self.ready_marker_seen,
            "initial_input_sent": self.initial_input_sent,
            "generation_epoch": self.generation_epoch,
            "created_at_ms": self.created_at_ms,
            "preserves_systemd": self.preserves_systemd,
            "shell": False,
        }


class HeadedTerminalLauncher:
    """Manages headed ChaosTerminal sessions with `shell=False`, PTY/tmux backing, and epoch fencing."""

    def __init__(
        self,
        *,
        epoch_guard: GenerationEpochGuard | None = None,
        allowed_workspace_roots: Sequence[Path | str] = (),
        allowed_binaries: frozenset[str] | None = None,
        which_fn: Callable[[str], str | None] = shutil.which,
        process_runner: Callable[[list[str], str, dict[str, Any]], dict[str, Any]] | None = None,
        os_name: str | None = None,
    ) -> None:
        self.epoch_guard = epoch_guard or GenerationEpochGuard()
        self.allowed_workspace_roots: tuple[Path, ...] = tuple(
            Path(r).expanduser().resolve() for r in allowed_workspace_roots
        )
        self.allowed_binaries = allowed_binaries
        self._which_fn = which_fn
        self._process_runner = process_runner
        self._os_name = (os_name or detect_os_name()).strip().lower()
        self._lock = threading.Lock()
        self._sessions: dict[str, HeadedTerminalSession] = {}

    @property
    def current_epoch(self) -> int:
        return int(self.epoch_guard.current())

    def _assert_epoch(self, generation_epoch: int | None) -> int:
        cur = self.current_epoch
        if generation_epoch is not None:
            if not _is_strict_int(generation_epoch) or generation_epoch != cur:
                raise HeadedTerminalError(
                    "USER_TAKEOVER_EPOCH_REVOKED",
                    f"Terminal command epoch {generation_epoch!r} != active epoch {cur}",
                )
        return cur

    def _drain_pty_locked(self, sess: HeadedTerminalSession, *, timeout_s: float = 0.02) -> None:
        fd = sess._pty_master_fd
        if fd is None:
            return
        deadline = time.monotonic() + max(0.0, timeout_s)
        chunks: list[bytes] = []
        while True:
            rem = max(0.0, deadline - time.monotonic())
            try:
                rlist, _, _ = select.select([fd], [], [], rem)
            except (OSError, ValueError):
                break
            if not rlist:
                break
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            if time.monotonic() >= deadline:
                break
        if chunks:
            text = b"".join(chunks).decode("utf-8", errors="replace")
            sess.output_buffer = (sess.output_buffer + text)[-MAX_BUFFER_CHARS:]
            if sess.ready_marker and sess.ready_marker in sess.output_buffer:
                sess.ready_marker_seen = True

    def launch_headed(
        self,
        *,
        session_id: str | None = None,
        argv: Sequence[str] | None = None,
        cwd: str | Path | None = None,
        emulator: str | None = None,
        title: str = "ChaosTerminal",
        ready_marker: str | None = None,
        initial_input: str | None = None,
        generation_epoch: int | None = None,
        backend: str = "auto",
        spawn: bool = True,
        ready_timeout_s: float = 0.25,
    ) -> dict[str, Any]:
        eff_epoch = self._assert_epoch(generation_epoch)
        sid = validate_session_id(session_id)
        clean_argv = validate_scoped_argv(argv, allowed_binaries=self.allowed_binaries)
        clean_cwd = validate_cwd(cwd, allowed_roots=self.allowed_workspace_roots)
        if ready_marker is not None and (not isinstance(ready_marker, str) or _has_ctl_chars(ready_marker)):
            raise HeadedTerminalError("INVALID_READY_MARKER", "ready_marker must be a printable string")
        if initial_input is not None:
            if (
                not isinstance(initial_input, str)
                or len(initial_input) > MAX_INPUT_CHARS
                or _has_ctl_chars(initial_input, allow_newlines=True)
            ):
                raise HeadedTerminalError("INVALID_INITIAL_INPUT", "initial_input invalid or exceeds size limit")
            _check_input_preserves_systemd(initial_input)

        clean_title = _sanitize_title(title)
        chosen_emu = select_terminal_emulator(
            preferred=emulator,
            os_name=self._os_name,
            which_fn=self._which_fn,
        )
        clean_backend = (backend or "auto").strip().lower()
        if clean_backend not in ("auto", "tmux", "pty", "direct"):
            raise HeadedTerminalError("INVALID_BACKEND", f"Unsupported terminal backend: {backend!r}")

        use_tmux = clean_backend == "tmux" or (
            clean_backend == "auto" and self._os_name != "windows" and bool(self._which_fn("tmux"))
        )
        tmux_name = _build_tmux_session_name(sid) if use_tmux else None
        if use_tmux and tmux_name:
            inner = ["tmux", "new-session", "-A", "-s", tmux_name, "--", *clean_argv]
            eff_backend = "tmux"
        elif clean_backend == "pty" or (clean_backend == "auto" and chosen_emu == "pty-headless" and self._os_name != "windows"):
            inner = clean_argv
            eff_backend = "pty"
        else:
            inner = clean_argv
            eff_backend = "direct"

        launch_argv = (
            build_emulator_argv(
                emulator=chosen_emu,
                inner_argv=inner,
                title=clean_title,
                cwd=clean_cwd,
                os_name=self._os_name,
            )
            if chosen_emu != "pty-headless"
            else list(inner)
        )

        with self._lock:
            self._prune_closed_sessions_locked()
            if sid in self._sessions and self._sessions[sid].state != "closed":
                raise HeadedTerminalError("SESSION_EXISTS", f"Terminal session {sid!r} is already active")
            sess = HeadedTerminalSession(
                session_id=sid,
                os_name=self._os_name,
                emulator=chosen_emu,
                backend=eff_backend,
                argv=clean_argv,
                launch_argv=launch_argv,
                cwd=clean_cwd,
                title=clean_title,
                ready_marker=ready_marker,
                initial_input=initial_input,
                generation_epoch=eff_epoch,
                created_at_ms=int(round(time.time() * 1000)),
                preserves_systemd=PRESERVES_SYSTEMD,
                tmux_session=tmux_name,
            )

            if spawn:
                if self._process_runner is not None:
                    res = self._process_runner(
                        launch_argv,
                        clean_cwd,
                        {
                            "action": "launch",
                            "session_id": sid,
                            "shell": False,
                            "emulator": chosen_emu,
                            "backend": eff_backend,
                            "ready_marker": ready_marker,
                            "preserves_systemd": True,
                        },
                    )
                    sess.pid = int(res["pid"]) if _is_strict_int(res.get("pid")) else None
                    initial_out = str(res.get("output") or "")
                    if initial_out:
                        sess.output_buffer = initial_out[-MAX_BUFFER_CHARS:]
                    if ready_marker is None or (ready_marker in sess.output_buffer) or bool(res.get("ready")):
                        sess.ready_marker_seen = True
                elif eff_backend == "pty" and self._os_name != "windows":
                    master_fd, slave_fd = pty.openpty()
                    try:
                        proc = subprocess.Popen(
                            clean_argv,
                            cwd=clean_cwd,
                            stdin=slave_fd,
                            stdout=slave_fd,
                            stderr=slave_fd,
                            shell=False,
                            start_new_session=True,
                            close_fds=True,
                        )
                    except Exception:
                        os.close(master_fd)
                        os.close(slave_fd)
                        raise
                    os.close(slave_fd)
                    sess._pty_master_fd = master_fd
                    sess._proc = proc
                    sess.pid = proc.pid
                    if ready_marker:
                        deadline = time.monotonic() + max(0.05, float(ready_timeout_s))
                        while time.monotonic() < deadline and not sess.ready_marker_seen:
                            self._drain_pty_locked(sess, timeout_s=0.05)
                    else:
                        self._drain_pty_locked(sess, timeout_s=0.05)
                        sess.ready_marker_seen = True
                else:
                    proc = subprocess.Popen(
                        launch_argv,
                        cwd=clean_cwd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                        start_new_session=(self._os_name != "windows"),
                    )
                    sess._proc = proc
                    sess.pid = proc.pid
                    sess.ready_marker_seen = ready_marker is None

            self._sessions[sid] = sess

        if initial_input is not None and (ready_marker is None or sess.ready_marker_seen):
            try:
                self.send_input(sid, initial_input, append_newline=True, generation_epoch=eff_epoch)
                with self._lock:
                    sess.initial_input_sent = True
            except Exception:
                try:
                    self.close_session(sid)
                except Exception:
                    pass
                raise

        return {
            "ok": True,
            "cmd": "terminal.launch_headed",
            "session": sess.to_state_dict(),
        }

    def _prune_closed_sessions_locked(self) -> None:
        closed = [
            (s.created_at_ms, sid)
            for sid, s in self._sessions.items()
            if s.state == "closed"
        ]
        if len(closed) > MAX_CLOSED_SESSIONS:
            closed.sort()
            for _, old_sid in closed[: len(closed) - MAX_CLOSED_SESSIONS]:
                self._sessions.pop(old_sid, None)

    def send_input(
        self,
        session_id: str,
        text: str,
        *,
        append_newline: bool = True,
        generation_epoch: int | None = None,
    ) -> dict[str, Any]:
        eff_epoch = self._assert_epoch(generation_epoch)
        if not isinstance(text, str) or len(text) > MAX_INPUT_CHARS or _has_ctl_chars(text, allow_newlines=True):
            raise HeadedTerminalError("INVALID_INPUT", "text must be a bounded string without raw control chars")
        _check_input_preserves_systemd(text)
        if not isinstance(append_newline, bool):
            raise HeadedTerminalError("INVALID_INPUT", "append_newline must be bool")
        payload = text + ("\n" if append_newline and not text.endswith("\n") else "")

        tmux_target: str | None = None
        runner_args: tuple[list[str], str] | None = None
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None or sess.state == "closed":
                raise HeadedTerminalError("SESSION_NOT_FOUND", f"No active terminal session {session_id!r}")
            if sess.generation_epoch != eff_epoch:
                raise HeadedTerminalError(
                    "USER_TAKEOVER_EPOCH_REVOKED",
                    f"Session epoch {sess.generation_epoch} != active epoch {eff_epoch}",
                )
            sess.input_history.append(payload)
            if self._process_runner is not None:
                runner_args = (list(sess.launch_argv), sess.cwd)
            elif sess._pty_master_fd is not None:
                os.write(sess._pty_master_fd, payload.encode("utf-8"))
                self._drain_pty_locked(sess, timeout_s=0.08)
            elif sess.backend == "tmux" and sess.tmux_session and self._which_fn("tmux"):
                tmux_target = sess.tmux_session

        if runner_args is not None and self._process_runner is not None:
            res = self._process_runner(
                runner_args[0],
                runner_args[1],
                {
                    "action": "send",
                    "session_id": session_id,
                    "text": payload,
                    "shell": False,
                    "preserves_systemd": True,
                },
            )
            extra_out = str(res.get("output") or "")
            if extra_out:
                with self._lock:
                    sess2 = self._sessions.get(session_id)
                    if sess2 is not None:
                        sess2.output_buffer = (sess2.output_buffer + extra_out)[-MAX_BUFFER_CHARS:]
                        if sess2.ready_marker and sess2.ready_marker in sess2.output_buffer:
                            sess2.ready_marker_seen = True
        elif tmux_target is not None:
            subprocess.run(
                ["tmux", "send-keys", "-t", tmux_target, "-l", "--", text],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5.0,
                check=False,
            )
            if append_newline:
                subprocess.run(
                    ["tmux", "send-keys", "-t", tmux_target, "Enter"],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )

        return {
            "ok": True,
            "cmd": "terminal.send",
            "session_id": session_id,
            "bytes_sent": len(payload.encode("utf-8")),
            "generation_epoch": eff_epoch,
            "preserves_systemd": PRESERVES_SYSTEMD,
        }

    def capture_output(self, session_id: str, *, max_lines: int = 120) -> dict[str, Any]:
        if not _is_strict_int(max_lines) or not (1 <= max_lines <= MAX_CAPTURE_LINES):
            raise HeadedTerminalError("INVALID_MAX_LINES", f"max_lines must be in 1..{MAX_CAPTURE_LINES}")
        tmux_target: str | None = None
        runner_args: tuple[list[str], str] | None = None
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                raise HeadedTerminalError("SESSION_NOT_FOUND", f"Unknown terminal session {session_id!r}")
            if self._process_runner is not None:
                runner_args = (list(sess.launch_argv), sess.cwd)
            elif sess._pty_master_fd is not None:
                self._drain_pty_locked(sess, timeout_s=0.08)
            elif sess.backend == "tmux" and sess.tmux_session and self._which_fn("tmux"):
                tmux_target = sess.tmux_session

        captured_text: str | None = None
        if runner_args is not None and self._process_runner is not None:
            res = self._process_runner(
                runner_args[0],
                runner_args[1],
                {
                    "action": "capture",
                    "session_id": session_id,
                    "max_lines": max_lines,
                    "shell": False,
                    "preserves_systemd": True,
                },
            )
            if isinstance(res.get("output"), str) and res["output"]:
                captured_text = res["output"]
        elif tmux_target is not None:
            proc = subprocess.run(
                ["tmux", "capture-pane", "-p", "-t", tmux_target, "-S", f"-{max_lines}"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if proc.returncode == 0:
                captured_text = proc.stdout or ""

        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                raise HeadedTerminalError("SESSION_NOT_FOUND", f"Unknown terminal session {session_id!r}")
            if captured_text is not None:
                sess.output_buffer = captured_text[-MAX_BUFFER_CHARS:]
            if sess.ready_marker and sess.ready_marker in sess.output_buffer:
                sess.ready_marker_seen = True
            lines = sess.output_buffer.splitlines()[-max_lines:]
            return {
                "ok": True,
                "cmd": "terminal.capture",
                "session_id": session_id,
                "state": sess.state,
                "lines": lines,
                "output": "\n".join(lines),
                "ready_marker": sess.ready_marker,
                "ready_marker_seen": sess.ready_marker_seen,
                "generation_epoch": sess.generation_epoch,
                "preserves_systemd": PRESERVES_SYSTEMD,
            }

    def get_state(self, session_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if session_id:
                sess = self._sessions.get(session_id)
                if sess is None:
                    raise HeadedTerminalError("SESSION_NOT_FOUND", f"Unknown terminal session {session_id!r}")
                if sess._proc is not None and sess.state != "closed" and sess._proc.poll() is not None:
                    sess.state = "exited"
                return {
                    "ok": True,
                    "cmd": "terminal.state",
                    "session": sess.to_state_dict(),
                    "preserves_systemd": PRESERVES_SYSTEMD,
                }
            sessions = []
            for sid in sorted(self._sessions.keys()):
                sess = self._sessions[sid]
                if sess._proc is not None and sess.state != "closed" and sess._proc.poll() is not None:
                    sess.state = "exited"
                sessions.append(sess.to_state_dict())
            return {
                "ok": True,
                "cmd": "terminal.state",
                "active_epoch": self.current_epoch,
                "sessions": sessions,
                "preserves_systemd": PRESERVES_SYSTEMD,
            }

    def close_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                raise HeadedTerminalError("SESSION_NOT_FOUND", f"Unknown terminal session {session_id!r}")
            if self._process_runner is not None:
                self._process_runner(
                    sess.launch_argv,
                    sess.cwd,
                    {
                        "action": "close",
                        "session_id": session_id,
                        "shell": False,
                        "preserves_systemd": True,
                    },
                )
            if sess._pty_master_fd is not None:
                try:
                    os.close(sess._pty_master_fd)
                except OSError:
                    pass
                sess._pty_master_fd = None
            if sess._proc is not None and sess._proc.poll() is None:
                try:
                    if self._os_name != "windows":
                        os.killpg(os.getpgid(sess._proc.pid), signal.SIGTERM)
                    else:
                        sess._proc.terminate()
                except OSError:
                    try:
                        sess._proc.terminate()
                    except OSError:
                        pass
                try:
                    sess._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    try:
                        if self._os_name != "windows":
                            os.killpg(os.getpgid(sess._proc.pid), signal.SIGKILL)
                        else:
                            sess._proc.kill()
                    except OSError:
                        try:
                            sess._proc.kill()
                        except OSError:
                            pass
                    try:
                        sess._proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
            sess.state = "closed"
            self._prune_closed_sessions_locked()
            return {
                "ok": True,
                "cmd": "terminal.close",
                "session_id": session_id,
                "state": "closed",
                "non_destructive_detach": True,
                "preserves_systemd": PRESERVES_SYSTEMD,
            }

    def dispatch(self, cmd: str, args: Mapping[str, Any] | None = None) -> dict[str, Any]:
        params = dict(args or {})
        clean_cmd = str(cmd or "").strip().lower()
        try:
            if clean_cmd == "terminal.launch_headed":
                raw_spawn = params.get("spawn", True)
                if not isinstance(raw_spawn, bool):
                    raise HeadedTerminalError("INVALID_INPUT", "spawn must be a boolean")
                raw_title = params.get("title", "ChaosTerminal")
                if raw_title is not None and not isinstance(raw_title, str):
                    raise HeadedTerminalError("INVALID_INPUT", "title must be a string")
                raw_backend = params.get("backend", "auto")
                if raw_backend is not None and not isinstance(raw_backend, str):
                    raise HeadedTerminalError("INVALID_INPUT", "backend must be a string")
                return self.launch_headed(
                    session_id=params.get("session_id"),
                    argv=params.get("argv"),
                    cwd=params.get("cwd"),
                    emulator=params.get("emulator"),
                    title=raw_title if raw_title is not None else "ChaosTerminal",
                    ready_marker=params.get("ready_marker"),
                    initial_input=params.get("initial_input"),
                    generation_epoch=params.get("generation_epoch"),
                    backend=raw_backend if raw_backend is not None else "auto",
                    spawn=raw_spawn,
                )
            if clean_cmd == "terminal.send":
                raw_sid = params.get("session_id")
                raw_text = params.get("text")
                raw_nl = params.get("append_newline", True)
                if not isinstance(raw_sid, str) or not raw_sid.strip():
                    raise HeadedTerminalError("INVALID_SESSION_ID", "session_id must be a non-empty string")
                if not isinstance(raw_text, str):
                    raise HeadedTerminalError("INVALID_INPUT", "text must be a string")
                if not isinstance(raw_nl, bool):
                    raise HeadedTerminalError("INVALID_INPUT", "append_newline must be a boolean")
                return self.send_input(
                    raw_sid,
                    raw_text,
                    append_newline=raw_nl,
                    generation_epoch=params.get("generation_epoch"),
                )
            if clean_cmd == "terminal.capture":
                raw_sid = params.get("session_id")
                if not isinstance(raw_sid, str) or not raw_sid.strip():
                    raise HeadedTerminalError("INVALID_SESSION_ID", "session_id must be a non-empty string")
                raw_max = params.get("max_lines", 120)
                if not _is_strict_int(raw_max):
                    raise HeadedTerminalError("INVALID_MAX_LINES", "max_lines must be a strict integer")
                return self.capture_output(raw_sid, max_lines=raw_max)
            if clean_cmd == "terminal.state":
                sid = params.get("session_id")
                if sid is not None and not isinstance(sid, str):
                    raise HeadedTerminalError("INVALID_SESSION_ID", "session_id must be a string")
                return self.get_state(sid if sid else None)
            if clean_cmd == "terminal.close":
                raw_sid = params.get("session_id")
                if not isinstance(raw_sid, str) or not raw_sid.strip():
                    raise HeadedTerminalError("INVALID_SESSION_ID", "session_id must be a non-empty string")
                return self.close_session(raw_sid)
            return {"ok": False, "error_code": "UNKNOWN_TERMINAL_CMD", "error": f"Unknown command {cmd!r}"}
        except HeadedTerminalError as exc:
            return {"ok": False, "error_code": exc.code, "error": str(exc)}
