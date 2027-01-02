# SPDX-License-Identifier: MIT
"""Headed tmux command-buffer guard, per-task session_id isolator, and GPU lease verifier.

Implements Wave VSR-AZ Phase-2 decisions for AutomatestHQ/chaos-control (ADR-VSR-AZ-005, ADR-VSR-AZ-006):
- Prevents silent ``tmux new-session`` command-line truncation when inline payloads exceed 1,500 B.
- Enforces ``backend="tmux"`` (``app.slice``, ``memory.high=max``) over ``backend="pty"``
  (512 MiB service cgroup) whenever heavy ML/audio/TTS synthesis or corpus curation runs on a
  shared GPU workstation.
- Enforces per-task ``session_id="sess-<task_id>"`` monotonic sequence isolation across concurrent
  Drive Queue submissions with thread-safe closed-session replay tombstones.
- Validates ``MAX_APPROVALS = 1`` workstation GPU training leases (<= 4,740 MiB peak VRAM),
  resident ``llama-server:18080`` pre-pause snapshot and automatic restore audit fields,
  canonical SHA-256 / HMAC-SHA256 receipt digests, and ``O_NOFOLLOW`` confined receipt reads.

Pure Python stdlib. Zero interactive ``input()``, zero outbound network calls, zero PII.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import stat
import sys
import threading
from typing import Any
import unicodedata
from urllib.parse import unquote

try:
    from core.version import APP_VERSION, APP_VERSION_CODE
except ModuleNotFoundError:  # pragma: no cover - standalone importlib load fallback
    APP_VERSION = "4.0.3"
    APP_VERSION_CODE = 38

MAX_TMUX_ARGV_UTF8_BYTES: int = 1500
MAX_TMUX_INLINE_ARGV_BYTES: int = MAX_TMUX_ARGV_UTF8_BYTES
MAX_PTY_ARGV_UTF8_BYTES: int = 16_384
MAX_ARGV_ITEMS: int = 64
MAX_CWD_UTF8_BYTES: int = 1024
MAX_WORKSTATION_VRAM_MIB: int = 4740
MAX_APPROVALS: int = 1
MAX_APPROVALS_BUDGET: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
MAX_PID: int = 4_194_304
MAX_SAFE_INT_BITS: int = 63
MAX_RECEIPT_BYTES: int = 16_384
MAX_TRACKED_SESSIONS: int = 1024
MAX_CLOSED_SESSIONS: int = 4096
MAX_DECODE_ROUNDS: int = 4

ALLOWED_HEADED_BACKENDS: frozenset[str] = frozenset({"tmux", "pty"})
RESERVED_SHARED_SESSION_IDS: frozenset[str] = frozenset({
    "default",
    "sess-default",
    "sess-shared",
    "sess-global",
    "sess-common",
    "sess-main",
})
FORBIDDEN_HEADED_BINARIES: frozenset[str] = frozenset({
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
_WRAPPER_BINARIES: frozenset[str] = frozenset({
    "env",
    "nohup",
    "nice",
    "stdbuf",
    "timeout",
    "time",
    "command",
    "exec",
    "setsid",
    "ionice",
    "chrt",
    "busybox",
    "xargs",
    "caffeinate",
    "taskset",
})
_WRAPPER_VALUE_FLAGS: Mapping[str, frozenset[str]] = {
    "env": frozenset({
        "-u",
        "--unset",
        "-C",
        "--chdir",
        "-S",
        "--split-string",
        "--block-signal",
        "--default-signal",
        "--ignore-signal",
    }),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata", "-p", "-P", "-u"}),
    "chrt": frozenset({"-p", "--pid"}),
    "xargs": frozenset({
        "-I",
        "-i",
        "-L",
        "-l",
        "-n",
        "-P",
        "-s",
        "-d",
        "-a",
        "-E",
        "-e",
        "--replace",
        "--max-lines",
        "--max-args",
        "--max-procs",
        "--max-chars",
        "--delimiter",
        "--arg-file",
        "--eof",
        "--process-slot-var",
    }),
    "taskset": frozenset({"-c", "--cpu-list", "-p", "--pid"}),
    "caffeinate": frozenset({"-t", "-w"}),
}
_POSIX_SHELL_BASENAMES: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
})
_CMD_BASENAMES: frozenset[str] = frozenset({"cmd"})
_POWERSHELL_BASENAMES: frozenset[str] = frozenset({"powershell", "pwsh"})
_INTERPRETER_BASENAMES: frozenset[str] = frozenset({
    "python",
    "python3",
    "py",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "osascript",
})
_INTERPRETER_SHORT_EXEC_FLAGS: Mapping[str, frozenset[str]] = {
    "python": frozenset({"c"}),
    "python3": frozenset({"c"}),
    "py": frozenset({"c"}),
    "perl": frozenset({"e", "E"}),
    "ruby": frozenset({"e"}),
    "node": frozenset({"e", "p"}),
    "nodejs": frozenset({"e", "p"}),
    "php": frozenset({"r", "R", "B", "E"}),
    "lua": frozenset({"e"}),
    "osascript": frozenset({"e"}),
}
_EXE_SUFFIXES: tuple[str, ...] = (".exe", ".cmd", ".bat", ".com", ".sh")
_SHELL_INLINE_EXEC_PREFIXES: tuple[str, ...] = (
    "--command=",
    "-command=",
    "--eval=",
    "--print=",
    "--run=",
    "--encodedcommand=",
    "-encodedcommand=",
    "-enc=",
)
_LONG_INLINE_EXEC_FLAGS: frozenset[str] = frozenset({
    "--command",
    "-command",
    "--eval",
    "--print",
    "--run",
})
_LONG_ENCODED_EXEC_FLAGS: frozenset[str] = frozenset({
    "--encodedcommand",
    "-encodedcommand",
    "-enc",
})

_RECEIPT_REQUIRED_KEYS: frozenset[str] = frozenset({
    "task_id",
    "session_id",
    "owner_approved",
    "approval_count",
    "peak_vram_mib",
    "resident_llm_paused_pid",
    "resident_llm_restored_ok",
})
_RECEIPT_ALLOWED_KEYS: frozenset[str] = _RECEIPT_REQUIRED_KEYS | frozenset({
    "receipt_sha256",
    "rollback_doc_verified",
})

_SAFE_TASK_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{3,119}\Z", re.ASCII)
_SAFE_TASK_SESSION_RE = re.compile(r"\Asess-[A-Za-z0-9][A-Za-z0-9._-]{3,119}\Z", re.ASCII)
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_JSON_FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INVISIBLE_FILLER_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180e\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)
_PATH_SPLIT_RE = re.compile(r"[/\\]+")
_BACKSLASH_ESCAPE_RE = re.compile(r"\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=", re.ASCII)
_TIMEOUT_DUR_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+)?[smhd]?\Z", re.ASCII)
_INT_TOKEN_RE = re.compile(r"\A[+-]?[0-9]+\Z", re.ASCII)
_HEX_OR_INT_MASK_RE = re.compile(r"\A(?:0[xX])?[0-9A-Fa-f]+\Z", re.ASCII)
_POSIX_SHORT_FLAG_CLUSTER_RE = re.compile(r"\A-[A-Za-z]{1,16}\Z", re.ASCII)
_PS_FLAG_SPLIT_RE = re.compile(r"\A[-/]([A-Za-z]+)(?:[:=](.*))?\Z", re.ASCII)
_WS_STRIP_RE = re.compile(r"\s+")
_SHELL_QUOTE_DEOBF_RE = re.compile(r"""['"\\]""")
_FORBIDDEN_PAYLOAD_BINARY_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:"
    r"mkfs(?:\.[A-Za-z0-9_+-]{1,16})?"
    r"|dd(?=\s+(?:if|of)=)"
    r"|(?:systemctl|service|launchctl|telinit|shutdown|reboot|poweroff|halt|"
    r"sudo|doas|killall|pkill|fdisk|parted)(?:\.(?:exe|cmd|bat|com|sh|bin|real|elf))?"
    r")"
    r"(?![A-Za-z0-9_.-])",
    re.IGNORECASE | re.ASCII,
)

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DARWIN_SYSTEM_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def _has_forbidden_chars(text: str, *, allow_json_ws: bool = False) -> bool:
    """Reject ASCII controls, C1 controls, Unicode Cf/Cc/Cs/Zl/Zp, surrogates, and invisible fillers."""
    if text.isascii():
        pattern = _ASCII_JSON_FORBIDDEN_CTRL_RE if allow_json_ws else _ASCII_CTRL_RE
        return bool(pattern.search(text))
    for ch in text:
        cp = ord(ch)
        if allow_json_ws and ch in ("\t", "\n", "\r"):
            continue
        if cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF:
            return True
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Zl", "Zp"):
            return True
    return bool(_INVISIBLE_FILLER_RE.search(text))


def _encode_strict_utf8(text: object, *, field_name: str, max_bytes: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{field_name} must be a string, got {type(text).__name__}")
    # O(1) length pre-check: UTF-8 encoding is always >= len(text) bytes.
    if max_bytes is not None and len(text) > max_bytes:
        raise ValueError(f"{field_name} length ({len(text)}) exceeds {max_bytes} B ceiling")
    if _has_forbidden_chars(text):
        raise ValueError(f"{field_name} contains forbidden control, format, or surrogate characters")
    try:
        encoded = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} is not valid UTF-8") from exc
    if max_bytes is not None and len(encoded) > max_bytes:
        raise ValueError(f"{field_name} size ({len(encoded)} B) exceeds {max_bytes} B ceiling")
    return encoded


def _strict_int(
    value: object,
    *,
    name: str,
    min_value: int | None = None,
    max_value: int | None = None,
    exc_type: type[Exception] = ValueError,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise exc_type(f"{name} must be an integer, got {type(value).__name__}")
    if value.bit_length() > MAX_SAFE_INT_BITS:
        raise exc_type(f"{name} exceeds {MAX_SAFE_INT_BITS}-bit integer bound")
    if min_value is not None and value < min_value:
        raise exc_type(f"{name} ({value}) must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise exc_type(f"{name} ({value}) must be <= {max_value}")
    return value


def _strict_bool(value: object, *, name: str, exc_type: type[Exception] = ValueError) -> bool:
    if not isinstance(value, bool):
        raise exc_type(f"{name} must be a boolean, got {type(value).__name__}")
    return value


def _decode_backslash_escapes_strict(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hex_val = match.group(1) or match.group(2) or match.group(3)
        if not hex_val:
            return match.group(0)
        cp = int(hex_val, 16)
        if cp < 0x20 or cp == 0x7F or 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF:
            raise ValueError("forbidden escaped control or surrogate codepoint")
        return chr(cp)

    return _BACKSLASH_ESCAPE_RE.sub(_repl, text)


def _has_windows_ads(raw_path: str) -> bool:
    """Detect Windows Alternate Data Stream colon syntax outside an optional leading drive prefix."""
    remainder = raw_path[2:] if len(raw_path) >= 2 and raw_path[0].isascii() and raw_path[0].isalpha() and raw_path[1] == ":" else raw_path
    return ":" in remainder


def _has_raw_traversal_segment(raw_path: str, *, max_bytes: int = MAX_CWD_UTF8_BYTES) -> bool:
    """Return True if path has NUL/control/Cf, exceeds max_bytes, fails to converge, or contains '..'."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > max_bytes:
        return True
    try:
        _encode_strict_utf8(raw_path, field_name="path", max_bytes=max_bytes)
    except ValueError:
        return True
    if any(seg == ".." for seg in _PATH_SPLIT_RE.split(raw_path)):
        return True

    # Skip-noop fast path: avoid multi-round decode when no escape delimiters exist.
    if "%" not in raw_path and "&" not in raw_path and "\\" not in raw_path and raw_path.isascii():
        return False

    cur = raw_path
    for _ in range(MAX_DECODE_ROUNDS):
        try:
            nxt = html.unescape(cur) if "&" in cur else cur
            nxt = unquote(nxt) if "%" in nxt else nxt
            nxt = _decode_backslash_escapes_strict(nxt) if "\\" in nxt else nxt
            if not nxt.isascii():
                nxt = unicodedata.normalize("NFKC", nxt)
            if len(nxt) > max_bytes or _has_forbidden_chars(nxt) or len(nxt.encode("utf-8", errors="strict")) > max_bytes:
                return True
        except (ValueError, UnicodeEncodeError):
            return True
        if any(seg == ".." for seg in _PATH_SPLIT_RE.split(nxt)):
            return True
        if nxt == cur:
            return False
        cur = nxt
    # Non-convergence within MAX_DECODE_ROUNDS fails closed (blocks N-times nested encoding).
    return True


def _normalize_exe_name(token: str) -> str:
    base = posixpath.basename(token.replace("\\", "/")).lower()
    for suffix in _EXE_SUFFIXES:
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _is_forbidden_binary_token(token: str) -> bool:
    base = posixpath.basename(token.replace("\\", "/")).lower()
    norm = _normalize_exe_name(token)
    if base in FORBIDDEN_HEADED_BINARIES or norm in FORBIDDEN_HEADED_BINARIES:
        return True
    if base.startswith("mkfs.") and len(base) > 5:
        return True
    return any(base.startswith(f"{fb}.") and base.endswith((".bin", ".real", ".elf")) for fb in FORBIDDEN_HEADED_BINARIES)


def _script_invokes_forbidden_binary(script_arg: str, *, allow_b64_decode: bool = False) -> bool:
    if not script_arg:
        return False
    if _FORBIDDEN_PAYLOAD_BINARY_RE.search(script_arg):
        return True
    deobf = _SHELL_QUOTE_DEOBF_RE.sub("", script_arg)
    if deobf != script_arg and _FORBIDDEN_PAYLOAD_BINARY_RE.search(deobf):
        return True
    if allow_b64_decode:
        cleaned = _WS_STRIP_RE.sub("", script_arg)
        if cleaned and len(cleaned) <= MAX_PTY_ARGV_UTF8_BYTES:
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
                    if _FORBIDDEN_PAYLOAD_BINARY_RE.search(decoded):
                        return True
                    deobf_dec = _SHELL_QUOTE_DEOBF_RE.sub("", decoded)
                    if deobf_dec != decoded and _FORBIDDEN_PAYLOAD_BINARY_RE.search(deobf_dec):
                        return True
    return False


def _classify_powershell_flag(arg: str) -> tuple[bool, bool, str | None]:
    m = _PS_FLAG_SPLIT_RE.fullmatch(arg)
    if m is None:
        return False, False, None
    name = m.group(1).lower()
    inline = m.group(2)
    if len(name) >= 2 and "encodedcommand".startswith(name):
        return True, True, inline
    if name == "e" or (len(name) >= 2 and "ec" == name):
        return True, True, inline
    if name == "c" or (len(name) >= 2 and "command".startswith(name)):
        return True, False, inline
    return False, False, None


def _inspect_env_split_string(split_val: str) -> None:
    if not split_val:
        return
    if _script_invokes_forbidden_binary(split_val):
        raise PermissionError("Forbidden executable in env -S/--split-string payload")
    try:
        split_tokens = shlex.split(split_val)
    except ValueError:
        return
    if not split_tokens:
        return
    for tok in split_tokens:
        if _is_forbidden_binary_token(tok):
            raise PermissionError(f"Forbidden executable in env -S/--split-string payload: {tok!r}")
    _inspect_inline_script_payloads(split_tokens)


def _is_shell_or_interpreter_token(token: str) -> bool:
    norm = _normalize_exe_name(token)
    return (
        norm in _POSIX_SHELL_BASENAMES
        or norm in _CMD_BASENAMES
        or norm in _POWERSHELL_BASENAMES
        or norm in _INTERPRETER_BASENAMES
        or norm.startswith(("python3.", "python2."))
    )


def _unwrap_wrapper_argv(tokens: list[str]) -> list[str]:
    """Iteratively unwrap known command wrappers (env, nice, timeout, busybox, chrt, taskset, xargs, etc.)."""
    cur = tokens
    for _ in range(len(tokens)):
        if not cur:
            return cur
        exe = cur[0]
        if not exe or exe != exe.strip() or exe.startswith("-"):
            raise ValueError("terminal.launch_headed executable token must be non-option without surrounding whitespace")
        if _is_forbidden_binary_token(exe):
            raise PermissionError(f"Forbidden executable in terminal.launch_headed argv: {exe!r}")

        norm = _normalize_exe_name(exe)
        if norm not in _WRAPPER_BINARIES:
            return cur

        idx = 1
        val_flags = _WRAPPER_VALUE_FLAGS.get(norm, frozenset())
        if norm == "busybox":
            if idx < len(cur) and cur[idx] == "--":
                idx += 1
            cur = cur[idx:]
            continue

        has_cpu_list_flag = False
        while idx < len(cur):
            arg = cur[idx]
            if arg == "--":
                idx += 1
                break
            if norm == "env" and _ENV_ASSIGN_RE.match(arg):
                idx += 1
                continue
            if arg.startswith("-"):
                if norm == "taskset" and (
                    arg in ("-c", "--cpu-list")
                    or arg.startswith("--cpu-list=")
                    or (not arg.startswith("--") and "c" in arg[1:])
                ):
                    has_cpu_list_flag = True
                if norm == "env":
                    if arg == "--split-string":
                        if idx + 1 < len(cur):
                            _inspect_env_split_string(cur[idx + 1])
                            idx += 2
                            continue
                        idx += 1
                        continue
                    if arg.startswith("--split-string="):
                        _inspect_env_split_string(arg.split("=", 1)[1])
                        idx += 1
                        continue
                    if not arg.startswith("--") and "S" in arg[1:]:
                        s_pos = arg.find("S", 1)
                        if s_pos + 1 < len(arg):
                            _inspect_env_split_string(arg[s_pos + 1 :])
                            idx += 1
                            continue
                        if idx + 1 < len(cur):
                            _inspect_env_split_string(cur[idx + 1])
                            idx += 2
                            continue
                        idx += 1
                        continue
                    if (
                        not arg.startswith("--")
                        and len(arg) > 2
                        and arg[-1] in ("u", "C")
                        and arg[1:-1].isalpha()
                        and idx + 1 < len(cur)
                    ):
                        idx += 2
                        continue
                if arg in val_flags and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
                continue
            break

        if norm == "timeout" and idx < len(cur) and _TIMEOUT_DUR_RE.fullmatch(cur[idx]):
            idx += 1
        elif norm == "chrt" and idx + 1 < len(cur) and _INT_TOKEN_RE.fullmatch(cur[idx]):
            idx += 1
        elif (
            norm == "taskset"
            and not has_cpu_list_flag
            and idx + 1 < len(cur)
            and _HEX_OR_INT_MASK_RE.fullmatch(cur[idx])
        ):
            idx += 1

        if idx >= len(cur):
            return cur
        cur = cur[idx:]
    return cur


def _inspect_short_exec_flag(
    tokens: list[str],
    idx: int,
    arg: str,
    exec_letters: frozenset[str],
    label: str,
) -> None:
    """Inspect both attached payloads (-creboot, -ereboot) and next-token payloads (-lc '...', -E '...')."""
    if not arg.startswith("-") or arg.startswith("--") or len(arg) < 2:
        return
    for pos in range(1, len(arg)):
        ch = arg[pos]
        if ch in exec_letters:
            if pos + 1 < len(arg) and _script_invokes_forbidden_binary(arg[pos + 1 :]):
                raise PermissionError(f"Forbidden binary in {label} attached inline command argument")
            if _POSIX_SHORT_FLAG_CLUSTER_RE.fullmatch(arg) and idx + 1 < len(tokens):
                s_idx = idx + 2 if (tokens[idx + 1] == "--" and idx + 2 < len(tokens)) else idx + 1
                if _script_invokes_forbidden_binary(tokens[s_idx]):
                    raise PermissionError(f"Forbidden binary in {label} inline command argument")
            return
        if not ch.isalpha():
            return


def _inspect_inline_script_payloads(tokens: list[str]) -> None:
    """Inspect shell and interpreter inline execution flags for forbidden unit-control/privilege binaries."""
    if len(tokens) < 2:
        return
    norm = _normalize_exe_name(tokens[0])
    is_posix_shell = norm in _POSIX_SHELL_BASENAMES
    is_cmd_shell = norm in _CMD_BASENAMES
    is_powershell = norm in _POWERSHELL_BASENAMES
    interp_key = "python3" if norm.startswith(("python3.", "python2.")) else norm
    interp_exec_letters = _INTERPRETER_SHORT_EXEC_FLAGS.get(interp_key)

    for idx, arg in enumerate(tokens[1:], start=1):
        low_arg = arg.lower()

        if is_powershell:
            ps_exec, ps_enc, ps_inline = _classify_powershell_flag(arg)
            if ps_exec:
                if ps_inline is not None:
                    tail = ps_inline if ps_enc else " ".join([ps_inline, *tokens[idx + 1 :]])
                    if _script_invokes_forbidden_binary(tail, allow_b64_decode=ps_enc):
                        raise PermissionError("Forbidden binary in PowerShell command argument")
                    continue
                if idx + 1 < len(tokens):
                    s_idx = idx + 2 if (tokens[idx + 1] == "--" and idx + 2 < len(tokens)) else idx + 1
                    cand = tokens[s_idx] if ps_enc else " ".join(tokens[s_idx:])
                    if _script_invokes_forbidden_binary(cand, allow_b64_decode=ps_enc):
                        raise PermissionError("Forbidden binary in PowerShell command argument")
                continue

        inline_script: str | None = None
        inline_encoded = False
        for pref in _SHELL_INLINE_EXEC_PREFIXES:
            if low_arg.startswith(pref):
                inline_script = arg[len(pref) :]
                inline_encoded = pref in ("--encodedcommand=", "-encodedcommand=", "-enc=")
                break
        if inline_script is not None:
            if _script_invokes_forbidden_binary(inline_script, allow_b64_decode=inline_encoded):
                raise PermissionError("Forbidden binary in inline shell command argument")
            continue

        if low_arg in _LONG_INLINE_EXEC_FLAGS or low_arg in _LONG_ENCODED_EXEC_FLAGS:
            if idx + 1 < len(tokens):
                s_idx = idx + 2 if (tokens[idx + 1] == "--" and idx + 2 < len(tokens)) else idx + 1
                is_enc = low_arg in _LONG_ENCODED_EXEC_FLAGS
                cand = tokens[s_idx] if is_enc else " ".join(tokens[s_idx:])
                if _script_invokes_forbidden_binary(cand, allow_b64_decode=is_enc):
                    raise PermissionError("Forbidden binary in long inline command argument")
            continue

        if is_cmd_shell and (low_arg.startswith("/c") or low_arg.startswith("/k")):
            rest = [arg[2:], *tokens[idx + 1 :]] if len(arg) > 2 else list(tokens[idx + 1 :])
            if rest and _script_invokes_forbidden_binary(" ".join(rest)):
                raise PermissionError("Forbidden binary in cmd command argument")
            continue

        if is_posix_shell:
            _inspect_short_exec_flag(tokens, idx, arg, frozenset({"c"}), "POSIX shell")

        if interp_exec_letters is not None:
            _inspect_short_exec_flag(tokens, idx, arg, interp_exec_letters, "interpreter")


def _enforce_wrapper_tail_backstop(tokens: list[str]) -> None:
    """Class-level backstop when argv[0] is a wrapper: scan all tail tokens for forbidden binaries or nested shells."""
    if not tokens or _normalize_exe_name(tokens[0]) not in _WRAPPER_BINARIES:
        return
    for pos, tok in enumerate(tokens[1:], start=1):
        if _is_forbidden_binary_token(tok):
            raise PermissionError(f"Forbidden executable in wrapped terminal.launch_headed argv: {tok!r}")
        if _is_shell_or_interpreter_token(tok):
            _inspect_inline_script_payloads(tokens[pos:])


def validate_task_id(task_id: str) -> str:
    """Validate an isolated task identifier used to bind ``session_id='sess-<task_id>'``."""
    if not isinstance(task_id, str) or not (4 <= len(task_id) <= 120):
        raise ValueError(f"Invalid task_id: {task_id!r}")
    if not task_id.isascii() or _has_forbidden_chars(task_id):
        raise ValueError(f"Invalid task_id: {task_id!r}")
    if not _SAFE_TASK_ID_RE.fullmatch(task_id) or ".." in task_id:
        raise ValueError(f"Invalid task_id format: {task_id!r}")
    if f"sess-{task_id}".lower() in RESERVED_SHARED_SESSION_IDS:
        raise ValueError(f"Reserved shared task_id forbidden: {task_id!r}")
    return task_id


def derive_task_session_id(task_id: str) -> str:
    """Derive a validated per-task ``sess-<task_id>`` identifier."""
    clean_task_id = validate_task_id(task_id)
    return f"sess-{clean_task_id}"


def validate_session_id(session_id: str, *, task_id: str | None = None) -> str:
    """Validate strict per-task ``sess-<task_id>`` isolation and optional task binding."""
    if not isinstance(session_id, str) or not (9 <= len(session_id) <= 125):
        raise ValueError(
            f"Envelope session_id {session_id!r} must follow 'sess-<task_id>' to prevent sequence-ordering collisions."
        )
    if not session_id.isascii() or _has_forbidden_chars(session_id):
        raise ValueError(
            f"Envelope session_id {session_id!r} must follow 'sess-<task_id>' to prevent sequence-ordering collisions."
        )
    if (
        not _SAFE_TASK_SESSION_RE.fullmatch(session_id)
        or ".." in session_id
        or session_id.lower() in RESERVED_SHARED_SESSION_IDS
    ):
        raise ValueError(
            f"Envelope session_id {session_id!r} must follow 'sess-<task_id>' to prevent sequence-ordering collisions."
        )
    if task_id is not None:
        expected = derive_task_session_id(task_id)
        if session_id != expected:
            raise ValueError(
                f"Envelope session_id {session_id!r} does not match bound task_id {task_id!r} (expected {expected!r})."
            )
    return session_id


class TaskSessionSequenceIsolator:
    """Thread-safe strictly monotonic per-task ``seq_ms`` isolator with closed-session replay tombstones."""

    def __init__(
        self,
        *,
        max_sessions: int = MAX_TRACKED_SESSIONS,
        max_closed_sessions: int = MAX_CLOSED_SESSIONS,
    ) -> None:
        self._max_sessions = _strict_int(
            max_sessions,
            name="max_sessions",
            min_value=1,
            max_value=65_536,
        )
        self._max_closed_sessions = _strict_int(
            max_closed_sessions,
            name="max_closed_sessions",
            min_value=1,
            max_value=65_536,
        )
        self._lock = threading.Lock()
        self._last_seq_by_session: dict[str, int] = {}
        self._closed_sessions: dict[str, int] = {}

    def accept(self, session_id: str, seq_ms: int, *, task_id: str | None = None) -> int:
        """Record a monotonic ``seq_ms`` for ``session_id``, failing closed on replay/regression/closed reuse."""
        clean_sid = validate_session_id(session_id, task_id=task_id)
        clean_seq = _strict_int(seq_ms, name="seq_ms", min_value=1)
        with self._lock:
            if clean_sid in self._closed_sessions:
                raise ValueError(
                    f"Session {clean_sid!r} is closed (final seq_ms={self._closed_sessions[clean_sid]}) and cannot be replayed."
                )
            prev = self._last_seq_by_session.get(clean_sid)
            if prev is None:
                if len(self._last_seq_by_session) >= self._max_sessions:
                    raise RuntimeError(
                        f"Session sequence table full ({self._max_sessions}); close completed sessions before opening new tasks."
                    )
                self._last_seq_by_session[clean_sid] = clean_seq
                return clean_seq
            if clean_seq <= prev:
                raise ValueError(
                    f"Non-monotonic seq_ms ({clean_seq}) for session_id {clean_sid!r}; must exceed last accepted {prev}."
                )
            self._last_seq_by_session[clean_sid] = clean_seq
            return clean_seq

    def last_seq(self, session_id: str) -> int | None:
        """Return last accepted ``seq_ms`` for an active ``session_id``, or ``None`` if unseen/closed."""
        clean_sid = validate_session_id(session_id)
        with self._lock:
            return self._last_seq_by_session.get(clean_sid)

    def is_closed(self, session_id: str) -> bool:
        """Return True if ``session_id`` has been closed and tombstoned against replay."""
        clean_sid = validate_session_id(session_id)
        with self._lock:
            return clean_sid in self._closed_sessions

    def close_session(self, session_id: str) -> bool:
        """Release an active session slot while tombstoning its high-water mark against replay."""
        clean_sid = validate_session_id(session_id)
        with self._lock:
            last_val = self._last_seq_by_session.get(clean_sid)
            if last_val is None:
                return False
            if len(self._closed_sessions) >= self._max_closed_sessions:
                raise RuntimeError(
                    f"Closed session tombstone table full ({self._max_closed_sessions}); refusing silent replay-guard eviction."
                )
            del self._last_seq_by_session[clean_sid]
            self._closed_sessions[clean_sid] = last_val
            return True


@dataclass(frozen=True)
class GpuTrainingSessionReceipt:
    task_id: str
    session_id: str
    owner_approved: bool
    approval_count: int
    peak_vram_mib: int
    resident_llm_paused_pid: int | None
    resident_llm_restored_ok: bool
    receipt_sha256: str | None = None
    rollback_doc_verified: bool | None = None


def validate_headed_launch_envelope(
    step: Mapping[str, object],
    *,
    session_id: str,
    is_heavy_ml_or_audio: bool = False,
    task_id: str | None = None,
) -> int:
    """Validate ``terminal.launch_headed`` backend, inline argv UTF-8 byte ceiling, and ``session_id`` isolation."""
    if not isinstance(step, Mapping):
        raise ValueError(f"step must be a Mapping, got {type(step).__name__}")
    _strict_bool(is_heavy_ml_or_audio, name="is_heavy_ml_or_audio")

    cmd = step.get("cmd")
    if not isinstance(cmd, str) or cmd != "terminal.launch_headed":
        raise ValueError(f"Expected cmd='terminal.launch_headed', got {cmd!r}")

    raw_backend = step.get("backend")
    if raw_backend is None:
        backend = ""
    elif (
        not isinstance(raw_backend, str)
        or len(raw_backend) > 32
        or not raw_backend.isascii()
        or _has_forbidden_chars(raw_backend)
    ):
        raise ValueError(f"Invalid backend value: {raw_backend!r}")
    else:
        backend = raw_backend.strip().lower()

    if is_heavy_ml_or_audio and backend != "tmux":
        raise PermissionError(
            f"Heavy ML/audio tasks must use backend='tmux' (app.slice memory.high=max) rather than {backend!r} (512 MiB service cgroup)."
        )
    if backend not in ALLOWED_HEADED_BACKENDS:
        raise ValueError(f"Unsupported headed terminal backend: {backend!r}")

    step_session_id = step.get("session_id")
    if step_session_id is not None and step_session_id != session_id:
        raise ValueError("Envelope step.session_id disagrees with outer session_id")

    step_task_id = step.get("task_id")
    effective_task_id = task_id
    if step_task_id is not None:
        if not isinstance(step_task_id, str):
            raise ValueError("Envelope step.task_id must be a string")
        validate_task_id(step_task_id)
        if effective_task_id is not None and effective_task_id != step_task_id:
            raise ValueError("Envelope step.task_id disagrees with outer task_id")
        effective_task_id = step_task_id

    validate_session_id(session_id, task_id=effective_task_id)

    raw_cwd = step.get("cwd")
    if raw_cwd is not None:
        if not isinstance(raw_cwd, str) or len(raw_cwd) > MAX_CWD_UTF8_BYTES:
            raise ValueError("terminal.launch_headed cwd must be a bounded string when provided")
        if not raw_cwd or raw_cwd != raw_cwd.strip():
            raise ValueError("terminal.launch_headed cwd must not be empty or have surrounding whitespace")
        if raw_cwd.startswith("-"):
            raise ValueError("terminal.launch_headed cwd must not start with '-'")
        if _has_raw_traversal_segment(raw_cwd, max_bytes=MAX_CWD_UTF8_BYTES):
            raise ValueError("terminal.launch_headed cwd contains traversal, control, or oversized path")

    argv = step.get("argv")
    if not isinstance(argv, Sequence) or isinstance(argv, (str, bytes, bytearray)) or not argv:
        raise ValueError("terminal.launch_headed requires a non-empty argv list")
    if len(argv) > MAX_ARGV_ITEMS:
        raise ValueError(f"terminal.launch_headed argv exceeds {MAX_ARGV_ITEMS} items")

    byte_limit = MAX_TMUX_ARGV_UTF8_BYTES if backend == "tmux" else MAX_PTY_ARGV_UTF8_BYTES
    tokens: list[str] = []
    running_raw_bytes = 0
    for idx, tok in enumerate(argv):
        if not isinstance(tok, str):
            raise ValueError(f"argv[{idx}] must be a string, got {type(tok).__name__}")
        remaining = byte_limit - running_raw_bytes
        if len(tok) > remaining:
            if backend == "tmux":
                raise ValueError(
                    f"tmux inline argv size (> {byte_limit} B) exceeds {MAX_TMUX_ARGV_UTF8_BYTES} B ceiling; "
                    "upload worker script via Drive/rclone and invoke a <1 KB bootstrap."
                )
            raise ValueError(f"pty argv size (> {byte_limit} B) exceeds {MAX_PTY_ARGV_UTF8_BYTES} B ceiling")
        encoded = _encode_strict_utf8(tok, field_name=f"argv[{idx}]", max_bytes=remaining)
        running_raw_bytes += len(encoded)
        tokens.append(tok)

    exe = tokens[0]
    if not exe or exe != exe.strip() or exe.startswith("-"):
        raise ValueError("terminal.launch_headed argv[0] must be a non-option executable without surrounding whitespace")
    if _is_forbidden_binary_token(exe):
        raise PermissionError(f"Forbidden executable in terminal.launch_headed argv[0]: {exe!r}")

    unwrapped = _unwrap_wrapper_argv(tokens)
    _enforce_wrapper_tail_backstop(tokens)
    if unwrapped:
        _inspect_inline_script_payloads(unwrapped)
    if unwrapped is not tokens:
        _inspect_inline_script_payloads(tokens)

    serialized_bytes = len(shlex.join(tokens).encode("utf-8"))
    if backend == "tmux" and serialized_bytes > MAX_TMUX_ARGV_UTF8_BYTES:
        raise ValueError(
            f"tmux inline argv size ({serialized_bytes} B) exceeds {MAX_TMUX_ARGV_UTF8_BYTES} B ceiling; "
            "upload worker script via Drive/rclone and invoke a <1 KB bootstrap."
        )
    if backend != "tmux" and serialized_bytes > MAX_PTY_ARGV_UTF8_BYTES:
        raise ValueError(f"pty argv size ({serialized_bytes} B) exceeds {MAX_PTY_ARGV_UTF8_BYTES} B ceiling")
    return serialized_bytes


def compute_gpu_receipt_digest(
    receipt: GpuTrainingSessionReceipt,
    *,
    hmac_key: bytes | bytearray | None = None,
) -> str:
    """Compute canonical SHA-256 (or HMAC-SHA256) hex digest over all receipt audit fields."""
    if not isinstance(receipt, GpuTrainingSessionReceipt):
        raise TypeError(f"receipt must be a GpuTrainingSessionReceipt, got {type(receipt).__name__}")
    validate_task_id(receipt.task_id)
    validate_session_id(receipt.session_id)
    owner_approved = _strict_bool(receipt.owner_approved, name="owner_approved")
    approval_count = _strict_int(receipt.approval_count, name="approval_count")
    peak_vram_mib = _strict_int(receipt.peak_vram_mib, name="peak_vram_mib")
    paused_pid: int | None = None
    if receipt.resident_llm_paused_pid is not None:
        paused_pid = _strict_int(receipt.resident_llm_paused_pid, name="resident_llm_paused_pid")
    restored_ok = _strict_bool(receipt.resident_llm_restored_ok, name="resident_llm_restored_ok")
    rollback_ok: bool | None = None
    if receipt.rollback_doc_verified is not None:
        rollback_ok = _strict_bool(receipt.rollback_doc_verified, name="rollback_doc_verified")

    canonical_obj = {
        "approval_count": approval_count,
        "owner_approved": owner_approved,
        "peak_vram_mib": peak_vram_mib,
        "resident_llm_paused_pid": paused_pid,
        "resident_llm_restored_ok": restored_ok,
        "rollback_doc_verified": rollback_ok,
        "session_id": receipt.session_id,
        "task_id": receipt.task_id,
    }
    canonical = json.dumps(
        canonical_obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    ).encode("utf-8")
    if hmac_key is not None:
        if not isinstance(hmac_key, (bytes, bytearray)) or not hmac_key:
            raise ValueError("hmac_key must be non-empty bytes when provided")
        return hmac.new(bytes(hmac_key), canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def _validate_sha256_hex(digest: object, *, field_name: str) -> str:
    if not isinstance(digest, str) or len(digest) != 64 or not digest.isascii() or not _SHA256_HEX_RE.fullmatch(digest):
        raise ValueError(f"{field_name} must be a lowercase 64-character hex SHA-256 digest")
    return digest


def verify_gpu_training_session_receipt(
    receipt: GpuTrainingSessionReceipt,
    *,
    expected_sha256: str | None = None,
    hmac_key: bytes | bytearray | None = None,
    require_digest: bool = False,
    require_rollback_doc: bool = False,
) -> None:
    """Assert MAX_APPROVALS=1, <= 4,740 MiB peak VRAM, task/session binding, LLM restore, and digest integrity."""
    if not isinstance(receipt, GpuTrainingSessionReceipt):
        raise TypeError(f"receipt must be a GpuTrainingSessionReceipt, got {type(receipt).__name__}")
    _strict_bool(require_digest, name="require_digest")
    _strict_bool(require_rollback_doc, name="require_rollback_doc")

    if (
        not isinstance(receipt.owner_approved, bool)
        or not receipt.owner_approved
        or isinstance(receipt.approval_count, bool)
        or not isinstance(receipt.approval_count, int)
        or receipt.approval_count != MAX_APPROVALS_BUDGET
    ):
        raise PermissionError(
            f"Invalid GPU training approval state: approved={receipt.owner_approved!r}, "
            f"count={receipt.approval_count!r} (expected {MAX_APPROVALS_BUDGET})."
        )

    validate_task_id(receipt.task_id)
    validate_session_id(receipt.session_id, task_id=receipt.task_id)

    peak_vram = _strict_int(
        receipt.peak_vram_mib,
        name="peak_vram_mib",
        exc_type=PermissionError,
    )
    if peak_vram <= 0 or peak_vram > MAX_WORKSTATION_VRAM_MIB:
        raise PermissionError(
            f"Measured peak VRAM {peak_vram} MiB violates {MAX_WORKSTATION_VRAM_MIB} MiB workstation guard."
        )

    if receipt.resident_llm_paused_pid is not None:
        _strict_int(
            receipt.resident_llm_paused_pid,
            name="resident_llm_paused_pid",
            min_value=1,
            max_value=MAX_PID,
        )

    restored_ok = _strict_bool(receipt.resident_llm_restored_ok, name="resident_llm_restored_ok")
    if not restored_ok:
        if receipt.resident_llm_paused_pid is not None:
            raise RuntimeError(
                f"Resident LLM (paused PID {receipt.resident_llm_paused_pid}) failed post-training health restoration!"
            )
        raise RuntimeError(
            "Resident LLM post-training health restoration check failed (resident_llm_restored_ok=False)."
        )

    if receipt.rollback_doc_verified is not None:
        rollback_ok = _strict_bool(receipt.rollback_doc_verified, name="rollback_doc_verified")
        if not rollback_ok:
            raise PermissionError("ROLLBACK.md verification failed for GPU training session receipt.")
    elif require_rollback_doc:
        raise PermissionError("ROLLBACK.md verification is required for GPU training session receipt.")

    if hmac_key is not None and (not isinstance(hmac_key, (bytes, bytearray)) or not hmac_key):
        raise ValueError("hmac_key must be non-empty bytes when provided")

    declared_digest: str | None = None
    if receipt.receipt_sha256 is not None:
        declared_digest = _validate_sha256_hex(receipt.receipt_sha256, field_name="receipt_sha256")
    expected_digest: str | None = None
    if expected_sha256 is not None:
        expected_digest = _validate_sha256_hex(expected_sha256, field_name="expected_sha256")

    if require_digest or hmac_key is not None or declared_digest is not None or expected_digest is not None:
        if declared_digest is None and expected_digest is None:
            raise PermissionError("Missing required receipt_sha256 digest on GPU training session receipt.")
        computed = compute_gpu_receipt_digest(receipt, hmac_key=hmac_key)
        if declared_digest is not None and not hmac.compare_digest(declared_digest, computed):
            raise PermissionError("GPU training receipt_sha256 integrity mismatch.")
        if expected_digest is not None and not hmac.compare_digest(expected_digest, computed):
            raise PermissionError("GPU training receipt expected_sha256 mismatch.")


def _assert_posix_receipt_mode_and_owner(st: os.stat_result, *, enforce_0600: bool) -> None:
    if os.name != "posix" or not enforce_0600:
        return
    mode = stat.S_IMODE(st.st_mode)
    # Disallow group/other access, owner execute bit, and setuid/setgid/sticky bits.
    if (mode & 0o7177) != 0:
        raise PermissionError(
            f"receipt file permissions {oct(mode)} must be regular owner read/write only (0600 or 0400)"
        )
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise PermissionError(f"receipt file owner uid {st.st_uid} does not match current euid {os.geteuid()}")


def _read_confined_regular_file_bytes(
    root: str | Path,
    target: str | Path,
    *,
    max_bytes: int = MAX_RECEIPT_BYTES,
    enforce_0600: bool = True,
) -> bytes:
    """Open and read a regular file confined under ``root`` via ``O_NOFOLLOW`` with zero TOCTOU."""
    raw_root = os.fspath(root)
    raw_target = os.fspath(target)
    if _has_raw_traversal_segment(raw_root, max_bytes=4096):
        raise ValueError("root path traversal, control character, or oversized path rejected")
    if _has_raw_traversal_segment(raw_target, max_bytes=4096):
        raise ValueError("receipt path traversal, control character, or oversized path rejected")
    if os.name == "nt" and (_has_windows_ads(raw_root) or _has_windows_ads(raw_target)):
        raise ValueError("Windows Alternate Data Stream syntax rejected in confined receipt path")

    real_root = Path(os.path.realpath(os.path.abspath(raw_root)))
    candidate = Path(raw_target)
    abs_target = Path(
        os.path.abspath(raw_target if candidate.is_absolute() else os.path.join(os.fspath(real_root), raw_target))
    )

    cur = Path(abs_target.anchor) if abs_target.anchor else Path(".")
    for seg in abs_target.parts[1 if abs_target.anchor else 0 :]:
        cur = cur / seg
        if sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
            raise ValueError(f"symlink or junction rejected in confined receipt path: {cur}")

    real_target = Path(os.path.realpath(abs_target))
    try:
        rel_target = real_target.relative_to(real_root)
    except ValueError as exc:
        raise ValueError("receipt path escapes confined root") from exc

    rel_parts = rel_target.parts
    if not rel_parts:
        raise ValueError("receipt path must reference a regular file, not root directory")

    if os.name == "posix" and _O_NOFOLLOW and os.open in os.supports_dir_fd:
        dir_fd: int | None = None
        leaf_fd: int | None = None
        try:
            dir_fd = os.open(os.fspath(real_root), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
            for seg in rel_parts[:-1]:
                next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(rel_parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
            st = os.fstat(leaf_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("receipt path must be a regular file")
            _assert_posix_receipt_mode_and_owner(st, enforce_0600=enforce_0600)
            if st.st_size > max_bytes:
                raise ValueError(f"receipt file size ({st.st_size} B) exceeds {max_bytes} B ceiling")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(leaf_fd, min(4096, (max_bytes - total) + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"receipt file exceeds {max_bytes} B ceiling")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            if leaf_fd is not None:
                os.close(leaf_fd)
            if dir_fd is not None:
                os.close(dir_fd)

    st = os.lstat(real_target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("receipt path must be a regular non-symlink file")
    _assert_posix_receipt_mode_and_owner(st, enforce_0600=enforce_0600)
    if st.st_size > max_bytes:
        raise ValueError(f"receipt file size ({st.st_size} B) exceeds {max_bytes} B ceiling")
    with open(real_target, "rb") as fh:
        st_fd = os.fstat(fh.fileno())
        if not stat.S_ISREG(st_fd.st_mode):
            raise ValueError("receipt handle must reference a regular file")
        if (st_fd.st_dev, st_fd.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError("receipt file changed concurrently during open (TOCTOU rejected)")
        _assert_posix_receipt_mode_and_owner(st_fd, enforce_0600=enforce_0600)
        if st_fd.st_size > max_bytes:
            raise ValueError(f"receipt file size ({st_fd.st_size} B) exceeds {max_bytes} B ceiling")
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"receipt file exceeds {max_bytes} B ceiling")
    return data


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key rejected in receipt: {key!r}")
        out[key] = val
    return out


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected in receipt: {token!r}")


def load_and_verify_gpu_training_receipt_file(
    root: str | Path,
    receipt_path: str | Path,
    *,
    expected_sha256: str | None = None,
    hmac_key: bytes | bytearray | None = None,
    require_digest: bool = True,
    require_rollback_doc: bool = False,
    enforce_0600: bool = True,
) -> GpuTrainingSessionReceipt:
    """Read a confined JSON GPU lease receipt via ``O_NOFOLLOW`` and verify all invariants."""
    _strict_bool(enforce_0600, name="enforce_0600")
    raw_bytes = _read_confined_regular_file_bytes(
        root,
        receipt_path,
        max_bytes=MAX_RECEIPT_BYTES,
        enforce_0600=enforce_0600,
    )
    if not raw_bytes:
        raise ValueError("GPU training receipt file is empty")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("GPU training receipt file is not valid UTF-8") from exc
    if _has_forbidden_chars(text, allow_json_ws=True):
        raise ValueError("GPU training receipt file contains forbidden control, format, or surrogate characters")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed GPU training receipt JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("GPU training receipt JSON root must be an object")

    keys = frozenset(parsed.keys())
    missing = sorted(_RECEIPT_REQUIRED_KEYS - keys)
    if missing:
        raise ValueError(f"GPU training receipt missing required fields: {missing}")
    extra = sorted(keys - _RECEIPT_ALLOWED_KEYS)
    if extra:
        raise ValueError(f"GPU training receipt contains unexpected fields: {extra}")

    receipt = GpuTrainingSessionReceipt(
        task_id=parsed["task_id"],
        session_id=parsed["session_id"],
        owner_approved=parsed["owner_approved"],
        approval_count=parsed["approval_count"],
        peak_vram_mib=parsed["peak_vram_mib"],
        resident_llm_paused_pid=parsed["resident_llm_paused_pid"],
        resident_llm_restored_ok=parsed["resident_llm_restored_ok"],
        receipt_sha256=parsed.get("receipt_sha256"),
        rollback_doc_verified=parsed.get("rollback_doc_verified"),
    )
    verify_gpu_training_session_receipt(
        receipt,
        expected_sha256=expected_sha256,
        hmac_key=hmac_key,
        require_digest=require_digest,
        require_rollback_doc=require_rollback_doc,
    )
    return receipt
