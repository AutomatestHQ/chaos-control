"""Offline Remotion registry/MCP firewall, single-approval capture lease, and trace scrubber.

Frozen baseline preserved: APP_VERSION = "4.0.3", APP_VERSION_CODE = 38, MAX_APPROVALS = 1.
Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

import errno
import os
import posixpath
import re
import shlex
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, Tuple
from urllib.parse import unquote

from core.forge_undo_and_swarm_guard import scrub_byok_and_tokens_linear
from core.safe_fs import UnsafeFilenameError, is_link_or_junction, validate_safe_filename
from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

BLOCKED_COMMAND_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:npx|pnpx|bunx)\b[^\r\n;|&]*\bshadcn(?:-ui)?(?:@[^\s;|&]*)?\b", re.IGNORECASE),
    re.compile(r"\b(?:npx|pnpx|bunx)\b[^\r\n;|&]*\bskills(?:@[^\s;|&]*)?\s+add\b", re.IGNORECASE),
    re.compile(r"remocn\.dev(?::\d+)?\.?/[^\s;|&]*(?:mcp|llms-components\.txt)", re.IGNORECASE),
    re.compile(r"(?:@openpanel\b|openpanel\.dev\b)", re.IGNORECASE),
)

_SHELL_SEG_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|\r\n])+")
_REMOCN_URL_RE = re.compile(r"remocn\.dev(?::\d+)?\.?(/[^\s'\"`<>)]*)?", re.IGNORECASE)
_SHADCN_PKG_RE = re.compile(r"^(?:shadcn(?:-ui)?)(?:@.*)?$", re.IGNORECASE)
_SKILLS_PKG_RE = re.compile(r"^skills(?:@.*)?$", re.IGNORECASE)

SECRET_SCRUB_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Digest)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{1,}"), "Basic [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"""(?i)(["']?(?:api[_-]?key|x-api-key|client[_-]?secret|refresh[_-]?token|access[_-]?token|secret|password|token|cookie)["']?\s*[=:]\s*["']?)[^\s&;,'"}\r\n]+"""
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\b(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bya29\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_OAUTH_TOKEN]"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{8,}\b"), "[REDACTED_OAUTH_SECRET]"),
    (re.compile(r"\b1//[A-Za-z0-9_-]{10,}\b"), "[REDACTED_REFRESH_TOKEN]"),
)

VALID_SLOTS = frozenset({"desktop", "mobile"})
_VALID_PHASES = frozenset({"start", "mid_run", "post_run"})


class PolicyViolationError(ValueError):
    """Raised when a command, lease, or staticFile path violates offline guard policy."""


@dataclass(frozen=True)
class ProductDemoCaptureLease:
    lease_id: str
    slots: Tuple[str, ...]
    approvals_used: int = 1
    virtual_display_mobile: bool = True

    def validate(self) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise PolicyViolationError("lease_id must be non-empty")
        if type(self.approvals_used) is not int or self.approvals_used > MAX_APPROVALS or self.approvals_used < 0:
            raise PolicyViolationError(f"approvals_used={self.approvals_used!r} exceeds MAX_APPROVALS={MAX_APPROVALS}")
        if (
            not isinstance(self.slots, (tuple, list))
            or not self.slots
            or any(not isinstance(s, str) or s not in VALID_SLOTS for s in self.slots)
        ):
            raise PolicyViolationError(f"slots must be a non-empty subset of {sorted(VALID_SLOTS)}")
        if "mobile" in self.slots and self.virtual_display_mobile is not True:
            raise PolicyViolationError("mobile slot requires VirtualDisplay off-screen capture")


def assert_single_approval(approvals_used: int, phase: str = "start") -> None:
    if type(approvals_used) is not int or approvals_used < 0:
        raise PolicyViolationError(f"approvals_used must be a non-negative int; got {approvals_used!r}")
    if phase not in _VALID_PHASES:
        raise PolicyViolationError(f"Unknown approval phase: {phase!r}")
    if phase == "mid_run" and approvals_used > MID_RUN_APPROVALS_ALLOWED:
        raise PolicyViolationError("Mid-run approvals are forbidden")
    if phase == "post_run" and approvals_used > POST_RUN_APPROVALS_ALLOWED:
        raise PolicyViolationError("Post-run approvals are forbidden")
    if approvals_used > MAX_APPROVALS:
        raise PolicyViolationError(f"Approval count {approvals_used} exceeds MAX_APPROVALS={MAX_APPROVALS}")


def _check_segment_runner_command(segment: str) -> None:
    try:
        tokens = [t.strip("'\"") for t in shlex.split(segment, posix=True)]
    except ValueError:
        tokens = [t.strip("'\"") for t in segment.split()]
    if not tokens:
        return
    low = [t.lower() for t in tokens]
    for idx, tok in enumerate(low):
        is_runner = tok in ("npx", "pnpx", "bunx") or (
            idx + 1 < len(low)
            and (
                (tok == "pnpm" and low[idx + 1] == "dlx")
                or (tok == "yarn" and low[idx + 1] == "dlx")
                or (tok == "npm" and low[idx + 1] == "exec")
            )
        )
        if not is_runner:
            continue
        start = idx + 1 if tok in ("npx", "pnpx", "bunx") else idx + 2
        rest = low[start:]
        has_shadcn = any(_SHADCN_PKG_RE.fullmatch(t) for t in rest)
        has_skills = any(_SKILLS_PKG_RE.fullmatch(t) for t in rest)
        has_add = "add" in rest
        if (has_shadcn or has_skills) and has_add:
            raise PolicyViolationError(f"Blocked unpinned registry command: {segment.strip()!r}")


def assert_offline_command_allowed(command: str) -> None:
    if not isinstance(command, str) or "\x00" in command:
        raise PolicyViolationError("Command must be a NUL-free string")
    views = (
        command,
        unicodedata.normalize("NFKC", command),
        unquote(unicodedata.normalize("NFKC", command)),
        unquote(unquote(unicodedata.normalize("NFKC", command))),
    )
    for view in views:
        low = view.lower()
        if "@openpanel" in low or "openpanel.dev" in low:
            raise PolicyViolationError("Blocked unpinned/exfil pattern matched: openpanel")
        for m in _REMOCN_URL_RE.finditer(view):
            raw_path = (m.group(1) or "/").split("?", 1)[0].split("#", 1)[0]
            norm_path = posixpath.normpath(raw_path).lower()
            parts = [p for p in norm_path.split("/") if p]
            if any(p == "mcp" or p.startswith("mcp_") or p.startswith("mcp-") for p in parts) or (
                "llms-components.txt" in parts
            ):
                raise PolicyViolationError(f"Blocked unpinned/exfil pattern matched: remocn.dev{norm_path}")
        for seg in _SHELL_SEG_SPLIT_RE.split(view):
            _check_segment_runner_command(seg)


def scrub_trace_text(text: str) -> str:
    if not isinstance(text, str):
        raise PolicyViolationError("Trace text must be a string")
    cleaned = scrub_byok_and_tokens_linear(text)
    for pattern, replacement in SECRET_SCRUB_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def scrub_trace_events(events: Iterable[str]) -> Tuple[str, ...]:
    if isinstance(events, (str, bytes)):
        raise PolicyViolationError("events must be an iterable of strings, not a single string")
    return tuple(scrub_trace_text(e) for e in events)


def verify_static_file_nofollow(base_dir: str | os.PathLike[str], relative_path: str) -> str:
    base_str = os.fspath(base_dir)
    if not isinstance(base_str, str) or not base_str or "\x00" in base_str:
        raise PolicyViolationError("staticFile base_dir invalid")
    base_path = Path(base_str)
    if is_link_or_junction(base_path):
        raise PolicyViolationError("staticFile base_dir symlink rejected")

    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise PolicyViolationError("staticFile path invalid")
    if "\\" in relative_path or _WINDOWS_DRIVE_RE.match(relative_path):
        raise PolicyViolationError("staticFile path traversal rejected")
    if os.path.isabs(relative_path) or PurePosixPath(relative_path).is_absolute():
        raise PolicyViolationError("staticFile path traversal rejected")
    parts = [seg for seg in relative_path.replace(os.sep, "/").split("/")]
    if any(seg in ("", ".", "..") for seg in parts):
        raise PolicyViolationError("staticFile path traversal rejected")
    for seg in parts:
        try:
            validate_safe_filename(seg)
        except UnsafeFilenameError as exc:
            raise PolicyViolationError(f"staticFile segment rejected: {exc}") from exc

    real_base = os.path.realpath(base_str)
    candidate = os.path.join(real_base, *parts)
    if os.path.commonpath([real_base, candidate]) != real_base:
        raise PolicyViolationError("staticFile path escapes base_dir")

    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    if os.name == "posix" and os.open in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            dir_fd = os.open(real_base, dir_flags)
        except OSError as exc:
            raise PolicyViolationError(f"staticFile base_dir inaccessible: {exc}") from exc
        try:
            for seg in parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise PolicyViolationError("Intermediate symlink rejected under O_NOFOLLOW") from exc
                    if exc.errno == errno.ENOTDIR:
                        is_sym = False
                        try:
                            is_sym = stat.S_ISLNK(os.stat(seg, dir_fd=dir_fd, follow_symlinks=False).st_mode)
                        except OSError:
                            is_sym = False
                        if is_sym:
                            raise PolicyViolationError("Intermediate symlink rejected under O_NOFOLLOW") from exc
                    raise PolicyViolationError(f"staticFile directory inaccessible: {exc}") from exc
                prev_fd = dir_fd
                dir_fd = next_fd
                os.close(prev_fd)
            try:
                fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PolicyViolationError("Symlink rejected under O_NOFOLLOW") from exc
                raise PolicyViolationError(f"staticFile inaccessible: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PolicyViolationError("staticFile must be a regular file")
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)
        return candidate

    cur = Path(real_base)
    for seg in parts:
        cur = cur / seg
        if is_link_or_junction(cur):
            raise PolicyViolationError("Symlink or junction rejected")
    if os.path.commonpath([real_base, os.path.realpath(str(cur))]) != real_base:
        raise PolicyViolationError("staticFile path escapes base_dir")
    try:
        fd = os.open(candidate, file_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PolicyViolationError("Symlink rejected under O_NOFOLLOW") from exc
        raise PolicyViolationError(f"staticFile inaccessible: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyViolationError("staticFile must be a regular file")
    finally:
        os.close(fd)
    return candidate
