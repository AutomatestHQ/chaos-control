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
_SHELL_SEG_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|&()\r\n`]|\$\()+")
_REMOCN_URL_RE = re.compile(r"remocn\.dev(?::\d+)?\.*([/\\][^\s'\"`<>)]*)?", re.IGNORECASE)
_REMOCN_BLOCKED_SEG_RE = re.compile(r"^(?:mcp(?:[._;\-]|\d|$)|llms-components\.txt(?:;|$))", re.IGNORECASE)
_SHADCN_PKG_RE = re.compile(r"^(?:shadcn(?:-ui)?)(?:@.*)?$", re.IGNORECASE)
_SKILLS_PKG_RE = re.compile(r"^skills(?:@.*)?$", re.IGNORECASE)
_RUNNER_EXTS: tuple[str, ...] = (".cmd", ".exe", ".bat", ".ps1")
_SHELL_BINS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "pwsh", "powershell"})

SECRET_SCRUB_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"""(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Digest)\s+)["']?(?:\\.|[^\s"',;\\])+["']?"""),
        r"\1[REDACTED]",
    ),
    (re.compile(r"""(?i)\bBearer\s+["']?(?:\\.|[A-Za-z0-9\-._~+/=])+["']?"""), "Bearer [REDACTED]"),
    (re.compile(r"""(?i)\bBasic\s+["']?(?:\\.|[A-Za-z0-9+/=])+["']?"""), "Basic [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"""(?i)(["']?(?:api[_-]?key|x-api-key|client[_-]?secret|refresh[_-]?token|access[_-]?token|secret|password|token|cookie)["']?\s*[=:]\s*["']?)(?:\\.|[^\s&;,'"\}\r\n\\])+"""
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?<![A-Za-z0-9])(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*"), "[REDACTED_OAUTH_TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9])GOCSPX-[A-Za-z0-9_-]{8,}"), "[REDACTED_OAUTH_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])1//[A-Za-z0-9_-]{10,}"), "[REDACTED_REFRESH_TOKEN]"),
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
            not isinstance(self.slots, tuple)
            or not self.slots
            or any(not isinstance(s, str) or s not in VALID_SLOTS for s in self.slots)
        ):
            raise PolicyViolationError(f"slots must be a non-empty tuple subset of {sorted(VALID_SLOTS)}")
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


def _norm_bin(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in _RUNNER_EXTS:
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def _tokenize_segment(segment: str) -> list[str]:
    try:
        raw_tokens = shlex.split(segment, posix=True)
    except ValueError:
        raw_tokens = segment.split()
    cleaned: list[str] = []
    for tok in raw_tokens:
        t = tok.replace('"', "").replace("'", "")
        if t:
            cleaned.append(t)
    return cleaned


def _expand_flag_values(tokens: list[str]) -> list[str]:
    out: list[str] = []
    for tok in tokens:
        out.append(tok)
        if tok.startswith("-") and "=" in tok:
            out.append(tok.split("=", 1)[1])
    return out


def _check_segment_runner_command(segment: str, *, depth: int = 0) -> None:
    if depth > 4:
        raise PolicyViolationError("Command nesting depth exceeded")
    tokens = _tokenize_segment(segment)
    if not tokens:
        return
    # Also scan comment-stripped / quote-collapsed fallback for unbalanced trailing `# '` bypasses.
    bins = [_norm_bin(t) for t in tokens]
    for idx, bname in enumerate(bins):
        if bname in _SHELL_BINS:
            for j in range(idx + 1, len(tokens)):
                if tokens[j] in ("-c", "/c", "-command", "-Command") and j + 1 < len(tokens):
                    _check_command_view(tokens[j + 1], depth=depth + 1)
        is_direct = bname in ("npx", "pnpx", "bunx")
        start = -1
        if is_direct:
            start = idx + 1
        elif bname in ("npm", "pnpm", "yarn", "bun"):
            target_sub = {"npm": "exec", "pnpm": "dlx", "yarn": "dlx", "bun": "x"}[bname]
            for j in range(idx + 1, len(bins)):
                if bins[j] == target_sub:
                    start = j + 1
                    break
                if bins[j].startswith("-"):
                    continue
        if start == -1:
            continue
        rest = _expand_flag_values([t.lower() for t in tokens[start:]])
        if any(_SHADCN_PKG_RE.fullmatch(t) for t in rest):
            raise PolicyViolationError(f"Blocked unpinned shadcn command: {segment.strip()!r}")
        if any(_SKILLS_PKG_RE.fullmatch(t) for t in rest) and any(t in ("add", "install") for t in rest):
            raise PolicyViolationError(f"Blocked unpinned skills command: {segment.strip()!r}")


def _normalized_views(command: str) -> list[str]:
    views: list[str] = []
    cur = command
    for _ in range(6):
        if cur not in views:
            views.append(cur)
        nxt = unicodedata.normalize("NFKC", unquote(unicodedata.normalize("NFKC", cur)))
        if nxt == cur:
            break
        cur = nxt
    return views


def _check_command_view(command: str, *, depth: int = 0) -> None:
    if depth > 4:
        raise PolicyViolationError("Command nesting depth exceeded")
    for view in _normalized_views(command):
        low = view.lower()
        if "@openpanel" in low or "openpanel.dev" in low:
            raise PolicyViolationError("Blocked unpinned/exfil pattern matched: openpanel")
        for m in _REMOCN_URL_RE.finditer(view):
            raw_path = (m.group(1) or "/").replace("\\", "/").split("?", 1)[0].split("#", 1)[0]
            norm_path = posixpath.normpath(raw_path).lower()
            parts = [p for p in norm_path.split("/") if p]
            if any(_REMOCN_BLOCKED_SEG_RE.match(p) for p in parts):
                raise PolicyViolationError(f"Blocked unpinned/exfil pattern matched: remocn.dev{norm_path}")
        for seg in _SHELL_SEG_SPLIT_RE.split(view):
            _check_segment_runner_command(seg, depth=depth)
            # Catch `echo 'npx shadcn add button' | sh` style inner quoted strings.
            if any(ch in seg for ch in ("'", '"')):
                inner_unquoted = seg.replace("'", " ").replace('"', " ")
                _check_segment_runner_command(inner_unquoted, depth=depth + 1)


def assert_offline_command_allowed(command: str) -> None:
    if not isinstance(command, str) or "\x00" in command:
        raise PolicyViolationError("Command must be a NUL-free string")
    _check_command_view(command, depth=0)


def scrub_trace_text(text: str) -> str:
    if not isinstance(text, str):
        raise PolicyViolationError("Trace text must be a string")
    cleaned = text
    for pattern, replacement in SECRET_SCRUB_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return scrub_byok_and_tokens_linear(cleaned)


def scrub_trace_events(events: Iterable[str]) -> Tuple[str, ...]:
    if isinstance(events, (str, bytes)):
        raise PolicyViolationError("events must be an iterable of strings, not a single string")
    return tuple(scrub_trace_text(e) for e in events)


def verify_static_file_nofollow(base_dir: str | os.PathLike[str], relative_path: str) -> str:
    """Verify ``relative_path`` resolves to a regular file under ``base_dir`` without following symlinks.

    Rejects symlinked leaf ``base_dir`` and every intermediate/leaf entry beneath it. Note: returns
    a ``str`` path rather than an open fd, so callers must enforce ``0o700`` staging dirs to limit
    post-return reopen races.
    """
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
