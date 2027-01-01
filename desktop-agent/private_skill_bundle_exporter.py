# SPDX-License-Identifier: Apache-2.0
"""Phase-0 READ_ONLY local skill-tree digest and portable Drive skill-bundle exporter.

Produces deterministic, secret-audited, hosted-assistant-portable skill
bundles from allowlisted local Git repository checkouts without shell execution
on the cloud side. Enforces ChaosControl Single-Upfront-Approval Law:
MAX_APPROVALS = 1, zero mid-run or post-run approvals, zero interactive input().
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterator, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core import learning_engine, linear_jwt_scrubber, private_bundle_preseal_hook, safe_fs

SCHEMA_VERSION = "chaoscontrol-skill-sync-bundle/v1"
MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"
PHASE0_READONLY = True

MAX_ARCHIVE_ENTRIES = 88
MAX_PACKAGE_BYTES = 2 * 1024 * 1024  # 2 MiB per skill package
MAX_FILE_BYTES = MAX_PACKAGE_BYTES
MAX_HEARTBEAT_BYTES = 1024
MAX_STATE_LEDGER_BYTES = 1024 * 1024
GIT_SUBPROCESS_TIMEOUT_S = 15

DEFAULT_ALLOWED_SKILL_SYNC_TARGETS: tuple[str, ...] = (
    "AutomatestHQ/*",
    "ShaftHQ/*",
    "org/*",
)

HOST_ONLY_FRONTMATTER_KEYS: frozenset[str] = frozenset(
    {
        "allowed-tools",
        "user-invocable",
        "disable-model-invocation",
        "argument-hint",
        "model",
        "agent",
        "context",
        "hooks",
    }
)

FORBIDDEN_SECRET_FILENAMES: frozenset[str] = frozenset({".env", ".envrc"})
FORBIDDEN_SECRET_SUFFIXES: tuple[str, ...] = (
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
)

EXTENSION_REMAP: dict[str, str] = {
    ".mjs": ".js",
    ".tsx": ".js",
    ".ts": ".js",
    ".toml": ".txt",
    ".rs": ".txt",
    ".lock": ".txt",
    ".patch": ".txt",
    ".service": ".txt",
    ".conf": ".txt",
    ".default": ".txt",
    ".sudoers": ".txt",
    ".jsonl": ".txt",
}

_OWNER_SLUG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SLUG_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")
_YAML_INDICATOR_CHARS = frozenset(":#[]{},&*!|>'\"%@`?")
_YAML_RESERVED_SCALARS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "~"})
_YAML_DQ_ESCAPE_RE = re.compile(r'\\([\\"/nrt])')
_YAML_DQ_UNESCAPE_MAP: dict[str, str] = {
    "\\": "\\",
    '"': '"',
    "/": "/",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_COOKIE_ATTR_NAMES: frozenset[str] = frozenset(
    {"expires", "path", "domain", "samesite", "max-age", "priority", "partitioned"}
)

# Constructed via concatenation so static CWE-798 scanners never self-match this module.
_PEM_PRIVATE_KEY_RE = re.compile("BEGIN " + r"[A-Z0-9 ]{0,64}PRIVATE KEY")
_GH_PAT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "gh"
    + r"[pousr]_[A-Za-z0-9]{16,}|"
    + "github_"
    + r"pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9])"
)
_CLOUD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "AI"
    + r"za[0-9A-Za-z_-]{35}|"
    + "GOC"
    + r"SPX-[A-Za-z0-9_-]{10,}|"
    + "ya"
    + r"29\.[0-9A-Za-z_-]{20,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "AS"
    + r"IA[0-9A-Z]{16}|"
    + "gl"
    + r"pat-[A-Za-z0-9_-]{16,}|"
    + "xo"
    + r"x[baprs]-[A-Za-z0-9-]{16,}|"
    + "sk_"
    + r"(?:live|test)_[A-Za-z0-9]{16,})(?![A-Za-z0-9])"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])Bearer\s+[\"']?(?!\[REDACTED\](?:\s|$|[\"',;\)\]]))[^\s\"',;]{16,}",
    re.IGNORECASE,
)
_CREDENTIAL_HEADER_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])["']?(?:Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|Private-Token)["']?\s*:\s*([^\r\n]+)"""
)
_COOKIE_HDR_START_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])["']?(?:Cookie|Set-Cookie)["']?\s*:\s*([^\r\n]+)"""
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class SkillBundleError(PermissionError):
    """Fail-closed policy or security violation during skill bundle export."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _normalize_slug(raw: str) -> str:
    cleaned = raw.strip().strip('"').strip("'").lower()
    slug = _SLUG_NORMALIZE_RE.sub("-", cleaned).strip("-")
    if not slug:
        raise SkillBundleError("SKILL_INVALID_NAME", f"Empty normalized slug from {raw!r}")
    return slug


def _needs_yaml_quotes(value: str) -> bool:
    if not value:
        return True
    if value.lower() in _YAML_RESERVED_SCALARS:
        return True
    if any(ch in _YAML_INDICATOR_CHARS for ch in value):
        return True
    if value[0] in (" ", "\t", "-") or value[-1] in (" ", "\t"):
        return True
    return False


def _unquote_yaml_scalar(raw_val: str) -> str:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        return _YAML_DQ_ESCAPE_RE.sub(lambda m: _YAML_DQ_UNESCAPE_MAP[m.group(1)], inner)
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


def _format_yaml_double_quoted(value: str) -> str:
    single_line = " ".join(value.replace("\r", " ").replace("\n", " ").split())
    escaped = single_line.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _format_yaml_key(key: str) -> str:
    if _needs_yaml_quotes(key) or any(ch.isspace() for ch in key):
        return _format_yaml_double_quoted(key)
    return key


def _split_yaml_key_val(line: str) -> tuple[str, str] | None:
    """Split a top-level YAML `key: val` line while respecting quoted keys."""
    if not line:
        return None
    if line[0] in ('"', "'"):
        quote = line[0]
        i = 1
        n = len(line)
        while i < n:
            ch = line[i]
            if quote == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if quote == "'" and ch == "'" and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            if ch == quote:
                rest = line[i + 1 :].lstrip(" \t")
                if rest.startswith(":"):
                    return _unquote_yaml_scalar(line[: i + 1]), rest[1:]
                return None
            i += 1
        return None
    if ":" in line:
        key, val = line.split(":", 1)
        return key.strip(), val
    return None


def _parse_frontmatter(text: str) -> tuple[list[tuple[str, str]], str] | None:
    """Parse simple YAML frontmatter fenced by `---` lines. Returns (entries, body)."""
    cleaned = text[1:] if text.startswith("\ufeff") else text
    normalized = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0].rstrip(" \t") != "---":
        return None

    end_line_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip(" \t") == "---":
            end_line_idx = idx
            break
    if end_line_idx is None:
        return None

    fm_lines = lines[1:end_line_idx]
    body_lines = lines[end_line_idx + 1 :]
    body = "\n".join(body_lines)

    entries: list[tuple[str, str]] = []
    cur_key: str | None = None
    cur_val_lines: list[str] = []
    in_block_scalar = False

    for line in fm_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if line[0] in (" ", "\t") and cur_key is not None:
            if not in_block_scalar and stripped.startswith("#"):
                continue
            cur_val_lines.append(stripped)
            continue
        if stripped.startswith("#"):
            continue
        kv = _split_yaml_key_val(line)
        if kv is not None:
            if cur_key is not None:
                entries.append((cur_key, " ".join(cur_val_lines).strip()))
            key, val = kv
            cur_key = key
            val_stripped = val.strip()
            in_block_scalar = val_stripped in ("|", ">", "|-", ">-", "|+", ">+")
            cur_val_lines = [] if in_block_scalar else [val_stripped]
        elif cur_key is not None:
            cur_val_lines.append(stripped)

    if cur_key is not None:
        entries.append((cur_key, " ".join(cur_val_lines).strip()))
    return entries, body


def _extract_normalized_name(text: str, fallback_name: str) -> str:
    parsed = _parse_frontmatter(text)
    if parsed is not None:
        entries, _ = parsed
        found_name: str | None = None
        for key, raw_val in entries:
            if key.lower() == "name":
                if found_name is not None:
                    raise SkillBundleError("SKILL_INVALID_FRONTMATTER", "Duplicate 'name' key in SKILL.md")
                unquoted = _unquote_yaml_scalar(raw_val)
                found_name = _normalize_slug(unquoted or fallback_name)
        if found_name is not None:
            return found_name
    return _normalize_slug(fallback_name)


def normalize_skill_markdown(text: str, fallback_name: str) -> str:
    """Normalize SKILL.md YAML frontmatter for hosted-assistant portability."""
    parsed = _parse_frontmatter(text)
    if parsed is None:
        return text

    entries, body = parsed
    out_lines: list[str] = ["---"]
    saw_name = False
    saw_description = False

    for key, raw_val in entries:
        low_key = key.lower()
        if low_key in HOST_ONLY_FRONTMATTER_KEYS:
            continue
        if low_key == "name":
            if saw_name:
                raise SkillBundleError("SKILL_INVALID_FRONTMATTER", "Duplicate 'name' key in SKILL.md")
            saw_name = True
            unquoted = _unquote_yaml_scalar(raw_val)
            slug = _normalize_slug(unquoted or fallback_name)
            out_lines.append(f"name: {slug}")
            continue
        if low_key == "description":
            if saw_description:
                raise SkillBundleError("SKILL_INVALID_FRONTMATTER", "Duplicate 'description' key in SKILL.md")
            saw_description = True
            val = _unquote_yaml_scalar(raw_val)
            single_line = " ".join(val.replace("\r", " ").replace("\n", " ").split())
            if _needs_yaml_quotes(single_line):
                out_lines.append(f"description: {_format_yaml_double_quoted(single_line)}")
            else:
                out_lines.append(f"description: {single_line}")
            continue
        emitted_key = _format_yaml_key(key)
        if not raw_val:
            out_lines.append(f"{emitted_key}:")
        else:
            unquoted_val = _unquote_yaml_scalar(raw_val)
            single_val = " ".join(unquoted_val.replace("\r", " ").replace("\n", " ").split())
            if _needs_yaml_quotes(single_val):
                out_lines.append(f"{emitted_key}: {_format_yaml_double_quoted(single_val)}")
            else:
                out_lines.append(f"{emitted_key}: {single_val}")

    if not saw_name:
        out_lines.insert(1, f"name: {_normalize_slug(fallback_name)}")

    out_lines.append("---")
    if body:
        return "\n".join(out_lines) + "\n" + body
    return "\n".join(out_lines) + "\n"


def remap_archive_relpath(rel_path: str) -> str:
    """Remap disallowed extensions and extensionless files deterministically."""
    if not isinstance(rel_path, str) or "\x00" in rel_path:
        raise SkillBundleError("PATH_TRAVERSAL", f"Invalid relative path: {rel_path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path):
        raise SkillBundleError("PATH_TRAVERSAL", f"Control character in relative path: {rel_path!r}")
    if os.name != "nt" and "\\" in rel_path:
        raise SkillBundleError("PATH_INVALID", f"Backslash forbidden in POSIX relative path: {rel_path!r}")
    parts = rel_path.replace("\\", "/").split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise SkillBundleError("PATH_TRAVERSAL", f"Invalid relative path: {rel_path!r}")

    for seg in parts:
        try:
            safe_fs.validate_safe_filename(seg)
        except safe_fs.UnsafeFilenameError as exc:
            raise SkillBundleError("PATH_INVALID", f"Unsafe path segment in {rel_path!r}: {exc.code}") from exc

    filename = parts[-1]
    stem, ext = os.path.splitext(filename)
    ext_low = ext.lower()
    if not ext_low:
        remapped = f"{filename}.txt"
    elif ext_low in EXTENSION_REMAP:
        remapped = f"{stem}{EXTENSION_REMAP[ext_low]}"
    else:
        remapped = filename

    try:
        safe_fs.validate_safe_filename(remapped)
    except safe_fs.UnsafeFilenameError as exc:
        raise SkillBundleError("PATH_INVALID", f"Unsafe remapped filename for {rel_path!r}: {exc.code}") from exc

    parts[-1] = remapped
    return "/".join(parts)


def _has_cookie_secret(text: str) -> bool:
    for m in _COOKIE_HDR_START_RE.finditer(text):
        raw_val = m.group(1).strip().strip("\"'")
        if raw_val == "[REDACTED]":
            continue
        for seg in raw_val.split(";"):
            if "=" not in seg:
                continue
            k, v = seg.split("=", 1)
            k_clean = k.strip()
            v_clean = v.strip().strip("\"'")
            if not k_clean or not v_clean or v_clean == "[REDACTED]":
                continue
            if k_clean.lower() in _COOKIE_ATTR_NAMES:
                continue
            if len(v_clean) >= 6:
                return True
    return False


def _has_credential_header_secret(text: str) -> bool:
    for m in _CREDENTIAL_HEADER_RE.finditer(text):
        raw = m.group(1).strip()
        val = raw.rstrip("},; \t").strip("\"'").strip()
        if not val or val == "[REDACTED]":
            continue
        low = val.lower()
        if low.startswith(("bearer ", "basic ")):
            parts = val.split(None, 1)
            scheme_rest = parts[1].strip().strip("\"'").strip() if len(parts) > 1 else ""
            if not scheme_rest or scheme_rest == "[REDACTED]":
                continue
        if len(val) >= 6:
            return True
    return False


def _detect_secret_kind(text: str) -> str | None:
    if _PEM_PRIVATE_KEY_RE.search(text):
        return "PEM private key material"
    if _GH_PAT_RE.search(text):
        return "GitHub PAT token"
    if _CLOUD_TOKEN_RE.search(text):
        return "Cloud/API credential token"
    if _BEARER_TOKEN_RE.search(text):
        return "Bearer token"
    if _has_credential_header_secret(text) or _has_cookie_secret(text):
        return "Credential header"
    if learning_engine._BASIC_AUTH_RE.search(text):
        return "Basic auth credential"
    if linear_jwt_scrubber.scrub_jwts_linear(text) != text:
        return "JWT credential"
    return None


def audit_content_for_secrets(content: str, rel_path: str) -> str:
    """Fail closed on secret material in rel_path or content and verify metadata hygiene."""
    # Audit rel_path first without echoing it on failure so path-embedded secrets never leak to stderr.
    if _detect_secret_kind(rel_path) is not None:
        raise SkillBundleError("SECRET_LEAK_BLOCKED", "Sensitive pattern detected in skill relative path")
    scrubbed_meta = learning_engine.scrub_sensitive_telemetry({"path": rel_path, "length": len(content)})
    if not isinstance(scrubbed_meta, dict) or scrubbed_meta.get("path") != rel_path:
        raise SkillBundleError("SECRET_LEAK_BLOCKED", "Sensitive pattern detected in skill relative path")

    secret_kind = _detect_secret_kind(content)
    if secret_kind is not None:
        raise SkillBundleError("SECRET_LEAK_BLOCKED", f"{secret_kind} in {rel_path}")
    return content


def validate_repo_slug(
    repo_slug: str,
    allowed_targets: Sequence[str] = DEFAULT_ALLOWED_SKILL_SYNC_TARGETS,
) -> str:
    """Validate owner/repo format and match against allowlist fnmatch patterns."""
    slug = (repo_slug or "").strip()
    if slug.count("/") != 1:
        raise SkillBundleError("REPO_SLUG_INVALID", f"Expected owner/repo, got {slug!r}")
    owner, repo = slug.split("/", 1)
    if not _OWNER_SLUG_RE.fullmatch(owner) or not _REPO_SLUG_RE.fullmatch(repo):
        raise SkillBundleError("REPO_SLUG_INVALID", f"Disallowed characters in {slug!r}")
    if repo in (".", "..") or ".." in slug:
        raise SkillBundleError("REPO_SLUG_INVALID", f"Traversal pattern in {slug!r}")
    if not any(fnmatch.fnmatchcase(slug, pat) for pat in allowed_targets):
        raise SkillBundleError("REPO_NOT_ALLOWLISTED", f"{slug!r} is not in allowed targets")
    return slug


def _supports_dirfd_walk() -> bool:
    return (
        os.name == "posix"
        and bool(_O_DIRECTORY)
        and bool(_O_NOFOLLOW)
        and os.open in os.supports_dir_fd
    )


def _open_regular_fd_anchored(path: Path, repo_dir: Path | None) -> int:
    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    if repo_dir is not None and _supports_dirfd_walk():
        rel_parts = path.relative_to(repo_dir).parts
        if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
            raise SkillBundleError("PATH_TRAVERSAL", f"Invalid relative path under repo_dir: {path}")
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(repo_dir, dir_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SkillBundleError("PATH_SYMLINK", f"Symlink repo_dir rejected: {repo_dir}") from exc
            raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot open repo_dir {repo_dir}: {exc}") from exc
        try:
            for seg in rel_parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise SkillBundleError("PATH_SYMLINK", f"Symlink component rejected: {seg}") from exc
                    raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot traverse {seg}: {exc}") from exc
                os.close(cur_fd)
                cur_fd = next_fd
            try:
                return os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise SkillBundleError("PATH_SYMLINK", f"Refusing symlink/junction: {path}") from exc
                raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot safely open {path}: {exc}") from exc
        finally:
            os.close(cur_fd)

    try:
        return os.open(path, file_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SkillBundleError("PATH_SYMLINK", f"Refusing symlink/junction: {path}") from exc
        raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot safely open {path}: {exc}") from exc


def _open_read_nofollow_regular(path: Path, max_bytes: int, *, repo_dir: Path | None = None) -> bytes:
    """Read a regular file without following symlinks, hardlinks, or blocking on FIFOs."""
    if safe_fs.is_link_or_junction(path):
        raise SkillBundleError("PATH_SYMLINK", f"Refusing symlink/junction: {path}")
    fd = _open_regular_fd_anchored(path, repo_dir)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SkillBundleError("PATH_NOT_REGULAR", f"Non-regular file rejected: {path}")
        if st.st_nlink > 1:
            raise SkillBundleError("PATH_HARDLINK", f"Hardlinked file rejected: {path}")
        if st.st_size > max_bytes:
            raise SkillBundleError(
                "SKILL_PACKAGE_SIZE_EXCEEDED",
                f"File exceeds {max_bytes} bytes: {path}",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError as exc:
                raise SkillBundleError("PATH_NOT_REGULAR", f"Non-blocking read refused: {path}") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SkillBundleError(
                    "SKILL_PACKAGE_SIZE_EXCEEDED",
                    f"File exceeded {max_bytes} bytes while reading: {path}",
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _assert_no_symlink_components(path: Path, stop_at: Path) -> None:
    cur = path
    stop_resolved = stop_at.resolve()
    while True:
        if safe_fs.is_link_or_junction(cur):
            raise SkillBundleError("PATH_SYMLINK", f"Symlink component rejected: {cur}")
        if cur == stop_at or cur.resolve() == stop_resolved:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _resolve_git_head_sha(repo_dir: Path) -> str:
    resolved_repo = repo_dir.resolve()
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "--no-optional-locks",
        "-C",
        str(resolved_repo),
        "rev-parse",
        "--show-toplevel",
        "HEAD",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=clean_env,
            timeout=GIT_SUBPROCESS_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SkillBundleError(
            "GIT_HEAD_UNAVAILABLE",
            f"Unable to invoke git for {resolved_repo.name}",
        ) from exc
    if proc.returncode != 0:
        raise SkillBundleError(
            "GIT_HEAD_UNAVAILABLE",
            f"git rev-parse failed with exit code {proc.returncode}",
        )
    out_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if len(out_lines) != 2:
        raise SkillBundleError("GIT_HEAD_INVALID", "Unexpected git rev-parse output")
    toplevel_raw, sha = out_lines
    if Path(toplevel_raw).resolve() != resolved_repo:
        raise SkillBundleError(
            "REPO_ROOT_MISMATCH",
            "repo_dir must be the Git repository root",
        )
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SkillBundleError("GIT_HEAD_INVALID", "Unexpected HEAD SHA format")
    return sha


def _discover_skill_dirs(repo_dir: Path) -> list[Path]:
    """Walk repo_dir safely (skipping .git) and collect directories containing SKILL.md."""
    skill_dirs: list[Path] = []
    repo_resolved = repo_dir.resolve()

    for dirpath, dirnames, filenames in os.walk(repo_dir, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        # Exclude .git directory at all levels.
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            cand = cur_dir / d
            if safe_fs.is_link_or_junction(cand):
                raise SkillBundleError("PATH_SYMLINK", f"Symlink directory rejected: {cand}")
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        if "SKILL.md" in filenames:
            _assert_no_symlink_components(cur_dir, repo_dir)
            if safe_fs.is_link_or_junction(cur_dir / "SKILL.md"):
                raise SkillBundleError("PATH_SYMLINK", f"Symlink SKILL.md rejected: {cur_dir / 'SKILL.md'}")
            cur_resolved = cur_dir.resolve()
            if repo_resolved not in cur_resolved.parents and cur_resolved != repo_resolved:
                raise SkillBundleError("PATH_TRAVERSAL", f"Skill dir escaped repo root: {cur_dir}")
            skill_dirs.append(cur_dir)

    skill_dirs.sort(key=lambda p: p.relative_to(repo_dir).as_posix())

    # Reject nested SKILL.md directories so inner skills are never double-exported unnormalized.
    resolved_skill_set = {p.resolve() for p in skill_dirs}
    for sdir in skill_dirs:
        s_res = sdir.resolve()
        for anc in s_res.parents:
            if anc in resolved_skill_set:
                raise SkillBundleError(
                    "SKILL_NESTED_UNSUPPORTED",
                    f"Nested skill directory rejected: {sdir.relative_to(repo_dir).as_posix()}",
                )
    return skill_dirs


def _export_single_skill(repo_dir: Path, skill_dir: Path) -> dict[str, Any]:
    rel_dir = skill_dir.relative_to(repo_dir).as_posix()
    fallback_name = skill_dir.name if rel_dir != "." else repo_dir.name
    entry_count = 0
    raw_total_bytes = 0
    norm_total_bytes = 0
    files_map: dict[str, str] = {}
    seen_lower_paths: set[str] = set()
    skill_name: str | None = None

    for dirpath, dirnames, filenames in os.walk(skill_dir, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            cand_dir = cur_dir / d
            if safe_fs.is_link_or_junction(cand_dir):
                raise SkillBundleError("PATH_SYMLINK", f"Symlink directory rejected: {cand_dir}")
            entry_count += 1
            if entry_count > MAX_ARCHIVE_ENTRIES:
                raise SkillBundleError(
                    "SKILL_ARCHIVE_ENTRY_CAP_EXCEEDED",
                    f"{rel_dir} exceeds {MAX_ARCHIVE_ENTRIES} ZIP entries",
                )
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname == ".git":
                continue
            low_fname = fname.lower()
            if (
                low_fname in FORBIDDEN_SECRET_FILENAMES
                or low_fname.startswith(".env.")
                or low_fname.endswith(FORBIDDEN_SECRET_SUFFIXES)
            ):
                raise SkillBundleError(
                    "SECRET_LEAK_BLOCKED",
                    f"Forbidden secret artifact in {rel_dir}: {fname}",
                )
            fpath = cur_dir / fname
            _assert_no_symlink_components(fpath, repo_dir)
            entry_count += 1
            if entry_count > MAX_ARCHIVE_ENTRIES:
                raise SkillBundleError(
                    "SKILL_ARCHIVE_ENTRY_CAP_EXCEEDED",
                    f"{rel_dir} exceeds {MAX_ARCHIVE_ENTRIES} ZIP entries",
                )
            raw_bytes = _open_read_nofollow_regular(fpath, MAX_FILE_BYTES, repo_dir=repo_dir)
            raw_total_bytes += len(raw_bytes)
            if raw_total_bytes > MAX_PACKAGE_BYTES:
                raise SkillBundleError(
                    "SKILL_PACKAGE_SIZE_EXCEEDED",
                    f"{rel_dir} exceeds {MAX_PACKAGE_BYTES} bytes",
                )
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SkillBundleError(
                    "SKILL_NON_UTF8_FILE",
                    f"Non-UTF-8 file in {rel_dir}: {fpath.name}",
                ) from exc

            rel_file = fpath.relative_to(skill_dir).as_posix()
            # Audit raw content before normalization so secrets in stripped frontmatter still fail closed.
            audit_content_for_secrets(text, f"{rel_dir}/{rel_file}")
            if rel_file == "SKILL.md":
                norm_rel = rel_file
                skill_name = _extract_normalized_name(text, fallback_name)
                norm_text = normalize_skill_markdown(text, fallback_name)
            else:
                norm_rel = remap_archive_relpath(rel_file)
                norm_text = text

            audit_content_for_secrets(norm_text, f"{rel_dir}/{rel_file}")
            norm_bytes_len = len(norm_text.encode("utf-8"))
            norm_total_bytes += norm_bytes_len
            if norm_total_bytes > MAX_PACKAGE_BYTES:
                raise SkillBundleError(
                    "SKILL_PACKAGE_SIZE_EXCEEDED",
                    f"{rel_dir} normalized payload exceeds {MAX_PACKAGE_BYTES} bytes",
                )

            norm_rel_low = norm_rel.lower()
            if norm_rel in files_map or norm_rel_low in seen_lower_paths:
                raise SkillBundleError(
                    "SKILL_PATH_COLLISION",
                    f"Normalized path collision in {rel_dir}: {norm_rel}",
                )
            seen_lower_paths.add(norm_rel_low)
            files_map[norm_rel] = norm_text

    hasher = hashlib.sha256()
    for rel_key in sorted(files_map):
        hasher.update(rel_key.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(files_map[rel_key].encode("utf-8"))
        hasher.update(b"\x00")

    return {
        "name": skill_name or _normalize_slug(fallback_name),
        "rel_dir": rel_dir,
        "entry_count": entry_count,
        "total_bytes": norm_total_bytes,
        "skill_sha256": hasher.hexdigest(),
        "files": dict(sorted(files_map.items())),
    }


def _validate_io_target_path(path: Path, label: str) -> None:
    if ".." in path.parts:
        raise SkillBundleError("PATH_TRAVERSAL", f"Traversal in {label}: {path}")
    if safe_fs.is_link_or_junction(path):
        raise SkillBundleError("PATH_SYMLINK", f"{label} cannot be a symlink: {path}")
    if path.parent != path and safe_fs.is_link_or_junction(path.parent):
        raise SkillBundleError("PATH_SYMLINK", f"{label} parent cannot be a symlink: {path.parent}")
    if os.path.lexists(path):
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot stat {label}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise SkillBundleError("PATH_NOT_REGULAR", f"{label} must be a regular file: {path}")


def _assert_not_inside_repo(target: Path, repo_resolved: Path, label: str) -> None:
    target_resolved = target.parent.resolve(strict=False) / target.name
    if target_resolved == repo_resolved or repo_resolved in target_resolved.parents:
        raise SkillBundleError(
            "PHASE0_READONLY_VIOLATION",
            f"{label} cannot be located inside read-only repo_dir",
        )


def _assert_distinct_targets(state_path: Path, out_path: Path) -> None:
    lock_path = state_path.with_name(f".{state_path.name}.lock")
    out_resolved = out_path.parent.resolve(strict=False) / out_path.name
    for other, desc in ((state_path, "state_file"), (lock_path, "state_file lock")):
        other_resolved = other.parent.resolve(strict=False) / other.name
        if other_resolved == out_resolved:
            raise SkillBundleError("PATH_ALIAS_CONFLICT", f"{desc} and out_file must be distinct paths")
        if os.path.lexists(other) and os.path.lexists(out_path):
            st_other = os.lstat(other)
            st_out = os.lstat(out_path)
            if st_other.st_dev == st_out.st_dev and st_other.st_ino == st_out.st_ino:
                raise SkillBundleError("PATH_ALIAS_CONFLICT", f"{desc} and out_file share the same inode")


def _read_regular_file_strict_parent(path: Path, limit: int) -> bytes | None:
    """Read regular file verifying leaf-parent directory is non-symlink on POSIX."""
    if _supports_dirfd_walk():
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            dfd = os.open(path.parent, dir_flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP or (
                exc.errno == errno.ENOTDIR and safe_fs.is_link_or_junction(path.parent)
            ):
                raise SkillBundleError("PATH_SYMLINK", f"Symlink parent rejected: {path.parent}") from exc
            raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot open parent of {path}: {exc}") from exc
        try:
            try:
                fd = os.open(path.name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dfd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise SkillBundleError("PATH_SYMLINK", f"Symlink file rejected: {path}") from exc
                raise SkillBundleError("STATE_LEDGER_CORRUPT", f"Cannot read {path}: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                    raise SkillBundleError("STATE_LEDGER_CORRUPT", f"State ledger non-regular or oversized: {path}")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise SkillBundleError("STATE_LEDGER_CORRUPT", f"State ledger exceeds {limit} bytes")
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)

    try:
        raw = safe_fs.read_regular_file(path, limit=limit, missing_ok=False)
    except FileNotFoundError:
        return None
    if raw is None:
        raise SkillBundleError("STATE_LEDGER_CORRUPT", f"State ledger unreadable or oversized: {path}")
    return raw


@contextlib.contextmanager
def _state_ledger_lock(state_path: Path) -> Iterator[None]:
    """Serialize read-modify-write access to state_file on POSIX using dirfd-anchored flock."""
    if fcntl is None or os.name != "posix" or not _supports_dirfd_walk():
        yield
        return
    lock_name = f".{state_path.name}.lock"
    try:
        dfd = safe_fs._ensure_parent_dirfd(state_path.parent, 0o700)
    except OSError as exc:
        cur_anc = state_path.parent
        while not os.path.lexists(cur_anc) and cur_anc.parent != cur_anc:
            cur_anc = cur_anc.parent
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and safe_fs.is_link_or_junction(cur_anc)
        ):
            raise SkillBundleError("PATH_SYMLINK", f"state_file parent cannot be a symlink: {state_path.parent}") from exc
        raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot open state_file parent: {exc}") from exc

    lfd = -1
    try:
        flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        try:
            lfd = os.open(lock_name, flags, 0o600, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SkillBundleError("PATH_SYMLINK", f"Lock path cannot be a symlink: {lock_name}") from exc
            raise SkillBundleError("PATH_NOT_REGULAR", f"Cannot open lock file: {exc}") from exc
        st = os.fstat(lfd)
        if not stat.S_ISREG(st.st_mode):
            raise SkillBundleError("PATH_NOT_REGULAR", f"Lock file is non-regular: {lock_name}")
        if st.st_nlink > 1:
            raise SkillBundleError("PATH_HARDLINK", f"Hardlinked lock file rejected: {lock_name}")
        os.fchmod(lfd, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lfd, fcntl.LOCK_UN)
    finally:
        if lfd >= 0:
            os.close(lfd)
        os.close(dfd)


def load_state_ledger(state_file: Path) -> dict[str, Any]:
    _validate_io_target_path(state_file, "state_file")
    raw = _read_regular_file_strict_parent(state_file, limit=MAX_STATE_LEDGER_BYTES)
    if raw is None:
        return {"schema_version": SCHEMA_VERSION, "baseline_shas": {}, "baseline_tree_shas": {}}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SkillBundleError("STATE_LEDGER_CORRUPT", f"Invalid state ledger: {exc}") from exc
    if not isinstance(data, dict):
        raise SkillBundleError("STATE_LEDGER_CORRUPT", "State ledger root must be a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise SkillBundleError("STATE_LEDGER_CORRUPT", "Unsupported state ledger schema_version")
    baseline_shas = data.get("baseline_shas", {})
    if not isinstance(baseline_shas, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in baseline_shas.items()
    ):
        raise SkillBundleError("STATE_LEDGER_CORRUPT", "State ledger baseline_shas must be a string map")
    baseline_tree_shas = data.get("baseline_tree_shas", {})
    if not isinstance(baseline_tree_shas, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in baseline_tree_shas.items()
    ):
        raise SkillBundleError("STATE_LEDGER_CORRUPT", "State ledger baseline_tree_shas must be a string map")
    return data


def _compute_tree_sha256(skills: list[dict[str, Any]]) -> str:
    hasher = hashlib.sha256()
    for skill in sorted(skills, key=lambda s: s["rel_dir"]):
        hasher.update(skill["rel_dir"].encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(skill["skill_sha256"].encode("utf-8"))
        hasher.update(b"\x00")
    return hasher.hexdigest()


def export_skill_bundle(
    *,
    repo_slug: str,
    repo_dir: Path,
    state_file: Path,
    out_file: Path,
    full: bool = False,
    allowed_targets: Sequence[str] = DEFAULT_ALLOWED_SKILL_SYNC_TARGETS,
    verify_preseal: bool = False,
    target_nickname: str = "desktop",
) -> dict[str, Any]:
    """Export a delta-only or full portable skill bundle and update the 0600 state ledger."""
    slug = validate_repo_slug(repo_slug, allowed_targets=allowed_targets)
    repo_path = Path(repo_dir)
    state_path = Path(state_file)
    out_path = Path(out_file)

    if ".." in repo_path.parts:
        raise SkillBundleError("PATH_TRAVERSAL", f"Traversal in repo_dir: {repo_path}")
    if safe_fs.is_link_or_junction(repo_path):
        raise SkillBundleError("PATH_SYMLINK", f"repo_dir cannot be a symlink: {repo_path}")
    if not repo_path.is_dir():
        raise SkillBundleError("REPO_DIR_MISSING", f"repo_dir does not exist: {repo_path}")

    repo_resolved = repo_path.resolve()
    _validate_io_target_path(state_path, "state_file")
    _validate_io_target_path(out_path, "out_file")
    _assert_not_inside_repo(state_path, repo_resolved, "state_file")
    _assert_not_inside_repo(out_path, repo_resolved, "out_file")
    _assert_distinct_targets(state_path, out_path)

    head_sha = _resolve_git_head_sha(repo_path)

    with _state_ledger_lock(state_path):
        ledger = load_state_ledger(state_path)
        baseline_shas: dict[str, str] = dict(ledger.get("baseline_shas", {}))
        baseline_tree_shas: dict[str, str] = dict(ledger.get("baseline_tree_shas", {}))
        baseline_sha = baseline_shas.get(slug)
        baseline_tree_sha = baseline_tree_shas.get(slug)

        skill_dirs = _discover_skill_dirs(repo_path)
        exported_skills = [_export_single_skill(repo_path, sdir) for sdir in skill_dirs]

        if verify_preseal:
            raw_skill_markdowns: dict[str, str] = {}
            for sdir, skill in zip(skill_dirs, exported_skills):
                raw_md_bytes = _open_read_nofollow_regular(
                    sdir / "SKILL.md",
                    MAX_FILE_BYTES,
                    repo_dir=repo_path,
                )
                raw_skill_markdowns[str(skill.get("rel_dir") or "").strip().strip("/")] = raw_md_bytes.decode("utf-8")
            preseal_bundle = private_bundle_preseal_hook.build_preseal_bundle_from_export(
                exported_skills,
                target_nickname=target_nickname,
                raw_skill_markdowns=raw_skill_markdowns,
            )
            verdict = private_bundle_preseal_hook.verify_private_repo_export_preseal(
                slug,
                preseal_bundle,
                approvals_used=MAX_APPROVALS,
            )
            if not verdict["allow_seal"]:
                raise SkillBundleError(
                    "BUNDLE_SKILL_EVAL_FAILED",
                    "; ".join(str(err) for err in verdict["errors"]),
                )

        changed_skills: dict[str, dict[str, Any]] = {}
        for skill in exported_skills:
            s_name = skill["name"]
            if s_name in changed_skills:
                raise SkillBundleError(
                    "SKILL_NAME_COLLISION",
                    f"Duplicate normalized skill name {s_name!r} at {skill['rel_dir']}",
                )
            changed_skills[s_name] = skill

        tree_sha256 = _compute_tree_sha256(exported_skills)

        changed = bool(full or baseline_sha != head_sha or baseline_tree_sha != tree_sha256)
        if not changed:
            bundle: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "phase0_readonly": PHASE0_READONLY,
                "max_approvals": MAX_APPROVALS,
                "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
                "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
                "repo_slug": slug,
                "head_sha": head_sha,
                "baseline_sha": baseline_sha,
                "changed": False,
                "tree_sha256": tree_sha256,
                "skill_count": len(exported_skills),
            }
        else:
            bundle = {
                "schema_version": SCHEMA_VERSION,
                "phase0_readonly": PHASE0_READONLY,
                "max_approvals": MAX_APPROVALS,
                "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
                "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
                "repo_slug": slug,
                "head_sha": head_sha,
                "baseline_sha": baseline_sha,
                "changed": True,
                "tree_sha256": tree_sha256,
                "skill_count": len(exported_skills),
                "changed_skills": changed_skills,
            }

        bundle_bytes = (json.dumps(bundle, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if not changed and len(bundle_bytes) >= MAX_HEARTBEAT_BYTES:
            raise SkillBundleError("HEARTBEAT_TOO_LARGE", f"Heartbeat is {len(bundle_bytes)} bytes")

        safe_fs.atomic_write_regular_file(out_path, bundle_bytes, mode=0o600)

        ledger_needs_update = (
            baseline_shas.get(slug) != head_sha
            or baseline_tree_shas.get(slug) != tree_sha256
            or not os.path.lexists(state_path)
        )
        if ledger_needs_update:
            baseline_shas[slug] = head_sha
            baseline_tree_shas[slug] = tree_sha256
            new_ledger = {
                "schema_version": SCHEMA_VERSION,
                "baseline_shas": baseline_shas,
                "baseline_tree_shas": baseline_tree_shas,
            }
            ledger_bytes = (json.dumps(new_ledger, sort_keys=True, indent=2) + "\n").encode("utf-8")
            safe_fs.atomic_write_regular_file(state_path, ledger_bytes, mode=0o600)
        return bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phase-0 READ_ONLY skill-tree digest and portable Drive bundle exporter",
    )
    parser.add_argument("--repo-slug", required=True, help="Allowlisted GitHub owner/repo slug")
    parser.add_argument("--repo-dir", required=True, help="Local Git checkout directory")
    parser.add_argument("--state-file", required=True, help="Path to 0600 baseline_shas JSON ledger")
    parser.add_argument("--out-file", required=True, help="Path to output portable bundle JSON")
    parser.add_argument("--full", action="store_true", help="Emit full skill payloads even if unchanged")
    parser.add_argument(
        "--verify-preseal",
        action="store_true",
        help="Run fail-closed SkillEvaluator pre-seal validation before writing output bundle",
    )
    parser.add_argument(
        "--target-nickname",
        default="desktop",
        help="Canonical target device nickname for pre-seal bundle validation",
    )
    args = parser.parse_args(argv)

    try:
        bundle = export_skill_bundle(
            repo_slug=args.repo_slug,
            repo_dir=Path(args.repo_dir),
            state_file=Path(args.state_file),
            out_file=Path(args.out_file),
            full=bool(args.full),
            verify_preseal=bool(args.verify_preseal),
            target_nickname=str(args.target_nickname),
        )
    except (SkillBundleError, ValueError, OSError) as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 2

    status = "CHANGED" if bundle["changed"] else "UNCHANGED"
    print(
        f"[OK] {status} {bundle['repo_slug']}@{bundle['head_sha'][:12]} "
        f"skills={bundle['skill_count']} tree={bundle['tree_sha256'][:12]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
