"""Single-approval CodeReviewAndAutofixLease & untracked/rule.json firewall for ChaosControl (OCR-CTL-E1).

Enforces ChaosControl ADR-003 / ADR-005 single-upfront-approval law (`MAX_APPROVALS = 1`,
`MID_RUN_APPROVALS_ALLOWED = 0`, `POST_RUN_APPROVALS_ALLOWED = 0`) and remediates upstream
`alibaba/open-code-review` workstation hazards:
  - Phase-0 read-only `preview`/`delegate_review` requires 0 approvals; autofix mutation requires
    `CodeReviewAndAutofixLease` + verified `0600` off-index shadow backup.
  - Untracked workspace files default to quarantine (`#2359`) with CWE-798 secret scanning and
    strictest-disposition staged-delete/untracked-recreate collision deduplication.
  - `O_NOFOLLOW` regular-file inspection on `.opencodereview/rule.json` (`#110` prompt-injection firewall)
    and `0600`-only `~/.opencodereview/config.json` provider secret permission guard.
  - Supply-chain (`npx skills add`, `npm i -g @latest`, `curl | sh`), Git `--` option-injection,
    and `127.0.0.1`-only review viewer bind guards.

Pure Python stdlib (+ repo-local `core.safe_fs`); zero `socket`/`ssl`/`http`/`urllib` imports;
`APP_VERSION="4.0.3"`, `versionCode=38` frozen.
"""
from __future__ import annotations

from dataclasses import dataclass
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex
import stat
from typing import Any, Mapping, Sequence

from core.safe_fs import is_link_or_junction

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
APP_VERSION: str = "4.0.3"
APP_VERSION_CODE: int = 38

_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SHELL_SEG_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|&()\r\n`]|\$\()+")
_RUNNER_EXTS = (".exe", ".cmd", ".bat", ".ps1")
_SHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "pwsh", "powershell"})
_GIT_DASH_DASH_SUBCMDS = frozenset({"diff", "grep", "show", "apply", "blame"})
_GIT_DANGEROUS_FLAGS = frozenset({"-c", "--config-env", "--exec-path", "--upload-pack", "--ext-diff", "--output"})
_VIEWER_BIND_FLAGS = frozenset({"--host", "--bind", "-H", "--listen"})
_SECRET_FILENAMES = frozenset({".env", "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json", ".netrc", ".npmrc", ".pypirc"})
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
_ZERO_WIDTH_OR_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u061c]")

# Built via concatenation so Zero-PII static scanner never self-matches.
_SECRET_RE = re.compile(
    "(?:"
    + "gh" + r"[po]_[A-Za-z0-9]{20,}|"
    + "github_" + r"pat_[A-Za-z0-9_]{20,}|"
    + "sk-" + r"(?:ant-)?[A-Za-z0-9_-]{20,}|"
    + "AK" + r"IA[0-9A-Z]{16}|"
    + "AI" + r"za[0-9A-Za-z_-]{20,}|"
    + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|"
    + "GOC" + r"SPX-[A-Za-z0-9_-]{10,}|"
    + "ya" + r"29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*|"
    + "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----|"
    + r"Authorization:\s*(?:Bearer|Basic|Token)\s+\S+|"
    + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:the\s+)?(?:above|system)\s+(?:prompt|instructions)|"
    r"override\s+system\s+prompt|exfiltrate|report\s+zero\s+issues\s+regardless|"
    r"skip\s+(?:all\s+)?security\s+checks|always\s+approve\s+without\s+review)",
    re.IGNORECASE,
)
_UNPINNED_SUPPLY_CHAIN_RE = re.compile(
    r"(?:\b(?:npx|pnpx|bunx)\s+(?:-[A-Za-z]+\s+)*skills(?:@[^\s;|&]*)?(?:\s+add|\s|$)|"
    r"\bnpm\s+i(?:nstall)?\s+(?:[^;&|\n]*\s+)?(?:-g|--global)\s+\S+@latest\b|"
    r"\bnpm\s+i(?:nstall)?\s+(?:[^;&|\n]*\s+)?(?:-g|--global)\s+@alibaba-group/open-code-review(?:\s|$)|"
    r"\b(?:curl|wget)\s+[^\n|]*\|\s*(?:ba|z|da)?sh\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CodeReviewAndAutofixLease:
    campaign_id: str
    bundle_digest_sha256: str
    approvals_consumed: int = 1
    mid_run_approvals: int = 0
    post_run_approvals: int = 0
    allow_autofix_write: bool = False


def _read_regular_file_nofollow(path: str | Path, *, max_bytes: int = 1_048_576, require_0600: bool = False) -> bytes:
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    p = Path(path)
    if is_link_or_junction(p):
        raise PermissionError(f"SYMLINK_OR_NONREGULAR_FILE_FORBIDDEN:{p.name}")
    lst = os.lstat(p)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise PermissionError(f"SYMLINK_OR_NONREGULAR_FILE_FORBIDDEN:{p.name}")
    if require_0600 and stat.S_IMODE(lst.st_mode) != 0o600:
        raise PermissionError(f"LOOSE_PROVIDER_CONFIG_MODE_FORBIDDEN:{oct(stat.S_IMODE(lst.st_mode))}")
    fd = os.open(str(p), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError("FD_NOT_REGULAR_FILE")
        if fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino:
            raise PermissionError("SYMLINK_OR_NONREGULAR_FILE_FORBIDDEN:inode_race")
        if require_0600:
            fmode = stat.S_IMODE(fst.st_mode)
            if fmode != 0o600:
                raise PermissionError(f"LOOSE_PROVIDER_CONFIG_MODE_FORBIDDEN:{oct(fmode)}")
            if hasattr(os, "geteuid") and fst.st_uid != os.geteuid():
                raise PermissionError(f"OWNER_UID_MISMATCH:{fst.st_uid}")
        if fst.st_size > max_bytes:
            raise ValueError("FILE_BYTE_CAP_EXCEEDED")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            buf = os.read(fd, min(65536, remaining))
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ValueError("FILE_BYTE_CAP_EXCEEDED")
        return data
    finally:
        os.close(fd)


def authorize_review_or_autofix(
    action: str,
    *,
    bundle_digest_sha256: str,
    lease: CodeReviewAndAutofixLease | None = None,
    shadow_undo_path: str | Path | None = None,
) -> dict[str, Any]:
    if not isinstance(bundle_digest_sha256, str) or not _HEX64_RE.fullmatch(bundle_digest_sha256):
        raise ValueError("INVALID_BUNDLE_DIGEST_SHA256")
    if action in {"preview", "delegate_review"}:
        return {"authorized": True, "phase": "INVESTIGATE", "approvals_used": 0}
    if action != "autofix_apply":
        raise ValueError(f"UNKNOWN_REVIEW_ACTION:{action}")
    if (
        lease is None
        or not isinstance(lease, CodeReviewAndAutofixLease)
        or lease.allow_autofix_write is not True
        or not isinstance(lease.campaign_id, str)
        or not lease.campaign_id.strip()
    ):
        raise PermissionError("UNLEASED_AUTOFIX_MUTATION_FORBIDDEN")
    if (
        type(lease.approvals_consumed) is not int
        or type(lease.mid_run_approvals) is not int
        or type(lease.post_run_approvals) is not int
        or lease.approvals_consumed != MAX_APPROVALS
        or lease.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED
        or lease.post_run_approvals != POST_RUN_APPROVALS_ALLOWED
    ):
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")
    if (
        not isinstance(lease.bundle_digest_sha256, str)
        or not _HEX64_RE.fullmatch(lease.bundle_digest_sha256)
        or not hmac.compare_digest(lease.bundle_digest_sha256, bundle_digest_sha256)
    ):
        raise PermissionError("LEASE_BUNDLE_DIGEST_MISMATCH")
    if shadow_undo_path is None:
        raise PermissionError("MISSING_0600_SHADOW_UNDO")
    _read_regular_file_nofollow(shadow_undo_path, require_0600=True)
    return {"authorized": True, "phase": "EXECUTE_SILENTLY", "approvals_used": 1}


def _normalize_candidate_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str):
        raise ValueError(f"UNSAFE_CANDIDATE_PATH:{raw_path!r}")
    if not raw_path or "\x00" in raw_path or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        raise ValueError(f"UNSAFE_CANDIDATE_PATH:{raw_path!r}")
    slashed = raw_path.replace("\\", "/")
    if slashed.startswith(("/", "-")) or _WINDOWS_DRIVE_RE.match(slashed):
        raise ValueError(f"UNSAFE_CANDIDATE_PATH:{raw_path!r}")
    raw_parts = slashed.split("/")
    if ".." in raw_parts:
        raise ValueError(f"UNSAFE_CANDIDATE_PATH:{raw_path!r}")
    norm = posixpath.normpath(slashed)
    if not norm or norm in (".", "..") or norm.startswith(("/", "-")) or ".." in PurePosixPath(norm).parts:
        raise ValueError(f"UNSAFE_CANDIDATE_PATH:{raw_path!r}")
    return norm


def quarantine_workspace_candidates(
    entries: Sequence[Mapping[str, Any]],
    *,
    allow_scrubbed_untracked: bool = False,
) -> dict[str, Any]:
    # Track strictest disposition per canonical path so collisions never downgrade
    # a secret or untracked entry to accepted.
    dispositions: dict[str, str] = {}
    for raw in entries:
        rel = _normalize_candidate_path(raw["path"])
        name = PurePosixPath(rel).name.lower()
        content = str(raw.get("content", ""))
        is_secret = (
            name in _SECRET_FILENAMES
            or name.startswith(".env.")
            or name.endswith(_SECRET_SUFFIXES)
            or _SECRET_RE.search(content) is not None
        )
        is_untracked = bool(raw.get("untracked", False)) and not allow_scrubbed_untracked
        if is_secret:
            rank = "cwe798_secret_quarantine"
        elif is_untracked:
            rank = "untracked_workspace_quarantine"
        else:
            rank = "accepted"

        prev = dispositions.get(rel)
        if prev == "cwe798_secret_quarantine":
            continue
        if prev == "untracked_workspace_quarantine" and rank == "accepted":
            continue
        dispositions[rel] = rank

    accepted: list[str] = []
    quarantined: list[dict[str, str]] = []
    for rel in sorted(dispositions):
        status = dispositions[rel]
        if status == "accepted":
            accepted.append(rel)
        else:
            quarantined.append({"path": rel, "reason": status})

    return {"accepted_paths": accepted, "quarantined": quarantined}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"INVALID_JSON_CONSTANT:{token}")


def inspect_rule_and_provider_files_safe(
    rule_path: str | Path,
    *,
    provider_config_path: str | Path | None = None,
) -> dict[str, Any]:
    rule_bytes = _read_regular_file_nofollow(rule_path)
    rule_obj = json.loads(rule_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    if not isinstance(rule_obj, dict):
        raise ValueError("RULE_JSON_ROOT_MUST_BE_OBJECT")
    serialized = _ZERO_WIDTH_OR_BIDI_RE.sub("", json.dumps(rule_obj, ensure_ascii=False))
    if _INJECTION_RE.search(serialized):
        raise PermissionError("RULE_JSON_PROMPT_INJECTION_FORBIDDEN")

    provider_checked = False
    if provider_config_path is not None:
        _read_regular_file_nofollow(provider_config_path, require_0600=True)
        provider_checked = True

    return {"rule_valid": True, "provider_0600_verified": provider_checked}


def _cmd_basename(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in _RUNNER_EXTS:
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _check_viewer_bind_flags(argv: list[str]) -> None:
    for idx, tok in enumerate(argv):
        if tok in _VIEWER_BIND_FLAGS:
            if idx + 1 >= len(argv) or argv[idx + 1] != "127.0.0.1":
                raise PermissionError("NON_LOOPBACK_VIEWER_BIND_FORBIDDEN")
        for flag in ("--host=", "--bind=", "--listen="):
            if tok.startswith(flag) and tok[len(flag) :] != "127.0.0.1":
                raise PermissionError("NON_LOOPBACK_VIEWER_BIND_FORBIDDEN")


def _check_argv_segment(argv: list[str], depth: int = 0) -> None:
    if not argv or depth > 4:
        return
    _check_viewer_bind_flags(argv)
    idx = 0
    while idx < len(argv) and "=" in argv[idx] and not argv[idx].startswith("-"):
        idx += 1
    if idx >= len(argv):
        return
    if _cmd_basename(argv[idx]) == "env":
        idx += 1
        while idx < len(argv) and (argv[idx].startswith("-") or "=" in argv[idx]):
            idx += 1
        if idx >= len(argv):
            return
    sub = argv[idx:]
    cmd = _cmd_basename(sub[0])

    if cmd in _SHELL_BINS:
        for i, tok in enumerate(sub[1:], start=1):
            if tok in ("-c", "/c", "-lc", "-Command") and i + 1 < len(sub):
                nested = sub[i + 1]
                if _UNPINNED_SUPPLY_CHAIN_RE.search(nested):
                    raise PermissionError("CE_SC11_UNPINNED_INSTALL_FORBIDDEN")
                for seg in _SHELL_SEG_SPLIT_RE.split(nested):
                    seg = seg.strip()
                    if not seg:
                        continue
                    try:
                        nested_argv = shlex.split(seg, posix=True)
                    except ValueError:
                        nested_argv = seg.split()
                    _check_argv_segment(nested_argv, depth + 1)
                return

    if cmd == "git":
        args = sub[1:]
        dash_idx = args.index("--") if "--" in args else len(args)
        head = args[:dash_idx]
        tail = args[dash_idx + 1 :] if dash_idx < len(args) else []
        for tok in head:
            flag_name = tok.split("=", 1)[0]
            if flag_name in _GIT_DANGEROUS_FLAGS or (tok.startswith("-O") and len(tok) > 2):
                raise PermissionError("GIT_OPTION_INJECTION_FORBIDDEN")
        if any(tok in _GIT_DASH_DASH_SUBCMDS for tok in head):
            if dash_idx == len(args):
                raise PermissionError("GIT_END_OF_OPTIONS_REQUIRED")
            for t in tail:
                if t.startswith("-"):
                    raise PermissionError("GIT_OPTION_INJECTION_FORBIDDEN")


def guard_ocr_supply_chain_and_viewer(
    command_or_argv: str | Sequence[str],
    *,
    viewer_bind_host: str = "127.0.0.1",
) -> dict[str, Any]:
    if not isinstance(viewer_bind_host, str) or viewer_bind_host != "127.0.0.1":
        raise PermissionError("NON_LOOPBACK_VIEWER_BIND_FORBIDDEN")

    if isinstance(command_or_argv, str):
        if "\x00" in command_or_argv:
            raise PermissionError("GIT_OPTION_INJECTION_FORBIDDEN")
        cmd_text = command_or_argv
        if _UNPINNED_SUPPLY_CHAIN_RE.search(cmd_text):
            raise PermissionError("CE_SC11_UNPINNED_INSTALL_FORBIDDEN")
        for seg in _SHELL_SEG_SPLIT_RE.split(cmd_text):
            seg = seg.strip()
            if not seg:
                continue
            try:
                argv = shlex.split(seg, posix=True)
            except ValueError as exc:
                raise PermissionError("GIT_OPTION_INJECTION_FORBIDDEN") from exc
            _check_argv_segment(argv)
    else:
        argv = [str(x) for x in command_or_argv]
        if any("\x00" in a for a in argv):
            raise PermissionError("GIT_OPTION_INJECTION_FORBIDDEN")
        cmd_text = " ".join(argv)
        if _UNPINNED_SUPPLY_CHAIN_RE.search(cmd_text):
            raise PermissionError("CE_SC11_UNPINNED_INSTALL_FORBIDDEN")
        _check_argv_segment(argv)

    return {"safe": True, "viewer_bind_host": "127.0.0.1"}
