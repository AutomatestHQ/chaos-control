"""ICM Stage-Gate Guard for ChaosControl (ADR-003 / ADR-005).

Clean-room assimilation of RinDig/icm-architect (MIT) and
Interpretable Context Methodology (arXiv:2603.16021v2, MIT):
- Compiles N-stage `stages/NN_*/CONTEXT.md` pipelines into a single-upfront-approval
  execution plan (MAX_APPROVALS = 1, 0 mid-run or post-run popups).
- Evaluates automated `check.md` first-line verdicts (`pass` | `fail: <reason>`),
  halting downstream stages fail-closed with `STAGE_CHECK_FAILED_HALT` and marking
  recoverable branches `SKIPPED_LEFT_UNTOUCHED`.
- Enforces `Do NOT load` exclusions, `Write Scope` locks, `<= 8,000`-token stage
  context ceilings, symlink-refusing `O_NOFOLLOW` `0600` receipt writes via
  `core.safe_fs`, and Restructure safety gates (Step-1 backup receipt, case-fold
  collision rejection, SHA-256 copy-verify-before-`_archive/` parity).
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import hmac
import json
import os
import posixpath
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from core.safe_fs import (
    UnsafeFilenameError,
    atomic_write_under_root,
    is_link_or_junction,
    validate_safe_filename,
)

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"
MAX_STAGE_TOKENS = 8_000
MAX_STAGE_READ_BYTES = 16 * 1024 * 1024  # 16 MiB bound against OOM
MAX_WORKSPACE_ENTRIES = 10_000

STAGE_CHECK_FAILED_HALT = "STAGE_CHECK_FAILED_HALT"
SKIPPED_LEFT_UNTOUCHED = "SKIPPED_LEFT_UNTOUCHED"
STAGE_WRITE_SCOPE_VIOLATION = "STAGE_WRITE_SCOPE_VIOLATION"
DO_NOT_LOAD_VIOLATION = "DO_NOT_LOAD_VIOLATION"
STAGE_TOKEN_BUDGET_EXCEEDED = "STAGE_TOKEN_BUDGET_EXCEEDED"
RESTRUCTURE_BACKUP_REQUIRED = "RESTRUCTURE_BACKUP_REQUIRED"
CASE_FOLD_COLLISION_DETECTED = "CASE_FOLD_COLLISION_DETECTED"
ARCHIVE_HASH_MISMATCH = "ARCHIVE_HASH_MISMATCH"
SYMLINK_FORBIDDEN = "SYMLINK_FORBIDDEN"

_STAGE_DIR_RE = re.compile(r"^(\d{2})_([a-z0-9][a-z0-9_-]*)\Z")
_FAIL_VERDICT_RE = re.compile(r"^fail:\s*(\S.*)\Z", re.IGNORECASE)
_SECTION_RE = re.compile(r"^##\s+(.+?)\s*\Z")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{6,64}\Z")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_NEGATED_RECOVERABLE_RE = re.compile(r"\b(?:not\s+(?:a\s+)?|non[\s_-]+)recoverable\b", re.IGNORECASE)
_RECOVERABLE_RE = re.compile(r"(?<![a-z_-])recoverable\b", re.IGNORECASE)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_NON_REGULAR_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ELOOP", None),
        getattr(errno, "ENXIO", None),
        getattr(errno, "EISDIR", None),
        getattr(errno, "ENOTDIR", None),
        getattr(errno, "EMLINK", None),
    )
    if e is not None
)


class IcmGateError(ValueError):
    """Fail-closed violation raised by ICM stage-gate and restructure checks."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class StageSpec:
    stage_id: str
    context_path: str
    estimated_tokens: int
    do_not_load_globs: tuple[str, ...]
    write_scope_prefixes: tuple[str, ...]
    recoverable_branch: bool = False
    context_sha256: str = ""


@dataclass(frozen=True)
class StageOutcome:
    stage_id: str
    status: str  # "PASS" | "STAGE_CHECK_FAILED_HALT" | "SKIPPED_LEFT_UNTOUCHED"
    reason: str = ""
    receipt_path: str = ""


@dataclass(frozen=True)
class TwoGateExecutionPlan:
    workspace_root: str
    max_approvals: int = MAX_APPROVALS
    mid_run_approvals_allowed: int = MID_RUN_APPROVALS_ALLOWED
    post_run_approvals_allowed: int = POST_RUN_APPROVALS_ALLOWED
    mid_run_approval_policy: str = MID_RUN_APPROVAL_POLICY
    post_run_approval_policy: str = POST_RUN_APPROVAL_POLICY
    stages: tuple[StageSpec, ...] = ()
    plan_digest_sha256: str = ""


def estimate_tokens(text: str) -> int:
    """Match ICM ceiling formula `(chars + 3) // 4`."""
    if not text:
        return 0
    return (len(text) + 3) // 4


def _strip_dot_slash(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _normalize_rel_parts(rel_path: str, *, error_code: str) -> tuple[str, ...]:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise IcmGateError(error_code, f"invalid relative path: {rel_path!r}")
    if "\\" in rel_path:
        raise IcmGateError(error_code, f"backslash forbidden in relative path: {rel_path!r}")
    if rel_path.startswith("/") or _DRIVE_PREFIX_RE.match(rel_path):
        raise IcmGateError(error_code, f"absolute path forbidden: {rel_path!r}")
    raw_parts = PurePosixPath(rel_path).parts
    if raw_parts and raw_parts[0] == ".":
        raw_parts = raw_parts[1:]
    if not raw_parts or any(part in ("", ".", "..") for part in raw_parts):
        raise IcmGateError(error_code, f"unsafe relative path: {rel_path!r}")
    return raw_parts


def _assert_no_symlink_under_root(real_root: Path, rel_parts: tuple[str, ...]) -> Path:
    """Walk every unresolved component under `real_root` and refuse symlinks/junctions."""
    cur = real_root
    for part in rel_parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise IcmGateError(SYMLINK_FORBIDDEN, str(cur))
    return cur


def _read_bounded_fd(fd: int, path: Path, max_bytes: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise IcmGateError(SYMLINK_FORBIDDEN, f"non-regular file: {path}")
    if st.st_size > max_bytes:
        raise IcmGateError(STAGE_TOKEN_BUDGET_EXCEEDED, f"file exceeds {max_bytes} bytes: {path}")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise IcmGateError(STAGE_TOKEN_BUDGET_EXCEEDED, f"file exceeds {max_bytes} bytes: {path}")
        chunks.append(chunk)
    return b"".join(chunks)


def _open_regular_under_root_dirfd(real_root: Path, rel_parts: tuple[str, ...], path: Path) -> int:
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
    cur_fd = os.open(real_root, dir_flags)
    try:
        for seg in rel_parts[:-1]:
            next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            prev_fd = cur_fd
            cur_fd = next_fd
            os.close(prev_fd)
        return os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)


def _read_regular_bytes(root: Path, path: Path, *, max_bytes: int = MAX_STAGE_READ_BYTES) -> bytes:
    if is_link_or_junction(root):
        raise IcmGateError(SYMLINK_FORBIDDEN, str(root))
    real_root = root.resolve(strict=True)
    if is_link_or_junction(path):
        raise IcmGateError(SYMLINK_FORBIDDEN, str(path))
    if path.is_absolute():
        try:
            rel_parts = path.relative_to(real_root).parts
        except ValueError:
            try:
                rel_parts = path.relative_to(root).parts
            except ValueError as exc:
                raise IcmGateError(SYMLINK_FORBIDDEN, f"path escapes root: {path}") from exc
    else:
        rel_parts = path.parts
    if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
        raise IcmGateError(SYMLINK_FORBIDDEN, f"unsafe path relative to root: {path}")
    unresolved = _assert_no_symlink_under_root(real_root, rel_parts)
    real_target = unresolved.resolve(strict=True)
    if real_target != real_root and real_root not in real_target.parents:
        raise IcmGateError(SYMLINK_FORBIDDEN, f"path escapes root: {path}")
    use_dirfd = os.name == "posix" and os.open in os.supports_dir_fd and _O_DIRECTORY != 0
    try:
        if use_dirfd:
            fd = _open_regular_under_root_dirfd(real_root, rel_parts, path)
        else:
            flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
            fd = os.open(real_target, flags)
    except OSError as exc:
        if exc.errno in _NON_REGULAR_ERRNOS:
            raise IcmGateError(SYMLINK_FORBIDDEN, f"non-regular file: {path}") from exc
        raise
    try:
        return _read_bounded_fd(fd, path, max_bytes)
    finally:
        os.close(fd)


def _read_regular_text(root: Path, path: Path) -> str:
    try:
        return _read_regular_bytes(root, path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"file is not valid UTF-8: {path.name}") from exc


def _write_private_bytes(root: Path, rel_path: str, data: bytes) -> Path:
    """Atomically write a `0600` regular file (`O_NOFOLLOW` + parent `fsync`) inside `root`."""
    rel_parts = _normalize_rel_parts(rel_path, error_code=STAGE_WRITE_SCOPE_VIOLATION)
    for part in rel_parts:
        try:
            validate_safe_filename(part)
        except UnsafeFilenameError as exc:
            raise IcmGateError(STAGE_WRITE_SCOPE_VIOLATION, str(exc)) from exc
    if is_link_or_junction(root):
        raise IcmGateError(SYMLINK_FORBIDDEN, str(root))
    real_root = root.resolve(strict=True)
    # Walk every unresolved component BEFORE creating parents or writing.
    dest = _assert_no_symlink_under_root(real_root, rel_parts)
    resolved_parent = dest.parent.resolve(strict=False)
    if resolved_parent != real_root and real_root not in resolved_parent.parents:
        raise IcmGateError(SYMLINK_FORBIDDEN, f"receipt parent escapes root: {rel_path}")
    try:
        atomic_write_under_root(real_root, rel_parts, data, mode=0o600, parent_mode=0o700)
    except OSError as exc:
        if exc.errno in _NON_REGULAR_ERRNOS:
            raise IcmGateError(SYMLINK_FORBIDDEN, str(dest)) from exc
        raise
    return dest


def write_private_receipt(root: Path, rel_path: str, content: str) -> Path:
    """Write a `0600` regular UTF-8 file (`O_NOFOLLOW` + parent `fsync`) inside `root`."""
    return _write_private_bytes(root, rel_path, content.encode("utf-8"))


def _parse_context_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        m = _SECTION_RE.match(raw)
        if m:
            current = m.group(1).strip().lower()
            sections.setdefault(current, [])
            continue
        if current is not None:
            stripped = raw.strip()
            if stripped.startswith(("-", "*")):
                item = stripped[1:].strip().strip("`")
                if item:
                    sections[current].append(item)
    return sections


def _is_recoverable_branch(ctx_text: str) -> bool:
    cleaned = _NEGATED_RECOVERABLE_RE.sub("", ctx_text)
    return bool(_RECOVERABLE_RE.search(cleaned))


def parse_check_verdict(text: str) -> tuple[bool, str]:
    """Parse `check.md` first-line verdict (`pass` or `fail: <reason>`)."""
    lines = text.splitlines()
    first_line = (lines[0] if lines else "").strip()
    if first_line.lower() == "pass":
        return True, ""
    m = _FAIL_VERDICT_RE.match(first_line)
    if m:
        return False, m.group(1).strip()
    return False, "first line must be 'pass' or 'fail: <reason>'"


def detect_case_fold_collisions(paths: list[str] | tuple[str, ...]) -> list[str]:
    """Reject Windows/macOS case-folded destination collisions (`CONTEXT.md` vs `context.md`)."""
    collisions: list[str] = []
    seen_by_parent: dict[str, dict[str, str]] = {}
    for raw in paths:
        norm = posixpath.normpath(_strip_dot_slash(raw)).strip("/")
        if "/" in norm:
            parent, name = norm.rsplit("/", 1)
        else:
            parent, name = ".", norm
        folded = name.casefold()
        bucket = seen_by_parent.setdefault(parent.casefold(), {})
        prev = bucket.get(folded)
        if prev is not None and prev != name:
            collisions.append(f"{parent}: '{prev}' collides with '{name}'")
        else:
            bucket[folded] = name
    return collisions


def assert_restructure_backup_receipt(receipt: dict[str, Any] | None) -> None:
    """Require Step-1 backup or clean-git receipt before restructuring (`icm-architect#16`)."""
    if not isinstance(receipt, dict):
        raise IcmGateError(RESTRUCTURE_BACKUP_REQUIRED, "missing backup/clean-git receipt")
    head_sha = receipt.get("head_sha")
    if receipt.get("clean_git_tree") is True and isinstance(head_sha, str) and _GIT_SHA_RE.fullmatch(head_sha):
        return
    backup_sha = receipt.get("backup_sha256")
    if receipt.get("backup_verified") is True and isinstance(backup_sha, str) and _SHA256_HEX_RE.fullmatch(backup_sha):
        return
    raise IcmGateError(
        RESTRUCTURE_BACKUP_REQUIRED,
        "Step-1 requires either (clean_git_tree + hex head_sha) or (backup_verified + 64-hex backup_sha256)",
    )


def archive_copy_verify(root: Path, src_rel: str, archive_rel: str) -> str:
    """Copy `src_rel` to `_archive/<archive_rel>` (byte-exact) and verify SHA-256 parity before any move."""
    src_parts = _normalize_rel_parts(src_rel, error_code=STAGE_WRITE_SCOPE_VIOLATION)
    arch_parts = _normalize_rel_parts(archive_rel, error_code=STAGE_WRITE_SCOPE_VIOLATION)
    if arch_parts[0] != "_archive" or len(arch_parts) < 2:
        raise IcmGateError(STAGE_WRITE_SCOPE_VIOLATION, "archive destination must stay under _archive/<name>")
    norm_arch = "/".join(arch_parts)
    src_bytes = _read_regular_bytes(root, Path(*src_parts))
    src_hash = hashlib.sha256(src_bytes).hexdigest()
    dst_path = _write_private_bytes(root, norm_arch, src_bytes)
    dst_bytes = _read_regular_bytes(root, dst_path)
    dst_hash = hashlib.sha256(dst_bytes).hexdigest()
    verify_archive_parity(src_hash, dst_hash, src_rel)
    return src_hash


def verify_archive_parity(src_hash: str, dst_hash: str, label: str = "artifact") -> None:
    """Fail-closed constant-time SHA-256 parity check forbidding raw deletes (`icm-architect#54`)."""
    if (
        not isinstance(src_hash, str)
        or not isinstance(dst_hash, str)
        or not _SHA256_HEX_RE.fullmatch(src_hash)
        or not _SHA256_HEX_RE.fullmatch(dst_hash)
        or not hmac.compare_digest(src_hash.lower(), dst_hash.lower())
    ):
        raise IcmGateError(ARCHIVE_HASH_MISMATCH, f"{label}: {src_hash!r} != {dst_hash!r}")


def _sanitize_scope_path(raw: str, error_code: str) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise IcmGateError(error_code, f"invalid path: {raw!r}")
    if raw.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(raw):
        raise IcmGateError(error_code, f"absolute path forbidden: {raw!r}")
    if ":" in raw:
        raise IcmGateError(error_code, f"ADS/colon forbidden in path: {raw!r}")
    norm = _strip_dot_slash(raw)
    parts = norm.split("/")
    for p in parts:
        if p == "..":
            raise IcmGateError(error_code, f"parent traversal forbidden: {raw!r}")
        if p and (p.endswith(".") or p.endswith(" ")):
            raise IcmGateError(error_code, f"trailing dot/space forbidden: {raw!r}")
    return posixpath.normpath(norm)


def _glob_matches_path(norm_fold: str, name_fold: str, pat: str) -> bool:
    pat_norm = _strip_dot_slash(pat).casefold()
    if pat_norm.endswith("/"):
        return norm_fold.startswith(pat_norm) or norm_fold == pat_norm.rstrip("/")
    candidates = [pat_norm]
    if pat_norm.startswith("**/"):
        candidates.append(pat_norm[3:])
    return any(
        fnmatch.fnmatchcase(norm_fold, cand) or fnmatch.fnmatchcase(name_fold, cand)
        for cand in candidates
    )


def validate_stage_load_and_write(
    spec: StageSpec,
    *,
    loaded_paths: tuple[str, ...] = (),
    written_paths: tuple[str, ...] = (),
) -> None:
    """Enforce `Do NOT load` exclusions and fail-closed `Write Scope` boundary locks."""
    for rel in loaded_paths:
        norm = _sanitize_scope_path(rel, DO_NOT_LOAD_VIOLATION)
        norm_fold = norm.casefold()
        name_fold = posixpath.basename(norm).casefold()
        for pat in spec.do_not_load_globs:
            if _glob_matches_path(norm_fold, name_fold, pat):
                raise IcmGateError(DO_NOT_LOAD_VIOLATION, f"{spec.stage_id} loaded forbidden '{norm}' (matched '{pat}')")
    for rel in written_paths:
        norm = _sanitize_scope_path(rel, STAGE_WRITE_SCOPE_VIOLATION)
        if not spec.write_scope_prefixes:
            raise IcmGateError(STAGE_WRITE_SCOPE_VIOLATION, f"{spec.stage_id} has empty write scope; refusing '{norm}'")
        allowed_prefixes = [
            _sanitize_scope_path(p, STAGE_WRITE_SCOPE_VIOLATION).rstrip("/")
            for p in spec.write_scope_prefixes
        ]
        if not any(norm == p or norm.startswith(p + "/") for p in allowed_prefixes):
            raise IcmGateError(STAGE_WRITE_SCOPE_VIOLATION, f"{spec.stage_id} wrote outside scope: '{norm}'")


def _compute_plan_digest(resolved_root: str, stages: tuple[StageSpec, ...]) -> str:
    payload = json.dumps(
        {
            "workspace_root": resolved_root,
            "max_approvals": MAX_APPROVALS,
            "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
            "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
            "mid_run_approval_policy": MID_RUN_APPROVAL_POLICY,
            "post_run_approval_policy": POST_RUN_APPROVAL_POLICY,
            "stages": [
                {
                    "stage_id": s.stage_id,
                    "context_path": s.context_path,
                    "tokens": s.estimated_tokens,
                    "context_sha256": s.context_sha256,
                    "do_not_load": list(s.do_not_load_globs),
                    "write_scope": list(s.write_scope_prefixes),
                    "recoverable_branch": s.recoverable_branch,
                }
                for s in stages
            ],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compile_two_gate_plan(workspace_root: str | Path) -> TwoGateExecutionPlan:
    """Compile `stages/NN_*/CONTEXT.md` into a single-upfront-approval ADR-005 plan."""
    root = Path(workspace_root)
    if is_link_or_junction(root) or not root.is_dir():
        raise IcmGateError(SYMLINK_FORBIDDEN, f"invalid workspace root: {root}")
    stages_dir = root / "stages"
    if is_link_or_junction(stages_dir) or not stages_dir.is_dir():
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, "missing stages/ directory")

    all_rel: list[str] = []
    for cur, dirs, files in os.walk(root, followlinks=False):
        base = Path(cur)
        for name in list(dirs) + list(files):
            if len(all_rel) >= MAX_WORKSPACE_ENTRIES:
                raise IcmGateError(STAGE_TOKEN_BUDGET_EXCEEDED, f"workspace exceeds {MAX_WORKSPACE_ENTRIES} entries")
            p = base / name
            if is_link_or_junction(p):
                raise IcmGateError(SYMLINK_FORBIDDEN, p.relative_to(root).as_posix())
            all_rel.append(p.relative_to(root).as_posix())
    collisions = detect_case_fold_collisions(all_rel)
    if collisions:
        raise IcmGateError(CASE_FOLD_COLLISION_DETECTED, "; ".join(collisions))

    specs: list[StageSpec] = []
    for entry in sorted(stages_dir.iterdir(), key=lambda p: p.name):
        if is_link_or_junction(entry):
            raise IcmGateError(SYMLINK_FORBIDDEN, entry.relative_to(root).as_posix())
        if not entry.is_dir() or not _STAGE_DIR_RE.match(entry.name):
            continue
        ctx_path = entry / "CONTEXT.md"
        if not ctx_path.exists() and not is_link_or_junction(ctx_path):
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"missing CONTEXT.md in {entry.name}")
        ctx_bytes = _read_regular_bytes(root, ctx_path)
        try:
            ctx_text = ctx_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"CONTEXT.md is not valid UTF-8: {entry.name}") from exc
        tokens = estimate_tokens(ctx_text)
        if tokens > MAX_STAGE_TOKENS:
            raise IcmGateError(STAGE_TOKEN_BUDGET_EXCEEDED, f"{entry.name}: {tokens} > {MAX_STAGE_TOKENS}")
        secs = _parse_context_sections(ctx_text)
        do_not_load = tuple(secs.get("do not load", ()))
        write_scope = tuple(secs.get("write scope", ()))
        specs.append(
            StageSpec(
                stage_id=entry.name,
                context_path=ctx_path.relative_to(root).as_posix(),
                estimated_tokens=tokens,
                do_not_load_globs=do_not_load,
                write_scope_prefixes=write_scope,
                recoverable_branch=_is_recoverable_branch(ctx_text),
                context_sha256=hashlib.sha256(ctx_bytes).hexdigest(),
            )
        )

    resolved_root = str(root.resolve())
    stage_tuple = tuple(specs)
    return TwoGateExecutionPlan(
        workspace_root=resolved_root,
        stages=stage_tuple,
        plan_digest_sha256=_compute_plan_digest(resolved_root, stage_tuple),
    )


def _assert_plan_single_approval_law(plan: TwoGateExecutionPlan) -> None:
    if (
        type(plan.max_approvals) is not int
        or plan.max_approvals != MAX_APPROVALS
        or type(plan.mid_run_approvals_allowed) is not int
        or plan.mid_run_approvals_allowed != MID_RUN_APPROVALS_ALLOWED
        or type(plan.post_run_approvals_allowed) is not int
        or plan.post_run_approvals_allowed != POST_RUN_APPROVALS_ALLOWED
        or plan.mid_run_approval_policy != MID_RUN_APPROVAL_POLICY
        or plan.post_run_approval_policy != POST_RUN_APPROVAL_POLICY
    ):
        raise IcmGateError(
            STAGE_CHECK_FAILED_HALT,
            "Single-approval law violated on TwoGateExecutionPlan (MAX_APPROVALS = 1)",
        )


def _verify_plan_integrity(plan: TwoGateExecutionPlan, root: Path) -> None:
    if not isinstance(plan.stages, tuple):
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, "plan.stages must be a tuple")
    if not isinstance(plan.plan_digest_sha256, str) or not _SHA256_HEX_RE.fullmatch(plan.plan_digest_sha256):
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, "missing or invalid plan_digest_sha256")
    resolved_root = str(root.resolve(strict=True))
    expected = _compute_plan_digest(resolved_root, plan.stages)
    if not hmac.compare_digest(plan.plan_digest_sha256.lower(), expected.lower()):
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, "plan_digest_sha256 mismatch (tampered or cross-workspace plan)")
    seen_ids: set[str] = set()
    for spec in plan.stages:
        if not _STAGE_DIR_RE.fullmatch(spec.stage_id):
            raise IcmGateError(STAGE_WRITE_SCOPE_VIOLATION, f"invalid stage_id: {spec.stage_id!r}")
        if spec.stage_id in seen_ids:
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"duplicate stage_id: {spec.stage_id!r}")
        seen_ids.add(spec.stage_id)
        if type(spec.estimated_tokens) is not int or spec.estimated_tokens < 0 or spec.estimated_tokens > MAX_STAGE_TOKENS:
            raise IcmGateError(STAGE_TOKEN_BUDGET_EXCEEDED, f"{spec.stage_id}: invalid token count {spec.estimated_tokens!r}")
        if not isinstance(spec.context_sha256, str) or not _SHA256_HEX_RE.fullmatch(spec.context_sha256):
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"{spec.stage_id}: invalid context_sha256")
        expected_ctx_rel = f"stages/{spec.stage_id}/CONTEXT.md"
        if spec.context_path != expected_ctx_rel:
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"{spec.stage_id}: unexpected context_path {spec.context_path!r}")
        stage_dir = _assert_no_symlink_under_root(root.resolve(strict=True), ("stages", spec.stage_id))
        ctx_bytes = _read_regular_bytes(root, stage_dir / "CONTEXT.md")
        actual_hash = hashlib.sha256(ctx_bytes).hexdigest()
        if not hmac.compare_digest(actual_hash, spec.context_sha256.lower()):
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"{spec.stage_id}: CONTEXT.md modified after plan compile")
        try:
            ctx_text = ctx_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"{spec.stage_id}: CONTEXT.md is not valid UTF-8") from exc
        secs = _parse_context_sections(ctx_text)
        if (
            estimate_tokens(ctx_text) != spec.estimated_tokens
            or tuple(secs.get("do not load", ())) != spec.do_not_load_globs
            or tuple(secs.get("write scope", ())) != spec.write_scope_prefixes
            or _is_recoverable_branch(ctx_text) != spec.recoverable_branch
        ):
            raise IcmGateError(STAGE_CHECK_FAILED_HALT, f"{spec.stage_id}: StageSpec diverges from CONTEXT.md")


def evaluate_stage_sequence(plan: TwoGateExecutionPlan) -> tuple[StageOutcome, ...]:
    """Evaluate `check.md` verdicts sequentially; halt downstream on `fail:`."""
    _assert_plan_single_approval_law(plan)
    if not isinstance(plan.workspace_root, str) or not plan.workspace_root.strip():
        raise IcmGateError(STAGE_CHECK_FAILED_HALT, "workspace_root must be a non-empty string")
    root = Path(plan.workspace_root)
    if is_link_or_junction(root) or not root.is_dir():
        raise IcmGateError(SYMLINK_FORBIDDEN, f"invalid workspace root: {root}")
    stages_dir = root / "stages"
    if is_link_or_junction(stages_dir):
        raise IcmGateError(SYMLINK_FORBIDDEN, str(stages_dir))
    _verify_plan_integrity(plan, root)

    halted = False
    outcomes: list[StageOutcome] = []
    real_root = root.resolve(strict=True)
    for spec in plan.stages:
        if halted:
            status = SKIPPED_LEFT_UNTOUCHED if spec.recoverable_branch else STAGE_CHECK_FAILED_HALT
            reason = "upstream stage check failed"
            outcomes.append(StageOutcome(stage_id=spec.stage_id, status=status, reason=reason))
            continue
        stage_dir = _assert_no_symlink_under_root(real_root, ("stages", spec.stage_id))
        check_path = stage_dir / "check.md"
        if is_link_or_junction(check_path):
            raise IcmGateError(SYMLINK_FORBIDDEN, str(check_path))
        if not check_path.exists():
            halted = True
            outcomes.append(
                StageOutcome(
                    stage_id=spec.stage_id,
                    status=STAGE_CHECK_FAILED_HALT,
                    reason="missing check.md verdict",
                )
            )
            continue
        text = _read_regular_text(root, check_path)
        passed, reason = parse_check_verdict(text)
        receipt = write_private_receipt(
            root,
            f"stages/{spec.stage_id}/gate_receipt.json",
            json.dumps(
                {
                    "stage_id": spec.stage_id,
                    "passed": passed,
                    "status": "PASS" if passed else STAGE_CHECK_FAILED_HALT,
                    "reason": reason,
                    "max_approvals": plan.max_approvals,
                },
                sort_keys=True,
            ),
        )
        if not passed:
            halted = True
            outcomes.append(
                StageOutcome(
                    stage_id=spec.stage_id,
                    status=STAGE_CHECK_FAILED_HALT,
                    reason=reason,
                    receipt_path=str(receipt),
                )
            )
        else:
            outcomes.append(
                StageOutcome(stage_id=spec.stage_id, status="PASS", receipt_path=str(receipt))
            )
    return tuple(outcomes)
