#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Workstation render-review feed lease, FSL-1.1-ALv2/SA-1.0 firewall & 0600 shot-index guard.

Enforces ChaosControl ADR-003 / ADR-005 Single-Upfront-Approval Law (MAX_APPROVALS = 1,
MID_RUN_APPROVALS_ALLOWED = 0, POST_RUN_APPROVALS_ALLOWED = 0), shared workstation VRAM/thermal
caps, and dir_fd-pinned O_NOFOLLOW regular-file media indexing via core.safe_fs.

Note: desktop_alias defaults to "desktop" and accepts {"desktop", "workstation"} to comply with
scripts/ci/check_provider_device_neutrality.py (#306).
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import stat
import time
from typing import Any, Mapping, Sequence
import unicodedata
import urllib.parse

from core.safe_fs import (
    _O_CLOEXEC,
    _O_DIRECTORY,
    _O_NOFOLLOW,
    _O_NONBLOCK,
    _fsync_dir_fd,
    _supports_posix_dirfd,
    _write_all_and_sync,
    atomic_write_regular_file,
    is_link_or_junction,
    read_regular_file,
)

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
MAX_SHARED_VRAM_MIB: int = 4740
THERMAL_THROTTLE_C: float = 90.0
THERMAL_ABORT_C: float = 95.0
MAX_SHOT_INDEX_FILE_BYTES: int = 32 * 1024 * 1024
MAX_NOTE_RAW_CHARS: int = 131_072
MAX_NOTE_SCAN_CHARS: int = 16_384
MAX_NOTE_OUTPUT_CHARS: int = 2048
_SHOT_INDEX_NAME = ".chaos-render-shot-index.json"
_HASH_CHUNK_BYTES = 65_536
_FIREWALL_MAX_NORM_ITERS = 8

_FORBIDDEN_TOKEN_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fsl-1.1-alv2", re.compile(r"fsl-1\.1-alv2")),
    ("fsl-1.1", re.compile(r"fsl-1\.1")),
    ("shinyobjectz/raea", re.compile(r"shinyobjectz/raea")),
    ("stable-audio-open", re.compile(r"stable-audio-open")),
    ("sa-1.0", re.compile(r"(?<![a-z0-9])sa-1\.0(?![a-z0-9])")),
    ("cc-by-nc-4.0", re.compile(r"cc-by-nc-4\.0")),
    ("raea make sao", re.compile(r"raea make sao")),
    ("raea bug", re.compile(r"raea bug")),
    ("raea.io", re.compile(r"raea\.io")),
    (".claude/skills/raea", re.compile(r"\.claude/skills/raea")),
    ("cloudflare-library-proxy", re.compile(r"cloudflare-library-proxy")),
)
_JSON_UNICODE_ESC_RE = re.compile(r"\\+u([0-9a-fA-F]{4})")
_UNICODE_DASH_RE = re.compile(r"[\u2010-\u2015\u2212]")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]")
# Built via concatenation so Zero-PII static scanner never self-matches.
_SECRET_RE = re.compile(
    "(?:"
    + "gh" + r"[pousr]_[A-Za-z0-9_]{16,}|"
    + "github_" + r"pat_[A-Za-z0-9_]{20,}|"
    + "sk-" + r"(?:ant-)?[A-Za-z0-9_-]{20,}|"
    + "A" + r"[SK]IA[0-9A-Z]{16}|"
    + "AI" + r"za[0-9A-Za-z_-]{20,}|"
    + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|"
    + "GOC" + r"SPX-[A-Za-z0-9_-]{10,}|"
    + "ya" + r"29\.[A-Za-z0-9._-]+|"
    + "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----|"
    + r"(?i:(?:Authorization:\s*(?:Bearer|Basic|Token|ApiKey|Digest|AWS4-HMAC-SHA256)\s+|Bearer\s+))\S+|"
    + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}")
_HOME_PATH_RE = re.compile(
    r"(?:/ho" + r"me/[A-Za-z0-9._-]+|/Us" + r"ers/[A-Za-z0-9._-]+|[A-Za-z]:[\\/]+Us" + r"ers[\\/]+[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)


def _is_non_bool_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int)


@dataclass(frozen=True)
class RenderReviewFeedLease:
    lease_id: str
    workspace_root: str
    review_nodes: tuple[str, ...]
    desktop_alias: str = "desktop"
    max_rounds: int = 8
    vram_cap_mib: int = MAX_SHARED_VRAM_MIB
    approvals_consumed: int = 1
    mid_run_approval_policy: str = "FORBIDDEN"
    post_run_approval_policy: str = "FORBIDDEN"
    expires_at_ms: int = 0

    def validate(self, now_ms: int | None = None) -> None:
        curr = int(time.time() * 1000) if now_ms is None else now_ms
        if not _is_non_bool_int(curr):
            raise ValueError("now_ms must be an integer")
        if not isinstance(self.lease_id, str) or not self.lease_id.strip() or "\x00" in self.lease_id:
            raise ValueError("lease_id must be a non-empty string without null bytes")
        if not isinstance(self.workspace_root, str) or not self.workspace_root.strip() or "\x00" in self.workspace_root:
            raise ValueError("workspace_root must be a non-empty string without null bytes")
        if not _is_non_bool_int(self.approvals_consumed) or self.approvals_consumed != MAX_APPROVALS:
            raise PermissionError("APPROVAL_BUDGET_VIOLATION: approvals_consumed must equal MAX_APPROVALS=1")
        if self.mid_run_approval_policy != "FORBIDDEN" or self.post_run_approval_policy != "FORBIDDEN":
            raise PermissionError("MID_OR_POST_RUN_APPROVAL_FORBIDDEN")
        if (
            not isinstance(self.review_nodes, tuple)
            or not self.review_nodes
            or not all(isinstance(n, str) for n in self.review_nodes)
            or len(set(self.review_nodes)) != len(self.review_nodes)
            or not set(self.review_nodes).issubset({"desktop", "mobile"})
        ):
            raise ValueError("review_nodes must be a non-empty unique tuple subset of {'desktop', 'mobile'}")
        if self.desktop_alias not in ("desktop", "workstation"):
            raise ValueError(f"Unsupported desktop_alias: {self.desktop_alias!r}")
        if not _is_non_bool_int(self.max_rounds) or not (1 <= self.max_rounds <= 100):
            raise ValueError("max_rounds out of [1, 100]")
        if not _is_non_bool_int(self.vram_cap_mib) or self.vram_cap_mib <= 0:
            raise PermissionError(f"VRAM_CAP_INVALID: {self.vram_cap_mib!r} must be in [1, {MAX_SHARED_VRAM_MIB}] MiB")
        if self.vram_cap_mib > MAX_SHARED_VRAM_MIB:
            raise PermissionError(f"VRAM_CAP_EXCEEDED: {self.vram_cap_mib} > {MAX_SHARED_VRAM_MIB} MiB")
        if not _is_non_bool_int(self.expires_at_ms) or self.expires_at_ms <= curr:
            raise PermissionError("RENDER_REVIEW_LEASE_EXPIRED")


def _coerce_json_safe(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).decode("utf-8", errors="replace")
    if isinstance(obj, Mapping):
        return {str(_coerce_json_safe(k)): _coerce_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_coerce_json_safe(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def _normalize_firewall_text(raw: str) -> str:
    text = raw
    for _ in range(_FIREWALL_MAX_NORM_ITERS):
        prev = text
        text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Cs"))
        text = unicodedata.normalize("NFKC", text).casefold()
        text = _UNICODE_DASH_RE.sub("-", text)
        text = text.replace("\\/", "/")
        text = _JSON_UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        text = urllib.parse.unquote(text)
        if text == prev:
            text = text.replace("\\", "/")
            text = _MULTI_SLASH_RE.sub("/", text)
            return re.sub(r"\s+", " ", text)
    raise PermissionError("FSL_OR_TELEMETRY_FIREWALL_NORMALIZATION_DEPTH_EXCEEDED")


def check_fsl_and_egress_firewall(payload: Mapping[str, Any] | Sequence[Any] | str | bytes) -> dict[str, Any]:
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw = bytes(payload).decode("utf-8", errors="replace")
    elif isinstance(payload, str):
        raw = payload
    else:
        raw = json.dumps(_coerce_json_safe(payload), ensure_ascii=False)
    norm = _normalize_firewall_text(raw)
    hits = [tok for tok, pat in _FORBIDDEN_TOKEN_RES if pat.search(norm)]
    if hits:
        raise PermissionError(f"FSL_OR_TELEMETRY_FIREWALL_BLOCKED: {hits}")
    return {"ok": True, "blocked": []}


def evaluate_gpu_and_thermal_budget(vram_used_mib: int, gpu_temp_c: float) -> str:
    if not _is_non_bool_int(vram_used_mib) or vram_used_mib < 0:
        raise ValueError(f"Invalid vram_used_mib: {vram_used_mib!r}")
    if isinstance(gpu_temp_c, bool) or not isinstance(gpu_temp_c, (int, float)):
        raise ValueError(f"Invalid gpu_temp_c: {gpu_temp_c!r}")
    try:
        temp_ok = math.isfinite(gpu_temp_c)
    except OverflowError as exc:
        raise ValueError(f"Invalid gpu_temp_c: {gpu_temp_c!r}") from exc
    if not temp_ok or gpu_temp_c < 0:
        raise ValueError(f"Invalid gpu_temp_c: {gpu_temp_c!r}")
    if vram_used_mib > MAX_SHARED_VRAM_MIB:
        raise RuntimeError(f"VRAM_CAP_EXCEEDED: {vram_used_mib} MiB > {MAX_SHARED_VRAM_MIB} MiB")
    if gpu_temp_c >= THERMAL_ABORT_C:
        raise RuntimeError(f"THERMAL_ABORT: {gpu_temp_c:.1f} C >= {THERMAL_ABORT_C:.1f} C")
    if gpu_temp_c >= THERMAL_THROTTLE_C:
        return "THROTTLE"
    return "OK"


def scrub_review_note(note: str) -> str:
    cleaned = str(note)[:MAX_NOTE_RAW_CHARS]
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = _CTRL_BIDI_RE.sub("", cleaned)
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")
    cleaned = cleaned[:MAX_NOTE_SCAN_CHARS]
    cleaned = _SECRET_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _HOME_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) <= MAX_NOTE_OUTPUT_CHARS:
        return cleaned
    cut = cleaned[:MAX_NOTE_OUTPUT_CHARS]
    last_b = cut.rfind("[")
    if last_b >= 0 and "]" not in cut[last_b:]:
        tail = cut[last_b:]
        if "[REDACTED_".startswith(tail) or tail.startswith("[REDACTED_"):
            cut = cut[:last_b].rstrip()
    return cut


def _validate_safe_rel_media_path(rel: str) -> tuple[str, ...]:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        raise PermissionError(f"UNSAFE_RELATIVE_MEDIA_PATH: {rel!r}")
    if os.path.isabs(rel) or PureWindowsPath(rel).drive or rel.startswith("/") or rel.endswith("/"):
        raise PermissionError(f"UNSAFE_RELATIVE_MEDIA_PATH: {rel!r}")
    parts = tuple(rel.split("/"))
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise PermissionError(f"UNSAFE_RELATIVE_MEDIA_PATH: {rel!r}")
    return parts


def _hash_fd_bounded(fd: int, rel: str) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, _HASH_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_SHOT_INDEX_FILE_BYTES:
            raise ValueError(f"MEDIA_FILE_TOO_LARGE: {rel!r} (> {MAX_SHOT_INDEX_FILE_BYTES})")
        hasher.update(chunk)
    return total, hasher.hexdigest()


def _index_shots_posix_dirfd(root: Path, rel_paths: list[tuple[str, tuple[str, ...]]], lease_id: str) -> Path:
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        root_fd = os.open(root, dir_flags)
    except OSError as exc:
        raise PermissionError("WORKSPACE_ROOT_INVALID_OR_SYMLINK") from exc
    try:
        root_st = os.fstat(root_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise PermissionError("WORKSPACE_ROOT_INVALID_OR_SYMLINK")
        if hasattr(os, "geteuid") and root_st.st_uid != os.geteuid():
            raise PermissionError("WORKSPACE_ROOT_OWNER_UID_MISMATCH")
        if stat.S_IMODE(root_st.st_mode) & 0o7077:
            raise PermissionError("WORKSPACE_ROOT_MUST_BE_0700")

        entries: list[dict[str, Any]] = []
        for rel, parts in rel_paths:
            cur_fd = root_fd
            owned_cur = False
            try:
                for seg in parts[:-1]:
                    try:
                        next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                    except FileNotFoundError:
                        raise
                    except OSError as exc:
                        code = "MEDIA_PERMISSION_DENIED" if exc.errno in (errno.EACCES, errno.EPERM) else "SYMLINK_OR_ESCAPED_MEDIA_FORBIDDEN"
                        raise PermissionError(f"{code}: {rel!r}") from exc
                    prev_fd = cur_fd
                    prev_owned = owned_cur
                    cur_fd = next_fd
                    owned_cur = True
                    if prev_owned:
                        os.close(prev_fd)
                try:
                    leaf_fd = os.open(
                        parts[-1],
                        os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        dir_fd=cur_fd,
                    )
                except FileNotFoundError:
                    raise
                except OSError as exc:
                    code = "MEDIA_PERMISSION_DENIED" if exc.errno in (errno.EACCES, errno.EPERM) else "SYMLINK_OR_ESCAPED_MEDIA_FORBIDDEN"
                    raise PermissionError(f"{code}: {rel!r}") from exc
                try:
                    fst = os.fstat(leaf_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise PermissionError(f"NON_REGULAR_MEDIA_FORBIDDEN: {rel!r}")
                    if fst.st_size > MAX_SHOT_INDEX_FILE_BYTES:
                        raise ValueError(f"MEDIA_FILE_TOO_LARGE: {rel!r} ({fst.st_size} > {MAX_SHOT_INDEX_FILE_BYTES})")
                    nbytes, digest = _hash_fd_bounded(leaf_fd, rel)
                finally:
                    os.close(leaf_fd)
            finally:
                if owned_cur:
                    os.close(cur_fd)
            entries.append({"path": rel, "bytes": nbytes, "sha256": digest})

        try:
            out_st = os.stat(_SHOT_INDEX_NAME, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(out_st.st_mode):
                raise PermissionError("SHOT_INDEX_OUTPUT_IS_SYMLINK")

        encoded = (json.dumps({"lease_id": lease_id, "shots": entries}, sort_keys=True) + "\n").encode("utf-8")
        tmp_name: str | None = None
        tmp_fd = -1
        try:
            for _ in range(16):
                cand_tmp = f".tmp-chaos-{secrets.token_hex(12)}"
                try:
                    tmp_fd = os.open(
                        cand_tmp,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        0o600,
                        dir_fd=root_fd,
                    )
                    tmp_name = cand_tmp
                    break
                except FileExistsError:
                    continue
            if tmp_fd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary shot-index file")
            try:
                _write_all_and_sync(tmp_fd, encoded, 0o600)
            finally:
                os.close(tmp_fd)
                tmp_fd = -1
            os.replace(tmp_name, _SHOT_INDEX_NAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
            tmp_name = None
            _fsync_dir_fd(root_fd)
        except BaseException:
            if tmp_fd >= 0:
                os.close(tmp_fd)
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=root_fd)
                except OSError:
                    pass
            raise
    finally:
        os.close(root_fd)
    return root / _SHOT_INDEX_NAME


def index_local_media_shots(lease: RenderReviewFeedLease, rel_files: Sequence[str], now_ms: int | None = None) -> Path:
    lease.validate(now_ms=now_ms)
    if isinstance(rel_files, (str, bytes, bytearray)):
        raise ValueError("rel_files must be a sequence of relative path strings, not a bare string/bytes")
    seen: set[str] = set()
    rel_paths: list[tuple[str, tuple[str, ...]]] = []
    for rel in rel_files:
        parts = _validate_safe_rel_media_path(rel)
        if rel in seen:
            raise ValueError(f"DUPLICATE_MEDIA_PATH: {rel!r}")
        seen.add(rel)
        rel_paths.append((rel, parts))

    root = Path(lease.workspace_root)
    if _supports_posix_dirfd() and _O_DIRECTORY != 0 and _O_NOFOLLOW != 0:
        return _index_shots_posix_dirfd(root, rel_paths, lease.lease_id)

    if not root.is_dir() or is_link_or_junction(root):
        raise PermissionError("WORKSPACE_ROOT_INVALID_OR_SYMLINK")
    if os.name == "posix":
        root_st = os.lstat(root)
        if hasattr(os, "geteuid") and root_st.st_uid != os.geteuid():
            raise PermissionError("WORKSPACE_ROOT_OWNER_UID_MISMATCH")
        if stat.S_IMODE(root_st.st_mode) & 0o7077:
            raise PermissionError("WORKSPACE_ROOT_MUST_BE_0700")

    entries: list[dict[str, Any]] = []
    resolved_root = root.resolve(strict=True)
    for rel, parts in rel_paths:
        cur = root
        for part in parts:
            cur = cur / part
            if is_link_or_junction(cur):
                raise PermissionError(f"SYMLINK_OR_ESCAPED_MEDIA_FORBIDDEN: {rel!r}")
        cand = root.joinpath(*parts)
        resolved_cand = cand.resolve(strict=True)
        if not resolved_cand.is_relative_to(resolved_root):
            raise PermissionError(f"SYMLINK_OR_ESCAPED_MEDIA_FORBIDDEN: {rel!r}")
        st = os.lstat(cand)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"NON_REGULAR_MEDIA_FORBIDDEN: {rel!r}")
        if st.st_size > MAX_SHOT_INDEX_FILE_BYTES:
            raise ValueError(f"MEDIA_FILE_TOO_LARGE: {rel!r} ({st.st_size} > {MAX_SHOT_INDEX_FILE_BYTES})")
        data = read_regular_file(cand, limit=MAX_SHOT_INDEX_FILE_BYTES, missing_ok=False)
        if data is None:
            raise PermissionError(f"UNREADABLE_OR_MODIFIED_MEDIA: {rel!r}")
        entries.append({
            "path": rel,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    out_path = root / _SHOT_INDEX_NAME
    if is_link_or_junction(out_path):
        raise PermissionError("SHOT_INDEX_OUTPUT_IS_SYMLINK")
    encoded = (json.dumps({"lease_id": lease.lease_id, "shots": entries}, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_regular_file(out_path, encoded, mode=0o600, parent_mode=0o700)
    return out_path
