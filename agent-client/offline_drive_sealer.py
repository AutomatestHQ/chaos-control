#!/usr/bin/env python3
"""
offline_drive_sealer.py - Pure-Offline ChaosEnvelope v3 Sealer for Drive Queue Bus.

Zero network imports by invariant; produces sealed `task-<task_id>.json` envelopes
suitable for upload through native host Drive tools in sandboxed cloud runtimes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from security.chaos_crypto import (  # noqa: E402
    VALID_V3_SLOTS,
    seal_task_envelope_v3,
    validate_task_commands_v3,
)

MIN_BATCH_TIMEOUT_MS = 1_000
MAX_BATCH_TIMEOUT_MS = 300_000
MAX_GITHUB_OFFLINE_BODY_CHARS = 62_000
MAX_GITHUB_OFFLINE_OPS = 50
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_GH_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_ALLOWED_GH_BATCH_OPS = frozenset({"create_issue", "update_issue", "set_labels", "graphql_issue_op"})
_ALLOWED_GH_GQL_MUTATIONS = frozenset({"updateIssue", "addBlockedBy", "addSubIssue"})


def _validate_batch_timeout_ms(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("batch_timeout_ms must be a non-bool int")
    if not (MIN_BATCH_TIMEOUT_MS <= val <= MAX_BATCH_TIMEOUT_MS):
        raise ValueError(
            f"batch_timeout_ms ({val}) must be between {MIN_BATCH_TIMEOUT_MS} and {MAX_BATCH_TIMEOUT_MS}"
        )
    return val


def _validate_slot(target_slot: str) -> str:
    clean_slot = (target_slot or "").strip().lower()
    if clean_slot not in VALID_V3_SLOTS:
        raise ValueError(f"Invalid target_slot: {target_slot!r} (expected one of {sorted(VALID_V3_SLOTS)})")
    return clean_slot


def _reject_mobile_waves(
    obj: Any,
    path: str = "inner_task",
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
) -> None:
    if _depth > 32:
        raise ValueError(f"Nesting depth exceeds safe limit in mobile task ({path})")
    if not isinstance(obj, (dict, list, tuple)):
        return
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        raise ValueError(f"Cyclic container forbidden in mobile task ({path})")
    _seen.add(oid)
    try:
        if isinstance(obj, dict):
            if "waves" in obj:
                raise ValueError(f"waves[] is forbidden directly on mobile slot ({path})")
            for k, v in obj.items():
                _reject_mobile_waves(v, f"{path}.{k}", _depth=_depth + 1, _seen=_seen)
        else:
            for idx, item in enumerate(obj):
                _reject_mobile_waves(item, f"{path}[{idx}]", _depth=_depth + 1, _seen=_seen)
    finally:
        _seen.discard(oid)


def build_live_shaft_batch(
    steps: list[dict[str, Any]],
    *,
    target_slot: str = "desktop",
    target_nickname: str = "",
    campaign_id: str = "",
    stop_bg_on_complete: bool = True,
    batch_timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Build and validate a single-wave batch payload without mixing `cmd` or `campaign_lease`."""
    clean_slot = _validate_slot(target_slot)
    if clean_slot == "mobile":
        _reject_mobile_waves(steps, "steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be a non-empty list of step dicts")
    if not isinstance(stop_bg_on_complete, bool):
        raise ValueError("stop_bg_on_complete must be a bool")

    copied_steps: list[dict[str, Any]] = []
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValueError(f"steps[{idx}] must be a dict")
        copied_steps.append(dict(step))

    batch: dict[str, Any] = {
        "steps": copied_steps,
        "stop_bg_on_complete": stop_bg_on_complete,
    }
    clean_nick = str(target_nickname or "").strip()
    if clean_nick:
        batch["target_nickname"] = clean_nick
    clean_campaign_id = str(campaign_id or "").strip()
    if clean_campaign_id:
        batch["campaign_id"] = clean_campaign_id
    if batch_timeout_ms is not None:
        batch["batch_timeout_ms"] = _validate_batch_timeout_ms(batch_timeout_ms)

    validate_task_commands_v3(batch, clean_slot)
    return batch


def build_github_issue_batch(
    owner: str,
    repo: str,
    operations: list[dict[str, Any]],
    *,
    target_nickname: str = "",
    campaign_id: str = "",
    stop_bg_on_complete: bool = True,
    batch_timeout_ms: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build and validate a pure-offline `github.issue_batch` desktop payload (zero network imports)."""
    clean_owner = str(owner or "").strip()
    clean_repo = str(repo or "").strip()
    if (
        not _SAFE_GH_SLUG_RE.fullmatch(clean_owner)
        or not _SAFE_GH_SLUG_RE.fullmatch(clean_repo)
        or ".." in clean_owner
        or ".." in clean_repo
    ):
        raise ValueError(f"Invalid GitHub repository target: {owner!r}/{repo!r}")
    if not isinstance(operations, list) or not operations or len(operations) > MAX_GITHUB_OFFLINE_OPS:
        raise ValueError(f"operations must be a non-empty list of 1..{MAX_GITHUB_OFFLINE_OPS} dicts")

    clean_ops: list[dict[str, Any]] = []
    for idx, op in enumerate(operations):
        if not isinstance(op, dict):
            raise ValueError(f"operations[{idx}] must be a dict")
        if "path" in op:
            raise ValueError(f"operations[{idx}] forbids raw API path overrides")
        op_kind = str(op.get("op") or "").strip()
        if op_kind not in _ALLOWED_GH_BATCH_OPS:
            raise ValueError(f"operations[{idx}] unsupported op {op_kind!r}")
        if op_kind in ("create_issue", "update_issue"):
            body_val = op.get("body")
            if body_val is not None and len(str(body_val)) > MAX_GITHUB_OFFLINE_BODY_CHARS:
                raise ValueError(
                    f"operations[{idx}] body exceeds offline budget of {MAX_GITHUB_OFFLINE_BODY_CHARS} chars"
                )
        if op_kind == "graphql_issue_op":
            mut = str(op.get("mutation") or "").strip()
            if mut not in _ALLOWED_GH_GQL_MUTATIONS:
                raise ValueError(f"operations[{idx}] forbidden GraphQL mutation {mut!r}")
        clean_ops.append(dict(op))

    step: dict[str, Any] = {
        "cmd": "github.issue_batch",
        "owner": clean_owner,
        "repo": clean_repo,
        "operations": clean_ops,
        "dry_run": bool(dry_run),
    }
    return build_live_shaft_batch(
        [step],
        target_slot="desktop",
        target_nickname=target_nickname,
        campaign_id=campaign_id,
        stop_bg_on_complete=stop_bg_on_complete,
        batch_timeout_ms=batch_timeout_ms,
    )


MAX_GITHUB_WAVE_REPOS = 25
MAX_GITHUB_WAVE_BYTES = 2 * 1024 * 1024


def build_multi_repo_github_wave_batch(
    repo_batches: list[dict[str, Any]],
    *,
    target_nickname: str = "",
    stop_bg_on_complete: bool = True,
    batch_timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Build and validate a multi-repo `github.issue_batch` wave payload (1..25 repos, <= 2 MiB)."""
    if not isinstance(repo_batches, list) or not (1 <= len(repo_batches) <= MAX_GITHUB_WAVE_REPOS):
        raise ValueError(f"repo_batches must be a list of 1..{MAX_GITHUB_WAVE_REPOS} repo batch dicts")

    steps: list[dict[str, Any]] = []
    for idx, entry in enumerate(repo_batches):
        if not isinstance(entry, dict):
            raise ValueError(f"repo_batches[{idx}] must be a dict")
        single = build_github_issue_batch(
            str(entry.get("owner") or ""),
            str(entry.get("repo") or ""),
            entry.get("operations"),  # type: ignore[arg-type]
            dry_run=bool(entry.get("dry_run", False)),
        )
        steps.append(single["steps"][0])

    batch = build_live_shaft_batch(
        steps,
        target_slot="desktop",
        target_nickname=target_nickname,
        stop_bg_on_complete=stop_bg_on_complete,
        batch_timeout_ms=batch_timeout_ms,
    )
    encoded_bytes = len(
        json.dumps(batch, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    )
    if encoded_bytes > MAX_GITHUB_WAVE_BYTES:
        raise ValueError(
            f"Multi-repo wave batch ({encoded_bytes} B) exceeds {MAX_GITHUB_WAVE_BYTES} B ceiling"
        )
    return batch


def seal_drive_queue_task(
    inner_task: dict[str, Any],
    vault_dict: dict[str, Any],
    *,
    target_nickname: str,
    target_slot: str,
    target_device_spki_sha256: str,
    task_id: str | None = None,
    seq_ms: int | None = None,
    ttl_ms: int = 300_000,
    campaign_lease: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Seal an inner task offline into `{"file_name": "task-<id>.json", "envelope": env}`."""
    if not isinstance(inner_task, dict):
        raise ValueError("inner_task must be a dict")
    if not isinstance(vault_dict, dict):
        raise ValueError("vault_dict must be a dict")
    clean_slot = _validate_slot(target_slot)
    if clean_slot == "mobile":
        _reject_mobile_waves(inner_task)
    for container_key in ("steps", "item_groups"):
        if (
            container_key in inner_task
            and inner_task[container_key] is not None
            and not isinstance(inner_task[container_key], list)
        ):
            raise ValueError(f"{container_key} must be a list when present")
    if "batch_timeout_ms" in inner_task and inner_task["batch_timeout_ms"] is not None:
        _validate_batch_timeout_ms(inner_task["batch_timeout_ms"])

    from core.campaign_runner import enforce_upfront_lease_admission
    from core.task_file import scan_task_payload

    scan_task_payload(inner_task, "inner_task")
    enforce_upfront_lease_admission(inner_task)

    if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int):
        raise ValueError("ttl_ms must be a non-bool int")
    if seq_ms is None:
        resolved_seq = int(round(time.time() * 1000))
    else:
        if isinstance(seq_ms, bool) or not isinstance(seq_ms, int) or seq_ms < 0:
            raise ValueError("seq_ms must be a non-negative non-bool int")
        resolved_seq = seq_ms

    raw_tid = task_id if task_id is not None else (inner_task.get("task_id") or f"drive-{secrets.token_hex(8)}")
    tid = str(raw_tid).strip()
    if not _SAFE_TASK_ID_RE.fullmatch(tid) or ".." in tid:
        raise ValueError(f"Unsafe task_id for Drive queue filename: {tid!r}")

    env = seal_task_envelope_v3(
        inner_task,
        vault_dict,
        target_nickname=target_nickname,
        target_slot=clean_slot,
        target_device_spki_sha256=target_device_spki_sha256,
        batch_preauthorized=True,
        task_id=tid,
        seq=resolved_seq,
        ttl_ms=ttl_ms,
        strict_cmd_check=True,
        campaign_lease=campaign_lease,
    )
    if campaign_lease is None:
        env.pop("campaign_lease", None)
    return {"file_name": f"task-{tid}.json", "envelope": env}


_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def verify_sealed_bundle_checksums(
    artifact_dir: str | Path,
    checksums_path: str | Path | None = None,
    *,
    allow_apk: bool = True,
) -> dict[str, Any]:
    """Pure-offline SHA256SUMS.txt verifier for sealed Drive / release artifacts (zero network imports)."""
    root = Path(artifact_dir).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"Refusing missing or symlink artifact directory: {root}")
    root_resolved = root.resolve()
    sums_p = Path(checksums_path).expanduser() if checksums_path is not None else (root_resolved / "SHA256SUMS.txt")
    if sums_p.is_symlink() or not sums_p.is_file():
        raise ValueError(f"Missing or symlink SHA256SUMS.txt: {sums_p}")

    fd = os.open(sums_p, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1_048_576:
            raise ValueError(f"Invalid or oversized SHA256SUMS.txt: {sums_p}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, 1_048_577 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > 1_048_576:
                raise ValueError(f"Oversized SHA256SUMS.txt: {sums_p}")
            chunks.append(chunk)
        raw_text = b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)

    verified: dict[str, str] = {}
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = _SHA256SUM_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}: {raw_line!r}")
        expected_hex = m.group(1).lower()
        rel = m.group(2)
        if rel.startswith(("/", "\\")) or "\\" in rel:
            raise ValueError(f"Unsafe path in SHA256SUMS.txt line {lineno}: {rel!r}")
        parts = Path(rel).parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"Path traversal rejected in SHA256SUMS.txt line {lineno}: {rel!r}")
        rel_norm = "/".join(parts)
        if rel_norm in verified:
            raise ValueError(f"Duplicate entry in SHA256SUMS.txt: {rel_norm}")
        if not allow_apk and rel_norm.lower().endswith((".apk", ".idsig")):
            raise ValueError(f"Refusing unblessed raw APK/idsig entry in public checksum manifest: {rel_norm}")

        cur = root_resolved
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Refusing symlink component in SHA256SUMS.txt: {rel_norm}")
        target_resolved = cur.resolve(strict=True)
        if target_resolved == root_resolved or root_resolved not in target_resolved.parents:
            raise ValueError(f"Path escapes artifact directory: {rel_norm}")

        afd = os.open(target_resolved, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        try:
            ast = os.fstat(afd)
            if not stat.S_ISREG(ast.st_mode):
                raise ValueError(f"Refusing non-regular artifact: {rel_norm}")
            h = hashlib.sha256()
            while True:
                chunk = os.read(afd, 65536)
                if not chunk:
                    break
                h.update(chunk)
            actual_hex = h.hexdigest().lower()
        finally:
            os.close(afd)

        if not hmac.compare_digest(actual_hex.encode("ascii"), expected_hex.encode("ascii")):
            raise ValueError(f"SHA-256 mismatch for {rel_norm}: expected {expected_hex}, got {actual_hex}")
        verified[rel_norm] = actual_hex

    if not verified:
        raise ValueError(f"SHA256SUMS.txt contains zero checksum entries: {sums_p}")
    return {"ok": True, "verified_count": len(verified), "digests": verified}
