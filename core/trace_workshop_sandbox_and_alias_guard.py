# SPDX-License-Identifier: MIT
"""Clean-room trace scrubbing, air-gapped workshop validation, and alias guard."""
from __future__ import annotations

import errno
import math
import os
import re
import stat
from typing import Any, Mapping

MAX_APPROVALS = 1
DEFAULT_MAX_INGEST_BYTES = 20 * 1024 * 1024
VRAM_LIMIT_MIB = 4740
MAX_GPU_TEMP_C = 90.0

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_TOKEN_RE = re.compile(r"\b(?:ovr|ghp|github_pat)_[A-Za-z0-9_]{6,}\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_OTP_RE = re.compile(r"(?<!\d)\d{6}(?!\d)")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{128,}={0,2}(?![A-Za-z0-9+/=])")


def scrub_trace_payload(text: str) -> str:
    """Redact PEM keys, API tokens, Bearer credentials, 6-digit OTPs, and long Base64."""
    out = _PEM_RE.sub("[REDACTED_PEM_KEY]", text)
    out = _TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _BEARER_RE.sub("Bearer [REDACTED_BEARER]", out)
    out = _BASE64_RE.sub("[REDACTED_BASE64_BLOB]", out)
    out = _OTP_RE.sub("[REDACTED_OTP]", out)
    return out


def validate_trace_ingest_file(
    path: str,
    max_bytes: int = DEFAULT_MAX_INGEST_BYTES,
) -> dict[str, Any]:
    """Open a trace file safely with O_NOFOLLOW and verify regular file and size."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("invalid_max_bytes")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("symlink_rejected") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("non_regular_file_rejected")
        if st.st_size > max_bytes:
            raise ValueError(f"file_too_large:{st.st_size}>{max_bytes}")
        return {"path": path, "size_bytes": st.st_size, "ok": True}
    finally:
        os.close(fd)


def validate_airgapped_workshop_package(manifest: Mapping[str, Any]) -> bool:
    """Validate air-gapped DAG package constraints, fan-in disjointness, and scratch."""
    steps = manifest.get("steps", ())
    if not (1 <= len(steps) <= 20):
        raise ValueError("invalid_step_count")
    if manifest.get("network_egress") is not False:
        raise ValueError("network_egress_forbidden")
    if tuple(manifest.get("host_mounts", ())) != ():
        raise ValueError("host_mounts_forbidden")
    if manifest.get("credentials_injected") is not False:
        raise ValueError("credentials_injected_forbidden")

    raw_trace_count = manifest.get("trace_count", -1)
    if isinstance(raw_trace_count, bool) or not isinstance(raw_trace_count, int):
        raise ValueError("trace_count_exceeded")
    trace_count = raw_trace_count
    if trace_count < 0 or trace_count > 10_000:
        raise ValueError("trace_count_exceeded")

    raw_batch_rows = manifest.get("batch_rows", 1)
    if isinstance(raw_batch_rows, bool) or not isinstance(raw_batch_rows, int):
        raise ValueError("invalid_batch_rows")
    batch_rows = raw_batch_rows
    if not (1 <= batch_rows <= 100_000):
        raise ValueError("invalid_batch_rows")
    if manifest.get("requires_global_sort_or_dedup") and batch_rows != trace_count:
        raise ValueError("batching_forbidden_for_global_sort_or_dedup")

    expanded_raw = manifest.get("expanded_jsonl_mb", 0.0)
    scratch_raw = manifest.get("scratch_mb", 0.0)
    if isinstance(expanded_raw, bool) or isinstance(scratch_raw, bool):
        raise ValueError("invalid_scratch_values")
    expanded_mb = float(expanded_raw)
    scratch_mb = float(scratch_raw)
    if not (math.isfinite(expanded_mb) and math.isfinite(scratch_mb)) or expanded_mb < 0.0 or scratch_mb < 0.0:
        raise ValueError("invalid_scratch_values")
    if expanded_mb * 2.0 > scratch_mb:
        raise ValueError("insufficient_scratch_space")

    ids = {str(s["id"]) for s in steps}
    if len(ids) != len(steps):
        raise ValueError("duplicate_step_id")
    deps: dict[str, list[str]] = {str(s["id"]): list(s.get("depends_on", ())) for s in steps}
    for sid, dlist in deps.items():
        for dep in dlist:
            if dep not in ids:
                raise ValueError(f"unknown_dependency:{sid}->{dep}")

    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            raise ValueError("dag_cycle_detected")
        visiting.add(node)
        for nxt in deps[node]:
            _dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for sid in ids:
        _dfs(sid)

    seen_rows: set[str] = set()
    for step in steps:
        for rid in step.get("fan_in_row_ids", ()):
            rid_s = str(rid)
            if rid_s in seen_rows:
                raise ValueError(f"overlapping_fan_in_row:{rid_s}")
            seen_rows.add(rid_s)
    return True


def authorize_local_training_or_alias_switch(
    *,
    resident_vram_mib: int,
    adapter_job_vram_mib: int,
    gpu_temp_c: float,
    approvals_requested: int,
    has_signed_campaign_lease: bool,
    switching_active_alias: bool,
    reload_and_benchmark_verified: bool,
) -> bool:
    """Enforce VRAM, thermal, single-approval, lease, and alias promotion guards."""
    if (
        isinstance(resident_vram_mib, bool)
        or not isinstance(resident_vram_mib, int)
        or isinstance(adapter_job_vram_mib, bool)
        or not isinstance(adapter_job_vram_mib, int)
        or resident_vram_mib < 0
        or adapter_job_vram_mib < 0
    ):
        raise ValueError("invalid_vram_budget")
    if resident_vram_mib + adapter_job_vram_mib > VRAM_LIMIT_MIB:
        raise ValueError("vram_budget_exceeded")
    if isinstance(gpu_temp_c, bool) or not isinstance(gpu_temp_c, (int, float)) or not math.isfinite(float(gpu_temp_c)) or float(gpu_temp_c) < 0.0:
        raise ValueError("invalid_gpu_temperature")
    if float(gpu_temp_c) >= MAX_GPU_TEMP_C:
        raise ValueError("gpu_over_temperature")
    if isinstance(approvals_requested, bool) or not isinstance(approvals_requested, int) or approvals_requested < 0 or approvals_requested > MAX_APPROVALS:
        raise ValueError("approval_limit_exceeded")
    if has_signed_campaign_lease is not True:
        raise ValueError("missing_signed_campaign_lease")
    if switching_active_alias is not False and reload_and_benchmark_verified is not True:
        raise ValueError("alias_switch_unverified")
    return True
