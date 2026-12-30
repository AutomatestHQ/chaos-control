"""Clean-room Wave VSK workstation & mobile zero-trust media byte-cap guard.

Provenance:
- Clean-room implementation (0 copied lines, +0 third-party dependencies).
- Inspired by Video Shrink v1.1 (MIT, KingMrock/video-shrink,
  commit bcdc27b291690ace5270cbf6fd3e10a4c6a51823) and ByteCapBench.
- AGPL-3.0 compressO (commit 541e4ae02284de37f1cd74308040e4e3dadcb294) is hard-firewalled.
- Keeps APP_VERSION / MAX_APPROVALS = 1 invariants intact.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

MAX_PEAK_VRAM_MIB = 4_740
MAX_DRIVE_QUEUE_EVIDENCE_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_WORKER_CORES = 4
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class WorkstationGuardDecision:
    allowed: bool
    reason: str
    bounded_affinity_mask: tuple[int, ...] = ()


@dataclass(frozen=True)
class ClipboardWriteDecision:
    allowed: bool
    reason: str


def _is_strict_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_shared_workstation_budget(
    requested_cores: Iterable[int],
    projected_peak_vram_mib: int,
    available_cpu_count: int | None = None,
) -> WorkstationGuardDecision:
    """Enforces bounded CPU affinity and <= 4,740 MiB peak GPU VRAM ceiling on local GPU workstation."""
    cpu_total = available_cpu_count if available_cpu_count is not None else (os.cpu_count() or 1)
    if not _is_strict_int(cpu_total) or cpu_total <= 0:
        return WorkstationGuardDecision(False, "invalid_cpu_count")

    raw_cores = list(requested_cores)
    if not raw_cores:
        return WorkstationGuardDecision(False, "empty_affinity_mask")
    if any(not _is_strict_int(c) for c in raw_cores):
        return WorkstationGuardDecision(False, "invalid_core_index")
    cores = tuple(sorted(set(raw_cores)))
    if len(cores) > MAX_WORKER_CORES:
        return WorkstationGuardDecision(False, f"exceeds_max_worker_cores_{MAX_WORKER_CORES}")
    if any(c < 0 or c >= cpu_total for c in cores):
        return WorkstationGuardDecision(False, "core_index_out_of_bounds")
    if not _is_strict_int(projected_peak_vram_mib):
        return WorkstationGuardDecision(False, "invalid_vram_estimate")
    if projected_peak_vram_mib < 0:
        return WorkstationGuardDecision(False, "negative_vram_estimate")
    if projected_peak_vram_mib > MAX_PEAK_VRAM_MIB:
        return WorkstationGuardDecision(False, f"exceeds_vram_ceiling_{MAX_PEAK_VRAM_MIB}mib")

    return WorkstationGuardDecision(True, "ok", bounded_affinity_mask=cores)


def evaluate_clipboard_auto_copy(
    user_approved_gesture: bool,
    source_is_excluded_package: bool,
    payload_bytes: int,
) -> ClipboardWriteDecision:
    """Blocks silent OS clipboard overwrites unless explicitly user-approved."""
    if source_is_excluded_package is not False:
        return ClipboardWriteDecision(False, "blocked_excluded_package_virtual_display")
    if user_approved_gesture is not True:
        return ClipboardWriteDecision(False, "blocked_silent_clipboard_overwrite")
    if not _is_strict_int(payload_bytes) or payload_bytes < 0 or payload_bytes > MAX_DRIVE_QUEUE_EVIDENCE_BYTES:
        return ClipboardWriteDecision(False, "exceeds_offline_evidence_byte_cap")
    return ClipboardWriteDecision(True, "approved_user_gesture")


def validate_offline_evidence_file(
    path: str | Path,
    max_bytes: int = MAX_DRIVE_QUEUE_EVIDENCE_BYTES,
) -> WorkstationGuardDecision:
    """Checks a local evidence file with O_NOFOLLOW regular-file & byte-cap guards."""
    if not _is_strict_int(max_bytes) or max_bytes <= 0 or max_bytes > MAX_DRIVE_QUEUE_EVIDENCE_BYTES:
        return WorkstationGuardDecision(False, "invalid_byte_cap")

    raw = os.fspath(path)
    if os.path.islink(raw):
        return WorkstationGuardDecision(False, "symlink_refused")

    flags = os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        return WorkstationGuardDecision(False, f"open_failed:{exc.errno}")

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return WorkstationGuardDecision(False, "not_regular_file")
        if _O_NOFOLLOW == 0 and os.path.islink(raw):
            return WorkstationGuardDecision(False, "symlink_refused")
        if st.st_size > max_bytes:
            return WorkstationGuardDecision(False, "exceeds_evidence_byte_cap")
        return WorkstationGuardDecision(True, "ok")
    finally:
        os.close(fd)
