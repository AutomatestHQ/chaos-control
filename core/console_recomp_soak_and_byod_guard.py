# SPDX-License-Identifier: MIT
"""PID-safe soak teardown, single-file patch guard, and BYOD queue scrubber."""

from __future__ import annotations

import math
import os
import re
import stat
from pathlib import Path
from typing import Any

MAX_APPROVALS = 1
PHASE0_APPROVALS_REQUIRED = 0
HOST_VRAM_CEILING_MIB = 4740
HOST_THERMAL_MAX_C = 90.0

_BLOCKED_PATCH_EXTS = (".h", ".hpp", ".hh", ".hxx")
_BLOCKED_QUEUE_EXTS = (".bios", ".iso", ".elf", ".irx", ".chd", ".cso", ".zso", ".rom")
_BLOCKED_MAGIC_BYTES: tuple[tuple[str, bytes], ...] = (
    ("CD001", b"CD001"),
    ("MComprHD", b"MComprHD"),
    ("CISO", b"CISO"),
    ("ZISO", b"ZISO"),
    ("ELF", b"\x7fELF"),
    ("TIM2", b"TIM2"),
    ("VAGp", b"VAGp"),
    ("VAGi", b"VAGi"),
    ("AFS", b"AFS\x00"),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|AIza|sk|xoxb|xoxp)[_-]?[A-Za-z0-9_-]{12,}\b")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_MAX_SCRUB_DEPTH = 32


def _is_symlink_or_reparse(path: str | Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    return stat.S_ISLNK(st.st_mode) or is_reparse


def _has_intermediate_symlink(target_path: str, allowed_root: str) -> bool:
    try:
        rel = os.path.relpath(os.path.abspath(target_path), os.path.abspath(allowed_root))
    except ValueError:
        return False
    parts = [p for p in rel.replace("\\", "/").split("/") if p and p != "."]
    if not parts or ".." in parts:
        return False
    cur = Path(os.path.abspath(allowed_root))
    for seg in parts:
        cur = cur / seg
        if _is_symlink_or_reparse(cur):
            return True
    return False


def plan_pid_safe_soak_teardown(
    pgid: int,
    processes: list[dict[str, Any]],
    *,
    vram_mib: int = 0,
    thermal_c: float = 0.0,
) -> dict[str, Any]:
    """Build a PID-safe teardown plan filtering zombie states and enforcing shell=False."""
    if isinstance(pgid, bool) or not isinstance(pgid, int) or pgid <= 1:
        raise ValueError("pgid must be an integer > 1 to avoid killing init or caller group")
    if (
        isinstance(vram_mib, bool)
        or not isinstance(vram_mib, (int, float))
        or not math.isfinite(vram_mib)
        or vram_mib < 0
    ):
        raise ValueError("vram_mib must be a finite non-negative number")
    if (
        isinstance(thermal_c, bool)
        or not isinstance(thermal_c, (int, float))
        or not math.isfinite(thermal_c)
        or thermal_c < 0
    ):
        raise ValueError("thermal_c must be a finite non-negative number")

    live_targets: list[int] = []
    skipped_zombies: list[int] = []
    for proc in processes:
        raw_pid = proc.get("pid")
        if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) or raw_pid <= 1:
            continue
        state = str(proc.get("state", "")).strip().upper()
        if state == "Z":
            skipped_zombies.append(raw_pid)
            continue
        raw_pgid = proc.get("pgid", -1)
        if not isinstance(raw_pgid, bool) and isinstance(raw_pgid, int) and raw_pgid == pgid:
            live_targets.append(raw_pid)

    steps: list[dict[str, Any]] = [
        {
            "action": "signal_pgid",
            "signal": "SIGTERM",
            "pgid": pgid,
            "argv": ["kill", "-TERM", f"-{pgid}"],
            "shell": False,
        },
        {
            "action": "wait_grace",
            "pgid": pgid,
            "wait_after_signal": True,
        },
        {
            "action": "signal_pgid_fallback",
            "signal": "SIGKILL",
            "pgid": pgid,
            "argv": ["kill", "-KILL", f"-{pgid}"],
            "shell": False,
        },
    ]

    host_safe = vram_mib <= HOST_VRAM_CEILING_MIB and thermal_c <= HOST_THERMAL_MAX_C
    return {
        "ok": True,
        "kill_pgid_before_wait": True,
        "shell": False,
        "pgid": pgid,
        "live_target_pids": live_targets,
        "skipped_zombie_pids": skipped_zombies,
        "steps": steps,
        "host_safe": host_safe,
        "vram_ceiling_mib": HOST_VRAM_CEILING_MIB,
        "thermal_max_c": HOST_THERMAL_MAX_C,
    }


def validate_single_file_patch_target(
    target_path: str,
    allowed_root: str,
    *,
    require_backup: bool = True,
    check_nofollow_open: bool = True,
) -> dict[str, Any]:
    """Validate single-file patch targets against symlink escape and forbidden paths."""
    errors: list[str] = []
    real_root = os.path.realpath(allowed_root)
    real_target = os.path.realpath(target_path)

    if _is_symlink_or_reparse(target_path) or _has_intermediate_symlink(target_path, allowed_root):
        errors.append("symlink_target_rejected")

    try:
        common = os.path.commonpath([real_root, real_target])
    except ValueError:
        common = ""
    inside_root = common == real_root and real_target != real_root
    if not inside_root:
        errors.append("target_outside_allowed_root")

    lower_target = target_path.lower().replace("\\", "/")
    lower_real = real_target.lower().replace("\\", "/")
    if lower_target.endswith(_BLOCKED_PATCH_EXTS) or lower_real.endswith(_BLOCKED_PATCH_EXTS):
        errors.append("header_file_patch_blocked")

    # Inspect only relative path segments under allowed_root so CI homes like /home/runner never false-positive.
    if inside_root:
        rel_parts = [p for p in os.path.relpath(real_target, real_root).lower().replace("\\", "/").split("/") if p]
    else:
        rel_parts = [p for p in lower_target.split("/") if p]
    if "runner" in rel_parts:
        errors.append("generated_runner_path_blocked")

    backup_path = f"{real_target}.orig"
    if require_backup:
        if _is_symlink_or_reparse(backup_path) or not os.path.isfile(backup_path):
            errors.append("missing_orig_backup")

    nofollow_ok = True
    if check_nofollow_open and os.path.exists(target_path) and not _is_symlink_or_reparse(target_path):
        if os.name == "posix" and _O_NOFOLLOW:
            flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
            try:
                fd = os.open(target_path, flags)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        nofollow_ok = False
                        errors.append("o_nofollow_open_failed")
                finally:
                    os.close(fd)
            except OSError:
                nofollow_ok = False
                errors.append("o_nofollow_open_failed")
        else:
            try:
                st = os.lstat(target_path)
                is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                if stat.S_ISLNK(st.st_mode) or is_reparse or not stat.S_ISREG(st.st_mode):
                    nofollow_ok = False
                    errors.append("o_nofollow_open_failed")
            except OSError:
                nofollow_ok = False
                errors.append("o_nofollow_open_failed")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "real_root": real_root,
        "real_target": real_target,
        "backup_path": backup_path,
        "nofollow_ok": nofollow_ok,
    }


def _scrub_text(value: str) -> tuple[str, int]:
    redactions = 0

    def _repl_email(_m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return "[REDACTED_EMAIL]"

    def _repl_token(_m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return "[REDACTED_TOKEN]"

    out = _EMAIL_RE.sub(_repl_email, value)
    out = _TOKEN_RE.sub(_repl_token, out)
    return out, redactions


def _scrub_obj(val: Any, depth: int = 0) -> tuple[Any, int]:
    if depth > _MAX_SCRUB_DEPTH:
        return "[REDACTED]", 1
    if isinstance(val, str):
        return _scrub_text(val)
    if isinstance(val, list):
        total = 0
        out_list: list[Any] = []
        for item in val:
            cleaned, count = _scrub_obj(item, depth + 1)
            out_list.append(cleaned)
            total += count
        return out_list, total
    if isinstance(val, dict):
        total = 0
        out_dict: dict[str, Any] = {}
        for k, v in val.items():
            cleaned, count = _scrub_obj(v, depth + 1)
            out_dict[k] = cleaned
            total += count
        return out_dict, total
    return val, 0


def scrub_and_gate_recomp_queue_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Redact credentials/emails and block proprietary console artifacts from queue tasks."""
    reasons: list[str] = []
    scrubbed, redaction_count = _scrub_obj(payload)

    for fname in payload.get("attachments", []):
        lower = str(fname).lower()
        if any(lower.endswith(ext) for ext in _BLOCKED_QUEUE_EXTS):
            reasons.append(f"blocked_attachment_ext:{fname}")

    for blob in payload.get("samples", []):
        if isinstance(blob, str):
            raw = blob.encode("utf-8", errors="ignore")
        elif isinstance(blob, (bytes, bytearray, memoryview)):
            raw = bytes(blob)
        else:
            reasons.append("blocked_invalid_sample_type")
            continue
        for sig_name, sig in _BLOCKED_MAGIC_BYTES:
            if sig in raw:
                reasons.append(f"blocked_magic:{sig_name}")

    return {
        "allowed": len(reasons) == 0,
        "reasons": reasons,
        "redaction_count": redaction_count,
        "scrubbed_payload": scrubbed,
        "max_approvals": MAX_APPROVALS,
        "phase0_approvals_required": PHASE0_APPROVALS_REQUIRED,
    }
