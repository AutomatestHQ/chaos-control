# SPDX-License-Identifier: MIT
"""ChaosControl v4.1 Guard for Chaos VR Kid-Safe Sessions, Vivecraft GPU Leases & Local BYOA Fence."""
from __future__ import annotations

import errno
import math
import os
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
HOST_VRAM_CEILING_MIB = 4740
HOST_THERMAL_MAX_C = 90.0
HOST_THERMAL_MIN_C = 0.0

PHASE0_READONLY_VR_OPS: frozenset[str] = frozenset({
    "vr.spectator_peek",
    "vr.session_status",
    "vr.comfort_telemetry",
    "vr.vivecraft_readiness_doctor",
})
LEASED_DAD_COPILOT_OPS: frozenset[str] = frozenset({
    "vr.recenter",
    "vr.pause_comfort",
    "vr.switch_experience",
    "vr.launch_host_vivecraft",
})
VALID_VR_COPILOT_PHASES: frozenset[str] = frozenset({
    "INVESTIGATE",
    "EXECUTE_SILENTLY",
})
FORBIDDEN_BYOA_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "s3://",
    "s3:",
    "gs://",
    "gs:",
    "gdrive:",
    "ftp://",
    "ftps://",
    "sftp://",
    "ssh://",
    "scp://",
    "smb://",
    "nfs://",
    "dav://",
    "davs://",
    "file://",
    "rclone:",
    "dropbox:",
    "onedrive:",
)
_GENERIC_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]+:")
_SINGLE_LETTER_HOST_RE = re.compile(r"^[a-z]:/")
_IPV6_SCP_RE = re.compile(r"^(?:[^/\s@]+@)?\[[0-9a-f:]+\]:")
_RSYNC_DAEMON_RE = re.compile(r"^[^/\s]+::")
_SCP_REMOTE_RE = re.compile(r"^[^/\s@]+@[^/\s:]+:")


def _require_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f"INVALID_FLAG_TYPE: {name} must be a bool")
    return val


def _has_forbidden_chars(text: str) -> bool:
    return any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or unicodedata.category(ch) in ("Cf", "Cs")
        for ch in text
    )


def _has_git_marker(anc: Path) -> bool:
    marker = anc / ".git"
    try:
        os.lstat(marker)
        return True
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        if exc.errno in (errno.ENAMETOOLONG, errno.ENOENT, errno.ENOTDIR):
            pass
        else:
            return True
    # Bare git repository check: HEAD + objects + refs.
    try:
        os.lstat(anc / "HEAD")
        os.lstat(anc / "objects")
        os.lstat(anc / "refs")
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        return exc.errno not in (errno.ENAMETOOLONG, errno.ENOENT, errno.ENOTDIR)


def validate_host_vr_gpu_job(req: Mapping[str, Any], *, current_temp_c: float = 62.0) -> dict[str, Any]:
    """Enforces prefer_gpusched=False when pausing llama-coder.service, <=4740 MiB VRAM, and <90C."""
    if not isinstance(req, Mapping):
        raise ValueError("INVALID_REQUEST: req must be a mapping")
    if type(current_temp_c) is int:
        if current_temp_c >= HOST_THERMAL_MAX_C:
            raise PermissionError(f"HOST_THERMAL_GATE_TRIPPED: {current_temp_c}C >= {HOST_THERMAL_MAX_C:.1f}C")
        if current_temp_c < HOST_THERMAL_MIN_C:
            raise ValueError(f"INVALID_THERMAL_READING: {current_temp_c}C < {HOST_THERMAL_MIN_C:.1f}C")
    elif type(current_temp_c) is float:
        if not math.isfinite(current_temp_c):
            raise ValueError("INVALID_THERMAL_READING: current_temp_c must be a finite number")
        if current_temp_c >= HOST_THERMAL_MAX_C:
            raise PermissionError(f"HOST_THERMAL_GATE_TRIPPED: {current_temp_c:.1f}C >= {HOST_THERMAL_MAX_C:.1f}C")
        if current_temp_c < HOST_THERMAL_MIN_C:
            raise ValueError(f"INVALID_THERMAL_READING: {current_temp_c:.1f}C < {HOST_THERMAL_MIN_C:.1f}C")
    else:
        raise ValueError("INVALID_THERMAL_READING: current_temp_c must be a finite int or float")
    raw_vram = req.get("projected_vram_mib")
    if type(raw_vram) is not int or raw_vram <= 0 or raw_vram > HOST_VRAM_CEILING_MIB:
        raise ValueError(f"VRAM_BUDGET_EXCEEDED: {raw_vram!r} MiB outside (0, {HOST_VRAM_CEILING_MIB}]")
    pauses_llama = _require_bool(req.get("pauses_llama_coder", False), "pauses_llama_coder")
    prefer_gpusched = _require_bool(req.get("prefer_gpusched", True), "prefer_gpusched")
    rollback_trapped = _require_bool(req.get("rollback_trapped", False), "rollback_trapped")
    if pauses_llama and prefer_gpusched:
        raise ValueError(
            "GPUSCHED_DEADLOCK_GUARD: prefer_gpusched must be False when script self-pauses llama-coder.service"
        )
    if not rollback_trapped:
        raise ValueError("ROLLBACK_REQUIRED: GPU VR streamer must trap service restore in ROLLBACK.md/finally")
    return {
        "ok": True,
        "max_approvals": MAX_APPROVALS,
        "mid_run_approvals": MID_RUN_APPROVALS_ALLOWED,
        "post_run_approvals": POST_RUN_APPROVALS_ALLOWED,
        "prefer_gpusched": prefer_gpusched,
        "vram_mib": raw_vram,
    }


def assert_byoa_pack_strictly_local(dest_uri_or_path: str) -> Path:
    """Blocks any remote egress or git-repository path for Mojang BYOA .cvrmc personal asset packs."""
    if type(dest_uri_or_path) is not str:
        raise ValueError("BYOA path must be a non-empty string")
    if _has_forbidden_chars(dest_uri_or_path):
        raise ValueError("Control, format, or surrogate character forbidden in BYOA path")
    raw = dest_uri_or_path.strip()
    if not raw:
        raise ValueError("Empty or whitespace-only BYOA path")
    norm = unicodedata.normalize("NFKC", raw).lower().replace("\\", "/")
    if (
        norm.startswith("//")
        or any(norm.startswith(scheme) for scheme in FORBIDDEN_BYOA_SCHEMES)
        or _GENERIC_SCHEME_RE.match(norm)
        or (os.name != "nt" and _SINGLE_LETTER_HOST_RE.match(norm))
        or _IPV6_SCP_RE.match(norm)
        or _RSYNC_DAEMON_RE.match(norm)
        or _SCP_REMOTE_RE.match(norm)
    ):
        raise PermissionError(f"COPPA_BYOA_EGRESS_FORBIDDEN: remote transfer forbidden ({raw!r})")
    try:
        expanded = Path(raw).expanduser()
        abs_expanded = Path(os.path.abspath(str(expanded)))
        resolved = expanded.resolve(strict=False)
    except (RuntimeError, OSError) as exc:
        raise ValueError(f"INVALID_BYOA_PATH: {exc}") from exc
    for cand in (expanded, abs_expanded, resolved):
        if any(part.casefold() == ".git" for part in cand.parts):
            raise PermissionError(f"MOJANG_GIT_COMMIT_FORBIDDEN: BYOA pack inside git tree ({cand})")
        for anc in (cand, *cand.parents):
            if _has_git_marker(anc):
                raise PermissionError(f"MOJANG_GIT_COMMIT_FORBIDDEN: BYOA pack inside git tree ({cand})")
    return resolved


def authorize_dad_copilot_vr_op(op: str, *, phase: str, has_valid_lease: bool) -> dict[str, Any]:
    if type(op) is not str or type(phase) is not str:
        raise ValueError("INVALID_COPILOT_ARG: op and phase must be strings")
    if not op.isascii() or not phase.isascii() or _has_forbidden_chars(op) or _has_forbidden_chars(phase):
        raise ValueError("INVALID_COPILOT_ARG: op and phase must be printable ASCII")
    clean_op = op.strip()
    clean_phase = phase.strip().upper()
    if clean_phase not in VALID_VR_COPILOT_PHASES:
        raise ValueError(f"UNKNOWN_VR_COPILOT_PHASE: {clean_phase!r}")
    if clean_phase == "INVESTIGATE":
        if clean_op not in PHASE0_READONLY_VR_OPS:
            raise PermissionError(f"PHASE0_MUTATION_FORBIDDEN: {clean_op!r}")
        return {"ok": True, "op": clean_op, "approvals_consumed": 0, "max_approvals": MAX_APPROVALS}
    if clean_op in PHASE0_READONLY_VR_OPS:
        return {"ok": True, "op": clean_op, "approvals_consumed": 0, "max_approvals": MAX_APPROVALS}
    if clean_op not in LEASED_DAD_COPILOT_OPS:
        raise ValueError(f"UNKNOWN_VR_COPILOT_OP: {clean_op!r}")
    if has_valid_lease is not True:
        raise PermissionError("UNLEASED_MUTATION_FORBIDDEN")
    return {"ok": True, "op": clean_op, "approvals_consumed": 1, "max_approvals": MAX_APPROVALS}
