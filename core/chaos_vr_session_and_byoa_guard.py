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
    "vr.deck_state",
})
LEASED_DAD_COPILOT_OPS: frozenset[str] = frozenset({
    "vr.recenter",
    "vr.pause_comfort",
    "vr.switch_experience",
    "vr.launch_host_vivecraft",
    "vr.switch_pillar",
    "vr.toggle_cinema_view",
    "vr.toggle_auto_walk",
    "vr.cycle_stereo_mode",
    "vr.toggle_recline",
    "vr.media_transport",
    "vr.exit_vr",
    "vr.select_library_tab",
    "vr.launch_library_item",
})
HOST_DECK_PAGES: tuple[int, ...] = (0, 1)
HOST_DECK_PILLARS: frozenset[str] = frozenset({"LOOK", "EXPERIENCE", "CINEMA"})
HOST_DECK_LIBRARY_TABS: frozenset[str] = frozenset({"WORLDS", "RIDES", "MOVIES"})
HOST_DECK_STEREO_MODES: frozenset[str] = frozenset({
    "REALTIME_2D_TO_3D",
    "FULL_SBS",
    "HALF_SBS",
    "FULL_OU",
    "HALF_OU",
    "ANAGLYPH_RC",
    "VR180_SBS",
    "VR360_MONO",
    "VR360_OU",
    "VR360_SBS",
    "FLAT_2D",
})
HOST_DECK_SEEK_STEP_MS = 15_000
HOST_DECK_TRANSPORT_ACTIONS: frozenset[str] = frozenset({
    "PLAY_PAUSE",
    "SEEK_BACK_15S",
    "SEEK_FWD_15S",
})
HOST_DECK_PAGE1_ACTIONS: frozenset[str] = frozenset({
    "LOOK",
    "EXPERIENCE",
    "CINEMA",
    "HALL_FULL_3D",
    "AUTO_WALK",
    "STEREO_MODE",
    "RECLINE",
    "RECENTER",
    "PLAY_PAUSE",
    "SEEK_BACK_15S",
    "SEEK_FWD_15S",
    "EXIT_VR",
    "OPEN_LIBRARY",
    "RESUME",
})
HOST_DECK_NEW_PERMISSIONS_ALLOWED = 0
HOST_DECK_FORBIDDEN_PERMISSIONS: frozenset[str] = frozenset({"android.permission.RECORD_AUDIO"})
HOST_IPD_MIN_MM = 50.0
HOST_IPD_MAX_MM = 70.0
HOST_PARALLAX_MIN_DEG = 0.0
HOST_PARALLAX_MAX_DEG = 1.5
HOST_AUDIO_CAP_MIN_DBA = 50.0
HOST_AUDIO_CAP_MAX_DBA = 82.0
HOST_LIBRARY_ITEM_ID_MAX_LEN = 128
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
_WIN_DRIVE_RE = re.compile(r"^[a-z]:$")


def _require_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f"INVALID_FLAG_TYPE: {name} must be a bool")
    return val


def _fmt_int(val: int) -> str:
    if abs(val) < 10**9:
        return str(val)
    return ">=10^9" if val > 0 else "<=-10^9"


def _has_forbidden_chars(text: str) -> bool:
    return any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or unicodedata.category(ch) in ("Cf", "Cs", "Zl", "Zp")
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
    # Bare git repository check: HEAD + objects + (refs or reftable).
    try:
        os.lstat(anc / "HEAD")
        os.lstat(anc / "objects")
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        return exc.errno not in (errno.ENAMETOOLONG, errno.ENOENT, errno.ENOTDIR)
    for sub in ("refs", "reftable"):
        try:
            os.lstat(anc / sub)
            return True
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno not in (errno.ENAMETOOLONG, errno.ENOENT, errno.ENOTDIR):
                return True
    return False


def validate_host_vr_gpu_job(req: Mapping[str, Any], *, current_temp_c: float = 62.0) -> dict[str, Any]:
    """Enforces prefer_gpusched=False when pausing llama-coder.service, <=4740 MiB VRAM, and <90C."""
    if not isinstance(req, Mapping):
        raise ValueError("INVALID_REQUEST: req must be a mapping")
    if type(current_temp_c) is int:
        if current_temp_c >= HOST_THERMAL_MAX_C:
            raise PermissionError(f"HOST_THERMAL_GATE_TRIPPED: {_fmt_int(current_temp_c)}C >= {HOST_THERMAL_MAX_C:.1f}C")
        if current_temp_c < HOST_THERMAL_MIN_C:
            raise ValueError(f"INVALID_THERMAL_READING: {_fmt_int(current_temp_c)}C < {HOST_THERMAL_MIN_C:.1f}C")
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
        label = _fmt_int(raw_vram) if type(raw_vram) is int else repr(raw_vram)
        raise ValueError(f"VRAM_BUDGET_EXCEEDED: {label} MiB outside (0, {HOST_VRAM_CEILING_MIB}]")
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
        "pauses_llama_coder": pauses_llama,
        "prefer_gpusched": prefer_gpusched,
        "rollback_trapped": rollback_trapped,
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
    first_seg = norm.split("/", 1)[0]
    if (
        norm.startswith("//")
        or any(norm.startswith(scheme) for scheme in FORBIDDEN_BYOA_SCHEMES)
        or (":" in first_seg and not (os.name == "nt" and _WIN_DRIVE_RE.fullmatch(first_seg) and "/" in norm))
    ):
        raise PermissionError(f"COPPA_BYOA_EGRESS_FORBIDDEN: remote transfer forbidden ({raw!r})")
    try:
        expanded = Path(raw).expanduser()
        abs_expanded = Path(os.path.abspath(str(expanded)))
        resolved = expanded.resolve(strict=False)
    except (RuntimeError, OSError) as exc:
        raise ValueError(f"INVALID_BYOA_PATH: {exc}") from exc
    for cand in (expanded, abs_expanded, resolved):
        if any(unicodedata.normalize("NFKC", part).casefold() == ".git" for part in cand.parts):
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
    if op != op.strip() or phase != phase.strip():
        raise ValueError("INVALID_COPILOT_ARG: surrounding whitespace forbidden")
    clean_op = op
    clean_phase = phase.upper()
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


def _require_int_bound(val: Any, name: str, *, min_val: int, max_val: int | None = None) -> int:
    if type(val) is not int or val < min_val or (max_val is not None and val > max_val):
        raise ValueError(f"INVALID_DECK_INT: {name} out of bounds")
    return val


def _require_ascii_member(val: Any, name: str, allowed: frozenset[str]) -> str:
    if type(val) is not str or not val.isascii() or _has_forbidden_chars(val) or val != val.strip():
        raise ValueError(f"INVALID_DECK_STRING: {name} must be trimmed printable ASCII")
    if val not in allowed:
        raise ValueError(f"UNKNOWN_DECK_VALUE: {name}={val!r}")
    return val


def _require_finite_bound(val: Any, name: str, *, min_val: float, max_val: float) -> float:
    if type(val) is int:
        if val < min_val or val > max_val:
            raise ValueError(f"COMFORT_OUT_OF_RANGE: {name}={_fmt_int(val)}")
        return float(val)
    if type(val) is float:
        if not math.isfinite(val) or val < min_val or val > max_val:
            raise ValueError(f"COMFORT_OUT_OF_RANGE: {name}={val!r}")
        return val
    raise ValueError(f"INVALID_COMFORT_READING: {name} must be a finite int or float")


def _assert_zero_new_permissions(data: Mapping[str, Any]) -> None:
    if "new_permissions_requested" in data:
        count = data["new_permissions_requested"]
        if type(count) is not int:
            raise ValueError("INVALID_FLAG_TYPE: new_permissions_requested must be an int")
        if count != HOST_DECK_NEW_PERMISSIONS_ALLOWED:
            raise PermissionError(
                f"NEW_PERMISSION_FORBIDDEN: requested {_fmt_int(count)} (allowed {HOST_DECK_NEW_PERMISSIONS_ALLOWED})"
            )
    if "requested_permissions" in data:
        perms = data["requested_permissions"]
        if type(perms) not in (list, tuple, set, frozenset):
            raise ValueError("INVALID_PERMISSIONS_FIELD: requested_permissions must be a sequence or set")
        if len(perms) != 0:
            forbidden = [p for p in perms if type(p) is str and p in HOST_DECK_FORBIDDEN_PERMISSIONS]
            detail = f" (forbidden: {sorted(forbidden)})" if forbidden else ""
            raise PermissionError(f"NEW_PERMISSION_FORBIDDEN: glasses-only VR permits 0 new permissions{detail}")


def _validate_comfort_bounds(data: Mapping[str, Any]) -> dict[str, float]:
    out: dict[str, float] = {}
    for key, lo, hi in (
        ("ipd_mm", HOST_IPD_MIN_MM, HOST_IPD_MAX_MM),
        ("parallax_deg", HOST_PARALLAX_MIN_DEG, HOST_PARALLAX_MAX_DEG),
        ("audio_cap_dba", HOST_AUDIO_CAP_MIN_DBA, HOST_AUDIO_CAP_MAX_DBA),
    ):
        if key in data:
            out[key] = _require_finite_bound(data[key], key, min_val=lo, max_val=hi)
    return out


def _validate_library_item_id(val: Any) -> str:
    if type(val) is not str or not val.isascii() or _has_forbidden_chars(val) or val != val.strip():
        raise ValueError("INVALID_LIBRARY_ITEM_ID: must be trimmed printable ASCII")
    if not val or len(val) > HOST_LIBRARY_ITEM_ID_MAX_LEN:
        raise ValueError("INVALID_LIBRARY_ITEM_ID: length outside (0, 128]")
    if "/" in val or "\\" in val or ".." in val or ":" in val:
        raise ValueError("INVALID_LIBRARY_ITEM_ID: path separators, traversal, and URI schemes forbidden")
    return val


def validate_host_vr_deck_telemetry(telemetry: Mapping[str, Any]) -> dict[str, Any]:
    """Validates Chaos VR 2-page glasses-only DeckRenderState telemetry (0 approvals, 0 new perms)."""
    if not isinstance(telemetry, Mapping):
        raise ValueError("INVALID_REQUEST: telemetry must be a mapping")
    _assert_zero_new_permissions(telemetry)
    page = _require_int_bound(telemetry.get("page"), "page", min_val=0, max_val=1)
    pillar = _require_ascii_member(telemetry.get("active_pillar"), "active_pillar", HOST_DECK_PILLARS)
    library_tab = _require_ascii_member(telemetry.get("library_tab"), "library_tab", HOST_DECK_LIBRARY_TABS)
    stereo_mode = _require_ascii_member(telemetry.get("stereo_mode"), "stereo_mode", HOST_DECK_STEREO_MODES)
    immersive = _require_bool(telemetry.get("immersive_fullscreen"), "immersive_fullscreen")
    auto_walk = _require_bool(telemetry.get("auto_walk_enabled"), "auto_walk_enabled")
    recline = _require_bool(telemetry.get("recline_enabled"), "recline_enabled")
    playing = _require_bool(telemetry.get("cinema_playing"), "cinema_playing")
    if auto_walk and (pillar != "LOOK" or playing):
        raise ValueError("AUTO_WALK_SAFETY_VIOLATION: auto_walk_enabled requires LOOK pillar and paused playback")
    lib_page_count = _require_int_bound(telemetry.get("library_page_count"), "library_page_count", min_val=1)
    lib_page = _require_int_bound(telemetry.get("library_page"), "library_page", min_val=0, max_val=lib_page_count - 1)
    world_count = _require_int_bound(telemetry.get("world_count"), "world_count", min_val=0)
    ride_count = _require_int_bound(telemetry.get("ride_count"), "ride_count", min_val=0)
    movie_count = _require_int_bound(telemetry.get("movie_count"), "movie_count", min_val=0)
    comfort = _validate_comfort_bounds(telemetry)
    result: dict[str, Any] = {
        "ok": True,
        "approvals_consumed": 0,
        "max_approvals": MAX_APPROVALS,
        "new_permissions": HOST_DECK_NEW_PERMISSIONS_ALLOWED,
        "page": page,
        "active_pillar": pillar,
        "immersive_fullscreen": immersive,
        "auto_walk_enabled": auto_walk,
        "stereo_mode": stereo_mode,
        "recline_enabled": recline,
        "cinema_playing": playing,
        "library_tab": library_tab,
        "library_page": lib_page,
        "library_page_count": lib_page_count,
        "world_count": world_count,
        "ride_count": ride_count,
        "movie_count": movie_count,
    }
    result.update(comfort)
    return result


def validate_host_vr_deck_action(
    op: str,
    payload: Mapping[str, Any] | None = None,
    *,
    phase: str,
    has_valid_lease: bool,
) -> dict[str, Any]:
    """Authorizes and validates Dad Co-Pilot RPCs aligned with Chaos VR's 2-page Control Deck."""
    auth = authorize_dad_copilot_vr_op(op, phase=phase, has_valid_lease=has_valid_lease)
    if payload is None:
        data: Mapping[str, Any] = {}
    elif isinstance(payload, Mapping):
        data = payload
    else:
        raise ValueError("INVALID_REQUEST: payload must be a mapping or None")
    _assert_zero_new_permissions(data)
    normalized: dict[str, Any] = {}
    if op == "vr.switch_pillar":
        normalized["pillar"] = _require_ascii_member(data.get("pillar"), "pillar", HOST_DECK_PILLARS)
    elif op == "vr.media_transport":
        action = _require_ascii_member(data.get("action"), "action", HOST_DECK_TRANSPORT_ACTIONS)
        normalized["action"] = action
        normalized["seek_step_ms"] = (
            -HOST_DECK_SEEK_STEP_MS
            if action == "SEEK_BACK_15S"
            else HOST_DECK_SEEK_STEP_MS
            if action == "SEEK_FWD_15S"
            else 0
        )
    elif op == "vr.select_library_tab":
        normalized["tab"] = _require_ascii_member(data.get("tab"), "tab", HOST_DECK_LIBRARY_TABS)
    elif op == "vr.launch_library_item":
        normalized["tab"] = _require_ascii_member(data.get("tab"), "tab", HOST_DECK_LIBRARY_TABS)
        normalized["item_id"] = _validate_library_item_id(data.get("item_id"))
    elif op == "vr.cycle_stereo_mode" and "stereo_mode" in data:
        normalized["stereo_mode"] = _require_ascii_member(data["stereo_mode"], "stereo_mode", HOST_DECK_STEREO_MODES)
    elif op in ("vr.toggle_cinema_view", "vr.toggle_auto_walk", "vr.toggle_recline") and "enabled" in data:
        normalized["enabled"] = _require_bool(data["enabled"], "enabled")
    elif op == "vr.pause_comfort":
        normalized.update(_validate_comfort_bounds(data))
    return {
        **auth,
        "new_permissions": HOST_DECK_NEW_PERMISSIONS_ALLOWED,
        "payload": normalized,
    }
