"""Read-only Phase 0 GPU/VRAM/thermal telemetry. Never wakes GPU compute."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

VRAM_BUDGET_MIB = 4740
THERMAL_PAUSE_C = 90
THERMAL_ABORT_C = 95
MAX_THREADS = 7


def _read_sysfs_temp_c() -> float | None:
    root = Path("/sys/class/hwmon")
    if not root.is_dir():
        return None
    for hwmon in root.iterdir():
        name_path = hwmon / "name"
        try:
            name = name_path.read_text(encoding="utf-8").strip().lower()
        except OSError:
            continue
        if "nvidia" not in name and "amdgpu" not in name:
            continue
        temp_path = hwmon / "temp1_input"
        try:
            return int(temp_path.read_text(encoding="utf-8").strip()) / 1000.0
        except (OSError, ValueError):
            continue
    return None


def _nvidia_smi_query() -> dict[str, Any] | None:
    # Opt-in only: nvidia-smi can wake a sleeping GPU. Default telemetry is sysfs/injected.
    if os.environ.get("CHAOS_GPU_QUERY_NVIDIA_SMI", "").strip().lower() not in {"1", "true", "yes"}:
        return None
    binary = shutil.which("nvidia-smi")
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [
                binary,
                "--query-gpu=memory.used,memory.total,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    parts = [p.strip() for p in proc.stdout.strip().split(",")]
    if len(parts) < 3:
        return None
    try:
        return {
            "vram_used_mib": int(float(parts[0])),
            "vram_total_mib": int(float(parts[1])),
            "gpu_temp_c": float(parts[2]),
        }
    except ValueError:
        return None


def _resident_services() -> list[str]:
    found: list[str] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return found
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        low = cmd.lower()
        if "llama" in low and "18080" in low:
            found.append("llama-coder:18080")
        if "dexter" in low:
            found.append("Dexter-1-0.8B")
        if "qwen3-vl" in low:
            found.append("Qwen3-VL-2B")
    return sorted(set(found))


def thermal_state(temp_c: float | None) -> str:
    if temp_c is None:
        return "UNKNOWN"
    if temp_c >= THERMAL_ABORT_C:
        return "ABORT_THERMAL"
    if temp_c >= THERMAL_PAUSE_C:
        return "PAUSE_THERMAL"
    return "OK"


def gpu_readiness(*, telemetry: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return read-only GPU telemetry. Injected telemetry keeps tests GPU-free."""
    snap = dict(telemetry) if telemetry is not None else (_nvidia_smi_query() or {})
    used = int(snap.get("vram_used_mib") or 0)
    temp = snap.get("gpu_temp_c")
    if temp is None:
        temp = _read_sysfs_temp_c()
    temp_c = float(temp) if temp is not None else None
    free = max(0, VRAM_BUDGET_MIB - used)
    return {
        "ok": True,
        "phase0_readonly": True,
        "mutating": False,
        "gpu_compute_woken": False,
        "vram_used_mib": used,
        "vram_budget_mib": VRAM_BUDGET_MIB,
        "vram_free_budget_mib": free,
        "gpu_temp_c": temp_c,
        "thermal_state": thermal_state(temp_c),
        "resident_services": snap.get("resident_services") or _resident_services(),
        "max_cpu_threads": MAX_THREADS,
        "nice": 10,
    }


def size_local_model(
    *,
    weights_mib: int,
    kv_cache_mib: int,
    threads: int = 7,
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ready = gpu_readiness(telemetry=telemetry)
    peak = int(weights_mib) + int(kv_cache_mib)
    fits = peak <= VRAM_BUDGET_MIB and int(threads) <= MAX_THREADS
    state = ready["thermal_state"]
    allowed = fits and state == "OK" and peak <= ready["vram_free_budget_mib"] + ready["vram_used_mib"]
    if state == "PAUSE_THERMAL":
        allowed = False
    if state == "ABORT_THERMAL":
        allowed = False
    return {
        "ok": True,
        "cpu_only_estimator": True,
        "peak_vram_mib": peak,
        "fits_budget": fits,
        "allowed": allowed,
        "thermal_state": state,
        "readiness": ready,
    }


_FFMPEG_TRACKED_ENCODERS: tuple[str, ...] = (
    "h264_nvenc",
    "hevc_nvenc",
    "h264_vaapi",
    "h264_videotoolbox",
    "libx264",
)
_FFMPEG_TRACKED_FILTERS: tuple[str, ...] = ("drawtext", "zscale", "tonemap")


def _parse_ffmpeg_listing(stdout: str, names: tuple[str, ...]) -> dict[str, str]:
    tokens: set[str] = set()
    for line in stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            tokens.add(parts[1])
    return {name: ("available" if name in tokens else "missing") for name in names}


def probe_ffmpeg_hw_encoders(
    *,
    ffmpeg_bin: str | None = None,
    runner: Any = None,
    timeout_s: float = 3.0,
) -> dict[str, Any]:
    """Zero-GPU-wake probe of FFmpeg encoders and filters (`available | missing | unknown`)."""
    binary = ffmpeg_bin if ffmpeg_bin is not None else shutil.which("ffmpeg")
    if not binary:
        return {
            "ffmpeg_status": "missing",
            "gpu_compute_woken": False,
            "encoders": {name: "missing" for name in _FFMPEG_TRACKED_ENCODERS},
            "filters": {name: "missing" for name in _FFMPEG_TRACKED_FILTERS},
        }

    run_fn = runner or subprocess.run

    def _query(flag: str, tracked: tuple[str, ...]) -> tuple[str, dict[str, str]]:
        try:
            proc = run_fn(
                [binary, "-hide_banner", flag],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unknown", {name: "unknown" for name in tracked}
        if getattr(proc, "returncode", 1) != 0:
            return "unknown", {name: "unknown" for name in tracked}
        return "available", _parse_ffmpeg_listing(str(getattr(proc, "stdout", "") or ""), tracked)

    enc_state, encoders = _query("-encoders", _FFMPEG_TRACKED_ENCODERS)
    flt_state, filters = _query("-filters", _FFMPEG_TRACKED_FILTERS)
    overall = "available" if (enc_state == "available" and flt_state == "available") else "unknown"
    return {
        "ffmpeg_status": overall,
        "gpu_compute_woken": False,
        "encoders": encoders,
        "filters": filters,
    }


def select_ffmpeg_encoder(
    *,
    prefer_hw: bool = True,
    pixel_transfer: str = "sdr_8bit",
    estimated_vram_mib: int = 256,
    telemetry: dict[str, Any] | None = None,
    probe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Select HW encoder under 8-bit SDR + workstation thermal/VRAM gates, else CPU `libx264` with `hw_fallback`."""
    cap = probe if probe is not None else probe_ffmpeg_hw_encoders()
    ready = gpu_readiness(telemetry=telemetry)
    encoders = cap.get("encoders") if isinstance(cap.get("encoders"), dict) else {}

    requested_hw = next(
        (name for name in ("h264_nvenc", "h264_videotoolbox", "h264_vaapi") if encoders.get(name) == "available"),
        "h264_nvenc",
    )
    if not prefer_hw:
        return {
            "encoder": "libx264",
            "threads": MAX_THREADS,
            "hw_fallback": {"occurred": False, "requested": "libx264", "actual": "libx264", "reason": "cpu_requested"},
            "thermal_state": ready["thermal_state"],
        }

    reason = ""
    if pixel_transfer != "sdr_8bit":
        reason = f"hdr_or_non_sdr_transfer:{pixel_transfer}"
    elif ready["thermal_state"] in ("PAUSE_THERMAL", "ABORT_THERMAL"):
        reason = f"thermal_gate:{ready['thermal_state']}"
    elif ready["gpu_temp_c"] is not None and ready["gpu_temp_c"] >= THERMAL_PAUSE_C:
        reason = f"thermal_gate:{ready['gpu_temp_c']}C"
    elif int(ready["vram_used_mib"]) + max(0, int(estimated_vram_mib)) > VRAM_BUDGET_MIB:
        reason = f"vram_budget_exceeded:{int(ready['vram_used_mib']) + int(estimated_vram_mib)}>{VRAM_BUDGET_MIB}"
    elif encoders.get(requested_hw) != "available":
        reason = f"hw_encoder_{encoders.get(requested_hw, 'unknown')}"

    if reason:
        return {
            "encoder": "libx264",
            "threads": MAX_THREADS,
            "hw_fallback": {
                "occurred": True,
                "requested": requested_hw,
                "actual": "libx264",
                "reason": reason,
            },
            "thermal_state": ready["thermal_state"],
        }

    return {
        "encoder": requested_hw,
        "threads": MAX_THREADS,
        "hw_fallback": {
            "occurred": False,
            "requested": requested_hw,
            "actual": requested_hw,
            "reason": "",
        },
        "thermal_state": ready["thermal_state"],
    }


def evaluate_workstation_guard_preflight(
    *,
    requested_cores: tuple[int, ...] = (0, 1, 2, 3),
    projected_peak_vram_mib: int = 3800,
    resident_vram_mib: int = 2400,
    free_vram_mib: int = 2048,
    gpu_temp_c: float = 72.0,
    canary_passed: bool = True,
    cuda_no_sysmem_fallback: bool = True,
    op13_healthy: bool = True,
) -> dict[str, Any]:
    """Unified workstation admission gate wiring Wave VSK (#352), CMC (#354), STR (#360), and OVM (#361)."""
    import sys as _sys
    from pathlib import Path as _Path

    _repo_root = str(_Path(__file__).resolve().parents[1])
    if _repo_root not in _sys.path:
        _sys.path.insert(0, _repo_root)
    from core import byte_cap_media_and_clipboard_guard as _vsk
    from core import strata_runtime_canary_and_failover_guard as _str_guard
    from core import vr_cinema_intent_and_gpu_offload_guard as _cmc

    budget = _vsk.validate_shared_workstation_budget(
        requested_cores,
        projected_peak_vram_mib,
    )
    cinema = _cmc.evaluate_workstation_cinema_offload_budget(
        resident_vram_mib=resident_vram_mib,
        gpu_temp_c=gpu_temp_c,
    )
    canary = _str_guard.evaluate_startup_canary(
        canary_passed=canary_passed,
        cuda_no_sysmem_fallback=cuda_no_sysmem_fallback,
        used_vram_mib=projected_peak_vram_mib,
        free_vram_mib=free_vram_mib,
        op13_healthy=op13_healthy,
    )
    return {
        "ok": bool(budget.allowed and cinema["ok"] and canary.status == "HEALTHY"),
        "workstation_budget": {
            "allowed": budget.allowed,
            "reason": budget.reason,
            "bounded_affinity_mask": list(budget.bounded_affinity_mask),
        },
        "cinema_offload": cinema,
        "strata_canary": {
            "status": canary.status,
            "active_endpoint": canary.active_endpoint,
            "approvals_required": canary.approvals_required,
            "reasons": list(canary.reasons),
        },
    }
