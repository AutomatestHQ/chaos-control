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
