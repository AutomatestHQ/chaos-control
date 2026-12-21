"""Authenticated local GPU worker gate. Tests never load models or wake CUDA."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

VRAM_BUDGET_MIB = 4740
THERMAL_PAUSE_C = 90
THERMAL_ABORT_C = 95
APPROVED_MODELS = {
    "SteelmanLabs/Dexter-1-0.8B": {"vram_mib": 3082, "license": "Apache-2.0"},
    "Qwen/Qwen3-VL-2B-Instruct": {"vram_mib": 2560, "license": "Apache-2.0"},
    # #153 CTC forced alignment (gpusched_ctc_runner): fp16 30 s windows, <= 2048 MiB peak.
    "jonatasgrosman/wav2vec2-large-xlsr-53-arabic": {"vram_mib": 2048, "license": "Apache-2.0"},
    "facebook/wav2vec2-large-xlsr-53": {"vram_mib": 2048, "license": "Apache-2.0"},
}
REJECTED_LICENSES = frozenset({"OmAI-1.0", "qwen-research", "lfm1.0", "AGPL-3.0"})

# #153: non-commercial checkpoints (default ctc-forced-aligner MMS) are never admitted.
REJECTED_LICENSES = REJECTED_LICENSES | frozenset({"CC-BY-NC-4.0"})


def _import_gpu_readiness():
    try:
        from gpu_readiness import gpu_readiness as fn  # type: ignore
        return fn
    except ImportError:
        import importlib.util

        path = Path(__file__).resolve().parent / "gpu_readiness.py"
        spec = importlib.util.spec_from_file_location("gpu_readiness", path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.gpu_readiness


def assert_ipc_secure(path: str | Path, *, kind: str = "unix") -> None:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(path)
    mode = os.stat(target).st_mode
    if kind == "unix":
        if stat.S_IMODE(mode) & 0o077:
            raise PermissionError("GPU worker Unix socket must be 0700")
    elif stat.S_IMODE(mode) & 0o077:
        raise PermissionError("GPU worker loopback IPC must be 0600")


def reject_browser_origin(headers: dict[str, str] | None) -> None:
    if not headers:
        return
    origin = ""
    for key, val in headers.items():
        if str(key).lower() == "origin" and str(val).strip():
            origin = str(val).strip()
            break
    if origin:
        raise PermissionError("browser Origin headers rejected to prevent WebSocket CSRF")


def evaluate_worker_request(
    *,
    model_id: str,
    license_id: str,
    trust_remote_code: bool = False,
    headers: dict[str, str] | None = None,
    telemetry: dict[str, Any] | None = None,
    ipc_path: str | Path | None = None,
) -> dict[str, Any]:
    reject_browser_origin(headers)
    if ipc_path is not None:
        assert_ipc_secure(ipc_path)
    if trust_remote_code:
        return {"ok": False, "error_code": "TRUST_REMOTE_CODE_FORBIDDEN"}
    if license_id in REJECTED_LICENSES:
        return {"ok": False, "error_code": "SPDX_BLOCKED", "license": license_id}
    approved = APPROVED_MODELS.get(model_id)
    if approved is None:
        return {"ok": False, "error_code": "MODEL_NOT_ALLOWLISTED"}
    if license_id != approved["license"]:
        return {"ok": False, "error_code": "SPDX_BLOCKED", "license": license_id}
    ready_fn = _import_gpu_readiness()
    ready = ready_fn(telemetry=telemetry)
    if ready["thermal_state"] == "ABORT_THERMAL":
        return {"ok": False, "error_code": "ABORT_THERMAL", "readiness": ready}
    if ready["thermal_state"] == "PAUSE_THERMAL":
        return {"ok": False, "error_code": "PAUSE_THERMAL", "readiness": ready}
    peak = int((telemetry or {}).get("vram_used_mib") or 0) + int(approved["vram_mib"])
    if peak > VRAM_BUDGET_MIB or int(ready["vram_used_mib"]) > VRAM_BUDGET_MIB:
        return {"ok": False, "error_code": "VRAM_BUDGET_EXCEEDED", "peak_vram_mib": peak}
    return {
        "ok": True,
        "model_id": model_id,
        "dispatch": False,
        "gpu_compute_woken": False,
        "reason": "gate_only_until_explicit_owner_dispatch",
        "readiness": ready,
    }
