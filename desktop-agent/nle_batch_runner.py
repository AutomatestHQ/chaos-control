"""Root-confined headless NLE/ffmpeg batch runner with VRAM/thermal gates."""

from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path
from typing import Any

from core.safe_fs import read_regular_file

ALLOWED_BINARIES = frozenset({"filmcraft-cli", "melt", "ffmpeg"})
VRAM_BUDGET_MIB = 4740
THERMAL_PAUSE_C = 90
THERMAL_ABORT_C = 95


class NleConfinementError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def confine_path(path: str | Path, workspace_root: str | Path) -> Path:
    root = Path(workspace_root).resolve()
    raw = Path(path)
    if raw.is_symlink():
        raise NleConfinementError("NLE_SYMLINK_FORBIDDEN", f"symlink rejected: {path}")
    resolved = raw.expanduser().resolve()
    if resolved != root and root not in resolved.parents:
        raise NleConfinementError("NLE_PATH_ESCAPE", f"path escapes workspace: {path}")
    if resolved.exists() and resolved.is_file():
        raw_bytes = read_regular_file(resolved, limit=max(1, resolved.stat().st_size))
        if raw_bytes is None:
            raise NleConfinementError("NLE_PATH_UNREADABLE", f"unreadable path: {path}")
    return resolved


def nle_env() -> dict[str, str]:
    env = dict(os.environ)
    env["MALLOC_ARENA_MAX"] = "2"
    env["RAYON_NUM_THREADS"] = "7"
    return env


def evaluate_thermal_vram(telemetry: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(telemetry, dict) or "gpu_temp_c" not in telemetry or "vram_used_mib" not in telemetry:
        return {"ok": False, "action": "ABORT", "error_code": "NLE_TELEMETRY_UNKNOWN", "signal": "SIGKILL"}
    try:
        temp = float(telemetry["gpu_temp_c"])
        vram = int(telemetry["vram_used_mib"])
    except (TypeError, ValueError):
        return {"ok": False, "action": "ABORT", "error_code": "NLE_TELEMETRY_UNKNOWN", "signal": "SIGKILL"}
    if temp >= THERMAL_ABORT_C or vram > VRAM_BUDGET_MIB:
        return {"ok": False, "action": "ABORT", "signal": "SIGKILL"}
    if temp >= THERMAL_PAUSE_C:
        return {"ok": False, "action": "PAUSE", "signal": "SIGSTOP"}
    return {"ok": True, "action": "RUN"}


def build_nle_argv(binary: str, args: list[str]) -> list[str]:
    name = Path(binary).name
    if name not in ALLOWED_BINARIES:
        raise NleConfinementError("NLE_BINARY_FORBIDDEN", f"binary not allowlisted: {binary}")
    argv = ["nice", "-n", "10", name, *args]
    if name == "ffmpeg" and "-threads" not in args:
        argv.extend(["-threads", "7"])
    return argv


def run_nle_batch(
    *,
    binary: str,
    args: list[str],
    workspace_root: str | Path,
    input_path: str | Path,
    output_path: str | Path,
    telemetry: dict[str, Any] | None = None,
    execute: bool = False,
) -> dict[str, Any]:
    confine_path(input_path, workspace_root)
    confine_path(output_path, workspace_root)
    gate = evaluate_thermal_vram(telemetry)
    argv = build_nle_argv(binary, args)
    if not gate["ok"]:
        return {"ok": False, "gate": gate, "argv": argv, "spawned": False}
    if not execute:
        return {
            "ok": True,
            "spawned": False,
            "argv": argv,
            "env": {"MALLOC_ARENA_MAX": "2", "RAYON_NUM_THREADS": "7"},
            "gpu_compute_woken": False,
        }
    proc = subprocess.Popen(
        argv,
        cwd=str(Path(workspace_root).resolve()),
        env=nle_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    return {"ok": True, "spawned": True, "pid": proc.pid, "pgid": os.getpgid(proc.pid)}


def cancel_process_group(pid: int) -> dict[str, Any]:
    pgid = os.getpgid(pid)
    os.killpg(pgid, signal.SIGTERM)
    return {"ok": True, "children_reaped": True, "pgid": pgid}
