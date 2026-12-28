"""Bounded-memory macro-chunked CTC forced-alignment runner for workstation gpusched (#153, OTC-CTL-E1).

Long course voice-overs are split at silence boundaries into macro-chunks of at most 300 s.
Each macro-chunk is processed as 30 s float16 emission windows with 2 s of context on each side,
the alignment for that chunk is finished, and the CUDA cache is freed before the next chunk, so
no 60-minute float32 log-prob matrix ever exists in RAM or VRAM.

Model and alignment backends are injected; tests and the planner never import torch or wake the
GPU. Commercial-safe Apache-2.0 wav2vec2 checkpoints only: the default ctc-forced-aligner MMS
checkpoint (CC-BY-NC-4.0, inherited from facebook/mms-300m) is firewalled.
"""

from __future__ import annotations

import importlib.util
import math
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

VRAM_BUDGET_MIB = 4740
PEAK_VRAM_TARGET_MIB = 2048
MAX_MACRO_CHUNK_S = 300.0
WINDOW_S = 30.0
CONTEXT_S = 2.0
MAX_CPU_THREADS = 7
NICE_LEVEL = 10
THERMAL_PAUSE_C = 90.0
THERMAL_ABORT_C = 95.0
SAMPLE_RATE = 16000
EMISSION_FRAMES_PER_S = 50  # wav2vec2 20 ms stride

APPROVED_CTC_MODELS = {
    "jonatasgrosman/wav2vec2-large-xlsr-53-arabic": {"license": "Apache-2.0", "params_m": 315, "vocab": 51},
    "facebook/wav2vec2-large-xlsr-53": {"license": "Apache-2.0", "params_m": 315, "vocab": 32},
}
FIREWALLED_CTC_MODELS = {
    "MahmoudAshraf/mms-300m-1130-forced-aligner": "CC-BY-NC-4.0",
    "facebook/mms-300m": "CC-BY-NC-4.0",
}
REQUIRED_WHEELS = ("torch", "torchaudio", "ctc_forced_aligner")

CTC_MODEL_FIREWALLED = "CTC_MODEL_FIREWALLED"
CTC_MODEL_NOT_ALLOWLISTED = "CTC_MODEL_NOT_ALLOWLISTED"
CTC_PREFLIGHT_FAILED = "CTC_PREFLIGHT_FAILED"
CTC_VRAM_BUDGET_EXCEEDED = "CTC_VRAM_BUDGET_EXCEEDED"
PAUSE_THERMAL = "PAUSE_THERMAL"
ABORT_THERMAL = "ABORT_THERMAL"

_SILENCE_START_RE = re.compile(r"silence_start:\s*(-?\d+(?:\.\d+)?)")
_SILENCE_END_RE = re.compile(r"silence_end:\s*(-?\d+(?:\.\d+)?)")


class CtcRunnerError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class MacroChunk:
    index: int
    start_s: float
    end_s: float
    silence_anchored: bool

    @property
    def duration_s(self) -> float:
        return self.end_s - self.start_s


@dataclass(frozen=True)
class EmissionWindow:
    chunk_index: int
    core_start_s: float
    core_end_s: float
    read_start_s: float
    read_end_s: float


@dataclass
class RunReport:
    chunks: int = 0
    windows: int = 0
    peak_vram_mib: int = 0
    max_resident_emission_frames: int = 0
    cache_frees: int = 0
    words: list[dict[str, Any]] = field(default_factory=list)


def check_model(model_id: str) -> dict[str, Any]:
    if model_id in FIREWALLED_CTC_MODELS:
        raise CtcRunnerError(CTC_MODEL_FIREWALLED, f"{model_id} is {FIREWALLED_CTC_MODELS[model_id]}")
    meta = APPROVED_CTC_MODELS.get(model_id)
    if meta is None:
        raise CtcRunnerError(CTC_MODEL_NOT_ALLOWLISTED, model_id)
    return dict(meta)


def preflight(
    *,
    which: Callable[[str], str | None] = shutil.which,
    find_spec: Callable[[str], Any] = importlib.util.find_spec,
) -> dict[str, Any]:
    """ffmpeg on PATH and prebuilt wheels importable; never compiles anything at runtime (#240)."""
    missing: list[str] = []
    if not which("ffmpeg"):
        missing.append("ffmpeg")
    for name in REQUIRED_WHEELS:
        try:
            if find_spec(name) is None:
                missing.append(name)
        except (ImportError, ValueError):
            missing.append(name)
    return {"ok": not missing, "missing": missing, "runtime_compile": False}


def parse_silencedetect(stderr_text: str) -> list[tuple[float, float]]:
    """Parse ffmpeg ``silencedetect`` stderr into ``(start, end)`` silence intervals."""
    out: list[tuple[float, float]] = []
    pending: float | None = None
    for line in str(stderr_text or "").splitlines():
        m = _SILENCE_START_RE.search(line)
        if m:
            pending = max(0.0, float(m.group(1)))
            continue
        m = _SILENCE_END_RE.search(line)
        if m and pending is not None:
            end = float(m.group(1))
            if end > pending:
                out.append((pending, end))
            pending = None
    return out


def silencedetect_argv(audio: str | Path, *, noise_db: int = -35, min_silence_s: float = 0.35) -> list[str]:
    return ["ffmpeg", "-hide_banner", "-nostats", "-i", str(audio), "-af",
            f"silencedetect=noise={int(noise_db)}dB:d={float(min_silence_s)}", "-f", "null", "-"]


def plan_macro_chunks(
    duration_s: float,
    silences: Iterable[tuple[float, float]],
    *,
    max_chunk_s: float = MAX_MACRO_CHUNK_S,
) -> list[MacroChunk]:
    """Cut at the latest silence midpoint inside each <= ``max_chunk_s`` span (hard cut if none)."""
    if not math.isfinite(duration_s) or duration_s <= 0:
        return []
    if max_chunk_s <= 0 or max_chunk_s > MAX_MACRO_CHUNK_S:
        raise ValueError("max_chunk_s must be in (0, 300]")
    mids = sorted({round((a + b) / 2.0, 3) for a, b in silences if 0.0 < (a + b) / 2.0 < duration_s})
    chunks: list[MacroChunk] = []
    start = 0.0
    i = 0
    while duration_s - start > max_chunk_s:
        limit = start + max_chunk_s
        best: float | None = None
        while i < len(mids) and mids[i] <= limit:
            if mids[i] > start + 1.0:
                best = mids[i]
            i += 1
        cut = best if best is not None else limit
        chunks.append(MacroChunk(len(chunks), start, cut, best is not None))
        start = cut
    chunks.append(MacroChunk(len(chunks), start, float(duration_s), True))
    return chunks


def plan_emission_windows(
    chunk: MacroChunk, *, window_s: float = WINDOW_S, context_s: float = CONTEXT_S
) -> list[EmissionWindow]:
    out: list[EmissionWindow] = []
    t = chunk.start_s
    while t < chunk.end_s - 1e-9:
        core_end = min(chunk.end_s, t + window_s)
        out.append(EmissionWindow(chunk.index, t, core_end,
                                  max(chunk.start_s, t - context_s), min(chunk.end_s, core_end + context_s)))
        t = core_end
    return out


def estimate_peak_vram_mib(model_id: str, *, window_s: float = WINDOW_S, context_s: float = CONTEXT_S) -> int:
    """fp16 weights + fp16 activations for one (window + 2*context) span + allocator slack."""
    meta = check_model(model_id)
    weights = meta["params_m"] * 2  # MiB, fp16
    span_s = window_s + 2 * context_s
    frames = int(math.ceil(span_s * EMISSION_FRAMES_PER_S))
    # 24 transformer layers x 1024 hidden x fp16, plus conv feature extractor on raw samples.
    activations = (frames * 1024 * 2 * 24 * 4 + int(span_s * SAMPLE_RATE) * 512 * 2) // (1024 * 1024)
    return int(weights + activations + 256)


def worker_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base or {})
    for key in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "TORCH_NUM_THREADS"):
        env[key] = str(MAX_CPU_THREADS)
    env["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"
    return env


def worker_argv(cmd: Sequence[str]) -> list[str]:
    return ["nice", "-n", str(NICE_LEVEL), *[str(c) for c in cmd]]


def _thermal_gate(telemetry: dict[str, Any] | None) -> None:
    if not telemetry:
        return
    temp = telemetry.get("gpu_temp_c")
    if temp is None:
        return
    if float(temp) >= THERMAL_ABORT_C:
        raise CtcRunnerError(ABORT_THERMAL, f"{temp}C")
    if float(temp) >= THERMAL_PAUSE_C:
        raise CtcRunnerError(PAUSE_THERMAL, f"{temp}C")


class CtcAlignmentRunner:
    """Drive emission + alignment chunk by chunk with VRAM telemetry and cache release."""

    def __init__(
        self,
        model_id: str,
        *,
        emit: Callable[[EmissionWindow], Sequence[Any]],
        align: Callable[[MacroChunk, list[Any]], list[dict[str, Any]]],
        free_cache: Callable[[], None] = lambda: None,
        telemetry: Callable[[], dict[str, Any] | None] = lambda: None,
    ) -> None:
        check_model(model_id)
        if estimate_peak_vram_mib(model_id) > PEAK_VRAM_TARGET_MIB:
            raise CtcRunnerError(CTC_VRAM_BUDGET_EXCEEDED, "planned window exceeds 2048 MiB target")
        self.model_id = model_id
        self._emit = emit
        self._align = align
        self._free_cache = free_cache
        self._telemetry = telemetry

    def _sample(self, report: RunReport) -> None:
        snap = self._telemetry()
        _thermal_gate(snap)
        if snap and snap.get("vram_used_mib") is not None:
            used = int(snap["vram_used_mib"])
            report.peak_vram_mib = max(report.peak_vram_mib, used)
            if used > VRAM_BUDGET_MIB:
                raise CtcRunnerError(CTC_VRAM_BUDGET_EXCEEDED, f"{used} MiB > {VRAM_BUDGET_MIB} MiB")

    def run(self, duration_s: float, silences: Iterable[tuple[float, float]]) -> RunReport:
        report = RunReport()
        for chunk in plan_macro_chunks(duration_s, silences):
            report.chunks += 1
            emissions: list[Any] = []
            resident = 0
            for win in plan_emission_windows(chunk):
                self._sample(report)
                frames = self._emit(win)
                core = int(round((win.core_end_s - win.core_start_s) * EMISSION_FRAMES_PER_S))
                emissions.append(frames)
                resident += core
                report.windows += 1
            report.max_resident_emission_frames = max(report.max_resident_emission_frames, resident)
            words = self._align(chunk, emissions)
            for w in words:
                item = dict(w)
                item["start_s"] = float(item.get("start_s", 0.0))
                item["end_s"] = float(item.get("end_s", item["start_s"]))
                report.words.append(item)
            del emissions
            self._free_cache()
            report.cache_frees += 1
            self._sample(report)
        return report


def gpu_worker_request(model_id: str, *, telemetry: dict[str, Any] | None = None) -> dict[str, Any]:
    """Route admission through the shared local GPU worker gate (VRAM, thermals, licence)."""
    meta = check_model(model_id)
    try:
        from local_gpu_workers import evaluate_worker_request
    except ImportError:  # pragma: no cover - desktop-agent not on sys.path
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from local_gpu_workers import evaluate_worker_request
    return evaluate_worker_request(model_id=model_id, license_id=meta["license"], telemetry=telemetry)
