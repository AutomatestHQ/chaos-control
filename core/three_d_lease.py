"""Upfront 3D / audio lease admission: SPDX denylist and workstation VRAM envelope."""

from __future__ import annotations

from typing import Any

VRAM_BUDGET_MIB = 4740
CPU_NICE_MIN = 10
MAX_THREADS = 7
THERMAL_PAUSE_C = 90
THERMAL_ABORT_C = 95

DENY_NON_PERMISSIVE_3D_OR_AUDIO = "DENY_NON_PERMISSIVE_3D_OR_AUDIO"
DENY_VRAM_BUDGET_EXCEEDED = "DENY_VRAM_BUDGET_EXCEEDED"

_DENY_MARKERS = (
    "microsoft/trellis",
    "trellis",
    "diffoctreerast",
    "flexicubes",
    "tencentarc/instantmesh",
    "instantmesh",
    "graphdeco-inria/gaussian-splatting",
    "diff-gaussian-rasterization",
    "tencent-hunyuan/hunyuan3d",
    "hunyuan3d",
    "wan-video/wan2.2",
    "wan2.2",
    "fishaudio/fish-speech",
    "fish-speech",
    "s2-pro",
    "facebookresearch/audiocraft",
    "audiocraft",
    "musicgen",
    "lygia",
)

_ALLOW_MARKERS = (
    "nerfstudio-project/gsplat",
    "gsplat",
    "elalish/manifold",
    "manifold",
    "mikedh/trimesh",
    "trimesh",
    "cadquery",
    "vast-ai-research/triposr",
    "triposr",
)

LEASE_TEMPLATES = {
    "triposr_fp16_chunked": {
        "model": "VAST-AI-Research/TripoSR",
        "license": "MIT",
        "precision": "fp16",
        "mc_resolution": 192,
        "chunk_size": 8192,
        "estimated_peak_vram_mib": 4740,
        "cpu_nice": 10,
        "max_threads": 7,
        "llama_coder_restore": True,
    },
    "gsplat_turntable": {
        "model": "nerfstudio-project/gsplat",
        "license": "Apache-2.0",
        "estimated_peak_vram_mib": 4740,
        "cpu_nice": 10,
        "max_threads": 7,
        "llama_coder_restore": True,
    },
}


def _blob(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(_blob(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_blob(v) for v in value)
    return str(value or "").lower()


class ThreeDLeasePreflightValidator:
    """Synchronous pre-lease gate. Never prompts mid-run (MAX_APPROVALS = 1)."""

    def validate(self, request: dict[str, Any] | None) -> dict[str, Any]:
        req = dict(request or {})
        text = _blob(req)
        for marker in _DENY_MARKERS:
            if marker in text:
                return {
                    "ok": False,
                    "error_code": DENY_NON_PERMISSIVE_3D_OR_AUDIO,
                    "marker": marker,
                    "hint": "Use a permissive 3D/audio checkpoint such as gsplat or TripoSR FP16.",
                    "max_approvals": 1,
                }
        peak = req.get("estimated_peak_vram_mib")
        if peak is None:
            peak = req.get("vram_mib")
        capability = str(req.get("capability") or "")
        needs_vram = capability in {"3d_mesh_gen", "3dgs_train", "3dgs_render", "blender_headless", "tts_voice"}
        try:
            if peak is None:
                peak_mib = VRAM_BUDGET_MIB + 1 if needs_vram else 0
            else:
                peak_mib = int(peak)
        except (TypeError, ValueError):
            peak_mib = VRAM_BUDGET_MIB + 1
        nice = req.get("cpu_nice", CPU_NICE_MIN)
        threads = req.get("max_threads", MAX_THREADS)
        temp = req.get("gpu_temp_c")
        try:
            nice_i = int(nice)
            threads_i = int(threads)
        except (TypeError, ValueError):
            nice_i, threads_i = 0, MAX_THREADS + 1
        over_vram = peak_mib > VRAM_BUDGET_MIB
        over_threads = threads_i > MAX_THREADS
        under_nice = nice_i < CPU_NICE_MIN
        hot = False
        if temp is not None:
            try:
                hot = float(temp) >= THERMAL_PAUSE_C
            except (TypeError, ValueError):
                hot = True
        if over_vram or over_threads or under_nice or hot:
            return {
                "ok": False,
                "error_code": DENY_VRAM_BUDGET_EXCEEDED,
                "estimated_peak_vram_mib": peak_mib,
                "hint": "Keep peak VRAM <= 4740 MiB, nice >= 10, threads <= 7, GPU < 90 C.",
                "max_approvals": 1,
            }
        allowed = any(marker in text for marker in _ALLOW_MARKERS) or not any(
            key in req for key in ("capability", "model", "checkpoint", "template")
        )
        if req.get("capability") in {"3d_mesh_gen", "3dgs_train", "3dgs_render", "blender_headless", "tts_voice"}:
            allowed = any(marker in text for marker in _ALLOW_MARKERS)
            if not allowed and not any(marker in text for marker in _DENY_MARKERS):
                return {
                    "ok": False,
                    "error_code": DENY_NON_PERMISSIVE_3D_OR_AUDIO,
                    "hint": "3D/audio capability requires an allowlisted permissive checkpoint.",
                    "max_approvals": 1,
                }
        return {
            "ok": True,
            "max_approvals": 1,
            "estimated_peak_vram_mib": peak_mib,
            "llama_coder_restore": True,
        }

    def template(self, name: str) -> dict[str, Any]:
        spec = LEASE_TEMPLATES.get(name)
        if spec is None:
            return {"ok": False, "error_code": DENY_NON_PERMISSIVE_3D_OR_AUDIO}
        checked = self.validate(spec)
        out = dict(spec)
        out.update(checked)
        return out
