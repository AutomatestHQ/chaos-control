#!/usr/bin/env python3
"""#153 bounded-memory macro-chunked CTC runner (OTC-CTL-E1). Never imports torch or wakes CUDA."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import gpusched_ctc_runner as ctc  # noqa: E402

MODEL = "jonatasgrosman/wav2vec2-large-xlsr-53-arabic"
SILENCEDETECT = """
[silencedetect @ 0x1] silence_start: 118.2
[silencedetect @ 0x1] silence_end: 119.0 | silence_duration: 0.8
[silencedetect @ 0x1] silence_start: 290.5
[silencedetect @ 0x1] silence_end: 291.5 | silence_duration: 1.0
[silencedetect @ 0x1] silence_start: 580.0
[silencedetect @ 0x1] silence_end: 581.0 | silence_duration: 1.0
"""


class GpuschedCtcRunnerTests(unittest.TestCase):
    def test_parse_and_silence_anchored_macro_chunks(self) -> None:
        silences = ctc.parse_silencedetect(SILENCEDETECT)
        self.assertEqual(silences, [(118.2, 119.0), (290.5, 291.5), (580.0, 581.0)])
        chunks = ctc.plan_macro_chunks(3600.0, silences)
        self.assertTrue(all(c.duration_s <= ctc.MAX_MACRO_CHUNK_S + 1e-9 for c in chunks))
        self.assertAlmostEqual(chunks[0].end_s, 291.0)
        self.assertTrue(chunks[0].silence_anchored)
        self.assertAlmostEqual(chunks[1].end_s, 580.5)
        self.assertAlmostEqual(chunks[-1].end_s, 3600.0)
        for a, b in zip(chunks, chunks[1:]):
            self.assertEqual(a.end_s, b.start_s)
        self.assertFalse(chunks[2].silence_anchored)  # no silence later: hard cut at 300 s

    def test_emission_windows_have_context_and_cover_chunk(self) -> None:
        chunk = ctc.MacroChunk(0, 0.0, 95.0, True)
        wins = ctc.plan_emission_windows(chunk)
        self.assertEqual([round(w.core_end_s - w.core_start_s, 3) for w in wins], [30.0, 30.0, 30.0, 5.0])
        self.assertEqual(wins[0].read_start_s, 0.0)
        self.assertEqual(wins[1].read_start_s, 28.0)
        self.assertEqual(wins[1].read_end_s, 62.0)
        self.assertEqual(wins[-1].read_end_s, 95.0)

    def test_peak_vram_estimate_under_targets(self) -> None:
        for model in ctc.APPROVED_CTC_MODELS:
            peak = ctc.estimate_peak_vram_mib(model)
            self.assertLessEqual(peak, ctc.PEAK_VRAM_TARGET_MIB)
            self.assertLessEqual(ctc.PEAK_VRAM_TARGET_MIB, ctc.VRAM_BUDGET_MIB)

    def test_licence_firewall(self) -> None:
        for model in ctc.FIREWALLED_CTC_MODELS:
            with self.assertRaises(ctc.CtcRunnerError) as cm:
                ctc.check_model(model)
            self.assertEqual(cm.exception.code, ctc.CTC_MODEL_FIREWALLED)
        with self.assertRaises(ctc.CtcRunnerError):
            ctc.check_model("random/model")

    def test_preflight_no_runtime_compile(self) -> None:
        ok = ctc.preflight(which=lambda n: "/usr/bin/" + n, find_spec=lambda n: object())
        self.assertEqual(ok, {"ok": True, "missing": [], "runtime_compile": False})
        bad = ctc.preflight(which=lambda n: None, find_spec=lambda n: None)
        self.assertFalse(bad["ok"])
        self.assertIn("ffmpeg", bad["missing"])
        self.assertIn("ctc_forced_aligner", bad["missing"])

    def test_runner_frees_cache_per_chunk_and_bounds_resident_frames(self) -> None:
        freed: list[int] = []
        vram = iter([900, 1500, 1700, 1650] * 400)

        def emit(win: ctc.EmissionWindow) -> list[int]:
            return [0] * int((win.read_end_s - win.read_start_s) * ctc.EMISSION_FRAMES_PER_S)

        def align(chunk: ctc.MacroChunk, emissions: list) -> list[dict]:
            return [{"word": f"w{chunk.index}", "start_s": chunk.start_s, "end_s": chunk.end_s}]

        runner = ctc.CtcAlignmentRunner(
            MODEL, emit=emit, align=align, free_cache=lambda: freed.append(1),
            telemetry=lambda: {"vram_used_mib": next(vram), "gpu_temp_c": 70},
        )
        report = runner.run(3600.0, ctc.parse_silencedetect(SILENCEDETECT))
        self.assertEqual(report.cache_frees, report.chunks)
        self.assertEqual(len(freed), report.chunks)
        self.assertEqual(len(report.words), report.chunks)
        self.assertLessEqual(report.max_resident_emission_frames, int(ctc.MAX_MACRO_CHUNK_S * ctc.EMISSION_FRAMES_PER_S))
        self.assertLessEqual(report.peak_vram_mib, 2048)

    def test_thermal_pause_and_abort(self) -> None:
        for temp, code in ((91, ctc.PAUSE_THERMAL), (96, ctc.ABORT_THERMAL)):
            runner = ctc.CtcAlignmentRunner(MODEL, emit=lambda w: [], align=lambda c, e: [],
                                            telemetry=lambda t=temp: {"vram_used_mib": 100, "gpu_temp_c": t})
            with self.assertRaises(ctc.CtcRunnerError) as cm:
                runner.run(60.0, [])
            self.assertEqual(cm.exception.code, code)

    def test_vram_overrun_aborts(self) -> None:
        over = ctc.VRAM_BUDGET_MIB + 1
        runner = ctc.CtcAlignmentRunner(MODEL, emit=lambda w: [], align=lambda c, e: [],
                                        telemetry=lambda: {"vram_used_mib": over})
        with self.assertRaises(ctc.CtcRunnerError) as cm:
            runner.run(60.0, [])
        self.assertEqual(cm.exception.code, ctc.CTC_VRAM_BUDGET_EXCEEDED)

    def test_worker_env_threads_and_nice(self) -> None:
        env = ctc.worker_env({})
        self.assertEqual(env["OMP_NUM_THREADS"], "7")
        self.assertEqual(ctc.worker_argv(["python3", "x.py"])[:3], ["nice", "-n", "10"])

    def test_admission_goes_through_local_gpu_gate(self) -> None:
        res = ctc.gpu_worker_request(MODEL, telemetry={"vram_used_mib": 500, "gpu_temp_c": 60})
        self.assertTrue(res["ok"], res)
        self.assertFalse(res["gpu_compute_woken"])
        busy = ctc.gpu_worker_request(MODEL, telemetry={"vram_used_mib": 3000, "gpu_temp_c": 60})
        self.assertFalse(busy["ok"])
        self.assertEqual(busy["error_code"], "VRAM_BUDGET_EXCEEDED")


if __name__ == "__main__":
    unittest.main()
