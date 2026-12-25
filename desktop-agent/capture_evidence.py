"""Zero-shell sandboxed capture evidence contact-sheet (`desktop.capture_look`) & trimmer (`desktop.capture_trim`).

Clean-room implementation enforcing:
  - `shell=False` everywhere, `-protocol_whitelist file` on every `ffmpeg`/`ffprobe` invocation.
  - Zero caller-supplied raw `-vf` / `filter_complex` / arbitrary CLI flags (CVE-2026-10688 firewall).
  - Strict `core/safe_fs.py` `assert_safe_distinct_media_io` (refuses symlink/hardlink `output_is_input`,
    URLs, playlists, FIFOs, and paths outside `allowed_roots`).
  - Kernel confinement via `KernelSandboxRunner` (`bwrap --unshare-net` + seccomp-bpf + `prlimit`),
    with zero unsandboxed fallback.
  - Workstation envelope: `MALLOC_ARENA_MAX=2`, `RAYON_NUM_THREADS=7`, `nice -n 10`, outer watchdog
    ceiling `min(300, 4 * step_timeout + 15)` seconds with process-group kill & partial-file cleanup
    returning `exit_code=124` and `error.kind="timeout"`.
  - `{size}:{mtime_ns}` `output_identity` + `sha256_head_tail` receipt binding.
"""

from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DESKTOP_DIR = Path(__file__).resolve().parent
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

from core.receipt_journal import compute_output_identity, compute_sha256_head_tail
from core.safe_fs import (
    MediaIoGuardError,
    assert_safe_distinct_media_io,
    atomic_write_regular_file,
    read_regular_file,
)
from gpu_readiness import MAX_THREADS, probe_ffmpeg_hw_encoders, select_ffmpeg_encoder
from kernel_sandbox_runner import KernelSandboxRunner

ALLOWED_TILES: dict[str, tuple[int, int]] = {
    "3x2": (3, 2),
    "4x3": (4, 3),
}
MAX_LOOK_WIDTH = 1280
MIN_LOOK_WIDTH = 160
MAX_LOOK_PNG_BYTES = 16 * 1024 * 1024
MAX_OUTER_WATCHDOG_S = 300.0
HDR_TRANSFERS: frozenset[str] = frozenset({"smpte2084", "arib-std-b67"})
FORBIDDEN_FILTER_KEYS: frozenset[str] = frozenset(
    {"vf", "-vf", "filter_complex", "-filter_complex", "af", "-af", "ffmpeg_args", "raw_args", "extra_args"}
)


class CaptureEvidenceError(ValueError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def reject_raw_filter_args(params: dict[str, Any]) -> None:
    """Block caller-supplied raw FFmpeg filter graphs or arbitrary CLI flags."""
    for key in params:
        norm = str(key).strip().lower()
        if norm in FORBIDDEN_FILTER_KEYS:
            raise CaptureEvidenceError("RAW_FILTER_FORBIDDEN", f"Caller-supplied raw FFmpeg argument forbidden: {key!r}")


def compute_watchdog_timeout_s(step_timeout_s: float) -> float:
    if isinstance(step_timeout_s, bool) or not isinstance(step_timeout_s, (int, float)):
        raise CaptureEvidenceError("INVALID_TIMEOUT", "step_timeout_s must be a positive number")
    val = float(step_timeout_s)
    if not math.isfinite(val) or val <= 0.0:
        raise CaptureEvidenceError("INVALID_TIMEOUT", "step_timeout_s must be finite and > 0")
    return min(MAX_OUTER_WATCHDOG_S, 4.0 * val + 15.0)


def _worker_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base_env if base_env is not None else os.environ)
    env["MALLOC_ARENA_MAX"] = "2"
    env["RAYON_NUM_THREADS"] = str(MAX_THREADS)
    return env


def _with_nice_prefix(cmd: list[str]) -> list[str]:
    if os.name == "posix":
        nice_bin = shutil.which("nice")
        if nice_bin:
            return [nice_bin, "-n", "10", *cmd]
    return list(cmd)


def _kill_process_tree(proc: Any) -> None:
    pid = getattr(proc, "pid", None)
    if os.name == "posix" and isinstance(pid, int) and pid > 0:
        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def _run_confined_command(
    cmd: list[str],
    *,
    allowed_roots: Sequence[str | Path],
    timeout_s: float,
    partial_cleanup_paths: Sequence[Path] = (),
    sandbox_runner: KernelSandboxRunner | None = None,
    exec_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run `cmd` strictly inside `KernelSandboxRunner` with process-group watchdog and partial cleanup."""
    env = _worker_env()
    wrapped = _with_nice_prefix(cmd)
    if exec_fn is not None:
        try:
            res = exec_fn(wrapped, timeout_s=timeout_s, env=env, allowed_roots=tuple(allowed_roots))
        except subprocess.TimeoutExpired:
            _unlink_paths(partial_cleanup_paths)
            return {
                "ok": False,
                "status": "failed",
                "error": {"kind": "timeout", "exit_code": 124, "message": f"Command timed out after {timeout_s:.1f}s"},
            }
        if isinstance(res, dict):
            if res.get("timed_out") or (isinstance(res.get("error"), dict) and res["error"].get("kind") == "timeout"):
                _unlink_paths(partial_cleanup_paths)
                return {
                    "ok": False,
                    "status": "failed",
                    "error": {"kind": "timeout", "exit_code": 124, "message": f"Command timed out after {timeout_s:.1f}s"},
                }
            return res
        rc = int(getattr(res, "returncode", 1))
        out = str(getattr(res, "stdout", "") or "")
        err = str(getattr(res, "stderr", "") or "")
        if rc != 0:
            _unlink_paths(partial_cleanup_paths)
        return {"ok": rc == 0, "returncode": rc, "stdout": out, "stderr": err}

    runner = sandbox_runner or KernelSandboxRunner(list(allowed_roots), network=False)
    proc = runner.spawn(
        wrapped,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=(os.name == "posix"),
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=2.0)
        except Exception:
            pass
        _unlink_paths(partial_cleanup_paths)
        return {
            "ok": False,
            "status": "failed",
            "error": {"kind": "timeout", "exit_code": 124, "message": f"Command timed out after {timeout_s:.1f}s"},
        }
    rc = int(proc.returncode or 0)
    if rc != 0:
        _unlink_paths(partial_cleanup_paths)
    return {"ok": rc == 0, "returncode": rc, "stdout": str(stdout or ""), "stderr": str(stderr or "")}


def _unlink_paths(paths: Sequence[Path]) -> None:
    for p in paths:
        try:
            if p.exists() or p.is_symlink():
                p.unlink()
        except OSError:
            pass


def probe_media_clip(
    input_path: str | Path,
    *,
    allowed_roots: Sequence[str | Path],
    ffprobe_bin: str | None = None,
    timeout_s: float = 10.0,
    sandbox_runner: KernelSandboxRunner | None = None,
    exec_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run sandboxed zero-shell `ffprobe` (`-protocol_whitelist file`) on a validated regular clip."""
    binary = ffprobe_bin or shutil.which("ffprobe") or "ffprobe"
    cmd = [
        binary,
        "-v", "error",
        "-protocol_whitelist", "file",
        "-show_entries", "format=duration:stream=codec_type,width,height,color_transfer,pix_fmt",
        "-of", "json",
        str(input_path),
    ]
    res = _run_confined_command(
        cmd,
        allowed_roots=allowed_roots,
        timeout_s=min(30.0, max(1.0, float(timeout_s))),
        sandbox_runner=sandbox_runner,
        exec_fn=exec_fn,
    )
    if not res.get("ok"):
        return res
    try:
        parsed = json.loads(str(res.get("stdout") or "{}"))
    except json.JSONDecodeError as exc:
        return {"ok": False, "status": "failed", "error": {"kind": "probe_invalid", "message": str(exc)}}
    duration_s = 0.0
    fmt = parsed.get("format") if isinstance(parsed.get("format"), dict) else {}
    try:
        duration_s = max(0.0, float(fmt.get("duration") or 0.0))
    except (TypeError, ValueError):
        duration_s = 0.0
    video_stream: dict[str, Any] = {}
    for st in parsed.get("streams") or []:
        if isinstance(st, dict) and st.get("codec_type") == "video":
            video_stream = st
            break
    color_transfer = str(video_stream.get("color_transfer") or "").strip().lower()
    pix_fmt = str(video_stream.get("pix_fmt") or "").strip().lower()
    is_hdr = color_transfer in HDR_TRANSFERS
    return {
        "ok": True,
        "duration_s": duration_s,
        "width": int(video_stream.get("width") or 0),
        "height": int(video_stream.get("height") or 0),
        "color_transfer": color_transfer,
        "pix_fmt": pix_fmt,
        "is_hdr": is_hdr,
    }


def _build_look_filter_graph(
    *,
    cols: int,
    rows: int,
    tile_width: int,
    duration_s: float,
    is_hdr: bool,
    enable_timecode: bool,
) -> str:
    frame_count = cols * rows
    fps = max(0.05, frame_count / max(duration_s, 0.5))
    parts: list[str] = [f"fps={fps:.4f}", f"scale={tile_width}:-2:flags=bicubic"]
    if is_hdr:
        parts.extend(["zscale=t=linear:npl=100", "format=gbrpf32le", "tonemap=tonemap=hable:desat=0", "zscale=t=bt709:m=bt709:r=tv", "format=yuv420p"])
    if enable_timecode:
        parts.append("drawtext=text='%{pts\\:hms}':x=8:y=8:fontsize=14:fontcolor=white:box=1:boxcolor=black@0.6")
    parts.append(f"tile={cols}x{rows}")
    return ",".join(parts)


def capture_look(
    input_path: str | Path,
    *,
    allowed_roots: Sequence[str | Path],
    cache_root: str | Path | None = None,
    tiles: str = "3x2",
    width: int = MAX_LOOK_WIDTH,
    no_timecode: bool = False,
    step_timeout_s: float = 15.0,
    ffmpeg_bin: str | None = None,
    ffprobe_bin: str | None = None,
    encoder_probe: dict[str, Any] | None = None,
    sandbox_runner: KernelSandboxRunner | None = None,
    exec_fn: Callable[..., Any] | None = None,
    extra_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Phase-0 READ_ONLY contact-sheet generator writing solely to `.chaos-control/cache/look/<sha>.png`."""
    if extra_params:
        reject_raw_filter_args(extra_params)
    if tiles not in ALLOWED_TILES:
        raise CaptureEvidenceError("INVALID_TILES", f"tiles must be one of {sorted(ALLOWED_TILES)}, got {tiles!r}")
    if isinstance(width, bool) or not isinstance(width, int) or not (MIN_LOOK_WIDTH <= width <= MAX_LOOK_WIDTH):
        raise CaptureEvidenceError("INVALID_WIDTH", f"width must be in [{MIN_LOOK_WIDTH}, {MAX_LOOK_WIDTH}]")

    cols, rows = ALLOWED_TILES[tiles]
    watchdog_s = compute_watchdog_timeout_s(step_timeout_s)

    base_cache = Path(cache_root) if cache_root is not None else (Path.home() / ".chaos-control" / "cache" / "look")
    base_cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    effective_roots = [*list(allowed_roots), base_cache]

    # Validate input before reading head/tail fingerprint
    tmp_probe_dst = base_cache / f".probe-{secrets.token_hex(8)}.png"
    io_check = assert_safe_distinct_media_io([input_path], tmp_probe_dst, allowed_roots=effective_roots, overwrite=True)
    real_input = Path(io_check["inputs"][0])
    inp_fp = compute_sha256_head_tail(real_input)

    final_dst = base_cache / f"{inp_fp}.png"
    tmp_render_dst = base_cache / f".tmp-look-{secrets.token_hex(8)}.png"
    assert_safe_distinct_media_io([real_input], final_dst, allowed_roots=effective_roots, overwrite=True)

    probe = probe_media_clip(
        real_input,
        allowed_roots=effective_roots,
        ffprobe_bin=ffprobe_bin,
        timeout_s=min(15.0, watchdog_s),
        sandbox_runner=sandbox_runner,
        exec_fn=exec_fn,
    )
    if not probe.get("ok"):
        return probe

    cap = encoder_probe if encoder_probe is not None else probe_ffmpeg_hw_encoders(ffmpeg_bin=ffmpeg_bin)
    filters = cap.get("filters") if isinstance(cap.get("filters"), dict) else {}
    drawtext_avail = filters.get("drawtext") == "available"
    hdr_filters_avail = filters.get("zscale") == "available" and filters.get("tonemap") == "available"
    use_timecode = (not no_timecode) and drawtext_avail
    use_hdr_tonemap = bool(probe.get("is_hdr")) and hdr_filters_avail

    tile_width = max(64, (width // cols) & ~1)
    vf = _build_look_filter_graph(
        cols=cols,
        rows=rows,
        tile_width=tile_width,
        duration_s=float(probe.get("duration_s") or 1.0),
        is_hdr=use_hdr_tonemap,
        enable_timecode=use_timecode,
    )

    binary = ffmpeg_bin or shutil.which("ffmpeg") or "ffmpeg"
    cmd = [
        binary,
        "-hide_banner",
        "-y",
        "-protocol_whitelist", "file",
        "-i", str(real_input),
        "-vf", vf,
        "-frames:v", "1",
        "-threads", str(MAX_THREADS),
        str(tmp_render_dst),
    ]
    run_res = _run_confined_command(
        cmd,
        allowed_roots=effective_roots,
        timeout_s=watchdog_s,
        partial_cleanup_paths=(tmp_render_dst,),
        sandbox_runner=sandbox_runner,
        exec_fn=exec_fn,
    )
    if not run_res.get("ok"):
        return run_res

    try:
        png_bytes = read_regular_file(tmp_render_dst, limit=MAX_LOOK_PNG_BYTES)
    finally:
        _unlink_paths((tmp_render_dst,))
    if png_bytes is None:
        return {
            "ok": False,
            "status": "failed",
            "error": {"kind": "output_invalid", "message": "Contact sheet output missing, non-regular, or oversized"},
        }
    atomic_write_regular_file(final_dst, png_bytes, mode=0o600, parent_mode=0o700)

    out_id = compute_output_identity(final_dst)
    out_fp = compute_sha256_head_tail(final_dst)
    return {
        "ok": True,
        "cmd": "desktop.capture_look",
        "phase0_readonly": True,
        "mutating": False,
        "output_path": str(final_dst),
        "output_identity": out_id,
        "output_sha256_head_tail": out_fp,
        "input_fingerprints": {str(real_input): inp_fp},
        "tiles": tiles,
        "width": width,
        "hdr_tonemapped": use_hdr_tonemap,
        "timecode_rendered": use_timecode,
        "vdc_verification": [
            {"check": "output_identity", "status": "measured", "output_identity": out_id},
        ],
    }


def capture_trim(
    input_path: str | Path,
    output_path: str | Path,
    *,
    start_s: float,
    end_s: float | None = None,
    duration_s: float | None = None,
    allowed_roots: Sequence[str | Path],
    mode: str = "lossless",
    overwrite: bool = False,
    prefer_hw: bool = True,
    pixel_transfer: str = "sdr_8bit",
    step_timeout_s: float = 30.0,
    telemetry: dict[str, Any] | None = None,
    ffmpeg_bin: str | None = None,
    encoder_probe: dict[str, Any] | None = None,
    sandbox_runner: KernelSandboxRunner | None = None,
    exec_fn: Callable[..., Any] | None = None,
    extra_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Lease-gated zero-shell sandboxed clip trimmer with `output_is_input` guard and watchdog cleanup."""
    if extra_params:
        reject_raw_filter_args(extra_params)
    if mode not in ("lossless", "accurate"):
        raise CaptureEvidenceError("INVALID_MODE", f"mode must be 'lossless' or 'accurate', got {mode!r}")
    if isinstance(start_s, bool) or not isinstance(start_s, (int, float)) or not math.isfinite(float(start_s)) or float(start_s) < 0.0:
        raise CaptureEvidenceError("INVALID_TIME_RANGE", "start_s must be finite and >= 0")

    start_val = float(start_s)
    if end_s is not None and duration_s is not None:
        raise CaptureEvidenceError("INVALID_TIME_RANGE", "Specify either end_s or duration_s, not both")
    if end_s is not None:
        if isinstance(end_s, bool) or not isinstance(end_s, (int, float)) or not math.isfinite(float(end_s)) or float(end_s) <= start_val:
            raise CaptureEvidenceError("INVALID_TIME_RANGE", "end_s must be finite and > start_s")
        dur_val = float(end_s) - start_val
    elif duration_s is not None:
        if isinstance(duration_s, bool) or not isinstance(duration_s, (int, float)) or not math.isfinite(float(duration_s)) or float(duration_s) <= 0.0:
            raise CaptureEvidenceError("INVALID_TIME_RANGE", "duration_s must be finite and > 0")
        dur_val = float(duration_s)
    else:
        raise CaptureEvidenceError("INVALID_TIME_RANGE", "Either end_s or duration_s is required")

    watchdog_s = compute_watchdog_timeout_s(step_timeout_s)
    io_check = assert_safe_distinct_media_io(
        [input_path],
        output_path,
        allowed_roots=list(allowed_roots),
        overwrite=overwrite,
    )
    real_input = Path(io_check["inputs"][0])
    real_output = Path(io_check["output"])
    inp_fp = compute_sha256_head_tail(real_input)

    tmp_output = real_output.with_name(f".tmp-trim-{secrets.token_hex(8)}{real_output.suffix or '.mkv'}")
    binary = ffmpeg_bin or shutil.which("ffmpeg") or "ffmpeg"

    hw_fallback: dict[str, Any] = {"occurred": False, "requested": "copy", "actual": "copy", "reason": ""}
    if mode == "lossless":
        cmd = [
            binary,
            "-hide_banner",
            "-y",
            "-protocol_whitelist", "file",
            "-ss", f"{start_val:.3f}",
            "-i", str(real_input),
            "-t", f"{dur_val:.3f}",
            "-c", "copy",
            "-avoid_negative_ts", "make_zero",
            str(tmp_output),
        ]
    else:
        enc_choice = select_ffmpeg_encoder(
            prefer_hw=prefer_hw,
            pixel_transfer=pixel_transfer,
            telemetry=telemetry,
            probe=encoder_probe,
        )
        hw_fallback = enc_choice["hw_fallback"]
        cmd = [
            binary,
            "-hide_banner",
            "-y",
            "-protocol_whitelist", "file",
            "-ss", f"{start_val:.3f}",
            "-i", str(real_input),
            "-t", f"{dur_val:.3f}",
            "-c:v", str(enc_choice["encoder"]),
            "-threads", str(enc_choice["threads"]),
            "-c:a", "copy",
            str(tmp_output),
        ]

    run_res = _run_confined_command(
        cmd,
        allowed_roots=list(allowed_roots),
        timeout_s=watchdog_s,
        partial_cleanup_paths=(tmp_output,),
        sandbox_runner=sandbox_runner,
        exec_fn=exec_fn,
    )
    if not run_res.get("ok"):
        return run_res

    try:
        tmp_st = os.lstat(tmp_output)
    except OSError:
        tmp_st = None
    if tmp_st is None or not stat.S_ISREG(tmp_st.st_mode):
        _unlink_paths((tmp_output,))
        return {
            "ok": False,
            "status": "failed",
            "error": {"kind": "output_invalid", "message": "Trimmed output missing or non-regular"},
        }

    # Re-verify distinctness before final atomic replace
    try:
        assert_safe_distinct_media_io([real_input], real_output, allowed_roots=list(allowed_roots), overwrite=overwrite)
        os.replace(tmp_output, real_output)
    except BaseException:
        _unlink_paths((tmp_output,))
        raise
    out_id = compute_output_identity(real_output)
    out_fp = compute_sha256_head_tail(real_output)
    return {
        "ok": True,
        "cmd": "desktop.capture_trim",
        "phase0_readonly": False,
        "mutating": True,
        "output_path": str(real_output),
        "output_identity": out_id,
        "output_sha256_head_tail": out_fp,
        "input_fingerprints": {str(real_input): inp_fp},
        "mode": mode,
        "start_s": start_val,
        "duration_s": dur_val,
        "hw_fallback": hw_fallback,
        "vdc_verification": [
            {"check": "output_identity", "status": "measured", "output_identity": out_id},
        ],
    }
