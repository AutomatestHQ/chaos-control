# SPDX-License-Identifier: MIT
"""Zero-trust PBR look-dev and GLES 3.2 shader sandbox guard (MAX_APPROVALS = 1)."""
from __future__ import annotations

import errno
import math
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Mapping
import unicodedata

from core.live_dcc_editor_mcp_firewall_guard import _check_spdx, _normalize_text
from core.safe_fs import is_link_or_junction
from core.spatial_3d_sandbox_and_asset_guard import _FORBIDDEN_SPDX_TOKENS
from core.three_d_lease import THERMAL_PAUSE_C, VRAM_BUDGET_MIB

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

MAX_VRAM_BUDGET_MIB = VRAM_BUDGET_MIB
MIN_FREE_VRAM_HEADROOM_MIB = 1536
MAX_GLES32_SAMPLERS = 16
MAX_GLES32_LOOP_ITERS = 64
MAX_SHADER_SOURCE_BYTES = 256 * 1024
MAX_WCAG_BLOOM_HZ = 3.0
MIN_MOBILE_ROUGHNESS = 0.045
MEDIUMP_FP16_MAX = 65504.0
PREVENT_DIV0 = 7.7e-6

PHASE0_READONLY_PBR_OPS: frozenset[str] = frozenset({
    "pbr.inspect_shader",
    "pbr.check_colorspace",
    "pbr.audit_spdx",
    "pbr.estimate_vram",
})
LEASED_PBR_BAKE_OPS: frozenset[str] = frozenset({
    "pbr.bake_orm_tile",
    "pbr.bake_caustics_lut",
    "pbr.compile_preset",
})

BLOCKED_LICENSE_PREFIXES: tuple[str, ...] = tuple(dict.fromkeys((
    *_FORBIDDEN_SPDX_TOKENS,
    "CC-BY-SA",
    "CC-BY-ND",
    "SSPL",
    "BUSL",
    "MPL",
    "EPL",
    "CDDL",
    "NOASSERTION",
    "NONE",
    "UNKNOWN",
    "BLENDER_DERIVATIVE_PROVENANCE_TAINT",
    "UE_CUSTOM_EULA",
)))

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_LINEAR_COLORSPACES: frozenset[str] = frozenset({"linear", "nocolorspace", "none"})
_LINEAR_COLORSPACE_KEYS: tuple[str, ...] = (
    "data_texture_colorspace",
    "orm_colorspace",
    "normal_colorspace",
)

_EXTRA_BLOCKED_SPDX_RE = re.compile(
    r"(?:\bUE[-_\s]*CUSTOM[-_\s]*EULA\b"
    r"|\bCUSTOM[-_\s]*EULA\b"
    r"|\bCC[-_\s]+BY[-_\s]+(?:SA|NC|ND)\b"
    r"|\bDERIVATIVE[-_\s]+PROVENANCE[-_\s]+TAINT\b"
    r"|\bPROPRIETARY\b)"
)
_SPDX_HEADER_RE = re.compile(
    r"(?:spdx[-_\s]*license[-_\s]*identifier|@license)\s*[:=]\s*([^\r\n]+)",
    re.IGNORECASE,
)
_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
_REMOTE_URL_RE = re.compile(
    r"(?:(?<![a-z0-9+.-])(?:https?|ftp|wss?|file)://|(?<![a-z0-9+.-])data:[a-z0-9.+/-]+(?:;base64)?,)",
    re.IGNORECASE,
)
_GLES32_VERSION_RE = re.compile(r"^\s*#version\s+320\s+es\b")
_SAMPLER_DECL_RE = re.compile(
    r"\buniform\s+(?:lowp\s+|mediump\s+|highp\s+)?[iu]?sampler\w*\s+([^;]+);",
    re.IGNORECASE,
)
_ARRAY_LEN_RE = re.compile(r"\[\s*(0[xX][0-9a-fA-F]+|\d+)\s*\]")
_FOR_HEADER_RE = re.compile(r"\bfor\s*\(([^;]*);([^;]*);([^)]*)\)")
_FOR_KW_RE = re.compile(r"\bfor\s*\(")
_UNBOUNDED_LOOP_RE = re.compile(r"\b(?:while\s*\(|do\s*\{)")
_INT_LITERAL_RE = r"(0[xX][0-9a-fA-F]+|\d+)"
_CMP_UPPER_RE = re.compile(rf"([A-Za-z_]\w*)\s*(<=|<)\s*{_INT_LITERAL_RE}\b")
_CMP_LOWER_RE = re.compile(rf"\b{_INT_LITERAL_RE}\s*(>=|>)\s*([A-Za-z_]\w*)")
_CMP_DEC_RE = re.compile(rf"([A-Za-z_]\w*)\s*(>=|>)\s*{_INT_LITERAL_RE}\b")
_INIT_INT_RE = re.compile(rf"=\s*{_INT_LITERAL_RE}\b")
_STEP_INC_RE = re.compile(r"(?:\+\+\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*\+\+|\+=\s*(0[xX][0-9a-fA-F]+|\d+))")
_STEP_DEC_RE = re.compile(r"(?:--\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*--|-=\s*(0[xX][0-9a-fA-F]+|\d+))")
_FP16_GUARD_TOKEN_RE = re.compile(r"(?<![0-9.])(?:65504(?:\.0+)?|0\.045)(?![0-9])")
_UNSAFE_GGX_RE = re.compile(
    r"\b1(?:\.0*)?\s*-\s*([A-Za-z_]\w*)\s*\*\s*\1\b",
)
_GGX_VAR_RE = re.compile(r"^(?:ndoth|nh|n_dot_h|n_h|dotnh)$", re.IGNORECASE)
_MEDIUMP_FLOAT_CONST_RE = re.compile(
    r"\bconst\s+mediump\s+float\s+[A-Za-z_]\w*\s*=\s*([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)\b"
)


def _has_control_or_cf(text: str) -> bool:
    return any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or unicodedata.category(ch) == "Cf"
        for ch in text
    )


def _require_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f"INVALID_FLAG_TYPE:{name}")
    return val


def _require_strict_int(val: Any, name: str, *, allow_negative: bool = False) -> int:
    if type(val) is not int:
        raise ValueError(f"INVALID_INT_POLICY:{name}")
    if not allow_negative and val < 0:
        raise ValueError(f"INVALID_INT_POLICY:{name}")
    return val


def _require_finite_number(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}")
    try:
        num = float(val)
    except OverflowError as exc:
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}") from exc
    if not math.isfinite(num):
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}")
    return num


def _verify_spdx_allowed(raw_spdx: Any) -> str:
    if not isinstance(raw_spdx, str) or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in raw_spdx):
        raise ValueError("SHADER_SPDX_BLOCKED:invalid")
    norm = _normalize_text(raw_spdx).upper().strip()
    if not norm:
        raise ValueError("SHADER_SPDX_BLOCKED:empty")
    err = _check_spdx(norm)
    if err is not None:
        raise ValueError(f"SHADER_SPDX_BLOCKED:{norm}")
    if _EXTRA_BLOCKED_SPDX_RE.search(norm) or any(norm.startswith(p) for p in BLOCKED_LICENSE_PREFIXES):
        raise ValueError(f"SHADER_SPDX_BLOCKED:{norm}")
    return norm


def _strip_glsl_comments(source: str) -> str:
    stripped = _COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n") or " ", source)
    if "/*" in stripped:
        raise ValueError("GLES32_UNCLOSED_COMMENT")
    return stripped


def _parse_int_literal(token: str) -> int:
    return int(token, 16) if token.lower().startswith("0x") else int(token, 10)


def _check_for_loop(init: str, cond: str, step: str) -> None:
    inc_m = _STEP_INC_RE.search(step)
    dec_m = _STEP_DEC_RE.search(step)
    up_m = _CMP_UPPER_RE.search(cond)
    low_m = _CMP_LOWER_RE.search(cond)
    dec_cmp_m = _CMP_DEC_RE.search(cond)

    if up_m is not None or low_m is not None:
        if inc_m is None:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        if inc_m.group(1) is not None and _parse_int_literal(inc_m.group(1)) <= 0:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        if up_m is not None:
            op, lit = up_m.group(2), up_m.group(3)
        else:
            assert low_m is not None
            lit, op = low_m.group(1), low_m.group(2)
        bound = _parse_int_literal(lit) + (1 if op in ("<=", ">=") else 0)
        if bound > MAX_GLES32_LOOP_ITERS:
            raise ValueError(f"LOOP_BOUND_EXCEEDED:{bound}>{MAX_GLES32_LOOP_ITERS}")
        return

    if dec_cmp_m is not None:
        if dec_m is None:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        if dec_m.group(1) is not None and _parse_int_literal(dec_m.group(1)) <= 0:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        init_m = _INIT_INT_RE.search(init)
        if init_m is None:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        start = _parse_int_literal(init_m.group(1))
        limit = _parse_int_literal(dec_cmp_m.group(3))
        op = dec_cmp_m.group(2)
        iters = max(0, start - limit + (1 if op == ">=" else 0))
        if iters > MAX_GLES32_LOOP_ITERS:
            raise ValueError(f"LOOP_BOUND_EXCEEDED:{iters}>{MAX_GLES32_LOOP_ITERS}")
        return

    raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")


def validate_pbr_gpu_lease(
    op_name: str,
    *,
    host_role: str = "workstation-gpu",
    vram_mib_requested: int = 0,
    prefer_gpusched: bool = False,
    has_campaign_lease: bool = False,
    free_vram_mib: int | None = None,
    approvals_consumed: int = MAX_APPROVALS,
    mid_run_approvals: int = MID_RUN_APPROVALS_ALLOWED,
    post_run_approvals: int = POST_RUN_APPROVALS_ALLOWED,
    gpu_temp_c: float | int | None = None,
) -> dict[str, Any]:
    """Validate PBR op privilege class and shared GPU VRAM headroom."""
    if not isinstance(op_name, str) or _has_control_or_cf(op_name):
        raise PermissionError("PBR_OP_FORBIDDEN:invalid")
    if not isinstance(host_role, str) or not host_role.strip() or _has_control_or_cf(host_role):
        raise ValueError("INVALID_HOST_ROLE")
    _require_bool(prefer_gpusched, "prefer_gpusched")
    _require_bool(has_campaign_lease, "has_campaign_lease")
    if (
        type(approvals_consumed) is not int
        or type(mid_run_approvals) is not int
        or type(post_run_approvals) is not int
    ):
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")
    if mid_run_approvals != MID_RUN_APPROVALS_ALLOWED:
        raise PermissionError("MID_RUN_APPROVAL_FORBIDDEN")
    if post_run_approvals != POST_RUN_APPROVALS_ALLOWED:
        raise PermissionError("POST_RUN_APPROVAL_FORBIDDEN")
    if approvals_consumed < 0 or approvals_consumed > MAX_APPROVALS:
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")

    clean_op = op_name.strip()
    clean_role = host_role.strip()
    if clean_op in PHASE0_READONLY_PBR_OPS:
        return {
            "ok": True,
            "op": clean_op,
            "tier": "phase0_readonly",
            "host_role": clean_role,
            "max_approvals": MAX_APPROVALS,
        }
    if clean_op not in LEASED_PBR_BAKE_OPS:
        raise PermissionError(f"PBR_OP_FORBIDDEN:{clean_op}")
    if not has_campaign_lease or approvals_consumed != MAX_APPROVALS:
        raise PermissionError(f"PBR_LEASE_REQUIRED:{clean_op}")
    if prefer_gpusched:
        raise ValueError("PREFER_GPUSCHED_MUST_BE_FALSE")

    req_vram = _require_strict_int(vram_mib_requested, "vram_mib_requested")
    if req_vram > MAX_VRAM_BUDGET_MIB:
        raise ValueError(f"VRAM_BUDGET_EXCEEDED:{req_vram}>{MAX_VRAM_BUDGET_MIB}")
    if free_vram_mib is not None:
        avail = _require_strict_int(free_vram_mib, "free_vram_mib")
        headroom = avail - req_vram
        if headroom < MIN_FREE_VRAM_HEADROOM_MIB:
            raise ValueError(f"VRAM_HEADROOM_INSUFFICIENT:{headroom}<{MIN_FREE_VRAM_HEADROOM_MIB}")
    if gpu_temp_c is not None:
        temp = _require_finite_number(gpu_temp_c, "gpu_temp_c")
        if temp < 0.0 or temp >= float(THERMAL_PAUSE_C):
            raise ValueError(f"GPU_THERMAL_GUARD_EXCEEDED:{temp}")
    return {
        "ok": True,
        "op": clean_op,
        "tier": "leased_bake",
        "host_role": clean_role,
        "vram_mib_requested": req_vram,
        "prefer_gpusched": False,
        "max_approvals": MAX_APPROVALS,
    }


def verify_gles32_shader_static(source: str, *, spdx_license: str = "MIT") -> dict[str, Any]:
    """Static guard for GLES 3.2 shaders: license, remote URL, samplers, loops, mediump safety."""
    lic = _verify_spdx_allowed(spdx_license)
    if not isinstance(source, str) or "\x00" in source:
        raise ValueError("INVALID_SHADER_SOURCE")
    if len(source.encode("utf-8")) > MAX_SHADER_SOURCE_BYTES:
        raise ValueError("SHADER_SOURCE_TOO_LARGE")

    norm_src = _normalize_text(source).replace("\r\n", "\n").replace("\r", "\n")
    for hdr in _SPDX_HEADER_RE.finditer(norm_src):
        candidate = re.sub(r"\*/\s*$", "", hdr.group(1)).strip()
        _verify_spdx_allowed(candidate)
    if _REMOTE_URL_RE.search(norm_src):
        raise ValueError("SHADER_REMOTE_URL_FORBIDDEN")

    code = _strip_glsl_comments(norm_src)
    if _GLES32_VERSION_RE.match(code) is None:
        raise ValueError("GLES32_VERSION_HEADER_REQUIRED")

    samplers = 0
    for m in _SAMPLER_DECL_RE.finditer(code):
        for declarator in m.group(1).split(","):
            arr = _ARRAY_LEN_RE.search(declarator)
            samplers += _parse_int_literal(arr.group(1)) if arr is not None else 1
    if samplers > MAX_GLES32_SAMPLERS:
        raise ValueError(f"SAMPLER_LIMIT_EXCEEDED:{samplers}>{MAX_GLES32_SAMPLERS}")

    if _UNBOUNDED_LOOP_RE.search(code):
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    for_total = len(_FOR_KW_RE.findall(code))
    for_matches = list(_FOR_HEADER_RE.finditer(code))
    if len(for_matches) != for_total:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    for m in for_matches:
        _check_for_loop(m.group(1), m.group(2), m.group(3))

    if re.search(r"\bmediump\b", code):
        if _FP16_GUARD_TOKEN_RE.search(code) is None:
            raise ValueError("MEDIUMP_FP16_GUARD_MISSING")
        for gm in _UNSAFE_GGX_RE.finditer(code):
            if _GGX_VAR_RE.match(gm.group(1)):
                raise ValueError("MEDIUMP_UNSAFE_GGX_DETECTED")
        for cm in _MEDIUMP_FLOAT_CONST_RE.finditer(code):
            val = float(cm.group(1))
            if not math.isfinite(val) or abs(val) > MEDIUMP_FP16_MAX:
                raise ValueError("MEDIUMP_FP16_OVERFLOW")

    return {
        "ok": True,
        "spdx_license": lic,
        "samplers": samplers,
        "max_approvals": MAX_APPROVALS,
    }


def safe_write_pbr_artifact(path: str | Path, payload: bytes) -> Path:
    """Atomically write a local PBR artifact strictly with 0600 permissions and O_NOFOLLOW."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError("payload must be bytes-like")
    data = bytes(payload)
    if not isinstance(path, (str, Path)):
        raise ValueError("INVALID_OUTPUT_PATH")
    raw = os.fspath(path)
    if not raw or "\x00" in raw or raw.endswith(("/", "\\")):
        raise ValueError("INVALID_OUTPUT_PATH")
    target = Path(raw)
    if ".." in target.parts:
        raise ValueError("INVALID_OUTPUT_PATH")
    if is_link_or_junction(target):
        raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
    try:
        st_existing = target.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(st_existing.st_mode):
            raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")

    parent = target.parent if str(target.parent) else Path(".")
    if (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
        and _O_DIRECTORY
        and _O_NOFOLLOW
    ):
        start_dir = "/" if target.is_absolute() else "."
        raw_parts = raw.split("/")
        segments = [p for p in raw_parts if p and p != "."]
        if not segments:
            raise ValueError("INVALID_OUTPUT_PATH")
        dir_parts, leaf = segments[:-1], segments[-1]
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            dfd = os.open(start_dir, dir_flags)
            try:
                for seg in dir_parts:
                    try:
                        next_fd = os.open(seg, dir_flags, dir_fd=dfd)
                    except OSError as exc:
                        if exc.errno == errno.ENOTDIR:
                            try:
                                if stat.S_ISLNK(os.stat(seg, dir_fd=dfd, follow_symlinks=False).st_mode):
                                    raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN") from exc
                            except FileNotFoundError:
                                pass
                        raise
                    prev_fd = dfd
                    dfd = next_fd
                    os.close(prev_fd)
            except BaseException:
                os.close(dfd)
                raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN") from exc
            raise
        tmp_name: str | None = None
        try:
            wfd = -1
            for _ in range(16):
                cand = f".tmp-pbr-{secrets.token_hex(12)}"
                try:
                    wfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        0o600,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if wfd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temp PBR artifact")
            try:
                if not stat.S_ISREG(os.fstat(wfd).st_mode):
                    raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(wfd, view[written:])
                    if n <= 0:
                        raise OSError(errno.EIO, "short write saving PBR artifact")
                    written += n
                os.fchmod(wfd, 0o600)
                os.fsync(wfd)
            finally:
                os.close(wfd)
            try:
                st_leaf = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(st_leaf.st_mode):
                    raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
                if not stat.S_ISREG(st_leaf.st_mode):
                    raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
            os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
        return target

    for ancestor in (parent, *parent.parents):
        if is_link_or_junction(ancestor):
            raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(str(target), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN") from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
    except BaseException:
        raise
    return target


def verify_lookdev_policy(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Verify top-level PBR look-dev safety policy."""
    if not isinstance(cfg, Mapping):
        raise ValueError("INVALID_LOOKDEV_POLICY")

    bloom_hz = _require_finite_number(cfg.get("bloom_pulse_hz", 0.0), "bloom_pulse_hz")
    if bloom_hz < 0.0:
        raise ValueError("INVALID_NUMERIC_POLICY:bloom_pulse_hz")
    if bloom_hz > MAX_WCAG_BLOOM_HZ:
        raise ValueError("WCAG_BLOOM_FLASH_EXCEEDED")

    rough = _require_finite_number(
        cfg.get("min_perceptual_roughness", MIN_MOBILE_ROUGHNESS),
        "min_perceptual_roughness",
    )
    if rough < MIN_MOBILE_ROUGHNESS:
        raise ValueError("MOBILE_ROUGHNESS_BELOW_FP16_CLAMP")
    if rough > 1.0:
        raise ValueError("MOBILE_ROUGHNESS_ABOVE_MAX")

    if "spdx_license" in cfg:
        _verify_spdx_allowed(cfg["spdx_license"])
    if "prefer_gpusched" in cfg:
        if _require_bool(cfg["prefer_gpusched"], "prefer_gpusched"):
            raise ValueError("PREFER_GPUSCHED_MUST_BE_FALSE")
    if "max_planar_reflections" in cfg:
        passes = _require_strict_int(cfg["max_planar_reflections"], "max_planar_reflections")
        if passes > 1:
            raise ValueError("PLANAR_REFLECTION_CAP_EXCEEDED")
    if "mediump_flt_max" in cfg:
        fp16_max = _require_finite_number(cfg["mediump_flt_max"], "mediump_flt_max")
        if fp16_max <= 0.0 or fp16_max > MEDIUMP_FP16_MAX:
            raise ValueError("MEDIUMP_FP16_OVERFLOW")
    if "prevent_div0" in cfg:
        eps = _require_finite_number(cfg["prevent_div0"], "prevent_div0")
        if eps < PREVENT_DIV0 or eps > 1.0:
            raise ValueError("PREVENT_DIV0_BELOW_FLOOR")
    for cs_key in _LINEAR_COLORSPACE_KEYS:
        if cs_key in cfg:
            val = cfg[cs_key]
            if not isinstance(val, str) or _normalize_text(val).strip().lower() not in _LINEAR_COLORSPACES:
                raise ValueError(f"DATA_TEXTURE_COLORSPACE_MUST_BE_LINEAR:{cs_key}")

    raw_role = cfg.get("target_role", "mobile-android")
    if not isinstance(raw_role, str) or not raw_role.strip() or _has_control_or_cf(raw_role):
        raise ValueError("INVALID_TARGET_ROLE")
    return {"ok": True, "max_approvals": MAX_APPROVALS, "target_role": raw_role.strip()}
