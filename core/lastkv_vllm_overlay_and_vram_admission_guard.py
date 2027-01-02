# SPDX-License-Identifier: MIT
"""ChaosControl v4.1 workstation VRAM/RAM/SM86 and vLLM overlay supply-chain guard (LKV-CTL-E1).

Protects paired ChaosControl v4.1 desktop workstations (<= 4,740 MiB VRAM, <= 24,576 MiB host RAM,
90 C / 95 C thermal caps, MAX_APPROVALS = 1, loopback-only binds) against in-place site-packages
overlay patching, remote-code execution flags, sm_86-unsupported KV quantization dtypes, oversized
GPU + CPU PLE-embedding checkpoints, and quarantined non-commercial model/license artifacts.

Blocked CLI commands, flags, models, and licenses are loaded exclusively from the pure-data JSON
policy denylist ``core/lastkv_vllm_denylist.json`` via stdlib ``json`` with strict fail-closed
confinement, SHA-256 integrity pinning, and duplicate-key rejection.
"""

from __future__ import annotations

import errno
import functools
import hashlib
import hmac
import html
import json
import math
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from core._ctl3_hardening import (
    MAX_DECODE_CHARS,
    MAX_DECODE_ROUNDS,
    assert_confined_regular_file,
    has_cf_or_control_char,
    has_raw_traversal_segment,
    strict_float,
    strict_int,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS: int = 1
VRAM_BUDGET_MIB: int = 4740
CPU_RAM_BUDGET_MIB: int = 24576
THERMAL_PAUSE_C: int = 90
THERMAL_ABORT_C: int = 95
DEFAULT_GPU_SM: str = "sm_86"
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

DEFAULT_DENYLIST_FILENAME: str = "lastkv_vllm_denylist.json"
DEFAULT_DENYLIST_PATH: Path = Path(__file__).resolve().with_name(DEFAULT_DENYLIST_FILENAME)
DEFAULT_DENYLIST_SHA256: str = "34be70cf1c05204d60ac032c9621dc96bad20c297be050d513dfc3610b4ba281"

MAX_POLICY_BYTES: int = 65_536
MAX_POLICY_ENTRIES_PER_LIST: int = 256
MAX_ARGV_ITEMS: int = 256
MAX_MARKER_ITEMS: int = 1024
MAX_TOKEN_LEN: int = 4096
MAX_METADATA_LEN: int = 256
MAX_REASON_TOKEN_LEN: int = 128
MIN_ABBREV_FLAG_LEN: int = 7

TAMPERED_SITE_PACKAGES_SUFFIXES: tuple[str, ...] = (".orig_before_lastkv",)
TAMPERED_SITE_PACKAGES_FILES: tuple[str, ...] = (".lastkv_patch_manifest.json",)

UNSUPPORTED_SM86_KV_DTYPES: frozenset[str] = frozenset({
    "fp8",
    "fp8_e4m3",
    "fp8_e4m3fn",
    "fp8_e5m2",
    "nvfp4",
    "mxfp4",
    "fp4",
})
FP4_KV_DTYPES: frozenset[str] = frozenset({"nvfp4", "mxfp4", "fp4"})
ALLOWED_KV_DTYPES: frozenset[str] = frozenset({
    "bf16",
    "fp16",
    "fp32",
    "int8",
    "int4",
    "nf4",
    "q4_k_m",
    "q4_k_s",
    "q5_k_m",
    "q6_k",
    "q8_0",
    "auto",
})

_REQUIRED_POLICY_KEYS: frozenset[str] = frozenset({
    "blocked_flags",
    "denylist",
    "blocked_models",
    "blocked_licenses",
})
_POLICY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:-][A-Za-z0-9._/:=@+-]{0,127}$", re.ASCII)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_GPU_SM_RE = re.compile(r"^sm_([1-9][0-9]{1,2})[af]?$", re.ASCII)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+", re.ASCII)
_ALNUM_PART_RE = re.compile(r"[a-z]+|[0-9]+", re.ASCII)
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_SHELL_TOKEN_SPLIT_RE = re.compile(r"[\s\"'`(),;&|<>=[\]{}]+")
_STMT_SPLIT_RE = re.compile(r"[;\n]")
_BACKSLASH_ESCAPE_RE = re.compile(r"\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_HTML_NUM_CHARREF_RE = re.compile(r"&#(?:[xX]([0-9a-fA-F]+)|([0-9]+));?")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_INVISIBLE_FILLER_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180e\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)
_EXECUTABLE_SUFFIXES: tuple[str, ...] = (".exe", ".cmd", ".bat", ".sh")

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DARWIN_SYSTEM_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


class DenylistPolicyError(ValueError):
    """Raised when the pure-data policy denylist JSON is missing, unconfined, or tampered."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class LastKvDenylistPolicy:
    """Immutable validated policy loaded from pure-data JSON."""

    blocked_flags: frozenset[str]
    blocked_cli_commands: frozenset[str]
    blocked_models: frozenset[str]
    blocked_licenses: frozenset[str]
    sha256: str


def _has_obfuscation_or_control(text: str) -> bool:
    if text.isascii():
        return bool(_ASCII_CTRL_RE.search(text)) or "%00" in text
    if has_cf_or_control_char(text):
        return True
    if _INVISIBLE_FILLER_RE.search(text):
        return True
    return "%00" in text


def _check_html_charrefs_strict(text: str) -> None:
    for m in _HTML_NUM_CHARREF_RE.finditer(text):
        hex_part, dec_part = m.group(1), m.group(2)
        raw_digits = hex_part if hex_part is not None else dec_part
        stripped = raw_digits.lstrip("0")
        if not stripped or len(stripped) > 8:
            raise ValueError("forbidden numeric HTML character reference")
        cp = int(stripped, 16) if hex_part is not None else int(stripped, 10)
        if cp < 0x20 or cp == 0x7F or 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF:
            raise ValueError("forbidden numeric HTML character reference")


def _decode_backslash_escapes_strict(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hex_val = match.group(1) or match.group(2) or match.group(3)
        if not hex_val:
            return match.group(0)
        cp = int(hex_val, 16)
        if cp == 0 or cp < 0x20 or cp == 0x7F or 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF:
            raise ValueError("forbidden backslash escape codepoint")
        return chr(cp)

    return _BACKSLASH_ESCAPE_RE.sub(_repl, text)


def _decode_one_round_strict(cur: str) -> str:
    if _has_obfuscation_or_control(cur):
        raise ValueError("obfuscation or control character rejected")
    _check_html_charrefs_strict(cur)
    prev = cur
    nxt = html.unescape(prev)
    if nxt != prev and _has_obfuscation_or_control(nxt):
        raise ValueError("obfuscation or control character after html unescape")
    prev = nxt
    try:
        nxt = unquote(prev, errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid percent-encoded utf-8 sequence") from exc
    if nxt != prev and _has_obfuscation_or_control(nxt):
        raise ValueError("obfuscation or control character after percent decode")
    prev = nxt
    nxt = _decode_backslash_escapes_strict(prev)
    if nxt != prev and _has_obfuscation_or_control(nxt):
        raise ValueError("obfuscation or control character after escape decode")
    prev = nxt
    nxt = unicodedata.normalize("NFKC", prev)
    if len(nxt) > MAX_DECODE_CHARS:
        raise ValueError("decoded input exceeds MAX_DECODE_CHARS")
    if nxt != prev and _has_obfuscation_or_control(nxt):
        raise ValueError("obfuscation or control character after NFKC")
    return nxt


def _decode_strict_fixed_point(text: str) -> str:
    """Iteratively decode HTML/percent/backslash escapes + NFKC without silently stripping controls."""
    if len(text) > MAX_DECODE_CHARS:
        raise ValueError("input exceeds MAX_DECODE_CHARS")
    cur = text
    for _ in range(MAX_DECODE_ROUNDS):
        nxt = _decode_one_round_strict(cur)
        if nxt == cur:
            return cur
        cur = nxt
    if _decode_one_round_strict(cur) != cur:
        raise ValueError("excessive nested encoding rejected")
    return cur


def _sanitize_reason_token(raw: object) -> str:
    if isinstance(raw, str):
        text = raw
    elif isinstance(raw, (int, float, bool)) or raw is None:
        text = str(raw)
    else:
        text = f"<{type(raw).__name__}>"
    truncated = len(text) > MAX_REASON_TOKEN_LEN
    head = text[:MAX_REASON_TOKEN_LEN]
    cleaned = "".join(ch if (0x20 <= ord(ch) < 0x7F) else "?" for ch in head)
    return f"{cleaned}..." if truncated else cleaned


def _coerce_policy_path(raw: str | Path) -> Path:
    if isinstance(raw, (bytes, bytearray)) or not isinstance(raw, (str, os.PathLike)):
        raise DenylistPolicyError("POLICY_INVALID_PATH")
    try:
        fs_val = os.fspath(raw)
    except TypeError as exc:
        raise DenylistPolicyError("POLICY_INVALID_PATH") from exc
    if not isinstance(fs_val, str) or not fs_val:
        raise DenylistPolicyError("POLICY_INVALID_PATH")
    return Path(fs_val)


def _read_fd_bounded(fd: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise DenylistPolicyError("POLICY_NOT_REGULAR_FILE")
    if st.st_size <= 0 or st.st_size > MAX_POLICY_BYTES:
        raise DenylistPolicyError("POLICY_SIZE_OUT_OF_BOUNDS")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_POLICY_BYTES:
            raise DenylistPolicyError("POLICY_SIZE_OUT_OF_BOUNDS")
        chunks.append(chunk)
    if total <= 0:
        raise DenylistPolicyError("POLICY_SIZE_OUT_OF_BOUNDS")
    return b"".join(chunks)


def _read_confined_policy_bytes(policy_path: Path, allowed_root: Path) -> bytes:
    """Read a regular non-symlinked policy file confined under ``allowed_root`` without TOCTOU."""
    raw_target = os.fspath(policy_path)
    raw_root = os.fspath(allowed_root)
    if has_raw_traversal_segment(raw_target) or has_raw_traversal_segment(raw_root):
        raise DenylistPolicyError("POLICY_PATH_TRAVERSAL")

    try:
        confined = assert_confined_regular_file(allowed_root, policy_path)
    except FileNotFoundError as exc:
        raise DenylistPolicyError("POLICY_FILE_MISSING") from exc
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise DenylistPolicyError("POLICY_FILE_MISSING") from exc
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise DenylistPolicyError("POLICY_SYMLINK_REJECTED") from exc
        raise DenylistPolicyError("POLICY_IO_ERROR") from exc
    except ValueError as exc:
        raise DenylistPolicyError("POLICY_CONFINEMENT_VIOLATION") from exc

    real_root = Path(os.path.realpath(os.path.abspath(raw_root)))
    try:
        rel_parts = confined.relative_to(real_root).parts
    except ValueError as exc:
        raise DenylistPolicyError("POLICY_CONFINEMENT_VIOLATION") from exc
    if not rel_parts:
        raise DenylistPolicyError("POLICY_CONFINEMENT_VIOLATION")

    use_posix_dirfd = os.name == "posix" and bool(_O_NOFOLLOW) and (os.open in os.supports_dir_fd)
    if use_posix_dirfd:
        dir_fd: int | None = None
        leaf_fd: int | None = None
        try:
            dir_fd = os.open(os.fspath(real_root), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
            cur = real_root
            for seg in rel_parts[:-1]:
                cur = cur / seg
                seg_flags = os.O_RDONLY | _O_DIRECTORY
                if not (sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS):
                    seg_flags |= _O_NOFOLLOW
                next_fd = os.open(seg, seg_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(rel_parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
            return _read_fd_bounded(leaf_fd)
        except DenylistPolicyError:
            raise
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise DenylistPolicyError("POLICY_FILE_MISSING") from exc
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise DenylistPolicyError("POLICY_SYMLINK_REJECTED") from exc
            raise DenylistPolicyError("POLICY_IO_ERROR") from exc
        finally:
            if leaf_fd is not None:
                os.close(leaf_fd)
            if dir_fd is not None:
                os.close(dir_fd)

    # Non-POSIX fallback (e.g. Windows): already verified confined regular non-symlink above.
    fd: int | None = None
    try:
        fd = os.open(os.fspath(confined), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        return _read_fd_bounded(fd)
    except DenylistPolicyError:
        raise
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise DenylistPolicyError("POLICY_FILE_MISSING") from exc
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise DenylistPolicyError("POLICY_SYMLINK_REJECTED") from exc
        raise DenylistPolicyError("POLICY_IO_ERROR") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen: set[str] = set()
    for key, val in pairs:
        folded = key.casefold()
        if folded in seen:
            raise DenylistPolicyError("POLICY_DUPLICATE_KEY")
        seen.add(folded)
        out[key] = val
    return out


def _validate_policy_token_list(raw: Any, key_name: str) -> frozenset[str]:
    if not isinstance(raw, list) or not raw or len(raw) > MAX_POLICY_ENTRIES_PER_LIST:
        raise DenylistPolicyError("POLICY_INVALID_LIST", key_name)
    tokens: set[str] = set()
    for entry in raw:
        if (
            not isinstance(entry, str)
            or not entry.isascii()
            or _has_obfuscation_or_control(entry)
            or not _POLICY_TOKEN_RE.fullmatch(entry)
        ):
            raise DenylistPolicyError("POLICY_INVALID_TOKEN", key_name)
        tokens.add(entry.lower())
    return frozenset(tokens)


def load_denylist_policy(
    *,
    denylist_path: str | Path | None = None,
    allowed_root: str | Path | None = None,
    expected_sha256: str | None = None,
) -> LastKvDenylistPolicy:
    """Load and verify the pure-data LastKV vLLM denylist JSON fail-closed."""
    using_default = denylist_path is None
    target_path = DEFAULT_DENYLIST_PATH if using_default else _coerce_policy_path(denylist_path)
    root_path = DEFAULT_DENYLIST_PATH.parent if allowed_root is None else _coerce_policy_path(allowed_root)

    raw_bytes = _read_confined_policy_bytes(target_path, root_path)
    normalized_bytes = raw_bytes.replace(b"\r\n", b"\n")
    actual_sha256 = hashlib.sha256(normalized_bytes).hexdigest()

    if using_default and not hmac.compare_digest(actual_sha256, DEFAULT_DENYLIST_SHA256):
        raise DenylistPolicyError("POLICY_DIGEST_MISMATCH")
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.fullmatch(expected_sha256):
            raise DenylistPolicyError("POLICY_INVALID_EXPECTED_DIGEST")
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise DenylistPolicyError("POLICY_DIGEST_MISMATCH")

    try:
        text = normalized_bytes.decode("utf-8")
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except DenylistPolicyError:
        raise
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise DenylistPolicyError("POLICY_JSON_CORRUPT") from exc

    if not isinstance(parsed, dict) or set(parsed.keys()) != _REQUIRED_POLICY_KEYS:
        raise DenylistPolicyError("POLICY_SCHEMA_MISMATCH")

    return LastKvDenylistPolicy(
        blocked_flags=_validate_policy_token_list(parsed["blocked_flags"], "blocked_flags"),
        blocked_cli_commands=_validate_policy_token_list(parsed["denylist"], "denylist"),
        blocked_models=_validate_policy_token_list(parsed["blocked_models"], "blocked_models"),
        blocked_licenses=_validate_policy_token_list(parsed["blocked_licenses"], "blocked_licenses"),
        sha256=actual_sha256,
    )


def _normalize_slug(text: str) -> str:
    return _NON_ALNUM_RE.sub("-", text.lower()).strip("-")


def _slug_matches_blocked_license(slug: str, blocked_slug: str) -> bool:
    if not slug or not blocked_slug:
        return False
    parts = _ALNUM_PART_RE.findall(blocked_slug)
    if not parts:
        return False
    core_pat = "-?".join(re.escape(p) for p in parts)
    if blocked_slug in ("gpl", "agpl"):
        pattern = rf"(?:^|-){core_pat}(?:$|-|v?[0-9]+(?:$|-))"
    else:
        pattern = rf"(?:^|-){core_pat}(?:$|-|[0-9])"
    return bool(re.search(pattern, slug))


def _slug_has_boundary_token(slug: str, blocked_slug: str) -> bool:
    if not slug or not blocked_slug:
        return False
    return bool(re.search(rf"(?:^|-){re.escape(blocked_slug)}(?:$|-)", slug))


def _strip_exec_suffix(name: str) -> str:
    for suf in _EXECUTABLE_SUFFIXES:
        if name.endswith(suf):
            return name[: -len(suf)]
    return name


def _collapse_whitespace(text: str) -> str:
    return _WHITESPACE_RUN_RE.sub(" ", text)


def _matches_kv_flag_expression(text: str, policy: LastKvDenylistPolicy) -> bool:
    """Detect flexible k=v, JSON, YAML, and whitespace-separated flag assignments in O(N) time."""
    collapsed = _collapse_whitespace(text)
    for flag in policy.blocked_flags:
        if "=" not in flag:
            continue
        key_part, val_part = flag.split("=", 1)
        if not key_part or not val_part:
            continue
        key_parts = [p for p in re.split(r"[-_]+", key_part) if p]
        if not key_parts:
            continue
        key_pat = "[-_]".join(re.escape(p) for p in key_parts)
        val_pat = re.escape(val_part)
        pattern = (
            rf"(?<![a-z0-9_-])[\"']?(?:--)?{key_pat}[\"']?"
            rf"(?: ?[:=] ?| )[\"']?{val_pat}[\"']?(?![a-z0-9_-])"
        )
        if re.search(pattern, collapsed):
            return True
    return False


def _matches_abbrev_double_dash_flag(hyphen_tok: str, policy: LastKvDenylistPolicy) -> bool:
    """Reject Python argparse prefix abbreviations (allow_abbrev=True) for blocked '--' flags."""
    if not hyphen_tok.startswith("--"):
        return False
    opt = hyphen_tok.split("=", 1)[0]
    if len(opt) < MIN_ABBREV_FLAG_LEN:
        return False
    for flag in policy.blocked_flags:
        flag_hyphen = flag.replace("_", "-")
        if flag_hyphen.startswith("--") and flag_hyphen.startswith(opt):
            return True
    return False


def _matches_embedded_abbrev_flags(collapsed_hyphen: str, policy: LastKvDenylistPolicy) -> bool:
    """Linearly scan shell-embedded tokens for abbreviated '--' blocked flags."""
    if "--" not in collapsed_hyphen:
        return False
    for piece in _SHELL_TOKEN_SPLIT_RE.split(collapsed_hyphen):
        if piece.startswith("--") and _matches_abbrev_double_dash_flag(piece, policy):
            return True
    return False


def _matches_from_import_cli(text: str, policy: LastKvDenylistPolicy) -> bool:
    """Reject dotted imports and 'from <pkg> import <leaf>' (including spaced dots) in O(N) time."""
    collapsed = _collapse_whitespace(text)
    statements = [_collapse_whitespace(s) for s in _STMT_SPLIT_RE.split(text)]
    for cmd in policy.blocked_cli_commands:
        if "." not in cmd or cmd.endswith(".py"):
            continue
        dotted_pat = r" ?\. ?".join(re.escape(seg) for seg in cmd.split("."))
        if re.search(rf"\b{dotted_pat}\b", collapsed):
            return True
        pkg, leaf = cmd.rsplit(".", 1)
        if not pkg or not leaf:
            continue
        pkg_pat = r" ?\. ?".join(re.escape(seg) for seg in pkg.split("."))
        if re.search(rf"\bfrom {pkg_pat} import\b ?(?:\( ?)?\*", collapsed):
            return True
        from_head_re = re.compile(rf"\bfrom {pkg_pat} import\b")
        leaf_re = re.compile(rf"\b{re.escape(leaf)}\b")
        for stmt in statements:
            head_match = from_head_re.search(stmt)
            if head_match is not None and leaf_re.search(stmt, head_match.end()):
                return True
    return False


@functools.lru_cache(maxsize=64)
def _compile_blocked_model_matchers(
    blocked_models: frozenset[str],
) -> tuple[tuple[str, str, re.Pattern[str] | None], ...]:
    compiled: list[tuple[str, str, re.Pattern[str] | None]] = []
    for model in sorted(blocked_models):
        m_hyphen = model.replace("_", "-")
        m_slug = _normalize_slug(model)
        parts = _ALNUM_PART_RE.findall(m_slug)
        pat = re.compile(rf"(?:^|-){'-?'.join(re.escape(p) for p in parts)}(?:$|-)") if parts else None
        compiled.append((model, m_hyphen, pat))
    return tuple(compiled)


def _match_blocked_models(norm_text: str, policy: LastKvDenylistPolicy) -> list[str]:
    low = norm_text.lower()
    hyphen = low.replace("_", "-")
    slug = _normalize_slug(low)
    matched: list[str] = []
    for model, m_hyphen, slug_re in _compile_blocked_model_matchers(policy.blocked_models):
        if model in low or m_hyphen in hyphen or (slug_re is not None and slug_re.search(slug)):
            matched.append(model)
    return matched


def _evaluate_spdx_license(spdx_license: str, policy: LastKvDenylistPolicy, reasons: list[str]) -> None:
    if not isinstance(spdx_license, str) or len(spdx_license) > MAX_METADATA_LEN:
        reasons.append("BLOCKED_LICENSE_MALFORMED")
        return
    if _has_obfuscation_or_control(spdx_license):
        reasons.append("BLOCKED_LICENSE_MALFORMED")
        return
    try:
        decoded = _decode_strict_fixed_point(spdx_license)
    except ValueError:
        reasons.append("BLOCKED_LICENSE_MALFORMED")
        return
    stripped = decoded.strip()
    if not stripped:
        reasons.append("BLOCKED_LICENSE_EMPTY")
        return
    slug = _normalize_slug(stripped)
    if not slug:
        reasons.append("BLOCKED_LICENSE_MALFORMED")
        return
    for blocked_lic in sorted(policy.blocked_licenses):
        b_slug = _normalize_slug(blocked_lic)
        if _slug_matches_blocked_license(slug, b_slug):
            reasons.append(f"BLOCKED_LICENSE_QUARANTINED:{blocked_lic}")


def _fail_closed_result(reasons: list[str]) -> dict[str, Any]:
    return {
        "admitted": False,
        "app_version": APP_VERSION,
        "app_version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "total_vram_mib": None,
        "cpu_ngram_ple_mib": None,
        "thermal_state": "unknown",
        "reasons": reasons,
    }


def evaluate_lastkv_workstation_admission(
    *,
    bind_host: str,
    argv: Sequence[str],
    site_packages_markers: Sequence[str],
    gpu_weights_mib: float,
    cpu_ngram_ple_mib: float,
    donor_kv_mib: float,
    tile_scratch_mib: float = 64.0,
    cuda_context_mib: float = 380.0,
    gpu_sm: str = DEFAULT_GPU_SM,
    kv_dtype: str = "bf16",
    gpu_temp_c: float = 70.0,
    approvals_requested: int = 1,
    model_id: str | None = None,
    spdx_license: str | None = None,
    denylist_path: str | Path | None = None,
    denylist_allowed_root: str | Path | None = None,
    expected_denylist_sha256: str | None = None,
) -> Mapping[str, Any]:
    """Fail-closed admission check for local LastKV / vLLM serving on ChaosControl desktop nodes."""
    try:
        policy = load_denylist_policy(
            denylist_path=denylist_path,
            allowed_root=denylist_allowed_root,
            expected_sha256=expected_denylist_sha256,
        )
    except DenylistPolicyError as exc:
        return _fail_closed_result([f"DENYLIST_POLICY_FAILED_CLOSED:{exc.code}"])

    reasons: list[str] = []

    # 1. Single-upfront-approval law (MAX_APPROVALS = 1)
    try:
        approvals = strict_int(approvals_requested, name="approvals_requested", min_value=0)
    except ValueError:
        reasons.append("INVALID_APPROVALS_REQUESTED")
    else:
        if approvals > MAX_APPROVALS:
            reasons.append("APPROVAL_BUDGET_EXCEEDED")

    # 2. Loopback-only bind host enforcement
    if (
        not isinstance(bind_host, str)
        or not bind_host
        or len(bind_host) > 253
        or any(ch.isspace() for ch in bind_host)
        or _has_obfuscation_or_control(bind_host)
        or bind_host.lower() not in LOOPBACK_HOSTS
    ):
        reasons.append(f"NON_LOOPBACK_BIND_FORBIDDEN:{_sanitize_reason_token(bind_host)}")

    # 3. argv scan against pure-data JSON policy denylist (CLI patcher, unsafe flags, blocked models)
    cli_blocked = False
    flag_blocked = False
    quarantined_models: set[str] = set()
    normalized_argv: list[str] = []

    if isinstance(argv, (str, bytes, bytearray)) or not isinstance(argv, Sequence):
        reasons.append("INVALID_ARGV")
    elif len(argv) > MAX_ARGV_ITEMS:
        reasons.append("ARGV_TOO_LARGE")
    else:
        for entry in argv:
            if not isinstance(entry, str) or len(entry) > MAX_TOKEN_LEN:
                reasons.append("INVALID_ARGV_ENTRY")
                continue
            if _has_obfuscation_or_control(entry):
                reasons.append("OBFUSCATED_ARGV_ENTRY_BLOCKED")
                continue
            try:
                decoded = _decode_strict_fixed_point(entry)
            except ValueError as exc:
                if "excessive nested encoding" in str(exc):
                    reasons.append("EXCESSIVE_ENCODING_DEPTH_BLOCKED")
                else:
                    reasons.append("OBFUSCATED_ARGV_ENTRY_BLOCKED")
                continue
            norm_tok = decoded.replace("\\", "/").lower()
            hyphen_tok = norm_tok.replace("_", "-")
            basename = _strip_exec_suffix(norm_tok.rsplit("/", 1)[-1])
            basename_hyphen = basename.replace("_", "-")
            normalized_argv.append(norm_tok)

            for cmd in policy.blocked_cli_commands:
                cmd_hyphen = cmd.replace("_", "-")
                if (
                    cmd in norm_tok
                    or cmd_hyphen in hyphen_tok
                    or basename == cmd
                    or basename_hyphen == cmd_hyphen
                ):
                    cli_blocked = True
                    break

            for flag in policy.blocked_flags:
                flag_hyphen = flag.replace("_", "-")
                if flag in norm_tok or flag_hyphen in hyphen_tok:
                    flag_blocked = True
                    break

            if not flag_blocked and _matches_abbrev_double_dash_flag(hyphen_tok, policy):
                flag_blocked = True

            for bm in _match_blocked_models(norm_tok, policy):
                quarantined_models.add(bm)

        if normalized_argv:
            joined_space = _collapse_whitespace(" ".join(normalized_argv))
            joined_hyphen = joined_space.replace("_", "-")
            if not cli_blocked:
                for cmd in policy.blocked_cli_commands:
                    if cmd in joined_space or cmd.replace("_", "-") in joined_hyphen:
                        cli_blocked = True
                        break
            if not cli_blocked and _matches_from_import_cli(joined_space, policy):
                cli_blocked = True
            if not flag_blocked:
                for flag in policy.blocked_flags:
                    if flag in joined_space or flag.replace("_", "-") in joined_hyphen:
                        flag_blocked = True
                        break
            if not flag_blocked and _matches_embedded_abbrev_flags(joined_hyphen, policy):
                flag_blocked = True
            if not flag_blocked and _matches_kv_flag_expression(joined_space, policy):
                flag_blocked = True

    if cli_blocked:
        reasons.append("LASTKV_PATCH_VLLM_CLI_BLOCKED")
    if flag_blocked:
        reasons.append("TRUST_REMOTE_CODE_BLOCKED")

    # 4. Explicit model_id provenance quarantine
    if model_id is not None:
        if (
            not isinstance(model_id, str)
            or not model_id.strip()
            or len(model_id) > MAX_METADATA_LEN
            or _has_obfuscation_or_control(model_id)
        ):
            reasons.append("INVALID_MODEL_ID")
        else:
            try:
                decoded_model = _decode_strict_fixed_point(model_id)
            except ValueError:
                reasons.append("INVALID_MODEL_ID")
            else:
                if not decoded_model.strip():
                    reasons.append("INVALID_MODEL_ID")
                else:
                    for bm in _match_blocked_models(decoded_model, policy):
                        quarantined_models.add(bm)

    for bm in sorted(quarantined_models):
        reasons.append(f"BLOCKED_MODEL_QUARANTINED:{bm}")

    # 5. 4-axis SPDX license provenance firewall
    if spdx_license is not None:
        _evaluate_spdx_license(spdx_license, policy, reasons)

    # 6. site-packages tampering markers
    if isinstance(site_packages_markers, (str, bytes, bytearray)) or not isinstance(
        site_packages_markers, Sequence
    ):
        reasons.append("INVALID_SITE_PACKAGES_MARKERS")
    elif len(site_packages_markers) > MAX_MARKER_ITEMS:
        reasons.append("SITE_PACKAGES_MARKERS_TOO_LARGE")
    else:
        for marker in site_packages_markers:
            if not isinstance(marker, str) or len(marker) > MAX_TOKEN_LEN:
                reasons.append("INVALID_SITE_PACKAGES_MARKER")
                continue
            if _has_obfuscation_or_control(marker):
                reasons.append("OBFUSCATED_SITE_PACKAGES_MARKER")
                continue
            try:
                decoded_m = _decode_strict_fixed_point(marker)
            except ValueError as exc:
                if "excessive nested encoding" in str(exc):
                    reasons.append("EXCESSIVE_ENCODING_DEPTH_BLOCKED")
                else:
                    reasons.append("OBFUSCATED_SITE_PACKAGES_MARKER")
                continue
            low_m = decoded_m.replace("\\", "/").lower()
            if any(low_m.endswith(suf) or suf in low_m for suf in TAMPERED_SITE_PACKAGES_SUFFIXES) or any(
                fname in low_m for fname in TAMPERED_SITE_PACKAGES_FILES
            ):
                reasons.append(f"TAMPERED_SITE_PACKAGES_DETECTED:{_sanitize_reason_token(marker)}")

    # 7. GPU SM architecture and KV cache dtype gate
    sm_num: int | None = None
    norm_sm = ""
    if not isinstance(gpu_sm, str) or len(gpu_sm) > MAX_METADATA_LEN or _has_obfuscation_or_control(gpu_sm):
        reasons.append("INVALID_GPU_SM")
    else:
        norm_sm = gpu_sm.strip().lower()
        sm_match = _GPU_SM_RE.fullmatch(norm_sm)
        if not sm_match:
            reasons.append(f"INVALID_GPU_SM:{_sanitize_reason_token(gpu_sm)}")
        else:
            sm_num = int(sm_match.group(1))

    if not isinstance(kv_dtype, str) or len(kv_dtype) > MAX_METADATA_LEN or _has_obfuscation_or_control(kv_dtype):
        reasons.append("UNSUPPORTED_KV_DTYPE:invalid")
    else:
        norm_dtype = kv_dtype.strip().lower()
        if norm_dtype in UNSUPPORTED_SM86_KV_DTYPES:
            if sm_num is None or sm_num <= 89:
                reasons.append(f"UNSUPPORTED_KV_DTYPE_ON_SM86:{norm_dtype}")
            elif sm_num < 100 and norm_dtype in FP4_KV_DTYPES:
                reasons.append(f"UNSUPPORTED_KV_DTYPE_ON_SM:{norm_dtype}:{norm_sm}")
        elif norm_dtype not in ALLOWED_KV_DTYPES:
            reasons.append(f"UNSUPPORTED_KV_DTYPE:{_sanitize_reason_token(norm_dtype)}")

    # 8. Dual GPU VRAM + Host CPU PLE-embedding RAM accounting
    numeric_fields = (
        ("gpu_weights_mib", gpu_weights_mib),
        ("donor_kv_mib", donor_kv_mib),
        ("tile_scratch_mib", tile_scratch_mib),
        ("cuda_context_mib", cuda_context_mib),
    )
    parsed_vram: dict[str, float] = {}
    for fname, fval in numeric_fields:
        try:
            parsed_vram[fname] = strict_float(fval, name=fname, min_value=0.0, max_value=1e9)
        except ValueError:
            reasons.append(f"INVALID_NUMERIC_INPUT:{fname}")

    total_vram_mib: float | None = None
    if len(parsed_vram) == len(numeric_fields):
        raw_vram = (
            parsed_vram["gpu_weights_mib"]
            + parsed_vram["donor_kv_mib"]
            + parsed_vram["tile_scratch_mib"]
            + parsed_vram["cuda_context_mib"]
        )
        total_vram_mib = round(raw_vram, 2)
        if not math.isfinite(raw_vram) or raw_vram > VRAM_BUDGET_MIB:
            reasons.append(f"VRAM_BUDGET_EXCEEDED:{total_vram_mib}>{VRAM_BUDGET_MIB}")

    cpu_ple_val: float | None = None
    try:
        cpu_ple_val = strict_float(cpu_ngram_ple_mib, name="cpu_ngram_ple_mib", min_value=0.0, max_value=1e9)
    except ValueError:
        reasons.append("INVALID_NUMERIC_INPUT:cpu_ngram_ple_mib")
    else:
        if cpu_ple_val > CPU_RAM_BUDGET_MIB:
            reasons.append(f"CPU_PLE_NGRAM_RAM_EXCEEDED:{cpu_ple_val}>{CPU_RAM_BUDGET_MIB}")

    # 9. Thermal safety envelope
    thermal_state = "unknown"
    try:
        temp_val = strict_float(gpu_temp_c, name="gpu_temp_c", min_value=-50.0, max_value=200.0)
    except ValueError:
        reasons.append("INVALID_NUMERIC_INPUT:gpu_temp_c")
    else:
        if temp_val >= THERMAL_ABORT_C:
            reasons.append(f"THERMAL_ABORT:{temp_val}C")
        thermal_state = "pause" if temp_val >= THERMAL_PAUSE_C else "run"

    return {
        "admitted": len(reasons) == 0,
        "app_version": APP_VERSION,
        "app_version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "total_vram_mib": total_vram_mib,
        "cpu_ngram_ple_mib": cpu_ple_val,
        "thermal_state": thermal_state,
        "reasons": reasons,
    }
