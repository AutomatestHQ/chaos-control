# SPDX-License-Identifier: MIT
"""Wave CMG-CTL-E1: 0 MiB VRAM Tier-0 ChaosEnvelope v3.2 & 3-tier locator synthesizer."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import stat
import sys
from typing import Dict, List, Mapping, Sequence
import unicodedata

from core._ctl3_hardening import (
    assert_confined_regular_file,
    has_cf_or_control_char,
    has_raw_traversal_segment,
    scrub_common_secrets_and_pii,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
MAX_CARTRIDGE_BYTES = 1_048_576
ADR003_MIN_SWIPE_PX = 120
ADR003_MIN_SWIPE_MS = 180
DEFAULT_EXCLUDE_PACKAGES = frozenset(
    {"com.android.banking", "com.password.vault", "org.signal.securesms"}
)
ALLOWED_TIER0_ACTIONS = frozenset({"tap", "double_tap", "long_press", "swipe", "type_text", "scroll", "focus"})

_POINTER_REF_RE = re.compile(r"^@n([1-9][0-9]*)$")
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_DARWIN_SYSTEM_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    return stat.S_ISLNK(st.st_mode) or is_reparse


def _stat_size_via_dirfd_nofollow(base_dir: Path, rel_parts: tuple[str, ...]) -> int:
    """Walk POSIX directories via dir_fd + O_DIRECTORY|O_NOFOLLOW and fstat leaf_fd atomically."""
    if not rel_parts:
        raise ValueError("Invalid .cmg1 cartridge path")
    dir_fd: int | None = None
    leaf_fd: int | None = None
    try:
        dir_fd = os.open(os.fspath(base_dir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        cur = base_dir
        for seg in rel_parts[:-1]:
            cur = cur / seg
            seg_flags = os.O_RDONLY | _O_DIRECTORY
            if not (sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS):
                seg_flags |= _O_NOFOLLOW
            next_fd = os.open(seg, seg_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        leaf_fd = os.open(rel_parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size >= MAX_CARTRIDGE_BYTES:
            raise ValueError("Invalid or oversized .cmg1 cartridge")
        return int(st.st_size)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Symlink rejected in .cmg1 cartridge path: {base_dir}") from exc
        raise
    finally:
        if leaf_fd is not None:
            os.close(leaf_fd)
        if dir_fd is not None:
            os.close(dir_fd)


def verify_cartridge_nofollow(path: str | Path, *, allowed_root: str | Path | None = None) -> int:
    """Verify a .cmg1 cartridge is a regular, non-symlinked file strictly under 1 MiB."""
    raw_path = os.fspath(path)
    if has_raw_traversal_segment(raw_path):
        raise ValueError("Path traversal segment '..' rejected for .cmg1 cartridge")

    use_posix_dirfd = os.name == "posix" and bool(_O_NOFOLLOW) and (os.open in os.supports_dir_fd)

    if allowed_root is not None:
        confined = assert_confined_regular_file(allowed_root, raw_path)
        if use_posix_dirfd:
            real_root = Path(os.path.realpath(os.path.abspath(os.fspath(allowed_root))))
            rel_parts = confined.relative_to(real_root).parts
            return _stat_size_via_dirfd_nofollow(real_root, rel_parts)
        target_str = os.fspath(confined)
    else:
        abs_path = Path(os.path.abspath(raw_path))
        if use_posix_dirfd and abs_path.anchor:
            rel_parts = abs_path.parts[1:]
            return _stat_size_via_dirfd_nofollow(Path(abs_path.anchor), rel_parts)
        cur = Path(abs_path.anchor) if abs_path.anchor else Path(".")
        for seg in abs_path.parts[1 if abs_path.anchor else 0 :]:
            cur = cur / seg
            if sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS:
                continue
            if _is_symlink_or_reparse(cur):
                raise ValueError(f"Symlink rejected in .cmg1 cartridge path: {cur}")
        target_str = os.fspath(abs_path)

    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(target_str, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Symlink rejected in .cmg1 cartridge path: {target_str}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size >= MAX_CARTRIDGE_BYTES:
            raise ValueError("Invalid or oversized .cmg1 cartridge")
        return int(st.st_size)
    finally:
        os.close(fd)


def _has_cc_or_surrogate(text: str) -> bool:
    for ch in text:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or unicodedata.category(ch) in ("Cc", "Cs"):
            return True
    return False


def _normalize_pkg(raw: object) -> str:
    cleaned, _, _ = strip_cf_and_bidi(str(raw or ""))
    norm = unicodedata.normalize("NFKC", cleaned)
    stripped = "".join(
        ch for ch in norm if ord(ch) >= 0x20 and ord(ch) != 0x7F and unicodedata.category(ch) not in ("Cc", "Cs")
    )
    return stripped.strip().lower()


def scrub_excluded_packages(
    nodes: Sequence[Mapping[str, object]],
    exclude: frozenset[str] = DEFAULT_EXCLUDE_PACKAGES,
) -> List[Dict[str, object]]:
    """Strip PII-sensitive app nodes and scrub leaked secrets before pointer-copy UI grounding."""
    if isinstance(nodes, (str, bytes)) or not isinstance(nodes, Sequence):
        raise ValueError("nodes must be a sequence of mappings")
    if isinstance(exclude, (str, bytes)):
        raise ValueError("exclude must be a collection of package names")
    norm_exclude = {_normalize_pkg(pkg) for pkg in exclude if _normalize_pkg(pkg)}

    clean: List[Dict[str, object]] = []
    for n in nodes:
        if not isinstance(n, Mapping):
            raise ValueError("each UI node must be a mapping")
        raw_pkg = n.get("package", "")
        if isinstance(raw_pkg, str) and _has_cc_or_surrogate(raw_pkg):
            continue
        pkg = _normalize_pkg(raw_pkg)
        if pkg and any(pkg == ex or pkg.startswith(f"{ex}.") for ex in norm_exclude):
            continue
        sanitized: Dict[str, object] = {}
        for k, v in n.items():
            if isinstance(v, str) and k in ("text", "contentDesc", "label"):
                sanitized[k] = scrub_common_secrets_and_pii(
                    v,
                    redact_emails=True,
                    redact_phones=True,
                    redact_cookies=True,
                    redact_oauth_params=True,
                    redact_kv_secrets=True,
                )
            else:
                sanitized[k] = v
        clean.append(sanitized)
    return clean


def resolve_pointer_node(ref: str, ui_tree: Sequence[Mapping[str, object]]) -> Mapping[str, object]:
    """Resolve @n1..@nK pointer-copy symbol against scrubbed UI tree."""
    if not isinstance(ref, str) or has_cf_or_control_char(ref):
        raise ValueError(f"Invalid UI pointer reference: {ref!r}")
    match = _POINTER_REF_RE.fullmatch(ref)
    if not match:
        raise ValueError(f"Invalid UI pointer reference: {ref}")
    if isinstance(ui_tree, (str, bytes)) or not isinstance(ui_tree, Sequence):
        raise ValueError("ui_tree must be a sequence of mappings")
    idx = strict_int(int(match.group(1)), name="pointer_index", min_value=1) - 1
    if idx < 0 or idx >= len(ui_tree):
        raise IndexError(f"Pointer {ref} out of bounds")
    return ui_tree[idx]


def synthesize_locator_tiers(node: Mapping[str, object]) -> Dict[str, object]:
    """Emit strict 3-tier fallback: tier1_a11y -> tier2_oculix -> tier3_norm_coords."""
    if not isinstance(node, Mapping):
        raise ValueError("node must be a mapping")
    norm_x = strict_float(node.get("normX", 0.5), name="normX", min_value=0.0, max_value=1.0)
    norm_y = strict_float(node.get("normY", 0.5), name="normY", min_value=0.0, max_value=1.0)
    return {
        "tier1_a11y": {
            "resourceId": str(node.get("resourceId", "")),
            "contentDesc": str(node.get("contentDesc", "")),
        },
        "tier2_oculix": {
            "label": str(node.get("label", node.get("text", ""))),
            "anchor": "visual_crop",
        },
        "tier3_norm_coords": {"x": norm_x, "y": norm_y},
    }


def synthesize_envelope_v32(
    action: str,
    pointer_ref: str,
    ui_tree: Sequence[Mapping[str, object]],
    entropy_bits: float,
    tau_bits: float = 1.50,
    swipe_px: int = 0,
    swipe_ms: int = 0,
    *,
    approvals_requested: int = 0,
) -> Dict[str, object]:
    """Emit ChaosEnvelope v3.2 step or escalate on H > tau."""
    if not isinstance(action, str) or has_cf_or_control_char(action):
        raise ValueError("action must be a valid string")
    clean_action = action.strip().lower()
    if clean_action not in ALLOWED_TIER0_ACTIONS:
        raise ValueError(f"Unsupported Tier-0 action: {action!r}")

    strict_int(approvals_requested, name="approvals_requested", min_value=0, max_value=MAX_APPROVALS)
    entropy = strict_float(entropy_bits, name="entropy_bits", min_value=0.0)
    tau = strict_float(tau_bits, name="tau_bits", min_value=0.0)
    px = strict_int(swipe_px, name="swipe_px", min_value=0)
    ms = strict_int(swipe_ms, name="swipe_ms", min_value=0)

    if entropy > tau:
        return {
            "schema": "chaos-envelope/v3.2",
            "status": "ESCALATE",
            "target_model": "Dexter-1-0.8B/Qwen3-VL-2B",
            "reason": "entropy_above_tau",
            "entropy_bits": round(entropy, 4),
            "app_version": APP_VERSION,
            "version_code": APP_VERSION_CODE,
            "max_approvals": MAX_APPROVALS,
            "vram_mib": 0,
        }
    if clean_action == "swipe":
        if px < ADR003_MIN_SWIPE_PX or ms < ADR003_MIN_SWIPE_MS:
            raise ValueError("ADR-003 swipe floor violated (>=120px, >=180ms)")
    scrubbed = scrub_excluded_packages(ui_tree)
    node = resolve_pointer_node(pointer_ref, scrubbed)
    return {
        "schema": "chaos-envelope/v3.2",
        "status": "OK",
        "action": clean_action,
        "pointer": pointer_ref,
        "locator_tiers": synthesize_locator_tiers(node),
        "app_version": APP_VERSION,
        "version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "vram_mib": 0,
    }
