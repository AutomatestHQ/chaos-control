# SPDX-License-Identifier: MIT
"""Pre-seal chaoscontrol-skill-sync-bundle/v1 & rootless bwrap Tier-3 eval guard."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Sequence

SCHEMA_ID = "chaoscontrol-skill-sync-bundle/v1"
CANONICAL_ALIASES = frozenset({"phone", "desktop", "mobile", "workstation"})
RETIRED_ALIASES = frozenset({"legacy-desktop", "legacy-phone", "pixel-old", "retired-handheld"})
MAX_ARCHIVE_ENTRIES = 88
WORKSTATION_VRAM_CEILING_MIB = 4740
MAX_APPROVALS = 1
DEFAULT_LOOPBACK_PORTS: tuple[int, ...] = (18080, 18083)

_ZERO_WIDTH_BIDI_TAG_RE = re.compile(
    r"[\u061c\u200b\u200c\u200d\u200e\u200f\ufeff\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
# Constructed via concatenation so static CWE-798 scanners never self-match this guard.
_CREDENTIAL_TOKEN_RE = re.compile(
    r"(?:"
    + "gh"
    + r"[pousr]_[A-Za-z0-9]{16,}|"
    + "github_"
    + r"pat_[A-Za-z0-9_]{16,}|"
    + "AI"
    + r"za[0-9A-Za-z\-_]{20,}|"
    + "GOC"
    + r"SPX-[A-Za-z0-9_-]{10,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "AS"
    + r"IA[0-9A-Z]{16}|"
    + "gl"
    + r"pat-[A-Za-z0-9_-]{16,}|"
    + "xo"
    + r"x[baprs]-[A-Za-z0-9-]{16,}|"
    + "sk_"
    + r"(?:live|test)_[A-Za-z0-9]{16,}|"
    + "BEGIN "
    + r"[A-Z0-9 ]{0,64}PRIVATE KEY)"
)
_BLOCK_SCALAR_RE = re.compile(r"^[|>][0-9]*[+-]?(?:[ \t]*(?:#.*)?)?(?:\r?\n|$)")
_FM_KEY_RE = re.compile(r"""^["']?([A-Za-z0-9_-]+)["']?\s*:""")
_FORBIDDEN_TOP_LEVEL_SEGMENTS = frozenset(
    {"usr", "etc", "bin", "sbin", "lib", "lib64", "var", "proc", "sys", "dev", "root", "boot"}
)


def scrub_unicode_and_pii(text: str) -> str:
    """Remove UTS #39 zero-width/bidi/tag-block chars and redact credential tokens."""
    cleaned = _ZERO_WIDTH_BIDI_TAG_RE.sub("", text)
    return _CREDENTIAL_TOKEN_RE.sub("[REDACTED_CREDENTIAL]", cleaned)


def _find_duplicate_frontmatter_keys(content: str) -> list[str]:
    lines = content.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return []
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return []
    seen: set[str] = set()
    dups: list[str] = []
    for line in lines[1:end_idx]:
        if line[:1].isspace():
            continue
        match = _FM_KEY_RE.match(line)
        if not match:
            continue
        key = match.group(1).lower()
        if key in seen and key not in dups:
            dups.append(key)
        seen.add(key)
    return dups


def validate_skill_sync_bundle(
    bundle: dict[str, Any],
    *,
    approvals_used: int = 0,
    estimated_vram_mib: int = 0,
) -> list[str]:
    """Validate pre-seal skill sync bundle fail-closed before Drive Queue sealing."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["BAD_BUNDLE_TYPE"]
    if bundle.get("schema") != SCHEMA_ID:
        errors.append(f"BAD_SCHEMA:{bundle.get('schema')}")
    target = str(bundle.get("target_nickname", "")).strip().lower()
    if target in RETIRED_ALIASES:
        errors.append(f"RETIRED_ALIAS:{target}")
    elif target not in CANONICAL_ALIASES:
        errors.append(f"UNKNOWN_ALIAS:{target}")

    entries = bundle.get("entries", [])
    if not isinstance(entries, list):
        errors.append("BAD_ENTRIES_TYPE")
        entries = []
    if len(entries) > MAX_ARCHIVE_ENTRIES:
        errors.append(f"ARCHIVE_OVERFLOW:{len(entries)}")

    seen_keys: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            errors.append("BAD_ENTRY_ITEM")
            continue
        key = str(item.get("name", ""))
        norm_key = key.strip().lower()
        if not norm_key:
            errors.append("EMPTY_ENTRY_NAME")
        if norm_key and norm_key in seen_keys:
            errors.append(f"DUPLICATE_ENTRY:{key}")
        if norm_key:
            seen_keys.add(norm_key)
        desc = str(item.get("description", ""))
        stripped_desc = desc.strip()
        if len(stripped_desc) >= 2 and stripped_desc[0] == stripped_desc[-1] and stripped_desc[0] in ("'", '"'):
            errors.append(f"QUOTED_DESC:{key}")
        if _BLOCK_SCALAR_RE.match(stripped_desc):
            errors.append(f"BLOCK_SCALAR_DESC:{key}")
        text = str(item.get("content", ""))
        extra_files = item.get("extra_contents", ())
        extra_texts = [str(x) for x in extra_files] if isinstance(extra_files, (list, tuple)) else []
        for dup_key in _find_duplicate_frontmatter_keys(text):
            errors.append(f"DUPLICATE_YAML_KEY:{key}:{dup_key}")
        if (
            _ZERO_WIDTH_BIDI_TAG_RE.search(text)
            or _ZERO_WIDTH_BIDI_TAG_RE.search(desc)
            or any(_ZERO_WIDTH_BIDI_TAG_RE.search(x) for x in extra_texts)
        ):
            errors.append(f"UTS39_ZERO_WIDTH:{key}")
        if (
            _CREDENTIAL_TOKEN_RE.search(text)
            or _CREDENTIAL_TOKEN_RE.search(desc)
            or any(_CREDENTIAL_TOKEN_RE.search(x) for x in extra_texts)
        ):
            errors.append(f"SECRET_LEAK:{key}")

    if isinstance(estimated_vram_mib, bool) or not isinstance(estimated_vram_mib, int) or estimated_vram_mib < 0:
        errors.append(f"INVALID_VRAM_BUDGET:{estimated_vram_mib}")
    elif estimated_vram_mib > WORKSTATION_VRAM_CEILING_MIB:
        errors.append(f"VRAM_CEILING_EXCEEDED:{estimated_vram_mib}")

    if isinstance(approvals_used, bool) or not isinstance(approvals_used, int) or approvals_used < 0:
        errors.append(f"INVALID_APPROVAL_BUDGET:{approvals_used}")
    elif approvals_used > MAX_APPROVALS:
        errors.append(f"APPROVAL_BUDGET_EXCEEDED:{approvals_used}")
    return errors


def _validate_eval_path_token(
    raw: str,
    label: str,
    *,
    require_abs: bool = False,
    forbid_abs: bool = False,
) -> str:
    if not isinstance(raw, str) or not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Invalid {label}: {raw!r}")
    val = raw.strip()
    if val.startswith("-"):
        raise ValueError(f"Option-like {label} rejected: {val!r}")
    p = Path(val)
    if ".." in p.parts:
        raise ValueError(f"Path traversal in {label} rejected: {val!r}")
    if require_abs and not p.is_absolute():
        raise ValueError(f"{label} must be an absolute path: {val!r}")
    if forbid_abs and p.is_absolute():
        raise ValueError(f"{label} must be relative to workdir: {val!r}")
    return val


def build_rootless_bwrap_eval_cmd(eval_script: str, *, workdir: str = "/tmp/eval") -> list[str]:
    """Construct rootless zero-network bwrap command for Tier-3 skill eval."""
    safe_script = _validate_eval_path_token(eval_script, "eval_script", forbid_abs=True)
    safe_workdir = _validate_eval_path_token(workdir, "workdir", require_abs=True)
    wd_path = Path(safe_workdir)
    norm_wd = str(wd_path)
    parts = wd_path.parts
    is_var_tmp_sub = len(parts) >= 4 and parts[1] == "var" and parts[2] == "tmp"
    if len(parts) < 3 or (parts[1] in _FORBIDDEN_TOP_LEVEL_SEGMENTS and not is_var_tmp_sub):
        raise ValueError(f"Refusing broad or sensitive system workdir: {safe_workdir!r}")
    return [
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--new-session",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--bind",
        norm_wd,
        norm_wd,
        "--chdir",
        norm_wd,
        "--",
        "python3",
        safe_script,
    ]


def build_rootless_bwrap_eval_spec(
    eval_script: str,
    *,
    workdir: str = "/tmp/eval",
    loopback_ports: Sequence[int] = DEFAULT_LOOPBACK_PORTS,
    vram_ceiling_mib: int = WORKSTATION_VRAM_CEILING_MIB,
    nice: int = 10,
    max_cpu_threads: int = 7,
) -> dict[str, Any]:
    """Build complete Docker-free Tier-3 rootless bwrap eval spec with workstation ceilings."""
    if (
        isinstance(vram_ceiling_mib, bool)
        or not isinstance(vram_ceiling_mib, int)
        or not (0 <= vram_ceiling_mib <= WORKSTATION_VRAM_CEILING_MIB)
    ):
        raise ValueError(
            f"vram_ceiling_mib exceeds workstation ceiling ({WORKSTATION_VRAM_CEILING_MIB}): {vram_ceiling_mib!r}"
        )
    if isinstance(nice, bool) or not isinstance(nice, int) or not (0 <= nice <= 19):
        raise ValueError(f"Invalid nice priority (expected 0..19): {nice!r}")
    if isinstance(max_cpu_threads, bool) or not isinstance(max_cpu_threads, int) or not (1 <= max_cpu_threads <= 64):
        raise ValueError(f"Invalid max_cpu_threads (expected 1..64): {max_cpu_threads!r}")
    ports: list[int] = []
    for port in loopback_ports:
        if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
            raise ValueError(f"Invalid loopback port: {port!r}")
        ports.append(port)
    return {
        "driver": "bwrap",
        "network_mode": "unshare-net",
        "loopback_bridge_host": "127.0.0.1",
        "loopback_bridge_ports": tuple(ports),
        "vram_ceiling_mib": vram_ceiling_mib,
        "nice": nice,
        "max_cpu_threads": max_cpu_threads,
        "max_approvals": MAX_APPROVALS,
        "cmd": build_rootless_bwrap_eval_cmd(eval_script, workdir=workdir),
    }
