#!/usr/bin/env python3
"""
task_file.py - Safe, secret-free JSON task-file loader (stdlib-only, zero PyYAML).

Rejects symlinks, FIFOs, oversized files (via core/safe_fs.py), duplicate JSON keys,
non-finite JSON numbers, invisible/camelCase/hyphenated secret or bypass keys
(`api_key`, `password`, `token`, `secret`, `authorization`, `cookie`, `confirm_risky`, ...),
and `max_steps` outside `1..100` anywhere in the payload.
"""

from __future__ import annotations

import json
import stat
import unicodedata
from pathlib import Path
from typing import Any

from core.audit_log import _AUDIT_SECRET_KEY_RE, _norm_key_snake
from core.risk_gate import _BYPASS_FLAGS, _strip_invisible
from core.safe_fs import read_regular_file

MAX_TASK_FILE_BYTES = 262_144
MAX_STEPS_UPPER_BOUND = 100

_EXTRA_FORBIDDEN_SNAKE_KEYS: frozenset[str] = frozenset({
    "signing_priv_pem",
    "e2ee_master_key",
    "session_secret",
}) | _BYPASS_FLAGS


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected in task file: {token}")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' rejected in task file")
        out[k] = v
    return out


def _normalize_key(raw_k: Any) -> str:
    clean_k = _strip_invisible(unicodedata.normalize("NFKC", str(raw_k))).strip()
    return _norm_key_snake(clean_k)


def _scan_task_obj(obj: Any, where: str, *, _depth: int = 0) -> None:
    if _depth > 24:
        raise ValueError(f"Task file exceeds maximum nesting depth at {where}")
    if isinstance(obj, dict):
        for raw_k, raw_v in obj.items():
            snake_k = _normalize_key(raw_k)
            if snake_k in _EXTRA_FORBIDDEN_SNAKE_KEYS or _AUDIT_SECRET_KEY_RE.search(snake_k):
                raise ValueError(f"Forbidden key '{snake_k}' rejected in task file at {where}")
            if snake_k == "max_steps":
                if isinstance(raw_v, bool) or not isinstance(raw_v, int) or not (1 <= raw_v <= MAX_STEPS_UPPER_BOUND):
                    raise ValueError(f"max_steps must be an integer in 1..{MAX_STEPS_UPPER_BOUND} at {where}")
            _scan_task_obj(raw_v, f"{where}.{snake_k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_task_obj(item, f"{where}[{idx}]", _depth=_depth + 1)


def parse_json_strict_bytes(raw: bytes, *, allow_list_root: bool = False) -> Any:
    """Decode UTF-8 JSON strictly (no duplicate keys, no non-finite constants)."""
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_non_finite,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
    except (UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"Malformed JSON task file: {exc}") from exc
    if allow_list_root:
        if not isinstance(doc, (dict, list)):
            raise ValueError("JSON root must be an object or array")
    elif not isinstance(doc, dict):
        raise ValueError("Task file root must be a JSON object")
    return doc


def reject_bypass_flags(obj: Any, where: str = "payload", *, _depth: int = 0) -> None:
    """Recursively reject approval-bypass flags anywhere in `obj`."""
    if _depth > 24:
        raise ValueError(f"Payload exceeds maximum nesting depth at {where}")
    if isinstance(obj, dict):
        for raw_k, raw_v in obj.items():
            snake_k = _normalize_key(raw_k)
            if snake_k in _BYPASS_FLAGS:
                raise ValueError(f"Forbidden bypass flag '{snake_k}' rejected at {where}")
            reject_bypass_flags(raw_v, f"{where}.{snake_k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            reject_bypass_flags(item, f"{where}[{idx}]", _depth=_depth + 1)


def scan_task_payload(obj: Any, where: str = "task") -> None:
    """Recursively reject secret keys, bypass flags, and invalid max_steps."""
    _scan_task_obj(obj, where)


def scan_bundle_payload(doc: dict[str, Any], where: str = "bundle") -> None:
    """Scan a full bundle or lease document for secret keys, bypass flags, and invalid max_steps.

    Excludes only the verified string header key ``envelope_v3.session_id`` so signed
    ``ChaosEnvelope v3`` headers pass while all other ``envelope_v3`` fields remain scanned.
    """
    reject_bypass_flags(doc, where)
    env = doc.get("envelope_v3")
    if isinstance(env, dict):
        filtered = dict(doc)
        filtered["envelope_v3"] = {
            k: v for k, v in env.items() if not (k == "session_id" and isinstance(v, str))
        }
    else:
        filtered = doc
    scan_task_payload(filtered, where)


def load_task_file(path: str | Path) -> dict[str, Any]:
    """Load and validate a secret-free JSON task file using safe regular-file reads."""
    target = Path(path)
    if target.suffix.lower() != ".json":
        raise ValueError(f"Unsupported task file extension '{target.suffix}'; only .json is supported")
    try:
        st = target.lstat()
    except FileNotFoundError:
        raise
    if stat.S_ISREG(st.st_mode) and st.st_size > MAX_TASK_FILE_BYTES:
        raise ValueError(f"Task file exceeds maximum size ({MAX_TASK_FILE_BYTES} bytes): {target}")
    raw = read_regular_file(target, limit=MAX_TASK_FILE_BYTES)
    if raw is None:
        raise FileNotFoundError(f"Task file missing or not a regular file: {target}")
    doc = parse_json_strict_bytes(raw)
    scan_task_payload(doc, "task")
    return doc
