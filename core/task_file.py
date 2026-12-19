#!/usr/bin/env python3
"""
task_file.py - Safe, secret-free JSON task-file loader (stdlib-only, zero PyYAML).

Rejects symlinks, FIFOs, oversized files (via core/safe_fs.py), non-finite JSON numbers,
secret/bypass keys (`api_key`, `password`, `token`, `secret`, `confirm_risky`, ...),
and `max_steps` outside `1..100`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.safe_fs import read_regular_file

MAX_TASK_FILE_BYTES = 262_144
MAX_STEPS_UPPER_BOUND = 100

_FORBIDDEN_TASK_KEYS: frozenset[str] = frozenset({
    "api_key",
    "apikey",
    "password",
    "passwd",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
    "private_key",
    "signing_priv_pem",
    "confirm_risky",
    "skip_risk_gate",
    "bypass_risk",
    "bypass_risk_gate",
    "force_approve",
    "auto_approve_risky",
})


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected in task file: {token}")


def _scan_forbidden_keys(obj: Any, where: str, *, _depth: int = 0) -> None:
    if _depth > 24:
        raise ValueError(f"Task file exceeds maximum nesting depth at {where}")
    if isinstance(obj, dict):
        for raw_k, raw_v in obj.items():
            norm_k = str(raw_k).strip().lower()
            if norm_k in _FORBIDDEN_TASK_KEYS:
                raise ValueError(f"Forbidden key '{norm_k}' rejected in task file at {where}")
            _scan_forbidden_keys(raw_v, f"{where}.{norm_k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_keys(item, f"{where}[{idx}]", _depth=_depth + 1)


def load_task_file(path: str | Path) -> dict[str, Any]:
    """Load and validate a secret-free JSON task file using safe regular-file reads."""
    target = Path(path)
    if target.suffix.lower() not in (".json",):
        raise ValueError(f"Unsupported task file extension '{target.suffix}'; only .json is supported")
    raw = read_regular_file(target, limit=MAX_TASK_FILE_BYTES)
    if raw is None:
        raise FileNotFoundError(f"Task file missing or not a regular file: {target}")
    doc = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite)
    if not isinstance(doc, dict):
        raise ValueError("Task file root must be a JSON object")
    _scan_forbidden_keys(doc, "task")
    if "max_steps" in doc:
        ms = doc["max_steps"]
        if isinstance(ms, bool) or not isinstance(ms, int) or not (1 <= ms <= MAX_STEPS_UPPER_BOUND):
            raise ValueError(f"max_steps must be an integer in 1..{MAX_STEPS_UPPER_BOUND}")
    return doc
