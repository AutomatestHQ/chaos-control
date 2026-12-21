"""Publish the mobile streaming lease Terminal already reads.

Terminal's StreamingLeaseLiveSource reads CHAOSTERM_STREAMING_LEASE_STATUS_FILE
(4 KiB, no symlink follows) for expires_at_ms or remainingTtlMs and denial_layer.
An unset path is a no-op. Failures never abort the session.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

ENV_STATUS_FILE = "CHAOSTERM_STREAMING_LEASE_STATUS_FILE"
MAX_STATUS_BYTES = 4096
DENIAL_LAYERS = frozenset({"", "PERIMETER_TRANSPORT", "LEASE_POLICY", "CONTENT_SCANNER"})


def status_path(env: dict[str, str] | None = None) -> Path | None:
    raw = (env if env is not None else os.environ).get(ENV_STATUS_FILE, "")
    text = str(raw or "").strip()
    if not text:
        return None
    return Path(text)


def normalize_denial(layer: object) -> str:
    text = str(layer or "").strip()
    return text if text in DENIAL_LAYERS else ""


def publish(
    expires_at_ms: int,
    denial_layer: object = "",
    *,
    now_ms: int,
    env: dict[str, str] | None = None,
) -> bool:
    """Write a secret-free snapshot. Returns False when there is nothing to write."""
    path = status_path(env)
    if path is None:
        return False
    if isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int):
        return False
    try:
        if _blocked(path):
            return False
        remaining = max(0, int(expires_at_ms) - int(now_ms))
        payload = {
            "expires_at_ms": int(expires_at_ms),
            "remainingTtlMs": remaining,
            "denial_layer": normalize_denial(denial_layer),
        }
        _atomic_write(path, payload)
        return True
    except (OSError, TypeError, ValueError):
        return False


def clear(*, env: dict[str, str] | None = None) -> bool:
    """Remove the status path. A symlink is unlinked and its target is left alone."""
    path = status_path(env)
    if path is None:
        return False
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
        return True
    except OSError:
        return False


def _blocked(path: Path) -> bool:
    parent = path.parent
    if parent.is_symlink():
        return True
    if path.is_symlink():
        return True
    return False


def _atomic_write(path: Path, payload: dict[str, object]) -> None:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_STATUS_BYTES:
        raise OSError("streaming lease status exceeds 4 KiB")
    parent = path.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if parent.is_symlink() or path.is_symlink():
        raise OSError("refusing symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp = parent / f".{path.name}.{os.getpid()}.tmp"
    fd = os.open(tmp, flags, 0o600)
    try:
        os.write(fd, body)
        os.fsync(fd)
    except OSError:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    try:
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
