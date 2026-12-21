"""Post-timeout fingerprint reconciliation and process-group reaping."""

from __future__ import annotations

import os
import signal
from typing import Any, Callable


def fingerprint_desktop(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "root_id": state.get("root_id"),
        "root_generation": state.get("root_generation"),
        "resource_epoch": state.get("resource_epoch"),
        "bounds": state.get("bounds"),
        "focus_owner": state.get("focus_owner"),
    }


def reconcile_after_timeout(
    *,
    surface: str,
    pre: dict[str, Any],
    live: dict[str, Any],
    mutating: bool,
    readonly_retry_fn: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if pre == live:
        if not mutating and readonly_retry_fn is not None:
            retried = readonly_retry_fn()
            return {"ok": True, "status": "READONLY_RETRIED", "result": retried}
        return {"ok": True, "status": "UNCHANGED"}
    if mutating:
        return {
            "ok": False,
            "status": "UNCERTAIN_RECONCILE_REQUIRED",
            "latch": "UNKNOWN_NO_RETRY",
            "invalidate_reviewing": True,
            "surface": surface,
        }
    return {"ok": False, "status": "READONLY_STATE_DRIFT", "surface": surface}


def reap_process_group(pid: int, *, grace_s: float = 0.2) -> dict[str, Any]:
    pgid = os.getpgid(pid)
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return {"ok": True, "children_reaped": True, "pgid": pgid}
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    deadline = __import__("time").monotonic() + max(0.0, float(grace_s))
    while __import__("time").monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return {"ok": True, "children_reaped": True, "pgid": pgid, "grace_s": grace_s}
        __import__("time").sleep(0.01)
    try:
        os.killpg(pgid, 0)
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return {"ok": True, "children_reaped": True, "pgid": pgid, "grace_s": grace_s}


def browser_miss() -> dict[str, Any]:
    return {"ok": True, "present": False, "http_status": 200}
