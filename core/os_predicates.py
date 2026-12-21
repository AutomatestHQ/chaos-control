"""Zero-CUDA OsPredicate verifier for ChaosControl desktop motor actions."""

from __future__ import annotations

import hashlib
import time
from typing import Any, Callable

PREDICATE_NAMES: tuple[str, ...] = (
    "FocusChanged",
    "WindowTitleChanged",
    "A11yTreeDigestChanged",
    "CaretOrSelectionChanged",
    "RoiPixelChanged",
)


def _digest(payload: Any) -> str:
    raw = repr(payload).encode("utf-8", errors="replace")
    return hashlib.blake2b(raw, digest_size=16).hexdigest()


def evaluate_predicate(name: str, before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one OsPredicate against mockable OS snapshots. Zero CUDA."""
    started = time.perf_counter()
    if name not in PREDICATE_NAMES:
        raise ValueError(f"Unknown OsPredicate: {name}")
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise TypeError("OsPredicate snapshots must be dicts")

    if name == "FocusChanged":
        changed = before.get("focus_owner") != after.get("focus_owner")
    elif name == "WindowTitleChanged":
        changed = before.get("window_title") != after.get("window_title")
    elif name == "A11yTreeDigestChanged":
        changed = _digest(before.get("a11y_tree")) != _digest(after.get("a11y_tree"))
    elif name == "CaretOrSelectionChanged":
        changed = (
            before.get("caret") != after.get("caret")
            or before.get("selection") != after.get("selection")
        )
    else:
        changed = _digest(before.get("roi_pixels")) != _digest(after.get("roi_pixels"))

    elapsed_us = (time.perf_counter() - started) * 1_000_000.0
    return {
        "ok": True,
        "predicate": name,
        "changed": bool(changed),
        "elapsed_us": elapsed_us,
        "cuda": False,
        "vram_mib": 0,
    }


def verify_action_witness(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    required: tuple[str, ...] = PREDICATE_NAMES,
    witness_fn: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Require at least one state-transition witness after a healed or motor step."""
    if witness_fn is not None:
        witnessed = witness_fn(before, after)
        if not isinstance(witnessed, dict) or not witnessed.get("ok"):
            return {"ok": False, "error_code": "WITNESS_REJECTED", "witness": witnessed}
        return {"ok": True, "witness": witnessed}

    results = [evaluate_predicate(name, before, after) for name in required]
    changed = [row for row in results if row["changed"]]
    if not changed:
        return {
            "ok": False,
            "error_code": "OS_PREDICATE_WITNESS_MISSING",
            "results": results,
        }
    return {"ok": True, "results": results, "changed": [row["predicate"] for row in changed]}
