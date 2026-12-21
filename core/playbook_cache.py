#!/usr/bin/env python3
"""
playbook_cache.py - Local zero-LLM playbook action cache (#127 / CC-W3).

- sqlite WAL store (file mode 0600) keyed (app_package_or_origin, normalized_route,
  step_intent_sha256) mapping scene_layout_hash -> selector chain. Lookups return
  HIT / MISS / DISABLED; HIT replays with zero model calls.
- Vault-slot firewall: any step referencing `%vault:...%` or a vault slot
  (core.learning_engine vault refs) is cache_policy NEVER: never stored, always DISABLED.
- canonical_window_roots() sorts multi-window roots before hashing (no false churn).
- settle_tree() breaks on the first pair of equal consecutive trees and flags a stuck
  `starting_reveal` animation leash after 1.5 s (injectable clock/sleep).
- resolve_spatial(): below / above / leftOf / rightOf over node bounds.

Pure Python stdlib, zero `input()`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

try:
    from core.learning_engine import _VAULT_SLOT_KEYS
except Exception:  # pragma: no cover - standalone import path
    _VAULT_SLOT_KEYS = frozenset({"vault_ref", "otp_supplier_ref"})

CACHE_HIT = "HIT"
CACHE_MISS = "MISS"
CACHE_DISABLED = "DISABLED"
CACHE_POLICY_NEVER = "NEVER"
CACHE_POLICY_ALLOW = "ALLOW"

ANIMATION_LEASH_STUCK = "ANIMATION_LEASH_STUCK"
STARTING_REVEAL_MARKER = "starting_reveal"
LEASH_STUCK_MS = 1500
SETTLE_POLL_MS = 50
SETTLE_TIMEOUT_MS = 3000

_VAULT_TOKEN_RE = re.compile(r"%vault:[^%\s]+%", re.IGNORECASE)
_VAULT_STEP_KEYS = frozenset(_VAULT_SLOT_KEYS) | {"vault_slot", "vault_slots"}
_VOLATILE_KEYS = frozenset({"text", "value", "content_desc", "timestamp", "ts_ms", "focused"})


def _canon_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _references_vault(node: Any) -> bool:
    if isinstance(node, dict):
        for key, val in node.items():
            if str(key) in _VAULT_STEP_KEYS and val not in (None, "", [], {}):
                return True
            if _references_vault(val):
                return True
        return False
    if isinstance(node, (list, tuple)):
        return any(_references_vault(v) for v in node)
    if isinstance(node, str):
        return bool(_VAULT_TOKEN_RE.search(node)) or node.startswith("vault:")
    return False


def step_cache_policy(step: dict[str, Any] | None) -> str:
    return CACHE_POLICY_NEVER if _references_vault(step) else CACHE_POLICY_ALLOW


def step_intent_sha256(step: dict[str, Any] | str) -> str:
    intent = step.get("intent", "") if isinstance(step, dict) else step
    norm = " ".join(str(intent or "").lower().split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def normalize_route(route: str) -> str:
    raw = str(route or "").strip()
    parts = urlsplit(raw)
    if parts.scheme and parts.netloc:
        path = parts.path.rstrip("/") or "/"
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}"
    return raw.split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"


def _structural(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _structural(v) for k, v in node.items() if k not in _VOLATILE_KEYS}
    if isinstance(node, list):
        return [_structural(v) for v in node]
    return node


def _root_sort_key(root: Any) -> tuple:
    if not isinstance(root, dict):
        return (1, 0, 0, "", _canon_json(root))
    return (
        0,
        int(root.get("display_id") or 0),
        int(root.get("layer") or root.get("z") or 0),
        str(root.get("window_id") or root.get("package") or ""),
        _canon_json(_structural(root)),
    )


def canonical_window_roots(roots: Iterable[Any]) -> list[Any]:
    return sorted(list(roots or []), key=_root_sort_key)


def scene_layout_hash(roots: Iterable[Any]) -> str:
    canon = [_structural(r) for r in canonical_window_roots(roots)]
    return hashlib.sha256(_canon_json(canon).encode("utf-8")).hexdigest()


class PlaybookActCache:
    """0600 sqlite WAL action cache. Never stores vault-referencing steps."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        os.chmod(self.path, 0o600)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        mode = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        self.journal_mode = str(mode).lower()
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS act_cache ("
            " app TEXT NOT NULL, route TEXT NOT NULL, intent_sha256 TEXT NOT NULL,"
            " scene_layout_hash TEXT NOT NULL, selector_chain TEXT NOT NULL,"
            " hits INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL,"
            " PRIMARY KEY (app, route, intent_sha256, scene_layout_hash))"
        )
        self._conn.commit()
        self._harden_sidecars()

    def _harden_sidecars(self) -> None:
        for suffix in ("-wal", "-shm"):
            side = Path(str(self.path) + suffix)
            if side.exists():
                os.chmod(side, 0o600)

    def _key(self, step: dict[str, Any], app: str, route: str) -> tuple[str, str, str]:
        return (str(app), normalize_route(route), step_intent_sha256(step))

    def store(self, step: dict[str, Any], app: str, route: str, layout_hash: str, selector_chain: list[Any]) -> dict[str, Any]:
        if step_cache_policy(step) == CACHE_POLICY_NEVER:
            return {"stored": False, "cache_policy": CACHE_POLICY_NEVER, "status": CACHE_DISABLED}
        app_k, route_k, intent_k = self._key(step, app, route)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO act_cache VALUES (?,?,?,?,?,0,?)",
                (app_k, route_k, intent_k, str(layout_hash), _canon_json(list(selector_chain)), int(time.time() * 1000)),
            )
            self._conn.commit()
            self._harden_sidecars()
        return {"stored": True, "cache_policy": CACHE_POLICY_ALLOW}

    def lookup(self, step: dict[str, Any], app: str, route: str, layout_hash: str) -> dict[str, Any]:
        if step_cache_policy(step) == CACHE_POLICY_NEVER:
            return {"status": CACHE_DISABLED, "cache_policy": CACHE_POLICY_NEVER}
        app_k, route_k, intent_k = self._key(step, app, route)
        with self._lock:
            row = self._conn.execute(
                "SELECT selector_chain FROM act_cache WHERE app=? AND route=? AND intent_sha256=? AND scene_layout_hash=?",
                (app_k, route_k, intent_k, str(layout_hash)),
            ).fetchone()
            if row is None:
                return {"status": CACHE_MISS, "cache_policy": CACHE_POLICY_ALLOW}
            self._conn.execute(
                "UPDATE act_cache SET hits = hits + 1 WHERE app=? AND route=? AND intent_sha256=? AND scene_layout_hash=?",
                (app_k, route_k, intent_k, str(layout_hash)),
            )
            self._conn.commit()
        return {"status": CACHE_HIT, "cache_policy": CACHE_POLICY_ALLOW, "selector_chain": json.loads(row[0])}

    def act(
        self,
        step: dict[str, Any],
        app: str,
        route: str,
        roots: Iterable[Any],
        planner: Callable[[dict[str, Any], list[Any]], list[Any]],
    ) -> dict[str, Any]:
        """HIT replays with 0 model calls; MISS plans and stores; DISABLED plans, never stores."""
        canon = canonical_window_roots(roots)
        layout = scene_layout_hash(canon)
        found = self.lookup(step, app, route, layout)
        if found["status"] == CACHE_HIT:
            return {**found, "model_calls": 0, "scene_layout_hash": layout}
        chain = list(planner(step, canon))
        if found["status"] == CACHE_MISS:
            self.store(step, app, route, layout, chain)
        return {**found, "selector_chain": chain, "model_calls": 1, "scene_layout_hash": layout}

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM act_cache").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def settle_tree(
    read_tree: Callable[[], Iterable[Any]],
    *,
    clock_ms: Callable[[], float] = lambda: time.monotonic() * 1000.0,
    sleep: Callable[[float], None] = time.sleep,
    poll_ms: int = SETTLE_POLL_MS,
    timeout_ms: int = SETTLE_TIMEOUT_MS,
    leash_ms: int = LEASH_STUCK_MS,
) -> dict[str, Any]:
    """Break as soon as two consecutive trees hash equal; flag a stuck starting_reveal leash."""
    start = clock_ms()
    prev = scene_layout_hash(read_tree())
    reads = 1
    leash_since: float | None = None
    while True:
        sleep(poll_ms / 1000.0)
        tree = list(read_tree())
        reads += 1
        now = clock_ms()
        cur = scene_layout_hash(tree)
        if cur == prev:
            return {"settled": True, "reads": reads, "elapsed_ms": now - start, "leash_stuck": False, "scene_layout_hash": cur}
        if STARTING_REVEAL_MARKER in _canon_json(tree):
            leash_since = now if leash_since is None else leash_since
            if now - leash_since >= leash_ms:
                return {
                    "settled": False,
                    "reads": reads,
                    "elapsed_ms": now - start,
                    "leash_stuck": True,
                    "error_code": ANIMATION_LEASH_STUCK,
                }
        else:
            leash_since = None
        if now - start >= timeout_ms:
            return {"settled": False, "reads": reads, "elapsed_ms": now - start, "leash_stuck": False}
        prev = cur


def _bounds(node: dict[str, Any]) -> tuple[float, float, float, float] | None:
    b = node.get("bounds") if isinstance(node, dict) else None
    if not isinstance(b, (list, tuple)) or len(b) != 4 or any(isinstance(v, bool) for v in b):
        return None
    try:
        left, top, right, bottom = (float(v) for v in b)
    except (TypeError, ValueError):
        return None
    if right < left or bottom < top:
        return None
    return left, top, right, bottom


def _matches(node: dict[str, Any], matcher: dict[str, Any] | Callable[[dict[str, Any]], bool]) -> bool:
    if callable(matcher):
        return bool(matcher(node))
    return all(node.get(k) == v for k, v in matcher.items())


def _overlap(a0: float, a1: float, b0: float, b1: float) -> bool:
    return min(a1, b1) > max(a0, b0)


def resolve_spatial(
    nodes: Iterable[dict[str, Any]],
    target: dict[str, Any] | Callable[[dict[str, Any]], bool],
    relation: str,
    anchor: dict[str, Any] | Callable[[dict[str, Any]], bool],
) -> dict[str, Any] | None:
    """Return the nearest node matching `target` that lies `relation` of the `anchor` node."""
    items = [n for n in nodes if isinstance(n, dict) and _bounds(n) is not None]
    anchors = [n for n in items if _matches(n, anchor)]
    if len(anchors) != 1 or relation not in ("below", "above", "leftOf", "rightOf"):
        return None
    al, at, ar, ab = _bounds(anchors[0])  # type: ignore[misc]
    best: tuple[float, dict[str, Any]] | None = None
    for node in items:
        if node is anchors[0] or not _matches(node, target):
            continue
        l, t, r, b = _bounds(node)  # type: ignore[misc]
        if relation == "below" and t >= ab and _overlap(l, r, al, ar):
            dist = t - ab
        elif relation == "above" and b <= at and _overlap(l, r, al, ar):
            dist = at - b
        elif relation == "rightOf" and l >= ar and _overlap(t, b, at, ab):
            dist = l - ar
        elif relation == "leftOf" and r <= al and _overlap(t, b, at, ab):
            dist = al - r
        else:
            continue
        if best is None or dist < best[0]:
            best = (dist, node)
    return best[1] if best else None
