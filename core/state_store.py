"""Readable vs Actionable observation store with RFC 8785 Own/Join/Replay idempotency."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path
from typing import Any

from core.rfc8785 import canonicalize
from core.session_lock import SessionLockTable

DEFAULT_TTL_S = 30.0
_MAX_RING = 64


class ObservationStore:
    """Separate readable retained history from actionable mutation eligibility."""

    def __init__(self, *, ttl_s: float = DEFAULT_TTL_S) -> None:
        self.ttl_s = float(ttl_s)
        self._lock = threading.Lock()
        self._readable: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._holds: dict[str, int] = {}
        self._idempotency: dict[str, dict[str, Any]] = {}

    def record_observation(self, observation_id: str, payload: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
        ts = time.monotonic() if now is None else float(now)
        rec = {
            "observation_id": observation_id,
            "payload": dict(payload),
            "recorded_at": ts,
            "expires_at": ts + self.ttl_s,
            "actionable": True,
        }
        with self._lock:
            self._readable[observation_id] = rec
            self._order.append(observation_id)
            while len(self._order) > _MAX_RING:
                old = self._order.pop(0)
                if self._holds.get(old, 0) <= 0:
                    self._readable.pop(old, None)
        return rec

    def readable(self, observation_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._readable.get(observation_id)
            return dict(rec) if rec else None

    def hold_retention(self, observation_id: str) -> None:
        with self._lock:
            if observation_id not in self._readable:
                raise KeyError(observation_id)
            self._holds[observation_id] = self._holds.get(observation_id, 0) + 1

    def release_retention(self, observation_id: str) -> None:
        with self._lock:
            cur = self._holds.get(observation_id, 0)
            if cur <= 1:
                self._holds.pop(observation_id, None)
            else:
                self._holds[observation_id] = cur - 1

    def actionable(self, observation_id: str, *, now: float | None = None) -> dict[str, Any]:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            rec = self._readable.get(observation_id)
            if rec is None:
                return {"ok": False, "status": 410, "error_code": "root_gone"}
            if ts > float(rec["expires_at"]):
                rec["actionable"] = False
                return {"ok": False, "status": 410, "error_code": "state_expired"}
            if not rec.get("actionable", False):
                return {"ok": False, "status": 409, "error_code": "state_stale"}
            return {"ok": True, "status": 200, "observation": dict(rec)}

    def resolve_idempotency(self, request: dict[str, Any], *, owner: str) -> dict[str, Any]:
        digest = hashlib.sha256(canonicalize(request)).hexdigest()
        with self._lock:
            existing = self._idempotency.get(digest)
            if existing is None:
                rec = {"role": "Own", "owner": owner, "digest": digest, "result": None}
                self._idempotency[digest] = rec
                return dict(rec)
            if existing.get("result") is not None:
                return {"role": "Replay", "owner": existing["owner"], "digest": digest, "result": existing["result"]}
            return {"role": "Join", "owner": existing["owner"], "digest": digest, "result": None}

    def complete_idempotency(self, digest: str, result: dict[str, Any]) -> None:
        with self._lock:
            rec = self._idempotency.get(digest)
            if rec is None:
                raise KeyError(digest)
            rec["result"] = dict(result)


_LOCK_ROOT = Path(os.environ.get("CHAOS_SESSION_LOCK_DIR") or (Path.home() / ".chaos-control" / "session-locks"))
SESSION_LOCKS = SessionLockTable(_LOCK_ROOT)
