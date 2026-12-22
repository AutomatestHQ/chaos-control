"""Compaction-proof append-only 0600 idempotency receipt journal (Rules-Releases-Receipts, stdlib-only).

Invariants:
- Append-only JSONL written via `core/safe_fs.py` (`O_NOFOLLOW | O_NONBLOCK`, `0600`).
- `USER_TAKEOVER_EPOCH_REVOKED` strictly wins over any completed receipt replay.
- `in_flight` receipts are NEVER replayed (fail closed with `RECEIPT_IN_FLIGHT_NO_REPLAY`).
- Only identical `(campaign_lease_id, steps_sha256)` at the exact same `generation_epoch`
  with `status == "completed"` replays with `idempotent_replay: True`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from core.safe_fs import atomic_write_regular_file, fsync_parent_dir, open_regular_write, read_regular_file

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_MAX_JOURNAL_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 1024


def compute_result_digest(result: Any) -> str:
    blob = json.dumps(result, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class ReceiptJournal:
    """Bounded append-only 0600 journal surviving LLM compaction and process restarts."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_bytes: int = DEFAULT_MAX_JOURNAL_BYTES,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        self.path = Path(path) if path is not None else (Path.home() / ".chaos-control" / "state" / "lease_receipts.jsonl")
        self.max_bytes = max(4096, int(max_bytes))
        self.max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()

    def _read_entries_unlocked(self) -> list[dict[str, Any]]:
        try:
            st = self.path.lstat()
        except FileNotFoundError:
            return []
        if os.path.islink(self.path) or not st.st_mode & 0o100000:
            raise RuntimeError("REFUSED_NON_REGULAR_RECEIPT_JOURNAL")
        if st.st_size > self.max_bytes * 2:
            raise RuntimeError("RECEIPT_JOURNAL_OVERSIZED")
        raw = read_regular_file(self.path, limit=self.max_bytes * 2)
        if raw is None:
            raise RuntimeError("RECEIPT_JOURNAL_UNREADABLE")
        entries: list[dict[str, Any]] = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                # Safely ignore a truncated trailing line after crash.
                continue
            if isinstance(doc, dict):
                entries.append(doc)
        return entries

    def _append_unlocked(self, entry: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        line = (json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        try:
            st = self.path.lstat()
            if os.path.islink(self.path) or not (st.st_mode & 0o100000):
                raise RuntimeError("REFUSED_NON_REGULAR_RECEIPT_JOURNAL")
            need_compact = st.st_size + len(line) > self.max_bytes
        except FileNotFoundError:
            need_compact = False
        if need_compact:
            existing = self._read_entries_unlocked()
            existing.append(entry)
            kept = existing[-self.max_entries :]
            data = "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in kept).encode("utf-8")
            atomic_write_regular_file(self.path, data, mode=0o600, parent_mode=0o700)
            return
        fd = open_regular_write(self.path, mode=0o600, flags=os.O_APPEND)
        try:
            view = memoryview(line)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write appending receipt journal")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_parent_dir(self.path)

    def check_replay(
        self,
        campaign_lease_id: str,
        steps_sha256: str,
        current_epoch: int,
    ) -> dict[str, Any]:
        cid = str(campaign_lease_id or "").strip()
        sha = str(steps_sha256 or "").strip().lower()
        if not cid or not _HEX64_RE.fullmatch(sha):
            return {"action": "proceed"}
        with self._lock:
            entries = self._read_entries_unlocked()
        latest: dict[str, Any] | None = None
        for entry in entries:
            if entry.get("campaign_lease_id") == cid and entry.get("steps_sha256") == sha:
                latest = entry
        if latest is None:
            return {"action": "proceed"}
        rec_epoch = latest.get("generation_epoch")
        if isinstance(rec_epoch, bool) or not isinstance(rec_epoch, int):
            return {"action": "proceed"}
        # USER_TAKEOVER_EPOCH_REVOKED strictly wins on ANY epoch mismatch (upgrade or downgrade).
        if current_epoch != rec_epoch:
            return {
                "action": "revoked",
                "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                "recorded_epoch": rec_epoch,
                "current_epoch": current_epoch,
            }
        status = str(latest.get("status") or "")
        if status == "in_flight":
            return {
                "action": "conflict_in_flight",
                "error_code": "RECEIPT_IN_FLIGHT_NO_REPLAY",
                "receipt": latest,
            }
        if status == "completed" and current_epoch == rec_epoch:
            return {
                "action": "replay",
                "idempotent_replay": True,
                "receipt": latest,
            }
        return {"action": "proceed"}

    def record_in_flight(
        self,
        *,
        campaign_lease_id: str,
        task_id: str,
        steps_sha256: str,
        plan_digest_sha256: str,
        generation_epoch: int,
    ) -> None:
        sha = str(steps_sha256 or "").strip().lower()
        if not campaign_lease_id or not _HEX64_RE.fullmatch(sha):
            return
        with self._lock:
            self._append_unlocked({
                "campaign_lease_id": str(campaign_lease_id),
                "task_id": str(task_id or ""),
                "steps_sha256": sha,
                "plan_digest_sha256": str(plan_digest_sha256 or "").strip().lower(),
                "generation_epoch": int(generation_epoch),
                "status": "in_flight",
                "started_at_ms": int(time.time() * 1000),
            })

    def record_completed(
        self,
        *,
        campaign_lease_id: str,
        task_id: str,
        steps_sha256: str,
        plan_digest_sha256: str,
        generation_epoch: int,
        result_digest: str,
        receipt_summary: dict[str, Any] | None = None,
    ) -> None:
        sha = str(steps_sha256 or "").strip().lower()
        if not campaign_lease_id or not _HEX64_RE.fullmatch(sha):
            return
        with self._lock:
            self._append_unlocked({
                "campaign_lease_id": str(campaign_lease_id),
                "task_id": str(task_id or ""),
                "steps_sha256": sha,
                "plan_digest_sha256": str(plan_digest_sha256 or "").strip().lower(),
                "generation_epoch": int(generation_epoch),
                "status": "completed",
                "completed_at_ms": int(time.time() * 1000),
                "result_digest": str(result_digest or ""),
                "receipt_summary": dict(receipt_summary or {}),
            })

    def record_aborted(
        self,
        *,
        campaign_lease_id: str,
        task_id: str,
        steps_sha256: str,
        plan_digest_sha256: str,
        generation_epoch: int,
        reason: str = "",
    ) -> None:
        sha = str(steps_sha256 or "").strip().lower()
        if not campaign_lease_id or not _HEX64_RE.fullmatch(sha):
            return
        with self._lock:
            self._append_unlocked({
                "campaign_lease_id": str(campaign_lease_id),
                "task_id": str(task_id or ""),
                "steps_sha256": sha,
                "plan_digest_sha256": str(plan_digest_sha256 or "").strip().lower(),
                "generation_epoch": int(generation_epoch),
                "status": "aborted",
                "completed_at_ms": int(time.time() * 1000),
                "reason": str(reason or "")[:120],
            })
