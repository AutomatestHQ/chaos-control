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
import stat
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from core.safe_fs import atomic_write_regular_file, fsync_parent_dir, open_regular_write, read_regular_file

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_MAX_JOURNAL_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
VALID_VDC_STATUSES: frozenset[str] = frozenset({"measured", "not_measured", "unverified"})


def compute_result_digest(result: Any) -> str:
    blob = json.dumps(result, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def compute_output_identity(path: str | Path) -> str:
    """Return `{size}:{mtime_ns}` identity for a regular file without following symlinks."""
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError as exc:
        raise ValueError(f"OUTPUT_IDENTITY_UNAVAILABLE: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("OUTPUT_IDENTITY_UNAVAILABLE: non-regular file")
        return f"{int(st.st_size)}:{int(st.st_mtime_ns)}"
    finally:
        os.close(fd)


def compute_sha256_head_tail(path: str | Path, *, chunk_bytes: int = 65536) -> str:
    """Compute a deterministic SHA-256 fingerprint over file size + head + tail bytes."""
    if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or chunk_bytes <= 0:
        raise ValueError("chunk_bytes must be a positive integer")
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError as exc:
        raise ValueError(f"FINGERPRINT_UNAVAILABLE: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("FINGERPRINT_UNAVAILABLE: non-regular file")
        size = int(st.st_size)
        h = hashlib.sha256()
        h.update(f"size:{size}:".encode("ascii"))
        if size <= chunk_bytes * 2:
            rem = size
            while rem > 0:
                chunk = os.read(fd, min(65536, rem))
                if not chunk:
                    break
                h.update(chunk)
                rem -= len(chunk)
        else:
            rem = chunk_bytes
            while rem > 0:
                chunk = os.read(fd, min(65536, rem))
                if not chunk:
                    break
                h.update(chunk)
                rem -= len(chunk)
            os.lseek(fd, size - chunk_bytes, os.SEEK_SET)
            rem = chunk_bytes
            while rem > 0:
                chunk = os.read(fd, min(65536, rem))
                if not chunk:
                    break
                h.update(chunk)
                rem -= len(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def verify_receipt_evidence(
    *,
    output_path: str | Path | None = None,
    expect_identity: str | None = None,
    input_plan_fingerprints: Mapping[str, str] | None = None,
    on_fail: str = "fail_closed",
    current_epoch: int | None = None,
    recorded_epoch: int | None = None,
) -> dict[str, Any]:
    """Verify `S:M` `output_identity` and `sha256_head_tail` plan inputs with strict epoch precedence."""
    if (
        current_epoch is not None
        and recorded_epoch is not None
        and int(current_epoch) != int(recorded_epoch)
    ):
        return {
            "ok": False,
            "status": "revoked",
            "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
            "vdc_status": "unverified",
            "attribution": "user_takeover",
            "vdc_verification": [{"check": "generation_epoch", "status": "unverified"}],
        }

    vdc_checks: list[dict[str, Any]] = []
    if input_plan_fingerprints:
        for raw_path, expected_fp in sorted(input_plan_fingerprints.items()):
            exp_norm = str(expected_fp or "").strip().lower()
            try:
                actual_fp = compute_sha256_head_tail(raw_path)
            except ValueError as exc:
                res: dict[str, Any] = {
                    "ok": False,
                    "status": "failed",
                    "error_code": "plan_inputs_changed",
                    "vdc_status": "not_measured",
                    "attribution": "unresolved",
                    "detail": str(exc),
                    "vdc_verification": vdc_checks + [{"check": "input_plan_fingerprint", "status": "not_measured"}],
                }
                if on_fail == "skip_and_record":
                    res["unexpected_finding"] = {
                        "code": "SKIPPED_LEFT_UNTOUCHED",
                        "reason": "plan_inputs_changed",
                    }
                return res
            if actual_fp != exp_norm:
                res = {
                    "ok": False,
                    "status": "failed",
                    "error_code": "plan_inputs_changed",
                    "vdc_status": "not_measured",
                    "attribution": "unresolved",
                    "expected": exp_norm,
                    "actual": actual_fp,
                    "vdc_verification": vdc_checks + [{"check": "input_plan_fingerprint", "status": "not_measured"}],
                }
                if on_fail == "skip_and_record":
                    res["unexpected_finding"] = {
                        "code": "SKIPPED_LEFT_UNTOUCHED",
                        "reason": "plan_inputs_changed",
                    }
                return res
            vdc_checks.append({"check": "input_plan_fingerprint", "status": "measured", "sha256_head_tail": actual_fp})

    actual_identity = ""
    actual_sha = ""
    if output_path is not None or expect_identity is not None:
        if output_path is None:
            actual_err = "output_path missing"
            actual_identity = ""
        else:
            try:
                actual_identity = compute_output_identity(output_path)
                actual_sha = compute_sha256_head_tail(output_path)
                actual_err = ""
            except ValueError as exc:
                actual_err = str(exc)
        if actual_err or (expect_identity is not None and actual_identity != str(expect_identity).strip()):
            res = {
                "ok": False,
                "status": "failed",
                "error_code": "output_identity_mismatch",
                "vdc_status": "not_measured",
                "attribution": "unresolved",
                "expected_identity": str(expect_identity or ""),
                "actual_identity": actual_identity,
                "detail": actual_err or "output_identity changed on disk",
                "vdc_verification": vdc_checks + [{"check": "output_identity", "status": "not_measured"}],
            }
            if on_fail == "skip_and_record":
                res["unexpected_finding"] = {
                    "code": "SKIPPED_LEFT_UNTOUCHED",
                    "reason": "output_identity_mismatch",
                }
            return res
        vdc_checks.append({"check": "output_identity", "status": "measured", "output_identity": actual_identity})

    return {
        "ok": True,
        "status": "verified",
        "vdc_status": "measured" if vdc_checks else "unverified",
        "output_identity": actual_identity,
        "output_sha256_head_tail": actual_sha,
        "vdc_verification": vdc_checks,
    }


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
        output_identity: str = "",
        output_sha256_head_tail: str = "",
        input_fingerprints: dict[str, str] | None = None,
        vdc_verification: list[dict[str, Any]] | None = None,
    ) -> None:
        sha = str(steps_sha256 or "").strip().lower()
        if not campaign_lease_id or not _HEX64_RE.fullmatch(sha):
            return
        record: dict[str, Any] = {
            "campaign_lease_id": str(campaign_lease_id),
            "task_id": str(task_id or ""),
            "steps_sha256": sha,
            "plan_digest_sha256": str(plan_digest_sha256 or "").strip().lower(),
            "generation_epoch": int(generation_epoch),
            "status": "completed",
            "completed_at_ms": int(time.time() * 1000),
            "result_digest": str(result_digest or ""),
            "receipt_summary": dict(receipt_summary or {}),
        }
        if output_identity:
            record["output_identity"] = str(output_identity)
        if output_sha256_head_tail:
            record["output_sha256_head_tail"] = str(output_sha256_head_tail).strip().lower()
        if input_fingerprints:
            record["input_fingerprints"] = {str(k): str(v) for k, v in input_fingerprints.items()}
        if vdc_verification is not None:
            record["vdc_verification"] = list(vdc_verification)
        with self._lock:
            self._append_unlocked(record)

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
