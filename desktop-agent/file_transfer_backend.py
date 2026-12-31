# SPDX-License-Identifier: Apache-2.0
"""Cross-OS Desktop E2EE Bidirectional File Transfer Backend (Linux, Windows, macOS) (#410).

Implements `file.list`, `file.upload.init`, `file.upload.chunk`, `file.upload.commit`,
`file.download.init`, `file.download.chunk`, `file.download.verify`, and `file.cancel`
with canonical path confinement, `O_NOFOLLOW` + `O_NONBLOCK` + `S_ISREG` checks,
secret-path firewall, per-peer SPKI ownership binding, stale transfer TTL eviction,
bounded E2EE chunks (`<= 256 KiB`), atomic SHA-256 commit (`os.replace` + dir fsync),
and clean cancellation leaving zero corrupt target files.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core import file_transfer_contract as ftc  # noqa: E402

TRANSFER_IDLE_TTL_S: float = 300.0


@dataclass
class _UploadSession:
    transfer_id: str
    owner_spki: str
    target_path: Path
    tmp_path: Path
    fd: int
    expected_size: int
    expected_sha256: str
    hasher: Any = field(default_factory=hashlib.sha256)
    received_bytes: int = 0
    next_seq: int = 0
    last_activity_mono: float = field(default_factory=time.monotonic)
    cancelled: bool = False


@dataclass
class _DownloadSession:
    transfer_id: str
    owner_spki: str
    source_path: Path
    fd: int
    total_size: int
    file_sha256: str
    chunk_size: int
    total_chunks: int
    last_activity_mono: float = field(default_factory=time.monotonic)
    cancelled: bool = False


class DesktopFileTransferBackend:
    """Thread-safe, fail-closed cross-OS file transfer backend for Chaos Control Desktop Daemon."""

    def __init__(
        self,
        *,
        approved_roots: Iterable[Path | str] | None = None,
        default_upload_dir: Path | str | None = None,
        max_file_size: int = ftc.DEFAULT_MAX_FILE_SIZE_BYTES,
        max_active_transfers: int = 16,
        idle_ttl_s: float = TRANSFER_IDLE_TTL_S,
    ) -> None:
        self._roots: tuple[Path, ...] = (
            tuple(Path(os.path.realpath(str(r))) for r in approved_roots)
            if approved_roots is not None
            else ftc.default_approved_roots()
        )
        if default_upload_dir is not None:
            self._default_upload_dir = Path(os.path.realpath(str(default_upload_dir)))
        else:
            self._default_upload_dir = ftc.default_upload_drop_dir()
        self._max_file_size = max(1, int(max_file_size))
        self._max_active_transfers = max(1, int(max_active_transfers))
        self._idle_ttl_s = max(1.0, float(idle_ttl_s))
        self._lock = threading.Lock()
        self._uploads: dict[str, _UploadSession] = {}
        self._downloads: dict[str, _DownloadSession] = {}
        self._audit_log: collections.deque[dict[str, Any]] = collections.deque(maxlen=256)

    @property
    def approved_roots(self) -> tuple[Path, ...]:
        return self._roots

    @property
    def default_upload_dir(self) -> Path:
        return self._default_upload_dir

    def audit_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._audit_log)

    def _record_audit(
        self,
        action: str,
        transfer_id: str,
        *,
        status: str,
        size_bytes: int = 0,
        error_code: str = "",
    ) -> None:
        self._audit_log.append(
            ftc.format_redacted_audit_event(
                action,
                transfer_id,
                status=status,
                size_bytes=size_bytes,
                error_code=error_code,
            )
        )

    def _evict_expired_locked(self, now_mono: float | None = None) -> None:
        now = time.monotonic() if now_mono is None else now_mono
        for tid, sess in list(self._uploads.items()):
            if (now - sess.last_activity_mono) >= self._idle_ttl_s:
                self._cleanup_upload_locked(tid)
                self._record_audit("file.evict", tid, status="expired", error_code=ftc.ERR_CANCELLED)
        for tid, sess in list(self._downloads.items()):
            if (now - sess.last_activity_mono) >= self._idle_ttl_s:
                self._cleanup_download_locked(tid)
                self._record_audit("file.evict", tid, status="expired", error_code=ftc.ERR_CANCELLED)

    @staticmethod
    def _owner_matches(session_owner: str, caller_owner: str) -> bool:
        if not session_owner and not caller_owner:
            return True
        if not session_owner or not caller_owner:
            return False
        return hmac.compare_digest(session_owner, caller_owner)

    def close_all(self) -> None:
        with self._lock:
            for tid in list(self._uploads.keys()):
                self._cleanup_upload_locked(tid)
            for tid in list(self._downloads.keys()):
                self._cleanup_download_locked(tid)

    def _cleanup_upload_locked(self, transfer_id: str) -> None:
        sess = self._uploads.pop(transfer_id, None)
        if sess is None:
            return
        if sess.fd >= 0:
            try:
                os.close(sess.fd)
            except OSError:
                pass
            sess.fd = -1
        try:
            sess.tmp_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _cleanup_download_locked(self, transfer_id: str) -> None:
        sess = self._downloads.pop(transfer_id, None)
        if sess is None:
            return
        if sess.fd >= 0:
            try:
                os.close(sess.fd)
            except OSError:
                pass
            sess.fd = -1

    def handle_command(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        e2ee_key: bytes | None = None,
        owner_spki: str = "",
    ) -> dict[str, Any]:
        verb = str(cmd or "").strip().lower()
        step = dict(params or {})
        clean_owner = str(owner_spki or "").strip().lower()
        try:
            if verb == "file.list":
                return self._handle_list(step)
            if verb == "file.upload.init":
                return self._handle_upload_init(step, owner_spki=clean_owner)
            if verb == "file.upload.chunk":
                return self._handle_upload_chunk(step, e2ee_key=e2ee_key, owner_spki=clean_owner)
            if verb == "file.upload.commit":
                return self._handle_upload_commit(step, owner_spki=clean_owner)
            if verb == "file.download.init":
                return self._handle_download_init(step, owner_spki=clean_owner)
            if verb == "file.download.chunk":
                return self._handle_download_chunk(step, e2ee_key=e2ee_key, owner_spki=clean_owner)
            if verb == "file.download.verify":
                return self._handle_download_verify(step, owner_spki=clean_owner)
            if verb == "file.cancel":
                return self._handle_cancel(step, owner_spki=clean_owner)
            return {
                "ok": False,
                "cmd": verb,
                "error_code": "UNKNOWN_FILE_VERB",
                "error": f"Unsupported file transfer verb: {verb!r}",
            }
        except ftc.FileTransferPolicyError as exc:
            tid = str(step.get("transfer_id") or "")
            with self._lock:
                self._record_audit(verb, tid, status="denied", error_code=exc.error_code)
            return {
                "ok": False,
                "cmd": verb,
                "transfer_id": tid,
                "error_code": exc.error_code,
                "error": exc.message,
            }
        except Exception:
            tid = str(step.get("transfer_id") or "")
            with self._lock:
                self._record_audit(verb, tid, status="error", error_code="FILE_TRANSFER_ERROR")
            return {
                "ok": False,
                "cmd": verb,
                "transfer_id": tid,
                "error_code": "FILE_TRANSFER_ERROR",
                "error": "Internal file transfer error",
            }

    def _handle_list(self, step: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(step.get("path") or "").strip()
        if not raw_path:
            target = self._roots[0]
            target.mkdir(parents=True, exist_ok=True)
        else:
            target = ftc.resolve_confined_path(
                raw_path,
                self._roots,
                default_root=self._roots[0],
                allow_create=False,
            )
        if not target.is_dir():
            raise ftc.FileTransferPolicyError(ftc.ERR_PATH_FORBIDDEN, "Target path is not a directory")
        entries: list[dict[str, Any]] = []
        with os.scandir(str(target)) as it:
            for de in it:
                if len(entries) >= ftc.MAX_LIST_ENTRIES:
                    break
                try:
                    if de.is_symlink():
                        continue
                    child_path = target / de.name
                    if ftc.is_secret_path(child_path):
                        continue
                    st = de.stat(follow_symlinks=False)
                    is_dir = stat.S_ISDIR(st.st_mode)
                    is_reg = stat.S_ISREG(st.st_mode)
                    if not (is_dir or is_reg):
                        continue
                    entries.append(
                        {
                            "name": de.name,
                            "path": str(child_path),
                            "is_dir": is_dir,
                            "size": 0 if is_dir else int(st.st_size),
                            "mtime_ms": int(st.st_mtime * 1000),
                        }
                    )
                except OSError:
                    continue
        entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        with self._lock:
            self._evict_expired_locked()
            self._record_audit("file.list", "", status="ok", size_bytes=len(entries))
        return {
            "ok": True,
            "cmd": "file.list",
            "path": str(target),
            "roots": [str(r) for r in self._roots],
            "entries": entries,
        }

    def _handle_upload_init(self, step: dict[str, Any], *, owner_spki: str) -> dict[str, Any]:
        raw_dest = str(step.get("path") or "").strip()
        raw_name = str(step.get("filename") or "").strip()
        if not raw_dest:
            if not raw_name or "/" in raw_name or "\\" in raw_name or raw_name in (".", ".."):
                raise ftc.FileTransferPolicyError(ftc.ERR_PATH_FORBIDDEN, "Valid filename or confined path required")
            self._default_upload_dir.mkdir(parents=True, exist_ok=True)
            raw_dest = str(self._default_upload_dir / raw_name)
        target = ftc.resolve_confined_path(
            raw_dest,
            self._roots,
            default_root=self._default_upload_dir,
            allow_create=True,
        )
        raw_size = step.get("size", 0)
        if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
            raise ftc.FileTransferPolicyError(ftc.ERR_SIZE_LIMIT_EXCEEDED, "size must be a non-negative integer")
        if raw_size > self._max_file_size:
            raise ftc.FileTransferPolicyError(
                ftc.ERR_SIZE_LIMIT_EXCEEDED,
                f"File size {raw_size} exceeds maximum {self._max_file_size}",
            )
        expected_sha = ftc.validate_sha256_hex(step.get("sha256"))
        parent = target.parent
        ftc.resolve_confined_path(str(parent), self._roots, allow_create=True)
        parent.mkdir(parents=True, exist_ok=True)

        try:
            st_existing = os.lstat(str(target))
            if stat.S_ISLNK(st_existing.st_mode):
                raise ftc.FileTransferPolicyError(ftc.ERR_SYMLINK_REFUSED, "Refusing upload over symlink target")
            if stat.S_ISDIR(st_existing.st_mode):
                raise ftc.FileTransferPolicyError(ftc.ERR_NOT_REGULAR_FILE, "Upload target is a directory")
        except FileNotFoundError:
            pass

        with self._lock:
            self._evict_expired_locked()
            if len(self._uploads) + len(self._downloads) >= self._max_active_transfers:
                raise ftc.FileTransferPolicyError(ftc.ERR_RATE_LIMITED, "Too many concurrent file transfers")
            tid = str(step.get("transfer_id") or "").strip() or f"up-{secrets.token_hex(12)}"
            tid = ftc.validate_transfer_id(tid)
            if tid in self._uploads or tid in self._downloads:
                raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Duplicate transfer_id")
            fd, tmp_name = tempfile.mkstemp(prefix=".chaos-xfer-", suffix=".part", dir=str(parent))
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
            except OSError:
                pass
            self._uploads[tid] = _UploadSession(
                transfer_id=tid,
                owner_spki=owner_spki,
                target_path=target,
                tmp_path=Path(tmp_name),
                fd=fd,
                expected_size=raw_size,
                expected_sha256=expected_sha,
            )
            self._record_audit("file.upload.init", tid, status="ok", size_bytes=raw_size)
        return {
            "ok": True,
            "cmd": "file.upload.init",
            "transfer_id": tid,
            "path": str(target),
            "chunk_size": ftc.MAX_CHUNK_RAW_BYTES,
            "max_file_size": self._max_file_size,
        }

    def _handle_upload_chunk(
        self, step: dict[str, Any], *, e2ee_key: bytes | None, owner_spki: str
    ) -> dict[str, Any]:
        tid = ftc.validate_transfer_id(step.get("transfer_id"))
        seq = step.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Chunk seq must be a non-negative integer")

        if e2ee_key is None:
            raise ftc.FileTransferPolicyError(ftc.ERR_E2EE_REQUIRED, "E2EE master key required for upload chunk")
        if str(step.get("e2ee_alg") or "") != ftc.E2EE_ALG:
            raise ftc.FileTransferPolicyError(ftc.ERR_E2EE_REQUIRED, "AES-256-GCM E2EE chunk envelope required")
        raw = ftc.decrypt_file_chunk(
            e2ee_key,
            tid,
            seq,
            str(step.get("e2ee_nonce_b64") or ""),
            str(step.get("e2ee_ciphertext_b64") or ""),
            expected_chunk_sha256=step.get("chunk_sha256"),
        )

        with self._lock:
            self._evict_expired_locked()
            sess = self._uploads.get(tid)
            if sess is None or sess.cancelled or not self._owner_matches(sess.owner_spki, owner_spki):
                raise ftc.FileTransferPolicyError(ftc.ERR_TRANSFER_NOT_FOUND, "Unknown or cancelled upload transfer")
            if seq != sess.next_seq:
                raise ftc.FileTransferPolicyError(
                    ftc.ERR_INVALID_CHUNK,
                    f"Out-of-order chunk seq={seq}, expected {sess.next_seq}",
                )
            if sess.received_bytes + len(raw) > sess.expected_size or sess.received_bytes + len(raw) > self._max_file_size:
                self._cleanup_upload_locked(tid)
                raise ftc.FileTransferPolicyError(ftc.ERR_SIZE_LIMIT_EXCEEDED, "Uploaded bytes exceed declared size")
            if raw:
                ftc.write_all(sess.fd, raw)
                sess.hasher.update(raw)
                sess.received_bytes += len(raw)
            sess.next_seq += 1
            sess.last_activity_mono = time.monotonic()
            received = sess.received_bytes
            expected = sess.expected_size
        return {
            "ok": True,
            "cmd": "file.upload.chunk",
            "transfer_id": tid,
            "seq": seq,
            "received_bytes": received,
            "expected_size": expected,
        }

    def _handle_upload_commit(self, step: dict[str, Any], *, owner_spki: str) -> dict[str, Any]:
        tid = ftc.validate_transfer_id(step.get("transfer_id"))
        client_sha = step.get("sha256")
        if client_sha is not None:
            client_sha = ftc.validate_sha256_hex(client_sha)
        with self._lock:
            self._evict_expired_locked()
            sess = self._uploads.get(tid)
            if sess is None or sess.cancelled or not self._owner_matches(sess.owner_spki, owner_spki):
                raise ftc.FileTransferPolicyError(ftc.ERR_TRANSFER_NOT_FOUND, "Unknown or cancelled upload transfer")
            try:
                actual_sha = sess.hasher.hexdigest()
                if sess.received_bytes != sess.expected_size:
                    self._record_audit("file.upload.commit", tid, status="failed", error_code=ftc.ERR_HASH_MISMATCH)
                    raise ftc.FileTransferPolicyError(
                        ftc.ERR_HASH_MISMATCH,
                        f"Size mismatch on commit: got {sess.received_bytes}, expected {sess.expected_size}",
                    )
                if not hmac.compare_digest(actual_sha, sess.expected_sha256) or (
                    client_sha is not None and not hmac.compare_digest(actual_sha, client_sha)
                ):
                    self._record_audit("file.upload.commit", tid, status="failed", error_code=ftc.ERR_HASH_MISMATCH)
                    raise ftc.FileTransferPolicyError(ftc.ERR_HASH_MISMATCH, "SHA-256 mismatch on upload commit")
                ftc.resolve_confined_path(str(sess.target_path), self._roots, allow_create=True)
                try:
                    st_dst = os.lstat(str(sess.target_path))
                    if stat.S_ISLNK(st_dst.st_mode):
                        raise ftc.FileTransferPolicyError(ftc.ERR_SYMLINK_REFUSED, "Refusing commit over symlink")
                    if stat.S_ISDIR(st_dst.st_mode):
                        raise ftc.FileTransferPolicyError(ftc.ERR_NOT_REGULAR_FILE, "Refusing commit over directory")
                except FileNotFoundError:
                    pass
                try:
                    os.fsync(sess.fd)
                except OSError:
                    pass
                os.close(sess.fd)
                sess.fd = -1
                os.replace(str(sess.tmp_path), str(sess.target_path))
                ftc.fsync_dir(sess.target_path.parent)
                self._uploads.pop(tid, None)
                self._record_audit("file.upload.commit", tid, status="committed", size_bytes=sess.received_bytes)
                return {
                    "ok": True,
                    "cmd": "file.upload.commit",
                    "transfer_id": tid,
                    "path": str(sess.target_path),
                    "size": sess.received_bytes,
                    "sha256": actual_sha,
                }
            except Exception:
                self._cleanup_upload_locked(tid)
                raise

    def _handle_download_init(self, step: dict[str, Any], *, owner_spki: str) -> dict[str, Any]:
        raw_path = str(step.get("path") or "").strip()
        resolved = ftc.resolve_confined_path(
            raw_path,
            self._roots,
            default_root=self._roots[0],
            allow_create=False,
        )
        # Check capacity and transfer_id uniqueness BEFORE opening or hashing up to 256 MiB.
        with self._lock:
            self._evict_expired_locked()
            if len(self._uploads) + len(self._downloads) >= self._max_active_transfers:
                raise ftc.FileTransferPolicyError(ftc.ERR_RATE_LIMITED, "Too many concurrent file transfers")
            tid = str(step.get("transfer_id") or "").strip() or f"dn-{secrets.token_hex(12)}"
            tid = ftc.validate_transfer_id(tid)
            if tid in self._uploads or tid in self._downloads:
                raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Duplicate transfer_id")

        fd, st = ftc.open_regular_nofollow_read(resolved, self._roots)
        try:
            total_size = int(st.st_size)
            if total_size > self._max_file_size:
                raise ftc.FileTransferPolicyError(
                    ftc.ERR_SIZE_LIMIT_EXCEEDED,
                    f"File size {total_size} exceeds maximum {self._max_file_size}",
                )
            hasher = hashlib.sha256()
            os.lseek(fd, 0, os.SEEK_SET)
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                hasher.update(buf)
            os.lseek(fd, 0, os.SEEK_SET)
            file_sha = hasher.hexdigest()
            chunk_size = ftc.MAX_CHUNK_RAW_BYTES
            total_chunks = 0 if total_size == 0 else (total_size + chunk_size - 1) // chunk_size

            with self._lock:
                self._evict_expired_locked()
                if len(self._uploads) + len(self._downloads) >= self._max_active_transfers:
                    raise ftc.FileTransferPolicyError(ftc.ERR_RATE_LIMITED, "Too many concurrent file transfers")
                if tid in self._uploads or tid in self._downloads:
                    raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Duplicate transfer_id")
                self._downloads[tid] = _DownloadSession(
                    transfer_id=tid,
                    owner_spki=owner_spki,
                    source_path=resolved,
                    fd=fd,
                    total_size=total_size,
                    file_sha256=file_sha,
                    chunk_size=chunk_size,
                    total_chunks=total_chunks,
                )
                self._record_audit("file.download.init", tid, status="ok", size_bytes=total_size)
            return {
                "ok": True,
                "cmd": "file.download.init",
                "transfer_id": tid,
                "name": resolved.name,
                "path": str(resolved),
                "size": total_size,
                "sha256": file_sha,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
            }
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def _handle_download_chunk(
        self, step: dict[str, Any], *, e2ee_key: bytes | None, owner_spki: str
    ) -> dict[str, Any]:
        tid = ftc.validate_transfer_id(step.get("transfer_id"))
        seq = step.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Chunk seq must be a non-negative integer")
        if e2ee_key is None:
            raise ftc.FileTransferPolicyError(ftc.ERR_E2EE_REQUIRED, "E2EE master key required for download chunk")
        with self._lock:
            self._evict_expired_locked()
            sess = self._downloads.get(tid)
            if sess is None or sess.cancelled or not self._owner_matches(sess.owner_spki, owner_spki):
                raise ftc.FileTransferPolicyError(ftc.ERR_TRANSFER_NOT_FOUND, "Unknown or cancelled download transfer")
            if sess.total_chunks == 0:
                if seq != 0:
                    raise ftc.FileTransferPolicyError(ftc.ERR_INVALID_CHUNK, "Empty file only accepts seq=0")
                raw = b""
            else:
                if seq >= sess.total_chunks:
                    raise ftc.FileTransferPolicyError(
                        ftc.ERR_INVALID_CHUNK,
                        f"Chunk seq {seq} out of range (total_chunks={sess.total_chunks})",
                    )
                offset = seq * sess.chunk_size
                os.lseek(sess.fd, offset, os.SEEK_SET)
                buf = bytearray()
                want = min(sess.chunk_size, max(0, sess.total_size - offset))
                while len(buf) < want:
                    part = os.read(sess.fd, want - len(buf))
                    if not part:
                        break
                    buf.extend(part)
                raw = bytes(buf)
            sess.last_activity_mono = time.monotonic()
            total_chunks = sess.total_chunks
        enc = ftc.encrypt_file_chunk(e2ee_key, tid, seq, raw)
        return {
            "ok": True,
            "cmd": "file.download.chunk",
            "transfer_id": tid,
            "seq": seq,
            "total_chunks": total_chunks,
            "eof": (total_chunks == 0) or (seq + 1 >= total_chunks),
            **enc,
        }

    def _handle_download_verify(self, step: dict[str, Any], *, owner_spki: str) -> dict[str, Any]:
        tid = ftc.validate_transfer_id(step.get("transfer_id"))
        client_sha = ftc.validate_sha256_hex(step.get("sha256"))
        with self._lock:
            self._evict_expired_locked()
            sess = self._downloads.get(tid)
            if sess is None or sess.cancelled or not self._owner_matches(sess.owner_spki, owner_spki):
                raise ftc.FileTransferPolicyError(ftc.ERR_TRANSFER_NOT_FOUND, "Unknown or cancelled download transfer")
            expected = sess.file_sha256
            total_size = sess.total_size
            self._cleanup_download_locked(tid)
            if not hmac.compare_digest(client_sha, expected):
                self._record_audit("file.download.verify", tid, status="failed", error_code=ftc.ERR_HASH_MISMATCH)
                raise ftc.FileTransferPolicyError(ftc.ERR_HASH_MISMATCH, "Downloaded file SHA-256 mismatch")
            self._record_audit("file.download.verify", tid, status="verified", size_bytes=total_size)
            return {
                "ok": True,
                "cmd": "file.download.verify",
                "transfer_id": tid,
                "verified": True,
                "size": total_size,
                "sha256": expected,
            }

    def _handle_cancel(self, step: dict[str, Any], *, owner_spki: str) -> dict[str, Any]:
        tid = ftc.validate_transfer_id(step.get("transfer_id"))
        with self._lock:
            self._evict_expired_locked()
            found = False
            up = self._uploads.get(tid)
            if up is not None and self._owner_matches(up.owner_spki, owner_spki):
                up.cancelled = True
                self._cleanup_upload_locked(tid)
                found = True
            dn = self._downloads.get(tid)
            if dn is not None and self._owner_matches(dn.owner_spki, owner_spki):
                dn.cancelled = True
                self._cleanup_download_locked(tid)
                found = True
            self._record_audit(
                "file.cancel",
                tid,
                status="cancelled" if found else "not_found",
                error_code=ftc.ERR_CANCELLED if found else ftc.ERR_TRANSFER_NOT_FOUND,
            )
            if not found:
                return {
                    "ok": False,
                    "cmd": "file.cancel",
                    "transfer_id": tid,
                    "cancelled": False,
                    "error_code": ftc.ERR_TRANSFER_NOT_FOUND,
                }
            return {
                "ok": True,
                "cmd": "file.cancel",
                "transfer_id": tid,
                "cancelled": True,
                "error_code": ftc.ERR_CANCELLED,
            }
