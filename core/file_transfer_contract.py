# SPDX-License-Identifier: Apache-2.0
"""Cross-OS E2EE bidirectional file transfer contract, path confinement & secret firewall (#410).

Enforces zero-trust fail-closed invariants shared across Linux, Windows, macOS, Android, and iOS:
  - Canonical path confinement strictly within approved user roots.
  - Zero `..` traversal, zero control chars, zero symlink traversal (`O_NOFOLLOW` + `S_ISREG`).
  - Secret/credential firewall blocking `.ssh`, `.aws`, `.gnupg`, `.env`, `*.pem`, `*.key`,
    `~/.chaos-control/secrets`, etc.
  - Bounded chunk sizes (`<= 256 KiB` raw / `<= 512 KiB` encrypted WS frame) and AES-256-GCM E2EE.
  - Redacted audit records (never logging file bytes or sensitive paths).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SEC_DIR = _REPO_ROOT / "security"
if str(_SEC_DIR) not in sys.path:
    sys.path.insert(0, str(_SEC_DIR))

import chaos_crypto as _cc  # noqa: E402

FILE_TRANSFER_VERBS: tuple[str, ...] = (
    "file.list",
    "file.upload.init",
    "file.upload.chunk",
    "file.upload.commit",
    "file.download.init",
    "file.download.chunk",
    "file.download.verify",
    "file.cancel",
)

FILE_TRANSFER_WS_TYPES: frozenset[str] = frozenset((*FILE_TRANSFER_VERBS, "file.response"))

MAX_CHUNK_RAW_BYTES: int = 256 * 1024  # 256 KiB raw per chunk
MAX_ENCRYPTED_FRAME_BYTES: int = 512 * 1024  # 512 KiB max WS JSON frame
DEFAULT_MAX_FILE_SIZE_BYTES: int = 256 * 1024 * 1024  # 256 MiB cap
MAX_LIST_ENTRIES: int = 500
E2EE_ALG: str = "AES-256-GCM"

ERR_PATH_FORBIDDEN = "PATH_FORBIDDEN"
ERR_SYMLINK_REFUSED = "SYMLINK_REFUSED"
ERR_SECRET_PATH_BLOCKED = "SECRET_PATH_BLOCKED"
ERR_HASH_MISMATCH = "HASH_MISMATCH"
ERR_SIZE_LIMIT_EXCEEDED = "SIZE_LIMIT_EXCEEDED"
ERR_CANCELLED = "CANCELLED"
ERR_INVALID_CHUNK = "INVALID_CHUNK"
ERR_TRANSFER_NOT_FOUND = "TRANSFER_NOT_FOUND"
ERR_RATE_LIMITED = "RATE_LIMITED"
ERR_E2EE_REQUIRED = "E2EE_REQUIRED"
ERR_NOT_REGULAR_FILE = "NOT_REGULAR_FILE"

_SECRET_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".chaos-control",
        "secrets",
        ".secrets",
    }
)

_SECRET_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "credentials",
        "credentials.json",
        "secrets.json",
        "vault.json",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "authorized_keys",
        "known_hosts",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "shadow",
        "passwd",
        "sam",
    }
)

_SECRET_EXTENSIONS: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ovpn",
    ".ppk",
)

_TRANSFER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class FileTransferPolicyError(ValueError):
    """Fail-closed policy violation carrying a canonical error_code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def default_approved_roots(home: Path | None = None) -> tuple[Path, ...]:
    """Return canonical approved user roots for cross-OS file transfer."""
    base = Path(home) if home is not None else Path.home()
    candidates = (
        base / "Downloads",
        base / "Desktop",
        base / "Documents",
        base / "Downloads" / "ChaosControl",
    )
    roots: list[Path] = []
    seen: set[str] = set()
    for c in candidates:
        resolved = Path(os.path.realpath(str(c)))
        key = os.path.normcase(str(resolved))
        if key not in seen:
            seen.add(key)
            roots.append(resolved)
    return tuple(roots)


def default_upload_drop_dir(home: Path | None = None) -> Path:
    """Return the default upload destination directory (`~/Downloads/ChaosControl`)."""
    base = Path(home) if home is not None else Path.home()
    return Path(os.path.realpath(str(base / "Downloads"))) / "ChaosControl"


def validate_transfer_id(transfer_id: Any) -> str:
    if not isinstance(transfer_id, str) or not _TRANSFER_ID_RE.fullmatch(transfer_id.strip()):
        raise FileTransferPolicyError(ERR_TRANSFER_NOT_FOUND, "Invalid or missing transfer_id")
    return transfer_id.strip()


def validate_sha256_hex(val: Any) -> str:
    if not isinstance(val, str):
        raise FileTransferPolicyError(ERR_HASH_MISMATCH, "SHA-256 digest must be a 64-char hex string")
    clean = val.strip().lower()
    if not _SHA256_HEX_RE.fullmatch(clean):
        raise FileTransferPolicyError(ERR_HASH_MISMATCH, "SHA-256 digest must be 64 lowercase hex chars")
    return clean


def _has_control_or_nul(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _split_raw_segments(raw_path: str) -> list[str]:
    norm = raw_path.replace("\\", "/")
    return [seg for seg in norm.split("/") if seg]


def is_secret_path(path_str: str | Path) -> bool:
    """Return True if any segment or basename matches the secret/credential firewall (trailing-dot hardened)."""
    s = str(path_str or "").replace("\\", "/")
    segments = [seg.strip().rstrip(". ").lower() for seg in s.split("/") if seg.strip()]
    if not segments:
        return False
    for idx, seg in enumerate(segments):
        if seg in _SECRET_DIR_NAMES:
            return True
        if idx == len(segments) - 1:
            if seg in _SECRET_FILE_NAMES:
                return True
            if seg.startswith(".env.") or seg == ".env":
                return True
            if (
                seg.startswith("id_rsa")
                or seg.startswith("id_dsa")
                or seg.startswith("id_ed25519")
                or seg.startswith("id_ecdsa")
            ):
                return True
            if any(seg.endswith(ext) for ext in _SECRET_EXTENSIONS):
                return True
        if seg == "secrets" and idx > 0 and "chaos" in segments[idx - 1]:
            return True
    return False


def _assert_no_symlinks_under_root(root_real: Path, candidate: Path) -> None:
    """Walk every existing path component from root_real to candidate rejecting symlinks."""
    try:
        rel = candidate.relative_to(root_real)
    except ValueError:
        # Check full path components when candidate isn't lexically relative yet
        cur = Path(candidate.anchor) if candidate.anchor else Path("/")
        for part in candidate.parts[1:] if candidate.anchor else candidate.parts:
            cur = cur / part
            try:
                st = os.lstat(str(cur))
                if stat.S_ISLNK(st.st_mode):
                    raise FileTransferPolicyError(
                        ERR_SYMLINK_REFUSED,
                        f"Symlink component refused: {part}",
                    )
            except FileNotFoundError:
                break
        return

    cur = root_real
    for part in rel.parts:
        cur = cur / part
        try:
            st = os.lstat(str(cur))
            if stat.S_ISLNK(st.st_mode):
                raise FileTransferPolicyError(
                    ERR_SYMLINK_REFUSED,
                    f"Symlink component refused: {part}",
                )
        except FileNotFoundError:
            break


def resolve_confined_path(
    raw_path: str,
    approved_roots: Iterable[Path | str],
    *,
    default_root: Path | str | None = None,
    allow_create: bool = False,
) -> Path:
    """Resolve and strictly confine a requested path to approved roots with zero symlink/secret escapes."""
    if not isinstance(raw_path, str):
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Path must be a string")
    cleaned = raw_path.strip()
    if not cleaned:
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Path must not be empty")
    if _has_control_or_nul(cleaned):
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Path contains forbidden control characters")

    # Reject Windows Alternate Data Streams (`file.txt:stream`) while allowing leading drive letter (`C:\...`)
    colon_check = cleaned[2:] if (len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ":") else cleaned
    if ":" in colon_check:
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Alternate data stream syntax refused")

    raw_segments = _split_raw_segments(cleaned)
    if any(seg == ".." for seg in raw_segments):
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Parent directory traversal ('..') is forbidden")

    if is_secret_path(cleaned):
        raise FileTransferPolicyError(ERR_SECRET_PATH_BLOCKED, "Access to secret/credential path is blocked")

    canon_roots: list[Path] = []
    for r in approved_roots:
        rp = Path(os.path.realpath(str(r)))
        canon_roots.append(rp)
    if not canon_roots:
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "No approved file transfer roots configured")

    expanded = os.path.expanduser(cleaned)
    p = Path(expanded)
    if not p.is_absolute():
        base = Path(os.path.realpath(str(default_root))) if default_root is not None else canon_roots[0]
        p = base / p

    # Reject symlinks BEFORE realpath resolves them away
    matched_lexical_root: Path | None = None
    for cr in canon_roots:
        try:
            p.relative_to(cr)
            matched_lexical_root = cr
            break
        except ValueError:
            continue
    if matched_lexical_root is not None:
        _assert_no_symlinks_under_root(matched_lexical_root, p)
    else:
        # Check if the raw lexical path itself is a symlink escaping the root
        try:
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                raise FileTransferPolicyError(ERR_SYMLINK_REFUSED, "Symlink target refused")
        except FileNotFoundError:
            pass

    canon_target = Path(os.path.realpath(str(p)))
    if is_secret_path(canon_target):
        raise FileTransferPolicyError(ERR_SECRET_PATH_BLOCKED, "Canonical path hits secret/credential firewall")

    confined_root: Path | None = None
    for cr in canon_roots:
        try:
            common = os.path.commonpath([os.path.normcase(str(cr)), os.path.normcase(str(canon_target))])
            if common == os.path.normcase(str(cr)):
                confined_root = cr
                break
        except ValueError:
            continue

    if confined_root is None:
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Requested path is outside approved transfer roots")

    # Re-verify no symlinks exist along the confined root -> canonical path
    _assert_no_symlinks_under_root(confined_root, canon_target)

    if not allow_create and not canon_target.exists():
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, "Requested path does not exist")

    return canon_target


def open_regular_nofollow_read(path: Path, approved_roots: Iterable[Path | str]) -> tuple[int, os.stat_result]:
    """Open an existing confined regular file with O_NOFOLLOW + O_NONBLOCK + S_ISREG verification (blocks FIFO DoS)."""
    resolved = resolve_confined_path(str(path), approved_roots, allow_create=False)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(resolved), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) in (40, 62, 92):  # ELOOP across Linux/macOS/BSD
            raise FileTransferPolicyError(ERR_SYMLINK_REFUSED, "Symlink refused by O_NOFOLLOW") from exc
        raise FileTransferPolicyError(ERR_PATH_FORBIDDEN, f"Unable to open file: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise FileTransferPolicyError(ERR_NOT_REGULAR_FILE, "Only regular files may be transferred")
        return fd, st
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def write_all(fd: int, data: bytes | memoryview) -> None:
    """Loop os.write until the entire buffer is written (prevents silent short-write corruption)."""
    view = memoryview(data)
    total = 0
    length = len(view)
    while total < length:
        written = os.write(fd, view[total:])
        if written <= 0:
            raise OSError("Short write returned 0 bytes")
        total += written


def fsync_dir(dir_path: Path) -> None:
    """Best-effort directory fsync for durable atomic rename on POSIX filesystems."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dfd = os.open(str(dir_path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def compute_file_request_mac(
    e2ee_key: bytes,
    *,
    verb: str,
    target_host: str,
    viewer_spki_sha256: str,
    request_id: str = "",
    transfer_id: str = "",
    seq: Any = "",
    path: str = "",
    filename: str = "",
    size: Any = "",
    sha256: str = "",
    chunk_sha256: str = "",
) -> str:
    """Domain-separated HMAC-SHA256 binding a `file.*` request's verb, target, viewer SPKI, and fields."""
    if not isinstance(e2ee_key, (bytes, bytearray)) or len(e2ee_key) != 32:
        raise FileTransferPolicyError(ERR_E2EE_REQUIRED, "32-byte E2EE key required for request MAC")
    mac_key = hmac.new(bytes(e2ee_key), b"chaos-file-req-mac/v1", hashlib.sha256).digest()
    fields = (
        str(verb or "").strip().lower(),
        str(target_host or "").strip(),
        str(viewer_spki_sha256 or "").strip().lower(),
        str(request_id or "").strip(),
        str(transfer_id or "").strip(),
        "" if seq is None else str(seq).strip(),
        str(path or "").strip(),
        str(filename or "").strip(),
        "" if size is None else str(size).strip(),
        str(sha256 or "").strip().lower(),
        str(chunk_sha256 or "").strip().lower(),
    )
    parts = [b"file.req/v1\n"]
    for fval in fields:
        fb = fval.encode("utf-8")
        parts.append(f"{len(fb)}:".encode("ascii") + fb + b"\n")
    return hmac.new(mac_key, b"".join(parts), hashlib.sha256).hexdigest()


def verify_file_request_mac(
    e2ee_key: bytes,
    provided_mac: Any,
    **kwargs: Any,
) -> bool:
    if not isinstance(provided_mac, str) or len(provided_mac.strip()) != 64:
        return False
    expected = compute_file_request_mac(e2ee_key, **kwargs)
    return hmac.compare_digest(expected, provided_mac.strip().lower())


def build_chunk_aad(transfer_id: str, seq: int) -> bytes:
    return f"file.chunk|{transfer_id}|{int(seq)}".encode("utf-8")


def encrypt_file_chunk(e2ee_key: bytes, transfer_id: str, seq: int, raw_bytes: bytes) -> dict[str, Any]:
    """Encrypt a bounded raw chunk with AES-256-GCM bound via AAD to (transfer_id, seq)."""
    if not isinstance(e2ee_key, (bytes, bytearray)) or len(e2ee_key) != 32:
        raise FileTransferPolicyError(ERR_E2EE_REQUIRED, "32-byte AES-256-GCM E2EE key required")
    if len(raw_bytes) > MAX_CHUNK_RAW_BYTES:
        raise FileTransferPolicyError(
            ERR_SIZE_LIMIT_EXCEEDED,
            f"Chunk size {len(raw_bytes)} exceeds MAX_CHUNK_RAW_BYTES ({MAX_CHUNK_RAW_BYTES})",
        )
    nonce = secrets.token_bytes(12)
    aad = build_chunk_aad(transfer_id, seq)
    ct_body, tag = _cc.aes256_gcm_encrypt(bytes(e2ee_key), nonce, raw_bytes, aad)
    ct = ct_body + tag
    return {
        "e2ee_alg": E2EE_ALG,
        "e2ee_nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "e2ee_ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "chunk_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "raw_len": len(raw_bytes),
    }


def decrypt_file_chunk(
    e2ee_key: bytes,
    transfer_id: str,
    seq: int,
    nonce_b64: str,
    ciphertext_b64: str,
    *,
    expected_chunk_sha256: str | None = None,
) -> bytes:
    """Decrypt and authenticate an E2EE AES-256-GCM file chunk, verifying optional chunk SHA-256."""
    if not isinstance(e2ee_key, (bytes, bytearray)) or len(e2ee_key) != 32:
        raise FileTransferPolicyError(ERR_E2EE_REQUIRED, "32-byte AES-256-GCM E2EE key required")
    if not isinstance(nonce_b64, str) or not isinstance(ciphertext_b64, str):
        raise FileTransferPolicyError(ERR_INVALID_CHUNK, "Missing E2EE nonce or ciphertext")
    if len(ciphertext_b64) > MAX_ENCRYPTED_FRAME_BYTES:
        raise FileTransferPolicyError(ERR_SIZE_LIMIT_EXCEEDED, "Encrypted chunk exceeds frame size limit")
    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
        ct = base64.b64decode(ciphertext_b64, validate=True)
    except Exception as exc:
        raise FileTransferPolicyError(ERR_INVALID_CHUNK, "Malformed base64 chunk payload") from exc
    if len(nonce) != 12 or len(ct) < 16:
        raise FileTransferPolicyError(ERR_INVALID_CHUNK, "Invalid AES-256-GCM nonce or ciphertext tag")
    aad = build_chunk_aad(transfer_id, seq)
    try:
        raw = _cc.aes256_gcm_decrypt(bytes(e2ee_key), nonce, ct[:-16], ct[-16:], aad)
    except Exception as exc:
        raise FileTransferPolicyError(ERR_HASH_MISMATCH, "E2EE chunk authentication failed") from exc
    if len(raw) > MAX_CHUNK_RAW_BYTES:
        raise FileTransferPolicyError(ERR_SIZE_LIMIT_EXCEEDED, "Decrypted chunk exceeds MAX_CHUNK_RAW_BYTES")
    if expected_chunk_sha256:
        expected_clean = validate_sha256_hex(expected_chunk_sha256)
        actual = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(actual, expected_clean):
            raise FileTransferPolicyError(ERR_HASH_MISMATCH, "Chunk SHA-256 mismatch")
    return raw


@dataclass(frozen=True)
class FileTransferAuditEntry:
    action: str
    transfer_id: str
    status: str
    size_bytes: int
    error_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "transfer_id": self.transfer_id,
            "status": self.status,
            "size_bytes": int(self.size_bytes),
            "error_code": self.error_code,
        }


def format_redacted_audit_event(
    action: str,
    transfer_id: str,
    *,
    status: str,
    size_bytes: int = 0,
    error_code: str = "",
) -> dict[str, Any]:
    """Produce a zero-PII, zero-content audit log record for file transfer operations."""
    safe_tid = transfer_id[:64] if isinstance(transfer_id, str) else ""
    return FileTransferAuditEntry(
        action=str(action or "")[:40],
        transfer_id=safe_tid,
        status=str(status or "")[:32],
        size_bytes=max(0, int(size_bytes)),
        error_code=str(error_code or "")[:48],
    ).to_dict()
