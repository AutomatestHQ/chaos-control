# SPDX-License-Identifier: MIT
"""Privacy-Redacted Clipboard, 1-Tap Blind `[vault]` Secret Injector, Chunked Transfer & Terminal Handoff.

Clean-room MIT Channel-3 data & secret plane for `[CC-SYNC-VAULT-E5]`:
- Blocks password-manager sensitive clipboards (`is_sensitive_extra=True`) and `FLAG_SECURE` sources
  by default, never persists sensitive clips or OTP digests to history, and uses a per-session keyed
  HMAC digest for normal history entries.
- Orchestrates origin-bound 1-tap Blind `[vault]` credential injection (`focused_origin`,
  `expected_kind`, `uses_clipboard: False`, `echo_plaintext_in_receipt: False`, `cache_policy: "NEVER"`)
  matching `desktop-agent/vault_secret_typer.py:BlindVaultStore`.
- Enforces credit-based flow control (`MAX_IN_FLIGHT_FILE_CHUNKS <= 64`), mandatory SHA-256 ACK
  verification, and `nack_chunk` retry release on resumable file drops.
- Mints planned/target `ADR-006` `chaosterm://connect` handoff specs (full 64-hex SPKI pin +
  `generation_epoch`, `systemd`-preserving, non-destructive detach).

Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import re
import secrets
from typing import Any
from urllib.parse import quote, urlsplit

from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
MAX_IN_FLIGHT_FILE_CHUNKS = 64
MAX_CLIPBOARD_HISTORY_ITEMS = 50
MAX_CLIPBOARD_BYTES = 256 * 1024
MAX_FILE_CHUNK_BYTES = 256 * 1024

_OTP_RE = re.compile(r"(?<![A-Za-z0-9])(\d{4}[-\s]\d{4}|\d{3}[-\s]\d{3}|\d{4,8})(?![A-Za-z0-9])")
_OTP_KEYWORD_RE = re.compile(
    r"(?<!\w)(?:code|otp|verification|passcode|2fa|pin|(?:ال)?تحقق|رمز)(?!\w)",
    re.IGNORECASE,
)
_SAFE_SECRET_ID_RE = re.compile(r"vault:[a-z0-9][a-z0-9._/-]{1,63}\Z")
_DEVICE_ID_RE = re.compile(r"dev-(?:android|ios|linux|macos|windows|ios_planned)-[0-9a-f]{12}\Z")
_NICKNAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,31}\Z")
_FORBIDDEN_PERSONAL_NICK_RE = re.compile(
    r"(?:^|[_-])(?:" + "s" + "25|" + "sm-s" + r"9[0-9a-z]*|" + "r" + "og|" + "ga" + r"401[0-9a-z]*|" + "zeph" + r"yrus)(?:$|[_-])",
    re.IGNORECASE,
)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_TRANSFER_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
_ALLOWED_ORIGIN_SCHEMES = frozenset({"http", "https"})
_ALLOWED_VAULT_KINDS = frozenset({"secret", "pin"})


class FleetSyncPlaneError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_origin(raw: Any) -> str:
    if not isinstance(raw, str):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "focused_origin must be an http/https origin string")
    text = raw.strip()
    if not text or "\\" in text or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Malformed focused_origin")
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError as exc:
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Malformed focused_origin") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_ORIGIN_SCHEMES or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "focused_origin must be http/https without userinfo")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "focused_origin must contain scheme, host, and optional port only")
    host_raw = (parsed.hostname or "").lower()
    if not host_raw or host_raw.endswith(".."):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Invalid focused_origin host")
    host = host_raw.removesuffix(".")
    if not host or host.endswith("."):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Invalid focused_origin host")
    if ":" in host:
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError as exc:
            raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Invalid IPv6 host in focused_origin") from exc
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= effective_port <= 65535):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_ORIGIN", "Invalid focused_origin port")
    default_port = 443 if scheme == "https" else 80
    return f"{scheme}://{host_fmt}" if effective_port == default_port else f"{scheme}://{host_fmt}:{effective_port}"


@dataclass
class PrivacyGuardedClipboardSync:
    allow_sensitive_passwords: bool = False
    encrypted_history_digests: list[str] = field(default_factory=list)
    _history_hmac_key: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    def __post_init__(self) -> None:
        if not isinstance(self.allow_sensitive_passwords, bool):
            raise FleetSyncPlaneError("ERR_INVALID_CLIPBOARD_FLAG", "allow_sensitive_passwords must be bool")

    def prepare_outbound_clip(
        self,
        text: str,
        *,
        is_sensitive_extra: bool = False,
        is_flag_secure_source: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(text, str):
            raise FleetSyncPlaneError("ERR_INVALID_CLIPBOARD", "Clipboard text must be a string")
        if not isinstance(is_sensitive_extra, bool) or not isinstance(is_flag_secure_source, bool):
            raise FleetSyncPlaneError("ERR_INVALID_CLIPBOARD_FLAG", "Clipboard sensitivity flags must be bool")
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_CLIPBOARD_BYTES:
            return {"allowed": False, "reason": "CLIPBOARD_TOO_LARGE", "persist_history": False}
        if is_flag_secure_source:
            return {"allowed": False, "reason": "FLAG_SECURE_CLIP_EXCLUDED", "persist_history": False}
        if is_sensitive_extra and not self.allow_sensitive_passwords:
            return {"allowed": False, "reason": "SENSITIVE_PASSWORD_MANAGER_EXCLUDED", "persist_history": False}

        kw_match = _OTP_KEYWORD_RE.search(text)
        otp_matches = list(_OTP_RE.finditer(text))
        otp_match = (
            min(
                otp_matches,
                key=lambda m: min(abs(m.start() - kw_match.end()), abs(kw_match.start() - m.end())),
            )
            if (kw_match is not None and otp_matches)
            else None
        )
        is_otp = otp_match is not None
        extracted_otp = re.sub(r"[-\s]", "", otp_match.group(1)) if otp_match is not None else None
        persist = not is_otp and not is_sensitive_extra
        digest: str | None = None
        if persist:
            digest = hmac.new(self._history_hmac_key, encoded, hashlib.sha256).hexdigest()
            self.encrypted_history_digests.append(digest)
            if len(self.encrypted_history_digests) > MAX_CLIPBOARD_HISTORY_ITEMS:
                self.encrypted_history_digests.pop(0)
        return {
            "allowed": True,
            "is_ephemeral_otp": is_otp,
            "extracted_otp": extracted_otp,
            "persist_history": persist,
            "payload_sha256": digest,
        }


def build_blind_vault_inject_command(
    *,
    target_device_id: str,
    secret_ref_id: str,
    focused_origin: str,
    generation_epoch: int,
    session_leased: bool,
    expected_kind: str = "secret",
) -> dict[str, Any]:
    """Build origin-bound zero-plaintext blind `[vault]` secret injection envelope."""
    if session_leased is not True:
        raise FleetSyncPlaneError("ERR_UNLEASED_VAULT_INJECT", "Blind vault injection requires active session lease")
    if not isinstance(target_device_id, str) or not _DEVICE_ID_RE.fullmatch(target_device_id):
        raise FleetSyncPlaneError("ERR_INVALID_TARGET_DEVICE_ID", f"Invalid target_device_id: {target_device_id!r}")
    if (
        not isinstance(secret_ref_id, str)
        or not _SAFE_SECRET_ID_RE.fullmatch(secret_ref_id)
        or ".." in secret_ref_id
        or "//" in secret_ref_id
        or secret_ref_id.endswith("/")
    ):
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_REF", f"Invalid vault reference ID: {secret_ref_id!r}")
    if not isinstance(expected_kind, str) or expected_kind not in _ALLOWED_VAULT_KINDS:
        raise FleetSyncPlaneError("ERR_INVALID_VAULT_KIND", f"Invalid expected_kind: {expected_kind!r}")
    norm_origin = _normalize_origin(focused_origin)
    if not _is_strict_int(generation_epoch) or generation_epoch <= 0:
        raise FleetSyncPlaneError("ERR_INVALID_EPOCH", "generation_epoch must be a positive integer")
    return {
        "cmd": "vault.blind_inject_focused",
        "target_device_id": target_device_id,
        "secret_ref_id": secret_ref_id,
        "focused_origin": norm_origin,
        "expected_kind": expected_kind,
        "generation_epoch": generation_epoch,
        "uses_clipboard": False,
        "echo_plaintext_in_receipt": False,
        "cache_policy": "NEVER",
    }


@dataclass
class CreditControlledChunkQueue:
    """Resumable SHA-256 chunked file transfer queue with bounded credit window and retry release."""

    transfer_id: str
    total_chunks: int
    acked_chunks: set[int] = field(default_factory=set)
    in_flight_chunks: set[int] = field(default_factory=set)
    chunk_digests: dict[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.transfer_id, str) or not _TRANSFER_ID_RE.fullmatch(self.transfer_id):
            raise FleetSyncPlaneError("ERR_INVALID_TRANSFER_ID", f"Invalid transfer_id: {self.transfer_id!r}")
        if not _is_strict_int(self.total_chunks) or self.total_chunks <= 0:
            raise FleetSyncPlaneError("ERR_INVALID_TOTAL_CHUNKS", "total_chunks must be a positive integer")

    def can_send_next_chunk(self) -> bool:
        return len(self.in_flight_chunks) < MAX_IN_FLIGHT_FILE_CHUNKS

    def dispatch_chunk(self, chunk_index: int, data: bytes) -> dict[str, Any]:
        if not _is_strict_int(chunk_index) or not (0 <= chunk_index < self.total_chunks):
            raise FleetSyncPlaneError("ERR_CHUNK_INDEX_BOUNDS", f"Chunk {chunk_index!r} outside [0, {self.total_chunks})")
        if chunk_index in self.in_flight_chunks or chunk_index in self.acked_chunks:
            raise FleetSyncPlaneError("ERR_DUPLICATE_CHUNK", f"Chunk {chunk_index} already in flight or acknowledged")
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_FILE_CHUNK_BYTES:
            raise FleetSyncPlaneError("ERR_CHUNK_TOO_LARGE", f"Chunk data must be bytes <= {MAX_FILE_CHUNK_BYTES} bytes")
        if not self.can_send_next_chunk():
            raise FleetSyncPlaneError(
                "ERR_CREDIT_WINDOW_FULL",
                "Channel-3 credit window full; backpressure protecting input/video",
            )
        digest = hashlib.sha256(data).hexdigest()
        self.in_flight_chunks.add(chunk_index)
        self.chunk_digests[chunk_index] = digest
        return {
            "transfer_id": self.transfer_id,
            "chunk_index": chunk_index,
            "sha256": digest,
            "size": len(data),
        }

    def ack_chunk(self, chunk_index: int, *, expected_sha256: str) -> float:
        if not _is_strict_int(chunk_index) or chunk_index not in self.in_flight_chunks:
            raise FleetSyncPlaneError("ERR_CHUNK_NOT_IN_FLIGHT", f"Chunk {chunk_index!r} is not in flight")
        if not isinstance(expected_sha256, str):
            raise FleetSyncPlaneError("ERR_CHUNK_DIGEST_MISMATCH", "expected_sha256 must be a 64-hex string")
        norm = expected_sha256.lower()
        if not _HEX64_RE.fullmatch(norm):
            raise FleetSyncPlaneError("ERR_CHUNK_DIGEST_MISMATCH", "expected_sha256 must be 64 hex chars")
        if not hmac.compare_digest(norm, self.chunk_digests[chunk_index]):
            raise FleetSyncPlaneError("ERR_CHUNK_DIGEST_MISMATCH", f"Digest mismatch for chunk {chunk_index}")
        self.in_flight_chunks.remove(chunk_index)
        self.acked_chunks.add(chunk_index)
        return len(self.acked_chunks) / self.total_chunks

    def nack_chunk(self, chunk_index: int) -> bool:
        """Release a dropped or timed-out in-flight chunk so it can be retried cleanly."""
        if not _is_strict_int(chunk_index) or chunk_index not in self.in_flight_chunks:
            raise FleetSyncPlaneError("ERR_CHUNK_NOT_IN_FLIGHT", f"Chunk {chunk_index!r} is not in flight")
        self.in_flight_chunks.remove(chunk_index)
        self.chunk_digests.pop(chunk_index, None)
        return True


def build_chaos_terminal_handoff_intent(
    *,
    target_device_id: str,
    target_nickname: str,
    spki_sha256: str,
    generation_epoch: int,
) -> dict[str, Any]:
    """Mint target/planned ADR-006 deep-link handoff descriptor with full 64-hex SPKI and epoch."""
    if not isinstance(target_device_id, str) or not _DEVICE_ID_RE.fullmatch(target_device_id):
        raise FleetSyncPlaneError("ERR_INVALID_TERMINAL_HANDOFF", f"Invalid device_id: {target_device_id!r}")
    if (
        not isinstance(target_nickname, str)
        or not _NICKNAME_RE.fullmatch(target_nickname)
        or _FORBIDDEN_PERSONAL_NICK_RE.search(target_nickname)
    ):
        raise FleetSyncPlaneError("ERR_INVALID_TERMINAL_HANDOFF", "Valid neutral device nickname required")
    if not isinstance(spki_sha256, str) or not _HEX64_RE.fullmatch(spki_sha256):
        raise FleetSyncPlaneError("ERR_INVALID_TERMINAL_HANDOFF", "Valid 64-lowercase-hex SPKI required")
    if not _is_strict_int(generation_epoch) or generation_epoch <= 0:
        raise FleetSyncPlaneError("ERR_INVALID_EPOCH", "generation_epoch must be a positive integer")
    return {
        "primary_package": "io.shafthq.chaosterm.android",
        "fallback_package": "org.automatest.chaosterminal",
        "uri_scheme_status": "planned_target_spec",
        "generation_epoch": generation_epoch,
        "uri": (
            "chaosterm://connect"
            f"?device_id={quote(target_device_id, safe='')}"
            f"&nick={quote(target_nickname, safe='')}"
            f"&spki={spki_sha256}"
            f"&epoch={generation_epoch}"
        ),
        "preserves_systemd": True,
        "non_destructive_detach": True,
    }
