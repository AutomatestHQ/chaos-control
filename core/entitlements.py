"""Static EntitlementProfile vs ephemeral etag-guarded Grant (CC-W1, MAX_APPROVALS = 1)."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from core.rfc8785 import canonicalize
from security import chaos_crypto as cc

__all__ = ["EntitlementError", "EntitlementProfile", "Grant", "mint_grant"]

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class EntitlementError(ValueError):
    def __init__(self, code: str, message: str = "", status: int = 403) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.status = status


def _now_ms() -> int:
    return int(time.time() * 1000)


def _str_tuple(val: Any, name: str) -> tuple[str, ...]:
    if not isinstance(val, (list, tuple)) or not val or not all(isinstance(v, str) and v.strip() for v in val):
        raise EntitlementError("ENTITLEMENT_INVALID", f"{name} must be a non-empty list of strings")
    return tuple(sorted({v.strip().lower() for v in val}))


@dataclass(frozen=True)
class EntitlementProfile:
    entitlement_id: str
    allowed_slots: tuple[str, ...]
    allowed_command_prefixes: tuple[str, ...]
    max_request_duration_ms: int

    def __post_init__(self) -> None:
        if not isinstance(self.entitlement_id, str) or not _ID_RE.fullmatch(self.entitlement_id):
            raise EntitlementError("ENTITLEMENT_INVALID", "entitlement_id")
        object.__setattr__(self, "allowed_slots", _str_tuple(self.allowed_slots, "allowed_slots"))
        object.__setattr__(
            self, "allowed_command_prefixes", _str_tuple(self.allowed_command_prefixes, "allowed_command_prefixes")
        )
        dur = self.max_request_duration_ms
        if isinstance(dur, bool) or not isinstance(dur, int) or not (0 < dur <= cc.MAX_CAMPAIGN_LEASE_TTL_MS):
            raise EntitlementError("ENTITLEMENT_INVALID", "max_request_duration_ms out of range")

    def to_dict(self) -> dict[str, Any]:
        return {
            "entitlement_id": self.entitlement_id,
            "allowed_slots": list(self.allowed_slots),
            "allowed_command_prefixes": list(self.allowed_command_prefixes),
            "max_request_duration_ms": self.max_request_duration_ms,
        }

    @property
    def digest_sha256(self) -> str:
        return hashlib.sha256(canonicalize(self.to_dict())).hexdigest()

    def permits(self, slot: str, command: str) -> bool:
        if not isinstance(slot, str) or not isinstance(command, str):
            return False
        cmd = command.strip().lower()
        if slot.strip().lower() not in self.allowed_slots or not cmd:
            return False
        return any(cmd == p or (p.endswith(".") and cmd.startswith(p)) for p in self.allowed_command_prefixes)


@dataclass
class Grant:
    grant_id: str
    entitlement_digest_sha256: str
    etag: str
    expires_at_ms: int
    revoked: bool = False
    epoch: int = 1
    approvals_consumed: int = cc.MAX_APPROVALS
    _history: list[str] = field(default_factory=list, repr=False)

    def is_active(self, now_ms: int | None = None) -> bool:
        if self.revoked:
            return False
        if (now_ms if now_ms is not None else _now_ms()) >= self.expires_at_ms:
            self.revoked = True  # auto-revoke on TTL expiry
            self._rotate()
            return False
        return True

    def _rotate(self) -> None:
        self._history.append(self.etag)
        self.etag = secrets.token_hex(16)

    def _require_etag(self, if_match: str) -> None:
        if not isinstance(if_match, str) or not hmac.compare_digest(if_match.encode(), self.etag.encode()):
            raise EntitlementError("GRANT_ETAG_MISMATCH", "If-Match does not match current etag", status=412)

    def revoke(self, if_match: str) -> str:
        self._require_etag(if_match)
        self.revoked = True
        self._rotate()
        return self.etag

    def advance_epoch(self, if_match: str, now_ms: int | None = None) -> str:
        self._require_etag(if_match)
        if not self.is_active(now_ms):
            raise EntitlementError("GRANT_INACTIVE", "grant expired or revoked")
        self.epoch += 1
        self._rotate()
        return self.etag

    def authorize(self, profile: EntitlementProfile, slot: str, command: str, now_ms: int | None = None) -> None:
        if not hmac.compare_digest(profile.digest_sha256, self.entitlement_digest_sha256):
            raise EntitlementError("GRANT_ENTITLEMENT_MISMATCH")
        if not self.is_active(now_ms):
            raise EntitlementError("GRANT_INACTIVE", "grant expired or revoked")
        if not profile.permits(slot, command):
            raise EntitlementError("ENTITLEMENT_DENIED", f"{slot}:{command}")


def mint_grant(
    profile: EntitlementProfile,
    *,
    ttl_ms: int,
    approvals_consumed: int = 0,
    now_ms: int | None = None,
) -> Grant:
    """Mint a Grant; consumes the single upfront approval (MAX_APPROVALS = 1)."""
    if isinstance(approvals_consumed, bool) or not isinstance(approvals_consumed, int) or approvals_consumed < 0:
        raise EntitlementError("ENTITLEMENT_INVALID", "approvals_consumed")
    if approvals_consumed >= cc.MAX_APPROVALS:
        raise EntitlementError("APPROVAL_BUDGET_EXCEEDED", "MAX_APPROVALS = 1 already consumed", status=409)
    if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int) or not (0 < ttl_ms <= profile.max_request_duration_ms):
        raise EntitlementError("GRANT_TTL_INVALID", "ttl_ms must be within the entitlement max duration")
    start = now_ms if now_ms is not None else _now_ms()
    return Grant(
        grant_id=secrets.token_urlsafe(16),
        entitlement_digest_sha256=profile.digest_sha256,
        etag=secrets.token_hex(16),
        expires_at_ms=start + ttl_ms,
        approvals_consumed=approvals_consumed + 1,
    )
