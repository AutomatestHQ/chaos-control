"""Hashed read-only watcher tokens (CC-W2). Watchers cannot WriteToStdin."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

READ_ONLY_WATCHER = "READ_ONLY_WATCHER"
WRITE_FORBIDDEN = "WATCHER_WRITE_FORBIDDEN"


class WatcherTokenError(PermissionError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def mint_watcher_token(session_id: str) -> tuple[str, str]:
    raw = secrets.token_urlsafe(24)
    digest = hashlib.sha256(f"{session_id}:{raw}".encode("utf-8")).hexdigest()
    return raw, digest


def verify_watcher_token(session_id: str, raw: str, digest: str) -> bool:
    expected = hashlib.sha256(f"{session_id}:{raw}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(expected, str(digest or ""))


def authorize_watcher_action(role: str, action: str) -> dict[str, Any]:
    if role != READ_ONLY_WATCHER:
        return {"ok": True, "role": role, "action": action}
    if str(action) in {"WriteToStdin", "write_stdin", "stdin"}:
        raise WatcherTokenError(WRITE_FORBIDDEN, "READ_ONLY_WATCHER cannot WriteToStdin")
    return {"ok": True, "role": role, "action": action, "read_only": True}


def cascade_revoke(tokens: dict[str, str], session_id: str) -> dict[str, str]:
    return {k: v for k, v in tokens.items() if not k.startswith(f"{session_id}:")}
