"""Five-role live router with 0600 env credentials and offline_strict egress."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.safe_fs import read_regular_file

ROLES: tuple[str, ...] = ("speech", "brain", "decide", "motor", "verify")
DEFAULT_ENV_PATH = Path.home() / ".config" / "chaos-control" / "env"
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


def load_env_file(path: str | Path | None = None) -> dict[str, str]:
    target = Path(path) if path else DEFAULT_ENV_PATH
    if not target.exists():
        return {}
    if os.name == "posix":
        mode = os.stat(target).st_mode & 0o777
        if mode & 0o077:
            raise PermissionError("chaos-control env file must be 0600")
    raw = read_regular_file(target, limit=64 * 1024)
    if raw is None:
        raise ValueError("env file unreadable")
    out: dict[str, str] = {}
    for line in raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        out[key.strip()] = val.strip()
    return out


def assert_egress_allowed(url: str, *, offline_strict: bool) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if offline_strict and host not in _LOOPBACK:
        raise PermissionError("offline_strict blocks non-loopback egress")


class LiveRouter:
    def __init__(
        self,
        profiles: dict[str, dict[str, Any]] | None = None,
        *,
        env_path: str | Path | None = None,
        offline_strict: bool = False,
    ) -> None:
        self.profiles = profiles or {role: {"provider": "offline"} for role in ROLES}
        missing = [role for role in ROLES if role not in self.profiles]
        if missing:
            raise ValueError(f"missing live-router roles: {missing}")
        self.offline_strict = bool(offline_strict)
        self.env = load_env_file(env_path)

    def route(self, role: str, *, url: str = "") -> dict[str, Any]:
        if role not in ROLES:
            raise ValueError(f"unknown role {role}")
        profile = dict(self.profiles[role])
        if url:
            assert_egress_allowed(url, offline_strict=self.offline_strict)
        return {
            "ok": True,
            "role": role,
            "provider": profile.get("provider", "offline"),
            "offline_strict": self.offline_strict,
            "credential_present": bool(self.env),
        }
