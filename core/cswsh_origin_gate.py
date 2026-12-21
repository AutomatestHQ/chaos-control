"""Loopback CSWSH Origin/Host/secret gate and 64-frame stream cap (#145)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

CSWSH_DENIED = "CSWSH_DENIED"
STREAM_FRAME_CAP = 64
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _host_name(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else text
    if text.count(":") == 1:
        return text.split(":", 1)[0]
    return text


def authorize_upgrade(
    *,
    host: str,
    origin: str | None,
    secret: str | None,
    require_origin: bool = False,
) -> dict[str, Any]:
    host_name = _host_name(host)
    if host_name not in _LOOPBACK:
        return {"ok": False, "error_code": CSWSH_DENIED, "reason": "host"}
    if not str(secret or "").strip():
        return {"ok": False, "error_code": CSWSH_DENIED, "reason": "empty_secret"}
    if origin is None or str(origin).strip() == "":
        if require_origin:
            return {"ok": False, "error_code": CSWSH_DENIED, "reason": "missing_origin"}
        return {"ok": True, "host": host_name}
    parts = urlsplit(str(origin).strip())
    if (parts.scheme or "").lower() not in {"http", "https"}:
        return {"ok": False, "error_code": CSWSH_DENIED, "reason": "origin_scheme"}
    origin_host = (parts.hostname or "").lower()
    if origin_host not in _LOOPBACK or parts.username or "@" in (parts.netloc or ""):
        return {"ok": False, "error_code": CSWSH_DENIED, "reason": "origin"}
    return {"ok": True, "host": host_name, "origin": origin_host}


class FrameCap:
    def __init__(self, cap: int = STREAM_FRAME_CAP) -> None:
        self.cap = int(cap)
        self.frames: list[Any] = []

    def push(self, frame: Any) -> dict[str, Any]:
        self.frames.append(frame)
        if len(self.frames) > self.cap:
            self.frames = self.frames[-self.cap :]
            return {"ok": False, "error_code": "STREAM_FRAME_CAP", "kept": len(self.frames)}
        return {"ok": True, "kept": len(self.frames)}
