"""Transport hardening helpers (CC-W1). Pure stdlib, fail closed."""
from __future__ import annotations

import os
import re
import stat
import threading
from typing import Any, Callable, Mapping
from urllib.parse import urljoin, urlsplit

__all__ = [
    "TransportGuardError",
    "reject_cross_origin_redirect",
    "SingleFlightRefresher",
    "reject_pac_url",
    "AimdController",
    "redact_headers",
    "validate_loopback_request",
    "ensure_cred_file_0600",
    "SENSITIVE_HEADERS",
]

SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "dpop"}
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_PORT_RE = re.compile(r"^(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?$")


class TransportGuardError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        raise TransportGuardError("CC_ERR_BAD_URL", "absolute URL required")
    try:
        port = parts.port
    except ValueError as exc:
        raise TransportGuardError("CC_ERR_BAD_URL", "bad port") from exc
    return scheme, host, port if port is not None else _DEFAULT_PORTS.get(scheme, -1)


def reject_cross_origin_redirect(original_url: str, location: str) -> str:
    """Return the resolved redirect target if same-origin, else raise (auth never forwarded)."""
    target = urljoin(original_url, location or "")
    if _origin(original_url) != _origin(target):
        raise TransportGuardError("CC_ERR_CROSS_ORIGIN_REDIRECT", "redirect leaves origin")
    return target


def reject_pac_url(url: str) -> str:
    """Only https:// PAC URLs are acceptable (ftp://, file://, http:// rejected)."""
    parts = urlsplit(url or "")
    if (parts.scheme or "").lower() != "https" or not parts.hostname:
        raise TransportGuardError("CC_ERR_PAC_SCHEME_DENIED", "PAC URL must be https")
    return url


class SingleFlightRefresher:
    """Coalesce concurrent 401s into exactly one token refresh; at most one retry."""

    def __init__(self, refresh: Callable[[], Any]) -> None:
        self._refresh = refresh
        self._lock = threading.Lock()
        self._generation = 0
        self._token: Any = None
        self.refresh_count = 0

    @property
    def generation(self) -> int:
        return self._generation

    def refresh(self, seen_generation: int) -> Any:
        with self._lock:
            if self._generation == seen_generation:
                self._token = self._refresh()
                self._generation += 1
                self.refresh_count += 1
            return self._token

    def call(self, request: Callable[[Any], tuple[int, Any]], token: Any) -> tuple[int, Any]:
        gen = self._generation
        status, body = request(token)
        if status != 401:
            return status, body
        return request(self.refresh(gen))


class AimdController:
    """Additive-increase / multiplicative-decrease concurrency window."""

    def __init__(self, minimum: int = 1, maximum: int = 16, clean_windows: int = 3) -> None:
        if minimum < 1 or maximum < minimum or clean_windows < 1:
            raise ValueError("invalid AIMD bounds")
        self.min = minimum
        self.max = maximum
        self.clean_windows = clean_windows
        self.limit = maximum
        self._clean = 0

    def on_response(self, status: int, remaining: int | None = None, quota: int | None = None) -> int:
        """Update the window; returns the HTTP status unchanged (429 is never mapped to 500)."""
        throttled = status == 429 or (
            remaining is not None and quota is not None and quota > 0 and remaining < quota * 0.10
        )
        if throttled:
            self.limit = max(self.min, self.limit // 2)
            self._clean = 0
        else:
            self._clean += 1
            if self._clean >= self.clean_windows:
                self.limit = min(self.max, self.limit + 1)
                self._clean = 0
        if (
            remaining is not None
            and quota is not None
            and isinstance(quota, int)
            and not isinstance(quota, bool)
            and quota > 0
            and isinstance(remaining, int)
            and not isinstance(remaining, bool)
        ):
            try:
                from core.terminal_hud_status import note_usage_pct

                note_usage_pct(int(round((quota - remaining) * 100 / quota)))
            except Exception:
                pass
        return status


def redact_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    return {
        k: ("[REDACTED]" if str(k).lower() in SENSITIVE_HEADERS else v)
        for k, v in dict(headers or {}).items()
    }


def _host_ok(value: str) -> bool:
    m = _HOST_PORT_RE.match(value.strip().lower())
    if not m:
        return False
    port = m.group(2)
    return port is None or 0 < int(port) <= 65535


def validate_loopback_request(host: str, origin: str | None) -> bool:
    """True only when Host (and Origin, if present) are loopback (DNS-rebinding guard)."""
    if not isinstance(host, str) or not host or not _host_ok(host):
        return False
    if origin is None or origin == "":
        return True
    if not isinstance(origin, str) or origin.strip().lower() == "null":
        return False
    parts = urlsplit(origin.strip())
    if (parts.scheme or "").lower() not in ("http", "https"):
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
        return False
    return _host_ok(parts.netloc)


def ensure_cred_file_0600(path: str | os.PathLike[str]) -> None:
    """Fail closed unless path is a regular non-symlink file; tighten mode to 0600."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise TransportGuardError("CC_ERR_CRED_FILE_UNSAFE", "credential file must be a regular file")
    if stat.S_IMODE(st.st_mode) != 0o600:
        os.chmod(path, 0o600)
        if stat.S_IMODE(os.lstat(path).st_mode) != 0o600:
            raise TransportGuardError("CC_ERR_CRED_FILE_UNSAFE", "could not set 0600")
