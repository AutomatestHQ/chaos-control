"""CWE-1327 bind preflight (CVE-2026-112346 / GHSA-rp7h-crm7-h5qj, #152).

A listener may bind a wildcard or non-loopback address only when every request is
authenticated. Unauthenticated listeners are refused at startup, before any socket exists.
"""

from __future__ import annotations

import ipaddress

CWE1327_UNAUTHENTICATED_BIND = "CWE1327_UNAUTHENTICATED_BIND"
_WILDCARDS = frozenset({"", "*", "0", "::", "[::]", "0:0:0:0:0:0:0:0", "::0"})
_LOOPBACK_NAMES = frozenset({"localhost", "localhost."})


class BindRefused(PermissionError):
    def __init__(self, host: str) -> None:
        super().__init__(f"{CWE1327_UNAUTHENTICATED_BIND}: refusing unauthenticated bind on {host!r}")
        self.code = CWE1327_UNAUTHENTICATED_BIND
        self.host = host


def is_wildcard_or_public(host: str | None) -> bool:
    text = str(host or "").strip().lower()
    if text in _WILDCARDS:
        return True
    if text in _LOOPBACK_NAMES:
        return False
    try:
        ip = ipaddress.ip_address(text.strip("[]").split("%", 1)[0])
    except ValueError:
        return True  # hostnames may resolve to any interface; treat as exposed
    if ip.is_unspecified:
        return True
    return not ip.is_loopback


def preflight_bind(host: str | None, *, authenticated: bool) -> str:
    """Return ``host`` when safe; raise :class:`BindRefused` for an unauthenticated exposed bind."""
    if is_wildcard_or_public(host) and not authenticated:
        raise BindRefused(str(host or ""))
    return str(host or "")
