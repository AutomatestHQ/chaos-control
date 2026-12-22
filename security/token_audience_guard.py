"""Zero ambient token forwarding (CAZ-CTL-E1 / #157)."""
from __future__ import annotations

from typing import Mapping

AMBIENT_AUTH_HEADERS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-forwarded-user",
    "x-forwarded-authorization",
)


def strip_ambient_auth_headers(headers: Mapping[str, str], *, audience_bound: bool = False) -> dict[str, str]:
    if audience_bound:
        return {str(k): str(v) for k, v in (headers or {}).items()}
    blocked = {h.lower() for h in AMBIENT_AUTH_HEADERS}
    return {str(k): str(v) for k, v in (headers or {}).items() if str(k).lower() not in blocked}


def reject_unauthenticated_forwarded_user(headers: Mapping[str, str], *, mtls_or_hmac: bool) -> None:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if "x-forwarded-user" in lowered and not mtls_or_hmac:
        raise PermissionError("FORWARDED_USER_UNTRUSTED")
