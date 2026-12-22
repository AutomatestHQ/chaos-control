"""Authenticated loopback MCP/inspection guard (MAO-CTL-E1 / #156)."""
from __future__ import annotations

import hmac
import sys
from pathlib import Path
from typing import Mapping

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core.transport_guards import validate_loopback_request

INSPECT_AUTH_REQUIRED = "INSPECT_AUTH_REQUIRED"
INSPECT_HOST_INVALID = "INSPECT_HOST_INVALID"
PREVIEW_MAX_CHARS = 2000


def require_loopback_host(headers: Mapping[str, str]) -> None:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if not validate_loopback_request(lowered.get("host", ""), lowered.get("origin")):
        raise PermissionError(INSPECT_HOST_INVALID)


def require_bearer(headers: Mapping[str, str], expected_token: str) -> None:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    auth = lowered.get("authorization", "")
    if not expected_token or not auth.startswith("Bearer "):
        raise PermissionError(INSPECT_AUTH_REQUIRED)
    got = auth[len("Bearer ") :]
    if not hmac.compare_digest(got, expected_token):
        raise PermissionError(INSPECT_AUTH_REQUIRED)


def guard_inspect_request(headers: Mapping[str, str], expected_token: str) -> None:
    require_loopback_host(headers)
    require_bearer(headers, expected_token)


def preview_untrusted_state(value: object, *, max_chars: int = PREVIEW_MAX_CHARS) -> dict[str, object]:
    text = value if isinstance(value, str) else repr(value)
    truncated = len(text) > max_chars
    return {
        "untrusted_user_state": True,
        "truncated": truncated,
        "preview": text[:max_chars],
    }


def cap_inspect_response(resp: object, *, max_chars: int = PREVIEW_MAX_CHARS) -> object:
    """Cap diagnostic state previews; leave ordinary MCP payloads intact."""
    if not isinstance(resp, dict):
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        return resp
    cmd = str(structured.get("cmd") or "")
    if cmd not in {"session.status", "desktop.observe"} and "state" not in structured and "preview" not in structured:
        return resp
    capped = dict(structured)
    for key in ("state", "preview", "tree", "nodes"):
        if key in capped:
            capped[key] = preview_untrusted_state(capped[key], max_chars=max_chars)
    out = dict(resp)
    out_result = dict(result)
    out_result["structuredContent"] = capped
    out["result"] = out_result
    return out
