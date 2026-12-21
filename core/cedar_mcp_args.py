"""Post-normalization Cedar MCP arg_* flattening and fail-risky hint cache (#141)."""

from __future__ import annotations

import math
import threading
import unicodedata
from typing import Any
from urllib.parse import unquote

DENY_INEXACT_NUMBER = "DENY_INEXACT_NUMBER"
DENY_PATH_TRAVERSAL = "DENY_PATH_TRAVERSAL"
MAX_SAFE_INT = 2**53

_HINT_CACHE: dict[str, dict[str, Any]] = {}
_HINT_LOCK = threading.Lock()


def normalize_mcp_value(value: Any) -> Any:
    if isinstance(value, str):
        text = unicodedata.normalize("NFKC", unquote(value)).replace("\\", "/")
        while "//" in text:
            text = text.replace("//", "/")
        return text
    if isinstance(value, dict):
        return {str(k): normalize_mcp_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize_mcp_value(v) for v in value]
    return value


def flatten_arg_attrs(arguments: dict[str, Any] | None) -> dict[str, Any]:
    """Flatten normalized MCP arguments onto Cedar `arg_*` attributes.

    Scalars become `arg_<key>`. Nested objects and arrays become `arg_<key>_present`.
    """
    flat: dict[str, Any] = {}
    normalized = normalize_mcp_value(dict(arguments or {}))
    if not isinstance(normalized, dict):
        return flat
    for key, val in normalized.items():
        attr = f"arg_{key}"
        if isinstance(val, (dict, list)):
            flat[f"{attr}_present"] = True
        else:
            flat[attr] = val
    return flat


def _iter_normalized_strings(node: Any) -> list[str]:
    found: list[str] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            found.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return found


def deny_inexact_numbers(arguments: Any) -> dict[str, Any] | None:
    stack = [arguments]
    while stack:
        node = stack.pop()
        if isinstance(node, bool):
            continue
        if isinstance(node, int) and abs(node) > MAX_SAFE_INT:
            return {"ok": False, "error_code": DENY_INEXACT_NUMBER, "reason": "integer_exceeds_2_53"}
        if isinstance(node, float) and (not math.isfinite(node) or abs(node) > MAX_SAFE_INT):
            return {"ok": False, "error_code": DENY_INEXACT_NUMBER, "reason": "inexact_number"}
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return None


def deny_normalized_path_traversal(flat: dict[str, Any]) -> dict[str, Any] | None:
    for key, val in flat.items():
        if not isinstance(val, str):
            continue
        lowered = val.lower()
        if ".." in PathParts(lowered) or lowered.startswith("/etc/") or lowered.startswith("/proc/"):
            return {"ok": False, "error_code": DENY_PATH_TRAVERSAL, "attr": key}
    return None


def PathParts(value: str) -> list[str]:
    return [p for p in value.replace("\\", "/").split("/") if p]


def cache_tools_list_hints(tools: list[dict[str, Any]] | None) -> None:
    """Cache tools/list annotations. Missing hints stay fail-risky (not read-only)."""
    with _HINT_LOCK:
        _HINT_CACHE.clear()
        for tool in tools or []:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "")
            if not name:
                continue
            annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            read_only = annotations.get("readOnlyHint") is True
            _HINT_CACHE[name] = {
                "readOnlyHint": read_only,
                "fail_risky": not read_only,
                "source": "tools/list",
            }


def cached_hint(tool: str) -> dict[str, Any]:
    with _HINT_LOCK:
        hit = _HINT_CACHE.get(str(tool))
        if hit is None:
            return {"readOnlyHint": False, "fail_risky": True, "source": "missing"}
        return dict(hit)


def authorize_mcp_call(
    *,
    method: str,
    tool: str,
    arguments: dict[str, Any] | None,
    client_hints: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate Cedar after normalization. Forged tools/call readOnlyHint is ignored."""
    inexact = deny_inexact_numbers(arguments)
    if inexact:
        return inexact
    normalized = normalize_mcp_value(dict(arguments or {}))
    flat = flatten_arg_attrs(arguments)
    traversal_attrs = dict(flat)
    for idx, text in enumerate(_iter_normalized_strings(normalized)):
        traversal_attrs[f"nested_{idx}"] = text
    traversal = deny_normalized_path_traversal(traversal_attrs)
    if traversal:
        return traversal
    hint = cached_hint(tool)
    forged = bool(client_hints and client_hints.get("readOnlyHint") is True)
    trusted_readonly = bool(hint.get("readOnlyHint")) and not bool(hint.get("fail_risky"))
    if method == "tools/call":
        action = "read_tool" if trusted_readonly else "call_tool"
    else:
        action = "read_tool"
    return {
        "ok": True,
        "action": action,
        "arg_attrs": flat,
        "readOnlyHint": trusted_readonly,
        "ignored_client_readOnlyHint": forged,
        "max_approvals": 1,
    }
