"""MCP tool schema SHA-256 pin and secret-free settings (#145)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

MCP_PIN_MISMATCH = "MCP_PIN_MISMATCH"
MCP_SECRET_IN_SETTINGS = "MCP_SECRET_IN_SETTINGS"
_SECRET_KEYS = frozenset({"api_key", "apikey", "token", "secret", "password", "authorization"})


def schema_digest(schema: Any) -> str:
    blob = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def pin_tool_schema(name: str, schema: Any, expected_sha256: str) -> dict[str, Any]:
    digest = schema_digest(schema)
    if digest != str(expected_sha256 or "").strip().lower():
        return {"ok": False, "error_code": MCP_PIN_MISMATCH, "tool": name, "digest": digest}
    return {"ok": True, "tool": name, "digest": digest}


def reject_plaintext_mcp_secrets(settings: dict[str, Any] | None) -> dict[str, Any]:
    stack: list[Any] = [settings or {}]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, val in node.items():
                if str(key).lower() in _SECRET_KEYS and val not in (None, "", "[REDACTED]"):
                    return {"ok": False, "error_code": MCP_SECRET_IN_SETTINGS, "key": str(key)}
                stack.append(val)
        elif isinstance(node, list):
            stack.extend(node)
    return {"ok": True}
