"""RFC 8785 JSON Canonicalization Scheme (JCS) for ChaosControl (stdlib-only)."""

from __future__ import annotations

import json
import math
from typing import Any


def _escape_string(val: str) -> str:
    return json.dumps(val, ensure_ascii=False)


def canonicalize(value: Any) -> bytes:
    """Return RFC 8785 canonical UTF-8 JSON bytes."""
    return _serialize(value).encode("utf-8")


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, bool):
        raise TypeError("bool must be handled before int")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("RFC 8785 rejects non-finite numbers")
        if value == 0.0:
            return "0"
        text = json.dumps(value, ensure_ascii=False)
        if text.endswith(".0"):
            return text[:-2]
        return text
    if isinstance(value, list):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value.keys(), key=lambda k: k.encode("utf-16-be")):
            if not isinstance(key, str):
                raise TypeError("RFC 8785 object keys must be strings")
            items.append(_escape_string(key) + ":" + _serialize(value[key]))
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported RFC 8785 type: {type(value)!r}")
