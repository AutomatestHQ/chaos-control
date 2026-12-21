"""Out-of-band vault secret typing bound to the focused origin (#144)."""

from __future__ import annotations

import base64
import html
import json
from typing import Any, Callable
from urllib.parse import quote, urlsplit

SECRET_ORIGIN_MISMATCH = "SECRET_ORIGIN_MISMATCH"


def _default_port(scheme: str) -> int | None:
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _origin_ok(focused: str, allowed: str) -> bool:
    a = urlsplit(str(focused or "").strip())
    b = urlsplit(str(allowed or "").strip())
    a_scheme = (a.scheme or "").lower()
    b_scheme = (b.scheme or "").lower()
    a_port = a.port if a.port is not None else _default_port(a_scheme)
    b_port = b.port if b.port is not None else _default_port(b_scheme)
    return (
        a_scheme == b_scheme
        and (a.hostname or "").lower().rstrip(".") == (b.hostname or "").lower().rstrip(".")
        and bool(a.hostname)
        and a_port is not None
        and a_port == b_port
    )


def type_vault_secret(
    *,
    secret: str,
    focused_origin: str,
    allowed_origin: str,
    typer: Callable[[str], Any],
) -> dict[str, Any]:
    if not _origin_ok(focused_origin, allowed_origin):
        return {"ok": False, "error_code": SECRET_ORIGIN_MISMATCH, "typed": False}
    typer(str(secret))
    return {"ok": True, "typed": True, "origin": allowed_origin}


def redact_secret_encodings(text: str, secret: str) -> str:
    out = str(text or "")
    raw = str(secret or "")
    if not raw:
        return out
    blob = raw.encode("utf-8")
    variants = {
        raw,
        quote(raw, safe=""),
        quote(raw, safe="/"),
        blob.hex(),
        blob.hex().upper(),
        "".join(f"%{b:02x}" for b in blob),
        "".join(f"%{b:02X}" for b in blob),
        base64.b64encode(blob).decode("ascii"),
        json.dumps(raw)[1:-1],
        html.escape(raw, quote=True),
    }
    for item in sorted(variants, key=len, reverse=True):
        if item:
            out = out.replace(item, "[REDACTED]")
    return out


def mask_password_bboxes(frame: bytearray | bytes, boxes: list[tuple[int, int, int, int]], *, width: int) -> bytes:
    buf = bytearray(frame)
    stride = max(1, int(width))
    for x, y, w, h in boxes:
        for row in range(max(0, y), max(0, y) + max(0, h)):
            start = row * stride + max(0, x)
            end = min(len(buf), start + max(0, w))
            if 0 <= start < len(buf):
                buf[start:end] = b"\x00" * (end - start)
    return bytes(buf)
