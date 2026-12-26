"""Linear-time JWT redaction (GHSA-5m5q-5qj4-gx9h, #151).

The previous ``eyJ[...]{10,}\\.[...]{10,}\\.[...]{10,}`` regex rescans the same run from every
``eyJ`` start, so ``"eyJ" * n`` costs O(n^2). This scanner visits each character a bounded
number of times: it walks maximal ``[A-Za-z0-9_.=-]`` runs once, splits each run on ``.`` and
redacts any ``eyJ``-led segment followed by two base64url (optionally ``=``-padded) segments
of at least ``MIN_SEGMENT`` chars, or a 2-segment unsigned ``alg: none`` JWT (with optional
trailing ``.``).
"""

from __future__ import annotations

import base64
import json

MIN_SEGMENT = 10
REDACTION = "[REDACTED_TOKEN]"
_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_RUN = _B64URL | {".", "="}


def _b64url_body(seg: str) -> str | None:
    """Return unpadded base64url body if valid (0-2 trailing '=', len >= MIN_SEGMENT)."""
    stripped = seg.rstrip("=")
    pad = len(seg) - len(stripped)
    if pad > 2 or "=" in stripped or len(stripped) < MIN_SEGMENT:
        return None
    return stripped


def _find_header_start(seg: str) -> tuple[int, str] | None:
    """Find first valid eyJ-led base64url header segment in O(len(seg))."""
    search_from = 0
    while True:
        pos = seg.find("eyJ", search_from)
        if pos == -1:
            return None
        part = seg[pos:]
        stripped = part.rstrip("=")
        pad = len(part) - len(stripped)
        if pad > 2:
            eq_idx = seg.find("=", pos)
            if eq_idx == -1:
                return None
            search_from = eq_idx + 1
            continue
        eq_in_body = stripped.find("=")
        if eq_in_body != -1:
            search_from = pos + eq_in_body + 1
            continue
        if len(stripped) - 3 >= MIN_SEGMENT:
            return pos, stripped
        return None


def _is_alg_none_header(header_body: str) -> bool:
    rem = len(header_body) % 4
    if rem == 1:
        return False
    padded = header_body + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return False
    return isinstance(obj, dict) and isinstance(obj.get("alg"), str) and obj["alg"].lower() == "none"


def _redact_run(run: str) -> str:
    if "eyJ" not in run:
        return run
    segs = run.split(".")
    out: list[str] = []
    i = 0
    n = len(segs)
    while i < n:
        seg = segs[i]
        hdr = _find_header_start(seg) if i + 1 < n and "eyJ" in seg else None
        if hdr is not None:
            pos, hdr_body = hdr
            if (
                i + 2 < n
                and _b64url_body(segs[i + 1]) is not None
                and _b64url_body(segs[i + 2]) is not None
            ):
                out.append(seg[:pos] + REDACTION)
                i += 3
                continue
            if _b64url_body(segs[i + 1]) is not None and _is_alg_none_header(hdr_body):
                out.append(seg[:pos] + REDACTION)
                i += 3 if (i + 2 < n and segs[i + 2] == "") else 2
                continue
        out.append(seg)
        i += 1
    return ".".join(out)


def scrub_jwts_linear(text: str) -> str:
    """Redact JWT-shaped tokens in O(len(text)) without regex backtracking."""
    if not isinstance(text, str) or "eyJ" not in text:
        return text
    parts: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] in _RUN:
            j = i
            while j < n and text[j] in _RUN:
                j += 1
            parts.append(_redact_run(text[i:j]))
            i = j
        else:
            j = i
            while j < n and text[j] not in _RUN:
                j += 1
            parts.append(text[i:j])
            i = j
    return "".join(parts)
