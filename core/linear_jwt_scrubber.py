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


def _b64url_prefix(seg: str, *, allow_suffix: bool) -> int | None:
    """Return consumed prefix length of a base64url segment (0-2 trailing '=', body >= MIN_SEGMENT).

    When ``allow_suffix`` is True and '=' is followed by non-'=' characters (e.g. ``sig=ok`` or
    ``sig=eyJ...``), return the index of the '=' delimiter so the trailing text is preserved/rescanned.
    Pure trailing padding of 3+ '=' remains rejected.
    """
    eq = seg.find("=")
    if eq == -1:
        return len(seg) if len(seg) >= MIN_SEGMENT else None
    if eq < MIN_SEGMENT:
        return None
    eq_end = eq
    n = len(seg)
    while eq_end < n and seg[eq_end] == "=":
        eq_end += 1
    if eq_end == n:
        return n if (eq_end - eq) <= 2 else None
    return eq if allow_suffix else None


def _find_header_start(seg: str) -> tuple[int, str] | None:
    """Find last valid eyJ-led base64url header segment (0-2 trailing '=') in O(len(seg))."""
    end = len(seg)
    while end > 0 and seg[end - 1] == "=":
        end -= 1
    if len(seg) - end > 2:
        return None
    last_eq = seg.rfind("=", 0, end)
    pos = seg.find("eyJ", last_eq + 1, end)
    if pos == -1 or end - pos - 3 < MIN_SEGMENT:
        return None
    return pos, seg[pos:end]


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
            if i + 2 < n and _b64url_prefix(segs[i + 1], allow_suffix=False) is not None:
                sig_len = _b64url_prefix(segs[i + 2], allow_suffix=True)
                if sig_len is not None:
                    out.append(seg[:pos] + REDACTION)
                    if sig_len < len(segs[i + 2]):
                        segs[i + 2] = segs[i + 2][sig_len:]
                        i += 2
                    else:
                        if i + 3 < n:
                            out.append(".")
                        i += 3
                    continue
            pay_len = _b64url_prefix(segs[i + 1], allow_suffix=True)
            if pay_len is not None and _is_alg_none_header(hdr_body):
                out.append(seg[:pos] + REDACTION)
                if pay_len < len(segs[i + 1]):
                    segs[i + 1] = segs[i + 1][pay_len:]
                    i += 1
                elif i + 2 < n and segs[i + 2] == "":
                    if i + 3 < n:
                        out.append(".")
                    i += 3
                else:
                    if i + 2 < n:
                        out.append(".")
                    i += 2
                continue
        out.append(seg)
        if i + 1 < n:
            out.append(".")
        i += 1
    return "".join(out)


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
