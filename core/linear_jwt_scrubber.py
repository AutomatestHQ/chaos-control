"""Linear-time JWT redaction (GHSA-5m5q-5qj4-gx9h, #151).

The previous ``eyJ[...]{10,}\\.[...]{10,}\\.[...]{10,}`` regex rescans the same run from every
``eyJ`` start, so ``"eyJ" * n`` costs O(n^2). This scanner visits each character a bounded
number of times: it walks maximal ``[A-Za-z0-9_.-]`` runs once, splits each run on ``.`` and
redacts any ``eyJ``-led segment followed by two segments of at least ``MIN_SEGMENT`` chars.
"""

from __future__ import annotations

MIN_SEGMENT = 10
REDACTION = "[REDACTED_TOKEN]"
_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_RUN = _B64URL | {"."}


def _redact_run(run: str) -> str:
    if "eyJ" not in run:
        return run
    segs = run.split(".")
    out: list[str] = []
    i = 0
    n = len(segs)
    while i < n:
        seg = segs[i]
        pos = seg.find("eyJ")
        if (
            pos != -1
            and len(seg) - pos - 3 >= MIN_SEGMENT
            and i + 2 < n
            and len(segs[i + 1]) >= MIN_SEGMENT
            and len(segs[i + 2]) >= MIN_SEGMENT
        ):
            out.append(seg[:pos] + REDACTION)
            i += 3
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
