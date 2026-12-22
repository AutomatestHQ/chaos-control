"""Declared reads/writes state-slice enforcement (MAO-CTL-E1 / #156).

Fail-closed: a step may only mutate declared write keys. Pure stdlib.
"""
from __future__ import annotations

from typing import Any, Mapping

UNDECLARED_STATE_WRITE = "UNDECLARED_STATE_WRITE"
UNDECLARED_STATE_READ = "UNDECLARED_STATE_READ"
STATE_SLICE_SCHEMA = "STATE_SLICE_SCHEMA"


def _key_list(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
        raise ValueError(f"{STATE_SLICE_SCHEMA}:{field}")
    return tuple(value)


def declared_reads_writes(step: Mapping[str, Any]) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None]:
    """Return (reads, writes) or (None, None) when undeclared."""
    has_reads = "reads" in step
    has_writes = "writes" in step
    if not has_reads and not has_writes:
        return None, None
    reads = _key_list(step.get("reads"), "reads") if has_reads else ()
    writes = _key_list(step.get("writes"), "writes") if has_writes else ()
    return reads, writes


def enforce_declared_write(
    step: Mapping[str, Any],
    state_before: Mapping[str, Any],
    state_after: Mapping[str, Any],
) -> dict[str, Any]:
    reads, writes = declared_reads_writes(step)
    if reads is None and writes is None:
        return {"enforced": False}
    allowed = set(writes or ())
    before = dict(state_before or {})
    after = dict(state_after or {})
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    undeclared = [k for k in changed if k not in allowed]
    if undeclared:
        raise ValueError(f"{UNDECLARED_STATE_WRITE}:{','.join(undeclared[:8])}")
    return {
        "enforced": True,
        "reads": list(reads or ()),
        "writes": list(writes or ()),
        "changed_keys": changed,
    }


def project_reads(step: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    reads, _writes = declared_reads_writes(step)
    if reads is None:
        return dict(state or {})
    return {k: (state or {})[k] for k in reads if k in (state or {})}
