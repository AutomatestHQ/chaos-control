"""Monotonic child-subagent permission-subset invariant (CC-W2, #126/#125).

A child session may only ever hold ``parent ∩ lease_scope − hard_deny``. The special
``external_directory`` capability is pinned to deny unless the resolved target directory
sits inside the signed ``allowed_roots``. Stdlib only; fails closed with typed codes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

EXTERNAL_DIRECTORY = "external_directory"
PERMISSION_ESCALATION = "PERMISSION_ESCALATION"


class PermissionEscalation(Exception):
    """Raised when a child requests anything outside its effective permission subset."""

    code = PERMISSION_ESCALATION

    def __init__(self, detail: str) -> None:
        super().__init__(f"{PERMISSION_ESCALATION}: {detail}")
        self.detail = detail


@dataclass(frozen=True)
class EffectivePerms:
    tools: frozenset[str]
    hard_deny: frozenset[str]
    allowed_roots: tuple[str, ...]
    external_directory: str = "deny"  # "deny" or "roots-only"


def _norm(items: Iterable[str] | None) -> frozenset[str]:
    return frozenset(str(x).strip() for x in (items or ()) if str(x).strip())


def _canon_roots(roots: Iterable[str | os.PathLike[str]] | None) -> tuple[str, ...]:
    return tuple(sorted({str(Path(r).resolve()) for r in (roots or ())}))


def path_inside_roots(target: str | os.PathLike[str], allowed_roots: Iterable[str]) -> bool:
    """True only when the fully resolved target equals or descends from a resolved root."""
    try:
        resolved = Path(target).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    for root in allowed_roots:
        rp = Path(root).resolve()
        if resolved == rp or rp in resolved.parents:
            return True
    return False


def effective_child_perms(
    parent: Iterable[str],
    lease_scope: Iterable[str],
    hard_deny: Iterable[str],
    *,
    allowed_roots: Iterable[str | os.PathLike[str]] | None = None,
) -> EffectivePerms:
    """Return parent ∩ lease − hard_deny; external_directory is never a blanket grant."""
    deny = _norm(hard_deny)
    tools = (_norm(parent) & _norm(lease_scope)) - deny
    ext_granted = EXTERNAL_DIRECTORY in tools
    return EffectivePerms(
        tools=frozenset(tools - {EXTERNAL_DIRECTORY}),
        hard_deny=deny,
        allowed_roots=_canon_roots(allowed_roots),
        external_directory="roots-only" if ext_granted else "deny",
    )


def external_directory_decision(perms: EffectivePerms, target: str | os.PathLike[str] | None) -> str:
    """'allow' only when granted and the resolved target dir is inside signed allowed_roots."""
    if perms.external_directory == "deny" or target is None or not perms.allowed_roots:
        return "deny"
    return "allow" if path_inside_roots(target, perms.allowed_roots) else "deny"


def split_tool_call_id(tool_call_id: str) -> tuple[str | None, str]:
    """Split '<childSessionId>:<callId>' into (child_session_id, call_id)."""
    raw = str(tool_call_id or "")
    child, sep, call = raw.partition(":")
    if sep and child and call:
        return child, call
    return None, raw


def assert_child_subset(request: dict[str, Any], perms: EffectivePerms) -> tuple[str | None, str]:
    """Raise PermissionEscalation unless the child request fits the effective subset.

    ``request`` keys: ``toolCallId`` (optionally child-prefixed), ``tool``, optional ``path``.
    """
    child, call = split_tool_call_id(str(request.get("toolCallId") or ""))
    tool = str(request.get("tool") or "").strip()
    if not tool:
        raise PermissionEscalation("missing tool")
    if tool in perms.hard_deny:
        raise PermissionEscalation(f"tool {tool!r} is hard-denied")
    path = request.get("path")
    if tool == EXTERNAL_DIRECTORY:
        if external_directory_decision(perms, path) != "allow":
            raise PermissionEscalation("external_directory outside signed allowed_roots")
        return child, call
    if tool not in perms.tools:
        raise PermissionEscalation(f"tool {tool!r} outside parent ∩ lease")
    if path is not None:
        if not perms.allowed_roots or not path_inside_roots(path, perms.allowed_roots):
            raise PermissionEscalation("path outside signed allowed_roots")
    return child, call
