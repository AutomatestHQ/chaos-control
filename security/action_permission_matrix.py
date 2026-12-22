"""Per-sub-action permission matrix for leased batch steps (CAZ-CTL-E1 / #157)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

SUB_ACTION_NOT_LEASED = "SUB_ACTION_NOT_LEASED"
SUB_ACTION_SCHEMA = "SUB_ACTION_SCHEMA"


def _norm(v: Any) -> str:
    return str(v or "").strip().lower()


def step_sub_action(step: Mapping[str, Any]) -> tuple[str, str]:
    cmd = _norm(step.get("cmd") or step.get("tool") or step.get("name"))
    family = cmd.split(".", 1)[0] if cmd else ""
    explicit = step.get("sub_action") or step.get("action")
    if explicit:
        sub = _norm(explicit)
    elif "." in cmd:
        sub = cmd.split(".", 1)[1]
    else:
        sub = cmd
    if not family or not sub:
        raise ValueError(SUB_ACTION_SCHEMA)
    return family, sub


def normalize_allowed(entries: Sequence[Any] | None) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for e in entries or ():
        if isinstance(e, str):
            s = _norm(e)
            if not s:
                continue
            if ":" in s:
                fam, sub = s.split(":", 1)
            elif "." in s:
                fam, sub = s.split(".", 1)
            else:
                fam, sub = s, s
            out.add((fam, sub))
        elif isinstance(e, Mapping):
            fam = _norm(e.get("cmd_family") or e.get("family"))
            sub = _norm(e.get("sub_action") or e.get("action") or e.get("cmd"))
            if fam and sub:
                out.add((fam, sub))
        else:
            raise ValueError(SUB_ACTION_SCHEMA)
    return out


def enforce_sub_action(step: Mapping[str, Any], allowed_sub_actions: Sequence[Any] | None) -> dict[str, Any]:
    allowed = normalize_allowed(allowed_sub_actions)
    if not allowed:
        return {"enforced": False}
    fam, sub = step_sub_action(step)
    if (fam, sub) not in allowed and (fam, "*") not in allowed and ("*", sub) not in allowed:
        raise PermissionError(f"{SUB_ACTION_NOT_LEASED}:{fam}:{sub}")
    return {"enforced": True, "cmd_family": fam, "sub_action": sub}
