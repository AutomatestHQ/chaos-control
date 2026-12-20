"""Per-surface capability-scoped leases and unlink token revocation."""

from __future__ import annotations

from typing import Any

SURFACES = ("desktop", "browser", "cli", "transfer")


def mint_surface_lease(*, campaign_id: str, surfaces: list[str], generation_epoch: int) -> dict[str, Any]:
    clean = []
    for surface in surfaces:
        token = str(surface).strip().lower()
        if token not in SURFACES:
            raise ValueError(f"unknown surface {surface}")
        clean.append(f"surface:{token}")
    return {
        "campaign_id": campaign_id,
        "scopes": sorted(set(clean)),
        "generation_epoch": int(generation_epoch),
        "revoked": False,
    }


def authorize_surface(lease: dict[str, Any], surface: str) -> bool:
    if lease.get("revoked"):
        return False
    return f"surface:{surface}" in set(lease.get("scopes") or [])


def revoke_on_unlink(lease: dict[str, Any], *, generation_epoch: int) -> dict[str, Any]:
    out = dict(lease)
    out["revoked"] = True
    out["generation_epoch"] = int(generation_epoch)
    return out


def confine_transfer_path(workspace_root: str, task_id: str, relative: str) -> str:
    """Confine file staging to .chaos-transfers/<task_id>/ with no traversal."""
    from pathlib import Path

    if not task_id or "/" in task_id or "\\" in task_id or ".." in task_id:
        raise ValueError("invalid task_id")
    root = Path(workspace_root).resolve()
    staging = (root / ".chaos-transfers" / task_id).resolve()
    target = (staging / relative).resolve()
    if staging != target and staging not in target.parents:
        raise ValueError("transfer path escapes .chaos-transfers")
    if Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise ValueError("transfer path traversal rejected")
    return str(target)
