#!/usr/bin/env python3
"""3-Boundary Guest DOM Isolation & Read-Only Source-Map Bridge (CC-2 / Onlook v2.x clean-room).

Architecture:
  `Daemon Main` <-> `Scoped Session Mediator` <-> `Isolated Page Guest Probe`
  - Guest preview frames (`GHSA-7fxm-c5xx-7vpq`) never hold direct IPC handles to Daemon Main.
  - Every dispatch is authorized through `core.channel_registry.ChannelRegistry` with mandatory
    `(target_slot, project_scope_id, owner_hash)` BOLA checks (`CVE-2026-65013`).
  - Read-only `data-oid` / `_debugSource` extraction maps DOM elements back to `filePath:line:col`
    strictly confined inside immutable `allowed_roots` (never expanded from untrusted guest input).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from core.channel_registry import (
    ChannelRegistry,
    ChannelRegistryError,
    SessionScope,
)

SOURCE_PATH_ESCAPE = "SOURCE_PATH_ESCAPE"
GUEST_PAYLOAD_INVALID = "GUEST_PAYLOAD_INVALID"


class GuestBridgeError(PermissionError):
    """Fail-closed 3-boundary guest bridge security error."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def extract_readonly_source_location(
    dom_node: Mapping[str, Any],
    *,
    allowed_roots: Sequence[str | Path],
) -> dict[str, Any]:
    """Extract read-only `filePath:line:col` from `data-oid` or `_debugSource` confined to `allowed_roots`."""
    if not allowed_roots:
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, "allowed_roots must be non-empty")
    if not isinstance(dom_node, Mapping):
        raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "dom_node must be a mapping")

    file_path = ""
    line = 1
    col = 1
    oid = str(dom_node.get("data-oid") or dom_node.get("data_oid") or "").strip()
    debug_src = dom_node.get("_debugSource")

    if isinstance(debug_src, Mapping) and debug_src.get("fileName"):
        file_path = str(debug_src.get("fileName") or "").strip()
        line = max(1, int(debug_src.get("lineNumber") or 1))
        col = max(1, int(debug_src.get("columnNumber") or 1))
    elif oid and ":" in oid:
        parts = oid.rsplit(":", 2)
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            file_path, line, col = parts[0].strip(), max(1, int(parts[1])), max(1, int(parts[2]))
        else:
            raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "Malformed data-oid source descriptor")
    else:
        raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "Missing data-oid or _debugSource metadata")

    if not file_path or "\x00" in file_path or ".." in Path(file_path).parts:
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Unsafe source path in guest DOM metadata: {file_path!r}")

    resolved_roots = tuple(Path(r).expanduser().resolve() for r in allowed_roots)
    cand = Path(file_path)
    if not cand.is_absolute():
        cand = resolved_roots[0] / cand
    if cand.is_symlink():
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, "Symlink source path refused")
    resolved = cand.resolve()
    matched_root = next((root for root in resolved_roots if resolved == root or root in resolved.parents), None)
    if matched_root is None:
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Source path escapes allowed_roots: {file_path!r}")
    # Also ensure no intermediate component under the matched root is a symlink.
    cur = matched_root
    for part in cand.relative_to(matched_root).parts if cand.is_relative_to(matched_root) else ():
        cur = cur / part
        if cur.is_symlink():
            raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Symlink component refused: {part!r}")
    return {
        "ok": True,
        "readonly": True,
        "file_path": str(resolved),
        "line": line,
        "col": col,
        "location": f"{resolved}:{line}:{col}",
    }


class ScopedSessionMediator:
    """Mediates between untrusted guest page probes and Daemon Main with BOLA & tier enforcement."""

    def __init__(
        self,
        *,
        bound_scope: SessionScope,
        allowed_roots: Sequence[str | Path],
        registry: ChannelRegistry | None = None,
    ) -> None:
        if not allowed_roots:
            raise GuestBridgeError(SOURCE_PATH_ESCAPE, "ScopedSessionMediator requires non-empty allowed_roots")
        self.bound_scope = bound_scope
        self.allowed_roots = tuple(Path(r).expanduser().resolve() for r in allowed_roots)
        self.registry = registry or ChannelRegistry()

    def handle_guest_dom_inspect(
        self,
        *,
        claimed_scope: SessionScope,
        dom_node: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Accept read-only inspection from guest_probe -> session_mediator -> daemon_main."""
        self.registry.authorize_dispatch(
            channel_name="guest.dom.inspect_readonly",
            sender_tier="guest_probe",
            receiver_tier="session_mediator",
            claimed_scope=claimed_scope,
            bound_scope=self.bound_scope,
        )
        source = extract_readonly_source_location(dom_node, allowed_roots=self.allowed_roots)
        self.registry.authorize_dispatch(
            channel_name="mediator.dom.source_map",
            sender_tier="session_mediator",
            receiver_tier="daemon_main",
            claimed_scope=claimed_scope,
            bound_scope=self.bound_scope,
        )
        return {
            "ok": True,
            "source": source,
            "scope": {
                "target_slot": self.bound_scope.target_slot,
                "project_scope_id": self.bound_scope.project_scope_id,
            },
            "max_approvals": 1,
        }

    def reject_direct_guest_to_main(
        self,
        *,
        channel_name: str,
        claimed_scope: SessionScope,
    ) -> None:
        """Explicitly prove direct guest_probe -> daemon_main dispatch always fails closed."""
        self.registry.authorize_dispatch(
            channel_name=channel_name,
            sender_tier="guest_probe",
            receiver_tier="daemon_main",
            claimed_scope=claimed_scope,
            bound_scope=self.bound_scope,
        )
