#!/usr/bin/env python3
"""3-Boundary Guest DOM Isolation & Read-Only Source-Map Bridge (CC-2 / Onlook v2.x clean-room).

Architecture:
  `Daemon Main` <-> `Scoped Session Mediator` <-> `Isolated Page Guest Probe`
  - Guest preview frames (`GHSA-7fxm-c5xx-7vpq`) never hold direct IPC handles to Daemon Main.
  - Every dispatch is authorized through `core.channel_registry.ChannelRegistry` with mandatory
    `(target_slot, project_scope_id, owner_hash)` BOLA checks (`CVE-2026-65013`).
  - Read-only `data-oid` / `_debugSource` extraction maps DOM elements back to `filePath:line:col`
    strictly confined inside immutable `allowed_roots` (walking unresolved path components before
    `.resolve()` to reject any symlink, URL scheme, backslash, or invalid line/col metadata).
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


def _parse_pos_line_col(raw: Any, label: str, default: int = 1) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise GuestBridgeError(GUEST_PAYLOAD_INVALID, f"{label} must be a positive integer, got bool")
    if isinstance(raw, int):
        if raw < 1:
            raise GuestBridgeError(GUEST_PAYLOAD_INVALID, f"{label} must be >= 1")
        return raw
    if isinstance(raw, str) and raw.strip().isdigit():
        val = int(raw.strip())
        if val < 1:
            raise GuestBridgeError(GUEST_PAYLOAD_INVALID, f"{label} must be >= 1")
        return val
    raise GuestBridgeError(GUEST_PAYLOAD_INVALID, f"Invalid {label}: {raw!r}")


def _assert_no_unresolved_symlinks(path: Path, stop_root: Path | None = None) -> None:
    """Walk unresolved path components before calling `.resolve()`, failing closed on any symlink."""
    if stop_root is not None:
        cur = stop_root
        try:
            rel_parts = path.relative_to(stop_root).parts
        except ValueError:
            rel_parts = ()
        for part in rel_parts:
            cur = cur / part
            if cur.is_symlink():
                raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Symlink component refused: {part!r}")
        return
    # Absolute path outside stop_root check: inspect parent chain down from deepest matched root or leaf.
    if path.is_symlink():
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Symlink source path refused: {path.name!r}")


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
        raw_fn = debug_src.get("fileName")
        if not isinstance(raw_fn, str) or not raw_fn.strip():
            raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "Invalid _debugSource.fileName")
        file_path = raw_fn.strip()
        line = _parse_pos_line_col(debug_src.get("lineNumber"), "lineNumber", default=1)
        col = _parse_pos_line_col(debug_src.get("columnNumber"), "columnNumber", default=1)
    elif oid and ":" in oid:
        parts = oid.rsplit(":", 2)
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            file_path = parts[0].strip()
            line = _parse_pos_line_col(parts[1], "lineNumber")
            col = _parse_pos_line_col(parts[2], "columnNumber")
        else:
            raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "Malformed data-oid source descriptor")
    else:
        raise GuestBridgeError(GUEST_PAYLOAD_INVALID, "Missing data-oid or _debugSource metadata")

    if not file_path or "\x00" in file_path or "://" in file_path or "\\" in file_path or ".." in Path(file_path).parts:
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Unsafe source path in guest DOM metadata: {file_path!r}")

    resolved_roots = tuple(Path(r).expanduser().resolve() for r in allowed_roots)
    raw_roots = tuple(Path(r).expanduser() for r in allowed_roots)
    raw_cand = Path(file_path)

    if not raw_cand.is_absolute():
        unresolved = resolved_roots[0] / raw_cand
        _assert_no_unresolved_symlinks(unresolved, stop_root=resolved_roots[0])
    else:
        # Walk every component under any matching allowed root BEFORE resolving symlinks.
        matched_base: Path | None = None
        for root_cand in (*resolved_roots, *raw_roots):
            if raw_cand.is_relative_to(root_cand):
                matched_base = root_cand
                break
        if matched_base is None:
            raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Absolute source path outside allowed_roots: {file_path!r}")
        _assert_no_unresolved_symlinks(raw_cand, stop_root=matched_base)
        unresolved = raw_cand

    if unresolved.is_symlink():
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, "Symlink source path refused")
    resolved = unresolved.resolve()
    if not any(resolved == root or root in resolved.parents for root in resolved_roots):
        raise GuestBridgeError(SOURCE_PATH_ESCAPE, f"Source path escapes allowed_roots: {file_path!r}")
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
