#!/usr/bin/env python3
"""Declarative 3-boundary IPC channel registry with BOLA verification (CC-2 / Onlook CVE-2026-65013).

Enforces:
  - Strict 3-tier trust boundaries: `daemon_main` <-> `session_mediator` <-> `guest_probe`.
  - Zero direct `guest_probe` <-> `daemon_main` IPC handles (`GUEST_MAIN_DIRECT_IPC_FORBIDDEN`).
  - Mandatory `(target_slot, project_scope_id, owner_hash)` BOLA check on every channel dispatch.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from typing import Any

GUEST_MAIN_DIRECT_IPC_FORBIDDEN = "GUEST_MAIN_DIRECT_IPC_FORBIDDEN"
BOLA_SCOPE_MISMATCH = "BOLA_SCOPE_MISMATCH"
UNKNOWN_IPC_CHANNEL = "UNKNOWN_IPC_CHANNEL"

TRUST_TIERS: frozenset[str] = frozenset({"daemon_main", "session_mediator", "guest_probe"})
VALID_SLOTS: frozenset[str] = frozenset({"desktop", "mobile"})


class ChannelRegistryError(PermissionError):
    """Fail-closed IPC channel policy / BOLA violation."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class ChannelSpec:
    name: str
    sender_tier: str
    receiver_tier: str
    readonly: bool
    requires_lease: bool = False

    def __post_init__(self) -> None:
        if self.sender_tier not in TRUST_TIERS or self.receiver_tier not in TRUST_TIERS:
            raise ChannelRegistryError(UNKNOWN_IPC_CHANNEL, f"Invalid tiers for {self.name!r}")
        endpoints = {self.sender_tier, self.receiver_tier}
        if endpoints == {"guest_probe", "daemon_main"}:
            raise ChannelRegistryError(
                GUEST_MAIN_DIRECT_IPC_FORBIDDEN,
                f"Direct guest_probe <-> daemon_main channel forbidden: {self.name!r}",
            )
        if self.readonly and self.requires_lease:
            raise ValueError(f"Read-only channel {self.name!r} should not require mutation lease")
        if not self.readonly and not self.requires_lease:
            raise ChannelRegistryError(
                "UNLEASED_MUTATION_FORBIDDEN",
                f"Mutating channel {self.name!r} must require CampaignApprovalLease (MAX_APPROVALS = 1)",
            )


@dataclass(frozen=True)
class SessionScope:
    target_slot: str
    project_scope_id: str
    owner_hash: str

    def __post_init__(self) -> None:
        if self.target_slot not in VALID_SLOTS:
            raise ChannelRegistryError(BOLA_SCOPE_MISMATCH, f"Invalid target_slot: {self.target_slot!r}")
        if not self.project_scope_id.strip() or not self.owner_hash.strip():
            raise ChannelRegistryError(BOLA_SCOPE_MISMATCH, "Empty project_scope_id or owner_hash")


DEFAULT_CHANNELS: tuple[ChannelSpec, ...] = (
    ChannelSpec("guest.dom.inspect_readonly", "guest_probe", "session_mediator", readonly=True),
    ChannelSpec("guest.dom.source_hint", "guest_probe", "session_mediator", readonly=True),
    ChannelSpec("mediator.dom.source_map", "session_mediator", "daemon_main", readonly=True),
    ChannelSpec("mediator.health_readonly", "session_mediator", "daemon_main", readonly=True),
    ChannelSpec("mediator.dispatch_leased_action", "session_mediator", "daemon_main", readonly=False, requires_lease=True),
)


class ChannelRegistry:
    """Single-source declarative IPC channel registry with fail-closed BOLA enforcement."""

    def __init__(self, channels: tuple[ChannelSpec, ...] = DEFAULT_CHANNELS) -> None:
        self._channels: dict[str, ChannelSpec] = {}
        for spec in channels:
            self.register(spec)

    def register(self, spec: ChannelSpec) -> None:
        if spec.name in self._channels:
            raise ValueError(f"Duplicate channel registration: {spec.name!r}")
        self._channels[spec.name] = spec

    def get(self, channel_name: str) -> ChannelSpec:
        spec = self._channels.get(str(channel_name or ""))
        if spec is None:
            raise ChannelRegistryError(UNKNOWN_IPC_CHANNEL, f"Unregistered channel: {channel_name!r}")
        return spec

    def authorize_dispatch(
        self,
        *,
        channel_name: str,
        sender_tier: str,
        receiver_tier: str,
        claimed_scope: SessionScope,
        bound_scope: SessionScope,
        has_valid_lease: bool = False,
    ) -> dict[str, Any]:
        """Validate 3-boundary tier routing, BOLA scope equality, and lease gate."""
        if {sender_tier, receiver_tier} == {"guest_probe", "daemon_main"}:
            raise ChannelRegistryError(
                GUEST_MAIN_DIRECT_IPC_FORBIDDEN,
                "Guest frames cannot hold direct IPC handles to daemon_main",
            )
        spec = self.get(channel_name)
        if sender_tier != spec.sender_tier or receiver_tier != spec.receiver_tier:
            raise ChannelRegistryError(
                GUEST_MAIN_DIRECT_IPC_FORBIDDEN,
                f"Channel {channel_name!r} requires {spec.sender_tier}->{spec.receiver_tier}, "
                f"got {sender_tier}->{receiver_tier}",
            )
        if (
            not hmac.compare_digest(claimed_scope.target_slot.encode("utf-8"), bound_scope.target_slot.encode("utf-8"))
            or not hmac.compare_digest(
                claimed_scope.project_scope_id.encode("utf-8"), bound_scope.project_scope_id.encode("utf-8")
            )
            or not hmac.compare_digest(claimed_scope.owner_hash.encode("utf-8"), bound_scope.owner_hash.encode("utf-8"))
        ):
            raise ChannelRegistryError(BOLA_SCOPE_MISMATCH, "Caller scope does not match bound session scope")
        if spec.requires_lease and not has_valid_lease:
            raise ChannelRegistryError("UNLEASED_MUTATION_FORBIDDEN", f"Channel {channel_name!r} requires signed lease")
        return {
            "ok": True,
            "channel": spec.name,
            "readonly": spec.readonly,
            "max_approvals": 1,
        }
