# SPDX-License-Identifier: MIT
"""
vr_copilot_relay_bridge.py - Optional Local Loopback mTLS Relay Bridge for Chaos VR Dad Co-Pilot (#384).

Bridges Chaos Control desktop/fleet control surfaces to paired Chaos VR peers strictly over
loopback TLSv1.3 dual-pin SPKI mTLS + signed ChaosEnvelope v3 + ADR-003 CampaignApprovalLease.
Pure stdlib, zero interactive input(), zero secrets in fleet snapshots or UI surfaces.
"""

from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

import caliber_desktop_kit as caliber_kit  # noqa: E402
from core import vr_dad_copilot_bridge as bridge  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

MAX_APPROVALS: int = bridge.MAX_APPROVALS
MID_RUN_APPROVALS_ALLOWED: int = bridge.MID_RUN_APPROVALS_ALLOWED
POST_RUN_APPROVALS_ALLOWED: int = bridge.POST_RUN_APPROVALS_ALLOWED


@dataclass(frozen=True)
class PairedVrPeer:
    """Paired Chaos VR peer endpoint registered with the local Co-Pilot relay bridge."""

    peer_id: str
    nickname: str
    host: str
    port: int
    spki_pin_current: str
    pinned_server_certs_pem: tuple[str, ...]
    spki_pin_next: str | None = None
    platform: str = "android_vr"
    slot: str = "vr"

    def __post_init__(self) -> None:
        bridge._validate_ascii_token(self.peer_id, "peer_id", max_len=bridge.MAX_PEER_ID_LEN)
        bridge._validate_ascii_token(self.nickname, "nickname", max_len=bridge.MAX_PEER_ID_LEN)
        bridge._validate_loopback_host(self.host, bind_mode=False)
        bridge._require_strict_int(self.port, "port", min_val=1, max_val=65_535)
        # Validate pins fail-closed.
        bridge.DualPinSpkiVerifier(self.spki_pin_current, self.spki_pin_next)
        if not self.pinned_server_certs_pem or not any(c.strip() for c in self.pinned_server_certs_pem):
            raise bridge.VrCopilotBridgeError("SPKI_PIN_INVALID", "pinned_server_certs_pem cannot be empty")


class VrCopilotLocalRelayBridge:
    """
    Local loopback-only mTLS relay bridge for Chaos VR Dad Co-Pilot safety controls.

    Maintains paired VR peer descriptors, maintains per-peer monotonic command sequence
    numbers, forwards signed & lease-governed ChaosEnvelope v3 commands over real TLSv1.3
    dual-pin mTLS, and exports secret-free fleet snapshot & Caliber v2.1 card surfaces.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._peers: dict[str, PairedVrPeer] = {}
        self._telemetry: dict[str, dict[str, Any]] = {}
        self._last_seen_ms: dict[str, int] = {}
        self._seq_by_peer: dict[str, int] = {}
        self._dismissed: set[str] = set()

    def register_peer(self, peer: PairedVrPeer) -> None:
        with self._lock:
            self._peers[peer.peer_id] = peer
            self._last_seen_ms[peer.peer_id] = int(round(time.time() * 1000))
            self._dismissed.discard(peer.peer_id)

    def unregister_peer(self, peer_id: str) -> None:
        with self._lock:
            self._peers.pop(peer_id, None)
            self._telemetry.pop(peer_id, None)
            self._last_seen_ms.pop(peer_id, None)
            self._seq_by_peer.pop(peer_id, None)
            self._dismissed.discard(peer_id)

    def dismiss_card(self, peer_id: str) -> None:
        with self._lock:
            self._dismissed.add(peer_id)

    def _next_seq(self, peer_id: str) -> int:
        with self._lock:
            nxt = self._seq_by_peer.get(peer_id, 0) + 1
            self._seq_by_peer[peer_id] = nxt
            return nxt

    def fleet_snapshot(self) -> list[dict[str, Any]]:
        """Export secret-free paired Chaos VR peers compatible with Chaos Control fleet snapshots."""
        with self._lock:
            out: list[dict[str, Any]] = []
            for pid, peer in sorted(self._peers.items()):
                telem = self._telemetry.get(pid)
                row: dict[str, Any] = {
                    "device_id": peer.peer_id,
                    "nickname": peer.nickname,
                    "platform": peer.platform,
                    "slot": peer.slot,
                    "transport": "mtls_loopback",
                    "paired": True,
                    "online": True,
                    "disconnected_by_user": False,
                    "last_seen_ms": self._last_seen_ms.get(pid, 0),
                    "vr_copilot_supported": True,
                }
                if telem is not None:
                    row["vr_telemetry"] = dict(telem)
                out.append(row)
            return out

    def dispatch_command(
        self,
        peer_id: str,
        cmd: str,
        params: Mapping[str, Any] | None,
        *,
        client_identity: bridge.VrPeerIdentity,
        vault: dict[str, Any],
        campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
        session_id: str = "desktop-vr-bridge",
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        """Seal and relay a Dad Co-Pilot command over real TLSv1.3 dual-pin mTLS."""
        with self._lock:
            peer = self._peers.get(peer_id)
        if peer is None:
            raise bridge.VrCopilotBridgeError("VR_PEER_NOT_PAIRED", f"Unknown VR peer: {peer_id!r}")

        verifier = bridge.DualPinSpkiVerifier(peer.spki_pin_current, peer.spki_pin_next)
        seq = self._next_seq(peer.peer_id)
        env = bridge.seal_copilot_command(
            cmd,
            params,
            vault,
            target_nickname=peer.nickname,
            target_device_spki_sha256=peer.spki_pin_current,
            session_id=session_id,
            seq=seq,
            campaign_lease=campaign_lease,
        )
        with bridge.VrDadCopilotBridgeClient(
            host=peer.host,
            port=peer.port,
            client_identity=client_identity,
            pinned_server_certs_pem=peer.pinned_server_certs_pem,
            server_spki_verifier=verifier,
            vault=vault,
            target_nickname=peer.nickname,
            target_device_spki_sha256=peer.spki_pin_current,
            session_id=session_id,
            timeout_s=timeout_s,
        ) as cli:
            resp = cli.send_raw_envelope(env)

        if resp.get("ok") is True and isinstance(resp.get("telemetry"), dict):
            with self._lock:
                self._telemetry[peer.peer_id] = dict(resp["telemetry"])
                self._last_seen_ms[peer.peer_id] = int(round(time.time() * 1000))
        return resp

    def build_vr_copilot_card_surface(
        self,
        peer_id: str,
        *,
        theme: str = "dark",
        reduced_motion: bool = False,
    ) -> dict[str, Any] | None:
        """Build a Caliber v2.1 neutral VR Co-Pilot card descriptor when a paired VR peer is active."""
        with self._lock:
            peer = self._peers.get(peer_id)
            if peer is None or peer_id in self._dismissed:
                return None
            telem = dict(self._telemetry.get(peer_id) or {})

        toks = caliber_kit.resolve_desktop_tokens(theme)
        paused = bool(telem.get("paused", False))
        rest_mode = str(telem.get("rest_mode", "ACTIVE"))
        audio_dba = float(telem.get("audio_dba", 0.0))
        audio_cap = float(telem.get("audio_cap_dba", bridge.AUDIO_CAP_MAX_DBA))
        headroom = round(max(0.0, audio_cap - audio_dba), 2)

        if rest_mode != "ACTIVE" or paused:
            dot_color = toks["pill_warn_fg"]
            status_label = "REST SANCTUARY" if rest_mode == "REST_BREAK_20S" else "PAUSED"
        else:
            dot_color = toks["pill_ok_fg"]
            status_label = "ACTIVE"

        return {
            "surface": "vr_dad_copilot_card",
            "caliber_version": caliber_kit.CALIBER_VERSION,
            "peer_id": peer.peer_id,
            "nickname": peer.nickname,
            "card_bg": toks["bg_l1_card"],
            "page_bg": toks["bg_l0_page"],
            "focus_border": toks["border"],
            "status_dot_dp": 6,
            "status_dot_color": dot_color,
            "status_label": status_label,
            "primary_cta_count": 1,
            "primary_cta_label": "Resume VR" if paused else "Pause VR",
            "primary_cta_bg": toks["primary_cta"],
            "secondary_cta_label": "20-20-20 Rest Sanctuary",
            "close_button_min_dp": 48,
            "close_button_label": "Close VR Co-Pilot card",
            "audio_dba": audio_dba,
            "audio_cap_dba": audio_cap,
            "audio_headroom_dba": headroom,
            "settle_budget_ms": 0 if reduced_motion else 180,
            "max_approvals": MAX_APPROVALS,
            "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
            "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
        }
