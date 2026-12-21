#!/usr/bin/env python3
"""
mobile_streaming.py - Batch vs interactive mobile slot boundary (#132 / CC-W3).

- One `target_slot="mobile"` holder at a time: a sealed batch `item_groups[]` run and an
  interactive VirtualDisplay stream never overlap (MOBILE_SLOT_BUSY).
- Phase-0 pin of (device_model_codename, sdk_int, display_group_isolated) is required
  before sealing; missing or guessed metadata fails closed (DEVICE_PIN_REQUIRED).
- Read-only `getprop ro.build.version.sdk` readiness probe via an injectable runner.
- TTL renewal is capped by the parent CampaignApprovalLease `expires_at_ms`
  (MAX_APPROVALS = 1, zero mid-run prompts).
- Forwarder PID registry + context-manager teardown in `finally:` (terminate forwarders,
  call stop_bg, report `teardown_stop_bg_verified` and per-slot provenance).

Pure Python stdlib, zero `input()`.
"""

from __future__ import annotations

import os
import signal
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0

MOBILE_SLOT = "mobile"
MODE_BATCH = "batch"
MODE_INTERACTIVE = "interactive"
_MODES = frozenset({MODE_BATCH, MODE_INTERACTIVE})

MOBILE_SLOT_BUSY = "MOBILE_SLOT_BUSY"
DEVICE_PIN_REQUIRED = "DEVICE_PIN_REQUIRED"
DEVICE_PIN_MISMATCH = "DEVICE_PIN_MISMATCH"
DEVICE_NOT_READY = "DEVICE_NOT_READY"
LEASE_EXPIRED = "LEASE_EXPIRED"
INVALID_MODE = "INVALID_MODE"

GETPROP_SDK_ARGV = ("shell", "getprop", "ro.build.version.sdk")
_GUESSED_CODENAMES = frozenset({"", "unknown", "generic", "guess", "guessed", "default", "android", "none", "null"})
_PROCESS_ARBITER = None


def _note_mobile_bridge(**flags: bool) -> None:
    try:
        from core.terminal_hud_status import note_mobile_bridge

        note_mobile_bridge(**flags)
    except Exception:
        return


def _clear_lease_status() -> None:
    try:
        from core.streaming_lease_status import clear

        clear()
    except Exception:
        return


def process_mobile_arbiter() -> "MobileSlotArbiter":
    """One process-wide mobile slot holder for live campaign and desktop paths."""
    global _PROCESS_ARBITER
    if _PROCESS_ARBITER is None:
        _PROCESS_ARBITER = MobileSlotArbiter()
    return _PROCESS_ARBITER


class MobileStreamingError(RuntimeError):
    def __init__(self, error_code: str, detail: str = "") -> None:
        super().__init__(f"{error_code}: {detail}" if detail else error_code)
        self.error_code = error_code


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True)
class DevicePin:
    device_model_codename: str
    sdk_int: int
    display_group_isolated: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "device_model_codename": self.device_model_codename,
            "sdk_int": self.sdk_int,
            "display_group_isolated": self.display_group_isolated,
        }


def pin_device(observed: dict[str, Any] | None) -> DevicePin:
    """Pin Phase-0 `ui.observe_state` / `device.capabilities` metadata; never guess."""
    if not isinstance(observed, dict) or observed.get("guessed") is True:
        raise MobileStreamingError(DEVICE_PIN_REQUIRED, "phase-0 observation missing or guessed")
    codename = observed.get("device_model_codename")
    sdk = observed.get("sdk_int")
    isolated = observed.get("display_group_isolated")
    if not isinstance(codename, str) or codename.strip().lower() in _GUESSED_CODENAMES or "*" in codename:
        raise MobileStreamingError(DEVICE_PIN_REQUIRED, "device_model_codename")
    if isinstance(sdk, bool) or not isinstance(sdk, int) or sdk < 1:
        raise MobileStreamingError(DEVICE_PIN_REQUIRED, "sdk_int")
    if not isinstance(isolated, bool):
        raise MobileStreamingError(DEVICE_PIN_REQUIRED, "display_group_isolated")
    return DevicePin(codename.strip(), sdk, isolated)


def require_pin_before_seal(pin: DevicePin | None) -> DevicePin:
    if not isinstance(pin, DevicePin):
        raise MobileStreamingError(DEVICE_PIN_REQUIRED, "seal refused without phase-0 pin")
    return pin


def probe_readiness(
    runner: Callable[[Sequence[str]], Any],
    *,
    serial: str | None = None,
    pin: DevicePin | None = None,
) -> dict[str, Any]:
    """Read-only readiness probe. `runner(argv)` returns stdout str or (returncode, stdout)."""
    argv = ["adb"] + (["-s", str(serial)] if serial else []) + list(GETPROP_SDK_ARGV)
    try:
        out = runner(argv)
    except Exception as exc:  # noqa: BLE001
        return {"ready": False, "error_code": DEVICE_NOT_READY, "error": type(exc).__name__, "argv": argv}
    rc = 0
    if isinstance(out, tuple):
        rc, out = int(out[0]), out[1]
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    text = str(out or "").strip()
    if rc != 0 or not text.isdigit():
        return {"ready": False, "error_code": DEVICE_NOT_READY, "argv": argv}
    sdk = int(text)
    if pin is not None and pin.sdk_int != sdk:
        return {"ready": False, "error_code": DEVICE_PIN_MISMATCH, "sdk_int": sdk, "argv": argv}
    return {"ready": True, "sdk_int": sdk, "read_only": True, "argv": argv}


def _lease_expires_ms(lease: Any) -> int:
    exp = lease.get("expires_at_ms") if isinstance(lease, dict) else getattr(lease, "expires_at_ms", None)
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise MobileStreamingError(LEASE_EXPIRED, "parent lease has no expires_at_ms")
    return exp


def renew_ttl(lease: Any, requested_ttl_ms: int, *, now_ms: int | None = None) -> dict[str, Any]:
    """Bounded renewal: never extends past the parent CampaignApprovalLease."""
    if isinstance(requested_ttl_ms, bool) or not isinstance(requested_ttl_ms, int) or requested_ttl_ms <= 0:
        raise ValueError("requested_ttl_ms must be a positive int")
    now = _now_ms() if now_ms is None else int(now_ms)
    parent = _lease_expires_ms(lease)
    if now >= parent:
        raise MobileStreamingError(LEASE_EXPIRED, "parent lease expired")
    expires = min(now + requested_ttl_ms, parent)
    return {
        "expires_at_ms": expires,
        "ttl_ms": expires - now,
        "capped_by_parent": expires < now + requested_ttl_ms,
        "mid_run_approvals": MID_RUN_APPROVALS_ALLOWED,
    }


class MobileSlotArbiter:
    """Strict single-holder arbiter for the mobile slot."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._holder: tuple[str, str] | None = None

    @property
    def holder(self) -> tuple[str, str] | None:
        with self._lock:
            return self._holder

    def acquire(self, mode: str, run_id: str) -> None:
        if mode not in _MODES:
            raise MobileStreamingError(INVALID_MODE, str(mode))
        with self._lock:
            if self._holder is not None:
                raise MobileStreamingError(MOBILE_SLOT_BUSY, f"held by {self._holder[0]}")
            self._holder = (mode, str(run_id))

    def release(self, run_id: str) -> bool:
        with self._lock:
            if self._holder is not None and self._holder[1] == str(run_id):
                self._holder = None
                return True
            return False


@dataclass
class ForwarderRegistry:
    pids: dict[int, str] = field(default_factory=dict)

    def register(self, pid: int, label: str = "adb-forward") -> None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise ValueError("forwarder pid must be an int > 1")
        self.pids[pid] = str(label)

    def terminate_all(self, kill: Callable[[int, int], None] = os.kill) -> dict[int, bool]:
        """SIGTERM every forwarder. A pid that is already gone counts as terminated."""
        result: dict[int, bool] = {}
        for pid in sorted(self.pids):
            try:
                kill(pid, signal.SIGTERM)
                result[pid] = True
            except ProcessLookupError:
                result[pid] = True
            except OSError:
                result[pid] = False
        self.pids.clear()
        return result


class MobileStreamingSession:
    """Context manager owning the mobile slot; teardown always runs in `finally:`."""

    def __init__(
        self,
        *,
        arbiter: MobileSlotArbiter,
        mode: str,
        run_id: str,
        pin: DevicePin | None,
        lease: Any,
        stop_bg: Callable[[], Any],
        registry: ForwarderRegistry | None = None,
        kill: Callable[[int, int], None] = os.kill,
        clock_ms: Callable[[], int] = _now_ms,
    ) -> None:
        self.arbiter = arbiter
        self.mode = mode
        self.run_id = str(run_id)
        self.pin = pin
        self.lease = lease
        self._stop_bg = stop_bg
        self.registry = registry if registry is not None else ForwarderRegistry()
        self._kill = kill
        self._clock_ms = clock_ms
        self.expires_at_ms = 0
        self.denial_layer = ""
        self.frames = 0
        self.log_lines = 0
        self.teardown: dict[str, Any] | None = None
        self._acquired = False

    def __enter__(self) -> "MobileStreamingSession":
        require_pin_before_seal(self.pin)
        if self._clock_ms() >= _lease_expires_ms(self.lease):
            raise MobileStreamingError(LEASE_EXPIRED, "parent lease expired")
        self.arbiter.acquire(self.mode, self.run_id)
        self._acquired = True
        self.expires_at_ms = _lease_expires_ms(self.lease)
        self._publish_lease()
        if self.mode == MODE_INTERACTIVE:
            _note_mobile_bridge(vd_active=True)
        return self

    def renew(self, requested_ttl_ms: int) -> dict[str, Any]:
        out = renew_ttl(self.lease, requested_ttl_ms, now_ms=self._clock_ms())
        self.expires_at_ms = out["expires_at_ms"]
        self._publish_lease()
        return out

    def note_denial(self, layer: object) -> None:
        from core.streaming_lease_status import normalize_denial

        self.denial_layer = normalize_denial(layer)
        self._publish_lease()

    def _publish_lease(self) -> None:
        try:
            from core.streaming_lease_status import publish

            publish(self.expires_at_ms, self.denial_layer, now_ms=self._clock_ms())
        except Exception:
            return

    def register_forwarder(self, pid: int, label: str = "adb-forward") -> None:
        self.registry.register(pid, label)

    def record_frame(self, n: int = 1) -> None:
        self.frames += int(n)

    def record_log(self, n: int = 1) -> None:
        self.log_lines += int(n)

    def close(self, exc_type: type | None = None) -> dict[str, Any]:
        if self.teardown is not None:
            return self.teardown
        pids = sorted(self.registry.pids)
        terminated: dict[int, bool] = {}
        stop_ok = False
        released = False
        try:
            terminated = self.registry.terminate_all(self._kill)
        finally:
            try:
                stop_ok = self._stop_bg() is not False
            except Exception:  # noqa: BLE001
                stop_ok = False
            finally:
                released = self.arbiter.release(self.run_id) if self._acquired else False
                _clear_lease_status()
                if self.mode == MODE_INTERACTIVE:
                    _note_mobile_bridge(vd_active=False)
        self.teardown = {
            "teardown_stop_bg_verified": bool(stop_ok and all(terminated.values())),
            "stop_bg_ok": stop_ok,
            "forwarders_terminated": {str(k): v for k, v in terminated.items()},
            "slot_released": released,
            "aborted_by": exc_type.__name__ if exc_type else None,
            "provenance": {
                MOBILE_SLOT: {
                    "mode": self.mode,
                    "run_id": self.run_id,
                    "pin": self.pin.as_dict() if isinstance(self.pin, DevicePin) else None,
                    "frames": self.frames,
                    "log_lines": self.log_lines,
                    "forwarder_pids": pids,
                    "expires_at_ms": self.expires_at_ms,
                }
            },
        }
        return self.teardown

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close(exc_type)
        return False
