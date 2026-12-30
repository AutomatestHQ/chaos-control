#!/usr/bin/env python3
"""
ios_companion.py - Tethered iOS Companion WDA Bridge (`#76` WP-16).

Pure Python stdlib bridge for discovering tethered USB/Wi-Fi iOS devices, probing a
loopback-only WebDriverAgent `/status` endpoint on ports `8100..8199`, building
SHAFT Wave-2 zero-reset live-attach capabilities, surfacing 7-day free-signing cert
expiry warnings, and routing calls safely through `shaft_client.call_tool(...)`.

Zero third-party deps, zero `input()`, zero `xcodebuild` calls, zero hardcoded UDIDs.
"""

from __future__ import annotations

import copy
import hashlib
import http.client
import json
import math
import re
import shutil
import subprocess
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any, Callable

WDA_PORT_MIN = 8100
WDA_PORT_MAX = 8199
WDA_DEFAULT_PORT = 8100
WDA_CERT_WARN_DAYS = 2.0
DEFAULT_PROBE_TIMEOUT_S = 1.5
DEFAULT_DISCOVERY_TIMEOUT_S = 5.0
MAX_STATUS_RESPONSE_BYTES = 65_536

_UDID_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{7,127}$")
_MAX_XCTRACE_LINE = 512
_XCTRACE_DEVICE_RE = re.compile(
    r"^\S(?:.*\S)?\s+\([0-9][0-9A-Za-z. -]*\)\s+\(([A-Za-z0-9-]{8,128})\)$"
)
_XCTRACE_MAC_HOST_RE = re.compile(
    r"(?i)(?<![a-z])(?:macbook(?:pro|air)?|imac(?:\s*pro)?|mac\s*(?:mini|studio|pro))(?![a-z])"
)
_XTOOL_DEVICE_RE = re.compile(
    r"^.+?\s+\[(usb|network|wifi)\]\s*:\s*([A-Za-z0-9][A-Za-z0-9-]{7,127})$",
    re.IGNORECASE,
)
_XTOOL_AUTH_PII_RE = re.compile(
    r"(?i)(?:"
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    r"|bearer\s+[^\s'\"<>]+"
    r"|(?:apple[_-]?id|password|token|cookie|session|auth(?:orization)?)\s*[:=]\s*[^\s,;]+"
    r")"
)


def validate_wda_port(port: Any) -> int:
    """Validate `wda_local_port` strictly as a non-bool int inside `8100..8199`."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"wda_local_port must be a non-bool int in {WDA_PORT_MIN}..{WDA_PORT_MAX}")
    if port < WDA_PORT_MIN or port > WDA_PORT_MAX:
        raise ValueError(f"wda_local_port {port} outside allowed range {WDA_PORT_MIN}..{WDA_PORT_MAX}")
    return port


def _validate_timeout(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{label} must be a positive finite number")
    fval = float(val)
    if not math.isfinite(fval) or fval <= 0.0:
        raise ValueError(f"{label} must be a positive finite number")
    return min(fval, 30.0)


def _hash_udid_prefix(udid: str) -> str:
    return hashlib.sha256(udid.encode("utf-8")).hexdigest()[:12]


def _parse_expiry_timestamp_s(raw: Any) -> float | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        fval = float(raw)
        return fval if math.isfinite(fval) else None
    if isinstance(raw, str):
        clean = raw.strip()
        if not clean:
            return None
        try:
            dt = datetime.fromisoformat(clean.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _compute_cert_days_remaining(device: dict[str, Any], *, now_ts: float) -> float | None:
    raw_days = device.get("wda_cert_days_remaining")
    if raw_days is not None:
        if isinstance(raw_days, bool) or not isinstance(raw_days, (int, float)):
            return None
        fval = float(raw_days)
        return fval if math.isfinite(fval) else None

    expires_s = _parse_expiry_timestamp_s(device.get("wda_cert_expires_at"))
    if expires_s is None:
        raw_ms = device.get("wda_cert_expires_at_ms")
        if not isinstance(raw_ms, bool) and isinstance(raw_ms, (int, float)):
            fms = float(raw_ms)
            if math.isfinite(fms):
                expires_s = fms / 1000.0
    if expires_s is None:
        return None
    return (expires_s - now_ts) / 86400.0


def _parse_idevice_id_output(stdout: str, transport: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for line in (stdout or "").splitlines():
        cand = line.strip()
        if _UDID_LINE_RE.fullmatch(cand):
            out.append({"udid": cand, "transport": transport})
    return out


def _parse_xctrace_devices(stdout: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    in_devices = False
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if len(line) > _MAX_XCTRACE_LINE:
            continue
        if line.startswith("==") and line.endswith("=="):
            in_devices = line == "== Devices =="
            continue
        if not in_devices or not line:
            continue
        m = _XCTRACE_DEVICE_RE.fullmatch(line)
        if m and not _XCTRACE_MAC_HOST_RE.search(line):
            out.append({"udid": m.group(1), "transport": "usb"})
    return out


def _redact_xtool_text(raw: str) -> str:
    """Scrub emails, tokens, and auth credentials from xtool CLI output."""
    if not raw:
        return ""
    return _XTOOL_AUTH_PII_RE.sub("[redacted]", raw)


def _parse_xtool_devices(stdout: str) -> list[dict[str, str]]:
    """Parse `xtool devices --no-wait` lines (`<deviceName> [<usb|network>]: <udid>`) without keeping PII names."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    cleaned_output = _redact_xtool_text(stdout or "")
    for raw_line in cleaned_output.splitlines():
        line = raw_line.strip()
        if not line or len(line) > _MAX_XCTRACE_LINE:
            continue
        m = _XTOOL_DEVICE_RE.fullmatch(line)
        if not m:
            continue
        raw_conn = m.group(1).strip().lower()
        udid = m.group(2).strip()
        if not _UDID_LINE_RE.fullmatch(udid) or udid in seen:
            continue
        seen.add(udid)
        transport = "usb" if raw_conn == "usb" else "wifi"
        out.append({"udid": udid, "transport": transport})
    return out


def default_discover_ios_devices(timeout_s: float = DEFAULT_DISCOVERY_TIMEOUT_S) -> list[dict[str, Any]]:
    """Discover tethered USB/Wi-Fi iOS devices via `idevice_id`, `xcrun`, or `xtool` (`shell=False`)."""
    eff_timeout = _validate_timeout(timeout_s, "discovery_timeout_s")
    found: list[dict[str, Any]] = []

    idevice_bin = shutil.which("idevice_id")
    if idevice_bin:
        for flag, transport in (("-l", "usb"), ("-n", "wifi")):
            try:
                proc = subprocess.run(
                    [idevice_bin, flag],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=eff_timeout,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0:
                found.extend(_parse_idevice_id_output(proc.stdout, transport))
        if found:
            return found

    xcrun_bin = shutil.which("xcrun")
    if xcrun_bin:
        try:
            proc = subprocess.run(
                [xcrun_bin, "xctrace", "list", "devices"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            proc = None
        if proc is not None and proc.returncode == 0:
            found.extend(_parse_xctrace_devices(proc.stdout))
        if found:
            return found

    xtool_bin = shutil.which("xtool")
    if xtool_bin:
        try:
            proc = subprocess.run(
                [xtool_bin, "devices", "--no-wait"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return found
        if proc.returncode == 0:
            found.extend(_parse_xtool_devices(proc.stdout))
    return found


def _evaluate_wda_ready_payload(data: dict[str, Any]) -> bool:
    val = data.get("value")
    if isinstance(val, dict) and "ready" in val:
        return val.get("ready") is True
    if "ready" in data:
        return data.get("ready") is True
    status_val = data.get("status")
    if not isinstance(status_val, bool) and isinstance(status_val, int):
        return status_val == 0
    return False


class IosCompanionBridge:
    """Loopback-only tethered iOS WebDriverAgent companion routed through SHAFT."""

    def __init__(
        self,
        *,
        wda_local_port: int = WDA_DEFAULT_PORT,
        discovery_fn: Callable[[], Iterable[dict[str, Any] | str]] | None = None,
        status_probe_fn: Callable[[int], dict[str, Any] | bool] | None = None,
        probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
        discovery_timeout_s: float = DEFAULT_DISCOVERY_TIMEOUT_S,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.wda_local_port = validate_wda_port(wda_local_port)
        self.probe_timeout_s = _validate_timeout(probe_timeout_s, "probe_timeout_s")
        self.discovery_timeout_s = _validate_timeout(discovery_timeout_s, "discovery_timeout_s")
        self._discovery_fn = discovery_fn
        self._status_probe_fn = status_probe_fn
        self._clock_fn = clock_fn if clock_fn is not None else time.time

    def discover_devices(self) -> list[dict[str, Any]]:
        """Invoke configured discovery callable (never raises on absent tools)."""
        try:
            raw_items = (
                self._discovery_fn()
                if self._discovery_fn is not None
                else default_discover_ios_devices(timeout_s=self.discovery_timeout_s)
            )
        except Exception:
            return []
        if raw_items is None or isinstance(raw_items, (str, bytes, dict)):
            return []

        deduped: list[dict[str, Any]] = []
        seen_udids: set[str] = set()
        for item in raw_items:
            if isinstance(item, str):
                udid = item.strip()
                meta: dict[str, Any] = {"udid": udid, "transport": "unknown"}
            elif isinstance(item, dict):
                raw_udid = item.get("udid") or item.get("device_id") or ""
                if not isinstance(raw_udid, str):
                    continue
                udid = raw_udid.strip()
                meta = dict(item)
                meta["udid"] = udid
            else:
                continue
            if not udid or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in udid):
                continue
            if udid in seen_udids:
                continue
            seen_udids.add(udid)
            deduped.append(meta)
        return deduped

    def probe_wda_status(self, port: int | None = None, *, timeout_s: float | None = None) -> dict[str, Any]:
        """Probe `http://127.0.0.1:<port>/status` with strict loopback & bounded read."""
        eff_port = validate_wda_port(self.wda_local_port if port is None else port)
        eff_timeout = self.probe_timeout_s if timeout_s is None else _validate_timeout(timeout_s, "probe_timeout_s")

        if self._status_probe_fn is not None:
            try:
                res = self._status_probe_fn(eff_port)
            except Exception as exc:
                return {"ok": False, "ready": False, "port": eff_port, "error": type(exc).__name__}
            if isinstance(res, bool):
                return {"ok": res, "ready": res, "port": eff_port}
            if isinstance(res, dict):
                ready = res.get("ready") is True or _evaluate_wda_ready_payload(res)
                return {"ok": ready, "ready": ready, "port": eff_port}
            return {"ok": False, "ready": False, "port": eff_port, "error": "INVALID_PROBE_RESPONSE"}

        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", eff_port, timeout=eff_timeout)
            conn.request("GET", "/status", headers={"Accept": "application/json"})
            resp = conn.getresponse()
            raw = resp.read(MAX_STATUS_RESPONSE_BYTES + 1)
            if len(raw) > MAX_STATUS_RESPONSE_BYTES:
                return {"ok": False, "ready": False, "port": eff_port, "error": "RESPONSE_TOO_LARGE"}
            if resp.status != 200:
                return {
                    "ok": False,
                    "ready": False,
                    "port": eff_port,
                    "http_status": int(resp.status),
                    "error": f"HTTP_{int(resp.status)}",
                }
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                return {"ok": False, "ready": False, "port": eff_port, "error": "INVALID_JSON_OBJECT"}
            ready = _evaluate_wda_ready_payload(data)
            return {"ok": ready, "ready": ready, "port": eff_port, "http_status": int(resp.status)}
        except (OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            return {"ok": False, "ready": False, "port": eff_port, "error": type(exc).__name__}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def build_live_attach_caps(
        self,
        device_id_or_udid: str,
        *,
        wda_local_port: int | None = None,
    ) -> dict[str, Any]:
        """Return exact SHAFT Wave-2 zero-reset iOS live-attach capabilities."""
        if not isinstance(device_id_or_udid, str):
            raise ValueError("device_id_or_udid must be a non-empty string")
        clean_id = device_id_or_udid.strip()
        if not clean_id or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_id):
            raise ValueError("device_id_or_udid must be a non-empty printable string")
        eff_port = validate_wda_port(self.wda_local_port if wda_local_port is None else wda_local_port)
        return {
            "engine": "MOBILE_NATIVE",
            "platformName": "iOS",
            "attachMode": "LIVE",
            "noReset": True,
            "shouldTerminateApp": False,
            "forceAppLaunch": False,
            "webDriverAgentUrl": f"http://127.0.0.1:{eff_port}",
        }

    def route_via_shaft(
        self,
        shaft_client: Any,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        has_lease: bool = False,
        blocked_apps: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Inject zero-reset live-attach caps/hints and route via `shaft_client.call_tool(...)`."""
        if not isinstance(tool_name, str):
            return {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "tool_name must be a string"}
        clean_tool = tool_name.strip()
        if not clean_tool or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_tool):
            return {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "tool_name must be non-empty"}
        if "xcodebuild" in clean_tool.lower():
            return {
                "ok": False,
                "error_code": "XCODEBUILD_FORBIDDEN",
                "error": "IosCompanionBridge never starts xcodebuild",
            }
        if args is not None and not isinstance(args, dict):
            return {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "args must be a dict or None"}
        if shaft_client is None or not callable(getattr(shaft_client, "call_tool", None)):
            return {
                "ok": False,
                "error_code": "SHAFT_MCP_UNAVAILABLE",
                "error": "shaft-mcp client is not connected",
            }

        merged_args = dict(args or {})
        raw_caps = merged_args.get("capabilities")
        if raw_caps is not None and not isinstance(raw_caps, dict):
            return {
                "ok": False,
                "error_code": "INVALID_ARGUMENTS",
                "error": "capabilities must be a JSON object",
            }

        raw_port = None
        for pk in ("wda_local_port", "wda_port", "wdaLocalPort"):
            if pk in merged_args and merged_args[pk] is not None:
                raw_port = merged_args[pk]
                break
        merged_args.pop("wdaLocalPort", None)
        try:
            req_port = validate_wda_port(self.wda_local_port if raw_port is None else raw_port)
        except ValueError as exc:
            return {"ok": False, "error_code": "INVALID_WDA_PORT", "error": str(exc)}

        raw_dev_id = merged_args.get("device_id") or merged_args.get("udid") or "ios-tethered"
        try:
            live_caps = self.build_live_attach_caps(raw_dev_id, wda_local_port=req_port)
        except ValueError as exc:
            return {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": str(exc)}

        merged_args["capabilities"] = {**(raw_caps or {}), **live_caps}
        merged_args["attachMode"] = "LIVE"
        merged_args["noReset"] = True
        merged_args["shouldTerminateApp"] = False
        merged_args["forceAppLaunch"] = False
        merged_args["webDriverAgentUrl"] = live_caps["webDriverAgentUrl"]

        return shaft_client.call_tool(
            clean_tool,
            merged_args,
            has_lease=bool(has_lease),
            blocked_apps=tuple(blocked_apps),
        )

    def build_local_host_terminal_handoff(
        self,
        *,
        chaosterm_installed: bool = True,
        target_peer_device_id: str | None = None,
        target_peer_nickname: str | None = None,
        target_peer_spki_sha256: str | None = None,
        generation_epoch: int = 1,
    ) -> dict[str, Any]:
        """Return symmetric iOS local host terminal contract (`chaosterm://local` + sandbox fallback)."""
        from core.apple_tier1_client_contract import build_ios_local_host_terminal_contract

        contract = build_ios_local_host_terminal_contract(
            chaosterm_installed=chaosterm_installed,
            target_peer_device_id=target_peer_device_id,
            target_peer_nickname=target_peer_nickname,
            target_peer_spki_sha256=target_peer_spki_sha256,
            generation_epoch=generation_epoch,
        )
        return contract.to_dict()

    def readiness_snapshot(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Return secret-free iOS companion readiness summary (hashed UDID prefixes only), TTL-cached."""
        now_ts = float(self._clock_fn())
        cached = getattr(self, "_readiness_cache", None)
        if not force_refresh and cached is not None and 0.0 <= (now_ts - cached[0]) < 15.0:
            return copy.deepcopy(cached[1])
        discovered = self.discover_devices()
        probe_cache: dict[int, bool] = {}
        ios_devices: list[dict[str, Any]] = []
        cert_values: list[float] = []
        any_wda_ready = False
        any_expiring = False

        for dev in discovered:
            udid = str(dev["udid"])
            raw_transport = str(dev.get("transport") or "unknown").strip().lower()
            transport = raw_transport if raw_transport in ("usb", "wifi") else "unknown"

            raw_port = None
            for pk in ("wda_local_port", "wda_port", "wdaLocalPort"):
                if pk in dev and dev[pk] is not None:
                    raw_port = dev[pk]
                    break
            dev_port: int | None
            wda_ready = False
            try:
                dev_port = validate_wda_port(self.wda_local_port if raw_port is None else raw_port)
                if dev_port not in probe_cache:
                    probe_cache[dev_port] = bool(self.probe_wda_status(dev_port).get("ready", False))
                wda_ready = probe_cache[dev_port]
            except ValueError:
                dev_port = None
                wda_ready = False

            cert_days = _compute_cert_days_remaining(dev, now_ts=now_ts)
            cert_expiring = bool(cert_days is not None and cert_days < WDA_CERT_WARN_DAYS)
            if cert_days is not None:
                cert_values.append(cert_days)
            if wda_ready:
                any_wda_ready = True
            if cert_expiring:
                any_expiring = True

            ios_devices.append(
                {
                    "udid_sha256_prefix": _hash_udid_prefix(udid),
                    "transport": transport,
                    "wda_local_port": dev_port,
                    "wda_ready": wda_ready,
                    "wda_cert_days_remaining": cert_days,
                    "wda_cert_expiring_soon": cert_expiring,
                }
            )

        snap = {
            "ios_companion_ready": any_wda_ready,
            "ios_device_count": len(ios_devices),
            "wda_cert_days_remaining": min(cert_values) if cert_values else None,
            "wda_cert_expiring_soon": any_expiring,
            "ios_devices": ios_devices,
            "local_host_terminal": {
                "preferred_uri": "chaosterm://local",
                "fallback_mode": "in_app_sandbox_shell_or_fleet_ssh",
                "sandbox_compliant": True,
            },
        }
        self._readiness_cache = (now_ts, copy.deepcopy(snap))
        return snap
