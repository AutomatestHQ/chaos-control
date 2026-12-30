#!/usr/bin/env python3
"""
chaos_control_client.py - Agent Cloud/Local VM -> ChaosControl Device Relay HTTPS RPC Client.

Used directly by AI agents (after reading chaos-control-pairing-vault.json)
to drive paired mobile and desktop devices via the ChaosControl Relay.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import math
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.device_registry import build_device_capabilities, build_device_guide  # noqa: E402
from core.multi_transport_failover import (  # noqa: E402
    MultiTransportFailoverController,
    TransportCandidate,
    build_transport_candidates_from_urls,
    decode_ccb1_beacon,
)
from core.planner_adapter import validate_norm1000_value  # noqa: E402
from core.risk_gate import build_dry_run_preview  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from core.task_file import (  # noqa: E402
    MAX_TASK_FILE_BYTES,
    parse_json_strict_bytes,
    scan_bundle_payload,
    scan_task_payload,
)
from core.tool_registry import (  # noqa: E402
    COORD_SPACES,
    export_function_declarations,
    export_mcp_tools,
    export_openai_tools,
    export_openapi_31,
)
from core.version import APP_VERSION  # noqa: E402


def _resolve_user_agent(default_ua: str) -> str:
    raw = os.environ.get("CHAOS_CONTROL_USER_AGENT", "")
    if not raw:
        return default_ua
    if len(raw) > 256:
        raise ValueError("CHAOS_CONTROL_USER_AGENT must not exceed 256 characters")
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in raw):
        raise ValueError("CHAOS_CONTROL_USER_AGENT must contain only printable ASCII characters (0x20-0x7E)")
    return raw.strip() or default_ua


DEFAULT_USER_AGENT = _resolve_user_agent(f"ChaosControl-AgentClient/{APP_VERSION}")

try:
    from security import chaos_crypto as _cc
except Exception:  # pragma: no cover
    _cc = None  # type: ignore[assignment]


def _read_json_safe(
    path_str: str | Path,
    *,
    limit: int = 262_144,
    label: str = "file",
    allow_list_root: bool = False,
) -> Any:
    path = Path(path_str)
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        if not os.path.lexists(path):
            raise FileNotFoundError(f"{label} not found: {path}")
        raise ValueError(f"Refusing non-regular or oversized {label}: {path}")
    return parse_json_strict_bytes(raw, allow_list_root=allow_list_root)

AGENT_CAMPAIGN_TOOL_DECLARATIONS: list[dict[str, Any]] = export_function_declarations()


def _export_schema_doc(fmt: str) -> Any:
    if fmt in ("functions", "function_declarations"):
        return export_function_declarations()
    if fmt == "openapi":
        return export_openapi_31()
    if fmt == "mcp":
        return export_mcp_tools()
    if fmt == "openai":
        return export_openai_tools()
    raise ValueError(f"Unsupported schema format: {fmt!r}")


def _load_config(vault_path: str | None) -> tuple[str, str]:
    url = os.environ.get("CHAOS_CONTROL_RELAY_URL", "").strip()
    sec = os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    if vault_path and os.path.lexists(vault_path):
        data = _read_json_safe(vault_path, limit=65_536, label="vault")
        if not isinstance(data, dict):
            raise ValueError(f"Vault must be a JSON object: {vault_path}")
        url = url or str(data.get("relay_http_url", "")).strip()
        sec = sec or str(data.get("relay_secret_hex", "")).strip()
    if not url or not sec:
        raise RuntimeError(
            "Missing relay configuration. Pass --vault <chaos-control-pairing-vault.json> "
            "or set CHAOS_CONTROL_RELAY_URL and CHAOS_CONTROL_SECRET."
        )
    return url.rstrip("/"), sec


def _load_transport_candidates(vault_path: str | None, *, primary_url: str = "") -> tuple[TransportCandidate, ...]:
    relay_http = (primary_url or os.environ.get("CHAOS_CONTROL_RELAY_URL", "")).strip()
    tunnel_http = os.environ.get("CHAOS_CONTROL_TUNNEL_URL", "").strip()
    lan_http = os.environ.get("CHAOS_CONTROL_LAN_URL", "").strip()
    beacon = os.environ.get("CHAOS_CONTROL_CCB1_BEACON", "").strip()
    data: dict[str, Any] = {}
    if vault_path and os.path.lexists(vault_path):
        loaded = _read_json_safe(vault_path, limit=65_536, label="vault")
        if isinstance(loaded, dict):
            data = loaded
    relay_http = relay_http or str(data.get("relay_http_url", "")).strip()
    tunnel_http = tunnel_http or str(data.get("tunnel_http_url", "")).strip()
    lan_http = lan_http or str(data.get("lan_http_url", "")).strip()
    beacon = beacon or str(data.get("ccb1_beacon", "")).strip()

    candidates = list(
        build_transport_candidates_from_urls(
            relay_http_url=relay_http,
            tunnel_http_url=tunnel_http,
            lan_http_url=lan_http,
        )
    )
    if beacon:
        key_bytes: bytes | None = None
        key_hex = str(data.get("e2ee_master_key_hex", "")).strip().lower()
        key_b64 = str(data.get("e2ee_master_key_b64", "")).strip()
        if len(key_hex) == 64 and re.fullmatch(r"[0-9a-f]{64}", key_hex):
            key_bytes = bytes.fromhex(key_hex)
        elif key_b64:
            try:
                decoded = base64.b64decode(key_b64)
                if len(decoded) == 32:
                    key_bytes = decoded
            except Exception:
                key_bytes = None
        owner_hash = str(data.get("owner_hash", "")).strip()
        if key_bytes is not None and owner_hash:
            try:
                payload = decode_ccb1_beacon(beacon, e2ee_master_key=key_bytes, owner_hash=owner_hash)
                by_kind = {c.kind: c for c in candidates}
                for bc in payload.transports:
                    existing = by_kind.get(bc.kind)
                    if existing is not None and existing.spki_pin_sha256 and not bc.spki_pin_sha256:
                        bc = TransportCandidate(
                            kind=bc.kind,
                            ws_url=bc.ws_url,
                            http_url=bc.http_url,
                            spki_pin_sha256=existing.spki_pin_sha256,
                            priority=bc.priority,
                        )
                    by_kind[bc.kind] = bc
                candidates = sorted(
                    by_kind.values(),
                    key=lambda c: (c.priority, {"relay": 0, "tunnel": 1, "lan": 2}.get(c.kind, 99)),
                )
            except Exception as exc:
                err_code = getattr(exc, "code", type(exc).__name__)
                _LAST_TRANSPORT_STATUS["last_transport_error"] = f"CCB1_DECODE_SKIPPED:{err_code}"
    return tuple(candidates)


_LAST_TRANSPORT_STATUS: dict[str, Any] = {
    "transport_mode": "offline",
    "transport_banner": "Offline",
    "last_transport_error": "",
}


def get_last_transport_status() -> dict[str, Any]:
    return dict(_LAST_TRANSPORT_STATUS)


_INT32_MAX = 2_147_483_647
MAX_SCREENSHOT_B64_CHARS = 24 * 1024 * 1024
MAX_SCREENSHOT_BYTES = 16 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 32 * 1024 * 1024
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")
_MANDATORY_LEASE_FIELDS: tuple[str, ...] = (
    "campaign_id",
    "plan_digest_sha256",
    "steps_sha256",
    "issued_at_ms",
    "expires_at_ms",
    "wave_index",
    "max_waves",
    "max_approval_budget",
    "approvals_consumed",
    "mid_run_approval_policy",
    "post_run_approval_policy",
    "unexpected_policy",
    "schema_version",
)


def _connect_ordered_socket(
    hostname: str,
    port: int,
    timeout: float,
) -> socket.socket:
    prefer_ipv6 = os.environ.get("CHAOS_PREFER_IPV6", "").strip() == "1"
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No addresses resolved for {hostname}:{port}")
    v4 = [ai for ai in infos if ai[0] == socket.AF_INET]
    v6 = [ai for ai in infos if ai[0] == socket.AF_INET6]
    other = [ai for ai in infos if ai[0] not in (socket.AF_INET, socket.AF_INET6)]
    ordered = (v6 + v4 + other) if prefer_ipv6 else (v4 + v6 + other)
    total_timeout = max(0.05, float(timeout))
    deadline = time.monotonic() + total_timeout
    per_addr_cap = min(total_timeout, 2.0) if len(ordered) > 1 else total_timeout
    last_err: OSError | None = None
    for af, socktype, proto, _canon, sa in ordered:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempt_timeout = min(remaining, per_addr_cap)
        sock = socket.socket(af, socktype, proto)
        try:
            sock.settimeout(attempt_timeout)
            sock.connect(sa)
            return sock
        except OSError as exc:
            last_err = exc
            sock.close()
    if last_err is not None:
        raise last_err
    raise TimeoutError(f"Timed out connecting to {hostname}:{port}")


class _PreSendTransportError(OSError):
    """Raised when transport connect/TLS/pin fails BEFORE transmitting an HTTP request."""

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause


def _extract_cert_spki_sha256_der(cert_der: bytes) -> str:
    """Pure-stdlib DER TLV parser extracting SubjectPublicKeyInfo SHA-256 hex from X.509 cert."""
    def _read_tlv(buf: bytes, pos: int, limit: int) -> tuple[int, int, int, int]:
        if pos < 0 or pos + 2 > limit:
            raise ssl.SSLError("Malformed DER certificate: truncated TLV header")
        tag = buf[pos]
        pos += 1
        length = buf[pos]
        pos += 1
        if length == 0x80:
            raise ssl.SSLError("Malformed DER certificate: indefinite length forbidden")
        if length & 0x80:
            n_bytes = length & 0x7F
            if n_bytes == 0 or n_bytes > 4 or pos + n_bytes > limit:
                raise ssl.SSLError("Malformed DER certificate: invalid length octet count")
            length = int.from_bytes(buf[pos : pos + n_bytes], "big")
            pos += n_bytes
        end = pos + length
        if end > limit:
            raise ssl.SSLError("Malformed DER certificate: TLV exceeds bounds")
        return tag, pos, end, end

    buf_len = len(cert_der)
    _, cert_val, cert_end, _ = _read_tlv(cert_der, 0, buf_len)
    _, tbs_val, tbs_end, _ = _read_tlv(cert_der, cert_val, cert_end)
    cur = tbs_val
    tag, _, _, nxt = _read_tlv(cert_der, cur, tbs_end)
    if tag == 0xA0:  # optional version [0]
        cur = nxt
    for _ in range(5):  # serial, sigAlg, issuer, validity, subject
        _, _, _, cur = _read_tlv(cert_der, cur, tbs_end)
    spki_start = cur
    _, _, spki_end, _ = _read_tlv(cert_der, spki_start, tbs_end)
    return hashlib.sha256(cert_der[spki_start:spki_end]).hexdigest()


def _verify_tls_spki_pin(tls_sock: ssl.SSLSocket, expected_pin_sha256: str) -> None:
    clean_pin = (expected_pin_sha256 or "").strip().lower()
    if not clean_pin:
        return
    cert_der = tls_sock.getpeercert(binary_form=True)
    if not cert_der:
        raise ssl.SSLError("Missing peer certificate for SPKI pin verification")
    actual = _extract_cert_spki_sha256_der(cert_der)
    if not hmac.compare_digest(actual.encode("ascii"), clean_pin.encode("ascii")):
        raise ssl.SSLError("SPKI_PIN_MISMATCH: peer certificate SPKI pin rejected")


def _http_json_single(
    method: str,
    url: str,
    secret: str,
    payload: dict[str, Any] | None = None,
    ca_file: str | None = None,
    timeout: float = 25.0,
    spki_pin_sha256: str = "",
) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Missing hostname in URL: {url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))

    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Authorization": f"Bearer {secret}",
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"

    deadline = time.monotonic() + max(0.05, float(timeout))
    try:
        raw_sock = _connect_ordered_socket(hostname, port, timeout)
    except (OSError, TimeoutError) as exc:
        raise _PreSendTransportError(exc) from exc
    conn: http.client.HTTPConnection | None = None
    try:
        remaining = max(0.05, deadline - time.monotonic())
        raw_sock.settimeout(remaining)
        if scheme == "https":
            try:
                ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
                _verify_tls_spki_pin(tls_sock, spki_pin_sha256)
                raw_sock = tls_sock
            except (OSError, TimeoutError, ssl.SSLError) as exc:
                raise _PreSendTransportError(exc) from exc
            conn = http.client.HTTPSConnection(hostname, port=port, timeout=remaining, context=ctx)
        else:
            conn = http.client.HTTPConnection(hostname, port=port, timeout=remaining)
        conn.sock = raw_sock
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        raw_resp = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
        if len(raw_resp) > MAX_HTTP_RESPONSE_BYTES:
            raise ValueError(
                f"HTTP response exceeded maximum allowed size ({MAX_HTTP_RESPONSE_BYTES} bytes)"
            )
        status = resp.status
    finally:
        if conn is not None:
            conn.close()
        else:
            raw_sock.close()

    if status >= 400:
        err_body = raw_resp.decode("utf-8", errors="replace")
        try:
            return json.loads(err_body)
        except Exception:
            return {"ok": False, "status": status, "error": err_body}
    return json.loads(raw_resp.decode("utf-8"))


def _http_json(
    method: str,
    url: str,
    secret: str,
    payload: dict[str, Any] | None = None,
    ca_file: str | None = None,
    timeout: float = 25.0,
    *,
    fallback_candidates: tuple[TransportCandidate, ...] = (),
    failover: MultiTransportFailoverController | None = None,
) -> dict[str, Any]:
    global _LAST_TRANSPORT_STATUS
    parsed = urllib.parse.urlsplit(url)
    path_and_query = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    ctrl = failover
    if ctrl is None and fallback_candidates:
        ctrl = MultiTransportFailoverController(fallback_candidates)
    if ctrl is None:
        return _http_json_single(method, url, secret, payload=payload, ca_file=ca_file, timeout=timeout)

    ordered = ctrl.ordered_attempt_candidates(require_http=True)
    if not ordered:
        return _http_json_single(method, url, secret, payload=payload, ca_file=ca_file, timeout=timeout)

    req_path = (parsed.path or "/").rstrip("/")
    req_phase = str(payload.get("phase") or "").strip().upper() if isinstance(payload, dict) else ""
    has_blind_envelope = isinstance(payload, dict) and (
        "chaos_envelope_v2" in payload
        or "chaos_envelope_v3" in payload
        or payload.get("v") in (2, 3)
        or (isinstance(payload.get("envelope"), dict) and payload["envelope"].get("v") in (2, 3))
    )
    is_batch_bundle = isinstance(payload, dict) and (
        req_path.endswith("/batch")
        or any(k in payload for k in ("steps", "item_groups", "waves"))
    )
    is_non_idempotent_mut = method.upper() == "POST" and (
        has_blind_envelope
        or (is_batch_bundle and req_phase != "INVESTIGATE")
        or (isinstance(payload, dict) and _cc.is_mutating_step(payload))
    )
    last_exc: BaseException | None = None
    for cand in ordered:
        cand_base = cand.effective_http_url()
        if not cand_base:
            continue
        target_url = f"{cand_base}{path_and_query}"
        try:
            res = _http_json_single(
                method,
                target_url,
                secret,
                payload=payload,
                ca_file=ca_file,
                timeout=timeout,
                spki_pin_sha256=cand.spki_pin_sha256,
            )
            ctrl.record_connected(cand.kind)
            _LAST_TRANSPORT_STATUS = ctrl.status_snapshot()
            return res
        except _PreSendTransportError as exc:
            # Safe to fail over: request was never sent over the wire.
            last_exc = exc.cause
            ctrl.record_failure(cand.kind, exc.cause)
            _LAST_TRANSPORT_STATUS = ctrl.status_snapshot()
        except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException) as exc:
            last_exc = exc
            ctrl.record_failure(cand.kind, exc)
            _LAST_TRANSPORT_STATUS = ctrl.status_snapshot()
            if is_non_idempotent_mut:
                # UNKNOWN_NO_RETRY: never blindly retry a mutating POST after transmission.
                raise
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("No reachable HTTP transport candidate")


def _validate_client_campaign_lease(lease_raw: dict[str, Any]) -> None:
    missing = [k for k in _MANDATORY_LEASE_FIELDS if k not in lease_raw or lease_raw[k] is None]
    if missing:
        raise ValueError(f"Missing mandatory campaign_lease field(s): {', '.join(missing)}")
    steps_sha = lease_raw.get("steps_sha256")
    if not isinstance(steps_sha, str) or not _HEX64_RE.fullmatch(steps_sha.strip()):
        raise ValueError("campaign_lease steps_sha256 must be a 64-char hex string")
    lease_obj = _cc.CampaignApprovalLease.from_dict(lease_raw)
    now_ms = int(round(time.time() * 1000))
    if lease_obj.expires_at_ms <= now_ms:
        raise ValueError(
            f"campaign_lease expired (expires_at_ms={lease_obj.expires_at_ms} <= now_ms={now_ms})"
        )


def _coerce_cli_coord(val: int | float, coord_space: str, name: str) -> int | float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"COORD_INVALID: {name}={val!r} must be a non-bool finite number")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"COORD_INVALID: {name}={val!r} out of finite range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"COORD_INVALID: {name}={val!r} must be finite")
    if coord_space == "norm1000":
        return validate_norm1000_value(fval, name)
    if coord_space not in ("px", "dp"):
        raise ValueError(f"COORD_INVALID: unsupported coord_space={coord_space!r}")
    if fval < 0 or fval > _INT32_MAX:
        raise ValueError(
            f"COORD_INVALID: {name}={val!r} out of [0, {_INT32_MAX}] for coord_space={coord_space}"
        )
    if coord_space == "px":
        if not fval.is_integer():
            raise ValueError(f"COORD_INVALID: {name}={val!r} must be an integer when coord_space=px")
        return int(fval)
    return int(fval) if fval.is_integer() else fval


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Agent -> ChaosControl Device HTTPS RPC Client")
    p.add_argument("--vault", help="Path to chaos-control-pairing-vault.json")
    p.add_argument("--ca-cert", help="Optional custom CA PEM (for local TLS tests)")
    p.add_argument("--screen", choices=("background", "main"), default="background")
    p.add_argument("--coord-space", choices=COORD_SPACES, default="px", help="Coordinate space (px, dp, or norm1000).")
    p.add_argument("--campaign-lease", default="", help="Path to signed CampaignApprovalLease JSON for mutating RPCs")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health", help="Check if devices are connected to the ChaosControl Relay.")
    sub.add_parser("ping", help="Query Shizuku uid-2000 engine status and active virtual displays.")
    p_caps = sub.add_parser("capabilities", help="Return secret-free device.capabilities JSON.")
    p_caps.add_argument("--slot", choices=("mobile", "desktop"), default="mobile")
    p_caps.add_argument("--local", action="store_true", help="Emit local capabilities descriptor without calling relay.")
    p_guide = sub.add_parser("guide", help="Return secret-free device.guide Markdown.")
    p_guide.add_argument("--slot", choices=("mobile", "desktop"), default="mobile")
    p_guide.add_argument("--local", action="store_true", help="Emit local guide Markdown without calling relay.")
    p_exp = sub.add_parser("export-schema", help="Export deterministic tool schemas from core/tool_registry.py.")
    p_exp.add_argument("--format", choices=("functions", "openapi", "mcp", "openai"), required=True)
    p_dry = sub.add_parser("plan-dry-run", help="Run offline Phase 0->Gate 2 risk preview on a candidate plan JSON.")
    p_dry.add_argument("--spec", required=True, help="Path to plan JSON file.")
    p_dry.add_argument("--slot", choices=("mobile", "desktop"), default="mobile")
    sub.add_parser("start-bg", help="Create or attach to the off-screen background VirtualDisplay.")
    sub.add_parser("stop-bg", help="Release all background VirtualDisplays on the phone.")

    p_launch = sub.add_parser("launch", help="Launch an Android package onto the background display.")
    p_launch.add_argument("package")
    p_launch.add_argument("--force-move", action="store_true")

    p_dl = sub.add_parser("deeplink", help="Open a VIEW deep link on the background display.")
    p_dl.add_argument("uri")
    p_dl.add_argument("--package")

    p_tree = sub.add_parser("tree", help="Read compact @n1..@nK accessibility node tree.")
    p_tree.add_argument("--max-nodes", type=int, default=80)

    p_tap = sub.add_parser("tap", help="Tap [x, y] on the target display.")
    p_tap.add_argument("x", type=float)
    p_tap.add_argument("y", type=float)

    p_sw = sub.add_parser("swipe", help="Swipe (x1,y1)->(x2,y2) on the target display.")
    p_sw.add_argument("x1", type=float)
    p_sw.add_argument("y1", type=float)
    p_sw.add_argument("x2", type=float)
    p_sw.add_argument("y2", type=float)
    p_sw.add_argument("--duration-ms", type=int, default=300)

    p_ty = sub.add_parser("type", help="Inject full Unicode text into the focused field.")
    p_ty.add_argument("text")

    p_key = sub.add_parser("key", help="Send BACK, ENTER, DEL, APP_SWITCH, TAB, ESCAPE, or numeric keycode.")
    p_key.add_argument("keycode")

    p_shot = sub.add_parser("screenshot", help="Save scaled JPEG screenshot of the background display.")
    p_shot.add_argument("--output", required=True)

    p_inv = sub.add_parser("investigate-readonly", help="Phase 0 silent read-only batch investigation (0 approvals).")
    p_inv.add_argument("--spec", required=True, help="Path to read-only steps JSON")

    p_exec = sub.add_parser("execute-approved-campaign", help="Phase 2+3 single-lease campaign batch execution (0 mid/post prompts).")
    p_exec.add_argument("--plan-bundle", required=True, help="Path to JSON with campaign_lease and item_groups/steps")

    # Remote headed ChaosTerminal launcher commands (#309)
    p_tl = sub.add_parser("terminal-launch", help="Launch a headed terminal window on target desktop (requires --campaign-lease).")
    p_tl.add_argument("--session-id", default="")
    p_tl.add_argument("--cwd", default="")
    p_tl.add_argument("--emulator", default="")
    p_tl.add_argument("--title", default="ChaosTerminal")
    p_tl.add_argument("--ready-marker", default="")
    p_tl.add_argument("--initial-input", default="")
    p_tl.add_argument("--argv", nargs="+", default=None)

    p_ts = sub.add_parser("terminal-send", help="Send input to a headed terminal session (requires --campaign-lease).")
    p_ts.add_argument("session_id")
    p_ts.add_argument("text")
    p_ts.add_argument("--no-newline", action="store_true")

    p_tc = sub.add_parser("terminal-capture", help="Capture bounded output lines from a headed terminal session (read-only).")
    p_tc.add_argument("session_id")
    p_tc.add_argument("--max-lines", type=int, default=120)

    p_tst = sub.add_parser("terminal-state", help="Inspect headed terminal session state (read-only).")
    p_tst.add_argument("--session-id", default="")

    p_tcl = sub.add_parser("terminal-close", help="Non-destructively close a headed terminal session (requires --campaign-lease).")
    p_tcl.add_argument("session_id")

    # Live mirroring / stream status & stop commands (#308)
    p_st_status = sub.add_parser("stream-status", help="Inspect live screen stream status (read-only).")
    p_st_status.add_argument("--host-device-id", default="")
    p_st_stop = sub.add_parser("stream-stop", help="Stop active live screen stream (read-only teardown).")
    p_st_stop.add_argument("--host-device-id", default="")

    args = p.parse_args(argv)

    if args.cmd == "export-schema":
        doc = _export_schema_doc(args.format)
        print(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    if args.cmd == "plan-dry-run":
        spec_path = Path(args.spec)
        if spec_path.suffix.lower() != ".json":
            raise ValueError(f"Unsupported spec extension '{spec_path.suffix}'; only .json is supported")
        plan = _read_json_safe(spec_path, limit=MAX_TASK_FILE_BYTES, label="plan spec", allow_list_root=False)
        if not isinstance(plan, dict):
            raise ValueError(f"Plan spec must be a JSON object: {spec_path}")
        scan_task_payload(plan, "plan")
        preview = build_dry_run_preview(plan, slot=args.slot)
        print(json.dumps({"ok": True, "preview": preview}, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    if args.cmd == "capabilities" and args.local:
        caps = build_device_capabilities(slot=args.slot)
        print(json.dumps({"ok": True, "cmd": "device.capabilities", "capabilities": caps}, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    if args.cmd == "guide" and args.local:
        guide = build_device_guide(slot=args.slot)
        print(json.dumps({"ok": True, "cmd": "device.guide", "format": "markdown", "guide_markdown": guide}, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    base_url, secret = _load_config(args.vault)
    transport_candidates = _load_transport_candidates(args.vault, primary_url=base_url)
    failover_ctrl = MultiTransportFailoverController(transport_candidates)

    if args.cmd == "health":
        res = _http_json("GET", f"{base_url}/health", secret, ca_file=args.ca_cert, failover=failover_ctrl)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.cmd == "investigate-readonly":
        if _cc is None:
            print(json.dumps({
                "ok": False,
                "error_code": "SECURITY_MODULE_UNAVAILABLE",
                "error": "security.chaos_crypto is required for Phase 0 validation",
            }))
            return 1
        spec_path = Path(args.spec)
        if spec_path.suffix.lower() != ".json":
            raise ValueError(f"Unsupported spec extension '{spec_path.suffix}'; only .json is supported")
        spec = _read_json_safe(spec_path, limit=MAX_TASK_FILE_BYTES, label="investigate spec", allow_list_root=True)
        scan_task_payload(spec, "spec")
        _cc.validate_phase0_investigate_steps(spec)
        ro_steps = spec if isinstance(spec, list) else spec.get("steps", [spec])
        body = {"phase": "INVESTIGATE", "steps": ro_steps, "stop_bg_on_complete": True}
        res = _http_json("POST", f"{base_url}/batch", secret, payload=body, ca_file=args.ca_cert, failover=failover_ctrl)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "execute-approved-campaign":
        if _cc is None:
            print(json.dumps({
                "ok": False,
                "error_code": "SECURITY_MODULE_UNAVAILABLE",
                "error": "security.chaos_crypto is required for CampaignApprovalLease verification",
            }))
            return 1
        bundle_path = Path(args.plan_bundle)
        if bundle_path.suffix.lower() != ".json":
            print(json.dumps({
                "ok": False,
                "error_code": "INVALID_PLAN_BUNDLE",
                "error": f"Unsupported plan bundle extension '{bundle_path.suffix}'; only .json is supported",
            }))
            return 1
        bundle = _read_json_safe(bundle_path, limit=262_144, label="plan bundle")
        if not isinstance(bundle, dict):
            raise ValueError(f"Plan bundle must be a JSON object: {bundle_path}")
        scan_bundle_payload(bundle, "plan_bundle")
        lease_raw = bundle.get("campaign_lease")
        if not isinstance(lease_raw, dict):
            print(json.dumps({"ok": False, "error_code": "UNLEASED_MUTATION_FORBIDDEN", "error": "campaign_lease required"}))
            return 1
        try:
            _validate_client_campaign_lease(lease_raw)
        except Exception as exc:
            print(json.dumps({
                "ok": False,
                "error_code": "CAMPAIGN_LEASE_INVALID",
                "error": str(exc),
            }))
            return 1
        res = _http_json("POST", f"{base_url}/batch", secret, payload=bundle, ca_file=args.ca_cert, failover=failover_ctrl)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if _cc is None:
        print(json.dumps({
            "ok": False,
            "error_code": "SECURITY_MODULE_UNAVAILABLE",
            "error": "security.chaos_crypto is required for RPC authorization",
        }))
        return 1

    rpc_map = {
        "start-bg": "start_bg",
        "stop-bg": "stop_bg",
        "capabilities": "device.capabilities",
        "guide": "device.guide",
        "terminal-launch": "terminal.launch_headed",
        "terminal-send": "terminal.send",
        "terminal-capture": "terminal.capture",
        "terminal-state": "terminal.state",
        "terminal-close": "terminal.close",
        "stream-status": "stream.status",
        "stream-stop": "stream.stop",
    }
    payload: dict[str, Any] = {"cmd": rpc_map.get(args.cmd, args.cmd), "screen": args.screen}
    if args.coord_space != "px":
        payload["coord_space"] = args.coord_space
    if args.cmd == "launch":
        payload["package"] = args.package
        payload["force_move"] = bool(args.force_move)
    elif args.cmd == "deeplink":
        payload["uri"] = args.uri
        if args.package:
            payload["package"] = args.package
    elif args.cmd == "tree":
        payload["max_nodes"] = args.max_nodes
    elif args.cmd == "tap":
        payload["x"] = _coerce_cli_coord(args.x, args.coord_space, "x")
        payload["y"] = _coerce_cli_coord(args.y, args.coord_space, "y")
    elif args.cmd == "swipe":
        payload.update(
            x1=_coerce_cli_coord(args.x1, args.coord_space, "x1"),
            y1=_coerce_cli_coord(args.y1, args.coord_space, "y1"),
            x2=_coerce_cli_coord(args.x2, args.coord_space, "x2"),
            y2=_coerce_cli_coord(args.y2, args.coord_space, "y2"),
            duration_ms=args.duration_ms,
        )
    elif args.cmd == "type":
        payload["text"] = args.text
    elif args.cmd == "key":
        payload["keycode"] = args.keycode
    elif args.cmd == "terminal-launch":
        if args.session_id:
            payload["session_id"] = args.session_id
        if args.cwd:
            payload["cwd"] = args.cwd
        if args.emulator:
            payload["emulator"] = args.emulator
        if args.title:
            payload["title"] = args.title
        if args.ready_marker:
            payload["ready_marker"] = args.ready_marker
        if args.initial_input:
            payload["initial_input"] = args.initial_input
        if args.argv:
            payload["argv"] = list(args.argv)
    elif args.cmd == "terminal-send":
        payload["session_id"] = args.session_id
        payload["text"] = args.text
        payload["append_newline"] = not bool(args.no_newline)
    elif args.cmd == "terminal-capture":
        payload["session_id"] = args.session_id
        payload["max_lines"] = args.max_lines
    elif args.cmd == "terminal-state":
        if args.session_id:
            payload["session_id"] = args.session_id
    elif args.cmd == "terminal-close":
        payload["session_id"] = args.session_id
    elif args.cmd in ("stream-status", "stream-stop"):
        if args.host_device_id:
            payload["host_device_id"] = args.host_device_id

    lease_doc: dict[str, Any] | None = None
    if getattr(args, "campaign_lease", ""):
        raw_l = _read_json_safe(args.campaign_lease, limit=65_536, label="campaign lease")
        if not isinstance(raw_l, dict):
            raise ValueError(f"Campaign lease must be a JSON object: {args.campaign_lease}")
        scan_bundle_payload(raw_l, "campaign_lease")
        lease_doc = raw_l.get("campaign_lease") if isinstance(raw_l.get("campaign_lease"), dict) else raw_l
        try:
            _validate_client_campaign_lease(lease_doc)
        except Exception as exc:
            print(json.dumps({
                "ok": False,
                "error_code": "CAMPAIGN_LEASE_INVALID",
                "error": str(exc),
            }))
            return 1
        payload["campaign_lease"] = lease_doc

    is_mut = _cc.is_mutating_step(payload)
    if is_mut and lease_doc is None:
        print(json.dumps({
            "ok": False,
            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
            "error": "Mutating client RPC requires --campaign-lease or execute-approved-campaign",
        }))
        return 1

    http_kwargs: dict[str, Any] = {"payload": payload, "ca_file": args.ca_cert}
    if failover_ctrl is not None and len(failover_ctrl.candidates()) > 1:
        http_kwargs["failover"] = failover_ctrl
    res = _http_json("POST", f"{base_url}/rpc", secret, **http_kwargs)
    if args.cmd == "screenshot" and res.get("ok") and "jpeg_base64" in res:
        out_p = Path(args.output)
        b64_jpeg = res.pop("jpeg_base64")
        if not isinstance(b64_jpeg, str) or not b64_jpeg or len(b64_jpeg) > MAX_SCREENSHOT_B64_CHARS:
            raise ValueError("Invalid or oversized screenshot jpeg_base64 payload")
        raw_jpeg = base64.b64decode(b64_jpeg, validate=True)
        if not raw_jpeg or len(raw_jpeg) > MAX_SCREENSHOT_BYTES:
            raise ValueError("Decoded screenshot exceeds maximum allowed size")
        atomic_write_regular_file(
            out_p,
            raw_jpeg,
            mode=0o600,
            parent_mode=0o700,
        )
        res["saved_path"] = str(out_p)
        res["bytes"] = len(raw_jpeg)

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
