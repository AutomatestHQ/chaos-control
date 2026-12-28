#!/usr/bin/env python3
"""
mcp_server.py - Pure-stdlib JSON-RPC 2.0 MCP server for ChaosControl (#29).

Transports:
  - `stdio` (default): newline-delimited JSON-RPC 2.0 on stdin/stdout (logs go to stderr only).
  - `--http --host 127.0.0.1 --port <P>`: loopback-ONLY HTTP endpoint with constant-time
    bearer authentication via `CHAOS_MCP_BEARER_TOKEN` (fail closed if missing or < 16 chars).
    Non-loopback hosts (e.g. `0.0.0.0`, `::`, LAN IPs) are rejected fail-closed.

Tool surface:
  - Exposes Phase 0 read-only tools (incl. `device.capabilities`, `device.guide`),
    `campaign.plan_dry_run` (via `core/risk_gate.py`), `investigate_readonly`, and signed
    `campaign.execute_approved` / `execute_approved_campaign` ONLY.
  - Rejects ANY mutating single-step tool call (leased or unleased) with
    `UNLEASED_MUTATION_FORBIDDEN`.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import http.server
import importlib.util
import ipaddress
import json
import os
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

from core.cedar_mcp_args import authorize_mcp_call, cache_tools_list_hints
from core.cswsh_origin_gate import FrameCap, authorize_upgrade
from core.device_registry import build_device_capabilities, build_device_guide
from core.learning_engine import scrub_sensitive_telemetry
from core.risk_gate import (
    build_dry_run_preview,
    flush_annotation_cache,
    reject_caller_storage_overrides,
    scan_content_arguments,
)
from core.transport_guards import AimdController, validate_loopback_request
from core.task_file import scan_bundle_payload, scan_task_payload
from core.tool_registry import TOOLS_BY_NAME, export_mcp_tools
from core.version import APP_VERSION
from security import chaos_crypto as cc

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_MESSAGE_BYTES = 1024 * 1024
MIN_BEARER_TOKEN_LEN = 16
BEARER_ENV_VAR = "CHAOS_MCP_BEARER_TOKEN"
MAX_LEASE_FUTURE_SKEW_MS = cc.MAX_FUTURE_SKEW_MS
MAX_HTTP_CONCURRENCY = 16
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_ALLOWED_EXECUTE_ARGS = frozenset({"campaign_lease", "envelope_v3", "steps", "item_groups", "waves"})
_MAX_LEDGER_ENTRIES = 4096
_SHAFT_CLIENT_MOD_CACHE: Any | None = None
_SHAFT_GATEWAY_TOOL_NAMES = frozenset(
    {"shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool", "shaft.call_tool"}
)
_SHAFT_GATEWAY_MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "shaft.call_tool",
        "description": "Invoke a shaft-mcp tool through the two-layer mutability firewall (Phase 0 permits READ_ONLY only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "name": {"type": "string"},
                "args": {"type": "object"},
                "arguments": {"type": "object"},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
)


def _log_diag(scope: str, exc: BaseException) -> None:
    print(f"[mcp_server] {scope}: {type(exc).__name__}", file=sys.stderr, flush=True)


def _load_shaft_client_mod() -> Any:
    global _SHAFT_CLIENT_MOD_CACHE
    if _SHAFT_CLIENT_MOD_CACHE is not None:
        return _SHAFT_CLIENT_MOD_CACHE
    mod_path = Path(__file__).resolve().parent / "desktop-agent" / "shaft_mcp_client.py"
    if not mod_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("chaos_mcp_shaft_client", mod_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _SHAFT_CLIENT_MOD_CACHE = mod
    return mod


_MCP_PIN_MOD_CACHE: Any | None = None


def _load_mcp_pin_mod() -> Any:
    global _MCP_PIN_MOD_CACHE
    if _MCP_PIN_MOD_CACHE is not None:
        return _MCP_PIN_MOD_CACHE
    mod_path = Path(__file__).resolve().parent / "desktop-agent" / "mcp_manifest_pin.py"
    spec = importlib.util.spec_from_file_location("chaos_mcp_manifest_pin", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("mcp_manifest_pin unavailable")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _MCP_PIN_MOD_CACHE = mod
    return mod


def _pin_listed_tools(tools: list[dict[str, Any]]) -> dict[str, str]:
    pin_mod = _load_mcp_pin_mod()
    pins: dict[str, str] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        if not name:
            continue
        pins[name] = pin_mod.schema_digest(tool.get("inputSchema") or {})
    return pins


class _JsonRpcInvalidParams(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_strict_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return False
    return ip.is_loopback


def validate_loopback_host(host: str) -> str:
    clean = (host or "").strip()
    if not clean or "%" in clean:
        raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected")
    if clean.startswith("[") or clean.endswith("]"):
        if not (clean.startswith("[") and clean.endswith("]")):
            raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected")
        inner = clean[1:-1]
        if "[" in inner or "]" in inner:
            raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected")
        try:
            ip = ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected") from exc
        if not _is_strict_loopback_ip(ip):
            raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected")
        return str(ip)
    low = clean.lower()
    if low in _LOOPBACK_HOSTS:
        return low
    try:
        ip = ipaddress.ip_address(low)
    except ValueError as exc:
        raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected") from exc
    if not _is_strict_loopback_ip(ip):
        raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected")
    return str(ip)


def require_bearer_token(token: str | None = None) -> str:
    raw = os.environ.get(BEARER_ENV_VAR, "") if token is None else token
    clean = raw.strip()
    if len(clean) < MIN_BEARER_TOKEN_LEN:
        raise ValueError(
            f"MCP_AUTH_UNCONFIGURED: {BEARER_ENV_VAR} must be set to at least {MIN_BEARER_TOKEN_LEN} characters"
        )
    return clean


def verify_bearer_header(auth_header: str | None, expected_token: str) -> bool:
    if not auth_header or not expected_token:
        return False
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    got = parts[1].strip()
    if not got:
        return False
    return hmac.compare_digest(got.encode("utf-8"), expected_token.encode("utf-8"))


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _is_valid_loopback_host_header(raw_host: str, expected_port: int) -> bool:
    if (
        not raw_host
        or any(ch.isspace() for ch in raw_host)
        or "@" in raw_host
        or "/" in raw_host
        or "\\" in raw_host
        or "%" in raw_host
    ):
        return False
    host = raw_host
    port_str: str | None = None
    if raw_host.startswith("["):
        end = raw_host.find("]")
        if end < 0:
            return False
        inner = raw_host[1:end]
        if "[" in inner or "]" in inner:
            return False
        try:
            ip = ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        if not _is_strict_loopback_ip(ip):
            return False
        rest = raw_host[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port_str = rest[1:]
            if not port_str:
                return False
        if port_str is not None:
            if not (port_str.isascii() and port_str.isdigit()) or int(port_str) != int(expected_port):
                return False
        return True
    if "]" in raw_host:
        return False
    if ":" in raw_host:
        if raw_host.count(":") != 1:
            return False
        host, port_str = raw_host.split(":", 1)
        if not port_str:
            return False
    if port_str is not None:
        if not (port_str.isascii() and port_str.isdigit()) or int(port_str) != int(expected_port):
            return False
    try:
        validate_loopback_host(host)
    except ValueError:
        return False
    return True


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class ChaosMcpDispatcher:
    """Stateless JSON-RPC 2.0 MCP handler enforcing Phase 0 and single-lease campaign gates."""

    def __init__(
        self,
        *,
        slot: str = "desktop",
        execute_campaign_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        execute_readonly_fn: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        owner_spki_der: bytes | None = None,
        owner_pub_spki_b64: str | None = None,
        expected_owner_hash: str = "",
        expected_target_nickname: str = "",
        expected_device_spki_sha256: str = "",
        revoked_spkis: Iterable[str] = (),
        envelope_verifier_fn: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
        replay_cache: cc.BoundedReplayCache | None = None,
        now_ms_fn: Callable[[], int] | None = None,
        shaft_client: Any | None = None,
        blocked_apps: Iterable[str] = (),
        terminal_launcher: Any | None = None,
    ) -> None:
        clean_slot = (slot or "desktop").strip().lower()
        if clean_slot not in ("mobile", "desktop"):
            raise ValueError(f"Invalid MCP slot '{slot}'; expected 'mobile' or 'desktop'")
        self.slot = clean_slot
        self._execute_campaign_fn = execute_campaign_fn
        self._execute_readonly_fn = execute_readonly_fn
        self._shaft_client = shaft_client
        if isinstance(blocked_apps, (str, bytes)):
            raise ValueError("blocked_apps must be an iterable of app/window tokens")
        self._blocked_apps: frozenset[str] = frozenset(
            str(b).strip().lower() for b in (blocked_apps or ()) if isinstance(b, str) and str(b).strip()
        )
        if owner_spki_der is not None:
            if not isinstance(owner_spki_der, (bytes, bytearray)):
                raise ValueError("owner_spki_der must be bytes")
            self._owner_pub_spki_b64 = base64.b64encode(bytes(owner_spki_der)).decode("ascii")
        elif owner_pub_spki_b64 is not None:
            self._owner_pub_spki_b64 = str(owner_pub_spki_b64).strip()
        else:
            self._owner_pub_spki_b64 = ""
        self._expected_owner_hash = (expected_owner_hash or "").strip().lower()
        self._expected_target_nickname = (expected_target_nickname or "").strip().lower()
        self._expected_device_spki_sha256 = (expected_device_spki_sha256 or "").strip().lower()
        if isinstance(revoked_spkis, (str, bytes)):
            raise ValueError("revoked_spkis must be an iterable of SPKI SHA-256 hex strings")
        self._revoked_spkis: frozenset[str] = frozenset(
            str(s).strip().lower() for s in (revoked_spkis or ()) if str(s).strip()
        )
        self._envelope_verifier_fn = envelope_verifier_fn
        self._replay_cache = replay_cache if replay_cache is not None else cc.BoundedReplayCache()
        self._now_ms_fn = now_ms_fn if now_ms_fn is not None else (lambda: int(round(time.time() * 1000)))
        self._ledger_lock = threading.Lock()
        self._campaign_ledger: dict[str, dict[str, Any]] = {}
        self._live_lock = threading.Lock()
        self._live_state = "IDLE"
        self._live_reviewing = False
        self._stop_preempt = False
        self._scene_revision = 1
        self._mcp_schema_pins: dict[str, str] = {}
        self._mcp_frame_cap = FrameCap()
        self._terminal_launcher = terminal_launcher

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        capped = self._mcp_frame_cap.push(msg)
        if not capped.get("ok"):
            # Keep the newest 64 frames; still process the current request.
            pass
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")
        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg
        if not isinstance(method, str) or not method:
            return None if is_notification else _jsonrpc_error(req_id, -32600, "Missing method")

        params = msg.get("params") if msg.get("params") is not None else {}
        if not isinstance(params, dict):
            return None if is_notification else _jsonrpc_error(req_id, -32602, "params must be an object")

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "chaos-control-mcp", "version": APP_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            include_full = os.environ.get("CHAOS_MCP_FULL", "").strip().lower() in ("1", "true", "yes")
            raw_filter = os.environ.get("CHAOS_MCP_TOOLS", "").strip()
            requested_names = {n.strip() for n in raw_filter.split(",") if n.strip()} if raw_filter else None
            base_tools = export_mcp_tools(include_unleased_mutations=(include_full or requested_names is not None))
            seen = {t.get("name") for t in base_tools if isinstance(t, dict)}
            extra_tools = [t for t in _SHAFT_GATEWAY_MCP_TOOLS if t["name"] not in seen]
            live_names = (
                "desktop.observe",
                "desktop.act",
                "overlay.annotate",
                "session.status",
                "session.resume",
                "session.stop",
            )
            live_tools = []
            for live_name in live_names:
                if live_name in seen:
                    continue
                spec = TOOLS_BY_NAME.get(live_name)
                if spec is None:
                    continue
                live_tools.append(
                    {
                        "name": spec.name,
                        "description": spec.description,
                        "inputSchema": spec.parameters,
                    }
                )
            all_tools = [*base_tools, *extra_tools, *live_tools]
            if self.slot != "desktop":
                desktop_live = {
                    "desktop.observe",
                    "desktop.act",
                    "overlay.annotate",
                }
                all_tools = [
                    t
                    for t in all_tools
                    if t.get("name") not in _SHAFT_GATEWAY_TOOL_NAMES
                    and t.get("name") not in desktop_live
                    and (TOOLS_BY_NAME.get(str(t.get("name") or "")) is None or TOOLS_BY_NAME[str(t["name"])].slot != "desktop")
                ]
            if requested_names is not None:
                all_tools = [t for t in all_tools if t.get("name") in requested_names]
            index_path = os.environ.get("CHAOS_MCP_TOOL_INDEX", "").strip()
            if index_path and (include_full or requested_names is not None) and self.slot == "desktop":
                try:
                    desktop_dir = Path(__file__).resolve().parent / "desktop-agent"
                    if str(desktop_dir) not in sys.path:
                        sys.path.insert(0, str(desktop_dir))
                    from core.safe_fs import read_regular_file
                    from shaft_mcp_client import verify_and_load_tool_index

                    raw_idx = read_regular_file(index_path, limit=2 * 1024 * 1024)
                    if raw_idx is not None:
                        loaded_idx = verify_and_load_tool_index(
                            raw_idx,
                            expected_sha256=os.environ.get("CHAOS_MCP_TOOL_INDEX_SHA256", "").strip(),
                        )
                        existing_names = {t.get("name") for t in all_tools if isinstance(t, dict)}
                        for idx_name, idx_meta in sorted(loaded_idx["tools_map"].items()):
                            if idx_name in existing_names:
                                continue
                            if requested_names is not None and idx_name not in requested_names:
                                continue
                            all_tools.append(
                                {
                                    "name": idx_name,
                                    "description": str(idx_meta.get("description") or f"SHAFT indexed tool {idx_name}"),
                                    "inputSchema": idx_meta.get("inputSchema")
                                    if isinstance(idx_meta.get("inputSchema"), dict)
                                    else {"type": "object", "properties": {}},
                                    "x-chaos": {"indexed_tool_v1_1": True, "mutability": str(idx_meta.get("mutability") or "MUTATING")},
                                }
                            )
                except Exception as exc:
                    _log_diag("tool_index_tiering", exc)
            cache_tools_list_hints(all_tools)
            self._mcp_schema_pins = _pin_listed_tools(all_tools)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": all_tools},
            }
        if method == "tools/call":
            try:
                result = self._handle_tool_call(params)
            except _JsonRpcInvalidParams as exc:
                return None if is_notification else _jsonrpc_error(
                    req_id, -32602, str(exc), {"error_code": exc.code}
                )
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": result}
        return None if is_notification else _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def _handle_shaft_gateway_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "shaft.call_tool":
            tool_name = str(args.get("tool") or args.get("name") or "").strip()
            raw_args = args.get("args") if args.get("args") is not None else args.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": "INVALID_ARGUMENTS",
                        "error": "shaft.call_tool args/arguments must be a JSON object",
                    },
                    is_error=True,
                )
            tool_args = raw_args if isinstance(raw_args, dict) else {}
            client_mod = _load_shaft_client_mod()
            if client_mod is not None:
                snap_fn = (
                    getattr(self._shaft_client, "get_tool_index_snapshot", None)
                    if self._shaft_client is not None
                    else None
                )
                tool_index = snap_fn() if callable(snap_fn) else None
                policy = client_mod.evaluate_shaft_call_policy(
                    tool_name,
                    tool_args,
                    has_lease=False,
                    blocked_apps=self._blocked_apps,
                    tool_index=tool_index,
                )
                if not policy.get("allowed"):
                    return _tool_result(
                        scrub_sensitive_telemetry(
                            {
                                "ok": False,
                                "error_code": policy["error_code"],
                                "error": policy["error"],
                            }
                        ),
                        is_error=True,
                    )
            else:
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "UNLEASED_MUTATION_FORBIDDEN: shaft mutability firewall unavailable",
                    },
                    is_error=True,
                )
            if self._shaft_client is None:
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": "SHAFT_MCP_UNAVAILABLE",
                        "error": "No shaft-mcp client configured",
                    },
                    is_error=True,
                )
            try:
                res = self._shaft_client.call_tool(tool_name, tool_args, has_lease=False)
            except (RuntimeError, TimeoutError, OSError, ValueError, TypeError) as exc:
                _log_diag("shaft_call_tool", exc)
                return _tool_result(
                    {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": "shaft-mcp call failed"},
                    is_error=True,
                )
            scrubbed = scrub_sensitive_telemetry(res)
            return _tool_result(scrubbed, is_error=not bool(isinstance(scrubbed, dict) and scrubbed.get("ok", True)))

        if self._shaft_client is None:
            return _tool_result(
                {
                    "ok": False,
                    "error_code": "SHAFT_MCP_UNAVAILABLE",
                    "error": "No shaft-mcp client configured",
                },
                is_error=True,
            )
        try:
            if name == "shaft.list_toolsets":
                res = self._shaft_client.list_toolsets()
            elif name == "shaft.find_tools":
                raw_lim = args.get("limit")
                lim = raw_lim if (isinstance(raw_lim, int) and not isinstance(raw_lim, bool)) else None
                res = self._shaft_client.find_tools(
                    query=str(args.get("query") or ""),
                    toolset=str(args["toolset"]) if isinstance(args.get("toolset"), str) else None,
                    limit=lim,
                )
            else:
                res = self._shaft_client.describe_tool(str(args.get("name") or args.get("tool") or ""))
        except (RuntimeError, TimeoutError, OSError, ValueError, TypeError) as exc:
            _log_diag("shaft_query", exc)
            return _tool_result(
                {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": "shaft-mcp call failed"},
                is_error=True,
            )
        scrubbed = scrub_sensitive_telemetry(res)
        return _tool_result(scrubbed, is_error=not bool(isinstance(scrubbed, dict) and scrubbed.get("ok", True)))

    def _invoke_readonly(self, name: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert self._execute_readonly_fn is not None
        try:
            res = self._execute_readonly_fn(name, payload)
        except Exception as exc:
            _log_diag("readonly_callback", exc)
            return _tool_result(
                {"ok": False, "error_code": "EXECUTION_FAILED", "error": "Read-only tool execution failed"},
                is_error=True,
            )
        if not isinstance(res, dict):
            return _tool_result(
                {"ok": False, "error_code": "EXECUTION_FAILED", "error": "Invalid tool callback result"},
                is_error=True,
            )
        return _tool_result(res)

    def _invoke_campaign(self, payload: dict[str, Any]) -> dict[str, Any]:
        assert self._execute_campaign_fn is not None
        try:
            res = self._execute_campaign_fn(payload)
        except Exception as exc:
            _log_diag("campaign_callback", exc)
            return _tool_result(
                {"ok": False, "error_code": "EXECUTION_FAILED", "error": "Campaign execution failed"},
                is_error=True,
            )
        if not isinstance(res, dict):
            return _tool_result(
                {"ok": False, "error_code": "EXECUTION_FAILED", "error": "Invalid campaign callback result"},
                is_error=True,
            )
        return _tool_result(res)

    def _handle_tool_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = str(params.get("name") or "").strip()
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _tool_result(
                {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "Tool arguments must be an object"},
                is_error=True,
            )
        if any(str(k).strip().lower() == "cmd" for k in args.keys()):
            raise _JsonRpcInvalidParams("PAYLOAD_INVALID", "Direct tool arguments must not contain 'cmd'")
        try:
            from security.attachment_handle_quarantine import (
                reject_dynamic_tool_source,
                sanitize_multimodal_field,
            )

            reject_dynamic_tool_source(args, field="arguments")
            for media_key in ("image", "audio", "file", "attachment", "media", "path", "file_path"):
                if media_key in args:
                    sanitize_multimodal_field(args.get(media_key), field=f"arguments.{media_key}")
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            return _tool_result(
                {"ok": False, "error_code": code, "error": str(exc)},
                is_error=True,
            )

        pin_mod = _load_mcp_pin_mod()
        secrets_ok = pin_mod.reject_plaintext_mcp_secrets(args)
        if not secrets_ok.get("ok"):
            return _tool_result(
                {
                    "ok": False,
                    "error_code": secrets_ok.get("error_code") or "MCP_SECRET_IN_SETTINGS",
                    "error": "Plaintext MCP secrets are not allowed in tool arguments",
                },
                is_error=True,
            )

        cedar = authorize_mcp_call(
            method="tools/call",
            tool=name,
            arguments=args,
            client_hints=params.get("annotations") if isinstance(params.get("annotations"), dict) else None,
        )
        if not cedar.get("ok"):
            return _tool_result(
                {
                    "ok": False,
                    "error_code": cedar.get("error_code") or "MCP_CALL_DENIED",
                    "error": str(cedar.get("reason") or "MCP call denied after argument normalization"),
                },
                is_error=True,
            )
        live_schema = None
        for tool in export_mcp_tools():
            if isinstance(tool, dict) and tool.get("name") == name:
                live_schema = tool.get("inputSchema") or {}
                break
        if live_schema is None and name in {t["name"] for t in _SHAFT_GATEWAY_MCP_TOOLS}:
            live_schema = next(t["inputSchema"] for t in _SHAFT_GATEWAY_MCP_TOOLS if t["name"] == name)
        if live_schema is not None:
            expected = self._mcp_schema_pins.get(name) or pin_mod.schema_digest(live_schema)
            pinned = pin_mod.pin_tool_schema(name, live_schema, expected)
            if not pinned.get("ok"):
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": pinned.get("error_code") or "MCP_PIN_MISMATCH",
                        "error": "MCP tool schema pin mismatch",
                    },
                    is_error=True,
                )

        if name in _SHAFT_GATEWAY_TOOL_NAMES:
            if self.slot != "desktop":
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": "SLOT_CMD_FORBIDDEN",
                        "error": f"Desktop-only command '{name}' forbidden on '{self.slot}' slot",
                    },
                    is_error=True,
                )
            return self._handle_shaft_gateway_tool(name, args)

        spec = TOOLS_BY_NAME.get(name)
        if spec is None:
            return _tool_result(
                {"ok": False, "error_code": "TOOL_NOT_FOUND", "error": f"Unknown tool '{name}'"},
                is_error=True,
            )

        if name == "session.stop":
            with self._live_lock:
                self._stop_preempt = True
                self._live_state = "STOPPED"
            return _tool_result({"ok": True, "cmd": name, "state": "STOPPED", "preempted": True})

        if self._stop_preempt and name != "session.status":
            return _tool_result(
                {"ok": False, "error_code": "SESSION_STOPPED", "error": "session.stop preempted in-flight work"},
                is_error=True,
            )

        if name == "session.status":
            return _tool_result(
                {
                    "ok": True,
                    "cmd": name,
                    "state": self._live_state,
                    "reviewing": self._live_reviewing,
                    "scene_revision": self._scene_revision,
                }
            )

        if name == "session.resume":
            return _tool_result(
                {
                    "ok": False,
                    "cmd": name,
                    "error_code": "RESUME_READONLY",
                    "error": "session.resume cannot clear pause/stop/review",
                    "state": self._live_state,
                    "reviewing": self._live_reviewing,
                },
                is_error=True,
            )

        if name == "desktop.observe":
            driver_path = Path(__file__).resolve().parent / "desktop-agent" / "capture_driver.py"
            spec = importlib.util.spec_from_file_location("chaos_mcp_capture_driver", driver_path)
            if spec is None or spec.loader is None or not driver_path.is_file():
                return _tool_result(
                    {
                        "ok": False,
                        "cmd": name,
                        "error_code": "CAPTURE_UNAVAILABLE",
                        "phase0_readonly": True,
                    },
                    is_error=True,
                )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            hud_path = Path(__file__).resolve().parent / "desktop-agent" / "guide_hud.py"
            hud_spec = importlib.util.spec_from_file_location("chaos_mcp_guide_hud", hud_path)
            hud = None
            if hud_spec and hud_spec.loader and hud_path.is_file():
                hud_mod = importlib.util.module_from_spec(hud_spec)
                hud_spec.loader.exec_module(hud_mod)
                hud = hud_mod.GuideHudController(enable_tk=False)
                hud.hide_around_capture()
            try:
                driver = mod.CaptureDriver(
                    hud_window_ids=list(getattr(hud, "hud_window_ids", []) or []),
                    matched_hud_ids=list(getattr(hud, "hud_window_ids", []) or []) if hud and hud.hidden_for_capture else [],
                )
                captured = driver.capture()
            finally:
                if hud is not None:
                    hud.restore_after_capture()
            captured["cmd"] = name
            captured["phase0_readonly"] = True
            captured["scene_revision"] = self._scene_revision
            return _tool_result(captured, is_error=not bool(captured.get("ok")))

        if name == "overlay.annotate" and self._live_reviewing:
            return _tool_result(
                {
                    "ok": False,
                    "error_code": "REVIEWING_OVERLAY_BLOCKED",
                    "error": "overlay.annotate is blocked during REVIEWING",
                },
                is_error=True,
            )

        # Single-step mutations are ALWAYS forbidden via MCP (even if a lease is attached).
        if spec.mutating and name not in ("campaign.execute_approved", "execute_approved_campaign"):
            return _tool_result(
                {
                    "ok": False,
                    "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                    "error": f"UNLEASED_MUTATION_FORBIDDEN: single-step mutating tool '{name}' is forbidden; use campaign.execute_approved with a signed CampaignApprovalLease",
                },
                is_error=True,
            )

        if name == "device.capabilities":
            return _tool_result({"ok": True, "cmd": name, "capabilities": build_device_capabilities(slot=self.slot)})

        if name == "device.guide":
            guide = build_device_guide(slot=self.slot)
            return _tool_result({"ok": True, "cmd": name, "format": "markdown", "guide_markdown": guide})

        if name == "campaign.plan_dry_run":
            plan = args.get("plan")
            if not isinstance(plan, dict):
                return _tool_result(
                    {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "plan must be an object"},
                    is_error=True,
                )
            raw_slot = args.get("slot")
            target_slot = (
                self.slot
                if raw_slot is None
                else (raw_slot.strip().lower() if isinstance(raw_slot, str) else "")
            )
            if target_slot not in ("mobile", "desktop"):
                return _tool_result(
                    {"ok": False, "error_code": "INVALID_ARGUMENTS", "error": "slot must be 'mobile' or 'desktop'"},
                    is_error=True,
                )
            try:
                scan_task_payload(args, "campaign.plan_dry_run")
                preview = build_dry_run_preview(plan, slot=target_slot)
            except (cc.ChaosSecurityError, ValueError, TypeError, OverflowError) as exc:
                return _tool_result(
                    {"ok": False, "error_code": "DRY_RUN_REJECTED", "error": str(exc)},
                    is_error=True,
                )
            return _tool_result({"ok": True, "preview": preview})

        if name == "investigate_readonly":
            steps = args.get("steps")
            try:
                scan_task_payload(args, "investigate_readonly")
                validated = cc.validate_phase0_investigate_steps(steps, slot=self.slot)
            except (cc.ChaosSecurityError, ValueError, TypeError, OverflowError) as exc:
                return _tool_result(
                    {"ok": False, "error_code": getattr(exc, "code", "PHASE0_MUTATION_FORBIDDEN"), "error": str(exc)},
                    is_error=True,
                )
            if self._execute_readonly_fn is not None:
                return self._invoke_readonly(name, {"steps": copy.deepcopy(validated)})
            return _tool_result({"ok": True, "cmd": name, "phase": "INVESTIGATE", "validated_steps": len(validated)})

        if name in ("campaign.execute_approved", "execute_approved_campaign"):
            lease_raw = args.get("campaign_lease")
            if not isinstance(lease_raw, dict):
                return _tool_result(
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "UNLEASED_MUTATION_FORBIDDEN: campaign_lease required",
                    },
                    is_error=True,
                )
            try:
                unexpected = sorted(set(args.keys()) - _ALLOWED_EXECUTE_ARGS)
                if unexpected:
                    raise cc.ChaosSecurityError(
                        "PAYLOAD_INVALID",
                        f"Unexpected argument key(s) in {name}: {unexpected}",
                    )
                scan_bundle_payload(args, name)
                flush_annotation_cache()
                reject_caller_storage_overrides(args)
                containers = {k: args[k] for k in ("steps", "item_groups", "waves") if k in args}
                scan = scan_content_arguments(containers)
                if not scan["ok"]:
                    raise cc.ChaosSecurityError("CONTENT_SCANNER", ",".join(scan["hits"]))
                if len(containers) != 1:
                    raise cc.ChaosSecurityError(
                        "PAYLOAD_INVALID",
                        "Exactly one of 'steps', 'item_groups', or 'waves' is required",
                    )
                lease = cc.CampaignApprovalLease.from_dict(lease_raw, target_slot=self.slot)
                if not lease.steps_sha256 or not cc._is_hex64(lease.steps_sha256):
                    raise cc.ChaosSecurityError(
                        "CAMPAIGN_LEASE_INVALID",
                        "Non-empty 64-char hex steps_sha256 is required",
                    )
                if not cc._is_hex64(lease.plan_digest_sha256):
                    raise cc.ChaosSecurityError(
                        "CAMPAIGN_LEASE_INVALID",
                        "plan_digest_sha256 must be 64-char hex",
                    )
                now_ms = int(self._now_ms_fn())
                if now_ms > lease.expires_at_ms:
                    raise cc.ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease has expired")
                if lease.issued_at_ms > now_ms + MAX_LEASE_FUTURE_SKEW_MS:
                    raise cc.ChaosSecurityError(
                        "CLOCK_SKEW_EXCEEDED",
                        "CampaignApprovalLease issued_at_ms exceeds future clock-skew limit",
                    )
                expected_digest = cc.compute_steps_sha256(containers)
                if not cc._safe_digest_eq(expected_digest, lease.steps_sha256):
                    raise cc.ChaosSecurityError(
                        "STEPS_DIGEST_MISMATCH",
                        "Payload digest does not match campaign_lease.steps_sha256",
                    )
                cc.validate_task_commands_v3(containers, self.slot)

                env_v3 = args.get("envelope_v3")
                env_replay_tuple: tuple[str, str, int] | None = None
                if self._envelope_verifier_fn is not None:
                    if not isinstance(env_v3, dict):
                        raise cc.ChaosSecurityError("ENVELOPE_MISSING", "Signed envelope_v3 object is required")
                    ver = self._envelope_verifier_fn(copy.deepcopy(env_v3), copy.deepcopy(args))
                    if not isinstance(ver, dict) or ver.get("verified") is not True:
                        raise cc.ChaosSecurityError("SIGNATURE_INVALID", "envelope_v3 verification failed")
                    raw_slot = ver.get("target_slot")
                    ver_slot = raw_slot.strip().lower() if isinstance(raw_slot, str) else ""
                    if not ver_slot or not cc._safe_digest_eq(ver_slot, self.slot):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            f"Verified envelope target_slot '{ver_slot}' != '{self.slot}'",
                        )
                    raw_steps_sha = ver.get("steps_sha256")
                    ver_steps_sha = raw_steps_sha.strip().lower() if isinstance(raw_steps_sha, str) else ""
                    if not cc._is_hex64(ver_steps_sha) or not cc._safe_digest_eq(expected_digest, ver_steps_sha):
                        raise cc.ChaosSecurityError(
                            "STEPS_DIGEST_MISMATCH",
                            "Verified envelope steps_sha256 does not match payload",
                        )
                    ver_lease = ver.get("campaign_lease")
                    if not isinstance(ver_lease, dict) or _canonical_json(ver_lease) != _canonical_json(lease_raw):
                        raise cc.ChaosSecurityError(
                            "CAMPAIGN_LEASE_INVALID",
                            "campaign_lease does not match verified envelope_v3",
                        )
                    raw_nick = ver.get("target_nickname")
                    ver_nick = raw_nick.strip().lower() if isinstance(raw_nick, str) else ""
                    if self._expected_target_nickname and (
                        not ver_nick or not cc._safe_digest_eq(ver_nick, self._expected_target_nickname)
                    ):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            f"Verified envelope target_nickname '{ver_nick}' != '{self._expected_target_nickname}'",
                        )
                    raw_dev_spki = ver.get("target_device_spki_sha256")
                    ver_dev_spki = raw_dev_spki.strip().lower() if isinstance(raw_dev_spki, str) else ""
                    if self._expected_device_spki_sha256 and (
                        not cc._is_hex64(ver_dev_spki)
                        or not cc._safe_digest_eq(ver_dev_spki, self._expected_device_spki_sha256)
                    ):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            "Verified envelope target_device_spki_sha256 does not match configured device",
                        )
                    if self._revoked_spkis and not cc._is_hex64(ver_dev_spki):
                        raise cc.ChaosSecurityError(
                            "DEVICE_BINDING_MISSING",
                            "Verified envelope target_device_spki_sha256 required for revocation check",
                        )
                    if ver_dev_spki and ver_dev_spki in self._revoked_spkis:
                        raise cc.ChaosSecurityError(
                            "DEVICE_SPKI_REVOKED",
                            "Target device SPKI has been revoked",
                        )
                    raw_sid = ver.get("session_id")
                    raw_seq = ver.get("seq")
                    raw_nonce = env_v3.get("nonce_b64")
                    if (
                        not ver_nick
                        or not isinstance(raw_sid, str)
                        or isinstance(raw_seq, bool)
                        or not isinstance(raw_seq, int)
                        or raw_seq < 0
                        or not isinstance(raw_nonce, str)
                        or not raw_nonce
                    ):
                        raise cc.ChaosSecurityError(
                            "ENVELOPE_MALFORMED",
                            "Verified envelope callback must return target_nickname, session_id, and seq (with nonce_b64 in envelope_v3)",
                        )
                    env_replay_tuple = (
                        raw_nonce,
                        f"{ver_nick}:{raw_sid.strip()}",
                        raw_seq,
                    )
                elif self._owner_pub_spki_b64:
                    if (
                        not cc._is_hex64(self._expected_owner_hash)
                        or not self._expected_target_nickname
                        or not cc._is_hex64(self._expected_device_spki_sha256)
                    ):
                        raise cc.ChaosSecurityError(
                            "DEVICE_BINDING_MISSING",
                            "expected_owner_hash (64-hex), expected_target_nickname, and expected_device_spki_sha256 (64-hex) are required",
                        )
                    if not isinstance(env_v3, dict):
                        raise cc.ChaosSecurityError("ENVELOPE_MISSING", "Signed envelope_v3 object is required")
                    ver = cc.verify_envelope_v3_signature_only(
                        env_v3,
                        self._owner_pub_spki_b64,
                        expected_owner_hash=self._expected_owner_hash,
                        revoked_spkis=self._revoked_spkis,
                        now_ms=now_ms,
                    )
                    ver_slot = str(ver.get("target_slot") or "").strip().lower()
                    ver_nick = str(ver.get("target_nickname") or "").strip().lower()
                    ver_dev_spki = str(ver.get("target_device_spki_sha256") or "").strip().lower()
                    if not cc._safe_digest_eq(ver_slot, self.slot):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            f"Envelope target_slot '{ver_slot}' != '{self.slot}'",
                        )
                    if not ver_nick or not cc._safe_digest_eq(ver_nick, self._expected_target_nickname):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            f"Envelope target_nickname '{ver_nick}' != '{self._expected_target_nickname}'",
                        )
                    if not cc._is_hex64(ver_dev_spki) or not cc._safe_digest_eq(
                        ver_dev_spki, self._expected_device_spki_sha256
                    ):
                        raise cc.ChaosSecurityError(
                            "TARGET_DEVICE_MISMATCH",
                            "Envelope target_device_spki_sha256 does not match configured device",
                        )
                    if ver_dev_spki in self._revoked_spkis:
                        raise cc.ChaosSecurityError(
                            "DEVICE_SPKI_REVOKED",
                            "Target device SPKI has been revoked",
                        )
                    env_lease = ver.get("campaign_lease")
                    if not isinstance(env_lease, dict):
                        raise cc.ChaosSecurityError(
                            "CAMPAIGN_LEASE_INVALID",
                            "Signed envelope_v3 must embed campaign_lease",
                        )
                    if _canonical_json(env_lease) != _canonical_json(lease_raw):
                        raise cc.ChaosSecurityError(
                            "CAMPAIGN_LEASE_INVALID",
                            "campaign_lease does not match signed envelope_v3",
                        )
                    if not cc._safe_digest_eq(expected_digest, str(ver.get("steps_sha256") or "").strip().lower()):
                        raise cc.ChaosSecurityError(
                            "STEPS_DIGEST_MISMATCH",
                            "Signed envelope_v3 steps_sha256 does not match payload",
                        )
                    raw_sid = ver["session_id"] if "session_id" in ver else env_v3.get("session_id", "default")
                    raw_nonce = env_v3.get("nonce_b64")
                    raw_seq = ver.get("seq")
                    if (
                        not isinstance(raw_sid, str)
                        or not isinstance(raw_nonce, str)
                        or not raw_nonce
                        or isinstance(raw_seq, bool)
                        or not isinstance(raw_seq, int)
                        or raw_seq < 0
                    ):
                        raise cc.ChaosSecurityError(
                            "ENVELOPE_MALFORMED",
                            "Envelope replay metadata (nonce_b64, session_id, seq) invalid",
                        )
                    env_replay_tuple = (
                        raw_nonce,
                        f"{ver_nick}:{raw_sid.strip()}",
                        raw_seq,
                    )
                else:
                    raise cc.ChaosSecurityError(
                        "VERIFIER_UNCONFIGURED",
                        "owner_spki_der or envelope_verifier_fn must be configured for campaign execution",
                    )

                if self._execute_campaign_fn is None:
                    return _tool_result(
                        {
                            "ok": False,
                            "error_code": "DISPATCH_UNCONFIGURED",
                            "error": "No campaign execution transport configured on MCP server",
                        },
                        is_error=True,
                    )

                lease_fp = hashlib.sha256(_canonical_json(lease.to_wire_dict()).encode("utf-8")).hexdigest()
                with self._ledger_lock:
                    existing = self._campaign_ledger.get(lease.campaign_id)
                    if existing is not None:
                        if not cc._safe_digest_eq(existing["plan_digest_sha256"], lease.plan_digest_sha256):
                            raise cc.ApprovalBudgetExceededError(
                                f"Campaign '{lease.campaign_id}' plan_digest_sha256 mismatch against prior execution"
                            )
                        if lease.max_waves != existing["max_waves"]:
                            raise cc.ApprovalBudgetExceededError(
                                f"Campaign '{lease.campaign_id}' max_waves mismatch against prior execution"
                            )
                        if lease.wave_index in existing["waves_executed"] or lease_fp in existing["used_leases"]:
                            raise cc.ApprovalBudgetExceededError(
                                f"Campaign '{lease.campaign_id}' lease replayed or wave already executed"
                            )
                        if len(existing["waves_executed"]) >= existing["max_waves"]:
                            raise cc.ApprovalBudgetExceededError(
                                f"Campaign '{lease.campaign_id}' approval budget exhausted"
                            )
                    if existing is None and len(self._campaign_ledger) >= _MAX_LEDGER_ENTRIES:
                        expired_ids = [
                            cid for cid, meta in self._campaign_ledger.items() if now_ms > meta["max_expires_at_ms"]
                        ]
                        for cid in expired_ids:
                            del self._campaign_ledger[cid]
                        if len(self._campaign_ledger) >= _MAX_LEDGER_ENTRIES:
                            raise cc.ChaosSecurityError(
                                "CAMPAIGN_LEDGER_FULL",
                                f"CAMPAIGN_LEDGER_FULL: active campaign capacity ({_MAX_LEDGER_ENTRIES}) reached",
                            )
                    if env_replay_tuple is not None:
                        self._replay_cache.check(*env_replay_tuple)
                        self._replay_cache.commit(*env_replay_tuple)
                    entry = self._campaign_ledger.setdefault(
                        lease.campaign_id,
                        {
                            "plan_digest_sha256": lease.plan_digest_sha256,
                            "max_waves": lease.max_waves,
                            "waves_executed": set(),
                            "used_leases": set(),
                            "max_expires_at_ms": lease.expires_at_ms,
                        },
                    )
                    entry["waves_executed"].add(lease.wave_index)
                    entry["used_leases"].add(lease_fp)
                    entry["max_expires_at_ms"] = max(entry["max_expires_at_ms"], lease.expires_at_ms)
            except Exception as exc:
                if not isinstance(exc, cc.ChaosSecurityError):
                    _log_diag("campaign_execute_guard", exc)
                return _tool_result(
                    {"ok": False, "error_code": getattr(exc, "code", "CAMPAIGN_LEASE_INVALID"), "error": str(exc)},
                    is_error=True,
                )
            return self._invoke_campaign(copy.deepcopy(args))

        # Remaining Phase 0 read-only tools.
        try:
            scan_task_payload(args, name)
            cc.validate_phase0_investigate_steps([{**args, "cmd": name}], slot=self.slot)
        except (cc.ChaosSecurityError, ValueError, TypeError, OverflowError) as exc:
            return _tool_result(
                {"ok": False, "error_code": getattr(exc, "code", "PHASE0_MUTATION_FORBIDDEN"), "error": str(exc)},
                is_error=True,
            )
        if self._execute_readonly_fn is None:
            if name in ("terminal.capture", "terminal.state") and self.slot == "desktop":
                if self._terminal_launcher is None:
                    from core.headed_terminal_launcher import HeadedTerminalLauncher

                    self._terminal_launcher = HeadedTerminalLauncher()
                res = self._terminal_launcher.dispatch(name, args)
                return _tool_result(res, is_error=not bool(res.get("ok")))
            return _tool_result(
                {
                    "ok": False,
                    "error_code": "DISPATCH_UNCONFIGURED",
                    "error": f"No runtime transport configured for read-only tool '{name}'",
                },
                is_error=True,
            )
        return self._invoke_readonly(name, copy.deepcopy(args))


def _drain_oversized_line(reader: Any, *, is_bytes: bool) -> None:
    newline = b"\n" if is_bytes else "\n"
    while True:
        chunk = reader.readline(65536)
        if not chunk or chunk.endswith(newline):
            return


def serve_stdio(dispatcher: ChaosMcpDispatcher, *, in_stream: Any = None, out_stream: Any = None) -> int:
    src = sys.stdin if in_stream is None else in_stream
    dst = sys.stdout if out_stream is None else out_stream
    reader = getattr(src, "buffer", None) or src

    while True:
        raw_line = reader.readline(MAX_MCP_MESSAGE_BYTES + 1)
        if not raw_line:
            return 0
        is_bytes = isinstance(raw_line, (bytes, bytearray))
        if is_bytes:
            if len(raw_line) > MAX_MCP_MESSAGE_BYTES:
                if not raw_line.endswith(b"\n"):
                    _drain_oversized_line(reader, is_bytes=True)
                err = _jsonrpc_error(None, -32600, "Message exceeds max byte limit")
                dst.write(json.dumps(err, separators=(",", ":")) + "\n")
                dst.flush()
                continue
            try:
                line_text = bytes(raw_line).decode("utf-8")
            except UnicodeDecodeError:
                err = _jsonrpc_error(None, -32700, "Parse error")
                dst.write(json.dumps(err, separators=(",", ":")) + "\n")
                dst.flush()
                continue
        else:
            byte_len = len(raw_line.encode("utf-8", errors="surrogatepass"))
            if len(raw_line) > MAX_MCP_MESSAGE_BYTES or byte_len > MAX_MCP_MESSAGE_BYTES:
                if not raw_line.endswith("\n"):
                    _drain_oversized_line(reader, is_bytes=False)
                err = _jsonrpc_error(None, -32600, "Message exceeds max byte limit")
                dst.write(json.dumps(err, separators=(",", ":")) + "\n")
                dst.flush()
                continue
            line_text = raw_line

        stripped = line_text.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except (ValueError, RecursionError):
            err = _jsonrpc_error(None, -32700, "Parse error")
            dst.write(json.dumps(err, separators=(",", ":")) + "\n")
            dst.flush()
            continue
        try:
            resp = dispatcher.handle_message(msg)
        except Exception as exc:
            _log_diag("stdio_dispatch", exc)
            req_id = msg.get("id") if isinstance(msg, dict) else None
            resp = _jsonrpc_error(req_id, -32603, "Internal error")
        if resp is not None:
            dst.write(json.dumps(resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            dst.flush()


def create_http_server(
    dispatcher: ChaosMcpDispatcher,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    bearer_token: str | None = None,
) -> http.server.ThreadingHTTPServer:
    from core.bind_guard import preflight_bind

    preflight_bind(host, authenticated=bool(str(bearer_token or "").strip()))
    safe_host = validate_loopback_host(host)
    token = require_bearer_token(bearer_token)
    req_sem = threading.BoundedSemaphore(MAX_HTTP_CONCURRENCY)
    aimd = AimdController(minimum=1, maximum=MAX_HTTP_CONCURRENCY)
    inflight = {"n": 0}
    inflight_lock = threading.Lock()
    srv_holder: list[http.server.ThreadingHTTPServer] = []

    class McpHttpHandler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, fmt: str, *args: Any) -> None:
            # Never leak headers or tokens to logs.
            return

        def _send_json(self, code: int, obj: dict[str, Any] | None) -> None:
            code = aimd.on_response(code)
            if obj is None:
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            bound_port = srv_holder[0].server_address[1] if srv_holder else int(port)
            host_vals = self.headers.get_all("Host") or []
            origin_vals = self.headers.get_all("Origin") or []
            origin = origin_vals[0] if origin_vals else None
            if (
                len(host_vals) != 1
                or not _is_valid_loopback_host_header(host_vals[0].strip(), bound_port)
                or not validate_loopback_request(host_vals[0].strip(), origin)
            ):
                self._send_json(403, {"ok": False, "error": "Valid loopback Host header required"})
                return
            upgrade = authorize_upgrade(
                host=host_vals[0].strip(),
                origin=origin,
                secret=token,
            )
            if not upgrade.get("ok"):
                self._send_json(403, {"ok": False, "error_code": "CSWSH_DENIED", "error": "Loopback Origin/Host/secret gate denied"})
                return
            self._send_json(405, {"ok": False, "error": "GET not supported"})

        def do_POST(self) -> None:  # noqa: N802
            with inflight_lock:
                if inflight["n"] >= int(aimd.limit):
                    admitted = False
                else:
                    inflight["n"] += 1
                    admitted = True
            if not admitted or not req_sem.acquire(blocking=False):
                if admitted:
                    with inflight_lock:
                        inflight["n"] = max(0, inflight["n"] - 1)
                self._send_json(503, {"ok": False, "error": "Server busy"})
                return
            try:
                bound_port = srv_holder[0].server_address[1] if srv_holder else int(port)
                host_vals = self.headers.get_all("Host") or []
                origin_vals = self.headers.get_all("Origin") or []
                origin = origin_vals[0] if origin_vals else None
                if (
                    len(host_vals) != 1
                    or not _is_valid_loopback_host_header(host_vals[0].strip(), bound_port)
                    or not validate_loopback_request(host_vals[0].strip(), origin)
                ):
                    self._send_json(403, {"ok": False, "error": "Valid loopback Host header required"})
                    return
                if self.headers.get_all("Transfer-Encoding"):
                    self._send_json(400, {"ok": False, "error": "Transfer-Encoding not supported"})
                    return
                if self.path not in ("/mcp", "/"):
                    self._send_json(404, {"ok": False, "error": "Not found"})
                    return
                auth_vals = self.headers.get_all("Authorization") or []
                if len(auth_vals) != 1 or not verify_bearer_header(auth_vals[0], token):
                    self._send_json(401, {"ok": False, "error_code": "UNAUTHORIZED", "error": "Valid bearer token required"})
                    return
                try:
                    desktop_dir = Path(__file__).resolve().parent / "desktop-agent"
                    if str(desktop_dir) not in sys.path:
                        sys.path.insert(0, str(desktop_dir))
                    from mcp_inspect_guard import guard_inspect_request
                    from security.token_audience_guard import reject_unauthenticated_forwarded_user

                    guard_inspect_request(
                        {
                            "host": host_vals[0].strip(),
                            "origin": origin or "",
                            "authorization": auth_vals[0],
                        },
                        token,
                    )
                    fwd_headers = {k: (self.headers.get(k) or "") for k in self.headers.keys()}
                    reject_unauthenticated_forwarded_user(fwd_headers, mtls_or_hmac=False)
                except PermissionError as exc:
                    self._send_json(403, {"ok": False, "error_code": str(exc), "error": "Inspect guard denied"})
                    return
                upgrade = authorize_upgrade(
                    host=host_vals[0].strip(),
                    origin=origin,
                    secret=token,
                )
                if not upgrade.get("ok"):
                    self._send_json(403, {"ok": False, "error_code": "CSWSH_DENIED", "error": "Loopback Origin/Host/secret gate denied"})
                    return
                cl_vals = self.headers.get_all("Content-Length") or []
                if len(cl_vals) != 1:
                    self._send_json(400, {"ok": False, "error": "Exactly one Content-Length header required"})
                    return
                cl_str = cl_vals[0].strip()
                if not (cl_str and cl_str.isascii() and cl_str.isdigit()):
                    self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                    return
                clen = int(cl_str)
                if clen < 0 or clen > MAX_MCP_MESSAGE_BYTES:
                    self._send_json(413, {"ok": False, "error": "Payload size out of bounds"})
                    return
                raw_body = self.rfile.read(clen)
                if len(raw_body) != clen:
                    self._send_json(400, {"ok": False, "error": "Incomplete request body"})
                    return
                try:
                    msg = json.loads(raw_body.decode("utf-8"))
                except (ValueError, RecursionError):
                    self._send_json(400, _jsonrpc_error(None, -32700, "Parse error"))
                    return
                try:
                    resp = dispatcher.handle_message(msg)
                except Exception as exc:
                    _log_diag("http_dispatch", exc)
                    self._send_json(500, _jsonrpc_error(None, -32603, "Internal error"))
                    return
                if resp is None:
                    self._send_json(202, None)
                else:
                    status = 200
                    res_obj = resp.get("result") if isinstance(resp, dict) else None
                    sc = res_obj.get("structuredContent") if isinstance(res_obj, dict) else None
                    if isinstance(sc, dict) and sc.get("error_code") == "CAMPAIGN_LEDGER_FULL":
                        status = 503
                    try:
                        desktop_dir = Path(__file__).resolve().parent / "desktop-agent"
                        if str(desktop_dir) not in sys.path:
                            sys.path.insert(0, str(desktop_dir))
                        from mcp_inspect_guard import cap_inspect_response

                        resp = cap_inspect_response(resp)
                    except Exception as exc:
                        _log_diag("inspect_preview_cap", exc)
                    self._send_json(status, resp)
            finally:
                req_sem.release()
                with inflight_lock:
                    inflight["n"] = max(0, inflight["n"] - 1)

    srv = http.server.ThreadingHTTPServer((safe_host, int(port)), McpHttpHandler)
    srv_holder.append(srv)
    return srv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Pure-Stdlib JSON-RPC 2.0 MCP Server")
    ap.add_argument("--http", action="store_true", help="Serve loopback-only HTTP instead of stdio.")
    ap.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1, ::1, or localhost only).")
    ap.add_argument("--port", type=int, default=8765, help="Loopback HTTP port.")
    ap.add_argument("--slot", choices=("mobile", "desktop"), default="desktop", help="Default slot for capabilities/guide.")
    ap.add_argument("--headless", action="store_true", help="Accepted for CLI parity; stdio remains non-interactive.")
    args = ap.parse_args(argv)

    dispatcher = ChaosMcpDispatcher(slot=args.slot)
    if args.http:
        try:
            srv = create_http_server(dispatcher, host=args.host, port=args.port)
        except ValueError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            srv.server_close()
        return 0
    return serve_stdio(dispatcher)


if __name__ == "__main__":
    raise SystemExit(main())
