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
import hmac
import http.server
import ipaddress
import json
import os
import sys
from typing import Any, Callable

from core.device_registry import build_device_capabilities, build_device_guide
from core.risk_gate import build_dry_run_preview
from core.task_file import scan_bundle_payload, scan_task_payload
from core.tool_registry import TOOLS_BY_NAME, export_mcp_tools
from core.version import APP_VERSION
from security import chaos_crypto as cc

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_MESSAGE_BYTES = 1024 * 1024
MIN_BEARER_TOKEN_LEN = 16
BEARER_ENV_VAR = "CHAOS_MCP_BEARER_TOKEN"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def validate_loopback_host(host: str) -> str:
    clean = (host or "").strip()
    unbracketed = clean.strip("[]").lower()
    if unbracketed in _LOOPBACK_HOSTS:
        return unbracketed
    try:
        ip = ipaddress.ip_address(unbracketed)
    except ValueError as exc:
        raise ValueError(f"MCP_NON_LOOPBACK_FORBIDDEN: non-loopback host '{host}' rejected") from exc
    if not ip.is_loopback:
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


class ChaosMcpDispatcher:
    """Stateless JSON-RPC 2.0 MCP handler enforcing Phase 0 and single-lease campaign gates."""

    def __init__(
        self,
        *,
        slot: str = "desktop",
        execute_campaign_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        execute_readonly_fn: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.slot = (slot or "desktop").strip().lower()
        self._execute_campaign_fn = execute_campaign_fn
        self._execute_readonly_fn = execute_readonly_fn

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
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
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": export_mcp_tools()}}
        if method == "tools/call":
            result = self._handle_tool_call(params)
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": result}
        return None if is_notification else _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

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

        spec = TOOLS_BY_NAME.get(name)
        if spec is None:
            return _tool_result(
                {"ok": False, "error_code": "TOOL_NOT_FOUND", "error": f"Unknown tool '{name}'"},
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
            target_slot = str(args.get("slot") or self.slot).strip().lower()
            try:
                scan_task_payload(plan, "plan")
                preview = build_dry_run_preview(plan, slot=target_slot)
            except Exception as exc:
                return _tool_result(
                    {"ok": False, "error_code": "DRY_RUN_REJECTED", "error": str(exc)},
                    is_error=True,
                )
            return _tool_result({"ok": True, "preview": preview})

        if name == "investigate_readonly":
            steps = args.get("steps")
            try:
                scan_task_payload(args, "investigate_readonly")
                validated = cc.validate_phase0_investigate_steps(steps)
            except Exception as exc:
                return _tool_result(
                    {"ok": False, "error_code": getattr(exc, "code", "PHASE0_MUTATION_FORBIDDEN"), "error": str(exc)},
                    is_error=True,
                )
            if self._execute_readonly_fn is not None:
                return _tool_result(self._execute_readonly_fn(name, {"steps": validated}))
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
                scan_bundle_payload(args, name)
                lease = cc.CampaignApprovalLease.from_dict(lease_raw)
                expected_digest = cc.compute_steps_sha256(
                    {k: args[k] for k in ("steps", "item_groups", "waves") if k in args}
                )
                if lease.steps_sha256 and not cc._safe_digest_eq(expected_digest, lease.steps_sha256):
                    raise cc.ChaosSecurityError(
                        "STEPS_DIGEST_MISMATCH",
                        "Payload digest does not match campaign_lease.steps_sha256",
                    )
            except Exception as exc:
                return _tool_result(
                    {"ok": False, "error_code": getattr(exc, "code", "CAMPAIGN_LEASE_INVALID"), "error": str(exc)},
                    is_error=True,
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
            return _tool_result(self._execute_campaign_fn(dict(args)))

        # Remaining Phase 0 read-only tools.
        try:
            scan_task_payload(args, name)
            cc.validate_phase0_investigate_steps([{"cmd": name, **args}])
        except Exception as exc:
            return _tool_result(
                {"ok": False, "error_code": getattr(exc, "code", "PHASE0_MUTATION_FORBIDDEN"), "error": str(exc)},
                is_error=True,
            )
        if self._execute_readonly_fn is None:
            return _tool_result(
                {
                    "ok": False,
                    "error_code": "DISPATCH_UNCONFIGURED",
                    "error": f"No runtime transport configured for read-only tool '{name}'",
                },
                is_error=True,
            )
        return _tool_result(self._execute_readonly_fn(name, dict(args)))


def serve_stdio(dispatcher: ChaosMcpDispatcher, *, in_stream: Any = None, out_stream: Any = None) -> int:
    src = sys.stdin if in_stream is None else in_stream
    dst = sys.stdout if out_stream is None else out_stream
    while True:
        raw_line = src.readline(MAX_MCP_MESSAGE_BYTES + 1)
        if not raw_line:
            return 0
        if len(raw_line) > MAX_MCP_MESSAGE_BYTES:
            err = _jsonrpc_error(None, -32600, "Message exceeds max byte limit")
            dst.write(json.dumps(err, separators=(",", ":")) + "\n")
            dst.flush()
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except Exception:
            err = _jsonrpc_error(None, -32700, "Parse error")
            dst.write(json.dumps(err, separators=(",", ":")) + "\n")
            dst.flush()
            continue
        resp = dispatcher.handle_message(msg)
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
    safe_host = validate_loopback_host(host)
    token = require_bearer_token(bearer_token)

    class McpHttpHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Never leak headers or tokens to logs.
            return

        def _send_json(self, code: int, obj: dict[str, Any] | None) -> None:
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

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            if not verify_bearer_header(self.headers.get("Authorization"), token):
                self._send_json(401, {"ok": False, "error_code": "UNAUTHORIZED", "error": "Valid bearer token required"})
                return
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) != 1:
                self._send_json(400, {"ok": False, "error": "Exactly one Content-Length header required"})
                return
            try:
                clen = int(cl_vals[0])
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                return
            if clen < 0 or clen > MAX_MCP_MESSAGE_BYTES:
                self._send_json(413, {"ok": False, "error": "Payload size out of bounds"})
                return
            raw_body = self.rfile.read(clen)
            try:
                msg = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, _jsonrpc_error(None, -32700, "Parse error"))
                return
            resp = dispatcher.handle_message(msg)
            if resp is None:
                self._send_json(202, None)
            else:
                self._send_json(200, resp)

    return http.server.ThreadingHTTPServer((safe_host, int(port)), McpHttpHandler)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Pure-Stdlib JSON-RPC 2.0 MCP Server")
    ap.add_argument("--http", action="store_true", help="Serve loopback-only HTTP instead of stdio.")
    ap.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1, ::1, or localhost only).")
    ap.add_argument("--port", type=int, default=8765, help="Loopback HTTP port.")
    ap.add_argument("--slot", choices=("mobile", "desktop"), default="desktop", help="Default slot for capabilities/guide.")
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
