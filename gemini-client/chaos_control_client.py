#!/usr/bin/env python3
"""
chaos_control_client.py - Gemini Cloud VM -> ChaosControl Phone Relay HTTPS RPC Client.

Used directly by Gemini inside execute_bash (after reading chaos-control-pairing-vault.json
from Google Drive) to drive the user's phone invisibly via the ChaosControl Shizuku APK.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.device_registry import build_device_capabilities, build_device_guide  # noqa: E402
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
    export_gemini_declarations,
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


DEFAULT_USER_AGENT = _resolve_user_agent(f"ChaosControl-GeminiClient/{APP_VERSION}")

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

GEMINI_CAMPAIGN_TOOL_DECLARATIONS: list[dict[str, Any]] = export_gemini_declarations()


def _export_schema_doc(fmt: str) -> Any:
    if fmt == "gemini":
        return export_gemini_declarations()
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


def _http_json(
    method: str,
    url: str,
    secret: str,
    payload: dict[str, Any] | None = None,
    ca_file: str | None = None,
    timeout: float = 25.0,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Authorization": f"Bearer {secret}",
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        err_body = he.read().decode("utf-8", errors="replace")
        try:
            return json.loads(err_body)
        except Exception:
            return {"ok": False, "status": he.code, "error": err_body}


def _coerce_cli_coord(val: float, coord_space: str, name: str) -> int | float:
    if not math.isfinite(val):
        raise ValueError(f"COORD_INVALID: {name}={val!r} must be finite")
    if coord_space == "norm1000":
        return validate_norm1000_value(val, name)
    if coord_space == "px":
        if not val.is_integer():
            raise ValueError(f"COORD_INVALID: {name}={val!r} must be an integer when coord_space=px")
        return int(val)
    return int(val) if val.is_integer() else val


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Gemini -> ChaosControl Phone HTTPS RPC Client")
    p.add_argument("--vault", help="Path to chaos-control-pairing-vault.json")
    p.add_argument("--ca-cert", help="Optional custom CA PEM (for local TLS tests)")
    p.add_argument("--screen", choices=("background", "main"), default="background")
    p.add_argument("--coord-space", choices=COORD_SPACES, default="px", help="Coordinate space (px, dp, or norm1000).")
    p.add_argument("--campaign-lease", default="", help="Path to signed CampaignApprovalLease JSON for mutating RPCs")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health", help="Check if the phone is connected to the ChaosControl Relay.")
    sub.add_parser("ping", help="Query Shizuku uid-2000 engine status and active virtual displays.")
    p_caps = sub.add_parser("capabilities", help="Return secret-free device.capabilities JSON.")
    p_caps.add_argument("--slot", choices=("mobile", "desktop"), default="mobile")
    p_caps.add_argument("--local", action="store_true", help="Emit local capabilities descriptor without calling relay.")
    p_guide = sub.add_parser("guide", help="Return secret-free device.guide Markdown.")
    p_guide.add_argument("--slot", choices=("mobile", "desktop"), default="mobile")
    p_guide.add_argument("--local", action="store_true", help="Emit local guide Markdown without calling relay.")
    p_exp = sub.add_parser("export-schema", help="Export deterministic tool schemas from core/tool_registry.py.")
    p_exp.add_argument("--format", choices=("gemini", "openapi", "mcp", "openai"), required=True)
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

    if args.cmd == "health":
        res = _http_json("GET", f"{base_url}/health", secret, ca_file=args.ca_cert)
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
        res = _http_json("POST", f"{base_url}/batch", secret, payload=body, ca_file=args.ca_cert)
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
        bundle = _read_json_safe(args.plan_bundle, limit=262_144, label="plan bundle")
        if not isinstance(bundle, dict):
            raise ValueError(f"Plan bundle must be a JSON object: {args.plan_bundle}")
        scan_bundle_payload(bundle, "plan_bundle")
        lease_raw = bundle.get("campaign_lease")
        if not isinstance(lease_raw, dict):
            print(json.dumps({"ok": False, "error_code": "UNLEASED_MUTATION_FORBIDDEN", "error": "campaign_lease required"}))
            return 1
        _cc.CampaignApprovalLease.from_dict(lease_raw)
        res = _http_json("POST", f"{base_url}/batch", secret, payload=bundle, ca_file=args.ca_cert)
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

    lease_doc: dict[str, Any] | None = None
    if getattr(args, "campaign_lease", ""):
        raw_l = _read_json_safe(args.campaign_lease, limit=65_536, label="campaign lease")
        if not isinstance(raw_l, dict):
            raise ValueError(f"Campaign lease must be a JSON object: {args.campaign_lease}")
        scan_bundle_payload(raw_l, "campaign_lease")
        lease_doc = raw_l.get("campaign_lease") if isinstance(raw_l.get("campaign_lease"), dict) else raw_l
        try:
            _cc.CampaignApprovalLease.from_dict(lease_doc)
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

    res = _http_json("POST", f"{base_url}/rpc", secret, payload=payload, ca_file=args.ca_cert)
    if args.cmd == "screenshot" and res.get("ok") and "jpeg_base64" in res:
        out_p = Path(args.output)
        parent_existed = os.path.lexists(out_p.parent)
        raw_jpeg = base64.b64decode(res.pop("jpeg_base64"))
        atomic_write_regular_file(
            out_p,
            raw_jpeg,
            mode=0o600,
            parent_mode=None if parent_existed else 0o700,
        )
        res["saved_path"] = str(out_p)
        res["bytes"] = len(raw_jpeg)

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
