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
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

GOOGLE_AGENT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from security import chaos_crypto as _cc
except Exception:  # pragma: no cover
    _cc = None  # type: ignore[assignment]

GEMINI_CAMPAIGN_TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "name": "investigate_readonly",
        "description": "Phase 0 silent read-only UI/device investigation (0 approvals; mutations forbidden).",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "steps": {"type": "ARRAY", "description": "Read-only inspection steps (ping, start_bg, tree, ui.wait_idle, scroll swipe, screenshot, stop_bg)."},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "execute_approved_campaign",
        "description": "Phase 2+3 single consolidated execution under 1 upfront CampaignApprovalLease with SKIP_AND_DEFER_TO_END_REPORT and guaranteed stop_bg.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "campaign_lease": {"type": "OBJECT", "description": "Signed single-approval CampaignApprovalLease (MAX_APPROVALS=1)."},
                "item_groups": {"type": "ARRAY", "description": "Approved item_groups[] with preconditions and steps."},
            },
            "required": ["campaign_lease", "item_groups"],
        },
    },
]


def _load_config(vault_path: str | None) -> tuple[str, str]:
    url = os.environ.get("CHAOS_CONTROL_RELAY_URL", "").strip()
    sec = os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    if vault_path and Path(vault_path).is_file():
        data = json.loads(Path(vault_path).read_text(encoding="utf-8"))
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
        "User-Agent": GOOGLE_AGENT_UA,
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Gemini -> ChaosControl Phone HTTPS RPC Client")
    p.add_argument("--vault", help="Path to chaos-control-pairing-vault.json")
    p.add_argument("--ca-cert", help="Optional custom CA PEM (for local TLS tests)")
    p.add_argument("--screen", choices=("background", "main"), default="background")
    p.add_argument("--campaign-lease", default="", help="Path to signed CampaignApprovalLease JSON for mutating RPCs")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health", help="Check if the phone is connected to the ChaosControl Relay.")
    sub.add_parser("ping", help="Query Shizuku uid-2000 engine status and active virtual displays.")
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
    p_tap.add_argument("x", type=int)
    p_tap.add_argument("y", type=int)

    p_sw = sub.add_parser("swipe", help="Swipe (x1,y1)->(x2,y2) on the target display.")
    p_sw.add_argument("x1", type=int)
    p_sw.add_argument("y1", type=int)
    p_sw.add_argument("x2", type=int)
    p_sw.add_argument("y2", type=int)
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
    base_url, secret = _load_config(args.vault)

    if args.cmd == "health":
        res = _http_json("GET", f"{base_url}/health", secret, ca_file=args.ca_cert)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.cmd == "investigate-readonly":
        spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        if _cc is not None:
            _cc.validate_phase0_investigate_steps(spec)
        ro_steps = spec if isinstance(spec, list) else spec.get("steps", [spec])
        body = {"phase": "INVESTIGATE", "steps": ro_steps, "stop_bg_on_complete": True}
        res = _http_json("POST", f"{base_url}/batch", secret, payload=body, ca_file=args.ca_cert)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "execute-approved-campaign":
        bundle = json.loads(Path(args.plan_bundle).read_text(encoding="utf-8"))
        lease_raw = bundle.get("campaign_lease")
        if not isinstance(lease_raw, dict):
            print(json.dumps({"ok": False, "error_code": "UNLEASED_MUTATION_FORBIDDEN", "error": "campaign_lease required"}))
            return 1
        if _cc is not None:
            _cc.CampaignApprovalLease.from_dict(lease_raw)
        res = _http_json("POST", f"{base_url}/batch", secret, payload=bundle, ca_file=args.ca_cert)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    rpc_map = {"start-bg": "start_bg", "stop-bg": "stop_bg"}
    payload: dict[str, Any] = {"cmd": rpc_map.get(args.cmd, args.cmd), "screen": args.screen}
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
        payload["x"], payload["y"] = args.x, args.y
    elif args.cmd == "swipe":
        payload.update(x1=args.x1, y1=args.y1, x2=args.x2, y2=args.y2, duration_ms=args.duration_ms)
    elif args.cmd == "type":
        payload["text"] = args.text
    elif args.cmd == "key":
        payload["keycode"] = args.keycode

    lease_doc: dict[str, Any] | None = None
    if getattr(args, "campaign_lease", ""):
        raw_l = json.loads(Path(args.campaign_lease).read_text(encoding="utf-8"))
        lease_doc = raw_l.get("campaign_lease") if isinstance(raw_l.get("campaign_lease"), dict) else raw_l
        payload["campaign_lease"] = lease_doc

    is_mut = _cc.is_mutating_step(payload) if _cc is not None else (payload["cmd"] in ("tap", "type", "deeplink", "key"))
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
        out_p.parent.mkdir(parents=True, exist_ok=True)
        raw_jpeg = base64.b64decode(res.pop("jpeg_base64"))
        out_p.write_bytes(raw_jpeg)
        res["saved_path"] = str(out_p)
        res["bytes"] = len(raw_jpeg)

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
