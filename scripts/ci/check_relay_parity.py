#!/usr/bin/env python3
"""
check_relay_parity.py - Pure-stdlib, read-only AST validator and parity checker
for chaos_control_relay.py.

Never imports or executes the target file and never writes or modifies files.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REQUIRED_SYMBOLS: tuple[str, ...] = (
    "CampaignLeaseLedger",
    "RelayState",
    "DriveOAuthClient",
    "verify_drive_file_single_owner",
    "verify_blind_envelope_at_edge",
    "send_slot_action",
    "send_phone_action",
    "run_batch_steps",
    "run_goal_loop",
    "process_drive_queue_once",
    "drive_task_worker",
    "idle_display_watchdog_loop",
    "handle_client",
    "_resolve_relay_calver",
    "_verify_peer_stream_auth_stdlib",
    "_verify_peer_stream_auth_at_edge",
    "_record_consumed_stream_pop",
    "_record_consumed_stream_env_v3",
    "_stream_payload_has_forbidden_plaintext",
)

REQUIRED_ROUTES: tuple[str, ...] = (
    "/healthz",
    "/ws",
    "/health",
    "/devices",
    "/devices/heartbeat",
    "/devices/rename",
    "/devices/disconnect",
    "/devices/pair",
    "/devices/unpair",
    "/campaign/register-lease",
    "/rpc",
    "/batch",
    "/goal",
)

_FORBIDDEN_DECRYPT_CALLS: frozenset[str] = frozenset({
    "decrypt_envelope",
    "aes256_gcm_decrypt",
})
_REQUIRED_REPLAY_CACHE_FULL_MARKER = "ERR_STREAM_REPLAY_CACHE_FULL"

_ALLOWED_LOCAL_IMPORTS: frozenset[str] = frozenset({"core", "security"})
_PRIVATE_KEY_RE: re.Pattern[str] = re.compile(
    "-----" + "BEGIN " + r"(?:[A-Z0-9 ]+ )?" + "PRIVATE " + "KEY" + r"(?: BLOCK)?-----"
)


def _resolve_str_expr(expr: ast.expr | None, str_consts: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return str_consts.get(expr.id)
    return None


def _update_top_str_consts(stmt: ast.stmt, str_consts: dict[str, str]) -> None:
    targets: list[ast.expr]
    value: ast.expr | None
    if isinstance(stmt, ast.Assign):
        targets = stmt.targets
        value = stmt.value
    elif isinstance(stmt, ast.AnnAssign):
        targets = [stmt.target]
        value = stmt.value
    else:
        return

    resolved = _resolve_str_expr(value, str_consts)
    for target in targets:
        if isinstance(target, ast.Name):
            if resolved is not None:
                str_consts[target.id] = resolved
            else:
                str_consts.pop(target.id, None)


def _extract_routes_from_func(func_node: ast.FunctionDef | ast.AsyncFunctionDef, str_consts: dict[str, str]) -> set[str]:
    routes: set[str] = set()
    for node in ast.walk(func_node):
        if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1):
            continue
        if not (isinstance(node.left, ast.Name) and node.left.id == "path"):
            continue
        op = node.ops[0]
        comp = node.comparators[0]
        if isinstance(op, ast.Eq):
            val = _resolve_str_expr(comp, str_consts)
            if val is not None and val.startswith("/"):
                routes.add(val)
        elif isinstance(op, ast.In) and isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
            for elt in comp.elts:
                val = _resolve_str_expr(elt, str_consts)
                if val is not None and val.startswith("/"):
                    routes.add(val)
    return routes


def analyze_relay(path: Path) -> dict[str, Any]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    str_consts: dict[str, str] = {}
    top_level_assigned_names: set[str] = set()
    functions: list[str] = []
    classes: list[str] = []
    handle_client_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    for stmt in tree.body:
        _update_top_str_consts(stmt, str_consts)
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    top_level_assigned_names.add(target.id)
                elif isinstance(target, (ast.Tuple, ast.List)):
                    for elt in target.elts:
                        if isinstance(elt, ast.Name):
                            top_level_assigned_names.add(elt.id)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
            top_level_assigned_names.add(stmt.target.id)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(stmt.name)
            if stmt.name == "handle_client":
                handle_client_nodes.append(stmt)
        elif isinstance(stmt, ast.ClassDef):
            classes.append(stmt.name)

    version = str_consts.get("VERSION")
    blind_e2ee_profile = str_consts.get("BLIND_E2EE_PROFILE")
    routes: set[str] = set()
    for hc_node in handle_client_nodes:
        routes.update(_extract_routes_from_func(hc_node, str_consts))

    guarded_imports: set[ast.AST] = set()
    input_aliases: set[str] = set()
    calls: list[ast.Call] = []
    external_imports: set[str] = set()
    stdlib_names = sys.stdlib_module_names

    def _handler_catches_import_error(handler: ast.ExceptHandler) -> bool:
        if handler.type is None:
            return True
        if isinstance(handler.type, ast.Name):
            return handler.type.id in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException")
        if isinstance(handler.type, ast.Tuple):
            return any(
                isinstance(elt, ast.Name)
                and elt.id in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException")
                for elt in handler.type.elts
            )
        return False

    has_replay_cache_full_marker = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value == _REQUIRED_REPLAY_CACHE_FULL_MARKER:
            has_replay_cache_full_marker = True
        if isinstance(node, ast.Try) and any(_handler_catches_import_error(h) for h in node.handlers):
            for body_stmt in node.body:
                for sub in ast.walk(body_stmt):
                    if isinstance(sub, (ast.Import, ast.ImportFrom)):
                        guarded_imports.add(sub)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "builtins":
            for alias in node.names:
                if alias.name == "input":
                    input_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.Call):
            calls.append(node)

    has_input_call = False
    forbidden_decrypt_calls: set[str] = set()
    for node in calls:
        func = node.func
        if isinstance(func, ast.Name):
            if func.id == "input" or func.id in input_aliases:
                has_input_call = True
            if func.id in _FORBIDDEN_DECRYPT_CALLS:
                forbidden_decrypt_calls.add(func.id)
        elif isinstance(func, ast.Attribute):
            if (
                func.attr == "input"
                and isinstance(func.value, ast.Name)
                and func.value.id == "builtins"
            ):
                has_input_call = True
            if func.attr in _FORBIDDEN_DECRYPT_CALLS:
                forbidden_decrypt_calls.add(func.attr)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib_names and not (top in _ALLOWED_LOCAL_IMPORTS and node in guarded_imports):
                    external_imports.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0:
                external_imports.add(f"{'.' * node.level}{node.module or ''}")
            elif node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib_names and not (top in _ALLOWED_LOCAL_IMPORTS and node in guarded_imports):
                    external_imports.add(top)

    has_private_key_marker = _PRIVATE_KEY_RE.search(source) is not None
    has_relay_calver_symbols = (
        "RELAY_VERSION" in top_level_assigned_names and "RELAY_COMMIT_SHA" in top_level_assigned_names
    )

    return {
        "path": str(path),
        "version": version,
        "blind_e2ee_profile": blind_e2ee_profile,
        "functions": sorted(set(functions)),
        "classes": sorted(set(classes)),
        "routes": sorted(routes),
        "has_input_call": has_input_call,
        "has_private_key_marker": has_private_key_marker,
        "has_replay_cache_full_marker": has_replay_cache_full_marker,
        "has_relay_calver_symbols": has_relay_calver_symbols,
        "forbidden_decrypt_calls": sorted(forbidden_decrypt_calls),
        "external_imports": sorted(external_imports),
    }


def _is_constant_name(name: str) -> bool:
    stripped = name.lstrip("_")
    return bool(stripped) and stripped == stripped.upper() and any(ch.isalpha() for ch in stripped)


def _compute_symbol_digests(tree: ast.Module) -> tuple[dict[str, str], set[str]]:
    digests: dict[str, str] = {}
    const_names: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
            digests[stmt.name] = hashlib.sha256(dumped).hexdigest()
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and _is_constant_name(target.id):
                    dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
                    digests[target.id] = hashlib.sha256(dumped).hexdigest()
                    const_names.add(target.id)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and stmt.value is not None
            and isinstance(stmt.target, ast.Name)
            and _is_constant_name(stmt.target.id)
        ):
            dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
            digests[stmt.target.id] = hashlib.sha256(dumped).hexdigest()
            const_names.add(stmt.target.id)
    return digests, const_names


def _extract_python_frozenset(tree: ast.Module, const_name: str) -> set[str]:
    bindings: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            bindings[node.target.id] = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            bindings[node.targets[0].id] = node.value

    def _eval(expr: ast.expr, seen: frozenset[str]) -> set[str]:
        if isinstance(expr, ast.Name):
            if expr.id in seen or expr.id not in bindings:
                raise ValueError(f"Unresolvable reference {expr.id} in {const_name}")
            return _eval(bindings[expr.id], seen | {expr.id})
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return _eval(expr.left, seen) | _eval(expr.right, seen)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in ("frozenset", "set")
            and len(expr.args) == 1
            and not expr.keywords
            and isinstance(expr.args[0], (ast.Set, ast.List, ast.Tuple))
        ):
            vals: set[str] = set()
            for elt in expr.args[0].elts:
                if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                    raise ValueError(f"Non-string element in {const_name}")
                vals.add(elt.value)
            return vals
        raise ValueError(f"Unsupported frozenset expression in {const_name}")

    if const_name not in bindings:
        raise ValueError(f"Could not locate Python frozenset {const_name}")
    return _eval(bindings[const_name], frozenset({const_name}))


def _check_relay_manifest_parity(relay_path: Path, manifest_path: Path) -> list[str]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sets = manifest.get("sets") or {}
    expected_map = {
        "_FALLBACK_READONLY_OPS": set(sets["MOBILE_PHASE0_READONLY_OPS"]),
        "_FALLBACK_DESKTOP_EXTRA_READONLY_OPS": set(sets["DESKTOP_READONLY_EXTRA_OPS"]),
        "_FALLBACK_MOBILE_READONLY_OPS": set(sets["MOBILE_PHASE0_READONLY_OPS"]),
        "_FALLBACK_ALLOWED_MOBILE_V3": set(sets["SHARED_V3_COMMANDS"]),
        "_FALLBACK_MUTATING_OPS": set(sets["MUTATING_OPS"]),
    }
    tree = ast.parse(relay_path.read_text(encoding="utf-8"), filename=str(relay_path))
    drift: list[str] = []
    for const_name, expected in expected_map.items():
        try:
            actual = _extract_python_frozenset(tree, const_name)
        except ValueError as exc:
            drift.append(f"manifest parity check failed for {const_name}: {exc}")
            continue
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        if missing or extra:
            drift.append(
                f"manifest parity drift ({const_name}): missing={missing}, extra={extra}"
            )
    return drift


def check_parity(
    relay_path: Path,
    upstream_path: Path | None = None,
    *,
    all_symbols: bool = False,
    include_private: bool = False,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    relay = analyze_relay(relay_path)
    relay_symbols = set(relay["functions"]) | set(relay["classes"])
    relay_routes = set(relay["routes"])

    errors: list[str] = []
    missing_symbols = [sym for sym in REQUIRED_SYMBOLS if sym not in relay_symbols]
    if missing_symbols:
        errors.append(f"missing required symbols: {', '.join(missing_symbols)}")

    missing_routes = [route for route in REQUIRED_ROUTES if route not in relay_routes]
    if missing_routes:
        errors.append(f"missing required routes: {', '.join(missing_routes)}")

    if relay["has_input_call"]:
        errors.append("forbidden input() call detected")

    if relay["has_private_key_marker"]:
        errors.append("private key marker detected")

    if relay["external_imports"]:
        errors.append(f"unexpected external imports: {', '.join(relay['external_imports'])}")

    if not relay["blind_e2ee_profile"] or not str(relay["blind_e2ee_profile"]).strip():
        errors.append("BLIND_E2EE_PROFILE missing or empty")

    if not relay["has_relay_calver_symbols"]:
        errors.append("missing commit-derived CalVer globals: RELAY_VERSION and/or RELAY_COMMIT_SHA")

    if not relay["has_replay_cache_full_marker"]:
        errors.append(f"missing fail-closed replay cache marker: {_REQUIRED_REPLAY_CACHE_FULL_MARKER}")

    if relay["forbidden_decrypt_calls"]:
        errors.append(
            "blind E2EE violation: forbidden decrypt call(s) in relay: "
            + ", ".join(relay["forbidden_decrypt_calls"])
        )

    upstream: dict[str, Any] | None = None
    drift: list[str] = []

    resolved_manifest: Path | None = None
    if manifest_path is not None:
        resolved_manifest = manifest_path.expanduser()
        if not resolved_manifest.is_file():
            errors.append(f"manifest file not found: {resolved_manifest}")
            resolved_manifest = None
    else:
        candidate = relay_path.resolve().parent.parent / "core" / "protocol_manifest.json"
        if candidate.is_file():
            resolved_manifest = candidate
    if resolved_manifest is not None:
        try:
            drift.extend(_check_relay_manifest_parity(relay_path, resolved_manifest))
        except (OSError, UnicodeDecodeError, ValueError, KeyError, json.JSONDecodeError) as exc:
            errors.append(f"manifest parity error: {exc}")

    if upstream_path is not None:
        upstream = analyze_relay(upstream_path)
        if relay["version"] != upstream["version"]:
            drift.append(f"version mismatch: relay={relay['version']!r} upstream={upstream['version']!r}")
        if relay["blind_e2ee_profile"] != upstream["blind_e2ee_profile"]:
            drift.append(
                "blind_e2ee_profile mismatch: "
                f"relay={relay['blind_e2ee_profile']!r} upstream={upstream['blind_e2ee_profile']!r}"
            )

        required_symbol_set = set(REQUIRED_SYMBOLS)
        upstream_symbols = set(upstream["functions"]) | set(upstream["classes"])
        relay_shared_symbols = relay_symbols & required_symbol_set
        upstream_shared_symbols = upstream_symbols & required_symbol_set
        missing_shared_symbols = sorted(upstream_shared_symbols - relay_shared_symbols)
        extra_shared_symbols = sorted(relay_shared_symbols - upstream_shared_symbols)
        if missing_shared_symbols:
            drift.append(f"missing shared symbols vs upstream: {', '.join(missing_shared_symbols)}")
        if extra_shared_symbols:
            drift.append(f"extra shared symbols vs upstream: {', '.join(extra_shared_symbols)}")

        upstream_routes = set(upstream["routes"])
        missing_shared_routes = sorted(upstream_routes - relay_routes)
        extra_shared_routes = sorted(relay_routes - upstream_routes)
        if missing_shared_routes:
            drift.append(f"missing shared routes vs upstream: {', '.join(missing_shared_routes)}")
        if extra_shared_routes:
            drift.append(f"extra shared routes vs upstream: {', '.join(extra_shared_routes)}")

        if all_symbols or include_private:
            relay_non_private = {
                sym for sym in relay_symbols if not sym.startswith("_") and sym not in required_symbol_set
            }
            upstream_non_private = {
                sym for sym in upstream_symbols if not sym.startswith("_") and sym not in required_symbol_set
            }
            missing_non_private = sorted(upstream_non_private - relay_non_private)
            extra_non_private = sorted(relay_non_private - upstream_non_private)
            if missing_non_private:
                drift.append(f"missing non-private symbols vs upstream: {', '.join(missing_non_private)}")
            if extra_non_private:
                drift.append(f"extra non-private symbols vs upstream: {', '.join(extra_non_private)}")

        if include_private:
            relay_private = {sym for sym in relay_symbols if sym.startswith("_")}
            upstream_private = {sym for sym in upstream_symbols if sym.startswith("_")}
            missing_private = sorted(upstream_private - relay_private)
            extra_private = sorted(relay_private - upstream_private)
            if missing_private:
                drift.append(f"missing private symbols vs upstream: {', '.join(missing_private)}")
            if extra_private:
                drift.append(f"extra private symbols vs upstream: {', '.join(extra_private)}")
            relay_digests, relay_consts = _compute_symbol_digests(
                ast.parse(relay_path.read_text(encoding="utf-8"), filename=str(relay_path))
            )
            upstream_digests, upstream_consts = _compute_symbol_digests(
                ast.parse(upstream_path.read_text(encoding="utf-8"), filename=str(upstream_path))
            )
            missing_consts = sorted(upstream_consts - relay_consts)
            extra_consts = sorted(relay_consts - upstream_consts)
            if missing_consts:
                drift.append(f"missing constants vs upstream: {', '.join(missing_consts)}")
            if extra_consts:
                drift.append(f"extra constants vs upstream: {', '.join(extra_consts)}")
            shared_names = sorted(set(relay_digests) & set(upstream_digests))
            changed_bodies = [name for name in shared_names if relay_digests[name] != upstream_digests[name]]
            if changed_bodies:
                drift.append(f"modified symbol definitions vs upstream: {', '.join(changed_bodies)}")

    if errors:
        status = "standalone_fail"
        ok = False
    elif drift:
        status = "drift"
        ok = False
    else:
        status = "ok"
        ok = True

    return {
        "ok": ok,
        "status": status,
        "relay": relay,
        "upstream": upstream,
        "errors": errors,
        "drift": drift,
    }


def main(argv: list[str] | None = None) -> int:
    default_relay = Path(__file__).resolve().parents[2] / "relay-server" / "chaos_control_relay.py"
    ap = argparse.ArgumentParser(
        description="Read-only AST validator and upstream parity checker for chaos_control_relay.py."
    )
    ap.add_argument("--relay", type=Path, default=default_relay, help="Path to standalone relay Python file")
    ap.add_argument("--upstream", type=Path, default=None, help="Optional upstream relay Python file to compare")
    ap.add_argument(
        "--all-symbols",
        action="store_true",
        help="With --upstream, also report deltas across all non-private top-level symbols",
    )
    ap.add_argument(
        "--include-private",
        action="store_true",
        help="With --upstream, also report private (_-prefixed) symbol deltas and normalized AST definition drift",
    )
    ap.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional protocol_manifest.json path (auto-detected beside relay when present)",
    )
    ap.add_argument("--live-url", default=None, help="Optional live relay base URL to run deployment-parity check")
    ap.add_argument(
        "--bearer-env",
        default="CHAOS_RELAY_SECRET",
        help="With --live-url, environment variable holding Relay Bearer token",
    )
    ap.add_argument("--expected-version", default=None, help="With --live-url, expected commit-derived CalVer")
    ap.add_argument("--expected-commit", default=None, help="With --live-url, expected git commit SHA")
    ap.add_argument("--match-head", action="store_true", help="With --live-url, match local git HEAD")
    ap.add_argument(
        "--match-origin-main",
        action="store_true",
        help="With --live-url, match local origin/main",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="With --live-url, HTTP timeout in seconds")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    relay_path = args.relay.expanduser()
    upstream_path = args.upstream.expanduser() if args.upstream is not None else None
    manifest_path = args.manifest.expanduser() if args.manifest is not None else None
    if (args.all_symbols or args.include_private) and upstream_path is None:
        ap.error("--all-symbols and --include-private require --upstream")

    try:
        result = check_parity(
            relay_path,
            upstream_path=upstream_path,
            all_symbols=args.all_symbols,
            include_private=args.include_private,
            manifest_path=manifest_path,
        )
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except SyntaxError as exc:
        label = (
            "upstream"
            if upstream_path is not None and exc.filename == str(upstream_path) and exc.filename != str(relay_path)
            else "relay"
        )
        print(f"ERROR: syntax error while parsing {label} file: {exc}", file=sys.stderr)
        return 1

    if args.live_url:
        import os

        ci_dir = str(Path(__file__).resolve().parent)
        added = ci_dir not in sys.path
        if added:
            sys.path.insert(0, ci_dir)
        try:
            import check_relay_deployment_parity as dep_parity
        finally:
            if added and ci_dir in sys.path:
                sys.path.remove(ci_dir)
        try:
            eff_ver, eff_sha = dep_parity.resolve_expected_target(
                repo_root=Path(__file__).resolve().parents[2],
                expected_version=args.expected_version,
                expected_commit=args.expected_commit,
                match_head=bool(args.match_head),
                match_origin_main=bool(args.match_origin_main),
            )
        except Exception as exc:
            try:
                safe_url = dep_parity.validate_relay_base_url(args.live_url)
            except ValueError:
                safe_url = "<invalid-url>"
            dep_result: dict[str, Any] = {
                "ok": False,
                "base_url": safe_url,
                "errors": [str(exc)],
            }
        else:
            bearer = os.environ.get(args.bearer_env, "").strip() if args.bearer_env else ""
            dep_result = dep_parity.verify_live_relay_parity(
                args.live_url,
                bearer_token=bearer,
                expected_version=eff_ver,
                expected_commit=eff_sha,
                timeout_s=args.timeout,
            )
        result["deployment_parity"] = dep_result
        if not dep_result.get("ok"):
            result["ok"] = False
            if result["status"] == "ok":
                result["status"] = "deployment_drift"
            result["drift"].extend(f"live: {e}" for e in dep_result.get("errors", []))

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"status: {result['status']}")
        for err in result["errors"]:
            print(f"ERROR: {err}")
        for item in result["drift"]:
            print(f"DRIFT: {item}")

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
