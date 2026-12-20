#!/usr/bin/env python3
"""
sync_protocol_manifest.py - Pure-stdlib manifest verifier & codegen for ChaosControl (#75 WP-01).

Single source of truth: `core/protocol_manifest.json` (`schema_version: "4.1"`).

Modes:
  --check (default): Verify internal manifest invariants, `core/tool_registry.py` specs,
                     and allowlist constants in `security/chaos_crypto.py`,
                     `core/risk_gate.py`, `relay-server/chaos_control_relay.py`, and
                     `android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java`.
                     Prints exact diffs for any out-of-sync constant without editing files.
  --write          : Deterministically rewrite out-of-sync allowlist blocks in the four
                     target source files (never modifies `core/tool_registry.py`).
  --desktop-only   : Skip `android-app/.../ChaosEnvelopeVerifier.java` in both `--check`
                     and `--write` modes (for desktop-only installs without `android-app/`).
                     With `--write`, prints an `[INFO]` notice to stderr when the Java
                     verifier exists or is a symlink and is intentionally skipped.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

CRYPTO_REL = "security/chaos_crypto.py"
RISK_GATE_REL = "core/risk_gate.py"
RELAY_REL = "relay-server/chaos_control_relay.py"
JAVA_VERIFIER_REL = "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java"
TOOL_REGISTRY_REL = "core/tool_registry.py"


def _load_and_validate_manifest(manifest_path: Path) -> tuple[dict[str, set[str]], list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if data.get("schema_version") != "4.1":
        errors.append(f"Expected schema_version '4.1', got {data.get('schema_version')!r}")

    commands = data.get("commands")
    if not isinstance(commands, list) or not commands:
        raise ValueError("manifest.commands must be a non-empty list")

    aliases = set(data.get("risk_readonly_aliases") or ())
    seen: set[str] = set()
    shared: set[str] = set()
    desktop_only: set[str] = set()
    campaign: set[str] = set()
    mobile_ro: set[str] = set()
    desktop_extra_ro: set[str] = set()
    mutating: set[str] = set()
    legacy_denied: set[str] = set()
    risk_ro: set[str] = set(aliases)

    for entry in commands:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            errors.append(f"Invalid command entry: {entry!r}")
            continue
        name = entry["name"]
        if name in seen:
            errors.append(f"Duplicate command in manifest: {name}")
            continue
        seen.add(name)

        scope = entry.get("slot_scope")
        is_ro = bool(entry.get("phase0_readonly"))
        is_mut = bool(entry.get("mutating"))
        in_v3 = bool(entry.get("in_v3_allowlist"))
        if is_ro and is_mut:
            errors.append(f"Manifest command cannot be both phase0_readonly and mutating: {name}")

        if scope == "shared":
            if not in_v3:
                errors.append(f"shared command must have in_v3_allowlist=true: {name}")
            shared.add(name)
            if is_ro:
                mobile_ro.add(name)
        elif scope == "desktop":
            if not in_v3:
                errors.append(f"desktop command must have in_v3_allowlist=true: {name}")
            desktop_only.add(name)
            if is_ro:
                desktop_extra_ro.add(name)
        elif scope == "campaign":
            if in_v3:
                errors.append(f"campaign tool must have in_v3_allowlist=false: {name}")
            campaign.add(name)
        elif scope == "legacy_denied":
            if in_v3 or is_ro or not is_mut:
                errors.append(f"legacy_denied command must be non-v3 mutating: {name}")
            legacy_denied.add(name)
        else:
            errors.append(f"Unknown slot_scope {scope!r} for {name}")

        if is_mut and scope != "campaign":
            mutating.add(name)
        if entry.get("risk_readonly"):
            if not is_ro or scope == "campaign":
                errors.append(f"risk_readonly command must be non-campaign phase0_readonly: {name}")
            risk_ro.add(name)

    derived: dict[str, set[str]] = {
        "SHARED_V3_COMMANDS": shared,
        "DESKTOP_ONLY_V3_COMMANDS": desktop_only,
        "DESKTOP_ALLOWED_V3_COMMANDS": shared | desktop_only,
        "MOBILE_PHASE0_READONLY_OPS": mobile_ro,
        "DESKTOP_READONLY_EXTRA_OPS": desktop_extra_ro,
        "PHASE0_READONLY_OPS": mobile_ro | desktop_extra_ro,
        "MUTATING_OPS": mutating,
        "RISK_READONLY_CMDS": risk_ro,
        "LEGACY_DENIED_MUTATING_OPS": legacy_denied,
    }

    if derived["PHASE0_READONLY_OPS"] & derived["MUTATING_OPS"]:
        errors.append(
            f"Manifest PHASE0_READONLY_OPS overlaps MUTATING_OPS: "
            f"{sorted(derived['PHASE0_READONLY_OPS'] & derived['MUTATING_OPS'])}"
        )
    if risk_ro - (derived["PHASE0_READONLY_OPS"] | aliases):
        errors.append(
            f"Manifest RISK_READONLY_CMDS outside PHASE0_READONLY_OPS | aliases: "
            f"{sorted(risk_ro - (derived['PHASE0_READONLY_OPS'] | aliases))}"
        )

    raw_sets = data.get("sets") or {}
    for set_name, expected in derived.items():
        if set_name not in raw_sets:
            errors.append(f"manifest.sets missing {set_name}")
            continue
        actual = set(raw_sets[set_name])
        if actual != expected:
            errors.append(
                f"manifest.sets.{set_name} mismatch vs commands: "
                f"sets_only={sorted(actual - expected)}, derived_only={sorted(expected - actual)}"
            )

    expected_totals = {
        "tool_specs": len(shared) + len(desktop_only) + len(campaign),
        "shared_v3_commands": len(shared),
        "desktop_only_v3_commands": len(desktop_only),
        "campaign_tools": len(campaign),
        "desktop_allowed_v3_commands": len(shared | desktop_only),
        "mobile_phase0_readonly_ops": len(mobile_ro),
        "desktop_readonly_extra_ops": len(desktop_extra_ro),
        "phase0_readonly_ops": len(mobile_ro | desktop_extra_ro),
        "mutating_ops": len(mutating),
        "risk_readonly_cmds": len(risk_ro),
        "legacy_denied_mutating_ops": len(legacy_denied),
    }
    raw_totals = data.get("totals") or {}
    for key, val in expected_totals.items():
        if raw_totals.get(key) != val:
            errors.append(f"manifest.totals.{key} mismatch: got {raw_totals.get(key)!r}, expected {val}")

    return derived, commands, errors


def _python_bindings(tree: ast.Module) -> dict[str, tuple[ast.stmt, ast.expr]]:
    bindings: dict[str, tuple[ast.stmt, ast.expr]] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            bindings[node.target.id] = (node, node.value)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            bindings[node.targets[0].id] = (node, node.value)
    return bindings


def _eval_py_str_set(const_name: str, bindings: dict[str, tuple[ast.stmt, ast.expr]]) -> set[str]:
    def _eval(expr: ast.expr, seen: frozenset[str]) -> set[str]:
        if isinstance(expr, ast.Name):
            if expr.id in seen or expr.id not in bindings:
                raise ValueError(f"Unresolvable reference {expr.id!r} in {const_name}")
            return _eval(bindings[expr.id][1], seen | {expr.id})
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
            out: set[str] = set()
            for elt in expr.args[0].elts:
                if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                    raise ValueError(f"Non-string element in {const_name}")
                out.add(elt.value)
            return out
        raise ValueError(f"Unsupported frozenset expression in {const_name}")

    if const_name not in bindings:
        raise ValueError(f"Missing Python constant {const_name}")
    return _eval(bindings[const_name][1], frozenset({const_name}))


def _format_py_frozenset_stmt(name: str, items: set[str], *, prefix_expr: str | None = None) -> str:
    body = "\n".join(f'    "{item}",' for item in sorted(items))
    if prefix_expr:
        return f"{name}: frozenset[str] = {prefix_expr} | frozenset({{\n{body}\n}})"
    return f"{name}: frozenset[str] = frozenset({{\n{body}\n}})"


def _replace_py_stmt(source: str, const_name: str, replacement: str) -> str:
    tree = ast.parse(source)
    bindings = _python_bindings(tree)
    if const_name not in bindings:
        raise ValueError(f"Cannot rewrite missing Python constant {const_name}")
    stmt = bindings[const_name][0]
    lines = source.splitlines(keepends=True)
    start = stmt.lineno - 1
    end = stmt.end_lineno
    assert end is not None
    newline = "\n" if lines[end - 1].endswith("\n") else ""
    lines[start:end] = [replacement + newline]
    return "".join(lines)


_JAVA_SET_RE_TMPL = (
    r"((?:public|private)\s+static final Set<String>\s+{name}\s*=\s*"
    r"Collections\.unmodifiableSet\(\s*new HashSet<>\(Arrays\.asList\()"
    r"(.*?)"
    r"(\)\s*\)\s*\);)"
)


def _extract_java_set(java_src: str, const_name: str) -> tuple[set[str], re.Match[str]]:
    pat = re.compile(_JAVA_SET_RE_TMPL.format(name=re.escape(const_name)), flags=re.DOTALL)
    m = pat.search(java_src)
    if not m:
        raise ValueError(f"Missing Java constant {const_name}")
    return set(re.findall(r'"([^"]+)"', m.group(2))), m


def _replace_java_set(java_src: str, const_name: str, items: set[str]) -> str:
    _, m = _extract_java_set(java_src, const_name)
    inner = "\n" + ",\n".join(f'                    "{item}"' for item in sorted(items)) + "\n            "
    return java_src[: m.start(2)] + inner + java_src[m.end(2) :]


def _format_set_diff(rel_path: str, const_name: str, actual: set[str], expected: set[str]) -> str:
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    parts: list[str] = []
    if missing:
        parts.append(f"+missing={missing}")
    if extra:
        parts.append(f"-extra={extra}")
    return f"{rel_path}:{const_name}: " + " ".join(parts)


def _check_tool_registry(repo_root: Path, commands: list[dict[str, Any]]) -> list[str]:
    reg_path = repo_root / TOOL_REGISTRY_REL
    if not reg_path.is_file():
        return [f"Missing {TOOL_REGISTRY_REL}"]
    tree = ast.parse(reg_path.read_text(encoding="utf-8"), filename=TOOL_REGISTRY_REL)
    raw_specs_node: ast.Tuple | None = None
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "_RAW_SPECS":
            if isinstance(node.value, ast.Tuple):
                raw_specs_node = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id == "_RAW_SPECS" and isinstance(node.value, ast.Tuple):
                raw_specs_node = node.value
    if raw_specs_node is None:
        return [f"Could not locate _RAW_SPECS tuple in {TOOL_REGISTRY_REL}"]

    actual_specs: dict[str, dict[str, Any]] = {}
    for elt in raw_specs_node.elts:
        if not (isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name) and elt.func.id == "_spec"):
            return [f"Unsupported element in {TOOL_REGISTRY_REL}:_RAW_SPECS"]
        if not elt.args or not isinstance(elt.args[0], ast.Constant) or not isinstance(elt.args[0].value, str):
            return [f"_spec() missing literal name in {TOOL_REGISTRY_REL}"]
        name = elt.args[0].value
        if name in actual_specs:
            return [f"Duplicate ToolSpec {name!r} in {TOOL_REGISTRY_REL}"]
        kw: dict[str, Any] = {}
        for k in elt.keywords:
            if k.arg in ("slot", "phase0_readonly", "mutating", "idempotent_default", "risk_tier"):
                kw[k.arg] = ast.literal_eval(k.value)
        actual_specs[name] = kw

    expected_specs = {c["name"]: c for c in commands if c.get("in_tool_registry")}
    errs: list[str] = []
    missing = sorted(set(expected_specs) - set(actual_specs))
    extra = sorted(set(actual_specs) - set(expected_specs))
    if missing or extra:
        errs.append(f"{TOOL_REGISTRY_REL}:TOOL_SPECS: +missing={missing} -extra={extra}")
    for name in sorted(set(expected_specs) & set(actual_specs)):
        exp = expected_specs[name]
        act = actual_specs[name]
        checks = {
            "slot": exp["slot_scope"],
            "phase0_readonly": exp["phase0_readonly"],
            "mutating": exp["mutating"],
            "idempotent_default": exp["idempotent_default"],
            "risk_tier": exp["risk_tier"],
        }
        for field, exp_val in checks.items():
            if act.get(field) != exp_val:
                errs.append(f"{TOOL_REGISTRY_REL}:{name}.{field}: actual={act.get(field)!r} expected={exp_val!r}")
    return errs


def sync_manifest(repo_root: Path, manifest_path: Path, *, write: bool, desktop_only: bool = False) -> list[str]:
    sets, commands, manifest_errs = _load_and_validate_manifest(manifest_path)
    if manifest_errs:
        return manifest_errs

    diffs: list[str] = []
    diffs.extend(_check_tool_registry(repo_root, commands))

    # Python targets: (rel_path, [(const_name, expected_set, rewrite_prefix_or_none)])
    py_targets: tuple[tuple[str, tuple[tuple[str, set[str], str | None], ...], tuple[tuple[str, set[str]], ...]], ...] = (
        (
            CRYPTO_REL,
            (
                ("MOBILE_PHASE0_READONLY_OPS", sets["MOBILE_PHASE0_READONLY_OPS"], None),
                ("DESKTOP_READONLY_EXTRA_OPS", sets["DESKTOP_READONLY_EXTRA_OPS"], None),
                ("MUTATING_OPS", sets["MUTATING_OPS"], None),
                ("SHARED_V3_COMMANDS", sets["SHARED_V3_COMMANDS"], None),
                ("DESKTOP_ONLY_V3_COMMANDS", sets["DESKTOP_ONLY_V3_COMMANDS"], None),
            ),
            (
                ("PHASE0_READONLY_OPS", sets["PHASE0_READONLY_OPS"]),
                ("MOBILE_ALLOWED_V3_COMMANDS", sets["SHARED_V3_COMMANDS"]),
                ("DESKTOP_ALLOWED_V3_COMMANDS", sets["DESKTOP_ALLOWED_V3_COMMANDS"]),
            ),
        ),
        (
            RISK_GATE_REL,
            (
                ("_READONLY_CMDS", sets["RISK_READONLY_CMDS"], None),
            ),
            (),
        ),
        (
            RELAY_REL,
            (
                ("_FALLBACK_READONLY_OPS", sets["MOBILE_PHASE0_READONLY_OPS"], None),
                ("_FALLBACK_DESKTOP_EXTRA_READONLY_OPS", sets["DESKTOP_READONLY_EXTRA_OPS"], None),
                ("_FALLBACK_ALLOWED_MOBILE_V3", sets["SHARED_V3_COMMANDS"], "_FALLBACK_READONLY_OPS"),
                ("_FALLBACK_MUTATING_OPS", sets["MUTATING_OPS"], None),
            ),
            (
                ("_FALLBACK_MOBILE_READONLY_OPS", sets["MOBILE_PHASE0_READONLY_OPS"]),
            ),
        ),
    )

    for rel, rw_specs, ro_specs in py_targets:
        path = repo_root / rel
        if not path.is_file():
            diffs.append(f"Missing target file: {rel}")
            continue
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)
        bindings = _python_bindings(tree)
        updated = src
        file_changed = False

        for const_name, expected, prefix_expr in rw_specs:
            try:
                actual = _eval_py_str_set(const_name, bindings)
            except ValueError as exc:
                diffs.append(f"{rel}:{const_name}: {exc}")
                continue
            if actual != expected:
                if write:
                    subset = (expected - sets["MOBILE_PHASE0_READONLY_OPS"]) if prefix_expr else expected
                    replacement = _format_py_frozenset_stmt(const_name, subset, prefix_expr=prefix_expr)
                    updated = _replace_py_stmt(updated, const_name, replacement)
                    file_changed = True
                else:
                    diffs.append(_format_set_diff(rel, const_name, actual, expected))

        if write and file_changed:
            path.write_text(updated, encoding="utf-8")
            src = updated
            tree = ast.parse(src, filename=rel)
            bindings = _python_bindings(tree)

        for const_name, expected in ro_specs:
            try:
                actual = _eval_py_str_set(const_name, bindings)
            except ValueError as exc:
                diffs.append(f"{rel}:{const_name}: {exc}")
                continue
            if actual != expected:
                diffs.append(_format_set_diff(rel, const_name, actual, expected))

    java_path = repo_root / JAVA_VERIFIER_REL
    if desktop_only:
        if write and (java_path.exists() or java_path.is_symlink()):
            print(f"[INFO] Skipped {JAVA_VERIFIER_REL} (--desktop-only).", file=sys.stderr)
    else:
        if not java_path.is_file():
            diffs.append(f"Missing target file: {JAVA_VERIFIER_REL}")
        else:
            java_src = java_path.read_text(encoding="utf-8")
            java_specs = (
                ("DESKTOP_ONLY_V3_COMMANDS", sets["DESKTOP_ONLY_V3_COMMANDS"]),
                ("ALLOWED_V3_MOBILE_COMMANDS", sets["SHARED_V3_COMMANDS"]),
                ("PHASE0_READONLY_OPS", sets["MOBILE_PHASE0_READONLY_OPS"]),
                ("MUTATING_OPS", sets["MUTATING_OPS"]),
            )
            java_updated = java_src
            java_changed = False
            for const_name, expected in java_specs:
                try:
                    actual, _ = _extract_java_set(java_src, const_name)
                except ValueError as exc:
                    diffs.append(f"{JAVA_VERIFIER_REL}:{const_name}: {exc}")
                    continue
                if actual != expected:
                    if write:
                        java_updated = _replace_java_set(java_updated, const_name, expected)
                        java_changed = True
                    else:
                        diffs.append(_format_set_diff(JAVA_VERIFIER_REL, const_name, actual, expected))
            if write and java_changed:
                java_path.write_text(java_updated, encoding="utf-8")

    return diffs


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description="Verify or sync ChaosControl allowlists from core/protocol_manifest.json")
    ap.add_argument("--repo-root", type=Path, default=default_root, help="Repository root path")
    ap.add_argument("--manifest", type=Path, default=None, help="Optional protocol manifest JSON path")
    ap.add_argument("--desktop-only", action="store_true", help="Skip Android Java verifier checks (for desktop-only installs)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check parity without modifying files (default)")
    mode.add_argument("--write", action="store_true", help="Rewrite out-of-sync allowlist blocks from manifest")
    args = ap.parse_args(argv)

    repo_root = args.repo_root.expanduser().resolve()
    manifest_path = (args.manifest.expanduser().resolve() if args.manifest else repo_root / "core" / "protocol_manifest.json")

    try:
        diffs = sync_manifest(repo_root, manifest_path, write=bool(args.write), desktop_only=bool(args.desktop_only))
    except (OSError, UnicodeDecodeError, ValueError, SyntaxError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if diffs:
        for line in diffs:
            print(f"[DRIFT] {line}", file=sys.stderr)
        return 1
    action = "Synced" if args.write else "Verified"
    print(f"[PASS] {action} protocol manifest parity ({manifest_path.name}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
