#!/usr/bin/env python3
"""Offline pre-seal minimum-capability scanner (CC-W1). Zero cloud calls."""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MANIFEST_PATH = REPO_ROOT / "core" / "protocol_manifest.json"


class CapabilityScanError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for item in data.get("commands") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            out[item["name"]] = item
    return out


def _walk_steps(plan: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("cmd"), str):
                found.append(node)
            for key in ("steps", "item_groups", "waves", "items", "approved_items"):
                if key in node:
                    visit(node[key])
        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(plan)
    return found


def scan_python_mutating_verbs(source: str, mutating: set[str]) -> set[str]:
    hits: set[str] = set()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in mutating:
            hits.add(node.value)
    return hits


def derive_capabilities(
    plan: dict[str, Any],
    *,
    lease_slots: list[str] | None = None,
    lease_prefixes: list[str] | None = None,
    helper_sources: list[str] | None = None,
    manifest: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    specs = manifest if manifest is not None else load_manifest()
    mutating = {name for name, spec in specs.items() if spec.get("mutating")}
    steps = _walk_steps(plan)
    required_cmds: set[str] = set()
    required_slots: set[str] = set()
    undeclared: list[str] = []
    for step in steps:
        cmd = str(step.get("cmd") or "").strip()
        if not cmd:
            continue
        if cmd not in specs:
            undeclared.append(cmd)
            continue
        required_cmds.add(cmd)
        slot = str(step.get("slot") or step.get("target_slot") or plan.get("target_slot") or "mobile")
        required_slots.add(slot.strip().lower())
    for src in helper_sources or []:
        required_cmds.update(scan_python_mutating_verbs(src, mutating))
    if undeclared:
        raise CapabilityScanError("UNDECLARED_VERB", ",".join(sorted(set(undeclared))))
    if lease_slots is not None:
        allowed = {s.strip().lower() for s in lease_slots}
        extra_slots = required_slots - allowed
        if extra_slots:
            raise CapabilityScanError("OVERPRIVILEGED_SLOT", ",".join(sorted(extra_slots)))
    if lease_prefixes is not None:
        prefixes = [p.strip().lower() for p in lease_prefixes]
        extra_cmds = []
        for cmd in required_cmds:
            if not any(cmd == p or (p.endswith(".") and cmd.startswith(p)) or cmd.startswith(p) for p in prefixes):
                extra_cmds.append(cmd)
        if extra_cmds:
            raise CapabilityScanError("OVERPRIVILEGED_COMMAND", ",".join(sorted(extra_cmds)))
    return {
        "ok": True,
        "required_commands": sorted(required_cmds),
        "required_slots": sorted(required_slots),
        "mutating_commands": sorted(c for c in required_cmds if c in mutating),
        "step_count": len(steps),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Derive minimal envelope capabilities before seal")
    ap.add_argument("plan_json")
    args = ap.parse_args(argv)
    plan = json.loads(Path(args.plan_json).read_text(encoding="utf-8"))
    print(json.dumps(derive_capabilities(plan), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
