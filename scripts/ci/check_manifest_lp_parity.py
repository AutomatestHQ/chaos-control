#!/usr/bin/env python3
"""LP1-LP4 capability-parity gate: skill docs vs protocol_manifest.json vs crypto allowlists."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CMD_RE = re.compile(r"`([a-z][a-z0-9_.]*)`")
WILDCARD_RE = re.compile(r"(permissions?\s*[:=]\s*[\"']?\*|allowed_commands?\s*[:=]\s*[\"']?\*)", re.I)


def _load_manifest(root: Path) -> dict:
    return json.loads((root / "core" / "protocol_manifest.json").read_text(encoding="utf-8"))


def check_lp_parity(root: Path | None = None) -> list[str]:
    repo = Path(root) if root else REPO_ROOT
    errors: list[str] = []
    manifest = _load_manifest(repo)
    commands = {row["name"]: row for row in manifest.get("commands") or [] if isinstance(row, dict)}
    skill = (repo / "skills" / "chaos-control" / "SKILL.md").read_text(encoding="utf-8")
    refs = (repo / "skills" / "chaos-control" / "references" / "chaos-control-multidevice-v3.md").read_text(
        encoding="utf-8"
    )
    phase0_line = ""
    for line in skill.splitlines():
        if "Silent read-only discovery only" in line:
            phase0_line = line
            break
    if not phase0_line:
        errors.append("LP1: SKILL.md missing Phase 0 discovery command list")
    for name in CMD_RE.findall(phase0_line):
        spec = commands.get(name)
        if spec is None:
            errors.append(f"LP1: Phase 0 skill command missing from manifest: {name}")
            continue
        if spec.get("mutating") or not spec.get("phase0_readonly"):
            errors.append(f"LP1: mutating/desktop command under-declared as Phase 0: {name}")
    for text, label in ((skill, "SKILL.md"), (refs, "references")):
        if WILDCARD_RE.search(text) or "`*`" in text:
            errors.append(f"LP2: wildcard permission exposed in {label}")
    totals = manifest.get("totals") or {}
    if int(totals.get("tool_specs") or 0) != len([c for c in commands.values() if c.get("in_tool_registry")]):
        errors.append("LP3: tool_specs total does not match in_tool_registry commands")
    crypto = (repo / "security" / "chaos_crypto.py").read_text(encoding="utf-8")
    for const_name, set_key in (
        ("DESKTOP_ONLY_V3_COMMANDS", "DESKTOP_ONLY_V3_COMMANDS"),
        ("MUTATING_OPS", "MUTATING_OPS"),
        ("DESKTOP_READONLY_EXTRA_OPS", "DESKTOP_READONLY_EXTRA_OPS"),
    ):
        expected = set(manifest.get("sets", {}).get(set_key) or [])
        if f"{const_name}:" not in crypto and f"{const_name} =" not in crypto:
            errors.append(f"LP4: crypto missing {const_name}")
            continue
        missing = [name for name in sorted(expected) if f'"{name}"' not in crypto]
        if missing:
            errors.append(f"LP4: crypto {const_name} missing {missing}")
    return errors


def main(argv: list[str] | None = None) -> int:
    errors = check_lp_parity()
    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1
    print("[PASS] LP1-LP4 capability parity verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
