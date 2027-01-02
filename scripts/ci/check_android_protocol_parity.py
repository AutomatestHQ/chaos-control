#!/usr/bin/env python3
"""Cross-language 48-command Android/Python parity gate (ADR-MOB-ARCH-006)."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "core" / "protocol_manifest.json"
REGISTRY = ROOT / "core" / "tool_registry.py"
JAVA_DIR = ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
BG_JAVA = JAVA_DIR / "ChaosBgUserService.java"

ALIASES = {
    "app.launch": ("launch",),
    "app.deeplink": ("deeplink",),
    "ui.tap": ("tap",),
    "ui.type": ("type",),
    "ui.replace_text": ("replace_text", "type"),
    "ui.key": ("key",),
    "ui.swipe": ("swipe",),
    "ui.tree": ("tree",),
    "ui.screenshot": ("screenshot",),
    "ui.wait_ms": ("wait_ms",),
    "session.open": ("start_bg", "create"),
    "session.close": ("stop_bg", "release"),
    "start_bg": ("create",),
    "stop_bg": ("release",),
}
REQ_PAIRS = (("desc", "content_desc"), ("ref", "node_ref"))
_KEY_RE = re.compile(r'req\.(?:opt|get)\w*\(\s*"([^"]+)"|req\.has\(\s*"([^"]+)"')
_PAIR_RE = re.compile(r'resolveAliasedStrictSelector\(\s*req\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)')
_CASE_RE = re.compile(r'case\s+"([^"]+)"\s*:')
_EQ_RE = re.compile(r'"([a-z][a-z0-9_.]*)"\s*\.equals\(|\.equals\(\s*"([a-z][a-z0-9_.]*)"\s*\)')
_CMD_CONST_RE = re.compile(r'\bCMD_[A-Z0-9_]+\s*=\s*"([a-z][a-z0-9_.]*)"')
_AS_LIST_RE = re.compile(r'Arrays\.asList\((.*?)\)', re.DOTALL)
_STR_RE = re.compile(r'"([a-z][a-z0-9_.]*)"')
_JAVA_TOKEN_RE = re.compile(
    r'"""[\s\S]*?"""|"(?:\\[^\r\n]|[^"\\\r\n])*"|\'(?:\\[^\r\n]|[^\'\\\r\n])*\'|//[^\r\n]*|/\*[\s\S]*?\*/'
)


def _strip_java_comments(src: str) -> str:
    return _JAVA_TOKEN_RE.sub(
        lambda m: " " if m.group(0).startswith(("//", "/*")) else m.group(0),
        src,
    )


def _extract_java_commands(clean_src: str) -> set[str]:
    cmds = set(_CASE_RE.findall(clean_src))
    for m in _EQ_RE.finditer(clean_src):
        cmds.add(m.group(1) or m.group(2))
    cmds.update(_CMD_CONST_RE.findall(clean_src))
    for blk in _AS_LIST_RE.findall(clean_src):
        cmds.update(_STR_RE.findall(blk))
    return cmds


def _registry_names(path: Path) -> set[str]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("_cc_tool_registry", path)
    if not spec or not spec.loader:
        return set()
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return set(getattr(mod, "TOOLS_BY_NAME", {}).keys())


def extract_selector_keys(src: str) -> tuple[set[str], set[tuple[str, str]]]:
    clean = _strip_java_comments(src)
    keys = {m.group(1) or m.group(2) for m in _KEY_RE.finditer(clean)}
    pairs: set[tuple[str, str]] = set()
    for m in _PAIR_RE.finditer(clean):
        a, b = m.group(1), m.group(2)
        keys.update((a, b))
        pairs.update(((a, b), (b, a)))
    return keys, pairs


def audit_parity(
    *,
    manifest_path: Path = MANIFEST,
    registry_path: Path = REGISTRY,
    bg_service_path: Path = BG_JAVA,
    java_dir: Path = JAVA_DIR,
    strict_selector_aliases: bool = False,
) -> dict[str, Any]:
    shared = sorted(json.loads(manifest_path.read_text(encoding="utf-8"))["sets"]["SHARED_V3_COMMANDS"])
    reg = _registry_names(registry_path)
    bg_raw = bg_service_path.read_text(encoding="utf-8", errors="replace")
    bg_clean = _strip_java_comments(bg_raw)
    jcmds = _extract_java_commands(bg_clean)
    for p in sorted(java_dir.glob("*.java")):
        if p == bg_service_path:
            continue
        jcmds.update(_extract_java_commands(_strip_java_comments(p.read_text(encoding="utf-8", errors="replace"))))
    m_reg = [c for c in shared if c not in reg]
    m_java = [c for c in shared if not any(x in jcmds for x in (c,) + ALIASES.get(c, ()))]
    keys, pairs = extract_selector_keys(bg_raw)
    m_pairs = [
        [a, b]
        for a, b in (REQ_PAIRS if strict_selector_aliases else ())
        if (a, b) not in pairs
    ]
    return {
        "ok": not m_reg and not m_java and not m_pairs,
        "shared_count": len(shared),
        "registry_matched": len(shared) - len(m_reg),
        "java_matched": len(shared) - len(m_java),
        "missing_in_registry": m_reg,
        "missing_in_java": m_java,
        "selector_key_count": len(keys),
        "alias_pairs_found": sorted({tuple(sorted(p)) for p in pairs}),
        "missing_alias_pairs": m_pairs,
        "strict_selector_aliases": strict_selector_aliases,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--strict-selector-aliases", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    rep = audit_parity(strict_selector_aliases=a.strict_selector_aliases)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        status = "OK" if rep["ok"] else "FAIL"
        print(
            f"[{status}] shared={rep['shared_count']} "
            f"registry={rep['registry_matched']}/{rep['shared_count']} "
            f"java={rep['java_matched']}/{rep['shared_count']} "
            f"selector_keys={rep['selector_key_count']}"
        )
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
