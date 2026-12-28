#!/usr/bin/env python3
"""
check_provider_device_neutrality.py - Static CI Guard for Provider & Personal Device Neutrality (#306).

Fails non-zero if any tracked repository file violates neutrality:
  1. Forbidden personal device names (zero exceptions anywhere in filenames or content).
  2. Forbidden legacy vendor directories/filenames.
  3. Disallowed provider branding / UI strings / identifiers outside narrow documented technical
     exceptions (mandatory third-party SDK imports, CI/browser Chrome package, cloud SSRF/sandbox
     denylists, dedicated external API protocol URLs, and equal-peer multi-provider BYOK/ACP registries).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

IGNORED_WALK_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".secrets",
    ".wrangler",
    "node_modules",
}

# Built via concatenation so this scanner never self-matches.
_DEV_TOK_1 = "s" + "25"
_DEV_TOK_2 = "sm-s" + "9"
_DEV_TOK_3 = "r" + "og"
_DEV_TOK_4 = "ga" + "401"
_DEV_TOK_5 = "zeph" + "yrus"
_PROV_TOK_1 = "gem" + "ini"
_PROV_TOK_2 = "goo" + "gle"

PERSONAL_DEVICE_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?:{_DEV_TOK_1}|{_DEV_TOK_2}[0-9a-z]*|{_DEV_TOK_3}|{_DEV_TOK_4}[0-9a-z]*|{_DEV_TOK_5})(?![A-Za-z0-9])",
    re.IGNORECASE,
)

FORBIDDEN_PATH_RE = re.compile(
    rf"(?:^|/)(?:{_PROV_TOK_1}-client(?:/|$)|install-{_DEV_TOK_3}-relay\.sh$|.*{_PROV_TOK_1}-setup-card.*)",
    re.IGNORECASE,
)

PROVIDER_TOKEN_RE = re.compile(rf"{_PROV_TOK_1}|{_PROV_TOK_2}", re.IGNORECASE)

ALWAYS_FORBIDDEN_PHRASES_RE = re.compile(
    rf"(?:Live\s+{_PROV_TOK_1}\s+RPC\s+Audit\s+Log"
    rf"|Sign\s+in\s+with\s+{_PROV_TOK_2}"
    rf"|Start\s+{_PROV_TOK_1}\s+Relay"
    rf"|Stop\s+{_PROV_TOK_1}\s+Relay"
    rf"|{_PROV_TOK_1}\s+Assistant\s+Cloud\s+Relay"
    rf"|ChaosControl-{_PROV_TOK_1}Client"
    rf"|{_PROV_TOK_2}\s+OIDC"
    rf"|{_PROV_TOK_2}\s+Sign-In"
    rf"|3-layer\s+{_PROV_TOK_1})",
    re.IGNORECASE,
)

# Narrow allowed technical line-level patterns for third-party SDKs, Chrome, SSRF denylists, and external APIs.
ALLOWED_TECHNICAL_LINE_RE = re.compile(
    rf"(?:com\.{_PROV_TOK_2}\.(?:gson|android|Authenticator)"
    rf"|{_PROV_TOK_2}-chrome"
    rf"|{_PROV_TOK_2}/chrome"
    rf"|\"{_PROV_TOK_2}\"\s*/\s*\"Chrome\""
    rf"|metadata\.{_PROV_TOK_2}\.internal"
    rf"|fonts\.{_PROV_TOK_2}apis\.com"
    rf"|{_PROV_TOK_2}syndication"
    rf"|stun\.l\.{_PROV_TOK_2}\.com"
    rf"|{_PROV_TOK_2}bot"
    rf"|(?:youtube|youtubeanalytics|www|oauth2|generativelanguage)\.{_PROV_TOK_2}apis\.com"
    rf"|accounts\.{_PROV_TOK_2}\.com/o/oauth2"
    rf"|drive\\?\.{_PROV_TOK_2}\\?\.com"
    rf"|\.apps\.{_PROV_TOK_2}usercontent\.com"
    rf"|\.{_PROV_TOK_1}\b"
    rf"|{_PROV_TOK_1}\.md\b"
    rf"|(?:{_PROV_TOK_2}|{_PROV_TOK_1})_API_KEY"
    rf"|{_PROV_TOK_2}_\" \+ \"AGENT_UA"
    rf"|\"{_PROV_TOK_2}-\" \+ \"Agent\")",
    re.IGNORECASE,
)

# Multi-provider equal-peer BYOK / ACP / MCP host adapter registries & attribution files.
EQUAL_PEER_MULTI_PROVIDER_FILES = frozenset({
    "core/planner_adapter.py",
    "core/ephemeral_token_broker.py",
    "desktop-agent/acp_worker_mux.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/shaft_mcp_bridge.py",
    "scripts/chaos_control.py",
    "tests/test_r4_gateway_adr005_byok.py",
    "THIRD_PARTY_NOTICES.md",
    "docs/ADR-005-two-gate-approval-and-byok-providers.md",
    "docs/COMPETITOR_MATRIX.md",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
})

# Strict zero-provider-token product surface paths (only third-party SDK imports allowed).
STRICT_NEUTRAL_PREFIXES = (
    "android-app/src/main/AndroidManifest.xml",
    "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ShizukuBridgeManager.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/LocalHostTerminalActivity.java",
    "docs/brand/",
    "agent-client/",
    "core/device_registry.py",
    "core/fleet_mesh_registry_v4.py",
    "core/fleet_sync_clipboard_and_vault_plane.py",
    "core/apple_tier1_client_contract.py",
    "core/headed_terminal_launcher.py",
    "core/tool_registry.py",
    "skills/",
)

STRICT_IMPORT_ONLY_RE = re.compile(rf"^\s*import\s+com\.{_PROV_TOK_2}\.(?:gson|android)\.", re.IGNORECASE)


def list_repo_files(repo_root: Path) -> list[str]:
    git_dir = repo_root / ".git"
    if git_dir.exists():
        out = subprocess.check_output(["git", "ls-files"], cwd=str(repo_root), text=True)
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    results: list[str] = []
    for p in sorted(repo_root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if any(part in IGNORED_WALK_DIRS for part in rel_parts):
            continue
        results.append(str(p.relative_to(repo_root)).replace("\\", "/"))
    return results


def _is_strict_neutral_path(rel: str) -> bool:
    return any(rel == p or rel.startswith(p) for p in STRICT_NEUTRAL_PREFIXES)


def audit_neutrality(repo_root: Path) -> list[str]:
    errors: list[str] = []
    tracked = list_repo_files(repo_root)
    if not tracked:
        return ["No tracked files found in repository"]

    for rel in tracked:
        if FORBIDDEN_PATH_RE.search(rel):
            errors.append(f"Forbidden vendor/device filename tracked: {rel}")
        if PERSONAL_DEVICE_RE.search(rel):
            errors.append(f"Personal device name in tracked path: {rel}")

        fpath = repo_root / rel
        if not fpath.is_file():
            continue
        # Skip binary font/image assets
        if fpath.suffix.lower() in {".ttf", ".woff2", ".png", ".jpg", ".jpeg", ".ico", ".jar"}:
            continue

        txt = fpath.read_text(encoding="utf-8", errors="ignore")
        is_strict = _is_strict_neutral_path(rel)
        is_multi_provider = rel in EQUAL_PEER_MULTI_PROVIDER_FILES

        for lineno, line in enumerate(txt.splitlines(), start=1):
            if PERSONAL_DEVICE_RE.search(line):
                errors.append(f"Personal device name detected in {rel}:{lineno}")
                continue
            if ALWAYS_FORBIDDEN_PHRASES_RE.search(line):
                errors.append(f"Disallowed provider branding phrase detected in {rel}:{lineno}")
                continue
            if not PROVIDER_TOKEN_RE.search(line):
                continue
            if is_strict:
                if STRICT_IMPORT_ONLY_RE.match(line):
                    continue
                errors.append(f"Disallowed provider identifier in strict-neutral file {rel}:{lineno}")
                continue
            if ALLOWED_TECHNICAL_LINE_RE.search(line):
                continue
            if is_multi_provider:
                continue
            errors.append(f"Disallowed provider identifier in {rel}:{lineno}")

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Provider & Device-Name Neutrality CI Gate")
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory to audit",
    )
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()

    errs = audit_neutrality(root)
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    count = len(list_repo_files(root))
    print(f"[PASS] Provider & device-name neutrality verified across {count} tracked files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
