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
_DEV_TOK_1_U = "S" + "25"
_DEV_TOK_2 = "sm-s" + "9"
_DEV_TOK_3 = "r" + "og"
_DEV_TOK_3_CAP = "R" + "og"
_DEV_TOK_3_UP = "R" + "OG"
_DEV_TOK_4 = "ga" + "401"
_DEV_TOK_5 = "zeph" + "yrus"
_PROV_TOK_1 = "gem" + "ini"
_PROV_TOK_2 = "goo" + "gle"

# Matches standalone AND camelCase-embedded personal device identifiers without false-positiving
# on ordinary English words containing the 3-letter substring (e.g. "program", "progress", "surrogate").
PERSONAL_DEVICE_RE = re.compile(
    rf"(?:"
    rf"(?i:{_DEV_TOK_2}[0-9a-z]*|{_DEV_TOK_4}[0-9a-z]*|{_DEV_TOK_5})"
    rf"|(?<![A-Za-z0-9])(?i:{_DEV_TOK_1})(?![0-9])"
    rf"|(?<=[a-z0-9]){_DEV_TOK_1_U}(?![0-9])"
    rf"|(?<![A-Za-z0-9])(?i:{_DEV_TOK_3})(?=[A-Z0-9_\-. ]|$|[^a-z])"
    rf"|(?<=[a-z0-9])(?:{_DEV_TOK_3_CAP}|{_DEV_TOK_3_UP})(?=[A-Z0-9_\-. ]|$|[^a-z])"
    rf")"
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

# Narrow allowed technical spans stripped BEFORE re-testing PROVIDER_TOKEN_RE (never line-level exempt).
ALLOWED_TECHNICAL_SPAN_RE = re.compile(
    rf"(?:com\.{_PROV_TOK_2}\.(?:gson|android|Authenticator)(?:\.[A-Za-z0-9_.*]+)*"
    rf"|{_PROV_TOK_2}-chrome(?:-[a-z0-9]+)*"
    rf"|{_PROV_TOK_2}/chrome"
    rf"|\"{_PROV_TOK_2}\"\s*/\s*\"Chrome\""
    rf"|metadata\.{_PROV_TOK_2}\.internal"
    rf"|fonts\.{_PROV_TOK_2}apis\.com"
    rf"|{_PROV_TOK_2}syndication(?:\.com)?"
    rf"|stun\.l\.{_PROV_TOK_2}\.com"
    rf"|{_PROV_TOK_2}bot"
    rf"|https?://(?:youtube|youtubeanalytics|www|oauth2|generativelanguage)\.{_PROV_TOK_2}apis\.com[^\s\"'`)]*"
    rf"|(?:youtube|youtubeanalytics|www|oauth2|generativelanguage)\.{_PROV_TOK_2}apis\.com"
    rf"|https?://accounts\.{_PROV_TOK_2}\.com/o/oauth2[^\s\"'`)]*"
    rf"|accounts\.{_PROV_TOK_2}\.com/o/oauth2"
    rf"|drive\\?\.{_PROV_TOK_2}\\?\.com"
    rf"|[A-Za-z0-9_.-]+\.apps\.{_PROV_TOK_2}usercontent\.com"
    rf"|\.apps\.{_PROV_TOK_2}usercontent\.com"
    rf"|\.{_PROV_TOK_1}\b"
    rf"|{_PROV_TOK_1}\.md\b"
    rf"|(?:{_PROV_TOK_2}|{_PROV_TOK_1})_API_KEY"
    rf"|{_PROV_TOK_2}_\" \+ \"AGENT_UA"
    rf"|\"{_PROV_TOK_2}-\" \+ \"Agent\")",
    re.IGNORECASE,
)

# Narrow strict-file allowed technical spans (SDK imports + documented OAuth2/Drive API transport URLs/SSRF).
STRICT_ALLOWED_SPAN_RE = re.compile(
    rf"(?:^\s*import\s+com\.{_PROV_TOK_2}\.(?:gson|android)\.[A-Za-z0-9_.*]+;"
    rf"|https?://(?:www|oauth2)\.{_PROV_TOK_2}apis\.com/(?:auth/drive\.file|token|drive/v3/files|upload/drive/v3/files)"
    rf"|https?://accounts\.{_PROV_TOK_2}\.com/o/oauth2/v2/auth"
    rf"|metadata\.{_PROV_TOK_2}\.internal"
    rf"|[A-Za-z0-9_.-]+\.apps\.{_PROV_TOK_2}usercontent\.com)",
    re.IGNORECASE,
)

# Narrow per-file equal-peer BYOK/ACP/MCP/attribution span allowances (replaces whole-file exemption).
_BYOK_PEER_SPAN_RE = re.compile(
    rf"(?:"
    rf"\"{_PROV_TOK_1}\"|\'{_PROV_TOK_1}\'|`{_PROV_TOK_1}`"
    rf"|{_PROV_TOK_1}-2\.5-flash|{_PROV_TOK_2}/{_PROV_TOK_1}-2\.5-flash"
    rf"|{_PROV_TOK_1}\s+--acp|{_PROV_TOK_1}_EXIT_CODES"
    rf"|{_PROV_TOK_1}_(?:AUTH_FAILED|INPUT_ERROR|SANDBOX_ERROR|CONFIG_ERROR|TURN_LIMIT_EXCEEDED)"
    rf"|{_PROV_TOK_2}/skills|{_PROV_TOK_2}-{_PROV_TOK_1}/{_PROV_TOK_1}-cli"
    rf"|{_PROV_TOK_2}\s+{_PROV_TOK_1}\s+Computer\s+Use"
    rf"|(?<=grok\|){_PROV_TOK_1}(?=\|antigravity)"
    rf"|(?<=deterministic\s){_PROV_TOK_1}(?=,\s+OpenAPI)"
    rf"|{_PROV_TOK_1}(?=\s+uses\s+`x-goog-api-key`)"
    rf"|{_PROV_TOK_1}(?=,\s+OpenAI,\s+Anthropic)"
    rf"|{_PROV_TOK_1}(?=\s+x-goog-api-key)"
    rf"|{_PROV_TOK_1}(?=\s+FunctionDeclarations)"
    rf"|(?<=OpenAPI\s3\.1,\s){_PROV_TOK_1}(?=,\s+OpenAI)"
    rf"|{_PROV_TOK_1}(?=\s+API\s+only)"
    rf")",
    re.IGNORECASE,
)

EQUAL_PEER_SPAN_ALLOWANCES: dict[str, re.Pattern[str]] = {
    "core/planner_adapter.py": _BYOK_PEER_SPAN_RE,
    "core/ephemeral_token_broker.py": _BYOK_PEER_SPAN_RE,
    "desktop-agent/acp_worker_mux.py": _BYOK_PEER_SPAN_RE,
    "desktop-agent/chaos_desktop_daemon.py": _BYOK_PEER_SPAN_RE,
    "desktop-agent/shaft_mcp_bridge.py": _BYOK_PEER_SPAN_RE,
    "scripts/chaos_control.py": _BYOK_PEER_SPAN_RE,
    "tests/test_r4_gateway_adr005_byok.py": _BYOK_PEER_SPAN_RE,
    "THIRD_PARTY_NOTICES.md": _BYOK_PEER_SPAN_RE,
    "docs/ADR-005-two-gate-approval-and-byok-providers.md": _BYOK_PEER_SPAN_RE,
    "docs/COMPETITOR_MATRIX.md": _BYOK_PEER_SPAN_RE,
    "README.md": _BYOK_PEER_SPAN_RE,
    "CHANGELOG.md": _BYOK_PEER_SPAN_RE,
    "SECURITY.md": _BYOK_PEER_SPAN_RE,
}

# Strict zero-provider-token product surface paths (only narrow SDK imports / OAuth transport URLs allowed).
STRICT_NEUTRAL_PREFIXES = (
    "android-app/src/main/AndroidManifest.xml",
    "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ShaftMcpMobileAdapter.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ZeroPcPairingManager.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/ShizukuBridgeManager.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java",
    "android-app/src/main/java/org/automatest/chaoscontrol/LocalHostTerminalActivity.java",
    "docs/brand/",
    "agent-client/",
    "relay-server/",
    "mcp_server.py",
    "core/device_registry.py",
    "core/fleet_mesh_registry_v4.py",
    "core/fleet_sync_clipboard_and_vault_plane.py",
    "core/apple_tier1_client_contract.py",
    "core/headed_terminal_launcher.py",
    "core/tool_registry.py",
    "skills/",
)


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
        peer_span_re = EQUAL_PEER_SPAN_ALLOWANCES.get(rel)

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
                remainder = STRICT_ALLOWED_SPAN_RE.sub(" ", line)
                if not PROVIDER_TOKEN_RE.search(remainder):
                    continue
                errors.append(f"Disallowed provider identifier in strict-neutral file {rel}:{lineno}")
                continue
            remainder = ALLOWED_TECHNICAL_SPAN_RE.sub(" ", line)
            if peer_span_re is not None:
                remainder = peer_span_re.sub(" ", remainder)
            if not PROVIDER_TOKEN_RE.search(remainder):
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
