#!/usr/bin/env python3
"""
check_zero_pii.py - ChaosControl v4.0.0 CWE-798 Zero-PII & Supply-Chain Hygiene Gate.

Fails non-zero if any tracked repository file contains:
  1. Forbidden binary/secret/vault files (*.p12, *.pfx, *.jks, *.keystore, *.apk, *.aab, *.pem,
     *.key, .env, registry.json, routing_preferences.json, playbooks/*.json)
  2. Private key PEM headers (`BEGIN ... PRIVATE KEY`)
  3. Hardcoded API/OAuth/PAT tokens (`ghp_`, `github_pat_`, `AIza`, live `GOCSPX-`)
  4. Raw email addresses outside `@example.com` / `@example.org` / `@example.net`
  5. Personal cloud Drive folder/file IDs, non-example Render hosting URLs, real 12-hex device IDs,
     and personal home directory paths
  6. `SEALED_MODE = true` or missing `REPLACE_WITH_*` placeholders in unsealed template sources,
     or non-empty `SealedPairingDefaults.java` fields
  7. Any unpinned GitHub Action `uses:` line in `.github/workflows/*.yml` (must be 40-char commit SHA)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_SUFFIXES = (
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".apk",
    ".aab",
    ".pem",
    ".key",
    ".spki.b64",
)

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

# Built via concatenation so this scanner file never self-matches.
PRIV_KEY_RE = re.compile("BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY")
TOKEN_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35})"
)
GOCSPX_RE = re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{10,}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
DRIVE_ID_RE = re.compile(r"\b1[A-Za-z0-9_-]{28,44}\b")
ONRENDER_RE = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\."
    + r"(?:onrender\.com|fly\.dev|railway\.app|workers\.dev|trycloudflare\.com)\b",
    re.IGNORECASE,
)
PERSONAL_DEVICE_ID_RE = re.compile(r"\bdev-(?:desktop|mobile)-[0-9a-f]{12}\b", re.IGNORECASE)
PERSONAL_HOME_RE = re.compile(
    r"(?:" + r"/home/|(?<![A-Za-z0-9._-])/media/|(?i:/users/)" + r")(?!example(?![A-Za-z0-9._-])|user(?![A-Za-z0-9._-])|runner(?![A-Za-z0-9._-]))[A-Za-z0-9._-]+"
)
WINDOWS_HOME_RE = re.compile(
    r"(?i)(?:[A-Za-z]:)?\\+" + r"Users\\+" + r"(?!example(?![A-Za-z0-9._-])|user(?![A-Za-z0-9._-])|runner(?![A-Za-z0-9._-])|alice(?![A-Za-z0-9._-])|bob(?![A-Za-z0-9._-]))[A-Za-z0-9._-]+"
)
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
_JAVA_TOKEN_RE = re.compile(
    r'"""[\s\S]*?"""|"""[\s\S]*|"(?:\\[^\r\n]|[^"\\\r\n])*"|\'(?:\\[^\r\n]|[^\'\\\r\n])*\'|//[^\r\n]*|/\*[\s\S]*?\*/|/\*[\s\S]*'
)
SEALED_DEFAULTS_ALIASES = (
    ("DEFAULT_RELAY_WS_URL", "DEFAULT_WS_URL"),
    ("DEFAULT_RELAY_SECRET_HEX", "DEFAULT_SECRET_HEX"),
    ("DEFAULT_E2EE_MASTER_KEY_HEX", "DEFAULT_E2EE_KEY_HEX"),
)

ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net"}


def list_repo_files(repo_root: Path) -> list[str]:
    git_dir = repo_root / ".git"
    if git_dir.exists():
        out = subprocess.check_output(
            ["git", "ls-files"],
            cwd=str(repo_root),
            text=True,
        )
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


def _is_allowed_email_domain(domain: str) -> bool:
    d = domain.lower()
    return d in ALLOWED_EMAIL_DOMAINS or any(d.endswith("." + base) for base in ALLOWED_EMAIL_DOMAINS)


def audit_repository(repo_root: Path) -> list[str]:
    errors: list[str] = []
    tracked = list_repo_files(repo_root)
    if not tracked:
        return ["No tracked files found in repository"]

    for rel in tracked:
        low = rel.lower()
        name = Path(rel).name
        if (
            low.endswith(FORBIDDEN_SUFFIXES)
            or "pairing-vault" in low
            or "mobile_pairing_vault" in low
            or "release-signing" in low
            or "agent-setup-card" in low
            or ("gem" + "ini-setup-card") in low
            or "owner_identity_lock" in low
            or name in ("registry.json", "routing_preferences.json", ".env")
            or name.startswith(".env.")
            or "/playbooks/" in f"/{low}"
        ):
            errors.append(f"CWE-798 forbidden artifact tracked in repo: {rel}")
            continue

        fpath = repo_root / rel
        txt = fpath.read_text(encoding="utf-8", errors="replace")

        if PRIV_KEY_RE.search(txt):
            errors.append(f"CWE-798 private key PEM header detected in {rel}")

        if TOKEN_RE.search(txt):
            errors.append(f"CWE-798 hardcoded credential token pattern detected in {rel}")

        for gmatch in GOCSPX_RE.findall(txt):
            if "mock" not in gmatch.lower() and "sample" not in gmatch.lower():
                errors.append(f"CWE-798 live OAuth client secret detected in {rel}")

        for em in EMAIL_RE.finditer(txt):
            full_email = em.group(0)
            domain = em.group(1)
            if not _is_allowed_email_domain(domain):
                errors.append(f"Zero-PII violation: non-example email '{full_email}' in {rel}")

        for cand in DRIVE_ID_RE.findall(txt):
            if HEX_HASH_RE.fullmatch(cand):
                continue
            has_upper = any(c.isupper() for c in cand)
            has_lower = any(c.islower() for c in cand)
            digit_count = sum(c.isdigit() for c in cand)
            if has_upper and has_lower and digit_count >= 3 and not cand.startswith("1000"):
                errors.append(
                    f"Zero-PII violation: suspected hardcoded cloud Drive ID '{cand}' in {rel}"
                )

        if ONRENDER_RE.search(txt):
            errors.append(f"Zero-PII violation: hardcoded hosted relay/tunnel URL detected in {rel}")

        if PERSONAL_DEVICE_ID_RE.search(txt):
            errors.append(f"Zero-PII violation: hardcoded personal device ID detected in {rel}")

        if PERSONAL_HOME_RE.search(txt) or WINDOWS_HOME_RE.search(txt):
            errors.append(f"Zero-PII violation: hardcoded personal filesystem path detected in {rel}")

    # Check SealedPairingDefaults.java remains 100% empty strings in git
    defaults_path = (
        repo_root
        / "android-app/src/main/java/org/automatest/chaoscontrol/SealedPairingDefaults.java"
    )
    if not defaults_path.is_file():
        errors.append("Missing SealedPairingDefaults.java")
    else:
        d_txt = defaults_path.read_text(encoding="utf-8")
        for field_name in (
            "DEFAULT_WS_URL",
            "DEFAULT_SECRET_HEX",
            "DEFAULT_E2EE_KEY_HEX",
            "DEFAULT_DEVICE_NICKNAME",
            "DEFAULT_DEVICE_SPKI_SHA256",
        ):
            m = re.search(rf'{field_name}\s*=\s*"([^"]*)"', d_txt)
            if m and m.group(1) != "":
                errors.append(f"SealedPairingDefaults.java {field_name} must be empty string in git")
            elif field_name in ("DEFAULT_WS_URL", "DEFAULT_SECRET_HEX") and not m:
                errors.append(f"SealedPairingDefaults.java missing {field_name}")
        d_clean = _JAVA_TOKEN_RE.sub(
            lambda tok: " " if tok.group(0).startswith(("//", "/*", '"""')) else tok.group(0),
            d_txt,
        )
        for alias_name, target_name in SEALED_DEFAULTS_ALIASES:
            exact_alias = re.findall(
                rf"\bstatic\s+final\s+String\s+{alias_name}\s*=\s*{target_name}\s*;",
                d_clean,
            )
            all_alias_assigns = re.findall(rf"\b{alias_name}\s*=", d_clean)
            if len(exact_alias) != 1 or len(all_alias_assigns) != 1:
                errors.append(
                    f"SealedPairingDefaults.java must declare `{alias_name} = {target_name};` exactly once"
                )

    # Check SealedConfig.java remains unsealed template (`SEALED_MODE = false` + `REPLACE_WITH_*`)
    sealed_cfg_path = (
        repo_root / "android-app/src/main/java/org/automatest/chaoscontrol/SealedConfig.java"
    )
    if not sealed_cfg_path.is_file():
        errors.append("Missing android-app/.../SealedConfig.java")
    else:
        s_txt = sealed_cfg_path.read_text(encoding="utf-8")
        if re.search(r"SEALED_MODE\s*=\s*true", s_txt):
            errors.append("CWE-798 violation: SealedConfig.java has SEALED_MODE = true in template source")
        if not re.search(r"SEALED_MODE\s*=\s*false", s_txt):
            errors.append("SealedConfig.java must declare `SEALED_MODE = false` in template source")
        for placeholder in (
            "REPLACE_WITH_OWNER_SUB_PBKDF2_SHA256",
            "REPLACE_WITH_OWNER_ECDSA_SPKI_B64",
            "REPLACE_WITH_RELAY_SPKI_PIN_SHA256",
            "REPLACE_WITH_RELAY_NEXT_SPKI_PIN_SHA256",
            "REPLACE_WITH_QUEUE_FOLDER_HASH",
        ):
            if placeholder not in s_txt:
                errors.append(f"SealedConfig.java is missing unsealed placeholder {placeholder}")

    # Check all GitHub Actions workflow `uses:` lines are pinned to 40-char commit SHAs
    wf_dir = repo_root / ".github" / "workflows"
    wf_files = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.is_dir() else []
    if not wf_files:
        errors.append("No GitHub Actions workflow files found in .github/workflows/")
    for wf in wf_files:
        rel_wf = wf.relative_to(repo_root)
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            m = USES_LINE_RE.match(line)
            if not m:
                continue
            target = m.group(1).strip().strip('"').strip("'")
            if target.startswith("./"):
                continue
            if not PINNED_ACTION_RE.fullmatch(target):
                errors.append(
                    f"Supply-chain violation in {rel_wf}:{lineno}: "
                    f"action `{target}` is not pinned to a 40-char commit SHA"
                )

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl CWE-798 Zero-PII & SHA-pinning gate")
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory to audit",
    )
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()

    errs = audit_repository(root)
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    count = len(list_repo_files(root))
    print(f"[PASS] CWE-798 Zero-PII & 40-char SHA supply-chain hygiene verified across {count} tracked files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
