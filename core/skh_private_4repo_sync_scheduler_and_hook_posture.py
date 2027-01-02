# SPDX-License-Identifier: MIT
"""ADR-SKH-004/006 workstation 4-private-repo skill-sync scheduler and secret-deny hook guard."""
from __future__ import annotations

import os
import re
import tomllib
from typing import Any, Mapping, Sequence

from core._ctl3_hardening import (
    MAX_DECODE_CHARS,
    has_cf_or_control_char,
    strict_float,
    strict_int,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
BUNDLE_SCHEMA = "chaoscontrol-skill-sync-bundle/v1"
DRIVE_FOLDER_ID_ENV = "CHAOS_CONTROL_DRIVE_FOLDER_ID"
SYSTEMD_TIMER_ON_CALENDAR = "*-*-* 07:45:00"
MIN_TIER1_SCORE = 85.0
MAX_ZIP_ENTRIES_CEILING = 88

CANONICAL_PRIVATE_SKILL_REPOS: tuple[str, ...] = (
    "AutomatestHQ/automatest-brain",
    "AutomatestHQ/omg-brain",
    "MohabMohie/chaos-hub",
    "MohabMohie/automatest-website",
)

PROTECTED_SECRET_GLOBS: tuple[str, ...] = (
    ".secrets/**",
    "**/*.p12",
    "**/*.jks",
    "**/*.keystore",
    "**/gdrive-queue.env",
    "*vault*.json",
)

_DRIVE_FOLDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

_REQUIRED_COMPAT_DISABLED_KEYS: tuple[str, ...] = (
    "skills",
    "rules",
    "agents",
    "mcps",
    "hooks",
    "sessions",
)


def _validate_str_sequence(values: Sequence[str], *, name: str) -> list[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise ValueError(f"{name} must be a sequence of strings")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or len(item) > 512 or has_cf_or_control_char(item):
            raise ValueError(f"{name} contains invalid entry")
        out.append(item)
    return out


def build_workstation_private_sync_plan(
    configured_repos: Sequence[str],
    *,
    tier1_min_score: float = MIN_TIER1_SCORE,
    max_zip_entries: int = MAX_ZIP_ENTRIES_CEILING,
    approvals_requested: int = 1,
    drive_folder_id: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate 4-private-repo workstation sync schedule, score/zip gates, and approval budget."""
    repos = _validate_str_sequence(configured_repos, name="configured_repos")
    score = strict_float(tier1_min_score, name="tier1_min_score", min_value=0.0, max_value=100.0)
    zip_cap = strict_int(max_zip_entries, name="max_zip_entries", min_value=1)
    approvals = strict_int(approvals_requested, name="approvals_requested", min_value=0)

    resolved_folder = drive_folder_id
    if resolved_folder is None:
        source_env = env if env is not None else os.environ
        resolved_folder = source_env.get(DRIVE_FOLDER_ID_ENV, "")
    if not isinstance(resolved_folder, str) or has_cf_or_control_char(resolved_folder):
        raise ValueError("drive_folder_id must be a clean string")
    if resolved_folder and not _DRIVE_FOLDER_ID_RE.fullmatch(resolved_folder):
        raise ValueError("drive_folder_id must match ^[A-Za-z0-9_-]{1,128}$")

    repo_set = set(repos)
    missing = [r for r in CANONICAL_PRIVATE_SKILL_REPOS if r not in repo_set]
    ok = (
        not missing
        and score >= MIN_TIER1_SCORE
        and zip_cap <= MAX_ZIP_ENTRIES_CEILING
        and approvals <= MAX_APPROVALS
    )
    return {
        "ok": ok,
        "schema": BUNDLE_SCHEMA,
        "app_version": APP_VERSION,
        "version_code": APP_VERSION_CODE,
        "drive_folder_id_env": DRIVE_FOLDER_ID_ENV,
        "drive_folder_id_configured": bool(resolved_folder),
        "repos": list(CANONICAL_PRIVATE_SKILL_REPOS),
        "missing_repos": missing,
        "max_approvals": MAX_APPROVALS,
        "approvals_requested": approvals,
        "systemd_timer_on_calendar": SYSTEMD_TIMER_ON_CALENDAR,
    }


def audit_secret_isolation_globs(
    grok_ignore_paths: Sequence[str], claude_deny_rules: Sequence[str]
) -> dict[str, Any]:
    """Verify full secret-glob parity across .grok/config.toml ignore_paths and Claude deny rules."""
    g_list = _validate_str_sequence(grok_ignore_paths, name="grok_ignore_paths")
    c_list = _validate_str_sequence(claude_deny_rules, name="claude_deny_rules")
    g_set = set(g_list)
    c_set = set(c_list)
    missing_grok = [g for g in PROTECTED_SECRET_GLOBS if g not in g_set]
    missing_claude = [
        g
        for g in PROTECTED_SECRET_GLOBS
        if f"Read({g})" not in c_set or f"Edit({g})" not in c_set
    ]
    return {
        "ok": not missing_grok and not missing_claude,
        "missing_grok": missing_grok,
        "missing_claude": missing_claude,
    }


def audit_grok_config_posture(config_text: str) -> dict[str, Any]:
    """Audit .grok/config.toml for ADR-SKH-004 host isolation and secret-glob enforcement."""
    if not isinstance(config_text, str) or len(config_text) > MAX_DECODE_CHARS:
        raise ValueError("config_text must be a bounded string")
    data = tomllib.loads(config_text)
    errors: list[str] = []

    raw_ignores = data.get("ignore_paths")
    if not isinstance(raw_ignores, list) or not all(isinstance(x, str) for x in raw_ignores):
        errors.append("MISSING_IGNORE_PATHS")
        ignore_set: set[str] = set()
    else:
        ignore_set = set(raw_ignores)
        for glob in PROTECTED_SECRET_GLOBS:
            if glob not in ignore_set:
                errors.append(f"MISSING_SECRET_GLOB:{glob}")

    tools = data.get("tools")
    if not isinstance(tools, dict) or tools.get("respect_gitignore") is not True:
        errors.append("RESPECT_GITIGNORE_NOT_TRUE")

    features = data.get("features")
    if not isinstance(features, dict) or features.get("worktree_inherits_main_approvals") is not False:
        errors.append("WORKTREE_APPROVAL_INHERITANCE_NOT_DISABLED")

    compat = data.get("compat")
    if not isinstance(compat, dict):
        errors.append("COMPAT_ISOLATION_MISSING")
    else:
        for host in ("claude", "cursor"):
            section = compat.get(host)
            if not isinstance(section, dict):
                errors.append(f"COMPAT_SECTION_MISSING:{host}")
                continue
            for key in _REQUIRED_COMPAT_DISABLED_KEYS:
                if section.get(key) is not False:
                    errors.append(f"COMPAT_NOT_DISABLED:{host}.{key}")

    return {"ok": not errors, "errors": errors, "ignore_paths_count": len(ignore_set)}
