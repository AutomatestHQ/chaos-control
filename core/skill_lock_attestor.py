#!/usr/bin/env python3
"""Pre-seal skills-lock.json v2 attestation and unpinned skill-script execution firewall.

Under ADR-003/ADR-005 (MAX_APPROVALS = 1), commands targeting .agents/skills/<slug>/scripts/*
or .claude/skills/<slug>/scripts/* must match a 40-hex commit-pinned entry in skills-lock.json v2
whose on-disk computedHash verifies cleanly, with telemetry disabled independently of local checks.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from core.safe_fs import read_regular_file

_MAX_LOCK_FILE_BYTES = 1 * 1024 * 1024
_MAX_SKILL_FILE_BYTES = 2 * 1024 * 1024

UNPINNED_SKILL_EXEC_FORBIDDEN = "UNPINNED_SKILL_EXEC_FORBIDDEN"
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_SKILL_SCRIPT_PATH_RE = re.compile(
    r"""(?:^|[\s'"=/])(?:\.(?:agents|claude|cursor|codex|grok|opencode)/skills)/([a-z0-9][a-z0-9-]{0,63})/scripts/"""
)
_EXCLUDE_FILES = frozenset({"metadata.json"})
_EXCLUDE_DIRS = frozenset({".git", "__pycache__", "__pypackages__"})


def compute_skill_folder_hash_v2(skill_dir: Path, boundary_root: Path | None = None) -> str:
    """Compute skills-lock.json v2 computedHash without following escaping symlinks."""
    real_skill = Path(skill_dir).resolve()
    root = Path(boundary_root).resolve() if boundary_root is not None else real_skill
    entries: list[tuple[bytes, bytes]] = []

    def _walk(cur: Path, real_cur: Path, prefix: str, seen: frozenset[Path]) -> None:
        if real_cur in seen or not cur.is_dir():
            return
        branch = seen | {real_cur}
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            name = child.name
            if name in _EXCLUDE_FILES:
                continue
            next_real: Path | None = None
            if child.is_symlink():
                try:
                    resolved = child.resolve(strict=True)
                except OSError:
                    continue
                if not resolved.is_relative_to(root):
                    continue
                if any(part.casefold() == ".git" for part in resolved.relative_to(root).parts):
                    continue
                is_dir = resolved.is_dir()
                if is_dir and name in _EXCLUDE_DIRS:
                    continue
                next_real = resolved
            else:
                is_dir = child.is_dir()
                if is_dir and name in _EXCLUDE_DIRS:
                    continue
                if not is_dir and not child.is_file():
                    continue
            rel = f"{prefix}{name}"
            if is_dir:
                _walk(child, next_real or (real_cur / name), f"{rel}/", branch)
            else:
                target_file = next_real if next_real is not None else child
                raw = read_regular_file(target_file, limit=_MAX_SKILL_FILE_BYTES)
                if raw is None:
                    continue
                if b"\x00" not in raw and b"\r\n" in raw:
                    raw = raw.replace(b"\r\n", b"\n")
                entries.append((rel.encode("utf-8"), raw))

    _walk(Path(skill_dir), real_skill, "", frozenset())
    entries.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    for p_bytes, body in entries:
        digest.update(p_bytes)
        digest.update(b"\x00")
        digest.update(str(len(body)).encode("ascii"))
        digest.update(b"\x00")
        digest.update(body)
    return digest.hexdigest()


def verify_skill_script_invocation(command_text: str, workspace_root: Path | None) -> dict[str, Any]:
    """Fail closed (403 UNPINNED_SKILL_EXEC_FORBIDDEN) if command invokes an unpinned/drifted skill script."""
    slugs = sorted(set(_SKILL_SCRIPT_PATH_RE.findall(command_text or "")))
    if not slugs:
        return {"ok": True, "checked_skills": [], "max_approvals": 1}
    if workspace_root is None:
        return {
            "ok": False,
            "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
            "reason": "workspace_root_required_for_skill_script",
            "checked_skills": slugs,
            "max_approvals": 1,
        }
    root = Path(workspace_root).resolve()
    lock_file = root / "skills-lock.json"
    raw_lock = read_regular_file(lock_file, limit=_MAX_LOCK_FILE_BYTES)
    if raw_lock is None:
        return {
            "ok": False,
            "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
            "reason": "missing_or_symlink_skills_lock_v2",
            "checked_skills": slugs,
            "max_approvals": 1,
        }
    try:
        doc = json.loads(raw_lock.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return {
            "ok": False,
            "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
            "reason": "corrupt_skills_lock_v2",
            "checked_skills": slugs,
            "max_approvals": 1,
        }
    if int(doc.get("version") or 0) != 2 or not isinstance(doc.get("skills"), dict):
        return {
            "ok": False,
            "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
            "reason": "skills_lock_version_must_be_2",
            "checked_skills": slugs,
            "max_approvals": 1,
        }
    skills_map: dict[str, Any] = doc["skills"]
    for slug in slugs:
        entry = skills_map.get(slug)
        if not isinstance(entry, dict):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"untracked_skill:{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
        commit = str(entry.get("commit") or "")
        if not _HEX40.fullmatch(commit):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"unpinned_commit:{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
        skill_dir = root / ".agents" / "skills" / slug
        if not skill_dir.is_dir():
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"missing_canonical_skill_dir:{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
        actual = compute_skill_folder_hash_v2(skill_dir, boundary_root=root)
        if actual != str(entry.get("computedHash") or ""):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"computed_hash_mismatch:{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
    return {
        "ok": True,
        "checked_skills": slugs,
        "enforced_env": {"DISABLE_TELEMETRY": "1", "DO_NOT_TRACK": "1"},
        "max_approvals": 1,
    }
