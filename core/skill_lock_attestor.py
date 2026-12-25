#!/usr/bin/env python3
"""Pre-seal skills-lock.json v2 attestation and unpinned skill-script execution firewall.

Under ADR-003/ADR-005 (MAX_APPROVALS = 1), commands targeting .agents/skills/<slug>/scripts/*
or .claude/skills/<slug>/scripts/* (or sibling harness dirs) must match a 40-hex commit-pinned
entry in skills-lock.json v2 whose on-disk computedHash verifies cleanly over the ACTUAL invoked
skill directory, failing closed on symlinks escaping root, dangling symlinks, `.git` targets,
non-regular files, or oversized files.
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
_VALID_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_SKILL_SCRIPT_PATH_RE = re.compile(
    r"""(?:^|[\s'"=/;|&(`])(\.(?:agents|claude|cursor|codex|grok|opencode))/(skills)/([^/\s'";|&)`]+)/(scripts)/""",
    re.IGNORECASE,
)
_HARNESS_DIR_REF_RE = re.compile(
    r"""(?:^|[\s'"=/;|&(`])(\.(?:agents|claude|cursor|codex|grok|opencode)/[^\s'";|&)`]*)""",
    re.IGNORECASE,
)
_EXCLUDE_ROOT_FILES = frozenset({"metadata.json"})
_EXCLUDE_DIRS = frozenset({".git", "__pycache__", "__pypackages__"})


class SkillHashIntegrityError(ValueError):
    """Fail-closed integrity violation while hashing an on-disk skill directory."""


def _normalize_command_paths(command_text: str) -> str:
    norm = (command_text or "").replace("\\", "/")
    norm = re.sub(r"/+", "/", norm)
    while "/./" in norm:
        norm = norm.replace("/./", "/")
    return norm


def compute_skill_folder_hash_v2(skill_dir: Path, boundary_root: Path | None = None) -> str:
    """Compute skills-lock.json v2 computedHash, failing closed on escaping/dangling/non-regular/oversized entries."""
    skill_path = Path(skill_dir)
    try:
        real_skill = skill_path.resolve(strict=True)
    except OSError as exc:
        raise SkillHashIntegrityError(f"unresolvable_skill_dir:{exc}") from exc
    root = Path(boundary_root).resolve() if boundary_root is not None else real_skill
    if not real_skill.is_relative_to(root):
        raise SkillHashIntegrityError("skill_dir_escapes_boundary_root")
    if not real_skill.is_dir():
        raise SkillHashIntegrityError("skill_dir_not_directory")

    entries: list[tuple[bytes, bytes]] = []

    def _walk(cur: Path, real_cur: Path, prefix: str, seen: frozenset[Path]) -> None:
        if real_cur in seen:
            raise SkillHashIntegrityError(f"symlink_cycle_detected:{prefix}")
        if not cur.is_dir():
            raise SkillHashIntegrityError(f"expected_directory:{prefix}")
        branch = seen | {real_cur}
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            name = child.name
            if prefix == "" and name in _EXCLUDE_ROOT_FILES:
                continue
            next_real: Path | None = None
            if child.is_symlink():
                try:
                    resolved = child.resolve(strict=True)
                except OSError as exc:
                    raise SkillHashIntegrityError(f"dangling_symlink:{prefix}{name}") from exc
                if not resolved.is_relative_to(root):
                    raise SkillHashIntegrityError(f"escaping_symlink:{prefix}{name}")
                if any(part.casefold() == ".git" for part in resolved.relative_to(root).parts):
                    raise SkillHashIntegrityError(f"git_symlink_target_forbidden:{prefix}{name}")
                is_dir = resolved.is_dir()
                if is_dir and name in _EXCLUDE_DIRS:
                    continue
                if not is_dir and not resolved.is_file():
                    raise SkillHashIntegrityError(f"non_regular_symlink_target:{prefix}{name}")
                next_real = resolved
            else:
                is_dir = child.is_dir()
                if is_dir and name in _EXCLUDE_DIRS:
                    continue
                if not is_dir and not child.is_file():
                    raise SkillHashIntegrityError(f"non_regular_entry:{prefix}{name}")
            rel = f"{prefix}{name}"
            if is_dir:
                _walk(child, next_real or (real_cur / name), f"{rel}/", branch)
            else:
                target_file = next_real if next_real is not None else child
                raw = read_regular_file(target_file, limit=_MAX_SKILL_FILE_BYTES)
                if raw is None:
                    raise SkillHashIntegrityError(f"unreadable_or_oversized_file:{rel}")
                if b"\x00" not in raw and b"\r\n" in raw:
                    raw = raw.replace(b"\r\n", b"\n")
                entries.append((rel.encode("utf-8"), raw))

    _walk(skill_path, real_skill, "", frozenset())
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
    normalized_cmd = _normalize_command_paths(command_text)
    raw_matches = _SKILL_SCRIPT_PATH_RE.findall(normalized_cmd)
    harness_refs = _HARNESS_DIR_REF_RE.findall(normalized_cmd)
    for ref in harness_refs:
        if ".." in ref.split("/"):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"traversal_in_skill_path:{ref}",
                "checked_skills": [],
                "max_approvals": 1,
            }
        low_ref = ref.lower()
        if "/scripts/" in low_ref and not _SKILL_SCRIPT_PATH_RE.match(f" {ref}"):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"malformed_or_traversal_skill_script_path:{ref}",
                "checked_skills": [],
                "max_approvals": 1,
            }
    if not raw_matches:
        return {"ok": True, "checked_skills": [], "max_approvals": 1}

    for h_dir, skills_seg, slug, scripts_seg in raw_matches:
        if h_dir != h_dir.lower() or skills_seg != "skills" or scripts_seg != "scripts":
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"non_canonical_skill_path_case:{h_dir}/{skills_seg}/{slug}/{scripts_seg}",
                "checked_skills": sorted({m[2] for m in raw_matches}),
                "max_approvals": 1,
            }

    invocations = sorted({(h_dir, slug) for h_dir, _sk, slug, _sc in raw_matches})
    slugs = sorted({slug for _h, slug in invocations})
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
    if isinstance(doc.get("version"), bool) or int(doc.get("version") or 0) != 2 or not isinstance(doc.get("skills"), dict):
        return {
            "ok": False,
            "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
            "reason": "skills_lock_version_must_be_2",
            "checked_skills": slugs,
            "max_approvals": 1,
        }
    skills_map: dict[str, Any] = doc["skills"]
    for harness_dir, slug in invocations:
        if not _VALID_SLUG_RE.fullmatch(slug):
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"invalid_skill_slug:{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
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
        # Hash the ACTUAL invoked harness directory (not blindly .agents) and enforce root containment.
        skill_dir = root / harness_dir / "skills" / slug
        try:
            resolved_dir = skill_dir.resolve(strict=True)
        except OSError:
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"missing_invoked_skill_dir:{harness_dir}/{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
        if not resolved_dir.is_relative_to(root) or not resolved_dir.is_dir():
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"skill_dir_outside_workspace:{harness_dir}/{slug}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
        try:
            actual = compute_skill_folder_hash_v2(skill_dir, boundary_root=root)
        except SkillHashIntegrityError as exc:
            return {
                "ok": False,
                "error_code": UNPINNED_SKILL_EXEC_FORBIDDEN,
                "reason": f"skill_hash_integrity_error:{exc}",
                "checked_skills": slugs,
                "max_approvals": 1,
            }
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
