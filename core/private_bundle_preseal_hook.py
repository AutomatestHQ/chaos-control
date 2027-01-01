# SPDX-License-Identifier: MIT
"""Pre-seal hook wiring private_skill_bundle_exporter.py (#302) to SkillEvaluator guard (#420)."""
from __future__ import annotations

import math
import re
from typing import Any, Mapping, Sequence

from core import skill_evaluator_bundle_guard as guard

REQUIRED_PRIVATE_REPO_SKILLS: dict[str, tuple[str, ...]] = {
    "AutomatestHQ/automatest-brain": (
        "brand/automatest/skills/automatest-motion-graphics/SKILL.md",
    ),
    "AutomatestHQ/omg-brain": (
        "skills/omg-shorts/SKILL.md",
    ),
}


_FM_DESC_RE = re.compile(r"""^["']?description["']?\s*:(.*)$""", re.IGNORECASE)


def _extract_description_from_skill_md(skill_md: str) -> str:
    lines = skill_md.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return ""
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return ""
    for line in lines[1:end_idx]:
        if line[:1].isspace():
            continue
        match = _FM_DESC_RE.match(line)
        if match:
            return match.group(1).strip()
    return ""


def build_preseal_bundle_from_export(
    exported_skills: Sequence[dict[str, Any]],
    *,
    target_nickname: str = "desktop",
    raw_skill_markdowns: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Convert private_skill_bundle_exporter skill records into a pre-seal validation bundle."""
    entries: list[dict[str, Any]] = []
    for skill in exported_skills:
        rel_dir = str(skill.get("rel_dir") or "").strip().strip("/")
        files = skill.get("files") if isinstance(skill.get("files"), dict) else {}
        skill_md = str(files.get("SKILL.md") or "")
        entry_path = f"{rel_dir}/SKILL.md" if rel_dir else "SKILL.md"
        # Validate description against raw pre-normalization SKILL.md when supplied so YAML-required
        # indicator quoting added by normalize_skill_markdown does not false-positive as QUOTED_DESC.
        desc_source = (
            raw_skill_markdowns.get(rel_dir, skill_md)
            if raw_skill_markdowns is not None
            else skill_md
        )
        extra_contents = [
            str(content)
            for fname, content in sorted(files.items())
            if fname != "SKILL.md" and isinstance(content, str)
        ]
        entries.append(
            {
                "name": str(skill.get("name") or ""),
                "path": entry_path,
                "description": _extract_description_from_skill_md(desc_source),
                "content": desc_source,
                "extra_contents": extra_contents,
                "tier1_score": skill.get("tier1_score", 100.0),
                "not_loaded_hosts": skill.get("not_loaded_hosts", 0),
                "degraded_hosts": skill.get("degraded_hosts", 0),
            }
        )
    return {
        "schema": guard.SCHEMA_ID,
        "target_nickname": target_nickname,
        "entries": entries,
    }


def verify_private_repo_export_preseal(
    repo_slug: str,
    bundle: dict[str, Any],
    *,
    min_tier1_score: float = 85.0,
    approvals_used: int = 1,
    estimated_vram_mib: int = 0,
) -> dict[str, Any]:
    """Fail-closed pre-seal check before private_skill_bundle_exporter writes to Drive Queue."""
    errors = guard.validate_skill_sync_bundle(
        bundle,
        approvals_used=approvals_used,
        estimated_vram_mib=estimated_vram_mib,
    )
    raw_entries = bundle.get("entries", []) if isinstance(bundle, dict) else []
    entries = raw_entries if isinstance(raw_entries, list) else []
    entry_paths = {
        str(e.get("path") or e.get("name", ""))
        for e in entries
        if isinstance(e, dict)
    }
    for req in REQUIRED_PRIVATE_REPO_SKILLS.get(repo_slug, ()):
        if req not in entry_paths:
            errors.append(f"MISSING_REQUIRED_UPSTREAM_SKILL:{req}")
    for e in entries:
        if not isinstance(e, dict):
            continue
        raw_score = e.get("tier1_score", 100.0)
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not math.isfinite(float(raw_score)):
            errors.append(f"SCORE_BELOW_FLOOR:{e.get('name')}:{raw_score}")
        else:
            score = float(raw_score)
            if score < min_tier1_score:
                errors.append(f"SCORE_BELOW_FLOOR:{e.get('name')}:{score}")
        if e.get("not_loaded_hosts", 0) or e.get("degraded_hosts", 0):
            errors.append(f"HOST_COMPAT_FAILED:{e.get('name')}")
    return {
        "allow_seal": len(errors) == 0,
        "repo": repo_slug,
        "errors": errors,
    }
