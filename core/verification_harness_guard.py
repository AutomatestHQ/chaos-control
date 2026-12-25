# SPDX-License-Identifier: Apache-2.0
"""Runtime verification harness safety guards for ChaosControl.

Pure-stdlib policy checks enforcing:
  (a) Skill trigger firewall (Claude Code v2.1.196+ manual-only & bare bool checks)
  (b) Teardown safety (PID-scoped teardown & proof artifact outside scratch dir)
  (c) Shared instance isolation (port:*, profile:*, display:0 double-drive guard)
  (d) Dry-run purity (side-effect detection)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

MANUAL_ONLY_AUTONOMOUS_MODES = frozenset({"autonomous", "scheduled", "subagent_batch"})

UNSAFE_KILL_RE = re.compile(
    r"(?:\bpkill\b|\bkillall\b|\btaskkill\s+/IM\b)",
    re.IGNORECASE,
)

SHARED_RESOURCE_RE = re.compile(r"^(?:port:[^\s]+|profile:[^\s]+|display:0)$")

DISABLE_MODEL_INVOCATION_LINE_RE = re.compile(
    r"^disable-model-invocation\s*:\s*(.+?)\s*$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    violations: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "violations": list(self.violations)}


def _extract_frontmatter(skill_md_text: str) -> str:
    if not skill_md_text.startswith("---\n"):
        return ""
    end = skill_md_text.find("\n---\n", 4)
    if end == -1:
        return ""
    return skill_md_text[4:end]


def check_skill_trigger_firewall(
    skill_frontmatter: Mapping[str, Any] | str,
    execution_mode: str,
) -> GuardResult:
    """Block autonomous/scheduled/subagent_batch execution of manual-only skills
    and reject quoted string booleans for ``disable-model-invocation``.
    """
    violations: list[str] = []
    dmi_is_true = False

    if isinstance(skill_frontmatter, str):
        fm_text = _extract_frontmatter(skill_frontmatter) or skill_frontmatter
        m = DISABLE_MODEL_INVOCATION_LINE_RE.search(fm_text)
        if m:
            raw = m.group(1).strip()
            if (raw.startswith('"') and raw.endswith('"')) or (
                raw.startswith("'") and raw.endswith("'")
            ):
                unquoted = raw[1:-1].strip().lower()
                if unquoted in ("true", "false"):
                    violations.append("INVALID_DISABLE_MODEL_INVOCATION_TYPE")
            elif raw == "true":
                dmi_is_true = True
            elif raw != "false":
                violations.append("INVALID_DISABLE_MODEL_INVOCATION_TYPE")
    else:
        if "disable-model-invocation" in skill_frontmatter:
            val = skill_frontmatter["disable-model-invocation"]
            if not isinstance(val, bool):
                violations.append("INVALID_DISABLE_MODEL_INVOCATION_TYPE")
            elif val is True:
                dmi_is_true = True

    if dmi_is_true and execution_mode.strip().lower() in MANUAL_ONLY_AUTONOMOUS_MODES:
        violations.append("MANUAL_ONLY_SKILL_AUTONOMOUS_FORBIDDEN")

    return GuardResult(allowed=len(violations) == 0, violations=tuple(violations))


def check_teardown_safety(
    teardown_commands: Sequence[str],
    proof_artifact_paths: Sequence[str | Path] = (),
    scratch_dirs: Sequence[str | Path] = (),
) -> GuardResult:
    """Enforce PID-scoped teardown and keep proof artifacts outside scratch dirs."""
    violations: list[str] = []

    for cmd in teardown_commands:
        if UNSAFE_KILL_RE.search(cmd):
            violations.append("UNSAFE_PROCESS_NAME_KILL_FORBIDDEN")
            break

    resolved_scratch = [Path(s).resolve(strict=False) for s in scratch_dirs]
    for artifact in proof_artifact_paths:
        art_path = Path(artifact).resolve(strict=False)
        for s_dir in resolved_scratch:
            try:
                art_path.relative_to(s_dir)
                violations.append("PROOF_ARTIFACT_INSIDE_SCRATCH_DIR")
                break
            except ValueError:
                continue
        if "PROOF_ARTIFACT_INSIDE_SCRATCH_DIR" in violations:
            break

    return GuardResult(allowed=len(violations) == 0, violations=tuple(violations))


def check_shared_instance_isolation(
    requested_resources: Sequence[str],
    active_resources: Sequence[str],
    *,
    explicit_live_attach: bool = False,
) -> GuardResult:
    """Prevent double-driving shared instances (``port:*``, ``profile:*``, ``display:0``)
    unless ``explicit_live_attach=True``.
    """
    if explicit_live_attach:
        return GuardResult(allowed=True)

    active_set = {r.strip() for r in active_resources}
    violations: list[str] = []
    for res in requested_resources:
        norm = res.strip()
        if SHARED_RESOURCE_RE.match(norm) and norm in active_set:
            violations.append("SHARED_INSTANCE_DOUBLE_DRIVE_FORBIDDEN")
            break

    return GuardResult(allowed=len(violations) == 0, violations=tuple(violations))


def verify_dry_run_purity(
    before_snapshot: Mapping[str, Any],
    after_snapshot: Mapping[str, Any],
    *,
    side_effects: Sequence[str] = (),
) -> GuardResult:
    """Verify dry-run execution produced zero filesystem/state side effects."""
    violations: list[str] = []
    if side_effects or dict(before_snapshot) != dict(after_snapshot):
        violations.append("DRY_RUN_SIDE_EFFECT_DETECTED")
    return GuardResult(allowed=len(violations) == 0, violations=tuple(violations))
