# SPDX-License-Identifier: Apache-2.0
"""ADR-005 two-gate creative/bake-off lease adapter, 0600 idempotent billable job ledger,
shell-free blast-radius previewer, and Android VirtualDisplay FLAG_SECURE classifier.

Clean-room implementation (0 upstream lines copied; MAX_APPROVALS = 1 invariant).
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.safe_fs import atomic_write_regular_file, read_regular_file

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

_MAX_LEDGER_BYTES: int = 512 * 1024
_DESTRUCTIVE_GIT_FLAGS = frozenset({"--hard", "--force", "-f", "-D", "clean"})
_ACTIVE_JOB_STATES = frozenset({"pending", "processing", "queued", "running"})


@dataclass(frozen=True)
class TwoGateBakeoffPlan:
    campaign_id: str
    gate1_contact_sheets: int
    approvals_required: int
    mid_run_approvals: int
    post_run_approvals: int
    max_list_cost_cents: int
    stages: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "gate1_contact_sheets": self.gate1_contact_sheets,
            "approvals_required": self.approvals_required,
            "mid_run_approvals": self.mid_run_approvals,
            "post_run_approvals": self.post_run_approvals,
            "max_list_cost_cents": self.max_list_cost_cents,
            "stages": list(self.stages),
        }


def compile_two_gate_bakeoff_plan(
    campaign_id: str,
    requested_stages: Sequence[str],
    *,
    max_list_cost_cents: int,
    requested_human_gates: int = 1,
    mid_run_gates: int = 0,
    post_run_gates: int = 0,
) -> TwoGateBakeoffPlan:
    """Collapse multi-stage creative pipelines (beat_map + style_bakeoff + aspect_approx +
    host_clips) into ChaosControl ADR-005 (Gate 1 read-only contact sheet <= 1, Gate 2 single
    CampaignApprovalLease with MAX_APPROVALS == 1 and integer-cent budget ceiling)."""
    clean_id = str(campaign_id or "").strip()
    if not clean_id:
        raise ValueError("CAMPAIGN_ID_EMPTY")
    if isinstance(max_list_cost_cents, bool) or not isinstance(max_list_cost_cents, int) or max_list_cost_cents <= 0:
        raise ValueError("MAX_LIST_COST_CENTS_MUST_BE_POSITIVE_INT")
    if isinstance(requested_human_gates, bool) or not isinstance(requested_human_gates, int) or requested_human_gates < 0:
        raise ValueError("INVALID_REQUESTED_HUMAN_GATES")
    if requested_human_gates > MAX_APPROVALS:
        raise ValueError(f"SINGLE_APPROVAL_LAW_VIOLATION:{requested_human_gates}>{MAX_APPROVALS}")
    if (
        isinstance(mid_run_gates, bool)
        or not isinstance(mid_run_gates, int)
        or isinstance(post_run_gates, bool)
        or not isinstance(post_run_gates, int)
        or mid_run_gates != MID_RUN_APPROVALS_ALLOWED
        or post_run_gates != POST_RUN_APPROVALS_ALLOWED
    ):
        raise ValueError("MID_OR_POST_RUN_INTERRUPT_FORBIDDEN")
    stages = tuple(str(s).strip() for s in requested_stages if str(s).strip())
    if not stages:
        raise ValueError("EMPTY_PIPELINE_STAGES")
    return TwoGateBakeoffPlan(
        campaign_id=clean_id,
        gate1_contact_sheets=1,
        approvals_required=MAX_APPROVALS,
        mid_run_approvals=MID_RUN_APPROVALS_ALLOWED,
        post_run_approvals=POST_RUN_APPROVALS_ALLOWED,
        max_list_cost_cents=max_list_cost_cents,
        stages=stages,
    )


class IdempotentJobLedger:
    """0600-permissioned JSON ledger blocking duplicate billable job resubmissions
    while an existing prediction_id is pending/processing and enforcing integer-cent caps."""

    def __init__(self, ledger_path: Path, *, max_list_cost_cents: int) -> None:
        if isinstance(max_list_cost_cents, bool) or not isinstance(max_list_cost_cents, int) or max_list_cost_cents <= 0:
            raise ValueError("MAX_LIST_COST_CENTS_MUST_BE_POSITIVE_INT")
        self._path = Path(ledger_path)
        self._max_cost = max_list_cost_cents
        self._state = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            st = os.lstat(self._path)
        except FileNotFoundError:
            return {"spent_cents": 0, "jobs": {}}
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("LEDGER_SYMLINK_FORBIDDEN")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("LEDGER_NOT_REGULAR")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
            raise ValueError("LEDGER_PERMISSIONS_TOO_LOOSE")
        raw = read_regular_file(self._path, limit=_MAX_LEDGER_BYTES)
        if raw is None:
            raise ValueError("LEDGER_UNREADABLE_OR_TOO_LARGE")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("LEDGER_CORRUPT")
        spent = data.get("spent_cents", 0)
        jobs = data.get("jobs", {})
        if isinstance(spent, bool) or not isinstance(spent, int) or spent < 0:
            raise ValueError("LEDGER_CORRUPT")
        if not isinstance(jobs, dict):
            raise ValueError("LEDGER_CORRUPT")
        return {
            "spent_cents": spent,
            "jobs": dict(jobs),
        }

    def _save_atomic_0600(self) -> None:
        payload = json.dumps(self._state, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        atomic_write_regular_file(self._path, payload, mode=0o600, parent_mode=0o700)

    def authorize_submission(self, job_key: str, prediction_id: str, estimated_cost_cents: int) -> dict[str, Any]:
        if not isinstance(job_key, str) or not job_key.strip():
            raise ValueError("INVALID_JOB_KEY")
        if not isinstance(prediction_id, str) or not prediction_id.strip():
            raise ValueError("INVALID_PREDICTION_ID")
        if isinstance(estimated_cost_cents, bool) or not isinstance(estimated_cost_cents, int) or estimated_cost_cents < 0:
            raise ValueError("INVALID_ESTIMATED_COST_CENTS")
        existing = self._state["jobs"].get(job_key)
        if isinstance(existing, dict) and str(existing.get("status", "")).lower() in _ACTIVE_JOB_STATES:
            return {
                "allowed": False,
                "reason": "DUPLICATE_INFLIGHT_JOB_BLOCKED",
                "existing_prediction_id": existing.get("prediction_id"),
                "spent_cents": self._state["spent_cents"],
            }
        projected = int(self._state["spent_cents"]) + estimated_cost_cents
        if projected > self._max_cost:
            return {
                "allowed": False,
                "reason": "BUDGET_CAP_EXCEEDED",
                "projected_cents": projected,
                "max_list_cost_cents": self._max_cost,
            }
        self._state["spent_cents"] = projected
        self._state["jobs"][job_key] = {
            "prediction_id": prediction_id,
            "status": "processing",
            "cost_cents": estimated_cost_cents,
        }
        self._save_atomic_0600()
        return {
            "allowed": True,
            "reason": "AUTHORIZED",
            "prediction_id": prediction_id,
            "spent_cents": projected,
        }

    def mark_terminal(self, job_key: str, status: str) -> None:
        if job_key not in self._state["jobs"]:
            raise KeyError(job_key)
        norm = str(status).strip().lower()
        if not norm or norm in _ACTIVE_JOB_STATES:
            raise ValueError("EXPECTED_TERMINAL_STATUS")
        self._state["jobs"][job_key]["status"] = norm
        self._save_atomic_0600()


def _is_within_workspace(candidate: Path, base: Path) -> bool:
    try:
        candidate.relative_to(base)
        return True
    except ValueError:
        return False


def preview_blast_radius(
    argv_steps: Sequence[Sequence[str]],
    workspace_root: Path,
) -> dict[str, Any]:
    """Shell-free (argv-only) CWD-tracking dry-run blast-radius summarizer for Phase-1
    APPROVE_ONCE digests (clean-room adaptation of blast-radius CWD/git -C tracking)."""
    base = Path(workspace_root).resolve()
    cwd = base
    risk_flags: list[str] = []
    resolved_steps: list[dict[str, Any]] = []

    for idx, raw_argv in enumerate(argv_steps):
        argv = [str(tok) for tok in raw_argv]
        if not argv:
            continue
        cmd_name = Path(argv[0]).name
        effective_dir = cwd
        outside_workspace = False

        if argv[0] == "cd":
            if len(argv) < 2 or argv[1].startswith("~"):
                target_dir = Path(os.path.expanduser(argv[1] if len(argv) >= 2 else "~")).resolve()
            else:
                target_dir = (cwd / argv[1]).resolve()
            cwd = target_dir
            effective_dir = cwd
            if not _is_within_workspace(effective_dir, base):
                outside_workspace = True
        elif cmd_name == "git":
            i = 1
            while i < len(argv):
                tok = argv[i]
                if tok == "--":
                    break
                if tok == "-C" and i + 1 < len(argv):
                    effective_dir = (effective_dir / argv[i + 1]).resolve()
                    if not _is_within_workspace(effective_dir, base):
                        outside_workspace = True
                    i += 2
                    continue
                if tok.startswith("-C") and len(tok) > 2:
                    effective_dir = (effective_dir / tok[2:]).resolve()
                    if not _is_within_workspace(effective_dir, base):
                        outside_workspace = True
                    i += 1
                    continue
                if tok in ("--git-dir", "--work-tree") and i + 1 < len(argv):
                    extra_dir = (effective_dir / argv[i + 1]).resolve()
                    if not _is_within_workspace(extra_dir, base):
                        outside_workspace = True
                    i += 2
                    continue
                if tok.startswith(("--git-dir=", "--work-tree=")):
                    extra_val = tok.split("=", 1)[1]
                    extra_dir = (effective_dir / extra_val).resolve()
                    if not _is_within_workspace(extra_dir, base):
                        outside_workspace = True
                i += 1
            if not _is_within_workspace(effective_dir, base):
                outside_workspace = True
        else:
            if not _is_within_workspace(effective_dir, base):
                outside_workspace = True

        if outside_workspace:
            risk_flags.append(f"STEP_{idx}_ESCAPES_WORKSPACE")

        if cmd_name == "git" and any(tok in _DESTRUCTIVE_GIT_FLAGS for tok in argv[1:]):
            risk_flags.append(f"STEP_{idx}_DESTRUCTIVE_GIT")

        resolved_steps.append(
            {
                "index": idx,
                "argv": argv,
                "effective_cwd": str(effective_dir),
                "outside_workspace": outside_workspace,
            }
        )

    return {
        "ok": len(risk_flags) == 0,
        "workspace_root": str(base),
        "step_count": len(resolved_steps),
        "risk_flags": risk_flags,
        "steps": resolved_steps,
    }


def classify_virtual_display_secure_transition(
    step_results: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Detect Android off-screen VirtualDisplay FLAG_SECURE auto-advance transitions
    (SECURE_SURFACE_PROTECTED / empty_or_canvas while main_display_state == 2) without
    waking physical Display 0."""
    for idx, step in enumerate(step_results):
        err = str(step.get("error_code") or step.get("status") or "")
        tree_state = str(step.get("tree_state") or "")
        main_disp = step.get("main_display_state")
        if (
            "SECURE_SURFACE_PROTECTED" in err
            or (
                tree_state == "empty_or_canvas"
                and not isinstance(main_disp, bool)
                and main_disp == 2
                and bool(step.get("secure_flag_suspected", True))
            )
        ):
            return {
                "secure_transition_detected": True,
                "step_index": idx,
                "wake_main_display": False,
                "recovery_action": "COLD_RELAUNCH_WITH_SHORT_CAPTURE_WINDOW_MS_4500_OR_CHROME_CUSTOM_TAB",
            }
    return {
        "secure_transition_detected": False,
        "step_index": None,
        "wake_main_display": False,
        "recovery_action": "NONE",
    }
