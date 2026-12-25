# SPDX-License-Identifier: Apache-2.0
"""ADR-005 two-gate creative/bake-off lease adapter, 0600 idempotent billable job ledger,
shell-free blast-radius previewer, and Android VirtualDisplay FLAG_SECURE classifier.

Clean-room implementation (0 upstream lines copied; MAX_APPROVALS = 1 invariant).
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from core.safe_fs import atomic_write_regular_file, open_regular_write

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

_MAX_LEDGER_BYTES: int = 512 * 1024
_MAX_COST_CENTS: int = (1 << 63) - 1
_DESTRUCTIVE_GIT_FLAGS = frozenset(
    {"--hard", "--force", "-f", "-D", "clean", "--force-with-lease", "--force-if-includes"}
)
_ACTIVE_JOB_STATES = frozenset({"pending", "processing", "queued", "running"})
_EXEC_WRAPPERS = frozenset({"env", "command", "nice", "nohup", "timeout", "sudo", "stdbuf", "ionice", "builtin"})
_SHELL_LAUNCHERS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish"})
_WORKSPACE_PATH_ENV_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "HOME",
        "PWD",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)
_UNSAFE_GIT_ENV_VARS = frozenset(
    {
        "GIT_SSH_COMMAND",
        "GIT_SSH",
        "GIT_EXEC_PATH",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    }
)
_UNSAFE_GIT_CONFIG_KEYS = frozenset(
    {
        "core.sshcommand",
        "core.fsmonitor",
        "core.hookspath",
        "core.pager",
        "core.editor",
        "diff.external",
        "include.path",
    }
)
_SUDO_TWO_TOKEN_OPTS = frozenset(
    {
        "-u",
        "--user",
        "-g",
        "--group",
        "-h",
        "--host",
        "-p",
        "--prompt",
        "-r",
        "--role",
        "-t",
        "--type",
        "-U",
        "--other-user",
        "-C",
        "-T",
    }
)


def _current_euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


def _ensure_safe_parent_dir(parent: Path, dir_mode: int = 0o700) -> None:
    """Create missing parent segments step-by-step using O_DIRECTORY|O_NOFOLLOW, rejecting symlinked ancestors."""
    missing: list[str] = []
    cur = parent
    while not os.path.lexists(cur):
        if cur.parent == cur:
            break
        missing.append(cur.name)
        cur = cur.parent

    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise ValueError("LEDGER_PARENT_INVALID") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("LEDGER_PARENT_INVALID")

    if not missing:
        return

    if os.name == "posix" and os.open in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        cur_fd = os.open(cur, dir_flags)
        try:
            for seg in reversed(missing):
                created = False
                try:
                    os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                try:
                    if created:
                        os.fchmod(next_fd, dir_mode)
                except BaseException:
                    os.close(next_fd)
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
        except OSError as exc:
            raise ValueError("LEDGER_PARENT_INVALID") from exc
        finally:
            os.close(cur_fd)
        return

    walk = cur
    for seg in reversed(missing):
        walk = walk / seg
        try:
            walk.mkdir(mode=dir_mode, exist_ok=False)
        except FileExistsError:
            pass
        wst = os.lstat(walk)
        if stat.S_ISLNK(wst.st_mode) or not stat.S_ISDIR(wst.st_mode):
            raise ValueError("LEDGER_PARENT_INVALID")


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
    if isinstance(requested_stages, (str, bytes)):
        raise ValueError("REQUESTED_STAGES_MUST_BE_SEQUENCE")
    if (
        isinstance(max_list_cost_cents, bool)
        or not isinstance(max_list_cost_cents, int)
        or max_list_cost_cents <= 0
        or max_list_cost_cents > _MAX_COST_CENTS
    ):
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
        if (
            isinstance(max_list_cost_cents, bool)
            or not isinstance(max_list_cost_cents, int)
            or max_list_cost_cents <= 0
            or max_list_cost_cents > _MAX_COST_CENTS
        ):
            raise ValueError("MAX_LIST_COST_CENTS_MUST_BE_POSITIVE_INT")
        self._path = Path(ledger_path)
        self._lock_path = self._path.with_name(f".{self._path.name}.lock")
        self._max_cost = max_list_cost_cents
        self._state = self._load()

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        if fcntl is None or os.name != "posix":
            yield
            return
        _ensure_safe_parent_dir(self._lock_path.parent, dir_mode=0o700)
        lfd = open_regular_write(self._lock_path, mode=0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lfd, fcntl.LOCK_UN)
        finally:
            os.close(lfd)

    def _load(self) -> dict[str, Any]:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(self._path, flags)
        except FileNotFoundError:
            return {"spent_cents": 0, "jobs": {}}
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                raise ValueError("LEDGER_SYMLINK_FORBIDDEN") from exc
            if exc.errno in (errno.EISDIR, errno.ENXIO, errno.ENOTDIR):
                raise ValueError("LEDGER_NOT_REGULAR") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("LEDGER_NOT_REGULAR")
            uid = _current_euid()
            if uid is not None and st.st_uid != uid:
                raise ValueError("LEDGER_OWNER_MISMATCH")
            if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError("LEDGER_PERMISSIONS_TOO_LOOSE")
            if st.st_size > _MAX_LEDGER_BYTES:
                raise ValueError("LEDGER_UNREADABLE_OR_TOO_LARGE")
            chunks: list[bytes] = []
            total = 0
            while total <= _MAX_LEDGER_BYTES:
                chunk = os.read(fd, min(65536, _MAX_LEDGER_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > _MAX_LEDGER_BYTES:
                raise ValueError("LEDGER_UNREADABLE_OR_TOO_LARGE")
            raw = b"".join(chunks)
        finally:
            os.close(fd)

        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("LEDGER_CORRUPT")
        spent = data.get("spent_cents", 0)
        jobs = data.get("jobs", {})
        if isinstance(spent, bool) or not isinstance(spent, int) or spent < 0 or spent > _MAX_COST_CENTS:
            raise ValueError("LEDGER_CORRUPT")
        if not isinstance(jobs, dict):
            raise ValueError("LEDGER_CORRUPT")
        validated_jobs: dict[str, dict[str, Any]] = {}
        for k, v in jobs.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, dict):
                raise ValueError("LEDGER_CORRUPT")
            j_cost = v.get("cost_cents")
            j_status = v.get("status")
            j_pred = v.get("prediction_id")
            if (
                isinstance(j_cost, bool)
                or not isinstance(j_cost, int)
                or j_cost < 0
                or j_cost > _MAX_COST_CENTS
                or not isinstance(j_status, str)
                or not j_status.strip()
                or not isinstance(j_pred, str)
                or not j_pred.strip()
            ):
                raise ValueError("LEDGER_CORRUPT")
            validated_jobs[k.strip()] = {
                "prediction_id": j_pred.strip(),
                "status": j_status.strip(),
                "cost_cents": j_cost,
            }
        return {
            "spent_cents": spent,
            "jobs": validated_jobs,
        }

    def _save_atomic_0600(self) -> None:
        payload = json.dumps(self._state, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        if len(payload) > _MAX_LEDGER_BYTES:
            raise ValueError("LEDGER_TOO_LARGE")
        atomic_write_regular_file(self._path, payload, mode=0o600, parent_mode=0o700)

    def authorize_submission(self, job_key: str, prediction_id: str, estimated_cost_cents: int) -> dict[str, Any]:
        if not isinstance(job_key, str) or not job_key.strip():
            raise ValueError("INVALID_JOB_KEY")
        if not isinstance(prediction_id, str) or not prediction_id.strip():
            raise ValueError("INVALID_PREDICTION_ID")
        if (
            isinstance(estimated_cost_cents, bool)
            or not isinstance(estimated_cost_cents, int)
            or estimated_cost_cents < 0
            or estimated_cost_cents > _MAX_COST_CENTS
        ):
            raise ValueError("INVALID_ESTIMATED_COST_CENTS")
        clean_key = job_key.strip()
        clean_pred = prediction_id.strip()
        with self._locked():
            self._state = self._load()
            existing = self._state["jobs"].get(clean_key)
            if isinstance(existing, dict) and str(existing.get("status", "")).lower() in _ACTIVE_JOB_STATES:
                return {
                    "allowed": False,
                    "reason": "DUPLICATE_INFLIGHT_JOB_BLOCKED",
                    "existing_prediction_id": existing.get("prediction_id"),
                    "spent_cents": self._state["spent_cents"],
                }
            projected = int(self._state["spent_cents"]) + estimated_cost_cents
            if projected > self._max_cost or projected > _MAX_COST_CENTS:
                return {
                    "allowed": False,
                    "reason": "BUDGET_CAP_EXCEEDED",
                    "projected_cents": projected,
                    "max_list_cost_cents": self._max_cost,
                }
            self._state["spent_cents"] = projected
            self._state["jobs"][clean_key] = {
                "prediction_id": clean_pred,
                "status": "processing",
                "cost_cents": estimated_cost_cents,
            }
            self._save_atomic_0600()
            return {
                "allowed": True,
                "reason": "AUTHORIZED",
                "prediction_id": clean_pred,
                "spent_cents": projected,
            }

    def mark_terminal(self, job_key: str, status: str) -> None:
        if not isinstance(job_key, str) or not job_key.strip():
            raise ValueError("INVALID_JOB_KEY")
        if not isinstance(status, str):
            raise ValueError("EXPECTED_TERMINAL_STATUS")
        clean_key = job_key.strip()
        norm = status.strip().lower()
        if not norm or norm in _ACTIVE_JOB_STATES:
            raise ValueError("EXPECTED_TERMINAL_STATUS")
        with self._locked():
            self._state = self._load()
            if clean_key not in self._state["jobs"]:
                raise KeyError(clean_key)
            self._state["jobs"][clean_key]["status"] = norm
            self._save_atomic_0600()


def _is_within_workspace(candidate: Path, base: Path) -> bool:
    try:
        candidate.relative_to(base)
        return True
    except ValueError:
        return False


def _resolve_path_token(raw_tok: str, current_dir: Path) -> Path:
    expanded = os.path.expanduser(raw_tok)
    p = Path(expanded)
    return p.resolve() if p.is_absolute() else (current_dir / p).resolve()


def _check_env_assignment(token: str, effective_dir: Path, base: Path) -> tuple[bool, bool]:
    """Return (escaped_workspace, unsafe_git_config) for a KEY=VALUE assignment."""
    key, _, val = token.partition("=")
    if key in _UNSAFE_GIT_ENV_VARS:
        return False, True
    if key not in _WORKSPACE_PATH_ENV_VARS:
        return False, False
    if not val.strip():
        return True, False
    if key == "GIT_ALTERNATE_OBJECT_DIRECTORIES":
        parts = val.split(os.pathsep)
        for seg in parts:
            if not seg.strip() or not _is_within_workspace(_resolve_path_token(seg, effective_dir), base):
                return True, False
        return False, False
    resolved = _resolve_path_token(val, effective_dir)
    return (not _is_within_workspace(resolved, base)), False


def _unwrap_exec_wrappers(
    argv: list[str],
    effective_dir: Path,
    base: Path,
) -> tuple[list[str], Path, bool, bool, bool]:
    """Unwrap env/command/nice/nohup/timeout/sudo/stdbuf/ionice/builtin wrappers.

    Returns (inner_argv, effective_dir, escaped_workspace, wrapper_shell_risk, unsafe_git_config).
    """
    rem = list(argv)
    escaped = False
    shell_risk = False
    unsafe_git_cfg = False
    max_hops = 16
    hops = 0

    while rem and hops < max_hops:
        hops += 1
        # Leading KEY=VALUE assignments
        if "=" in rem[0] and rem[0].split("=", 1)[0].isidentifier():
            env_esc, env_git_cfg = _check_env_assignment(rem[0], effective_dir, base)
            escaped = escaped or env_esc
            unsafe_git_cfg = unsafe_git_cfg or env_git_cfg
            rem = rem[1:]
            continue

        head = Path(rem[0]).name
        if head not in _EXEC_WRAPPERS:
            break

        if head == "env":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-C", "--chdir"):
                    if j + 1 >= len(rem) or not rem[j + 1].strip():
                        escaped = True
                        j += 1
                    else:
                        effective_dir = _resolve_path_token(rem[j + 1], effective_dir)
                        if not _is_within_workspace(effective_dir, base):
                            escaped = True
                        j += 2
                    continue
                if tok.startswith("--chdir="):
                    val = tok.split("=", 1)[1]
                    if not val.strip():
                        escaped = True
                    else:
                        effective_dir = _resolve_path_token(val, effective_dir)
                        if not _is_within_workspace(effective_dir, base):
                            escaped = True
                    j += 1
                    continue
                if tok in ("-S", "--split-string") or tok.startswith("--split-string=") or tok.startswith("-S"):
                    shell_risk = True
                    j += 2 if tok in ("-S", "--split-string") else 1
                    continue
                if tok in ("-u", "--unset"):
                    j += 2
                    continue
                if tok.startswith("--"):
                    j += 1
                    continue
                if tok.startswith("-") and len(tok) > 1:
                    # Parse combined short flags for S, C, u
                    consumed_next = False
                    for c_idx, ch in enumerate(tok[1:]):
                        if ch == "S":
                            shell_risk = True
                            break
                        if ch == "C":
                            rem_val = tok[1 + c_idx + 1 :]
                            if rem_val:
                                if not rem_val.strip():
                                    escaped = True
                                else:
                                    effective_dir = _resolve_path_token(rem_val, effective_dir)
                                    if not _is_within_workspace(effective_dir, base):
                                        escaped = True
                            else:
                                if j + 1 >= len(rem) or not rem[j + 1].strip():
                                    escaped = True
                                else:
                                    effective_dir = _resolve_path_token(rem[j + 1], effective_dir)
                                    if not _is_within_workspace(effective_dir, base):
                                        escaped = True
                                    consumed_next = True
                            break
                        if ch == "u":
                            rem_val = tok[1 + c_idx + 1 :]
                            if not rem_val and j + 1 < len(rem):
                                consumed_next = True
                            break
                    j += 2 if consumed_next else 1
                    continue
                if tok == "-":
                    j += 1
                    continue
                if "=" in tok and tok.split("=", 1)[0].isidentifier():
                    env_esc, env_git_cfg = _check_env_assignment(tok, effective_dir, base)
                    escaped = escaped or env_esc
                    unsafe_git_cfg = unsafe_git_cfg or env_git_cfg
                    j += 1
                    continue
                break
            rem = rem[j:]
            continue

        if head == "sudo":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-D", "--chdir"):
                    if j + 1 >= len(rem) or not rem[j + 1].strip():
                        escaped = True
                        j += 1
                    else:
                        effective_dir = _resolve_path_token(rem[j + 1], effective_dir)
                        if not _is_within_workspace(effective_dir, base):
                            escaped = True
                        j += 2
                    continue
                if tok.startswith("-D") and len(tok) > 2:
                    val = tok[2:]
                    if not val.strip():
                        escaped = True
                    else:
                        effective_dir = _resolve_path_token(val, effective_dir)
                        if not _is_within_workspace(effective_dir, base):
                            escaped = True
                    j += 1
                    continue
                if tok.startswith("--chdir="):
                    val = tok.split("=", 1)[1]
                    if not val.strip():
                        escaped = True
                    else:
                        effective_dir = _resolve_path_token(val, effective_dir)
                        if not _is_within_workspace(effective_dir, base):
                            escaped = True
                    j += 1
                    continue
                if tok in ("-R", "--chroot"):
                    if j + 1 >= len(rem) or not rem[j + 1].strip():
                        escaped = True
                        j += 1
                    else:
                        chroot_dir = _resolve_path_token(rem[j + 1], effective_dir)
                        if not _is_within_workspace(chroot_dir, base):
                            escaped = True
                        j += 2
                    continue
                if tok.startswith("-R") and len(tok) > 2:
                    val = tok[2:]
                    if not val.strip() or not _is_within_workspace(_resolve_path_token(val, effective_dir), base):
                        escaped = True
                    j += 1
                    continue
                if tok.startswith("--chroot="):
                    val = tok.split("=", 1)[1]
                    if not val.strip() or not _is_within_workspace(_resolve_path_token(val, effective_dir), base):
                        escaped = True
                    j += 1
                    continue
                if tok in _SUDO_TWO_TOKEN_OPTS:
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                if "=" in tok and tok.split("=", 1)[0].isidentifier():
                    env_esc, env_git_cfg = _check_env_assignment(tok, effective_dir, base)
                    escaped = escaped or env_esc
                    unsafe_git_cfg = unsafe_git_cfg or env_git_cfg
                    j += 1
                    continue
                break
            rem = rem[j:]
            continue

        if head == "timeout":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-k", "--kill-after", "-s", "--signal"):
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                break
            if j < len(rem):
                j += 1  # skip DURATION positional argument
            rem = rem[j:]
            continue

        if head == "nice":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-n", "--adjustment"):
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                break
            rem = rem[j:]
            continue

        if head == "stdbuf":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-i", "-o", "-e", "--input", "--output", "--error"):
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                break
            rem = rem[j:]
            continue

        if head == "ionice":
            j = 1
            while j < len(rem):
                tok = rem[j]
                if tok == "--":
                    j += 1
                    break
                if tok in ("-c", "-n", "-p", "-P", "-u", "--class", "--classdata"):
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                break
            rem = rem[j:]
            continue

        # command, builtin, nohup
        j = 1
        while j < len(rem):
            tok = rem[j]
            if tok == "--":
                j += 1
                break
            if tok.startswith("-"):
                j += 1
                continue
            break
        rem = rem[j:]

    # Fail closed if wrapper nesting exceeded max_hops
    if rem and (
        ("=" in rem[0] and rem[0].split("=", 1)[0].isidentifier())
        or Path(rem[0]).name in _EXEC_WRAPPERS
    ):
        escaped = True
        shell_risk = True

    return rem, effective_dir, escaped, shell_risk, unsafe_git_cfg


def _is_shell_c_invocation(rem: list[str]) -> bool:
    if not rem:
        return False
    if Path(rem[0]).name not in _SHELL_LAUNCHERS:
        return False
    for tok in rem[1:]:
        if tok == "--":
            break
        if tok in ("-c", "--command") or tok.startswith("--command="):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            return True
    return False


def preview_blast_radius(
    argv_steps: Sequence[Sequence[str]],
    workspace_root: Path,
) -> dict[str, Any]:
    """Shell-free (argv-only) CWD-tracking dry-run blast-radius summarizer for Phase-1
    APPROVE_ONCE digests (clean-room adaptation of blast-radius CWD/git -C tracking)."""
    if isinstance(argv_steps, (str, bytes)):
        raise ValueError("ARGV_STEPS_MUST_BE_SEQUENCE")
    base = Path(workspace_root).resolve()
    cwd = base
    cwd_unknown = False
    risk_flags: list[str] = []
    resolved_steps: list[dict[str, Any]] = []

    for idx, raw_argv in enumerate(argv_steps):
        if isinstance(raw_argv, (str, bytes)):
            raise ValueError("ARGV_STEP_MUST_BE_SEQUENCE")
        argv = [str(tok) for tok in raw_argv]
        if not argv:
            continue

        rem, effective_dir, wrapper_escaped, wrapper_shell_risk, wrapper_git_cfg = _unwrap_exec_wrappers(argv, cwd, base)
        outside_workspace = cwd_unknown or wrapper_escaped or not _is_within_workspace(effective_dir, base)
        destructive_git = False
        unsafe_git_config = wrapper_git_cfg
        shell_launcher = wrapper_shell_risk or _is_shell_c_invocation(rem)

        if rem:
            cmd_name = Path(rem[0]).name
            if cmd_name == "cd":
                j = 1
                while j < len(rem):
                    tok = rem[j]
                    if tok == "--":
                        j += 1
                        break
                    if tok != "-" and tok.startswith("-") and not tok.startswith("--") and set(tok[1:]).issubset({"L", "P", "e", "@"}):
                        j += 1
                        continue
                    break
                pos = rem[j:]
                if not pos:
                    target_dir = Path(os.path.expanduser("~")).resolve()
                    cwd = target_dir
                    effective_dir = cwd
                    cwd_unknown = False
                    if not _is_within_workspace(effective_dir, base):
                        outside_workspace = True
                elif pos[0] == "-":
                    cwd_unknown = True
                    outside_workspace = True
                else:
                    expanded = os.path.expanduser(pos[0])
                    if cwd_unknown and not Path(expanded).is_absolute():
                        cwd_unknown = True
                        outside_workspace = True
                    else:
                        target_dir = _resolve_path_token(pos[0], effective_dir)
                        cwd = target_dir
                        effective_dir = cwd
                        cwd_unknown = False
                        if not _is_within_workspace(effective_dir, base):
                            outside_workspace = True
            elif cmd_name == "git":
                subcmd: str | None = None
                subcmd_args: list[str] = []
                i = 1
                while i < len(rem):
                    tok = rem[i]
                    if subcmd is not None:
                        subcmd_args.append(tok)
                        i += 1
                        continue
                    if tok == "--":
                        i += 1
                        continue
                    if tok == "-C":
                        if i + 1 >= len(rem) or not rem[i + 1].strip():
                            outside_workspace = True
                            i += 1
                        else:
                            effective_dir = _resolve_path_token(rem[i + 1], effective_dir)
                            if not _is_within_workspace(effective_dir, base):
                                outside_workspace = True
                            i += 2
                        continue
                    if tok.startswith("-C") and len(tok) > 2:
                        val = tok[2:]
                        if not val.strip():
                            outside_workspace = True
                        else:
                            effective_dir = _resolve_path_token(val, effective_dir)
                            if not _is_within_workspace(effective_dir, base):
                                outside_workspace = True
                        i += 1
                        continue
                    if tok in ("--git-dir", "--work-tree"):
                        if i + 1 >= len(rem) or not rem[i + 1].strip():
                            outside_workspace = True
                            i += 1
                        else:
                            extra_dir = _resolve_path_token(rem[i + 1], effective_dir)
                            if not _is_within_workspace(extra_dir, base):
                                outside_workspace = True
                            i += 2
                        continue
                    if tok.startswith(("--git-dir=", "--work-tree=")):
                        extra_val = tok.split("=", 1)[1]
                        if not extra_val.strip():
                            outside_workspace = True
                        else:
                            extra_dir = _resolve_path_token(extra_val, effective_dir)
                            if not _is_within_workspace(extra_dir, base):
                                outside_workspace = True
                        i += 1
                        continue
                    if tok in ("--exec-path", "--config-env"):
                        unsafe_git_config = True
                        i += 2 if i + 1 < len(rem) else 1
                        continue
                    if tok.startswith(("--exec-path=", "--config-env=")):
                        unsafe_git_config = True
                        i += 1
                        continue
                    if tok in ("--namespace", "--super-prefix"):
                        i += 2 if i + 1 < len(rem) else 1
                        continue
                    if tok.startswith(("--namespace=", "--super-prefix=")):
                        i += 1
                        continue
                    if tok in ("-c", "--config") or (tok.startswith("-c") and len(tok) > 2) or tok.startswith("--config="):
                        if tok in ("-c", "--config"):
                            if i + 1 >= len(rem):
                                unsafe_git_config = True
                                i += 1
                                continue
                            kv = rem[i + 1]
                            i += 2
                        elif tok.startswith("--config="):
                            kv = tok.split("=", 1)[1]
                            i += 1
                        else:
                            kv = tok[2:]
                            i += 1
                        cfg_key, has_eq, cfg_val = kv.partition("=")
                        cfg_key_low = cfg_key.strip().lower()
                        if not cfg_key_low:
                            unsafe_git_config = True
                        elif cfg_key_low == "core.worktree":
                            if not has_eq or not cfg_val.strip():
                                outside_workspace = True
                            else:
                                wt_dir = _resolve_path_token(cfg_val, effective_dir)
                                if not _is_within_workspace(wt_dir, base):
                                    outside_workspace = True
                        elif cfg_key_low.startswith("alias."):
                            unsafe_git_config = True
                            if cfg_val.lstrip().startswith("!"):
                                destructive_git = True
                        elif (
                            cfg_key_low in _UNSAFE_GIT_CONFIG_KEYS
                            or cfg_key_low.startswith("includeif.")
                            or (cfg_key_low.startswith("credential.") and cfg_key_low.endswith("helper"))
                        ):
                            unsafe_git_config = True
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                    subcmd = tok.lower()
                    i += 1

                if subcmd == "clean":
                    destructive_git = True

                after_dd = False
                for tok in subcmd_args:
                    if tok == "--" and not after_dd:
                        after_dd = True
                        continue
                    if after_dd:
                        if subcmd == "push" and (tok.startswith("+") or tok.startswith(":")):
                            destructive_git = True
                        continue
                    if tok in _DESTRUCTIVE_GIT_FLAGS or tok.startswith("--force-with-lease="):
                        destructive_git = True
                    elif subcmd in ("push", "branch") and tok == "--delete":
                        destructive_git = True
                    elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                        if "f" in tok[1:] or "D" in tok[1:] or (subcmd == "push" and "d" in tok[1:]):
                            destructive_git = True
                    elif subcmd == "push" and not tok.startswith("-") and (tok.startswith("+") or tok.startswith(":")):
                        destructive_git = True

        if outside_workspace:
            risk_flags.append(f"STEP_{idx}_ESCAPES_WORKSPACE")
        if destructive_git:
            risk_flags.append(f"STEP_{idx}_DESTRUCTIVE_GIT")
        if unsafe_git_config:
            risk_flags.append(f"STEP_{idx}_UNSAFE_GIT_CONFIG")
        if shell_launcher:
            risk_flags.append(f"STEP_{idx}_SHELL_LAUNCHER")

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
        err_code = str(step.get("error_code") or "")
        status_val = str(step.get("status") or "")
        tree_state = str(step.get("tree_state") or "")
        main_disp = step.get("main_display_state")
        if (
            "SECURE_SURFACE_PROTECTED" in err_code
            or "SECURE_SURFACE_PROTECTED" in status_val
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
