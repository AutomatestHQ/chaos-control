"""Workspace-confined, lease-gated host GPU job broker for ChaosControl desktop agent.

Bridges verified `ChaosEnvelope v3` (`EXECUTE_SILENTLY` + `CampaignApprovalLease`) GPU training
and batch workloads to the host's `gpusched` FIFO queue (when installed) or an isolated
`start_new_session=True` `nice -n 10` background process group with `0600` file-backed logs
so RPC pipes never block `chaos-desk-exec`.

Invariants enforced before dispatch:
  1. `script_path` and `cwd` resolve strictly inside `allowed_workspace_roots` (symlinks refused).
  2. Non-empty regular `ROLLBACK.md` exists in the job directory (`ROLLBACK_REQUIRED`).
  3. `1 <= vram_mib <= VRAM_BUDGET_MIB` (`4,740 MiB`) and `gpu_readiness()` thermal state is not
     `PAUSE_THERMAL` or `ABORT_THERMAL`.
  4. `shell=False` execution with allowlisted runner (`bash` or `python3`) and zero control characters.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from core.safe_fs import atomic_write_regular_file, read_regular_file

VRAM_BUDGET_MIB = 4740
ALLOWED_RUNNERS = frozenset({"bash", "python3"})
_SAFE_JOB_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _import_sibling(mod_name: str, filename: str) -> Any:
    try:
        return __import__(mod_name)
    except ImportError:
        import importlib.util

        path = Path(__file__).resolve().parent / filename
        spec = importlib.util.spec_from_file_location(mod_name, path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def _validate_clean_token(raw: Any, label: str, *, max_len: int = 512) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > max_len:
        raise ValueError(f"Invalid {label}")
    for ch in raw:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValueError(f"Control character forbidden in {label}")
    return raw


def _confine_in_roots(raw_path: str | Path, roots: Sequence[Path]) -> tuple[Path, Path]:
    ignore_mod = _import_sibling("ignore_guard", "ignore_guard.py")
    raw_str = _validate_clean_token(str(raw_path), "path", max_len=1024)
    p = Path(raw_str)
    if p.is_symlink():
        raise PermissionError("SYMLINK_FORBIDDEN")
    for root in roots:
        resolved_root = Path(root).expanduser().resolve()
        cand = p if p.is_absolute() else (resolved_root / p)
        if cand.is_symlink():
            raise PermissionError("SYMLINK_FORBIDDEN")
        decision = ignore_mod.confine_realpath(resolved_root, cand)
        if decision.get("ok"):
            return Path(decision["path"]), resolved_root
    raise PermissionError("PATH_OUTSIDE_WORKSPACE")


def _find_gpusched_binary(which_fn: Callable[[str], str | None] = shutil.which, home: Path | None = None) -> str | None:
    found = which_fn("gpusched")
    if found:
        return found
    base_home = home or Path.home()
    for rel in (".local/bin/gpusched", "ai/rog-watch/bin/gpusched"):
        cand = base_home / rel
        if cand.is_file() and not cand.is_symlink() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class GpuJobBroker:
    """Confined host GPU job broker (`submit`, `status`, `cancel`)."""

    def __init__(
        self,
        allowed_workspace_roots: Sequence[str | Path],
        *,
        popen_fn: Callable[..., Any] = subprocess.Popen,
        run_fn: Callable[..., Any] = subprocess.run,
        which_fn: Callable[[str], str | None] = shutil.which,
        killpg_fn: Callable[[int, int], None] = os.killpg,
        getpgid_fn: Callable[[int], int] = os.getpgid,
        pid_alive_fn: Callable[[int], bool] = _pid_alive,
        home_dir: Path | None = None,
    ) -> None:
        if not allowed_workspace_roots:
            raise ValueError("allowed_workspace_roots must not be empty")
        self.allowed_roots = tuple(Path(r).expanduser().resolve() for r in allowed_workspace_roots)
        self._popen = popen_fn
        self._run = run_fn
        self._which = which_fn
        self._killpg = killpg_fn
        self._getpgid = getpgid_fn
        self._pid_alive = pid_alive_fn
        self._home = home_dir

    def _jobs_state_dir(self, root: Path) -> Path:
        d = root / ".chaos-gpu-jobs"
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        return d

    def submit(
        self,
        *,
        script_path: str,
        job_name: str = "gpu-job",
        runner: str = "bash",
        args: Sequence[str] = (),
        cwd: str | None = None,
        vram_mib: int = 4096,
        pause_resident_llm: bool = False,
        prefer_gpusched: bool = True,
        status_rel_path: str | None = None,
        telemetry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_name = _validate_clean_token(job_name, "job_name", max_len=64)
        if not _SAFE_JOB_NAME_RE.fullmatch(clean_name):
            return {"ok": False, "error_code": "GPU_JOB_INVALID_NAME", "spawned": False}

        clean_runner = _validate_clean_token(runner, "runner", max_len=32).strip().lower()
        if clean_runner not in ALLOWED_RUNNERS:
            return {"ok": False, "error_code": "GPU_RUNNER_FORBIDDEN", "spawned": False}

        if isinstance(vram_mib, bool) or not isinstance(vram_mib, int) or not (1 <= vram_mib <= VRAM_BUDGET_MIB):
            return {
                "ok": False,
                "error_code": "VRAM_BUDGET_EXCEEDED",
                "vram_mib": vram_mib,
                "vram_budget_mib": VRAM_BUDGET_MIB,
                "spawned": False,
            }

        if not isinstance(args, (list, tuple)) or len(args) > 32:
            return {"ok": False, "error_code": "GPU_JOB_ARGS_INVALID", "spawned": False}
        clean_args: list[str] = []
        try:
            for idx, item in enumerate(args):
                clean_args.append(_validate_clean_token(item, f"args[{idx}]", max_len=512))
        except ValueError as exc:
            return {"ok": False, "error_code": "GPU_JOB_ARGS_INVALID", "error": str(exc), "spawned": False}

        try:
            confined_script, matched_root = _confine_in_roots(script_path, self.allowed_roots)
        except (PermissionError, ValueError) as exc:
            return {"ok": False, "error_code": "GPU_JOB_PATH_ESCAPE", "error": str(exc), "spawned": False}

        if not confined_script.is_file() or confined_script.is_symlink():
            return {"ok": False, "error_code": "GPU_SCRIPT_NOT_FOUND", "spawned": False}

        job_dir = confined_script.parent
        if cwd is not None:
            try:
                confined_cwd, _ = _confine_in_roots(cwd, (matched_root,))
            except (PermissionError, ValueError) as exc:
                return {"ok": False, "error_code": "GPU_JOB_PATH_ESCAPE", "error": str(exc), "spawned": False}
            if not confined_cwd.is_dir() or confined_cwd.is_symlink():
                return {"ok": False, "error_code": "GPU_CWD_INVALID", "spawned": False}
        else:
            confined_cwd = job_dir

        rollback_candidates = (job_dir / "ROLLBACK.md", confined_cwd / "ROLLBACK.md")
        has_rollback = False
        for rb in rollback_candidates:
            if rb.is_file() and not rb.is_symlink():
                rb_bytes = read_regular_file(rb, limit=4096, missing_ok=True)
                if rb_bytes and len(rb_bytes.strip()) > 0:
                    has_rollback = True
                    break
        if not has_rollback:
            return {"ok": False, "error_code": "ROLLBACK_REQUIRED", "spawned": False}

        status_file: Path | None = None
        if status_rel_path:
            try:
                status_file, _ = _confine_in_roots(status_rel_path, (matched_root,))
            except (PermissionError, ValueError) as exc:
                return {"ok": False, "error_code": "GPU_JOB_PATH_ESCAPE", "error": str(exc), "spawned": False}

        ready_mod = _import_sibling("gpu_readiness", "gpu_readiness.py")
        ready = ready_mod.gpu_readiness(telemetry=telemetry)
        if ready.get("thermal_state") == "ABORT_THERMAL":
            return {"ok": False, "error_code": "ABORT_THERMAL", "readiness": ready, "spawned": False}
        if ready.get("thermal_state") == "PAUSE_THERMAL":
            return {"ok": False, "error_code": "PAUSE_THERMAL", "readiness": ready, "spawned": False}
        used_mib = int(ready.get("vram_used_mib") or 0)
        if telemetry is not None and not pause_resident_llm and (used_mib + vram_mib > VRAM_BUDGET_MIB):
            return {
                "ok": False,
                "error_code": "VRAM_BUDGET_EXCEEDED",
                "peak_vram_mib": used_mib + vram_mib,
                "vram_budget_mib": VRAM_BUDGET_MIB,
                "spawned": False,
            }

        runner_bin = self._which(clean_runner) or clean_runner
        job_id = f"{clean_name}-{int(time.time())}-{secrets.token_hex(3)}"
        state_dir = self._jobs_state_dir(matched_root)
        log_path = state_dir / f"{job_id}.log"
        rec_path = state_dir / f"{job_id}.json"

        gpusched_bin = _find_gpusched_binary(self._which, home=self._home) if prefer_gpusched else None
        if gpusched_bin is not None:
            sched_argv = [
                gpusched_bin,
                "submit",
                "--name",
                clean_name,
                "--device",
                "gpu",
                "--vram",
                str(vram_mib),
                "--",
                runner_bin,
                str(confined_script),
                *clean_args,
            ]
            proc_res = self._run(
                sched_argv,
                cwd=str(confined_cwd),
                shell=False,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            if proc_res.returncode == 0:
                sched_id = (proc_res.stdout or "").strip().splitlines()[-1].strip() if (proc_res.stdout or "").strip() else job_id
                record = {
                    "job_id": job_id,
                    "job_name": clean_name,
                    "backend": "gpusched",
                    "gpusched_id": sched_id,
                    "script_path": str(confined_script),
                    "cwd": str(confined_cwd),
                    "vram_mib": vram_mib,
                    "status_path": str(status_file) if status_file else "",
                    "submitted_at": time.time(),
                }
                atomic_write_regular_file(rec_path, json.dumps(record, indent=2).encode("utf-8"), mode=0o600)
                return {
                    "ok": True,
                    "cmd": "desktop.gpu_job",
                    "action": "submit",
                    "spawned": True,
                    "backend": "gpusched",
                    "job_id": job_id,
                    "gpusched_id": sched_id,
                    "vram_mib": vram_mib,
                }

        nice_bin = self._which("nice")
        exec_argv = (
            [nice_bin, "-n", "10", runner_bin, str(confined_script), *clean_args]
            if nice_bin
            else [runner_bin, str(confined_script), *clean_args]
        )
        env = dict(os.environ)
        env["DISABLE_TELEMETRY"] = "true"
        env["DO_NOT_TRACK"] = "1"
        env["OMP_NUM_THREADS"] = "7"

        log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(log_fd, "wb") as log_fh:
                log_fd = -1
                proc = self._popen(
                    exec_argv,
                    cwd=str(confined_cwd),
                    env=env,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                )
        finally:
            if log_fd >= 0:
                os.close(log_fd)

        try:
            pgid = int(self._getpgid(proc.pid))
        except OSError:
            pgid = int(proc.pid)

        record = {
            "job_id": job_id,
            "job_name": clean_name,
            "backend": "detached_session",
            "pid": int(proc.pid),
            "pgid": pgid,
            "script_path": str(confined_script),
            "cwd": str(confined_cwd),
            "log_path": str(log_path),
            "status_path": str(status_file) if status_file else "",
            "vram_mib": vram_mib,
            "submitted_at": time.time(),
        }
        atomic_write_regular_file(rec_path, json.dumps(record, indent=2).encode("utf-8"), mode=0o600)
        return {
            "ok": True,
            "cmd": "desktop.gpu_job",
            "action": "submit",
            "spawned": True,
            "backend": "detached_session",
            "job_id": job_id,
            "pid": int(proc.pid),
            "pgid": pgid,
            "log_path": str(log_path.relative_to(matched_root)),
            "vram_mib": vram_mib,
        }

    def _load_record(self, job_id: str) -> tuple[dict[str, Any], Path, Path] | None:
        clean_id = _validate_clean_token(job_id, "job_id", max_len=64)
        if not _SAFE_JOB_ID_RE.fullmatch(clean_id):
            raise ValueError("Invalid job_id")
        for root in self.allowed_roots:
            rec_path = root / ".chaos-gpu-jobs" / f"{clean_id}.json"
            if rec_path.is_file() and not rec_path.is_symlink():
                raw = read_regular_file(rec_path, limit=65536, missing_ok=True)
                if raw:
                    return json.loads(raw.decode("utf-8")), rec_path, root
        return None

    def status(self, *, job_id: str) -> dict[str, Any]:
        try:
            loaded = self._load_record(job_id)
        except ValueError:
            return {"ok": False, "cmd": "desktop.gpu_job_status", "error_code": "GPU_JOB_ID_INVALID"}
        if loaded is None:
            return {"ok": False, "cmd": "desktop.gpu_job_status", "error_code": "GPU_JOB_NOT_FOUND"}
        rec, _rec_path, root = loaded
        backend = str(rec.get("backend") or "detached_session")
        running = False
        if backend == "detached_session":
            running = self._pid_alive(int(rec.get("pid") or 0))
        elif backend == "gpusched":
            gpusched_bin = _find_gpusched_binary(self._which, home=self._home)
            if gpusched_bin:
                res = self._run([gpusched_bin, "list", "--json"], shell=False, capture_output=True, text=True, timeout=5.0, check=False)
                running = str(rec.get("gpusched_id") or "") in (res.stdout or "")

        status_excerpt = ""
        sp_raw = str(rec.get("status_path") or "")
        if sp_raw:
            sp = Path(sp_raw)
            if sp.is_file() and not sp.is_symlink() and (sp == root or root in sp.parents):
                sb = read_regular_file(sp, limit=8192, missing_ok=True)
                if sb:
                    status_excerpt = sb.decode("utf-8", errors="replace")[:4096]

        log_tail = ""
        lp_raw = str(rec.get("log_path") or "")
        if lp_raw:
            lp = Path(lp_raw)
            if lp.is_file() and not lp.is_symlink() and (lp == root or root in lp.parents):
                lb = read_regular_file(lp, limit=131072, missing_ok=True)
                if lb:
                    log_tail = lb.decode("utf-8", errors="replace")[-4096:]

        return {
            "ok": True,
            "cmd": "desktop.gpu_job_status",
            "phase0_readonly": True,
            "mutating": False,
            "job_id": rec["job_id"],
            "job_name": rec.get("job_name", ""),
            "backend": backend,
            "running": running,
            "status_excerpt": status_excerpt,
            "log_tail": log_tail,
        }

    def cancel(self, *, job_id: str) -> dict[str, Any]:
        try:
            loaded = self._load_record(job_id)
        except ValueError:
            return {"ok": False, "cmd": "desktop.gpu_job", "error_code": "GPU_JOB_ID_INVALID"}
        if loaded is None:
            return {"ok": False, "cmd": "desktop.gpu_job", "error_code": "GPU_JOB_NOT_FOUND"}
        rec, _rec_path, _root = loaded
        backend = str(rec.get("backend") or "detached_session")
        if backend == "gpusched":
            gpusched_bin = _find_gpusched_binary(self._which, home=self._home)
            if gpusched_bin and rec.get("gpusched_id"):
                res = self._run(
                    [gpusched_bin, "cancel", str(rec["gpusched_id"])],
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
                return {"ok": res.returncode == 0, "cmd": "desktop.gpu_job", "action": "cancel", "job_id": rec["job_id"]}
        pgid = int(rec.get("pgid") or rec.get("pid") or 0)
        if pgid > 1:
            try:
                self._killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        return {"ok": True, "cmd": "desktop.gpu_job", "action": "cancel", "job_id": rec["job_id"], "pgid": pgid}
