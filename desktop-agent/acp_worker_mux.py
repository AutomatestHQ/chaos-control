"""Zero-port NDJSON JSON-RPC stdio multiplexer for ACP/app-server workers (CC-W2, #126/#125).

Drives ``opencode acp``, ``codex app-server`` and ``gemini --acp`` over subprocess pipes only
(no TCP listener, no sockets). Permission and elicitation requests are resolved against the
active BatchLease without ever prompting (MAX_APPROVALS = 1): in-lease requests auto-approve,
out-of-lease requests park as AWAITING_UPFRONT_SEAL, child sessions are held to the
permission subset in core/permission_subset.py, and sandbox denials are never retried
unsandboxed. Large binary/base64 payloads are spilled to content-addressed 0600 blobs so every
JSONL log line stays under 32 KiB. The transport is injectable so tests use a fake process.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.permission_subset import (  # noqa: E402
    PermissionEscalation,
    assert_child_subset,
    effective_child_perms,
    path_inside_roots,
    split_tool_call_id,
)
from core.rfc8785 import canonicalize  # noqa: E402
from core.safe_fs import atomic_write_regular_file, open_regular_write  # noqa: E402

MAX_APPROVALS = 1
AWAITING_UPFRONT_SEAL = "AWAITING_UPFRONT_SEAL"
LEASE_DIGEST_STALE = "LEASE_DIGEST_STALE"
UNSANDBOXED_RETRY_FORBIDDEN = "UNSANDBOXED_RETRY_FORBIDDEN"
SECRET_FIELD_REFUSED = "SECRET_FIELD_REFUSED"
WORKER_TIMEOUT = "WORKER_TIMEOUT"
WORKER_EXITED = "WORKER_EXITED"
WORKER_PROTOCOL_ERROR = "WORKER_PROTOCOL_ERROR"
GEMINI_EXIT_CODES = {
    41: "GEMINI_AUTH_FAILED",
    42: "GEMINI_INPUT_ERROR",
    44: "GEMINI_SANDBOX_ERROR",
    52: "GEMINI_CONFIG_ERROR",
    53: "GEMINI_TURN_LIMIT_EXCEEDED",
}
LOG_LINE_MAX = 32 * 1024
BLOB_THRESHOLD = 4 * 1024
MAX_FRAME_BYTES = 16 * 1024 * 1024
_SECRET_HINTS = ("password", "passwd", "secret", "token", "api_key", "apikey", "credential", "otp", "pin")


class WorkerError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class WorkerProfile:
    name: str
    argv: tuple[str, ...]
    dialect: str  # "acp" or "codex"


PROFILES = {
    "opencode": WorkerProfile("opencode", ("opencode", "acp"), "acp"),
    "codex": WorkerProfile("codex", ("codex", "app-server"), "codex"),
    "gemini": WorkerProfile("gemini", ("gemini", "--acp"), "acp"),
}
_METHODS = {
    "acp": {"new": "session/new", "load": "session/load", "prompt": "session/prompt"},
    "codex": {"new": "thread/start", "load": "thread/resume", "prompt": "turn/start"},
}
_CODEX_APPROVALS = {
    "item/commandExecution/requestApproval": "execute",
    "execCommandApproval": "execute",
    "item/fileChange/requestApproval": "edit",
    "applyPatchApproval": "edit",
}


@dataclass(frozen=True)
class BatchLease:
    lease_id: str
    scope: frozenset[str]
    allowed_roots: tuple[str, ...]
    hard_deny: frozenset[str] = frozenset()
    child_scope: frozenset[str] | None = None
    network: bool = False
    elicitation: bool = False

    def digest(self) -> str:
        body = {
            "lease_id": self.lease_id,
            "scope": sorted(self.scope),
            "allowed_roots": sorted(str(Path(r).resolve()) for r in self.allowed_roots),
            "hard_deny": sorted(self.hard_deny),
            "child_scope": None if self.child_scope is None else sorted(self.child_scope),
            "network": self.network,
            "elicitation": self.elicitation,
        }
        return hashlib.sha256(canonicalize(body)).hexdigest()


def map_exit_code(profile: str, returncode: int | None) -> str | None:
    if returncode is None or returncode == 0:
        return None
    if profile == "gemini" and returncode in GEMINI_EXIT_CODES:
        return GEMINI_EXIT_CODES[returncode]
    return WORKER_EXITED


class Transport(Protocol):
    def send(self, line: bytes) -> None: ...
    def read_line(self, timeout: float) -> bytes | None: ...
    def close_stdin(self) -> None: ...
    def wait(self, timeout: float) -> int | None: ...
    def kill(self) -> None: ...


class SubprocessTransport:
    """Pipes-only transport. Spawned through a SandboxProfileRunner (never unsandboxed)."""

    def __init__(self, proc: Any, *, workspace_lock: Any = None, retry: Any = None) -> None:
        self.proc = proc
        self._workspace_lock = workspace_lock
        self._retry = retry
        self._started = time.monotonic()
        self._q: queue.Queue[bytes | None] = queue.Queue(maxsize=1024)
        self._reader = threading.Thread(target=self._pump, name="acp-stdout", daemon=True)
        self._reader.start()

    @classmethod
    def spawn(cls, profile: WorkerProfile, sandbox: Any, *, cwd: str | None = None, env: dict | None = None) -> "SubprocessTransport":
        from core.lsp_worker_lifecycle import LspWorkspaceLock, StdioWorkerRetry, lsp_launch_env

        data_dir = Path(cwd) if cwd else Path.cwd()
        lock = LspWorkspaceLock(data_dir / ".chaos-lsp-data")
        acquired = lock.acquire(blocking=False)
        if not acquired.get("ok"):
            raise RuntimeError(str(acquired.get("error_code") or "WORKSPACE_LOCK_BUSY"))
        launch_env = lsp_launch_env(env)
        retry = StdioWorkerRetry()
        try:
            proc = sandbox.spawn(
                list(profile.argv),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=cwd,
                env=launch_env,
            )
        except Exception:
            retry.mark_failure()
            lock.release()
            raise
        retry.mark_healthy()
        return cls(proc, workspace_lock=lock, retry=retry)

    def _pump(self) -> None:
        try:
            while True:
                line = self.proc.stdout.readline(MAX_FRAME_BYTES)
                if not line:
                    break
                self._q.put(line)
        finally:
            self._q.put(None)

    def send(self, line: bytes) -> None:
        self.proc.stdin.write(line)
        self.proc.stdin.flush()

    def read_line(self, timeout: float) -> bytes | None:
        try:
            return self._q.get(timeout=max(0.0, timeout))
        except queue.Empty:
            raise TimeoutError from None

    def close_stdin(self) -> None:
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass

    def wait(self, timeout: float) -> int | None:
        try:
            rc = self.proc.wait(timeout=timeout)
            if self._retry is not None:
                self._retry.mark_healthy()
            return rc
        except subprocess.TimeoutExpired:
            return None

    def kill(self) -> None:
        from core.lsp_worker_lifecycle import wait_after_exit

        try:
            wait_after_exit(self.proc, terminate=self.proc.kill)
        except Exception:
            try:
                self.proc.kill()
            except OSError:
                pass
        if self._workspace_lock is not None:
            try:
                self._workspace_lock.release()
            except Exception:
                pass


@dataclass
class ParkedRequest:
    request_id: Any
    method: str
    reason: str
    tool: str | None = None


@dataclass
class _State:
    session_id: str | None = None
    thread_id: str | None = None
    status: str = "IDLE"
    pid: int | None = None
    telemetry: list[dict[str, Any]] = field(default_factory=list)
    parked: list[ParkedRequest] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    approvals: int = 0


class BlobSpiller:
    """Content-addressed blob store (sha256 filename, 0600) for oversized payloads."""

    def __init__(self, blob_dir: str | os.PathLike[str], threshold: int = BLOB_THRESHOLD) -> None:
        self.blob_dir = Path(blob_dir)
        self.threshold = int(threshold)

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        target = self.blob_dir / f"{digest}.blob"
        if not target.exists():
            atomic_write_regular_file(target, data, 0o600, parent_mode=0o700)
        return digest

    def spill(self, value: Any) -> Any:
        if isinstance(value, str):
            raw = value.encode("utf-8")
            if len(raw) > self.threshold:
                return {"$blob": self.put(raw), "bytes": len(raw)}
            return value
        if isinstance(value, dict):
            return {k: self.spill(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.spill(v) for v in value]
        return value


class AcpWorkerMux:
    def __init__(
        self,
        profile: WorkerProfile | str,
        transport: Transport,
        lease: BatchLease,
        *,
        log_path: str | os.PathLike[str],
        blob_dir: str | os.PathLike[str],
        timeout_s: float = 30.0,
        teardown_timeout_s: float = 2.0,
    ) -> None:
        self.profile = PROFILES[profile] if isinstance(profile, str) else profile
        self.transport = transport
        self._lease = lease
        self.timeout_s = float(timeout_s)
        self.teardown_timeout_s = float(teardown_timeout_s)
        self.log_path = Path(log_path)
        self.spiller = BlobSpiller(blob_dir)
        self.state = _State()
        self._next_id = 0
        self._responses: dict[Any, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ---- lease -------------------------------------------------------------------------------
    @property
    def lease(self) -> BatchLease:
        return self._lease

    def rotate_lease(self, lease: BatchLease) -> str:
        self._lease = lease
        return lease.digest()

    def _check_digest(self, lease_digest: str | None) -> None:
        if not lease_digest or lease_digest != self._lease.digest():
            self.state.errors.append(LEASE_DIGEST_STALE)
            raise WorkerError(LEASE_DIGEST_STALE, "turn continuation must carry the active lease digest")

    # ---- logging -----------------------------------------------------------------------------
    def _log(self, direction: str, msg: Any) -> None:
        entry = {"ts": round(time.time(), 3), "dir": direction, "msg": self.spiller.spill(msg)}
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(line) + 1 >= LOG_LINE_MAX:
            raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
            entry["msg"] = {"$blob": self.spiller.put(raw), "bytes": len(raw)}
            line = json.dumps(entry, separators=(",", ":")).encode("utf-8")
        self.log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = open_regular_write(self.log_path, 0o600, os.O_APPEND)
        try:
            os.write(fd, line + b"\n")
        finally:
            os.close(fd)

    # ---- wire --------------------------------------------------------------------------------
    def _send(self, msg: dict[str, Any]) -> None:
        msg = {"jsonrpc": "2.0", **msg}
        self._log("out", msg)
        self.transport.send(json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n")

    def _request(self, method: str, params: dict[str, Any]) -> Any:
        with self._lock:
            self._next_id += 1
            rid = self._next_id
        self._send({"id": rid, "method": method, "params": params})
        return rid

    def _respond(self, rid: Any, result: dict[str, Any]) -> None:
        self._send({"id": rid, "result": result})

    def _await(self, rid: Any) -> dict[str, Any]:
        deadline = time.monotonic() + self.timeout_s
        while rid not in self._responses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkerError(WORKER_TIMEOUT, f"no response for request {rid}")
            try:
                line = self.transport.read_line(remaining)
            except TimeoutError:
                raise WorkerError(WORKER_TIMEOUT, f"no response for request {rid}") from None
            if line is None:
                rc = self.transport.wait(self.teardown_timeout_s)
                code = map_exit_code(self.profile.name, rc) or WORKER_EXITED
                self.state.errors.append(code)
                raise WorkerError(code, f"worker exited (rc={rc})")
            self._handle_line(line)
        resp = self._responses.pop(rid)
        if "error" in resp:
            err = resp.get("error") or {}
            raise WorkerError(WORKER_PROTOCOL_ERROR, str(err.get("message") or "error response")[:200])
        return resp.get("result") or {}

    def _handle_line(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            self.state.telemetry.append({"kind": "malformed_frame", "bytes": len(line)})
            return
        if not isinstance(msg, dict):
            return
        self._log("in", msg)
        method = msg.get("method")
        if method is None and "id" in msg:
            self._responses[msg["id"]] = msg
        elif method is not None and "id" in msg:
            self._handle_request(msg)
        elif method is not None:
            self._handle_notification(str(method), msg.get("params") or {})

    # ---- notifications / telemetry -----------------------------------------------------------
    def _meta_events(self, meta: Any) -> None:
        if not isinstance(meta, dict):
            return
        flat: dict[str, Any] = {}
        for k, v in meta.items():
            if isinstance(v, dict) and k in ("opencode", "codex", "gemini"):
                flat.update(v)
            else:
                flat[k.split("/")[-1]] = v
        child = flat.get("childSessionId") or flat.get("child_session_id")
        if child:
            self.state.telemetry.append({"kind": "child_session", "childSessionId": str(child)})
        if "compaction" in flat:
            self.state.telemetry.append({"kind": "compaction", "detail": flat.get("compaction")})
        if "retry" in flat:
            self.state.telemetry.append({"kind": "retry", "detail": flat.get("retry")})

    def _handle_notification(self, method: str, params: dict[str, Any]) -> None:
        self._meta_events(params.get("_meta"))
        if method == "session/update":
            upd = params.get("update") or {}
            self._meta_events(upd.get("_meta"))
            kind = upd.get("sessionUpdate")
            if kind in ("agent_message_chunk", "tool_call", "tool_call_update"):
                ev: dict[str, Any] = {"kind": kind}
                for key in ("toolCallId", "status", "kind", "title"):
                    if key in upd:
                        ev[key] = upd[key]
                content = upd.get("content")
                if kind == "agent_message_chunk" and isinstance(content, dict) and content.get("type") == "text":
                    ev["text"] = str(content.get("text", ""))[:4096]
                self.state.telemetry.append(ev)
            return
        codex_map = {
            "item/agentMessage/delta": "agent_message_chunk",
            "item/started": "tool_call",
            "item/completed": "tool_call_update",
            "thread/compacted": "compaction",
        }
        if method in codex_map:
            self.state.telemetry.append({"kind": codex_map[method]})
        elif method == "error" and params.get("willRetry"):
            self.state.telemetry.append({"kind": "retry", "detail": "willRetry"})

    # ---- requests (permission / elicitation) -------------------------------------------------
    def _handle_request(self, msg: dict[str, Any]) -> None:
        rid, method, params = msg["id"], str(msg["method"]), msg.get("params") or {}
        if method == "session/request_permission":
            self._resolve_acp_permission(rid, params)
        elif method in _CODEX_APPROVALS:
            self._resolve_codex_approval(rid, method, params)
        elif method in ("elicitation/create", "mcpServer/elicitation/request"):
            self._resolve_elicitation(rid, method, params)
        else:
            self._send({"id": rid, "error": {"code": -32601, "message": "method not supported by host"}})

    def _park(self, rid: Any, method: str, reason: str, tool: str | None) -> None:
        self.state.parked.append(ParkedRequest(rid, method, reason, tool))
        self.state.status = AWAITING_UPFRONT_SEAL

    def _decide(self, tool: str, paths: list[str], tool_call_id: str, meta: Any, raw_input: Any) -> tuple[str, str]:
        """Return (decision, reason): decision in approve|reject|park. Never prompts."""
        lease = self._lease
        raw = raw_input if isinstance(raw_input, dict) else {}
        meta = meta if isinstance(meta, dict) else {}
        if (
            raw.get("sandbox_permissions") == "require_escalated"
            or raw.get("with_escalated_permissions") is True
            or meta.get("retryUnsandboxed") is True
            or meta.get("sandbox") == "bypass"
        ):
            self.state.errors.append(UNSANDBOXED_RETRY_FORBIDDEN)
            return "reject", UNSANDBOXED_RETRY_FORBIDDEN
        child, _ = split_tool_call_id(tool_call_id)
        if child is None:
            opencode_meta = meta.get("opencode") if isinstance(meta.get("opencode"), dict) else {}
            child = opencode_meta.get("childSessionId") or meta.get("opencode/childSessionId")
        if child:
            perms = effective_child_perms(
                lease.scope,
                lease.child_scope if lease.child_scope is not None else lease.scope,
                lease.hard_deny,
                allowed_roots=lease.allowed_roots,
            )
            try:
                for p in paths or [None]:
                    assert_child_subset({"toolCallId": tool_call_id, "tool": tool, "path": p}, perms)
            except PermissionEscalation as exc:
                self.state.errors.append(exc.code)
                return "reject", exc.code
            return "approve", "child-in-subset"
        if tool in lease.hard_deny or tool not in lease.scope:
            return "park", "tool-outside-lease"
        if any(not path_inside_roots(p, lease.allowed_roots) for p in paths):
            return "park", "path-outside-lease"
        return "approve", "in-lease"

    def _resolve_acp_permission(self, rid: Any, params: dict[str, Any]) -> None:
        tc = params.get("toolCall") or {}
        tool = str(tc.get("kind") or "other")
        paths = [str(loc["path"]) for loc in tc.get("locations") or [] if isinstance(loc, dict) and loc.get("path")]
        decision, reason = self._decide(tool, paths, str(tc.get("toolCallId") or ""), params.get("_meta") or tc.get("_meta"), tc.get("rawInput"))
        options = params.get("options") or []

        def pick(kinds: tuple[str, ...]) -> dict[str, Any]:
            for kind in kinds:
                for opt in options:
                    if isinstance(opt, dict) and opt.get("kind") == kind and opt.get("optionId"):
                        return {"outcome": {"outcome": "selected", "optionId": opt["optionId"]}}
            return {"outcome": {"outcome": "cancelled"}}

        if decision == "approve":
            self.state.approvals += 1
            self._respond(rid, pick(("allow_once",)))
            return
        if decision == "park":
            self._park(rid, "session/request_permission", reason, tool)
            self._respond(rid, {"outcome": {"outcome": "cancelled"}})
            return
        self._respond(rid, pick(("reject_once", "reject_always")))

    def _resolve_codex_approval(self, rid: Any, method: str, params: dict[str, Any]) -> None:
        tool = _CODEX_APPROVALS[method]
        paths = [str(params["cwd"])] if params.get("cwd") else []
        call_id = str(params.get("itemId") or params.get("callId") or "")
        decision, reason = self._decide(tool, paths, call_id, params.get("_meta"), params)
        if decision == "approve":
            self.state.approvals += 1
            self._respond(rid, {"decision": "accept"})
            return
        if decision == "park":
            self._park(rid, method, reason, tool)
        self._respond(rid, {"decision": "decline"})

    def _resolve_elicitation(self, rid: Any, method: str, params: dict[str, Any]) -> None:
        schema = params.get("requestedSchema") or {}
        props = schema.get("properties") or {}
        for name, spec in props.items():
            spec = spec if isinstance(spec, dict) else {}
            low = str(name).lower()
            if spec.get("format") == "password" or spec.get("writeOnly") or any(h in low for h in _SECRET_HINTS):
                self.state.errors.append(SECRET_FIELD_REFUSED)
                self._respond(rid, {"action": "decline"})
                return
        if not self._lease.elicitation:
            self._park(rid, method, "elicitation-outside-lease", None)
            self._respond(rid, {"action": "decline"})
            return
        content: dict[str, Any] = {}
        for name, spec in props.items():
            if isinstance(spec, dict) and "default" in spec:
                content[name] = spec["default"]
        missing = [r for r in schema.get("required") or [] if r not in content]
        if missing:
            self._park(rid, method, "elicitation-needs-owner-input", None)
            self._respond(rid, {"action": "decline"})
            return
        self.state.approvals += 1
        self._respond(rid, {"action": "accept", "content": content})

    # ---- lifecycle ---------------------------------------------------------------------------
    def start(self, cwd: str, *, resume_id: str | None = None) -> str:
        init = {"protocolVersion": 1, "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}}
        if self.profile.dialect == "codex":
            init = {"clientInfo": {"name": "chaos-control", "version": "1"}}
        self._await(self._request("initialize", init))
        methods = _METHODS[self.profile.dialect]
        meta = {"chaoscontrol/leaseDigest": self._lease.digest()}
        if self.profile.dialect == "codex":
            params: dict[str, Any] = {"cwd": cwd, "_meta": meta}
            if resume_id:
                params["threadId"] = resume_id
            res = self._await(self._request(methods["load" if resume_id else "new"], params))
            thread = res.get("thread") if isinstance(res.get("thread"), dict) else {}
            self.state.thread_id = str(thread.get("id") or res.get("threadId") or resume_id or "")
            self.state.session_id = self.state.thread_id
        else:
            params = {"cwd": cwd, "mcpServers": [], "_meta": meta}
            if resume_id:
                params["sessionId"] = resume_id
            res = self._await(self._request(methods["load" if resume_id else "new"], params))
            self.state.session_id = str(res.get("sessionId") or resume_id or "")
        if not self.state.session_id:
            raise WorkerError(WORKER_PROTOCOL_ERROR, "worker returned no session id")
        proc = getattr(self.transport, "proc", None)
        pid = getattr(proc, "pid", None)
        self.state.pid = int(pid) if isinstance(pid, int) and pid > 1 else None
        self.state.status = "ACTIVE"
        return self.state.session_id

    def prompt(self, text: str, *, lease_digest: str | None) -> dict[str, Any]:
        """Send a turn continuation; it must carry the active lease SHA-256 digest."""
        self._check_digest(lease_digest)
        if self.state.status == AWAITING_UPFRONT_SEAL:
            raise WorkerError(AWAITING_UPFRONT_SEAL, "parked requests need an upfront seal before continuing")
        meta = {"chaoscontrol/leaseDigest": lease_digest}
        if self.profile.dialect == "codex":
            params = {"threadId": self.state.thread_id, "input": [{"type": "text", "text": text}], "_meta": meta}
        else:
            params = {"sessionId": self.state.session_id, "prompt": [{"type": "text", "text": text}], "_meta": meta}
        return self._await(self._request(_METHODS[self.profile.dialect]["prompt"], params))

    def retry_unsandboxed(self, *_: Any, **__: Any) -> None:
        self.state.errors.append(UNSANDBOXED_RETRY_FORBIDDEN)
        raise WorkerError(UNSANDBOXED_RETRY_FORBIDDEN, "sandbox denials are never retried unsandboxed")

    def teardown(self) -> int | None:
        if self.profile.dialect == "codex" and self.state.thread_id:
            try:
                self._request("thread/unsubscribe", {"threadId": self.state.thread_id})
            except (OSError, ValueError):
                pass
        self.transport.close_stdin()
        rc = self.transport.wait(self.teardown_timeout_s)
        if rc is None:
            self.transport.kill()
            rc = self.transport.wait(self.teardown_timeout_s)
        self.state.status = "CLOSED"
        return rc


def spawn_mux(
    profile_name: str,
    sandbox: Any,
    lease: BatchLease,
    *,
    cwd: str,
    log_path: str,
    blob_dir: str,
    transport_factory: Callable[..., Transport] | None = None,
) -> AcpWorkerMux:
    """Create a mux whose worker is always launched through the sandbox runner."""
    profile = PROFILES[profile_name]
    factory = transport_factory or SubprocessTransport.spawn
    transport = factory(profile, sandbox, cwd=cwd)
    return AcpWorkerMux(profile, transport, lease, log_path=log_path, blob_dir=blob_dir)


__all__: Sequence[str] = (
    "AcpWorkerMux",
    "BatchLease",
    "BlobSpiller",
    "PROFILES",
    "SubprocessTransport",
    "WorkerError",
    "WorkerProfile",
    "map_exit_code",
    "spawn_mux",
)
