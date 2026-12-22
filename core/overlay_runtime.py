"""Local overlay runtime for Terminal HUD fields and fail-closed handlers.

State stays under a 0700 directory. Symlinks, oversized files, and missing
transport pins fail closed. No cloud upload and no remote tunnel.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import threading
import time
from pathlib import Path
from typing import Any

ENV_OVERLAY_DIR = "CHAOS_CONTROL_OVERLAY_DIR"
ENV_WORKSPACE = "CHAOS_CONTROL_OVERLAY_WORKSPACE"
TRANSPORT_MTLS = "mtls-1.3-spki"
MAX_PREVIEW_CHARS = 2000
MAX_STATE_BYTES = 16_384
MAX_ID_CHARS = 64
MAX_MEMFS_CHARS = 8000
MAX_SNAPSHOT_FILES = 64
MAX_SNAPSHOT_FILE_BYTES = 65_536
LOOP_REPEAT_LIMIT = 8
OVERLAY_CMDS = frozenset(
    {
        "subordinate.cancel",
        "workspace.shadow_restore",
        "memfs.recompile",
        "otel.loop_halt",
    }
)

_LOCK = threading.Lock()


def overlay_dir(env: dict[str, str] | None = None) -> Path:
    source = env if env is not None else os.environ
    raw = str(source.get(ENV_OVERLAY_DIR) or "").strip()
    if raw:
        return Path(raw)
    return Path.home() / ".chaos-control" / "overlay"


def _overlay_usable(env: dict[str, str] | None = None) -> bool:
    root = overlay_dir(env)
    try:
        return not root.is_symlink()
    except OSError:
        return False


def workspace_root(env: dict[str, str] | None = None) -> Path | None:
    source = env if env is not None else os.environ
    raw = str(source.get(ENV_WORKSPACE) or "").strip()
    if not raw:
        try:
            path = Path.cwd()
        except OSError:
            return None
    else:
        path = Path(raw)
    if path.is_symlink() or not path.is_dir():
        return None
    return path


def _state_path(env: dict[str, str] | None = None) -> Path:
    return overlay_dir(env) / "state.json"


def _sanitize_id(raw: object) -> str:
    text = str(raw or "").strip()
    out = []
    for ch in text:
        if ch.isalnum() or ch in "._:-":
            out.append(ch)
        if len(out) >= MAX_ID_CHARS:
            break
    return "".join(out)


_PERSONAL_PATH_RE = None


def _personal_path_re():
    global _PERSONAL_PATH_RE
    if _PERSONAL_PATH_RE is None:
        import re

        _PERSONAL_PATH_RE = re.compile(r"(?:/home/|/media/|/Users/|/root/|~/|\$HOME/)[^\s]*")
    return _PERSONAL_PATH_RE


def _redact(text: str) -> str:
    try:
        from core.learning_engine import _INLINE_KV_SECRET_RE, scrub_sensitive_telemetry

        cleaned = scrub_sensitive_telemetry(text)
        text = cleaned if isinstance(cleaned, str) else ""
        text = _INLINE_KV_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    except Exception:
        pass
    text = _personal_path_re().sub("[REDACTED_PATH]", text)
    lowered = text.lower()
    if (
        "private key" in lowered
        or "bearer " in lowered
        or "api_key" in lowered
        or "password=" in lowered
        or "passwd=" in lowered
        or re.search(r"\b(password|passwd|passcode)\b", lowered)
        or "/home/" in lowered
        or "/media/" in lowered
        or "/users/" in lowered
        or "/root/" in lowered
        or "~/" in lowered
        or "$home/" in lowered
    ):
        return "[REDACTED]"
    return text


def _cap(text: str, limit: int = MAX_PREVIEW_CHARS) -> str:
    cleaned = _redact(str(text or ""))
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit]


def _empty_state() -> dict[str, Any]:
    return {
        "diff_state": {"added": 0, "changed": 0, "removed": 0, "preview": "", "recovery_note": ""},
        "children": {},
        "parent_session_id": "",
        "snapshot_id": "",
        "memfs": {
            "used_chars": 0,
            "max_chars": MAX_MEMFS_CHARS,
            "stale": False,
            "recompile_needed": False,
            "blocks": [],
        },
        "otel": {
            "llm_calls": 0,
            "tool_calls": 0,
            "cost_milli_usd": 0,
            "loop_warning": False,
            "halted": False,
            "last_tool": "",
            "repeat": 0,
        },
    }


def _read_state(env: dict[str, str] | None = None) -> dict[str, Any]:
    path = _state_path(env)
    base = _empty_state()
    try:
        if not _overlay_usable(env) or path.is_symlink() or not path.is_file():
            return base
        size = path.stat().st_size
        if size <= 0 or size > MAX_STATE_BYTES:
            return base
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            raw = os.read(fd, MAX_STATE_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_STATE_BYTES:
            return base
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            return base
    except (OSError, UnicodeError, json.JSONDecodeError):
        return base
    for key in ("diff_state", "memfs", "otel"):
        value = parsed.get(key)
        if isinstance(value, dict) and isinstance(base[key], dict):
            base[key].update(value)
    children = parsed.get("children")
    if isinstance(children, dict):
        base["children"] = children
    base["parent_session_id"] = _sanitize_id(parsed.get("parent_session_id"))
    base["snapshot_id"] = _sanitize_id(parsed.get("snapshot_id"))
    return base


def _write_state(state: dict[str, Any], env: dict[str, str] | None = None) -> bool:
    root = overlay_dir(env)
    path = _state_path(env)
    try:
        if not _overlay_usable(env) or root.is_symlink() or path.is_symlink():
            return False
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        body = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(body) > MAX_STATE_BYTES:
            return False
        tmp = root / f".state.{os.getpid()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            os.write(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _mutate(fn, env: dict[str, str] | None = None) -> dict[str, Any]:
    with _LOCK:
        state = _read_state(env)
        fn(state)
        _write_state(state, env)
        return state


def note_diff(
    *,
    added: int = 0,
    changed: int = 0,
    removed: int = 0,
    preview: str = "",
    recovery_note: str = "",
    env: dict[str, str] | None = None,
) -> None:
    def _fn(state: dict[str, Any]) -> None:
        state["diff_state"] = {
            "added": max(0, int(added)),
            "changed": max(0, int(changed)),
            "removed": max(0, int(removed)),
            "preview": _cap(preview),
            "recovery_note": _cap(recovery_note),
        }

    _mutate(_fn, env)


def note_tool(cmd: str, env: dict[str, str] | None = None) -> None:
    safe = _sanitize_id(cmd) or "tool"

    def _fn(state: dict[str, Any]) -> None:
        otel = state["otel"]
        otel["tool_calls"] = int(otel.get("tool_calls", 0)) + 1
        if otel.get("last_tool") == safe:
            otel["repeat"] = int(otel.get("repeat", 0)) + 1
        else:
            otel["last_tool"] = safe
            otel["repeat"] = 1
        if int(otel.get("repeat", 0)) >= LOOP_REPEAT_LIMIT:
            otel["loop_warning"] = True

    _mutate(_fn, env)


def note_llm(*, cost_milli_usd: int = 0, env: dict[str, str] | None = None) -> None:
    def _fn(state: dict[str, Any]) -> None:
        otel = state["otel"]
        otel["llm_calls"] = int(otel.get("llm_calls", 0)) + 1
        otel["cost_milli_usd"] = int(otel.get("cost_milli_usd", 0)) + max(0, int(cost_milli_usd))

    _mutate(_fn, env)


def register_child(
    child_id: str,
    *,
    pid: int | None = None,
    parent_session_id: str = "",
    env: dict[str, str] | None = None,
) -> None:
    cid = _sanitize_id(child_id)
    if not cid:
        return

    def _fn(state: dict[str, Any]) -> None:
        children = state["children"]
        if not isinstance(children, dict):
            children = {}
            state["children"] = children
        children[cid] = {"pid": int(pid) if isinstance(pid, int) and pid > 1 else 0, "alive": True}
        parent = _sanitize_id(parent_session_id)
        if parent:
            state["parent_session_id"] = parent

    _mutate(_fn, env)


def put_memfs(text: str, env: dict[str, str] | None = None) -> None:
    block = _cap(text, MAX_MEMFS_CHARS)

    def _fn(state: dict[str, Any]) -> None:
        memfs = state["memfs"]
        blocks = memfs.get("blocks")
        if not isinstance(blocks, list):
            blocks = []
        blocks.append(block)
        used = sum(len(str(item)) for item in blocks)
        max_chars = int(memfs.get("max_chars") or MAX_MEMFS_CHARS)
        while blocks and used > max_chars:
            used -= len(str(blocks.pop(0)))
        memfs["blocks"] = blocks
        memfs["used_chars"] = used
        memfs["max_chars"] = max_chars
        memfs["stale"] = True
        memfs["recompile_needed"] = True

    _mutate(_fn, env)


def _snapshot_dir(snapshot_id: str, env: dict[str, str] | None = None) -> Path:
    return overlay_dir(env) / "shadow" / snapshot_id


def capture_shadow(env: dict[str, str] | None = None) -> str:
    if not _overlay_usable(env):
        return ""
    root = workspace_root(env)
    if root is None:
        return ""
    digest = hashlib.sha256()
    files: list[tuple[str, bytes]] = []
    try:
        for path in sorted(root.rglob("*")):
            if len(files) >= MAX_SNAPSHOT_FILES:
                break
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel.startswith(".git/") or "/.git/" in f"/{rel}/":
                continue
            data = path.read_bytes()
            if len(data) > MAX_SNAPSHOT_FILE_BYTES:
                continue
            files.append((rel, data))
            digest.update(rel.encode("utf-8"))
            digest.update(data)
    except OSError:
        return ""
    snapshot_id = "snap-" + digest.hexdigest()[:16]
    dest = _snapshot_dir(snapshot_id, env)
    try:
        if dest.exists() and dest.is_symlink():
            return ""
        dest.mkdir(parents=True, mode=0o700, exist_ok=True)
        for rel, data in files:
            target = dest / rel
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            if target.is_symlink():
                return ""
            target.write_bytes(data)
    except OSError:
        return ""

    def _fn(state: dict[str, Any]) -> None:
        state["snapshot_id"] = snapshot_id

    _mutate(_fn, env)
    return snapshot_id


def hud_fields(*, preview_limit: int = MAX_PREVIEW_CHARS, env: dict[str, str] | None = None) -> dict[str, Any]:
    state = _read_state(env)
    diff = state["diff_state"] if isinstance(state.get("diff_state"), dict) else {}
    memfs = state["memfs"] if isinstance(state.get("memfs"), dict) else {}
    otel = state["otel"] if isinstance(state.get("otel"), dict) else {}
    children = state.get("children") if isinstance(state.get("children"), dict) else {}
    child_id = ""
    for cid, meta in children.items():
        if isinstance(meta, dict) and meta.get("alive"):
            child_id = _sanitize_id(cid)
            break
    snapshot_id = _sanitize_id(state.get("snapshot_id"))
    stored_preview = str(diff.get("preview") or "")
    stored_note = str(diff.get("recovery_note") or "")
    stored_visible = (
        int(diff.get("added") or 0) > 0
        or int(diff.get("changed") or 0) > 0
        or int(diff.get("removed") or 0) > 0
        or bool(stored_preview)
        or bool(stored_note)
    )
    live_diff = None if stored_visible else _live_workspace_diff(env)
    if isinstance(live_diff, dict):
        diff = live_diff
    if not snapshot_id and workspace_root(env) is not None:
        snapshot_id = _sanitize_id(capture_shadow(env))
        state = _read_state(env)
    fields: dict[str, Any] = {
        "diff_state": {
            "added": max(0, int(diff.get("added") or 0)),
            "changed": max(0, int(diff.get("changed") or 0)),
            "removed": max(0, int(diff.get("removed") or 0)),
            "preview": _cap(str(diff.get("preview") or ""), preview_limit),
            "recovery_note": _cap(str(diff.get("recovery_note") or ""), preview_limit),
        },
        "memfs": {
            "used_chars": max(0, int(memfs.get("used_chars") or 0)),
            "max_chars": max(0, int(memfs.get("max_chars") or MAX_MEMFS_CHARS)),
            "stale": bool(memfs.get("stale")),
            "recompile_needed": bool(memfs.get("recompile_needed")),
        },
        "otel": {
            "llm_calls": max(0, int(otel.get("llm_calls") or 0)),
            "tool_calls": max(0, int(otel.get("tool_calls") or 0)),
            "cost_milli_usd": max(0, int(otel.get("cost_milli_usd") or 0)),
            "loop_warning": bool(otel.get("loop_warning") or otel.get("halted")),
        },
    }
    if child_id or snapshot_id:
        fields["subordinate"] = {
            "child_id": child_id,
            "parent_session_id": _sanitize_id(state.get("parent_session_id")),
            "snapshot_id": snapshot_id,
            "action_capability": True,
        }
    return fields


def loop_halted(env: dict[str, str] | None = None) -> bool:
    state = _read_state(env)
    otel = state.get("otel")
    return bool(isinstance(otel, dict) and otel.get("halted"))


def _require_transport(step: dict[str, Any]) -> str | None:
    transport = str(step.get("transport") or "").strip()
    if transport != TRANSPORT_MTLS:
        return "TRANSPORT_PIN_REQUIRED"
    if step.get("cloud_key_upload") is True or step.get("remote_tunnel") is True:
        return "OVERLAY_EGRESS_FORBIDDEN"
    return None


def _workspace_files(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    try:
        for path in sorted(root.rglob("*")):
            if len(files) >= MAX_SNAPSHOT_FILES:
                break
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel.startswith(".git/") or "/.git/" in f"/{rel}/":
                continue
            data = path.read_bytes()
            if len(data) > MAX_SNAPSHOT_FILE_BYTES:
                continue
            files[rel] = data
    except OSError:
        return {}
    return files


def _live_workspace_diff(env: dict[str, str] | None = None) -> dict[str, Any] | None:
    root = workspace_root(env)
    if root is None:
        return None
    current = _workspace_files(root)
    state = _read_state(env)
    snapshot_id = _sanitize_id(state.get("snapshot_id"))
    previous: dict[str, bytes] = {}
    if snapshot_id:
        src = _snapshot_dir(snapshot_id, env)
        if src.is_dir() and not src.is_symlink():
            previous = _workspace_files(src)
    added = sorted(name for name in current if name not in previous)
    removed = sorted(name for name in previous if name not in current)
    changed = sorted(name for name in current if name in previous and current[name] != previous[name])
    preview_parts = [f"+{name}" for name in added] + [f"~{name}" for name in changed] + [f"-{name}" for name in removed]
    return {
        "added": len(added),
        "changed": len(changed),
        "removed": len(removed),
        "preview": _cap(" ".join(preview_parts)),
        "recovery_note": "",
    }


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat.rfind(")")
        if rparen != -1 and len(stat) > rparen + 2 and stat[rparen + 2] == "Z":
            return False
    except OSError:
        pass
    return True


def _stop_pid(pid: int) -> bool:
    if not _pid_alive(pid):
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return not _pid_alive(pid)
    deadline = time.monotonic() + 0.4
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return not _pid_alive(pid)
    deadline = time.monotonic() + 0.4
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _pid_alive(pid)


def handle_overlay_step(step: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    cmd = str(step.get("cmd") or step.get("op") or "").strip()
    denied = _require_transport(step)
    if denied:
        return {"ok": False, "cmd": cmd, "error_code": denied}
    if not _overlay_usable(env):
        return {"ok": False, "cmd": cmd, "error_code": "SYMLINK_REFUSED"}
    if cmd == "subordinate.cancel":
        return _cancel_child(step, env)
    if cmd == "workspace.shadow_restore":
        return _restore_shadow(step, env)
    if cmd == "memfs.recompile":
        return _recompile(env)
    if cmd == "otel.loop_halt":
        return _halt(env)
    return {"ok": False, "cmd": cmd, "error_code": "OVERLAY_OP_UNKNOWN"}


def _cancel_child(step: dict[str, Any], env: dict[str, str] | None) -> dict[str, Any]:
    if step.get("parent_stop") is True:
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "PARENT_STOP_FORBIDDEN"}
    child_id = _sanitize_id(step.get("child_id"))
    parent = _sanitize_id(step.get("parent_session_id"))
    state = _read_state(env)
    if parent and state.get("parent_session_id") and parent != state.get("parent_session_id"):
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "PARENT_SESSION_MISMATCH"}
    children = state.get("children") if isinstance(state.get("children"), dict) else {}
    meta = children.get(child_id) if child_id else None
    if not isinstance(meta, dict) or not meta.get("alive"):
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "CHILD_NOT_FOUND"}
    pid = int(meta.get("pid") or 0)
    if pid == os.getpid() or pid == os.getppid():
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "PARENT_STOP_FORBIDDEN"}
    if pid <= 1:
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "CHILD_PID_UNAVAILABLE"}
    if not _stop_pid(pid):
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "CHILD_CANCEL_FAILED"}

    def _fn(cur: dict[str, Any]) -> None:
        kids = cur.get("children")
        if isinstance(kids, dict) and child_id in kids and isinstance(kids[child_id], dict):
            kids[child_id]["alive"] = False

    _mutate(_fn, env)
    if _pid_alive(pid):
        return {"ok": False, "cmd": "subordinate.cancel", "error_code": "CHILD_CANCEL_FAILED"}
    return {
        "ok": True,
        "cmd": "subordinate.cancel",
        "child_id": child_id,
        "parent_session_id": _sanitize_id(state.get("parent_session_id")),
        "parent_alive": True,
        "child_stopped": True,
    }


def _restore_shadow(step: dict[str, Any], env: dict[str, str] | None) -> dict[str, Any]:
    snapshot_id = _sanitize_id(step.get("snapshot_id"))
    root = workspace_root(env)
    overlay = overlay_dir(env)
    src = _snapshot_dir(snapshot_id, env) if snapshot_id else None
    if not _overlay_usable(env) or overlay.is_symlink():
        return {"ok": False, "cmd": "workspace.shadow_restore", "error_code": "SYMLINK_REFUSED"}
    if root is None or src is None or src.is_symlink() or not src.is_dir():
        return {"ok": False, "cmd": "workspace.shadow_restore", "error_code": "SNAPSHOT_UNAVAILABLE"}
    restored = 0
    digest = hashlib.sha256()
    try:
        for path in sorted(src.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(src)
            target = root / rel
            cursor = target
            refused = False
            while True:
                if cursor.is_symlink():
                    refused = True
                    break
                if cursor == root or cursor.parent == cursor:
                    break
                cursor = cursor.parent
            if refused or root not in target.parents and target != root:
                return {"ok": False, "cmd": "workspace.shadow_restore", "error_code": "SYMLINK_REFUSED"}
            target.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            target.write_bytes(data)
            digest.update(rel.as_posix().encode("utf-8"))
            digest.update(data)
            restored += 1
            if (root / rel).read_bytes() != data:
                return {"ok": False, "cmd": "workspace.shadow_restore", "error_code": "READBACK_MISMATCH"}
    except OSError:
        return {"ok": False, "cmd": "workspace.shadow_restore", "error_code": "RESTORE_FAILED"}
    note_diff(changed=restored, preview=f"restored {restored} files", recovery_note="shadow restore readback ok", env=env)
    return {
        "ok": True,
        "cmd": "workspace.shadow_restore",
        "snapshot_id": snapshot_id,
        "restored_files": restored,
        "readback_sha256": digest.hexdigest(),
        "transport": TRANSPORT_MTLS,
    }


def _recompile(env: dict[str, str] | None) -> dict[str, Any]:
    state = _read_state(env)
    memfs = state["memfs"]
    blocks = memfs.get("blocks") if isinstance(memfs.get("blocks"), list) else []
    projection = "\n".join(_cap(str(item), MAX_MEMFS_CHARS) for item in blocks)
    root = overlay_dir(env)
    path = root / "recompile.json"
    try:
        if root.is_symlink() or path.is_symlink():
            return {"ok": False, "cmd": "memfs.recompile", "error_code": "SYMLINK_REFUSED"}
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        body = json.dumps(
            {"used_chars": len(projection), "sha256": hashlib.sha256(projection.encode("utf-8")).hexdigest()},
            separators=(",", ":"),
        ).encode("utf-8")
        path.write_bytes(body)
    except OSError:
        return {"ok": False, "cmd": "memfs.recompile", "error_code": "RECOMPILE_FAILED"}

    def _fn(cur: dict[str, Any]) -> None:
        cur["memfs"]["stale"] = False
        cur["memfs"]["recompile_needed"] = False
        cur["memfs"]["used_chars"] = len(projection)

    _mutate(_fn, env)
    return {
        "ok": True,
        "cmd": "memfs.recompile",
        "used_chars": len(projection),
        "cloud_key_upload": False,
        "transport": TRANSPORT_MTLS,
    }


def _halt(env: dict[str, str] | None) -> dict[str, Any]:
    if not _overlay_usable(env):
        return {"ok": False, "cmd": "otel.loop_halt", "error_code": "SYMLINK_REFUSED"}

    def _fn(state: dict[str, Any]) -> None:
        state["otel"]["halted"] = True
        state["otel"]["loop_warning"] = True

    _mutate(_fn, env)
    if not loop_halted(env):
        return {"ok": False, "cmd": "otel.loop_halt", "error_code": "HALT_FAILED"}
    return {
        "ok": True,
        "cmd": "otel.loop_halt",
        "halted": True,
        "remote_tunnel": False,
        "transport": TRANSPORT_MTLS,
    }
