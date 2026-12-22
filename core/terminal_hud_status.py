"""Secret-free fields ChaosTerminal pills read from Control --status-json.

One-to-one with Terminal issues 141-145 and overlay fields for 147-150.
Counts live on a 4 KiB file when CHAOS_CONTROL_HUD_STATUS_FILE is set, and
in this process either way. Missing measurements stay at zero with sampled
false. Overlay previews stay at or under 2000 chars and the file stays
within the Terminal 4096-char parser cap. No paths or secrets.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import threading
from pathlib import Path

ENV_STATUS_FILE = "CHAOS_CONTROL_HUD_STATUS_FILE"
MAX_STATUS_BYTES = 4096
TIERS = frozenset({"kernel_sandbox", "sandbox", "host"})
MAX_PREVIEW_CHARS = 2000

_MEMORY: dict[str, object] = {}
_LOCK = threading.Lock()


def _default_tier() -> str:
    return "kernel_sandbox" if sys.platform.startswith("linux") else "sandbox"


def _userns_ready() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        flag = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text(encoding="utf-8").strip()
    except OSError:
        return True
    return flag != "1"


def _base() -> dict[str, object]:
    ready = _userns_ready()
    active = bool(sys.platform.startswith("linux") and shutil.which("bwrap") and ready)
    return {
        "kernel_sandbox": {"active": active, "violations": 0, "userns_ready": ready},
        "sandbox_violations": 0,
        "cwv_gate": {"cls_ok": False, "lcp_ms": 0},
        "cwv_last": {"cls_milli": 0, "lcp_ms": 0, "passed": False, "sampled": False},
        "mobile_bridge": {"vd_active": False, "binder_alive": False, "flag_secure_hit": False},
        "durable_queue": {"dead_letters": 0},
        "usage_budget": {"pct": 0},
        "stuck_detector": {"alert": False, "pattern": ""},
        "isolation_tier": _default_tier(),
    }


def _path(env: dict[str, str] | None = None) -> Path | None:
    source = env if env is not None else os.environ
    if ENV_STATUS_FILE in source:
        text = str(source.get(ENV_STATUS_FILE) or "").strip()
        return Path(text) if text else None
    return Path.home() / ".chaos-control" / "terminal-hud.json"


def _load_file(path: Path) -> dict[str, object]:
    try:
        if path.is_symlink() or not path.is_file():
            return {}
        size = path.stat().st_size
        if size <= 0 or size > MAX_STATUS_BYTES:
            return {}
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            raw = os.read(fd, MAX_STATUS_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_STATUS_BYTES:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


def _store(merged: dict[str, object], env: dict[str, str] | None = None) -> None:
    _MEMORY.clear()
    _MEMORY.update(merged)
    path = _path(env)
    if path is None:
        return
    try:
        if path.parent.is_symlink() or path.is_symlink():
            return
        body = json.dumps(merged, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(body) > MAX_STATUS_BYTES:
            return
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
        fd = os.open(tmp, flags, 0o600)
        try:
            os.write(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except OSError:
        return


def _overlay_fields(preview_limit: int, env: dict[str, str] | None = None) -> dict[str, object]:
    try:
        from core.overlay_runtime import hud_fields

        fields = hud_fields(preview_limit=preview_limit, env=env)
        return fields if isinstance(fields, dict) else {}
    except Exception:
        return {}


def _fit_status(merged: dict[str, object]) -> dict[str, object]:
    body = json.dumps(merged, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) <= MAX_STATUS_BYTES:
        return merged
    diff = merged.get("diff_state")
    if isinstance(diff, dict):
        preview = str(diff.get("preview") or "")
        note = str(diff.get("recovery_note") or "")
        while len(body) > MAX_STATUS_BYTES and (preview or note):
            if len(preview) >= len(note) and preview:
                preview = preview[: max(0, len(preview) - 32)]
            elif note:
                note = note[: max(0, len(note) - 32)]
            diff["preview"] = preview
            diff["recovery_note"] = note
            body = json.dumps(merged, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return merged


def _merged(env: dict[str, str] | None = None) -> dict[str, object]:
    base = _base()
    stored = dict(_MEMORY)
    path = _path(env)
    if path is not None:
        stored.update(_load_file(path))
    for key, value in stored.items():
        if key not in base:
            continue
        current = base[key]
        if isinstance(current, dict) and isinstance(value, dict):
            current.update({k: v for k, v in value.items() if k in current or k == "sampled"})
        elif key == "isolation_tier" and value in TIERS:
            base[key] = value
        elif key == "sandbox_violations" and isinstance(value, int) and not isinstance(value, bool):
            base[key] = value
    kernel = base["kernel_sandbox"]
    if isinstance(kernel, dict):
        try:
            count = int(kernel.get("violations", 0))
        except (TypeError, ValueError):
            count = 0
        kernel["violations"] = count
        base["sandbox_violations"] = count
    overlay = _overlay_fields(MAX_PREVIEW_CHARS, env)
    for key in ("diff_state", "memfs", "otel", "subordinate"):
        if key in overlay:
            base[key] = overlay[key]
    return _fit_status(base)


def snapshot(env: dict[str, str] | None = None) -> dict[str, object]:
    merged = _merged(env)
    _store(merged, env)
    return merged


def _update(mutator, env: dict[str, str] | None = None) -> None:
    try:
        with _LOCK:
            merged = _merged(env)
            mutator(merged)
            _store(merged, env)
    except (OSError, TypeError, ValueError):
        return


def note_sandbox_violation() -> None:
    def _mut(merged: dict[str, object]) -> None:
        kernel = merged["kernel_sandbox"]
        assert isinstance(kernel, dict)
        kernel["violations"] = int(kernel.get("violations", 0)) + 1
        kernel["active"] = True
        merged["sandbox_violations"] = kernel["violations"]

    _update(_mut)


def note_kernel_ready(*, userns_ready: bool = True) -> None:
    def _mut(merged: dict[str, object]) -> None:
        kernel = merged["kernel_sandbox"]
        assert isinstance(kernel, dict)
        kernel["active"] = True
        kernel["userns_ready"] = bool(userns_ready)

    _update(_mut)


def note_cwv(*, cls_milli: int, lcp_ms: int) -> None:
    cls_val = max(0, int(cls_milli))
    lcp_val = max(0, int(lcp_ms))
    passed = cls_val <= 100 and lcp_val <= 2500

    def _mut(merged: dict[str, object]) -> None:
        merged["cwv_last"] = {
            "cls_milli": cls_val,
            "lcp_ms": lcp_val,
            "passed": passed,
            "sampled": True,
        }
        merged["cwv_gate"] = {"cls_ok": cls_val <= 100, "lcp_ms": lcp_val}

    _update(_mut)


def note_mobile_bridge(
    *,
    vd_active: bool | None = None,
    binder_alive: bool | None = None,
    flag_secure_hit: bool | None = None,
) -> None:
    def _mut(merged: dict[str, object]) -> None:
        bridge = merged["mobile_bridge"]
        assert isinstance(bridge, dict)
        if vd_active is not None:
            bridge["vd_active"] = bool(vd_active)
        if binder_alive is not None:
            bridge["binder_alive"] = bool(binder_alive)
        if flag_secure_hit is not None:
            bridge["flag_secure_hit"] = bool(flag_secure_hit)

    _update(_mut)


def note_dead_letter() -> None:
    def _mut(merged: dict[str, object]) -> None:
        queue = merged["durable_queue"]
        assert isinstance(queue, dict)
        queue["dead_letters"] = int(queue.get("dead_letters", 0)) + 1

    _update(_mut)


def note_usage_pct(pct: int) -> None:
    bounded = max(0, min(100, int(pct)))

    def _mut(merged: dict[str, object]) -> None:
        merged["usage_budget"] = {"pct": bounded}

    _update(_mut)


def note_stuck(pattern: str) -> None:
    safe = "".join(ch for ch in str(pattern or "") if ch.isalnum() or ch in "._:-")[:32]

    def _mut(merged: dict[str, object]) -> None:
        merged["stuck_detector"] = {"alert": bool(safe), "pattern": safe}

    _update(_mut)


def note_isolation_tier(tier: str) -> None:
    if tier not in TIERS:
        return

    def _mut(merged: dict[str, object]) -> None:
        merged["isolation_tier"] = tier

    _update(_mut)
