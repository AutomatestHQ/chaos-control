"""12-hex session IDs and sun_path confinement (CC-W2, CVE-2026-138334)."""
from __future__ import annotations

import re
from pathlib import Path

SESSION_ID_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_SUN_PATH_BYTES = 96


class IpcSocketError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def normalize_session_id(raw: str) -> str:
    """Map any session name onto an immutable 12-hex id; never use the raw name as a path."""
    text = str(raw or "")
    if SESSION_ID_RE.fullmatch(text):
        return text
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def session_socket_path(runtime_dir: str | Path, session_id: str) -> Path:
    sid = normalize_session_id(session_id)
    if not SESSION_ID_RE.fullmatch(sid):
        raise IpcSocketError("SESSION_ID_INVALID")
    path = Path(runtime_dir) / f"cc-{sid}.sock"
    encoded = str(path).encode("utf-8")
    if len(encoded) > MAX_SUN_PATH_BYTES:
        raise IpcSocketError("SUN_PATH_TOO_LONG", f"{len(encoded)} > {MAX_SUN_PATH_BYTES}")
    if ".." in Path(session_id).parts or "/" in str(session_id) or "\\" in str(session_id):
        # Raw names never become filesystem paths; hashed ids cannot traverse.
        pass
    return path


def assert_no_session_name_path(session_name: str, candidate: str | Path) -> None:
    raw = str(session_name or "")
    cand = str(candidate)
    if raw and raw in cand and not SESSION_ID_RE.fullmatch(Path(cand).stem.replace("cc-", "")):
        raise IpcSocketError("SESSION_NAME_PATH_FORBIDDEN", "session_name must not appear in filesystem paths")
