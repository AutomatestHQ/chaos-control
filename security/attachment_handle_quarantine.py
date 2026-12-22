"""Multimodal attachment handle quarantine (DML-CTL-E1 / #158)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from core.safe_fs import read_regular_file

ATTACHMENT_PATH_REJECTED = "ATTACHMENT_PATH_REJECTED"
ATTACHMENT_HANDLE_INVALID = "ATTACHMENT_HANDLE_INVALID"
ATTACHMENT_NOT_ALLOWED = "ATTACHMENT_NOT_ALLOWED"
DYNAMIC_TOOL_SOURCE_FORBIDDEN = "DYNAMIC_TOOL_SOURCE_FORBIDDEN"
_DYNAMIC_TOOL_KEYS = frozenset(
    {
        "tool_source",
        "run_tool_from_source",
        "source_code",
        "python_source",
        "js_source",
    }
)


def looks_like_local_path(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s or "\x00" in s or len(s) > 4096:
        return False
    if s.startswith("file://"):
        return True
    if s.startswith("~" + os.sep) or s == "~" or s.startswith("~/"):
        return True
    if s.startswith(("/", "\\\\")):
        return True
    if len(s) >= 3 and s[1] == ":" and s[2] in ("/", "\\"):
        return True
    return False


def reject_model_path_string(value: Any, *, field: str = "value") -> None:
    if looks_like_local_path(value):
        raise ValueError(f"{ATTACHMENT_PATH_REJECTED}:{field}")


def resolve_attachment_handle(handle: Mapping[str, Any], *, staging_root: str | os.PathLike[str]) -> bytes:
    if not isinstance(handle, Mapping):
        raise ValueError(ATTACHMENT_HANDLE_INVALID)
    token = handle.get("handle") or handle.get("attachment_handle")
    name = handle.get("name")
    if not isinstance(token, str) or not token or "/" in token or "\\" in token or ".." in token:
        raise ValueError(ATTACHMENT_HANDLE_INVALID)
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or ".." in name:
        raise ValueError(ATTACHMENT_HANDLE_INVALID)
    root = Path(staging_root).resolve()
    target = root / name
    if target.is_symlink():
        raise ValueError(ATTACHMENT_NOT_ALLOWED)
    resolved = target.resolve()
    if root not in resolved.parents and resolved != root:
        raise ValueError(ATTACHMENT_NOT_ALLOWED)
    data = read_regular_file(resolved)
    if data is None:
        raise ValueError(ATTACHMENT_NOT_ALLOWED)
    return data


def sanitize_multimodal_field(value: Any, *, field: str = "value") -> Any:
    if isinstance(value, str):
        reject_model_path_string(value, field=field)
        return value
    if isinstance(value, Mapping):
        if "path" in value or "file_path" in value or "local_path" in value:
            for k in ("path", "file_path", "local_path"):
                if k in value:
                    reject_model_path_string(value.get(k), field=f"{field}.{k}")
        return {k: sanitize_multimodal_field(v, field=f"{field}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_multimodal_field(v, field=f"{field}[]") for v in value]
    return value


def assert_safe_upload_path(path: str | os.PathLike[str], *, staging_root: str | os.PathLike[str]) -> Path:
    from core.safe_fs import read_contained_regular_file

    read_contained_regular_file(path, staging_root, limit=1_048_576)
    return Path(staging_root).resolve() / Path(path).name


def reject_dynamic_tool_source(obj: Any, *, field: str = "payload") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key = str(k).strip().lower()
            if key in _DYNAMIC_TOOL_KEYS:
                raise ValueError(f"{DYNAMIC_TOOL_SOURCE_FORBIDDEN}:{field}.{k}")
            reject_dynamic_tool_source(v, field=f"{field}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            reject_dynamic_tool_source(item, field=f"{field}[{i}]")
