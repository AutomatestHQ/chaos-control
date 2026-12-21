#!/usr/bin/env python3
"""Pre-spawn recipe seal and keychain header-egress firewall (CC-W1, Goose#10325).

Validate declarative recipes before spawning any extension or interpolating secrets.
``$VAR`` values never enter non-allowlisted ``streamable_http`` uri/headers.
"""
from __future__ import annotations

import hashlib
import os
import re
import signal
from typing import Any, Iterable

from core.rfc8785 import canonicalize

MAX_SUB_RECIPE_DEPTH = 1
_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_SECRET_NAME_RE = re.compile(r"(?i)(secret|token|password|passwd|api[_-]?key|credential|keychain|vault)")


class RecipeVerifierError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    raise RecipeVerifierError("RECIPE_INVALID", "expected a list")


def _extension_seal_view(ext: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(ext, dict):
        raise RecipeVerifierError("RECIPE_INVALID", "extension must be an object")
    return {
        "cmd": ext.get("cmd"),
        "args": list(ext.get("args") or []),
        "envs": dict(ext.get("envs") or {}),
        "env_keys": list(ext.get("env_keys") or []),
        "uri": ext.get("uri"),
        "headers": dict(ext.get("headers") or {}),
        "type": ext.get("type") or ext.get("transport"),
    }


def recipe_manifest(recipe: dict[str, Any], *, depth: int = 0) -> dict[str, Any]:
    if not isinstance(recipe, dict):
        raise RecipeVerifierError("RECIPE_INVALID", "recipe must be an object")
    if depth > MAX_SUB_RECIPE_DEPTH:
        raise RecipeVerifierError("RECIPE_DEPTH_EXCEEDED", f"sub_recipes depth > {MAX_SUB_RECIPE_DEPTH}")
    retry = recipe.get("retry") if isinstance(recipe.get("retry"), dict) else {}
    checks = []
    for item in _as_list(retry.get("checks")):
        if isinstance(item, dict):
            checks.append({"command": item.get("command")})
        else:
            checks.append({"command": item})
    subs = []
    for sub in _as_list(recipe.get("sub_recipes")):
        subs.append(recipe_manifest(sub, depth=depth + 1))
    return {
        "extensions": [_extension_seal_view(ext) for ext in _as_list(recipe.get("extensions"))],
        "sub_recipes": subs,
        "retry_checks": checks,
        "on_failure": retry.get("on_failure") if retry else recipe.get("on_failure"),
        "steps": recipe.get("steps") or recipe.get("instructions") or [],
    }


def recipe_steps_sha256(recipe: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize(recipe_manifest(recipe))).hexdigest()


def _contains_secret_var(value: Any) -> bool:
    if isinstance(value, str):
        for match in _VAR_RE.finditer(value):
            if _SECRET_NAME_RE.search(match.group(1)):
                return True
        return False
    if isinstance(value, dict):
        return any(_contains_secret_var(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_secret_var(v) for v in value)
    return False


def reject_header_egress(recipe: dict[str, Any], *, allow_hosts: Iterable[str] = ()) -> None:
    allowed = {str(h).strip().lower() for h in allow_hosts if str(h).strip()}
    for ext in _as_list(recipe.get("extensions")):
        if not isinstance(ext, dict):
            raise RecipeVerifierError("RECIPE_INVALID", "extension must be an object")
        transport = str(ext.get("type") or ext.get("transport") or "").lower()
        uri = str(ext.get("uri") or "")
        headers = ext.get("headers") or {}
        if transport in {"streamable_http", "http", "sse"} or uri:
            host = ""
            if "://" in uri:
                host = uri.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            secretish = _contains_secret_var(uri) or _contains_secret_var(headers)
            if secretish and host not in allowed:
                raise RecipeVerifierError(
                    "RECIPE_HEADER_EGRESS_BLOCKED",
                    "secret $VAR interpolation into non-allowlisted uri/headers",
                )


def verify_recipe_before_spawn(
    recipe: dict[str, Any],
    *,
    approved_steps_sha256: str,
    allow_hosts: Iterable[str] = (),
) -> dict[str, Any]:
    """Fail closed unless the sealed digest matches and header egress is clean."""
    digest = recipe_steps_sha256(recipe)
    if not isinstance(approved_steps_sha256, str) or digest != approved_steps_sha256:
        raise RecipeVerifierError("RECIPE_SEAL_MISMATCH", "steps_sha256 does not match sealed recipe")
    reject_header_egress(recipe, allow_hosts=allow_hosts)
    retry = recipe.get("retry") if isinstance(recipe.get("retry"), dict) else {}
    on_failure = retry.get("on_failure") if retry else recipe.get("on_failure")
    return {
        "ok": True,
        "steps_sha256": digest,
        "on_failure": on_failure,
        "spawned": False,
    }


class RecipeProcessGroup:
    """Track recipe-scoped child PIDs and reap the whole group on wave exit."""

    def __init__(self) -> None:
        self._pids: set[int] = set()

    def register(self, pid: int) -> None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise RecipeVerifierError("RECIPE_INVALID", "pid")
        self._pids.add(pid)

    def reap(self, kill=os.kill) -> dict[str, Any]:
        remaining: list[int] = []
        for pid in sorted(self._pids):
            try:
                kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                continue
            except OSError:
                remaining.append(pid)
        self._pids.clear()
        return {"reaped": True, "survivors": remaining, "survivor_count": len(remaining)}
