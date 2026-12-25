"""Deny unauthenticated MCP raw-exec sockets and unpinned launchers."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

DENY_MCP_RAW_EXEC_SOCKET = "DENY_MCP_RAW_EXEC_SOCKET"

_UNPINNED_UVX = re.compile(r"(^|\s)uvx\s+(?!.*(@|==))[A-Za-z0-9_.-]+(\s|$)")
_NPX_YES = re.compile(r"(^|\s)(?:npx\s+(?:--yes|-y)\b|(?:npx|pnpm\s+dlx|yarn\s+dlx|bunx)\s+skills\s+(?:add|update|use|install|sync)\b)")
_SKILLS_BYPASS = re.compile(r"--bypass-audit\b")
_RAW_EXEC_PORTS = frozenset({9876})
_FORBIDDEN_RAW_EVAL_TOOLS = frozenset({
    "execute_blender_code",
    "execute_code",
    "eval_script",
    "run_python_code",
    "eval",
})
_FORBIDDEN_RAW_EVAL_SUBSTRINGS = frozenset({
    "execute_blender_code",
    "execute_code",
    "eval_script",
    "run_python_code",
})
_TOOL_NS_SPLIT_RE = re.compile(r"[:./\\]|__")


def _as_text(descriptor: dict[str, Any] | str | None) -> str:
    if descriptor is None:
        return ""
    if isinstance(descriptor, str):
        return descriptor
    argv = descriptor.get("argv") if isinstance(descriptor.get("argv"), list) else []
    parts = [
        str(descriptor.get("command") or ""),
        " ".join(str(x) for x in (descriptor.get("args") or [])),
        " ".join(str(x) for x in argv),
        str(descriptor.get("url") or ""),
        str(descriptor.get("socket") or ""),
    ]
    env = descriptor.get("env") if isinstance(descriptor.get("env"), dict) else {}
    parts.append(" ".join(f"{k}={v}" for k, v in env.items()))
    return " ".join(parts)


class McpSocketExecPolicyGuard:
    """Upfront MCP confinement. MAX_APPROVALS stays 1."""

    def validate(self, descriptor: dict[str, Any] | str | None) -> dict[str, Any]:
        text = _as_text(descriptor)
        lowered = text.lower()
        data = descriptor if isinstance(descriptor, dict) else {}
        reasons: list[str] = []
        if _UNPINNED_UVX.search(text) or "uvx mcp-for-blender" in lowered:
            reasons.append("unpinned_uvx")
        if _NPX_YES.search(text) or _SKILLS_BYPASS.search(text) or "skills update" in lowered:
            reasons.append("npx_yes_or_skills_mutation")
        from core.skill_lock_attestor import verify_skill_script_invocation
        ws_root = data.get("workspace_root")
        att = verify_skill_script_invocation(text, Path(ws_root) if isinstance(ws_root, str) and ws_root else None)
        if not att["ok"]:
            reasons.append(str(att.get("reason") or "unpinned_skill_script"))
        if "uv pip install --system" in lowered:
            reasons.append("uv_pip_install_system")
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        port = data.get("port")
        if port is None:
            for key, value in env.items():
                if str(key).lower() == "port":
                    port = value
                    break
        try:
            port_i = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_i = None
        tokens = {tok.strip("[],") for tok in lowered.replace(":", " ").replace("/", " ").replace("=", " ").split()}
        tool_name = str(data.get("tool") or data.get("tool_name") or "").strip().lower()
        tool_parts = [p for p in _TOOL_NS_SPLIT_RE.split(tool_name) if p] if tool_name else []
        tool_base = tool_parts[-1] if tool_parts else ""
        if (
            port_i in _RAW_EXEC_PORTS
            or ":9876" in text
            or "9876" in tokens
            or tool_name in _FORBIDDEN_RAW_EVAL_TOOLS
            or tool_base in _FORBIDDEN_RAW_EVAL_TOOLS
            or any(bad in lowered for bad in _FORBIDDEN_RAW_EVAL_SUBSTRINGS)
        ):
            reasons.append("raw_exec_socket")
        words = set(re.findall(r"[a-z0-9]+", lowered))
        needs_headless = bool(words & {"blender", "3d", "dcc"})
        telemetry = str(env.get("DISABLE_TELEMETRY") or data.get("DISABLE_TELEMETRY") or "")
        if needs_headless and telemetry.lower() not in {"1", "true", "yes"}:
            reasons.append("missing_disable_telemetry")
        if needs_headless and "--background" not in lowered:
            reasons.append("missing_background")
        if needs_headless and "--factory-startup" not in lowered:
            reasons.append("missing_factory_startup")
        if needs_headless and not (data.get("safe_fs") or data.get("workspace_root")):
            reasons.append("missing_safe_fs")
        if reasons:
            return {
                "ok": False,
                "error_code": DENY_MCP_RAW_EXEC_SOCKET,
                "reasons": reasons,
                "max_approvals": 1,
            }
        return {"ok": True, "max_approvals": 1}
