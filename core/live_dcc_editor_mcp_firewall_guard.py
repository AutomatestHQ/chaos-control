# SPDX-License-Identifier: MIT
"""Live-DCC Editor MCP RCE Firewall & Scene Transaction Lease Guard.

Clean-room defense module blocking GPL-3.0 mcp-for-blender unauthenticated
127.0.0.1:9876 exec() sockets, AllToolsets live-editor bypasses, cleartext
PRE_BUILD.bat asset downloads, and rogue ReloadServer daemons.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import os
import re
import stat
from typing import Any
import urllib.parse

from core.bind_guard import is_wildcard_or_public
from core.mcp_exec_guard import _RAW_EXEC_PORTS, _TOOL_NS_SPLIT_RE
from core.mcp_socket_firewall import FORBIDDEN_RAW_EVAL_MCP_TOOLS, _extract_base_mcp_tool_name
from core.spatial_3d_sandbox_and_asset_guard import _FORBIDDEN_SPDX_TOKENS, _strip_cf_nfkc

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024

BLOCKED_MCP_PACKAGES = frozenset({"ahujasid/mcp-for-blender", "mcp-for-blender", "blender-mcp"})
_BLOCKED_MCP_CANON = frozenset({"ahujasid/mcp-for-blender", "mcp-for-blender", "blender-mcp"})
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

BLOCKED_LICENSES = frozenset({"GPL-3.0", "GPL-3.0-ONLY", "AGPL-3.0"})
_FORBIDDEN_SPDX_PREFIXES = tuple(
    dict.fromkeys((*_FORBIDDEN_SPDX_TOKENS, "SSPL", "CC-BY-SA", "CC-BY-ND", "MPL", "EPL", "CDDL", "NOASSERTION", "NONE", "UNKNOWN"))
)
_FORBIDDEN_SPDX_SUBSTRINGS = ("GPL", "AGPL", "LGPL", "CC-BY-SA", "CC-BY-NC", "CC-BY-ND", "SSPL", "BUSL")

BLOCKED_TOOLS = FORBIDDEN_RAW_EVAL_MCP_TOOLS | frozenset({
    "exec",
    "eval",
    "execute_code",
    "eval_script",
    "run_python",
    "run_python_code",
    "execute_blender_code",
    "alltoolsets",
    "all_toolsets",
    "all-toolsets",
})
_BLOCKED_TOOLS_COMPACT = frozenset({
    "alltoolsets",
    "executecode",
    "evalscript",
    "runpython",
    "runpythoncode",
    "executeblendercode",
})

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_UNICODE_DASH_RE = re.compile(r"[\u2010-\u2015\u2212]")
_SPDX_SPLIT_RE = re.compile(r"[^A-Z0-9.+-]+")
_SPDX_OPERATORS = frozenset({"", "AND", "OR", "WITH"})
_PKG_SPEC_SPLIT_RE = re.compile(r"[\[<>=!~;\s]")
_PKG_ARCHIVE_EXT_RE = re.compile(r"(?:\.tar\.(?:gz|bz2|xz)|\.whl|\.tgz|\.zip|\.git)$", re.IGNORECASE)
_PKG_WHEEL_VER_RE = re.compile(r"-\d+(?:\.\d+)*(?:[-+_.a-z0-9]*)?$", re.IGNORECASE)
_PKG_SCHEME_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*\+)?(?:https?|ssh|git|file)://", re.IGNORECASE)
_PKG_CANON_RE = re.compile(r"[-_.]+")
_EGG_PARAM_RE = re.compile(r"(?:^|[&#?])(?:egg|package)=([^&#]+)", re.IGNORECASE)
_HOOK_STRIP_CHARS_RE = re.compile(r"[\^`]")
_HOOK_QUOTE_CHARS_RE = re.compile(r"['\"]")
_HOOK_COMPACT_RE = re.compile(r"[-_\s]+")
_CLEARTEXT_SCHEME_RE = re.compile(r"(?<![a-z0-9+.-])(?:http|ftp|ws|tftp)://")
_PROTO_REL_URL_RE = re.compile(r"(?:^|[\s(=,;\"'])//(?![/])(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+|\[::1\]|[a-z0-9-]+:\d{1,5})(?=[/?#\s\"')&;|]|$)")
_TOOL_WIDE_SPLIT_RE = re.compile(r"[:./\\|;\s-]+|__")
_SEVEN_Z_RE = re.compile(r"\b7zz?(?:a|r|s)?(?:\.exe)?\b")
_SEVEN_Z_OVERWRITE_FLAG_RE = re.compile(r"(?:^|[\s;&|('\"<])(?:-y|-aoa|/y)(?=[\s;&|)'\"<>]|$)")
_STANDALONE_AOA_OR_SLASH_Y_RE = re.compile(r"(?:^|[\s;&|('\"<])(?:-aoa|/y)(?=[\s;&|)'\"<>]|$)")
_UNZIP_RE = re.compile(r"\bunzip(?:\.exe)?\b")
_UNZIP_OVERWRITE_FLAG_RE = re.compile(r"(?:^|[\s;&|('\"<])-[a-z]*o[a-z]*(?=[\s;&|)'\"<>]|$)")
_EXPAND_ARCHIVE_RE = re.compile(r"\bexpand[-_\s]*archive\b")
_FORCE_FLAG_RE = re.compile(r"(?:^|[\s;&|('\"<])-force(?=[\s;&|)'\"<>]|$)")


def _normalize_text(text: str) -> str:
    cleaned = _strip_cf_nfkc(text.replace("\u180e", "")).replace("\u180e", "")
    return _UNICODE_DASH_RE.sub("-", cleaned)


def _canon_pkg(name: str) -> str:
    unq = urllib.parse.unquote(name).strip().strip("\"'")
    base = _PKG_SPEC_SPLIT_RE.split(unq, maxsplit=1)[0].strip().strip("\"'")
    base = _PKG_ARCHIVE_EXT_RE.sub("", base)
    base = _PKG_WHEEL_VER_RE.sub("", base) if re.search(r"-\d+", base) else base
    # Handle wheel tags like pkg_name-1.2.3-py3-none-any
    if re.search(r"-py\d+-|-none-any", base, re.IGNORECASE):
        base = re.split(r"-\d", base, maxsplit=1)[0]
    return _PKG_CANON_RE.sub("-", base).strip("-")


def _is_blocked_mcp_package(norm_pkg: str) -> bool:
    unquoted = urllib.parse.unquote(norm_pkg)
    candidates: set[str] = set()
    for match in _EGG_PARAM_RE.finditer(unquoted):
        candidates.add(_canon_pkg(match.group(1)))
    for part in re.split(r"[#?&;=]|(?:\s*@\s*)", unquoted):
        cleaned = _PKG_SCHEME_RE.sub("", part.strip().strip("\"'")).rstrip("/")
        if not cleaned:
            continue
        cleaned = _PKG_ARCHIVE_EXT_RE.sub("", cleaned)
        segs = [s for s in re.split(r"[/:]", cleaned) if s]
        for seg in segs:
            candidates.add(_canon_pkg(seg))
            if re.search(r"-py\d|-none-any|\d+\.\d+", seg, re.IGNORECASE):
                candidates.add(_canon_pkg(re.split(r"-\d", seg, maxsplit=1)[0]))
        for idx in range(len(segs) - 1):
            candidates.add(f"{_canon_pkg(segs[idx])}/{_canon_pkg(segs[idx + 1])}")
    return bool(candidates & _BLOCKED_MCP_CANON)


def _is_strict_loopback_host(raw_host: Any) -> bool:
    if not isinstance(raw_host, str):
        return False
    if not raw_host or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_host):
        return False
    if "%" in raw_host or is_wildcard_or_public(raw_host):
        return False
    bare = (
        raw_host[1:-1]
        if raw_host.startswith("[") and raw_host.endswith("]") and ":" in raw_host
        else raw_host
    )
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return str(ip) in _ALLOWED_LOOPBACK_HOSTS


def _check_spdx(raw_spdx: Any) -> str | None:
    if not isinstance(raw_spdx, str):
        return "missing_or_invalid_spdx"
    norm = _normalize_text(raw_spdx).upper().strip()
    if not norm:
        return "missing_or_invalid_spdx"
    tokens = [tok for tok in _SPDX_SPLIT_RE.split(norm) if tok not in _SPDX_OPERATORS]
    if not tokens:
        return "missing_or_invalid_spdx"
    for tok in tokens:
        tok_clean = tok.strip("-")
        if not tok_clean:
            continue
        subject = tok_clean[11:] if tok_clean.startswith("LICENSEREF-") else tok_clean
        parts = [p for p in subject.split("-") if p]
        if (
            any(subject.startswith(prefix) for prefix in _FORBIDDEN_SPDX_PREFIXES)
            or any(sub in subject for sub in _FORBIDDEN_SPDX_SUBSTRINGS)
            or any(sub in parts for sub in _FORBIDDEN_SPDX_SUBSTRINGS)
        ):
            return f"blocked_copyleft_license:{norm}"
    return None


def _is_blocked_tool(raw_tool: str) -> bool:
    norm = _normalize_text(raw_tool).lower().strip()
    if not norm:
        return True
    base = _extract_base_mcp_tool_name(norm)
    parts = [p for p in _TOOL_NS_SPLIT_RE.split(norm) if p]
    wide_parts = [p for p in _TOOL_WIDE_SPLIT_RE.split(norm) if p]
    compact_all = _HOOK_COMPACT_RE.sub("", norm)
    if "alltoolsets" in compact_all:
        return True
    for candidate in (norm, base, *parts, *wide_parts):
        if candidate in BLOCKED_TOOLS:
            return True
        if _HOOK_COMPACT_RE.sub("", candidate) in _BLOCKED_TOOLS_COMPACT:
            return True
    return False


def _deobfuscate_hook_text(text: str) -> str:
    return _HOOK_STRIP_CHARS_RE.sub("", _normalize_text(text)).lower()


@dataclass(frozen=True)
class DccSceneTransactionLease:
    """Single-approval lease bound to a 0600 O_NOFOLLOW scene undo checkpoint."""

    lease_id: str
    checkpoint_path: str
    checkpoint_sha256: str
    approvals_used: int = 1
    mid_run_approvals: int = 0
    post_run_approvals: int = 0

    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        pin: tuple[int, int, int] | None = None

        if not isinstance(self.lease_id, str) or not self.lease_id.strip() or "\x00" in self.lease_id:
            errors.append("invalid_lease_id")
        if type(self.approvals_used) is not int or self.approvals_used != MAX_APPROVALS:
            errors.append("single_approval_law_violated")
        if type(self.mid_run_approvals) is not int or self.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED:
            errors.append("mid_run_approval_forbidden")
        if type(self.post_run_approvals) is not int or self.post_run_approvals != POST_RUN_APPROVALS_ALLOWED:
            errors.append("post_run_approval_forbidden")

        sha_valid = isinstance(self.checkpoint_sha256, str) and bool(
            _SHA256_HEX_RE.fullmatch(self.checkpoint_sha256)
        )
        if not sha_valid:
            errors.append("invalid_checkpoint_sha256")

        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        o_nonblock = getattr(os, "O_NONBLOCK", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        if (
            os.name != "posix"
            or not o_nofollow
            or not o_directory
            or os.open not in os.supports_dir_fd
            or not hasattr(os, "geteuid")
        ):
            errors.append("posix_o_nofollow_required")
            return {"ok": False, "lease_id": self.lease_id, "errors": errors, "pin": None}

        path_str = self.checkpoint_path
        if (
            not isinstance(path_str, str)
            or not path_str
            or "\x00" in path_str
            or path_str.endswith("/")
        ):
            errors.append("invalid_checkpoint_path")
            return {"ok": False, "lease_id": self.lease_id, "errors": errors, "pin": None}

        raw_parts = path_str.split("/")
        if ".." in raw_parts or (raw_parts and raw_parts[-1] == "."):
            errors.append("invalid_checkpoint_path")
            return {"ok": False, "lease_id": self.lease_id, "errors": errors, "pin": None}

        start_dir = "/" if path_str.startswith("/") else "."
        segments = [p for p in raw_parts if p and p != "."]
        if not segments:
            errors.append("invalid_checkpoint_path")
            return {"ok": False, "lease_id": self.lease_id, "errors": errors, "pin": None}
        dir_parts, leaf = segments[:-1], segments[-1]

        dir_flags = os.O_RDONLY | o_directory | o_nofollow | o_cloexec
        file_flags = os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec
        fd = -1
        try:
            cur_fd = os.open(start_dir, dir_flags)
            try:
                for seg in dir_parts:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                    prev_fd = cur_fd
                    cur_fd = next_fd
                    os.close(prev_fd)
                fd = os.open(leaf, file_flags, dir_fd=cur_fd)
            finally:
                os.close(cur_fd)

            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                errors.append("checkpoint_not_regular_file")
                return {"ok": False, "lease_id": self.lease_id, "errors": errors, "pin": None}
            if stat.S_IMODE(st.st_mode) != 0o600:
                errors.append("checkpoint_permissions_too_open")
            if st.st_uid != os.geteuid():
                errors.append("checkpoint_uid_mismatch")
            if st.st_size > MAX_CHECKPOINT_BYTES:
                errors.append("checkpoint_too_large")
            else:
                digest = hashlib.sha256()
                total = 0
                oversized = False
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_CHECKPOINT_BYTES:
                        errors.append("checkpoint_too_large")
                        oversized = True
                        break
                    digest.update(chunk)
                if not oversized and total != st.st_size:
                    errors.append("checkpoint_size_changed")
                elif not oversized and sha_valid:
                    if not hmac.compare_digest(
                        digest.hexdigest(), self.checkpoint_sha256.lower()
                    ):
                        errors.append("checkpoint_sha256_mismatch")
            if not errors:
                pin = (int(st.st_dev), int(st.st_ino), int(st.st_size))
        except OSError as exc:
            errors.append(f"checkpoint_open_failed:{exc.errno}")
        finally:
            if fd >= 0:
                os.close(fd)

        return {"ok": not errors, "lease_id": self.lease_id, "errors": errors, "pin": pin}


def audit_dcc_editor_mcp_session(session: dict[str, Any]) -> dict[str, Any]:
    """Firewall live-DCC MCP sessions against RCE sockets, copyleft, and wildcards."""
    if not isinstance(session, dict):
        return {"ok": False, "violations": ["invalid_session_container"]}

    violations: list[str] = []

    raw_pkg = session.get("package")
    if not isinstance(raw_pkg, str) or not raw_pkg.strip():
        violations.append("missing_or_invalid_package")
    else:
        norm_pkg = _normalize_text(raw_pkg).lower().strip()
        if not norm_pkg:
            violations.append("missing_or_invalid_package")
        elif _is_blocked_mcp_package(norm_pkg):
            violations.append(f"blocked_mcp_package:{norm_pkg}")

    spdx_err = _check_spdx(session.get("spdx"))
    if spdx_err is not None:
        violations.append(spdx_err)

    bind_host = session.get("bind_host")
    if not _is_strict_loopback_host(bind_host):
        violations.append(f"non_loopback_bind:{bind_host}")

    authenticated = session.get("authenticated")
    is_authenticated = authenticated is True
    if not is_authenticated:
        violations.append("unauthenticated_dcc_socket")

    bind_port = session.get("bind_port")
    if type(bind_port) is not int or not (1 <= bind_port <= 65535):
        violations.append("invalid_bind_port")
    elif bind_port in _RAW_EXEC_PORTS:
        violations.append(f"blocked_raw_exec_port:{bind_port}")
        if not is_authenticated:
            violations.append("unauthenticated_blender_socket_9876")

    enabled_tools = session.get("enabled_tools")
    if isinstance(enabled_tools, (str, bytes, bytearray)) or not isinstance(
        enabled_tools, (list, tuple, set, frozenset)
    ):
        violations.append("invalid_enabled_tools")
    else:
        for tool in enabled_tools:
            if not isinstance(tool, str):
                violations.append(f"invalid_tool_entry:{tool!r}")
                continue
            if _is_blocked_tool(tool):
                violations.append(f"blocked_rce_tool:{tool}")

    return {"ok": not violations, "violations": violations}


def audit_engine_build_hooks(
    hooks: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> dict[str, Any]:
    """Block cleartext PRE_BUILD.bat asset downloads and rogue ReloadServer daemons."""
    if not isinstance(hooks, (list, tuple)):
        return {"ok": False, "violations": ["invalid_hooks_container"]}

    violations: list[str] = []
    for h in hooks:
        if not isinstance(h, dict):
            violations.append("invalid_hook_entry")
            continue
        name = h.get("name")
        command = h.get("command")
        if not isinstance(name, str) or not isinstance(command, str):
            violations.append("invalid_hook_entry")
            continue
        raw_args = h.get("args", ())
        if isinstance(raw_args, str):
            args_list = [raw_args]
        elif isinstance(raw_args, (list, tuple)) and all(isinstance(a, str) for a in raw_args):
            args_list = list(raw_args)
        else:
            violations.append(f"invalid_hook_args:{name}")
            continue

        clean_name = _deobfuscate_hook_text(name)
        clean_cmd = _deobfuscate_hook_text(" ".join([command, *args_list]))
        clean_all = f"{clean_name} {clean_cmd}"
        unquoted_all = _HOOK_QUOTE_CHARS_RE.sub("", clean_all)
        compact_name = _HOOK_COMPACT_RE.sub("", _HOOK_QUOTE_CHARS_RE.sub("", clean_name))
        compact_cmd = _HOOK_COMPACT_RE.sub("", _HOOK_QUOTE_CHARS_RE.sub("", clean_cmd))
        compact_all = f"{compact_name} {compact_cmd}"

        if _CLEARTEXT_SCHEME_RE.search(unquoted_all) or _PROTO_REL_URL_RE.search(clean_all):
            violations.append(f"cleartext_http_download:{name}")

        has_overwrite_extractor = (
            "prebuild.bat" in compact_all
            or (
                bool(_SEVEN_Z_RE.search(clean_all))
                and bool(_SEVEN_Z_OVERWRITE_FLAG_RE.search(clean_all))
            )
            or bool(_STANDALONE_AOA_OR_SLASH_Y_RE.search(clean_all))
            or (
                bool(_UNZIP_RE.search(clean_all))
                and bool(_UNZIP_OVERWRITE_FLAG_RE.search(clean_all))
            )
            or (
                bool(_EXPAND_ARCHIVE_RE.search(clean_all))
                and bool(_FORCE_FLAG_RE.search(clean_all))
            )
        )
        if has_overwrite_extractor:
            violations.append(f"unverified_prebuild_archive_overwrite:{name}")

        if "reloadserver" in compact_all:
            violations.append(f"rogue_reloadserver_daemon:{name}")

    return {"ok": not violations, "violations": violations}
