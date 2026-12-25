#!/usr/bin/env python3
"""CVE-2026-10688 MCP socket firewall, stdio SHA-256 pin, and tmpfs mountinfo invariant verifier.

Pure-stdlib clean-room defense:
  1. Enforces SO_PEERCRED (Linux) / LOCAL_PEERCRED (macOS/BSD) UID equality + 0600 per-session
     capability token verification on local MCP Unix/loopback sockets.
  2. Rejects dynamic stdio binary overrides outside allowlisted SHA-256 registry entries.
  3. Rejects raw code-eval MCP tool names (`execute_blender_code`, `execute_code`, `eval_script`)
     unless explicitly wrapped in a typed allowlisted broker action under CampaignApprovalLease.
  4. Asserts pre-exec and post-exec read-only `tmpfs` mount-table mask invariants (`mountinfo`)
     across sensitive credential directories (`~/.config/gh`, `~/.ssh`, `~/.aws`, etc.).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import stat
import struct
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from core.safe_fs import read_regular_file

MCP_PEERCRED_MISMATCH = "MCP_PEERCRED_MISMATCH"
MCP_CAPABILITY_TOKEN_INVALID = "MCP_CAPABILITY_TOKEN_INVALID"
MCP_STDIO_BINARY_UNPINNED = "MCP_STDIO_BINARY_UNPINNED"
MCP_RAW_EVAL_TOOL_FORBIDDEN = "MCP_RAW_EVAL_TOOL_FORBIDDEN"
MCP_MOUNTINFO_MASK_VIOLATION = "MCP_MOUNTINFO_MASK_VIOLATION"

FORBIDDEN_RAW_EVAL_MCP_TOOLS: frozenset[str] = frozenset({
    "execute_blender_code",
    "execute_code",
    "eval_script",
    "run_python_code",
    "eval",
})

_MIN_CAP_TOKEN_LEN = 16
_MAX_TOKEN_FILE_BYTES = 4096
_MAX_BINARY_HASH_BYTES = 256 * 1024 * 1024
_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
_SOL_LOCAL = getattr(socket, "SOL_LOCAL", 0)
_LOCAL_PEERCRED = getattr(socket, "LOCAL_PEERCRED", 0x001)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class McpSocketFirewallError(PermissionError):
    """Fail-closed MCP socket firewall denial with deterministic error code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def get_unix_peer_uid(
    sock: Any,
    *,
    platform_name: str | None = None,
) -> tuple[int, int | None]:
    """Return `(uid, pid_or_none)` for a connected UNIX socket via SO_PEERCRED / LOCAL_PEERCRED."""
    plat = (platform_name or sys.platform).lower()
    if plat.startswith("linux"):
        raw = sock.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize("iII"))
        pid, uid, _gid = struct.unpack("iII", raw)
        return int(uid), int(pid)
    if plat == "darwin" or "bsd" in plat:
        # struct xucred: cr_version (u32), cr_uid (u32), cr_ngroups (i16), ...
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, 76)
        if len(raw) < 8:
            raise McpSocketFirewallError(MCP_PEERCRED_MISMATCH, "Truncated LOCAL_PEERCRED struct")
        _ver, uid = struct.unpack("II", raw[:8])
        return int(uid), None
    raise McpSocketFirewallError(MCP_PEERCRED_MISMATCH, f"Unsupported peer-cred platform: {plat}")


def verify_unix_socket_peer_uid(
    sock: Any,
    *,
    expected_uid: int | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Fail closed if peer UID on a local MCP UNIX socket does not match expected UID."""
    target_uid = os.geteuid() if expected_uid is None and hasattr(os, "geteuid") else expected_uid
    if target_uid is None:
        raise McpSocketFirewallError(MCP_PEERCRED_MISMATCH, "Unable to determine expected UID")
    try:
        peer_uid, peer_pid = get_unix_peer_uid(sock, platform_name=platform_name)
    except McpSocketFirewallError:
        raise
    except (OSError, struct.error, AttributeError) as exc:
        raise McpSocketFirewallError(MCP_PEERCRED_MISMATCH, f"Peer credential lookup failed: {exc}") from exc
    if peer_uid != int(target_uid):
        raise McpSocketFirewallError(
            MCP_PEERCRED_MISMATCH,
            f"Peer UID {peer_uid} != expected UID {int(target_uid)}",
        )
    return {"ok": True, "peer_uid": peer_uid, "peer_pid": peer_pid, "max_approvals": 1}


def verify_session_capability_token(
    provided_token: str,
    token_file: str | Path,
) -> dict[str, Any]:
    """Verify a per-session capability token via single O_NOFOLLOW fd open + fstat + bounded read."""
    path = Path(token_file)
    open_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, f"Token file unavailable: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Token file must be a regular non-symlink file")
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if mode != 0o600:
                raise McpSocketFirewallError(
                    MCP_CAPABILITY_TOKEN_INVALID,
                    f"Token file permissions must be 0600, got {oct(mode)}",
                )
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Token file UID mismatch")
        if st.st_size > _MAX_TOKEN_FILE_BYTES:
            raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Token file oversized")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _MAX_TOKEN_FILE_BYTES + 1 - total)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_TOKEN_FILE_BYTES:
                raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Token file oversized")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    try:
        expected = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Token file not valid UTF-8") from exc
    provided = str(provided_token or "").strip()
    if len(expected) < _MIN_CAP_TOKEN_LEN or len(provided) < _MIN_CAP_TOKEN_LEN:
        raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Capability token too short")
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise McpSocketFirewallError(MCP_CAPABILITY_TOKEN_INVALID, "Capability token mismatch")
    return {"ok": True, "max_approvals": 1}


def validate_stdio_binary_sha256(
    binary_path: str | Path,
    allowlisted_sha256: Mapping[str, str],
) -> dict[str, Any]:
    """Reject dynamic stdio binary overrides whose on-disk SHA-256 is not allowlisted."""
    if not allowlisted_sha256:
        raise McpSocketFirewallError(MCP_STDIO_BINARY_UNPINNED, "Empty stdio binary SHA-256 allowlist")
    path = Path(binary_path)
    if not path.is_absolute():
        raise McpSocketFirewallError(MCP_STDIO_BINARY_UNPINNED, "Stdio binary path must be absolute")
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError as exc:
        raise McpSocketFirewallError(MCP_STDIO_BINARY_UNPINNED, f"Cannot open binary safely: {exc}") from exc
    digest = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise McpSocketFirewallError(MCP_STDIO_BINARY_UNPINNED, "Stdio binary must be a regular file")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_BINARY_HASH_BYTES:
                raise McpSocketFirewallError(MCP_STDIO_BINARY_UNPINNED, "Stdio binary exceeds size cap")
            digest.update(chunk)
    finally:
        os.close(fd)
    actual_hex = digest.hexdigest()
    expected_hex = (
        allowlisted_sha256.get(str(path))
        or allowlisted_sha256.get(path.name)
        or ""
    ).strip().lower()
    if len(expected_hex) != 64 or not hmac.compare_digest(actual_hex, expected_hex):
        raise McpSocketFirewallError(
            MCP_STDIO_BINARY_UNPINNED,
            f"Binary {path.name} SHA-256 not pinned in allowlist",
        )
    return {"ok": True, "binary": str(path), "sha256": actual_hex, "max_approvals": 1}


def _extract_base_mcp_tool_name(tool_name: str) -> str:
    norm = str(tool_name or "").strip().lower()
    if not norm:
        return ""
    parts = [p for p in __import__("re").split(r"[:./\\]|__", norm) if p]
    return parts[-1] if parts else norm


def validate_mcp_tool_name(
    tool_name: str,
    *,
    leased_broker_action: bool = False,
) -> dict[str, Any]:
    """Reject raw code-eval MCP tool names (incl. namespaced variants) unless wrapped in a leased broker action."""
    norm = str(tool_name or "").strip().lower()
    if not norm:
        raise McpSocketFirewallError(MCP_RAW_EVAL_TOOL_FORBIDDEN, "Empty MCP tool name")
    base = _extract_base_mcp_tool_name(norm)
    if (norm in FORBIDDEN_RAW_EVAL_MCP_TOOLS or base in FORBIDDEN_RAW_EVAL_MCP_TOOLS) and not leased_broker_action:
        raise McpSocketFirewallError(
            MCP_RAW_EVAL_TOOL_FORBIDDEN,
            f"Raw code-eval MCP tool forbidden without leased typed broker wrapper: {tool_name!r}",
        )
    return {"ok": True, "tool_name": norm, "max_approvals": 1}


def _unescape_mountinfo_field(raw: str) -> str:
    return (
        raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def parse_mountinfo(mountinfo_text: str) -> dict[str, dict[str, Any]]:
    """Parse Linux `/proc/self/mountinfo` into a mapping of mountpoint -> metadata (last mount wins)."""
    mounts: dict[str, dict[str, Any]] = {}
    for line in (mountinfo_text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        sep_idx = stripped.find(" - ")
        if sep_idx == -1:
            continue
        left = stripped[:sep_idx].split()
        right = stripped[sep_idx + 3 :].split()
        if len(left) < 6 or len(right) < 3:
            continue
        mount_id = left[0]
        parent_id = left[1]
        major_minor = left[2]
        mount_point = _unescape_mountinfo_field(left[4])
        mount_opts = set(left[5].split(","))
        fs_type = right[0]
        super_opts = set(right[2].split(","))
        mounts[mount_point] = {
            "mount_id": mount_id,
            "parent_id": parent_id,
            "major_minor": major_minor,
            "mount_point": mount_point,
            "mount_opts": mount_opts,
            "fs_type": fs_type,
            "super_opts": super_opts,
        }
    return mounts


def verify_tmpfs_mask_mountinfo(
    mountinfo_text: str,
    required_masked_paths: Iterable[str | Path],
    *,
    baseline_mount_ids: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Assert every required sensitive path is masked with read-only `tmpfs` in mountinfo.

    When `baseline_mount_ids` (captured pre-exec) is supplied, also enforces post-exec mount_id
    stability to detect mid-command remount/unmount tampering.
    """
    required_list = [os.path.normpath(str(p)) for p in required_masked_paths if str(p).strip()]
    if not required_list:
        raise McpSocketFirewallError(
            MCP_MOUNTINFO_MASK_VIOLATION,
            "required_masked_paths must be non-empty",
        )
    parsed = parse_mountinfo(mountinfo_text)
    observed_ids: dict[str, str] = {}
    violations: list[str] = []

    for norm in required_list:
        entry = parsed.get(norm)
        if entry is None:
            violations.append(f"missing_tmpfs_mask:{norm}")
            continue
        if entry["fs_type"] != "tmpfs":
            violations.append(f"non_tmpfs_mask:{norm}:{entry['fs_type']}")
            continue
        if "ro" not in entry["mount_opts"] and "ro" not in entry["super_opts"]:
            violations.append(f"writable_tmpfs_mask:{norm}")
            continue
        observed_ids[norm] = str(entry["mount_id"])
        if baseline_mount_ids is not None:
            prev = baseline_mount_ids.get(norm)
            if prev is None or prev != observed_ids[norm]:
                violations.append(f"mount_id_drifted:{norm}:{prev}->{observed_ids[norm]}")

    if violations:
        raise McpSocketFirewallError(
            MCP_MOUNTINFO_MASK_VIOLATION,
            "; ".join(violations),
        )
    return {"ok": True, "mount_ids": observed_ids, "max_approvals": 1}
