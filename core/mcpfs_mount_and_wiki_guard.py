"""Clean-room MCP VFS mount lease, FUSE/virtio-fs firewall, and 4-Pillar wiki write-back guard.

Enforces ChaosControl ADR-003/ADR-005 single-upfront-approval law:
  - MAX_APPROVALS = 1
  - MID_RUN_APPROVALS_ALLOWED = 0
  - POST_RUN_APPROVALS_ALLOWED = 0

Pure Python stdlib + `core.safe_fs` + `core.linear_jwt_scrubber`.
Zero FUSE / `/dev/fuse` runtime dependency for materialized snapshots.
"""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import stat
import string
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.linear_jwt_scrubber import scrub_jwts_linear
from core.safe_fs import (
    UnsafeFilenameError,
    atomic_write_under_root,
    validate_safe_filename,
)

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

MAX_CATALOG_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_PROJECTED_NODES = 262_144
DEFAULT_TOOL_TIMEOUT_SECONDS = 5.0
DEFAULT_DISCOVERY_TIMEOUT_SECONDS = 5.0

WIKI_PILLARS: tuple[str, ...] = (
    "01_business-domain",
    "02_product",
    "03_technical",
    "04_decisions",
)

CLEARTEXT_HTTP_BEARER_FORBIDDEN = "CLEARTEXT_HTTP_BEARER_FORBIDDEN"
FUSE_DEVICE_EXPOSED_FORBIDDEN = "FUSE_DEVICE_EXPOSED_FORBIDDEN"
VHOST_USER_SOCKET_UNISOLATED = "VHOST_USER_SOCKET_UNISOLATED"
READONLY_MOUNT_MUTATION_BYPASS_FORBIDDEN = "READONLY_MOUNT_MUTATION_BYPASS_FORBIDDEN"
REMOTE_SIDE_EFFECT_UNCERTAIN = "REMOTE_SIDE_EFFECT_UNCERTAIN"
CATALOG_BUDGET_EXCEEDED = "CATALOG_BUDGET_EXCEEDED"
PROJECTED_NODE_CAP_EXCEEDED = "PROJECTED_NODE_CAP_EXCEEDED"
APPROVAL_LAW_VIOLATION = "APPROVAL_LAW_VIOLATION"
WIKI_PILLAR_INVALID = "WIKI_PILLAR_INVALID"
WIKI_PATH_TRAVERSAL_FORBIDDEN = "WIKI_PATH_TRAVERSAL_FORBIDDEN"

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_IS_JUNCTION = getattr(os.path, "isjunction", None)
_FILE_ATTR_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_MACOS_OS_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_BEARER_DELIMS = frozenset(" \t\r\n\v\f\u00a0\"',;)}]>")
_WS_NO_NL = frozenset(" \t\u00a0")
_WS_ALL = frozenset(" \t\u00a0\r\n\v\f")
_AUTH_HEADER_NAMES = ("proxy-authorization", "authorization")
_AUTH_SCHEMES = ("bearer", "basic", "token", "api-key", "apikey", "digest", "negotiate")
_MAX_ESTIMATE_VISITS = 50_000
_NON_REGULAR_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ELOOP", None),
        getattr(errno, "ENXIO", None),
        getattr(errno, "ENOTDIR", None),
        getattr(errno, "EISDIR", None),
        getattr(errno, "EMLINK", None),
    )
    if e is not None
)


class McpVfsGuardError(ValueError):
    """Fail-closed violation raised by the MCP VFS mount and wiki guard."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_positive_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val > 0


def _is_link_or_junction_compat(path: str | Path) -> bool:
    raw = os.fspath(path)
    if os.path.islink(raw):
        return True
    if _IS_JUNCTION is not None:
        try:
            return bool(_IS_JUNCTION(raw))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
    if os.name == "nt":
        try:
            st = os.lstat(raw)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
        if stat.S_ISLNK(st.st_mode):
            return True
        if int(getattr(st, "st_file_attributes", 0)) & _FILE_ATTR_REPARSE_POINT:
            return True
    return False


def _has_non_os_symlink_component(path: Path) -> bool:
    cur = path if path.is_absolute() else (Path.cwd() / path)
    chain: list[Path] = []
    node = cur
    while True:
        chain.append(node)
        if node.parent == node:
            break
        node = node.parent
    for comp in reversed(chain):
        if _is_link_or_junction_compat(comp):
            if sys.platform == "darwin" and str(comp) in _MACOS_OS_SYMLINKS:
                continue
            return True
    return False


def _estimate_payload_metrics(
    obj: Any,
    byte_budget_left: int,
    node_budget_left: int,
    _state: list[int] | None = None,
    _depth: int = 0,
) -> tuple[int, int]:
    """Bounded recursive (byte_count, node_count) estimator safe against DAGs and huge strings/buffers."""
    if _state is None:
        _state = [0, 0]
    _state[0] += 1
    if byte_budget_left < 0 or _depth > 32 or _state[0] > _MAX_ESTIMATE_VISITS:
        return max(byte_budget_left + 1, 1), _state[1]
    if obj is None or isinstance(obj, bool):
        return 5, _state[1]
    if isinstance(obj, int):
        return max(1, (abs(obj).bit_length() + 3) // 3), _state[1]
    if isinstance(obj, float):
        return len(repr(obj)), _state[1]
    if isinstance(obj, (bytes, bytearray)):
        return len(obj), _state[1]
    if isinstance(obj, memoryview):
        return obj.nbytes, _state[1]
    if isinstance(obj, str):
        if len(obj) + 2 > byte_budget_left:
            return len(obj) + 2, _state[1]
        return len(obj.encode("utf-8", errors="replace")) + 2, _state[1]
    if isinstance(obj, Mapping):
        _state[1] += 1
        if _state[1] > node_budget_left:
            return 2, _state[1]
        total = 2
        for k, v in obj.items():
            kb, _ = _estimate_payload_metrics(k, byte_budget_left - total, node_budget_left, _state, _depth + 1)
            total += kb
            if total > byte_budget_left or _state[1] > node_budget_left:
                return total, _state[1]
            vb, _ = _estimate_payload_metrics(v, byte_budget_left - total, node_budget_left, _state, _depth + 1)
            total += vb
            if total > byte_budget_left or _state[1] > node_budget_left:
                return total, _state[1]
        return total, _state[1]
    if isinstance(obj, (list, tuple, set, frozenset)):
        _state[1] += 1
        if _state[1] > node_budget_left:
            return 2, _state[1]
        total = 2
        for item in obj:
            ib, _ = _estimate_payload_metrics(item, byte_budget_left - total, node_budget_left, _state, _depth + 1)
            total += ib
            if total > byte_budget_left or _state[1] > node_budget_left:
                return total, _state[1]
        return total, _state[1]
    try:
        with memoryview(obj) as mv:
            return mv.nbytes, _state[1]
    except TypeError:
        s = repr(obj)
        if len(s) > byte_budget_left:
            return len(s), _state[1]
        return len(s.encode("utf-8", errors="replace")), _state[1]


@dataclass(frozen=True)
class McpVfsMountLease:
    """Single-approval upfront lease bounding an MCP VFS mount projection."""

    lease_id: str
    approvals_granted: int = MAX_APPROVALS
    mid_run_approvals: int = MID_RUN_APPROVALS_ALLOWED
    post_run_approvals: int = POST_RUN_APPROVALS_ALLOWED
    catalog_budget_bytes: int = MAX_CATALOG_BYTES
    projected_node_cap: int = MAX_PROJECTED_NODES
    read_only_mount: bool = True
    allowed_mutating_tools: frozenset[str] = field(default_factory=frozenset)
    per_server_timeout_seconds: float = DEFAULT_DISCOVERY_TIMEOUT_SECONDS
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS

    def validate(self) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "lease_id must be a non-empty string")
        if (
            not _is_strict_int(self.approvals_granted)
            or not _is_strict_int(self.mid_run_approvals)
            or not _is_strict_int(self.post_run_approvals)
            or self.approvals_granted != MAX_APPROVALS
            or self.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED
            or self.post_run_approvals != POST_RUN_APPROVALS_ALLOWED
        ):
            raise McpVfsGuardError(
                APPROVAL_LAW_VIOLATION,
                "Mount lease must satisfy MAX_APPROVALS=1 and 0 mid/post-run approvals",
            )
        if not isinstance(self.read_only_mount, bool):
            raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "read_only_mount must be a bool")
        if not isinstance(self.allowed_mutating_tools, frozenset) or not all(
            isinstance(t, str) and t.strip() for t in self.allowed_mutating_tools
        ):
            raise McpVfsGuardError(
                APPROVAL_LAW_VIOLATION, "allowed_mutating_tools must be a frozenset of non-empty strings"
            )
        if not _is_strict_int(self.catalog_budget_bytes) or not (0 < self.catalog_budget_bytes <= MAX_CATALOG_BYTES):
            raise McpVfsGuardError(
                CATALOG_BUDGET_EXCEEDED,
                f"catalog_budget_bytes must be within (0, {MAX_CATALOG_BYTES}]",
            )
        if not _is_strict_int(self.projected_node_cap) or not (0 < self.projected_node_cap <= MAX_PROJECTED_NODES):
            raise McpVfsGuardError(
                PROJECTED_NODE_CAP_EXCEEDED,
                f"projected_node_cap must be within (0, {MAX_PROJECTED_NODES}]",
            )
        if not _is_positive_finite_number(self.per_server_timeout_seconds) or not _is_positive_finite_number(
            self.tool_timeout_seconds
        ):
            raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "Timeouts must be positive finite numbers")


@dataclass(frozen=True)
class MountSecurityConfig:
    """Workstation mount options audited before allowing MCP VFS projection."""

    endpoint_url: str
    has_bearer_token: bool = False
    exposes_dev_fuse: bool = False
    exposes_vhost_user_socket: bool = False
    isolated_uid_gid: bool = True
    materialized_snapshot: bool = True


def audit_mount_security(config: MountSecurityConfig) -> None:
    """Block cleartext bearer mounts and unisolated FUSE/virtio-fs credential leaks."""
    for flag_name in (
        "has_bearer_token",
        "exposes_dev_fuse",
        "exposes_vhost_user_socket",
        "isolated_uid_gid",
        "materialized_snapshot",
    ):
        if not isinstance(getattr(config, flag_name), bool):
            raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, f"{flag_name} must be a bool")

    if not isinstance(config.endpoint_url, str):
        raise McpVfsGuardError(CLEARTEXT_HTTP_BEARER_FORBIDDEN, "endpoint_url must be a string")
    if "\\" in config.endpoint_url or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in config.endpoint_url):
        raise McpVfsGuardError(CLEARTEXT_HTTP_BEARER_FORBIDDEN, "Control characters or backslashes forbidden in URL")
    parsed = urlsplit(config.endpoint_url.strip())
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise McpVfsGuardError(CLEARTEXT_HTTP_BEARER_FORBIDDEN, "Embedded URL userinfo forbidden")
    scheme = parsed.scheme.lower()
    if config.has_bearer_token and (scheme not in ("https", "wss") or not parsed.hostname):
        raise McpVfsGuardError(
            CLEARTEXT_HTTP_BEARER_FORBIDDEN,
            f"Refusing bearer token over non-TLS endpoint: {config.endpoint_url}",
        )
    if config.exposes_dev_fuse and (
        config.has_bearer_token or not config.isolated_uid_gid or not config.materialized_snapshot
    ):
        raise McpVfsGuardError(
            FUSE_DEVICE_EXPOSED_FORBIDDEN,
            "Unisolated /dev/fuse exposure risks leaking host bearer credentials",
        )
    if config.exposes_vhost_user_socket and (not config.isolated_uid_gid or config.has_bearer_token):
        raise McpVfsGuardError(
            VHOST_USER_SOCKET_UNISOLATED,
            "Unisolated vhost-user socket exposes ambient credentials across UIDs/GIDs",
        )


def discover_servers_isolated(
    servers: Mapping[str, Callable[[float], dict[str, Any]]],
    lease: McpVfsMountLease,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Run per-server discovery with isolated timeout budget and catalog/node caps.

    Note: Python synchronous callables enforce timeouts cooperatively via elapsed-time check.
    """
    lease.validate()
    catalog: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, str]] = []
    total_bytes = 0
    total_nodes = 0

    for server_id, loader in sorted(servers.items()):
        t0 = time.monotonic()
        try:
            payload = loader(lease.per_server_timeout_seconds)
            elapsed = time.monotonic() - t0
            if elapsed > lease.per_server_timeout_seconds:
                raise TimeoutError(
                    f"discovery exceeded {lease.per_server_timeout_seconds:.2f}s ({elapsed:.2f}s)"
                )
            if not isinstance(payload, Mapping):
                raise TypeError("discovery payload must be a mapping")
            snap = dict(payload)
            raw_bytes = snap.get("byte_size", 0)
            raw_nodes = snap.get("node_count", 0)
            if not _is_strict_int(raw_bytes) or raw_bytes < 0:
                raise McpVfsGuardError(
                    CATALOG_BUDGET_EXCEEDED,
                    f"server={server_id} returned invalid byte_size={raw_bytes!r}",
                )
            if not _is_strict_int(raw_nodes) or raw_nodes < 0:
                raise McpVfsGuardError(
                    PROJECTED_NODE_CAP_EXCEEDED,
                    f"server={server_id} returned invalid node_count={raw_nodes!r}",
                )
            remaining_bytes = lease.catalog_budget_bytes - total_bytes
            remaining_nodes = lease.projected_node_cap - total_nodes
            measured_bytes, measured_nodes = _estimate_payload_metrics(snap, remaining_bytes, remaining_nodes)
            est_bytes = max(raw_bytes, measured_bytes)
            est_nodes = max(raw_nodes, measured_nodes, 1)
            if total_bytes + est_bytes > lease.catalog_budget_bytes:
                raise McpVfsGuardError(
                    CATALOG_BUDGET_EXCEEDED,
                    f"server={server_id} would exceed {lease.catalog_budget_bytes} bytes",
                )
            if total_nodes + est_nodes > lease.projected_node_cap:
                raise McpVfsGuardError(
                    PROJECTED_NODE_CAP_EXCEEDED,
                    f"server={server_id} would exceed {lease.projected_node_cap} nodes",
                )
            total_bytes += est_bytes
            total_nodes += est_nodes
            catalog[server_id] = snap
        except McpVfsGuardError:
            raise
        except Exception as exc:
            errors.append({"server_id": server_id, "error": scrub_wiki_secrets(f"{type(exc).__name__}: {exc}")})

    return catalog, errors


def _ensure_real_dir_nofollow(root: Path) -> None:
    """Create missing root segments without following any non-OS symlink/junction ancestor."""
    if _has_non_os_symlink_component(root):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Root or ancestor cannot be symlink: {root}")
    missing: list[Path] = []
    cur = root
    while not os.path.lexists(cur):
        if cur.parent == cur:
            break
        missing.append(cur)
        cur = cur.parent

    if os.name == "posix" and os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(cur, dir_flags)
        except OSError as exc:
            if exc.errno in _NON_REGULAR_ERRNOS:
                raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlinked or invalid ancestor: {cur}") from exc
            raise
        try:
            for seg_path in reversed(missing):
                seg = seg_path.name
                created = False
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in _NON_REGULAR_ERRNOS:
                        raise McpVfsGuardError(
                            WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlinked or invalid directory: {seg}"
                        ) from exc
                    raise
                if created:
                    try:
                        os.fchmod(next_fd, 0o700)
                    except BaseException:
                        os.close(next_fd)
                        raise
                os.close(cur_fd)
                cur_fd = next_fd
        finally:
            os.close(cur_fd)
        return

    if os.path.lexists(cur):
        if _is_link_or_junction_compat(cur):
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlinked/junctioned ancestor: {cur}")
        if not cur.is_dir():
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Ancestor is not a directory: {cur}")
    for seg_path in reversed(missing):
        try:
            seg_path.mkdir(mode=0o700, exist_ok=False)
        except FileExistsError:
            pass
        if _is_link_or_junction_compat(seg_path) or not seg_path.is_dir():
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Root must be a real directory: {seg_path}")


def materialize_snapshot_tree(
    root: str | Path,
    files: Mapping[str, bytes],
    lease: McpVfsMountLease,
    *,
    file_mode: int = 0o600,
) -> tuple[list[Path], list[Path]]:
    """Materialize a FUSE-free snapshot tree using O_NOFOLLOW atomic writes.

    Preserves existing mtime when byte contents and file mode are identical.
    """
    lease.validate()
    if not _is_strict_int(file_mode) or file_mode not in (0o600, 0o444):
        raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "file_mode must be 0o600 or 0o444")

    parsed_entries: list[tuple[tuple[str, ...], bytes]] = []
    total_bytes = 0
    unique_nodes: set[tuple[str, ...]] = set()
    file_paths: set[tuple[str, ...]] = set()
    dir_prefixes: set[tuple[str, ...]] = set()
    for rel_path, data in sorted(files.items()):
        if not isinstance(data, bytes):
            raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, f"Snapshot value for {rel_path!r} must be bytes")
        parts = _safe_subpath_parts(rel_path)
        folded = tuple(p.casefold() for p in parts)
        if folded in file_paths or folded in dir_prefixes:
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Colliding snapshot path: {rel_path!r}")
        for i in range(1, len(parts)):
            prefix = folded[:i]
            if prefix in file_paths:
                raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"File/dir collision in snapshot: {rel_path!r}")
            dir_prefixes.add(prefix)
            unique_nodes.add(parts[:i])
        file_paths.add(folded)
        unique_nodes.add(parts)
        total_bytes += len(data)
        parsed_entries.append((parts, data))

    if total_bytes > lease.catalog_budget_bytes:
        raise McpVfsGuardError(
            CATALOG_BUDGET_EXCEEDED,
            f"Snapshot size {total_bytes} exceeds {lease.catalog_budget_bytes}",
        )
    if len(unique_nodes) > lease.projected_node_cap:
        raise McpVfsGuardError(
            PROJECTED_NODE_CAP_EXCEEDED,
            f"Snapshot node count {len(unique_nodes)} exceeds {lease.projected_node_cap}",
        )

    base = Path(root)
    _ensure_real_dir_nofollow(base)

    written: list[Path] = []
    unchanged: list[Path] = []
    for parts, data in parsed_entries:
        target = base.joinpath(*parts)
        if _exists_same_bytes_and_mode_under_root(base, parts, data, file_mode):
            unchanged.append(target)
            continue
        _write_under_root_guarded(base, parts, data, mode=file_mode)
        written.append(target)
    return written, unchanged


def execute_tool_guarded(
    tool_name: str,
    *,
    mutating: bool,
    lease: McpVfsMountLease,
    runner: Callable[[float], Any],
    via_ioctl_or_wrapper: bool = False,
) -> dict[str, Any]:
    """Gate executable mcpfs tool invocations against read-only mount bypass and timeouts.

    Note: Python synchronous callables enforce timeouts cooperatively via elapsed-time check.
    """
    lease.validate()
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "tool_name must be a non-empty string")
    if not isinstance(mutating, bool) or not isinstance(via_ioctl_or_wrapper, bool):
        raise McpVfsGuardError(APPROVAL_LAW_VIOLATION, "mutating and via_ioctl_or_wrapper must be bool")
    if mutating and lease.read_only_mount and tool_name not in lease.allowed_mutating_tools:
        origin = "ioctl/wrapper" if via_ioctl_or_wrapper else "direct"
        raise McpVfsGuardError(
            READONLY_MOUNT_MUTATION_BYPASS_FORBIDDEN,
            f"Unleased mutating tool '{tool_name}' blocked behind read-only mount ({origin})",
        )

    t0 = time.monotonic()
    try:
        result = runner(lease.tool_timeout_seconds)
        elapsed = time.monotonic() - t0
        if elapsed > lease.tool_timeout_seconds:
            raise TimeoutError(f"tool exceeded {lease.tool_timeout_seconds:.2f}s ({elapsed:.2f}s)")
        return {
            "status": "OK",
            "tool_name": tool_name,
            "mutating": mutating,
            "elapsed_seconds": round(elapsed, 4),
            "result": result,
        }
    except TimeoutError as exc:
        if mutating:
            payload = json.dumps([lease.lease_id, tool_name, time.monotonic_ns()], separators=(",", ":")).encode(
                "utf-8"
            )
            return {
                "status": REMOTE_SIDE_EFFECT_UNCERTAIN,
                "tool_name": tool_name,
                "mutating": True,
                "timeout_seconds": lease.tool_timeout_seconds,
                "error": scrub_wiki_secrets(str(exc)),
                "receipt_hash": hashlib.sha256(payload).hexdigest(),
            }
        raise


def _skip_optional_escaped_quote(text: str, pos: int) -> int:
    n = len(text)
    if pos + 1 < n and text[pos] == "\\" and text[pos + 1] in ("\"", "'"):
        return pos + 2
    if pos < n and text[pos] in ("\"", "'"):
        return pos + 1
    return pos


def _skip_ws_and_quotes(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        if text[pos] in _WS_ALL:
            pos += 1
            continue
        nxt = _skip_optional_escaped_quote(text, pos)
        if nxt != pos:
            pos = nxt
            continue
        break
    return pos


def _scrub_auth_headers_linear(text: str) -> str:
    """Strictly O(n) 1:1 ASCII-case-insensitive scrubber for Authorization credentials."""
    lower = text.translate(_ASCII_LOWER)
    if "authorization" not in lower:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        best_idx = -1
        best_len = 0
        for hdr in _AUTH_HEADER_NAMES:
            idx = lower.find(hdr, pos)
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx = idx
                best_len = len(hdr)
        if best_idx == -1:
            out.append(text[pos:])
            break
        cur = _skip_optional_escaped_quote(text, best_idx + best_len)
        while cur < n and text[cur] in _WS_NO_NL:
            cur += 1
        if cur >= n or text[cur] != ":":
            out.append(text[pos:best_idx + best_len])
            pos = best_idx + best_len
            continue
        cur = _skip_ws_and_quotes(text, cur + 1)
        matched_scheme = ""
        for scheme in _AUTH_SCHEMES:
            if lower.startswith(scheme, cur):
                after = cur + len(scheme)
                if after < n and text[after] in _WS_ALL:
                    matched_scheme = scheme
                    break
        if not matched_scheme:
            out.append(text[pos:cur])
            pos = cur
            continue
        tok_start = cur + len(matched_scheme)
        while tok_start < n and text[tok_start] in _WS_ALL:
            tok_start += 1
        tok_start = _skip_optional_escaped_quote(text, tok_start)
        tok_end = tok_start
        while tok_end < n:
            if text[tok_end] in _BEARER_DELIMS:
                break
            if text[tok_end] == "\\" and tok_end + 1 < n and text[tok_end + 1] in ("\"", "'"):
                break
            tok_end += 1
        if tok_end == tok_start:
            out.append(text[pos:tok_start])
            pos = tok_start
            continue
        out.append(text[pos:tok_start])
        out.append("[REDACTED_TOKEN]")
        pos = tok_end
    return "".join(out)


def scrub_wiki_secrets(text: str) -> str:
    """Linear-time scrubbing of JWTs and Authorization credentials."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    return _scrub_auth_headers_linear(scrub_jwts_linear(text))


def write_wiki_note_safe(
    wiki_root: str | Path,
    pillar: str,
    filename: str,
    content: str,
) -> tuple[Path, bool]:
    """Safely write a secret-scrubbed Markdown note into one of the 4 Wiki pillars.

    Returns ``(path, changed)`` and preserves mtime when scrubbed bytes and mode are identical.
    """
    if not isinstance(pillar, str) or pillar not in WIKI_PILLARS:
        raise McpVfsGuardError(
            WIKI_PILLAR_INVALID,
            f"Pillar '{pillar}' not in {WIKI_PILLARS}",
        )
    try:
        safe_name = validate_safe_filename(filename)
    except UnsafeFilenameError as exc:
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, str(exc)) from exc

    base = Path(wiki_root)
    pillar_dir = base / pillar
    if _has_non_os_symlink_component(base) or _is_link_or_junction_compat(pillar_dir):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, "Symlinked wiki directory forbidden")
    _ensure_real_dir_nofollow(base)

    parts = (pillar, safe_name)
    target = base.joinpath(*parts)
    payload = scrub_wiki_secrets(content).encode("utf-8")
    if _exists_same_bytes_and_mode_under_root(base, parts, payload, 0o600):
        return target, False

    _write_under_root_guarded(base, parts, payload, mode=0o600)
    return target, True


def _safe_subpath_parts(rel_path: str) -> tuple[str, ...]:
    if not isinstance(rel_path, str) or "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Unsafe relative path: {rel_path!r}")
    parts = rel_path.split("/")
    if not parts or any(not p for p in parts):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Empty segment in relative path: {rel_path!r}")
    for part in parts:
        if part in (".", ".."):
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Traversal segment in {rel_path!r}")
        try:
            validate_safe_filename(part)
        except UnsafeFilenameError as exc:
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, str(exc)) from exc
    return tuple(parts)


def _write_under_root_guarded(base: Path, parts: tuple[str, ...], payload: bytes, *, mode: int) -> None:
    if _has_non_os_symlink_component(base):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlink/junction blocked: {base}")
    cur = base
    for seg in parts:
        cur = cur / seg
        if _is_link_or_junction_compat(cur):
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlink/junction blocked: {seg}")
    if os.name == "nt" and mode == 0o444 and cur.exists():
        os.chmod(cur, 0o600)
    try:
        atomic_write_under_root(base, parts, payload, mode=mode, parent_mode=0o700)
    except OSError as exc:
        if exc.errno in _NON_REGULAR_ERRNOS:
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Non-regular path blocked: {exc}") from exc
        raise


def _read_fd_exact_if_matching(fd: int, payload: bytes, expected_mode: int) -> bool:
    st = os.fstat(fd)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, "Non-regular target blocked")
    if os.name == "posix" and stat.S_IMODE(st.st_mode) != expected_mode:
        return False
    if st.st_size != len(payload):
        return False
    chunks: list[bytes] = []
    remaining = len(payload) + 1
    while remaining > 0:
        try:
            chunk = os.read(fd, min(65536, remaining))
        except BlockingIOError as exc:
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, "Blocking target refused") from exc
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks) == payload


def _exists_same_bytes_and_mode_under_root(
    base: Path, parts: tuple[str, ...], payload: bytes, expected_mode: int
) -> bool:
    if os.name == "posix" and os.open in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(base, dir_flags)
        except OSError as exc:
            if exc.errno in _NON_REGULAR_ERRNOS:
                raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Unsafe root: {base}") from exc
            raise
        try:
            for seg in parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    return False
                except OSError as exc:
                    if exc.errno in _NON_REGULAR_ERRNOS:
                        raise McpVfsGuardError(
                            WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Unsafe directory segment: {seg}"
                        ) from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
            try:
                rfd = os.open(
                    parts[-1],
                    os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                return False
            except OSError as exc:
                if exc.errno in _NON_REGULAR_ERRNOS:
                    raise McpVfsGuardError(
                        WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Non-regular target blocked: {parts[-1]}"
                    ) from exc
                raise
            try:
                return _read_fd_exact_if_matching(rfd, payload, expected_mode)
            finally:
                os.close(rfd)
        finally:
            os.close(cur_fd)

    cur = base
    for seg in parts[:-1]:
        cur = cur / seg
        if _is_link_or_junction_compat(cur):
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlink/junction blocked: {seg}")
        if not cur.exists():
            return False
    target = cur / parts[-1]
    if _is_link_or_junction_compat(target):
        raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Symlink/junction blocked: {parts[-1]}")
    try:
        rfd = os.open(target, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in _NON_REGULAR_ERRNOS:
            raise McpVfsGuardError(WIKI_PATH_TRAVERSAL_FORBIDDEN, f"Non-regular target blocked: {target}") from exc
        raise
    try:
        return _read_fd_exact_if_matching(rfd, payload, expected_mode)
    finally:
        os.close(rfd)
