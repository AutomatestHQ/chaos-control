#!/usr/bin/env python3
"""
shaft_mcp_client.py - Pure-stdlib client & two-layer mutability firewall for local `shaft-mcp`.

Transports:
  - Loopback Streamable-HTTP (`http.client.HTTPConnection` on 127.0.0.1 / [::1] / localhost only)
    with optional 0600 lease bearer token from `~/.chaos-control/runtime/shaft-mcp-lease.json`.
  - Stdio JSON-RPC 2.0 (`subprocess.Popen(..., shell=False)`) executing
    `initialize` -> `notifications/initialized` -> `tools/call`.

Zero third-party dependencies, zero `input()`, zero secret logging.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import queue
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402

try:
    from browser_bridge import redact_devtools_ws_url as _redact_devtools_ws_url  # noqa: E402
except ImportError:
    _DESKTOP_DIR = Path(__file__).resolve().parent
    if str(_DESKTOP_DIR) not in sys.path:
        sys.path.insert(0, str(_DESKTOP_DIR))
    try:
        from browser_bridge import redact_devtools_ws_url as _redact_devtools_ws_url  # noqa: E402
    except ImportError:  # pragma: no cover
        def _redact_devtools_ws_url(text: str) -> str:
            return str(text or "")

MCP_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_LEASE_PATH = Path.home() / ".chaos-control" / "runtime" / "shaft-mcp-lease.json"
LOW_RAM_LAZY_THRESHOLD_BYTES = 4 * 1024 * 1024 * 1024

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_MAX_LEASE_BYTES = 16_384
_MAX_TOOL_INDEX_BYTES = 8 * 1024 * 1024
_MAX_RPC_RESPONSE_BYTES = 8 * 1024 * 1024
_MIN_TIMEOUT_S = 1.0
_MAX_TIMEOUT_S = 300.0
_DEFAULT_TIMEOUT_S = 30.0
_MAX_BLOCKED_SCAN_DEPTH = 10
_MAX_REDACT_DEPTH = 32

SHAFT_GATEWAY_TOOL_MAP: dict[str, str] = {
    "shaft.list_toolsets": "shaft_list_toolsets",
    "shaft.find_tools": "shaft_find_tools",
    "shaft.describe_tool": "shaft_describe_tool",
    "shaft.call_tool": "shaft_call_tool",
}
GATEWAY_TOOL_NAMES: frozenset[str] = frozenset(SHAFT_GATEWAY_TOOL_MAP.keys()) | frozenset(
    SHAFT_GATEWAY_TOOL_MAP.values()
)

_SQL_ALLOWED_LEADING = frozenset({"SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE"})
_SQL_FORBIDDEN_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "COPY",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "CREATE",
        "REPLACE",
        "VACUUM",
        "MERGE",
        "CALL",
        "EXEC",
        "EXECUTE",
        "LOAD_EXTENSION",
        "DO",
        "SET",
        "LOCK",
        "COMMENT",
        "PREPARE",
        "DEALLOCATE",
        "ANALYZE",
        "REINDEX",
        "CLUSTER",
        "CHECKPOINT",
        "SET_CONFIG",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "LO_EXPORT",
        "LO_IMPORT",
        "QUERY_TO_XML",
        "PG_READ_FILE",
        "PG_WRITE_FILE",
        "PG_EXECUTE_SERVER_PROGRAM",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "DBLINK_EXEC",
        "DBLINK",
        "LO_UNLINK",
        "LOAD_FILE",
    }
)
_SQL_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SQL_INTO_RE = re.compile(r"\bINTO\b", re.IGNORECASE)
_SQL_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_STDIO_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "USER",
        "LOGNAME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "JAVA_HOME",
    }
)
_SCRUBBED_CHILD_ENV_PREFIXES = (
    "CHAOS_KS_PASS",
    "CHAOS_RELAY_SECRET",
    "CHAOS_CONTROL_SECRET",
    "CHAOS_E2EE_",
    "CHAOS_OWNER_PBKDF2_SALT_B64",
    "SIGNING_KS_PASS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GDRIVE_CLIENT_SECRET",
    "GDRIVE_REFRESH_TOKEN",
    "GEMINI_API_KEY",
)
_ENV_SECRET_SUBSTRINGS = ("TOKEN", "KEY", "SECRET", "PASS", "AUTH")
_DB_TOOL_HINTS = ("db_", "sql_", "_sql", "_db", "query")
_DB_QUERY_KEYS = ("query", "sql")
_OCULIX_HINTS = ("oculix", "visual_verify", "visual_assert", "visual_diff")
_BROWSER_ATTACH_HINTS = ("browser_attach", "cdp_attach", "bidi_attach", "live_browser", "attach_browser")


def _validate_loopback_host(host: str) -> str:
    clean = (host or "").strip()
    if not clean or "%" in clean or any(ch.isspace() for ch in clean):
        raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}")
    if clean.startswith("[") or clean.endswith("]"):
        if not (clean.startswith("[") and clean.endswith("]")):
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}")
        inner = clean[1:-1]
        if "[" in inner or "]" in inner:
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}")
        try:
            ip = ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}") from exc
        if ip.ipv4_mapped is not None or not ip.is_loopback:
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}")
        return str(ip)
    low = clean.lower()
    if low in ("127.0.0.1", "::1"):
        return low
    if low == "localhost":
        try:
            infos = socket.getaddrinfo("localhost", None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: failed to resolve host {host!r}") from exc
        if not infos:
            raise ValueError(f"NON_LOOPBACK_FORBIDDEN: empty resolution for host {host!r}")
        pinned_ip = ""
        for info in infos:
            sockaddr = info[4]
            addr = str(sockaddr[0]) if sockaddr else ""
            if not addr or "%" in addr:
                raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected resolved address {addr!r}")
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError as exc:
                raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected resolved address {addr!r}") from exc
            if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None) or not ip.is_loopback:
                raise ValueError(f"NON_LOOPBACK_FORBIDDEN: localhost resolved to non-loopback {addr!r}")
            if not pinned_ip:
                pinned_ip = str(ip)
        return pinned_ip
    try:
        ip = ipaddress.ip_address(low)
    except ValueError as exc:
        raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}") from exc
    if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None) or not ip.is_loopback:
        raise ValueError(f"NON_LOOPBACK_FORBIDDEN: rejected host {host!r}")
    return str(ip)


def _validate_http_path(http_path: str | None) -> str:
    raw = "/mcp" if http_path is None else str(http_path)
    if not raw:
        raise ValueError("INVALID_HTTP_PATH: http_path must not be empty")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in raw):
        raise ValueError(f"INVALID_HTTP_PATH: rejected whitespace/control/non-ASCII chars in {raw!r}")
    if "#" in raw or "\\" in raw or ".." in raw.split("/"):
        raise ValueError(f"INVALID_HTTP_PATH: rejected unsafe path characters in {raw!r}")
    if "://" in raw or not raw.startswith("/") or raw.startswith("//"):
        raise ValueError(f"INVALID_HTTP_PATH: http_path must start with a single '/' ({raw!r})")
    return raw


def _clamp_timeout_s(timeout_s: float | None, default: float = _DEFAULT_TIMEOUT_S) -> float:
    if timeout_s is None or isinstance(timeout_s, bool):
        return default
    try:
        val = float(timeout_s)
    except (TypeError, ValueError):
        return default
    if val != val or val in (float("inf"), float("-inf")):
        return default
    return max(_MIN_TIMEOUT_S, min(_MAX_TIMEOUT_S, val))


def _host_total_ram_bytes() -> int | None:
    try:
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) * 1024
    except Exception:
        pass
    try:
        if hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
                return pages * page_size
    except Exception:
        pass
    return None


def should_lazy_boot_shaft(ram_bytes: int | None = None) -> bool:
    total = _host_total_ram_bytes() if ram_bytes is None else ram_bytes
    return total is not None and total <= LOW_RAM_LAZY_THRESHOLD_BYTES


def discover_shaft_mcp_command(
    runtime_root: str | Path | None = None,
    *,
    which_fn: Any | None = None,
    home: Path | None = None,
) -> list[str] | None:
    """Locate an executable `shaft-mcp` binary for warm stdio JSON-RPC transport."""
    import shutil as _shutil

    eff_which = which_fn if which_fn is not None else _shutil.which
    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    env_override = os.environ.get("CHAOS_SHAFT_MCP_PATH", "").strip()
    candidates: list[Path] = []
    if env_override and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in env_override):
        candidates.append(Path(env_override).expanduser())
    base = (
        Path(runtime_root).expanduser()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime" / "shaft")
    )
    if os.name == "nt":
        candidates.extend([base / "bin" / "shaft-mcp.cmd", base / "bin" / "shaft-mcp.exe", base / "bin" / "shaft-mcp"])
    else:
        candidates.append(base / "bin" / "shaft-mcp")
    for cand in candidates:
        try:
            if cand.is_file() and os.access(cand, os.X_OK):
                return [str(cand)]
        except OSError:
            continue
    found = eff_which("shaft-mcp")
    if found:
        cand = Path(found)
        try:
            if cand.is_file() and os.access(cand, os.X_OK):
                return [str(cand)]
        except OSError:
            pass
    return None


def write_shaft_mcp_lease(path: str | Path, lease_data: dict[str, Any]) -> None:
    if not isinstance(lease_data, dict):
        raise ValueError("lease_data must be a dict")
    raw = (json.dumps(lease_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_regular_file(Path(path).expanduser(), raw, mode=0o600)


def read_shaft_mcp_lease(path: str | Path | None = None) -> dict[str, Any] | None:
    target = Path(path).expanduser() if path is not None else DEFAULT_LEASE_PATH
    if os.name == "posix":
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(target, open_flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or (stat.S_IMODE(st.st_mode) & 0o077) != 0
                or (hasattr(os, "geteuid") and st.st_uid != os.geteuid())
            ):
                return None
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, _MAX_LEASE_BYTES + 1 - total)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_LEASE_BYTES:
                    return None
                chunks.append(chunk)
            raw = b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)
    else:
        raw = read_regular_file(target, limit=_MAX_LEASE_BYTES)
    if not raw:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def normalize_shaft_tool_name(name: str) -> str:
    clean = str(name or "").strip()
    return SHAFT_GATEWAY_TOOL_MAP.get(clean, clean)


def map_gateway_call_args(gateway_tool: str, args: dict[str, Any] | None) -> dict[str, Any]:
    if args is not None and not isinstance(args, dict):
        raise ValueError("INVALID_ARGUMENTS: args must be a dict or None")
    mapped_tool = normalize_shaft_tool_name(gateway_tool)
    src = dict(args) if args is not None else {}
    if mapped_tool == "shaft_list_toolsets":
        return {}
    if mapped_tool == "shaft_find_tools":
        out: dict[str, Any] = {}
        for k in ("query", "toolset", "limit"):
            if k in src and src[k] is not None:
                out[k] = src[k]
        return out
    if mapped_tool == "shaft_describe_tool":
        name_val = src.get("name") if "name" in src else src.get("tool")
        return {"name": str(name_val or "").strip()}
    if mapped_tool == "shaft_call_tool":
        name_val = src.get("name") if "name" in src else src.get("tool")
        raw_args = src["arguments"] if "arguments" in src else src.get("args", {})
        if raw_args is not None and not isinstance(raw_args, dict):
            raise ValueError("INVALID_ARGUMENTS: shaft_call_tool arguments must be a dict or None")
        call_args = dict(raw_args) if raw_args is not None else {}
        return {"name": str(name_val or "").strip(), "arguments": call_args}
    return src


def _strip_sql_comments_and_literals(sql: str) -> tuple[str, str | None]:
    """Replace `--`, `/* */` comments and single/dollar-quoted string literals with spaces."""
    if "\x00" in sql:
        return "", "SQL contains NUL byte"
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "#":
            return "", "SQL '#' comment syntax forbidden"
        if ch in ('"', "`", "[", "]"):
            return "", f"Quoted identifier delimiter {ch!r} forbidden in read-only SQL check"
        if ch == "-" and nxt == "-":
            after = sql[i + 2] if i + 2 < n else ""
            if after and not after.isspace():
                return "", "Ambiguous SQL '--' without trailing whitespace forbidden"
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            if i + 2 < n and sql[i + 2] == "!":
                return "", "SQL executable comment '/*!' forbidden"
            end = sql.find("*/", i + 2)
            if end < 0:
                return "", "Unclosed SQL block comment"
            out.append(" ")
            i = end + 2
            continue
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\":
                    return "", "Backslash escape in SQL string literal forbidden"
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return "", "Unclosed SQL string literal"
            out.append(" ")
            continue
        if ch == "$":
            m = _SQL_DOLLAR_TAG_RE.match(sql, i)
            if m is not None:
                tag = m.group(0)
                end = sql.find(tag, m.end())
                if end < 0:
                    return "", "Unclosed SQL dollar-quoted literal"
                out.append(" ")
                i = end + len(tag)
                continue
        out.append(ch)
        i += 1
    return "".join(out), None


def is_sql_read_only(sql: Any) -> tuple[bool, str]:
    """Strict read-only SQL check allowing a single SELECT/WITH/EXPLAIN/SHOW/DESCRIBE statement."""
    if not isinstance(sql, str):
        return False, "SQL query must be a string"
    stripped, err = _strip_sql_comments_and_literals(sql)
    if err is not None:
        return False, err
    clean = stripped.strip()
    if not clean:
        return False, "SQL query is empty"
    if clean.endswith(";"):
        clean = clean[:-1].rstrip()
    if ";" in clean:
        return False, "Multiple SQL statements forbidden"
    if _SQL_INTO_RE.search(clean):
        return False, "SQL INTO clause forbidden"
    tokens = [t.upper() for t in _SQL_TOKEN_RE.findall(clean)]
    if not tokens:
        return False, "SQL query contains no statement keyword"
    if tokens[0] not in _SQL_ALLOWED_LEADING:
        return False, f"SQL leading keyword '{tokens[0]}' not allowed in read-only mode"
    for tok in tokens:
        if tok in _SQL_FORBIDDEN_KEYWORDS:
            return False, f"SQL keyword '{tok}' forbidden in read-only mode"
    return True, ""


def _normalize_token(val: str) -> str:
    import unicodedata
    norm = unicodedata.normalize("NFKC", val)
    norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    return norm.strip().lower()


def _args_match_blocked_app(
    args: Any,
    blocked_apps: Iterable[str],
    *,
    _depth: int = 0,
) -> bool:
    norm_blocks = (
        blocked_apps
        if isinstance(blocked_apps, frozenset) and _depth > 0
        else frozenset(_normalize_token(b) for b in blocked_apps if isinstance(b, str) and _normalize_token(b))
    )
    if not norm_blocks or args is None:
        return False
    if _depth > _MAX_BLOCKED_SCAN_DEPTH:
        return True
    if isinstance(args, str):
        low = _normalize_token(args)
        return bool(low and any(blk in low for blk in norm_blocks))
    if isinstance(args, dict):
        for k, v in args.items():
            if isinstance(k, str):
                k_low = _normalize_token(k)
                if k_low and any(blk in k_low for blk in norm_blocks):
                    return True
            if isinstance(v, str):
                low = _normalize_token(v)
                if low and any(blk in low for blk in norm_blocks):
                    return True
            elif isinstance(v, (dict, list, tuple, set, frozenset)):
                if _args_match_blocked_app(v, norm_blocks, _depth=_depth + 1):
                    return True
    elif isinstance(args, (list, tuple, set, frozenset)):
        for item in args:
            if isinstance(item, str):
                low = _normalize_token(item)
                if low and any(blk in low for blk in norm_blocks):
                    return True
            elif isinstance(item, (dict, list, tuple, set, frozenset)):
                if _args_match_blocked_app(item, norm_blocks, _depth=_depth + 1):
                    return True
    return False


def _index_tools_map(tool_index: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not isinstance(tool_index, dict):
        return {}
    raw_tools = tool_index.get("tools") if "schemaVersion" in tool_index or "tools" in tool_index else tool_index
    indexed: dict[str, dict[str, Any]] = {}
    if isinstance(raw_tools, list):
        for entry in raw_tools:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"].strip():
                indexed[entry["name"].strip()] = entry
    elif isinstance(raw_tools, dict):
        for key, entry in raw_tools.items():
            if isinstance(key, str) and isinstance(entry, dict):
                indexed[key.strip()] = entry
    return indexed


def verify_and_load_tool_index(
    data: dict[str, Any] | bytes | str,
    *,
    expected_sha256: str = "",
) -> dict[str, Any]:
    """Validate `tool-index.json` (`schemaVersion: '1.1'`) and optionally verify SHA-256 digest."""
    if isinstance(data, bytes):
        raw_bytes = data
        doc = json.loads(raw_bytes.decode("utf-8"))
    elif isinstance(data, str):
        raw_bytes = data.encode("utf-8")
        doc = json.loads(data)
    elif isinstance(data, dict):
        doc = data
        raw_bytes = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    else:
        raise ValueError("TOOL_INDEX_INVALID: expected dict, bytes, or JSON string")
    if not isinstance(doc, dict):
        raise ValueError("TOOL_INDEX_INVALID: root must be a JSON object")

    computed = hashlib.sha256(raw_bytes).hexdigest()
    want = (expected_sha256 or "").strip().lower()
    if want:
        if not _HEX64_RE.fullmatch(want) or not hmac.compare_digest(computed, want):
            raise ValueError("TOOL_INDEX_SHA256_MISMATCH: tool-index.json digest verification failed")

    schema_ver = str(doc.get("schemaVersion") or "").strip()
    if schema_ver != "1.1":
        raise ValueError(f"TOOL_INDEX_SCHEMA_INVALID: expected schemaVersion '1.1', got {schema_ver!r}")

    tools_map = _index_tools_map(doc)
    shaft_ver = str(doc.get("shaftVersion") or doc.get("shaft_version") or doc.get("version") or "").strip()
    return {
        "schemaVersion": schema_ver,
        "shaft_version": shaft_ver,
        "sha256": computed,
        "tool_count": len(tools_map),
        "tools_map": tools_map,
        "raw": doc,
    }


def load_tool_index_from_file(path: str | Path, *, expected_sha256: str = "") -> dict[str, Any]:
    raw = read_regular_file(Path(path).expanduser(), limit=_MAX_TOOL_INDEX_BYTES)
    if raw is None:
        raise ValueError("TOOL_INDEX_UNAVAILABLE: tool-index.json missing, non-regular, or oversized")
    return verify_and_load_tool_index(raw, expected_sha256=expected_sha256)


def _is_db_read_tool(tool_name: str) -> bool:
    low = tool_name.strip().lower()
    if low == "db_query":
        return True
    return any(hint in low for hint in _DB_TOOL_HINTS)


def evaluate_shaft_call_policy(
    tool_name: str,
    args: dict[str, Any] | None = None,
    *,
    has_lease: bool = False,
    blocked_apps: Iterable[str] = (),
    tool_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Two-layer mutability firewall for `shaft.call_tool`."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        return {"allowed": False, "error_code": "INVALID_TOOL_NAME", "error": "Tool name must be a non-empty string"}
    clean_name = tool_name.strip()
    if clean_name in GATEWAY_TOOL_NAMES or normalize_shaft_tool_name(clean_name) in GATEWAY_TOOL_NAMES:
        return {
            "allowed": False,
            "error_code": "RECURSIVE_GATEWAY_FORBIDDEN",
            "error": f"Recursive call to gateway tool '{clean_name}' is forbidden",
        }

    if args is not None and not isinstance(args, dict):
        return {
            "allowed": False,
            "error_code": "INVALID_ARGUMENTS",
            "error": "Tool arguments must be a dict or None",
        }
    call_args = args if args is not None else {}
    if _args_match_blocked_app(call_args, blocked_apps):
        return {
            "allowed": False,
            "error_code": "BLOCKED_APP_VISIBLE",
            "error": "Target app/window is blocked by owner policy",
        }

    if _is_db_read_tool(clean_name):
        checked_sql = False
        for key in _DB_QUERY_KEYS:
            if key in call_args:
                checked_sql = True
                ok_sql, sql_err = is_sql_read_only(call_args[key])
                if not ok_sql:
                    code = "SQL_WRITE_FORBIDDEN" if has_lease else "UNLEASED_MUTATION_FORBIDDEN"
                    return {"allowed": False, "error_code": code, "error": f"SQL policy denied: {sql_err}"}
        if clean_name.lower() == "db_query" and not checked_sql:
            code = "SQL_WRITE_FORBIDDEN" if has_lease else "UNLEASED_MUTATION_FORBIDDEN"
            return {"allowed": False, "error_code": code, "error": "db_query requires a string 'query' or 'sql' parameter"}

    tools_map = _index_tools_map(tool_index)
    entry = tools_map.get(clean_name)
    mutability = str(entry.get("mutability") or "").strip().upper() if isinstance(entry, dict) else ""

    if not has_lease:
        if entry is None or mutability != "READ_ONLY":
            return {
                "allowed": False,
                "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                "error": (
                    f"UNLEASED_MUTATION_FORBIDDEN: '{clean_name}' is not verified READ_ONLY in tool-index.json"
                ),
            }
    return {"allowed": True, "mutability": mutability or "UNKNOWN"}


def _parse_mcp_http_response(body: bytes, content_type: str) -> dict[str, Any]:
    if len(body) > _MAX_RPC_RESPONSE_BYTES:
        raise ValueError("MCP HTTP response exceeds size limit")
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if "text/event-stream" in (content_type or "").lower():
        last_obj: dict[str, Any] = {}
        for line in text.splitlines():
            if line.startswith("data:"):
                raw = line[5:].strip()
                if not raw or raw == "[DONE]":
                    continue
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    last_obj = parsed
        return last_obj
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("MCP HTTP response must be a JSON object")
    return parsed


class ShaftMcpClient:
    """Loopback Streamable-HTTP or stdio JSON-RPC 2.0 client for local `shaft-mcp`."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int | None = None,
        transport: str = "auto",
        http_path: str = "/mcp",
        lease_path: str | Path | None = None,
        bearer_token: str | None = None,
        command: list[str] | None = None,
        toolsets: str | None = None,
        tool_index_path: str | Path | None = None,
        tool_index_sha256: str = "",
        portal_token_store: Any | None = None,
        timeout_s: float = _DEFAULT_TIMEOUT_S,
        lazy_boot: bool | None = None,
        blocked_apps: Iterable[str] = (),
        env: dict[str, str] | None = None,
    ) -> None:
        clean_transport = str(transport or "auto").strip().lower()
        if clean_transport not in ("auto", "http", "stdio"):
            raise ValueError(f"Unsupported transport {transport!r}")
        if clean_transport == "auto":
            clean_transport = "stdio" if (command and port is None) else "http"
        self.transport = clean_transport
        self.host = _validate_loopback_host(host) if self.transport == "http" else "127.0.0.1"
        self.port = int(port) if port is not None else None
        self.http_path = _validate_http_path(http_path)
        self.lease_path = Path(lease_path).expanduser() if lease_path is not None else DEFAULT_LEASE_PATH
        self._explicit_bearer = (bearer_token or "").strip() or None
        self._bearer_token: str | None = self._explicit_bearer
        self.command = [str(x) for x in command] if command else None
        self.toolsets = (
            os.environ.get("SHAFT_MCP_TOOLSETS", "").strip()
            if toolsets is None
            else str(toolsets).strip()
        )
        self.tool_index_path = Path(tool_index_path).expanduser() if tool_index_path is not None else None
        self.tool_index_sha256 = (tool_index_sha256 or "").strip().lower()
        self.portal_token_store = portal_token_store
        self.timeout_s = _clamp_timeout_s(timeout_s)
        self.lazy_boot = should_lazy_boot_shaft() if lazy_boot is None else bool(lazy_boot)
        self.blocked_apps: frozenset[str] = frozenset(
            _normalize_token(x) for x in blocked_apps if isinstance(x, str) and _normalize_token(x)
        )
        self._extra_env = dict(env or {})

        self._lock = threading.RLock()
        self._req_seq = 0
        self._connected = False
        self._session_id: str | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_queue: queue.Queue[str | Exception | None] | None = None
        self._stdout_reader: threading.Thread | None = None
        self._wayland_token_cache: str = ""
        self._shaft_version = ""
        self._tools_map: dict[str, dict[str, Any]] = {}
        self._tool_index_raw: dict[str, Any] | None = None
        self._tool_index_sha256 = ""

        if self.tool_index_path is not None and self.tool_index_path.exists():
            self.load_tool_index(self.tool_index_path, expected_sha256=self.tool_index_sha256)

    def __enter__(self) -> "ShaftMcpClient":
        if not self.lazy_boot:
            self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def connected(self) -> bool:
        return bool(self._connected)

    @property
    def tool_count(self) -> int:
        return len(self._tools_map)

    @property
    def shaft_version(self) -> str:
        return self._shaft_version

    def get_tool_entry(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._tools_map.get(str(name or "").strip())
            return copy.deepcopy(entry) if isinstance(entry, dict) else None

    def get_tool_index_snapshot(self) -> dict[str, Any] | None:
        with self._lock:
            return copy.deepcopy(self._tool_index_raw) if self._tool_index_raw is not None else None

    def _read_wayland_restore_token(self) -> str:
        tok = ""
        if self.portal_token_store is not None:
            loader = getattr(self.portal_token_store, "load_token", None)
            if callable(loader):
                try:
                    tok = str(loader() or "").strip()
                except Exception:
                    tok = ""
        if not tok:
            tok = os.environ.get("CHAOS_WAYLAND_RESTORE_TOKEN", "").strip()
        self._wayland_token_cache = tok
        return tok

    def _redact_secret(self, text: str) -> str:
        out = _redact_devtools_ws_url(str(text or ""))
        for secret in (self._bearer_token, self._explicit_bearer, self._wayland_token_cache):
            if secret:
                out = out.replace(secret, "[REDACTED]")
        return str(scrub_sensitive_telemetry(out))

    def _redact_obj(
        self,
        obj: Any,
        *,
        _depth: int = 0,
        _seen: set[int] | None = None,
    ) -> Any:
        if _depth > _MAX_REDACT_DEPTH:
            return "[REDACTED_DEPTH_LIMIT]"
        if isinstance(obj, str):
            return self._redact_secret(obj)
        if obj is None or isinstance(obj, (bool, int, float)):
            return obj
        if _seen is None:
            _seen = set()
        oid = id(obj)
        if oid in _seen:
            return "[REDACTED_CYCLE]"
        if isinstance(obj, dict):
            _seen.add(oid)
            is_secret_container = obj.get("password") is True or obj.get("masked") is True
            _secret_key_markers = (
                "password",
                "passwd",
                "secret",
                "token",
                "api_key",
                "apikey",
                "authorization",
                "auth_header",
                "cookie",
                "credential",
                "private_key",
            )
            try:
                out_d: dict[Any, Any] = {}
                for k, v in obj.items():
                    rk = self._redact_secret(k) if isinstance(k, str) else k
                    k_norm = k.strip().lower().replace("-", "_") if isinstance(k, str) else ""
                    if is_secret_container and k_norm in ("text", "value", "content"):
                        out_d[rk] = "[REDACTED]"
                    elif k_norm and any(m in k_norm for m in _secret_key_markers) and isinstance(v, (str, bytes)):
                        out_d[rk] = "[REDACTED]"
                    else:
                        out_d[rk] = self._redact_obj(v, _depth=_depth + 1, _seen=_seen)
                return out_d
            finally:
                _seen.discard(oid)
        if isinstance(obj, list):
            _seen.add(oid)
            try:
                return [self._redact_obj(v, _depth=_depth + 1, _seen=_seen) for v in obj]
            finally:
                _seen.discard(oid)
        if isinstance(obj, tuple):
            _seen.add(oid)
            try:
                return tuple(self._redact_obj(v, _depth=_depth + 1, _seen=_seen) for v in obj)
            finally:
                _seen.discard(oid)
        return self._redact_secret(str(obj))

    def _load_lease_metadata(self) -> dict[str, Any] | None:
        lease = read_shaft_mcp_lease(self.lease_path)
        if not lease:
            return None
        idx_sha = str(lease.get("tool_index_sha256") or "").strip().lower()
        if self.tool_index_sha256 and idx_sha:
            if not _HEX64_RE.fullmatch(idx_sha) or not hmac.compare_digest(self.tool_index_sha256, idx_sha):
                raise ValueError("TOOL_INDEX_SHA256_MISMATCH: lease tool_index_sha256 conflicts with pinned digest")
        if self._bearer_token is None:
            raw_tok = lease.get("bearer_token") or lease.get("token")
            if isinstance(raw_tok, str) and raw_tok.strip():
                self._bearer_token = raw_tok.strip()
        if self.transport == "http" and self.port is None:
            raw_port = lease.get("port")
            if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535:
                self.port = raw_port
        if not self._tools_map:
            idx_path = lease.get("tool_index_path")
            eff_sha = self.tool_index_sha256 or idx_sha
            if isinstance(idx_path, str) and idx_path.strip() and Path(idx_path).expanduser().exists():
                self.load_tool_index(idx_path, expected_sha256=eff_sha)
        return lease

    def load_tool_index(
        self,
        path: str | Path | None = None,
        *,
        expected_sha256: str | None = None,
        data: dict[str, Any] | bytes | str | None = None,
    ) -> dict[str, Any]:
        want_sha = self.tool_index_sha256 if expected_sha256 is None else expected_sha256
        if data is not None:
            loaded = verify_and_load_tool_index(data, expected_sha256=want_sha)
        else:
            src = Path(path).expanduser() if path is not None else self.tool_index_path
            if src is None:
                raise ValueError("TOOL_INDEX_UNAVAILABLE: no tool-index.json path supplied")
            loaded = load_tool_index_from_file(src, expected_sha256=want_sha)
        with self._lock:
            self._tools_map = loaded["tools_map"]
            self._tool_index_raw = loaded["raw"]
            self._tool_index_sha256 = loaded["sha256"]
            if loaded["shaft_version"]:
                self._shaft_version = loaded["shaft_version"]
        return loaded

    def _build_stdio_env(self) -> dict[str, str]:
        child_env: dict[str, str] = {}
        for k, v in os.environ.items():
            ku = k.upper()
            if ku in _STDIO_ENV_ALLOWLIST or ku.startswith("SHAFT_"):
                if any(ku.startswith(pref) for pref in _SCRUBBED_CHILD_ENV_PREFIXES):
                    continue
                if any(tok in ku for tok in _ENV_SECRET_SUBSTRINGS):
                    continue
                child_env[k] = v
        child_env.update(self._extra_env)
        if self.toolsets:
            child_env["SHAFT_MCP_TOOLSETS"] = self.toolsets
        wayland_tok = self._read_wayland_restore_token()
        if wayland_tok:
            child_env["CHAOS_WAYLAND_RESTORE_TOKEN"] = wayland_tok
        return child_env

    def _start_stdio_reader_unlocked(self, proc: subprocess.Popen[str]) -> queue.Queue[str | Exception | None]:
        out_q: queue.Queue[str | Exception | None] = queue.Queue(maxsize=128)

        def _reader() -> None:
            stream = proc.stdout
            if stream is None:
                try:
                    out_q.put(None, timeout=1.0)
                except queue.Full:
                    pass
                return
            try:
                while True:
                    line = stream.readline(_MAX_RPC_RESPONSE_BYTES + 1)
                    if not line:
                        try:
                            out_q.put(None, timeout=1.0)
                        except queue.Full:
                            pass
                        return
                    try:
                        out_q.put(line, timeout=2.0)
                    except queue.Full:
                        return
            except Exception as exc:
                try:
                    out_q.put(exc, timeout=1.0)
                except queue.Full:
                    pass

        t = threading.Thread(target=_reader, name="shaft-mcp-stdout-reader", daemon=True)
        t.start()
        self._stdout_queue = out_q
        self._stdout_reader = t
        return out_q

    def _kill_stdio_on_timeout_unlocked(self) -> None:
        proc = self._proc
        self._proc = None
        self._stdout_queue = None
        self._stdout_reader = None
        self._connected = False
        self._session_id = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=1.0)
            except Exception:
                pass
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

    def connect(self) -> dict[str, Any]:
        with self._lock:
            self._load_lease_metadata()
            if self.transport == "http":
                self.host = _validate_loopback_host(self.host)
                if self.port is None or not (1 <= int(self.port) <= 65535):
                    raise RuntimeError("SHAFT_MCP_UNAVAILABLE: missing loopback HTTP port")
            else:
                if not self.command:
                    raise RuntimeError("SHAFT_MCP_UNAVAILABLE: missing stdio command")
                self.close()
                self._proc = subprocess.Popen(
                    list(self.command),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=self._build_stdio_env(),
                    bufsize=1,
                )
                self._start_stdio_reader_unlocked(self._proc)

            try:
                init_res = self._rpc_unlocked(
                    "initialize",
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": "chaos-control", "version": "1.0"},
                    },
                    timeout_s=self.timeout_s,
                )
                server_info = init_res.get("serverInfo") if isinstance(init_res, dict) else None
                if isinstance(server_info, dict) and server_info.get("version"):
                    self._shaft_version = str(server_info["version"]).strip()
                self._notify_unlocked("notifications/initialized", {})
                self._connected = True
                if not self._tools_map:
                    self._try_refresh_tool_index_unlocked()
                return {
                    "ok": True,
                    "connected": True,
                    "shaft_version": self._shaft_version,
                    "tool_count": self.tool_count,
                }
            except Exception as exc:
                self.close()
                raise RuntimeError(self._redact_secret(str(exc))) from None

    def _try_refresh_tool_index_unlocked(self) -> None:
        if self.tool_index_sha256:
            return
        try:
            res = self._call_gateway_unlocked("shaft_find_tools", {"limit": 500})
            if not isinstance(res, dict) or str(res.get("schemaVersion") or "").strip() != "1.1":
                return
            loaded = verify_and_load_tool_index(res, expected_sha256="")
            self._tools_map = loaded["tools_map"]
            self._tool_index_raw = loaded["raw"]
            self._tool_index_sha256 = loaded["sha256"]
            if loaded["shaft_version"]:
                self._shaft_version = loaded["shaft_version"]
        except Exception:
            pass

    def close(self) -> None:
        with self._lock:
            self._connected = False
            self._session_id = None
            proc = self._proc
            self._proc = None
            self._stdout_queue = None
            self._stdout_reader = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:
                pass
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

    def _ensure_connected_unlocked(self) -> None:
        if self._connected:
            return
        if self.lazy_boot or self.transport == "http":
            self.connect()
            return
        raise RuntimeError("SHAFT_MCP_UNAVAILABLE: client is not connected")

    def _next_id_unlocked(self) -> int:
        self._req_seq += 1
        return self._req_seq

    def _build_http_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        try:
            from security.token_audience_guard import strip_ambient_auth_headers

            headers = strip_ambient_auth_headers(headers, audience_bound=True)
        except ImportError:
            pass
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _http_post_unlocked(self, payload: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        assert self.port is not None
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        conn = http.client.HTTPConnection(self.host, int(self.port), timeout=timeout_s)
        try:
            conn.request("POST", self.http_path, body=body, headers=self._build_http_headers())
            resp = conn.getresponse()
            raw = resp.read(_MAX_RPC_RESPONSE_BYTES + 1)
            sid = resp.getheader("Mcp-Session-Id")
            if sid:
                self._session_id = sid.strip()
            if resp.status >= 400:
                raise RuntimeError(f"shaft-mcp HTTP {resp.status}")
            if resp.status == 202 or not raw:
                return {}
            return _parse_mcp_http_response(raw, resp.getheader("Content-Type") or "")
        finally:
            conn.close()

    def _notify_unlocked(self, method: str, params: dict[str, Any]) -> None:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if self.transport == "http":
            self._http_post_unlocked(msg, timeout_s=self.timeout_s)
            return
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("SHAFT_MCP_UNAVAILABLE: stdio process closed")
        self._proc.stdin.write(json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

    def _rpc_unlocked(self, method: str, params: dict[str, Any], *, timeout_s: float | None = None) -> Any:
        eff_timeout = _clamp_timeout_s(timeout_s, default=self.timeout_s)
        req_id = self._next_id_unlocked()
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        if self.transport == "http":
            resp = self._http_post_unlocked(msg, timeout_s=eff_timeout)
        else:
            if self._proc is None or self._proc.stdin is None or self._stdout_queue is None:
                raise RuntimeError("SHAFT_MCP_UNAVAILABLE: stdio process closed")
            out_q = self._stdout_queue
            self._proc.stdin.write(json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n")
            self._proc.stdin.flush()
            resp = {}
            deadline = time.monotonic() + eff_timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._kill_stdio_on_timeout_unlocked()
                    raise TimeoutError(f"shaft-mcp RPC '{method}' timed out after {eff_timeout:.1f}s")
                try:
                    item = out_q.get(timeout=remaining)
                except queue.Empty:
                    self._kill_stdio_on_timeout_unlocked()
                    raise TimeoutError(f"shaft-mcp RPC '{method}' timed out after {eff_timeout:.1f}s") from None
                if item is None:
                    self._kill_stdio_on_timeout_unlocked()
                    raise RuntimeError("SHAFT_MCP_DISCONNECTED: stdio EOF")
                if isinstance(item, Exception):
                    self._kill_stdio_on_timeout_unlocked()
                    raise RuntimeError(f"SHAFT_MCP_DISCONNECTED: {item}") from None
                if len(item) > _MAX_RPC_RESPONSE_BYTES or len(item.encode("utf-8", errors="replace")) > _MAX_RPC_RESPONSE_BYTES:
                    self._kill_stdio_on_timeout_unlocked()
                    raise RuntimeError("MCP stdio response exceeds size limit")
                stripped = item.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    self._kill_stdio_on_timeout_unlocked()
                    raise RuntimeError(f"SHAFT_MCP_DISCONNECTED: invalid JSON line: {exc}") from None
                if isinstance(parsed, dict) and parsed.get("id") == req_id:
                    resp = parsed
                    break
        if "error" in resp and resp["error"] is not None:
            err_obj = resp["error"]
            err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
            raise RuntimeError(self._redact_secret(str(err_msg or "shaft-mcp RPC error")))
        return resp.get("result")

    def _extract_tool_payload(self, result: Any) -> dict[str, Any]:
        if not isinstance(result, dict):
            return {"ok": True, "result": self._redact_obj(result)}
        if isinstance(result.get("structuredContent"), dict):
            out = self._redact_obj(result["structuredContent"])
            if "ok" not in out:
                out["ok"] = not bool(result.get("isError"))
            return out
        content = result.get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            txt = content[0].get("text")
            if isinstance(txt, str):
                try:
                    parsed = json.loads(txt)
                    if isinstance(parsed, dict):
                        out = self._redact_obj(parsed)
                        if "ok" not in out:
                            out["ok"] = not bool(result.get("isError"))
                        return out
                except Exception:
                    return {"ok": not bool(result.get("isError")), "text": self._redact_secret(txt)}
        return {"ok": not bool(result.get("isError")), "result": self._redact_obj(result)}

    def _call_gateway_unlocked(
        self,
        gateway_tool: str,
        args: dict[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        mapped_name = normalize_shaft_tool_name(gateway_tool)
        mapped_args = map_gateway_call_args(mapped_name, args)
        res = self._rpc_unlocked(
            "tools/call",
            {"name": mapped_name, "arguments": mapped_args},
            timeout_s=timeout_s,
        )
        return self._extract_tool_payload(res)

    def list_toolsets(self, *, timeout_s: float | None = None) -> dict[str, Any]:
        with self._lock:
            try:
                self._ensure_connected_unlocked()
                return self._call_gateway_unlocked("shaft_list_toolsets", {}, timeout_s=timeout_s)
            except Exception as exc:
                return {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": self._redact_secret(str(exc))}

    def find_tools(
        self,
        query: str = "",
        toolset: str | None = None,
        limit: int | None = None,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if query:
            params["query"] = query
        if toolset is not None:
            params["toolset"] = toolset
        if limit is not None:
            params["limit"] = int(limit)
        with self._lock:
            try:
                self._ensure_connected_unlocked()
                return self._call_gateway_unlocked("shaft_find_tools", params, timeout_s=timeout_s)
            except Exception as exc:
                return {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": self._redact_secret(str(exc))}

    def describe_tool(self, name: str, *, timeout_s: float | None = None) -> dict[str, Any]:
        clean = str(name or "").strip()
        if not clean:
            return {"ok": False, "error_code": "INVALID_TOOL_NAME", "error": "Tool name is required"}
        with self._lock:
            try:
                self._ensure_connected_unlocked()
                return self._call_gateway_unlocked("shaft_describe_tool", {"name": clean}, timeout_s=timeout_s)
            except Exception as exc:
                return {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": self._redact_secret(str(exc))}

    def call_tool(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        has_lease: bool = False,
        blocked_apps: Iterable[str] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        if args is not None and not isinstance(args, dict):
            return {
                "ok": False,
                "error_code": "INVALID_ARGUMENTS",
                "error": "Tool arguments must be a dict or None",
            }
        eff_blocks = self.blocked_apps | frozenset(
            _normalize_token(x) for x in (blocked_apps or ()) if isinstance(x, str) and _normalize_token(x)
        )
        with self._lock:
            idx_raw = self._tool_index_raw
        policy = evaluate_shaft_call_policy(
            tool_name,
            args,
            has_lease=has_lease,
            blocked_apps=eff_blocks,
            tool_index=idx_raw,
        )
        if not policy.get("allowed"):
            return {
                "ok": False,
                "error_code": policy["error_code"],
                "error": policy["error"],
            }
        with self._lock:
            try:
                self._ensure_connected_unlocked()
                return self._call_gateway_unlocked(
                    "shaft_call_tool",
                    {"name": tool_name.strip(), "arguments": dict(args or {})},
                    timeout_s=timeout_s,
                )
            except Exception as exc:
                return {"ok": False, "error_code": "SHAFT_MCP_UNAVAILABLE", "error": self._redact_secret(str(exc))}

    def rehydrate_drivers(self, *, has_lease: bool = False, timeout_s: float | None = None) -> dict[str, Any]:
        """Rehydrate SHAFT drivers after daemon reconnect/crash."""
        return self.call_tool(
            "driver_session_manage",
            {"action": "rehydrate"},
            has_lease=bool(has_lease),
            timeout_s=timeout_s,
        )

    def readiness_snapshot(self) -> dict[str, Any]:
        names = [k.lower() for k in list(self._tools_map.keys())]
        oculix_ready = bool(self._connected and any(h in n for n in names for h in _OCULIX_HINTS))
        live_browser_ready = bool(self._connected and any(h in n for n in names for h in _BROWSER_ATTACH_HINTS))
        wayland_ready = bool(self._read_wayland_restore_token())
        installed = bool(self._connected or self.command or discover_shaft_mcp_command() is not None)
        return {
            "shaft_mcp_installed": installed,
            "shaft_mcp_connected": bool(self._connected),
            "shaft_mcp_version": self._shaft_version,
            "shaft_tool_count": self.tool_count,
            "oculix_visual_ready": oculix_ready,
            "live_browser_attach_ready": live_browser_ready,
            "wayland_portal_ready": wayland_ready,
        }
