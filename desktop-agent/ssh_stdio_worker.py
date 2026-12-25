#!/usr/bin/env python3
"""Zero-Port 0600 SSH Stdio Worker Handshake (CC-4 / Wave RD-W11, Orca clean-room pattern).

Hard invariants:
  - Binds remote Unix socket with atomic `os.umask(0o177)` (`0600`) inside bounded `sun_path`.
  - Emits deterministic `CHAOS-STDIO-WORKER v1 READY\n` sentinel on stdout.
  - Frames length-prefixed JSON-RPC over SSH stdio (`0` listening TCP ports, `0` `0.0.0.0` binds).
  - Strictly forbids third-party WSS splice relays (`*.onorca.dev`).
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket
import stat
import struct
from typing import Any, BinaryIO
from urllib.parse import urlsplit

from ipc_socket import MAX_SUN_PATH_BYTES, session_socket_path

READY_SENTINEL = "CHAOS-STDIO-WORKER v1 READY\n"
MAX_STDIO_FRAME_BYTES = 1 * 1024 * 1024
SSH_RELAY_FORBIDDEN = "SSH_RELAY_FORBIDDEN"
TCP_PORT_BIND_FORBIDDEN = "TCP_PORT_BIND_FORBIDDEN"
STDIO_FRAME_INVALID = "STDIO_FRAME_INVALID"

_FORBIDDEN_RELAY_SUFFIXES: tuple[str, ...] = (".onorca.dev", "onorca.dev")


class SshStdioWorkerError(PermissionError):
    """Fail-closed SSH stdio worker confinement error."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def assert_no_third_party_splice_relay(endpoint: str) -> None:
    """Reject third-party WSS splice relays (e.g. *.onorca.dev) and TCP wildcard binds."""
    raw = str(endpoint or "").strip()
    low = raw.lower()
    if "0.0.0.0" in low or "[::]" in low:
        raise SshStdioWorkerError(TCP_PORT_BIND_FORBIDDEN, f"Wildcard TCP bind forbidden: {endpoint!r}")
    if "://" in raw:
        parts = urlsplit(raw)
        host = (parts.hostname or "").strip().lower()
        if any(host == suf or host.endswith(suf) for suf in _FORBIDDEN_RELAY_SUFFIXES):
            raise SshStdioWorkerError(SSH_RELAY_FORBIDDEN, f"Third-party WSS splice relay forbidden: {host!r}")
        if (parts.scheme or "").lower() in ("tcp", "ws", "wss", "http", "https"):
            raise SshStdioWorkerError(TCP_PORT_BIND_FORBIDDEN, f"SSH stdio worker forbids network port/relay: {parts.scheme}")
    elif any(low == suf or low.endswith(suf) for suf in _FORBIDDEN_RELAY_SUFFIXES):
        raise SshStdioWorkerError(SSH_RELAY_FORBIDDEN, f"Third-party WSS splice relay forbidden: {endpoint!r}")


def bind_private_unix_socket(runtime_dir: str | Path, session_id: str) -> tuple[socket.socket, Path]:
    """Bind a 0600 Unix domain socket using atomic `os.umask(0o177)` (zero TCP ports)."""
    if not hasattr(socket, "AF_UNIX"):
        raise SshStdioWorkerError("UNIX_SOCKET_UNSUPPORTED", "AF_UNIX unavailable on this platform")
    rt_dir = Path(runtime_dir)
    rt_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(rt_dir, 0o700)
    sock_path = session_socket_path(rt_dir, session_id)
    if len(str(sock_path).encode("utf-8")) > MAX_SUN_PATH_BYTES:
        raise SshStdioWorkerError("SUN_PATH_TOO_LONG", str(sock_path))
    if sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(str(sock_path))
        srv.listen(8)
        os.chmod(sock_path, 0o600)
    except BaseException:
        srv.close()
        try:
            if sock_path.exists() or sock_path.is_symlink():
                sock_path.unlink()
        except OSError:
            pass
        raise
    finally:
        os.umask(old_umask)

    st = os.lstat(sock_path)
    if stat.S_IMODE(st.st_mode) != 0o600:
        srv.close()
        sock_path.unlink(missing_ok=True)
        raise SshStdioWorkerError("SOCKET_MODE_NOT_0600", f"Got mode {oct(stat.S_IMODE(st.st_mode))}")
    return srv, sock_path


def emit_ready_sentinel(stream: Any) -> str:
    """Write deterministic `CHAOS-STDIO-WORKER v1 READY\\n` sentinel to stdout."""
    data = READY_SENTINEL.encode("utf-8")
    if isinstance(stream, (io.RawIOBase, io.BufferedIOBase)):
        stream.write(data)
    else:
        stream.write(READY_SENTINEL)
    if hasattr(stream, "flush"):
        stream.flush()
    return READY_SENTINEL


def encode_stdio_frame(payload: dict[str, Any]) -> bytes:
    """Encode a JSON-RPC message as a 4-byte big-endian length-prefixed UTF-8 frame."""
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_STDIO_FRAME_BYTES:
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, f"Frame exceeds {MAX_STDIO_FRAME_BYTES} bytes")
    return struct.pack(">I", len(body)) + body


def read_stdio_frame(stream: BinaryIO) -> dict[str, Any] | None:
    """Read and decode one bounded length-prefixed JSON-RPC frame from a binary stream."""
    hdr = stream.read(4)
    if not hdr:
        return None
    if len(hdr) != 4:
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, "Truncated frame length header")
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > MAX_STDIO_FRAME_BYTES:
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, f"Invalid frame length: {length}")
    body = stream.read(length)
    if len(body) != length:
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, "Truncated frame payload")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, f"Corrupt JSON-RPC frame: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SshStdioWorkerError(STDIO_FRAME_INVALID, "JSON-RPC frame must be an object")
    return parsed
