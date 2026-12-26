"""Default-deny, half-close-safe egress proxy for kernel-sandboxed workers (#148, SNS-CTL-E1).

* Empty ``allowed_domains`` denies everything (CVE-2025-66479); there is no allow-all fallback.
* Hosts go through the #144 RFC-3986 browser domain guard, the #151 IPv6 ``%zone_id`` block and
  the #141 host-gateway deny list; resolved addresses are re-checked so a public allowlisted
  name cannot rebind to loopback, link-local, private or gateway space.
* ``CONNECT host:port`` and absolute-form ``http://`` requests are supported.
* Streams are relayed with half-close semantics: when one side sends EOF the proxy only shuts
  down the write half of the other side and keeps draining the reverse direction until EOF, so
  a fast-closing upstream never truncates the tail of its response (srt #756).
* Listens on loopback TCP or on a UNIX socket inside a ``0700`` directory (the netns bridge).
"""

from __future__ import annotations

import ipaddress
import math
import os
import socket
import socketserver
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from browser_domain_guard import authorize_browser_url

try:
    from core.host_gateway_egress import deny_host_gateway_egress, has_ipv6_zone
except ImportError:  # pragma: no cover
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from core.host_gateway_egress import deny_host_gateway_egress, has_ipv6_zone

EGRESS_DENIED = "EGRESS_DENIED"
MAX_HEAD_BYTES = 16384
CONNECT_ATTEMPT_TIMEOUT_S = 4.0
MAX_CONNECT_TIMEOUT_S = 30.0
MAX_TOTAL_CONNECT_TIMEOUT_S = 8.0
_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})
_BUF = 65536


def _validate_connect_timeout(val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"connect_timeout_s must be a finite number in (0, {MAX_CONNECT_TIMEOUT_S}]")
    try:
        fval = float(val)
    except OverflowError:
        raise ValueError(f"connect_timeout_s must be a finite number in (0, {MAX_CONNECT_TIMEOUT_S}]") from None
    if not math.isfinite(fval) or not (0.0 < fval <= MAX_CONNECT_TIMEOUT_S):
        raise ValueError(f"connect_timeout_s must be a finite number in (0, {MAX_CONNECT_TIMEOUT_S}]")
    return fval


class EgressPolicy:
    def __init__(
        self,
        allowed_domains: Iterable[str],
        *,
        resolver: Callable[..., Any] = socket.getaddrinfo,
        prefer_ipv4: bool = True,
    ) -> None:
        self.allowed_domains = tuple(str(d).strip().lower() for d in allowed_domains if str(d).strip())
        self._resolve = resolver
        self.prefer_ipv4 = bool(prefer_ipv4)

    def check(self, host: str, port: int) -> dict[str, Any]:
        host = str(host or "").strip()
        if not self.allowed_domains:
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "empty_allowlist"}
        if isinstance(port, bool):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "port"}
        try:
            port_i = int(port)
        except (TypeError, ValueError):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "port"}
        if not (0 < port_i < 65536):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "port"}
        if has_ipv6_zone(host):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "ipv6_zone"}
        bare = host.strip("[]")
        shown = f"[{bare}]" if ":" in bare else bare
        port_i = int(port)
        exact_host_port = f"{shown.lower()}:{port_i}"
        host_port_entries: list[str] = []
        host_only_entries: list[str] = []
        for entry in self.allowed_domains:
            if entry.startswith("[") and "]:" in entry:
                host_port_entries.append(entry)
            elif entry.count(":") == 1 and entry.rsplit(":", 1)[1].isdigit():
                host_port_entries.append(entry)
            else:
                host_only_entries.append(entry)
        if exact_host_port in host_port_entries:
            decision: dict[str, Any] = {"ok": True}
        elif host_only_entries:
            decision = authorize_browser_url(f"https://{shown}:{port_i}/", allowed_domains=host_only_entries)
        else:
            decision = {"ok": False, "reason": "host_port_not_allowlisted"}
        if not decision.get("ok"):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": decision.get("reason")}
        gate = deny_host_gateway_egress(bare)
        if not gate.get("ok"):
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "host_gateway"}
        try:
            infos = self._resolve(bare, int(port), type=socket.SOCK_STREAM)
        except OSError:
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "resolve"}
        addrs: list[tuple[int, Any]] = []
        seen_addrs: set[tuple[int, Any]] = set()
        for info in infos:
            raw_addr_ip = str(info[4][0])
            if "%" in raw_addr_ip:
                return {"ok": False, "error_code": EGRESS_DENIED, "reason": "ipv6_zone"}
            ip = ipaddress.ip_address(raw_addr_ip)
            internal = ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified or ip.is_multicast
            if internal and bare.lower() not in _LOOPBACK_NAMES:
                return {"ok": False, "error_code": EGRESS_DENIED, "reason": "rebind_internal"}
            if not deny_host_gateway_egress(str(ip)).get("ok"):
                return {"ok": False, "error_code": EGRESS_DENIED, "reason": "host_gateway"}
            pair = (info[0], info[4])
            if pair not in seen_addrs:
                seen_addrs.add(pair)
                addrs.append(pair)
        if not addrs:
            return {"ok": False, "error_code": EGRESS_DENIED, "reason": "resolve"}
        if self.prefer_ipv4:
            addrs.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
        return {"ok": True, "host": bare, "port": int(port), "addrs": addrs}


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(_BUF)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay_half_close(a: socket.socket, b: socket.socket) -> None:
    """Bidirectional relay; each direction ends independently (half-close safe, srt #756)."""
    t = threading.Thread(target=_pump, args=(b, a), daemon=True)
    t.start()
    _pump(a, b)
    t.join()
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


def _read_head(sock: socket.socket) -> tuple[bytes, bytes] | None:
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEAD_BYTES:
            return None
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


def _split_hostport(text: str, default_port: int) -> tuple[str, int]:
    text = text.strip()
    if text.startswith("["):
        end = text.find("]")
        host = text[1:end]
        tail = text[end + 1 :]
        return host, int(tail[1:]) if tail.startswith(":") else default_port
    if text.count(":") == 1:
        host, port = text.split(":", 1)
        return host, int(port)
    return text, default_port


class _Handler(socketserver.BaseRequestHandler):
    server: "_ServerMixin"

    def _deny(self, reason: str) -> None:
        self.server.denials.append(reason)
        try:
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass

    def handle(self) -> None:
        client: socket.socket = self.request
        client.settimeout(30)
        parsed = _read_head(client)
        if parsed is None:
            return
        head, rest = parsed
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            self._deny("bad_request")
            return
        method, target, version = parts
        try:
            if method.upper() == "CONNECT":
                host, port = _split_hostport(target, 443)
                forward = b""
            else:
                from urllib.parse import urlsplit

                u = urlsplit(target)
                if u.scheme.lower() != "http" or not u.netloc or "@" in u.netloc:
                    self._deny("scheme")
                    return
                host, port = _split_hostport(u.netloc, 80)
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                kept = [ln for ln in lines[1:] if not ln.lower().startswith(("proxy-", "connection:"))]
                forward = ("\r\n".join([f"{method} {path} {version}", *kept, "Connection: close"]) + "\r\n\r\n").encode(
                    "latin-1"
                ) + rest
        except (ValueError, IndexError):
            self._deny("bad_target")
            return
        verdict = self.server.policy.check(host, port)
        if not verdict.get("ok"):
            self._deny(str(verdict.get("reason")))
            return
        attempt_timeout = _validate_connect_timeout(
            getattr(self.server, "connect_timeout_s", CONNECT_ATTEMPT_TIMEOUT_S)
        )
        deadline = time.monotonic() + max(attempt_timeout, MAX_TOTAL_CONNECT_TIMEOUT_S)
        upstream = None
        for family, addr in verdict["addrs"]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            cand: socket.socket | None = None
            try:
                cand = socket.socket(family, socket.SOCK_STREAM)
                cand.settimeout(min(attempt_timeout, remaining))
                cand.connect(addr)
                upstream = cand
                break
            except OSError:
                if cand is not None:
                    try:
                        cand.close()
                    except OSError:
                        pass
                upstream = None
            except BaseException:
                if cand is not None:
                    try:
                        cand.close()
                    except OSError:
                        pass
                raise
        if upstream is None:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            return
        client.settimeout(None)
        upstream.settimeout(None)
        try:
            if method.upper() == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                upstream.sendall(forward)
        except OSError:
            try:
                upstream.close()
            except OSError:
                pass
            return
        except BaseException:
            try:
                upstream.close()
            except OSError:
                pass
            raise
        self.server.allowed.append(f"{verdict['host']}:{verdict['port']}")
        relay_half_close(client, upstream)


class _ServerMixin:
    policy: EgressPolicy
    connect_timeout_s: float
    denials: list[str]
    allowed: list[str]


class _TcpServer(socketserver.ThreadingTCPServer, _ServerMixin):
    daemon_threads = True
    allow_reuse_address = True


class _UnixServer(socketserver.ThreadingUnixStreamServer, _ServerMixin):
    daemon_threads = True


class EgressProxy:
    """Start/stop wrapper. ``unix_path`` must live in a ``0700`` directory owned by this user."""

    def __init__(
        self,
        allowed_domains: Iterable[str],
        *,
        unix_path: str | os.PathLike[str] | None = None,
        resolver: Callable[..., Any] = socket.getaddrinfo,
        prefer_ipv4: bool = True,
        connect_timeout_s: float = CONNECT_ATTEMPT_TIMEOUT_S,
    ) -> None:
        self.connect_timeout_s = _validate_connect_timeout(connect_timeout_s)
        self.policy = EgressPolicy(allowed_domains, resolver=resolver, prefer_ipv4=prefer_ipv4)
        self.unix_path = Path(unix_path) if unix_path is not None else None
        self._server: Any = None
        self._thread: threading.Thread | None = None

    @property
    def denials(self) -> list[str]:
        return list(self._server.denials) if self._server else []

    @property
    def allowed(self) -> list[str]:
        return list(self._server.allowed) if self._server else []

    def start(self) -> "EgressProxy":
        if self.unix_path is not None:
            parent = self.unix_path.parent
            st = os.lstat(parent)
            if stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.geteuid():
                raise PermissionError("egress proxy socket dir must be a 0700 directory owned by this user")
            srv: Any = _UnixServer(str(self.unix_path), _Handler)
            os.chmod(self.unix_path, 0o600)
        else:
            srv = _TcpServer(("127.0.0.1", 0), _Handler)
        srv.policy = self.policy
        srv.connect_timeout_s = self.connect_timeout_s
        srv.denials = []
        srv.allowed = []
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()
        return self

    @property
    def address(self) -> Any:
        return self._server.server_address if self._server else None

    @property
    def url(self) -> str:
        if self.unix_path is not None:
            return f"unix:{self.unix_path}"
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self.unix_path is not None:
            try:
                os.unlink(self.unix_path)
            except OSError:
                pass

    def __enter__(self) -> "EgressProxy":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
