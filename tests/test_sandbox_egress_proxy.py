#!/usr/bin/env python3
"""#148 default-deny, half-close-safe egress proxy (CVE-2025-66479, srt #756) + netns bridge."""
from __future__ import annotations

import hashlib
import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import sandbox_egress_proxy as sep  # noqa: E402

PAYLOAD_LEN = 16 * 1024 * 1024


def _loopback_listener() -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    return srv


def _connect_via(proxy: sep.EgressProxy, target: str) -> tuple[socket.socket, bytes]:
    host, port = proxy.address[:2]
    c = socket.create_connection((host, port), timeout=30)
    c.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = c.recv(1)
        if not chunk:
            break
        head += chunk
    return c, head


def _recv_all(sock: socket.socket) -> bytes:
    parts = []
    while True:
        data = sock.recv(1 << 16)
        if not data:
            return b"".join(parts)
        parts.append(data)


class EgressPolicyTests(unittest.TestCase):
    def test_empty_allowlist_denies_everything(self) -> None:
        pol = sep.EgressPolicy([])
        for host in ("example.com", "localhost", "127.0.0.1"):
            self.assertEqual(pol.check(host, 443)["reason"], "empty_allowlist")

    def test_zone_gateway_and_rebinding_denied(self) -> None:
        pol = sep.EgressPolicy(["example.com", "fe80::1"], resolver=lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("127.0.0.1", 443))])
        self.assertEqual(pol.check("fe80::1%eth0", 443)["reason"], "ipv6_zone")
        self.assertEqual(pol.check("example.com", 443)["reason"], "rebind_internal")
        self.assertFalse(pol.check("evil.example", 443)["ok"])
        gw = sep.EgressPolicy(["host.docker.internal"])
        self.assertFalse(gw.check("host.docker.internal", 80)["ok"])

    def test_public_resolution_allowed(self) -> None:
        pol = sep.EgressPolicy(["example.com"], resolver=lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("93.184.216.34", 443))])
        self.assertTrue(pol.check("api.example.com", 443)["ok"])


class EgressProxyRelayTests(unittest.TestCase):
    def test_denied_connect_gets_403(self) -> None:
        with sep.EgressProxy([]) as proxy:
            c, head = _connect_via(proxy, "example.com:443")
            c.close()
            self.assertIn(b"403", head)
            self.assertIn("empty_allowlist", proxy.denials)

    def test_16mib_fast_close_upstream_is_not_truncated(self) -> None:
        payload = os.urandom(PAYLOAD_LEN)
        digest = hashlib.sha256(payload).hexdigest()
        srv = _loopback_listener()

        def upstream() -> None:
            conn, _ = srv.accept()
            conn.sendall(payload)
            conn.close()  # fast close: FIN right after the last byte

        t = threading.Thread(target=upstream, daemon=True)
        t.start()
        with sep.EgressProxy(["localhost"]) as proxy:
            c, head = _connect_via(proxy, f"localhost:{srv.getsockname()[1]}")
            self.assertIn(b"200", head)
            got = _recv_all(c)
            c.close()
        t.join(10)
        srv.close()
        self.assertEqual(len(got), PAYLOAD_LEN)
        self.assertEqual(hashlib.sha256(got).hexdigest(), digest)

    def test_client_half_close_still_receives_response(self) -> None:
        srv = _loopback_listener()
        body = os.urandom(1 << 20)

        def upstream() -> None:
            conn, _ = srv.accept()
            got = _recv_all(conn)  # waits for the client's FIN relayed as SHUT_WR
            conn.sendall(hashlib.sha256(got).digest() + body)
            conn.close()

        t = threading.Thread(target=upstream, daemon=True)
        t.start()
        with sep.EgressProxy(["localhost"]) as proxy:
            c, head = _connect_via(proxy, f"localhost:{srv.getsockname()[1]}")
            self.assertIn(b"200", head)
            req = os.urandom(300_000)
            c.sendall(req)
            c.shutdown(socket.SHUT_WR)
            resp = _recv_all(c)
            c.close()
        t.join(10)
        srv.close()
        self.assertEqual(resp[:32], hashlib.sha256(req).digest())
        self.assertEqual(resp[32:], body)

    def test_absolute_form_http_forwarded_and_proxy_headers_stripped(self) -> None:
        seen: dict = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen["path"] = self.path
                seen["proxy_auth"] = self.headers.get("Proxy-Authorization")
                data = b"hello"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a: object) -> None:
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with sep.EgressProxy(["localhost"]) as proxy:
                host, port = proxy.address[:2]
                c = socket.create_connection((host, port), timeout=10)
                c.sendall(f"GET http://localhost:{httpd.server_address[1]}/x?y=1 HTTP/1.1\r\nHost: localhost\r\n"
                          "Proxy-Authorization: Basic abc\r\n\r\n".encode())
                resp = _recv_all(c)
                c.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertTrue(resp.startswith(b"HTTP/1.0 200") or resp.startswith(b"HTTP/1.1 200"), resp[:40])
        self.assertTrue(resp.endswith(b"hello"))
        self.assertEqual(seen["path"], "/x?y=1")
        self.assertIsNone(seen["proxy_auth"])


def _bwrap_usable() -> bool:
    exe = shutil.which("bwrap")
    if not exe or not shutil.which("prlimit") or not sys.platform.startswith("linux"):
        return False
    from sandbox_runner import linux_userns_probe_mount_args

    try:
        return subprocess.run(
            [exe, "--unshare-user", "--unshare-net", *linux_userns_probe_mount_args(), "--", "true"],
            capture_output=True,
            timeout=10,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(_bwrap_usable(), "bwrap with unprivileged userns + prlimit required")
class KernelSandboxEgressLiveTests(unittest.TestCase):
    def test_sandboxed_worker_reaches_only_allowlisted_host_via_proxy(self) -> None:
        import kernel_sandbox_runner as ksr

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                data = b"inside-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a: object) -> None:
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        sock_dir = Path(tempfile.mkdtemp(prefix="egress-", dir=os.path.expanduser("~")))
        os.chmod(sock_dir, 0o700)
        sock = sock_dir / "proxy.sock"
        port = httpd.server_address[1]
        probe = (
            "import socket, urllib.request, urllib.error\n"
            f"print(urllib.request.urlopen('http://localhost:{port}/', timeout=10).read().decode())\n"
            "try:\n"
            "    urllib.request.urlopen('http://denied.example/', timeout=10)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print('denied', e.code)\n"
            "try:\n"
            f"    socket.create_connection(('127.0.0.1', {port}), timeout=3); print('direct-open')\n"
            "except OSError:\n"
            "    print('direct-blocked')\n"
        )
        try:
            with tempfile.TemporaryDirectory() as ws, sep.EgressProxy(["localhost"], unix_path=sock):
                runner = ksr.KernelSandboxRunner([ws], network=True, allowed_domains=["localhost"], proxy_socket=sock,
                                                 home=ws)
                probe_file = Path(ws) / "probe.py"
                probe_file.write_text(probe, encoding="utf-8")
                proc = runner.spawn([sys.executable, str(probe_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL, text=True)
                out, err = proc.communicate(timeout=60)
        finally:
            httpd.shutdown()
            httpd.server_close()
            shutil.rmtree(sock_dir, ignore_errors=True)
        self.assertEqual(proc.returncode, 0, err)
        lines = out.split()
        self.assertIn("inside-ok", lines)
        self.assertIn("403", lines)
        self.assertIn("direct-blocked", lines)


if __name__ == "__main__":
    unittest.main()
