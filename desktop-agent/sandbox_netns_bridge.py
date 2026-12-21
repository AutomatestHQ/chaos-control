#!/usr/bin/env python3
"""In-netns TCP -> UNIX bridge for kernel-sandboxed workers (#148).

Runs as the sandbox entrypoint inside ``bwrap --unshare-net``. It listens on
``127.0.0.1:<port>`` in the private network namespace, forwards each connection to the
default-deny egress proxy's UNIX socket (the only path out), runs the worker command as a child
and exits with its status. The worker sees ``HTTP(S)_PROXY=http://127.0.0.1:<port>``.

Usage: sandbox_netns_bridge.py <unix_socket> <port> -- <cmd...>
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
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


def _serve(conn: socket.socket, sock_path: str) -> None:
    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        up.connect(sock_path)
    except OSError:
        conn.close()
        up.close()
        return
    t = threading.Thread(target=_pump, args=(up, conn), daemon=True)
    t.start()
    _pump(conn, up)
    t.join()
    conn.close()
    up.close()


def main(argv: list[str]) -> int:
    if len(argv) < 4 or argv[2] != "--":
        sys.stderr.write("usage: sandbox_netns_bridge.py <unix_socket> <port> -- <cmd...>\n")
        return 2
    sock_path, port, cmd = argv[0], int(argv[1]), argv[3:]
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", port))
    lst.listen(64)

    def _accept() -> None:
        while True:
            try:
                conn, _ = lst.accept()
            except OSError:
                return
            threading.Thread(target=_serve, args=(conn, sock_path), daemon=True).start()

    threading.Thread(target=_accept, daemon=True).start()
    proc = subprocess.Popen(cmd, env=os.environ.copy())
    try:
        return proc.wait()
    finally:
        lst.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
