"""Render-worker process-group reaper, loopback bind policy, telemetry defaults (#140)."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any, Callable, Sequence

DENY_RENDER_BIND = "DENY_RENDER_BIND"
RENDER_TEARDOWN_TIMEOUT_S = 0.5
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_ALL_IFACES = frozenset({"0.0.0.0", "::", "[::]", "*"})


def scoped_render_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env["DISABLE_TELEMETRY"] = "true"
    env["DO_NOT_TRACK"] = "1"
    return env


def _tokens(descriptor: dict[str, Any] | str | None) -> list[str]:
    if descriptor is None:
        return []
    if isinstance(descriptor, str):
        text = descriptor
    else:
        argv = descriptor.get("argv") if isinstance(descriptor.get("argv"), list) else []
        text = " ".join(
            [
                str(descriptor.get("command") or ""),
                " ".join(str(x) for x in (descriptor.get("args") or [])),
                " ".join(str(x) for x in argv),
                str(descriptor.get("url") or ""),
                str(descriptor.get("host") or ""),
                str(descriptor.get("bind") or ""),
            ]
        )
        env = descriptor.get("env") if isinstance(descriptor.get("env"), dict) else {}
        text += " " + " ".join(f"{k}={v}" for k, v in env.items())
    return [tok.strip("[],") for tok in text.replace("=", " ").replace(":", " ").split() if tok.strip("[],")]


def reject_unauthenticated_render_bind(descriptor: dict[str, Any] | str | None) -> dict[str, Any]:
    """Reject unauthenticated all-interface render servers before the single approval."""
    data = descriptor if isinstance(descriptor, dict) else {}
    tokens = {t.lower() for t in _tokens(descriptor)}
    host = str(data.get("host") or data.get("bind") or "").strip().lower()
    authenticated = bool(data.get("authenticated") or data.get("auth_token") or data.get("bearer"))
    serve = "serve" in tokens or "revideo" in tokens or str(data.get("capability") or "") == "render_serve"
    bind_all = host in _ALL_IFACES or bool(tokens & {h.lower() for h in _ALL_IFACES})
    if serve and bind_all and not authenticated:
        return {
            "ok": False,
            "error_code": DENY_RENDER_BIND,
            "reason": "unauthenticated_all_interface_bind",
            "max_approvals": 1,
        }
    if host and host not in _LOOPBACK and host not in _ALL_IFACES and serve and not authenticated:
        return {
            "ok": False,
            "error_code": DENY_RENDER_BIND,
            "reason": "non_loopback_render_bind",
            "max_approvals": 1,
        }
    return {"ok": True, "max_approvals": 1}


class RenderWorkerGroupSupervisor:
    """Spawn render workers in a new process group and reap the whole tree on failure."""

    def __init__(
        self,
        *,
        popen: Callable[..., Any] = subprocess.Popen,
        killpg: Callable[[int, int], None] = os.killpg,
        getpgid: Callable[[int], int] = os.getpgid,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._popen = popen
        self._killpg = killpg
        self._getpgid = getpgid
        self._clock = clock
        self._sleep = sleeper
        self._workers: list[Any] = []
        self._pgids: list[int] = []

    def spawn(self, argv: Sequence[str], *, env: dict[str, str] | None = None, **kwargs: Any) -> Any:
        kwargs.pop("shell", None)
        kwargs.pop("start_new_session", None)
        proc = self._popen(
            list(argv),
            shell=False,
            start_new_session=True,
            env=scoped_render_env(env),
            **kwargs,
        )
        self._workers.append(proc)
        try:
            self._pgids.append(int(self._getpgid(proc.pid)))
        except OSError:
            self._pgids.append(int(proc.pid))
        return proc

    def surviving_pids(self) -> list[int]:
        alive: list[int] = []
        for proc in self._workers:
            if proc.poll() is None:
                alive.append(int(proc.pid))
        return alive

    def teardown(self, *, timeout_s: float = RENDER_TEARDOWN_TIMEOUT_S) -> dict[str, Any]:
        deadline = self._clock() + float(timeout_s)
        for pgid in list(self._pgids):
            try:
                self._killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
        while self._clock() < deadline:
            if not self.surviving_pids():
                break
            self._sleep(0.02)
        for pgid in list(self._pgids):
            try:
                self._killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        leftover = self.surviving_pids()
        return {
            "ok": not leftover,
            "surviving_pids": leftover,
            "timeout_s": timeout_s,
        }

    def on_worker_failure(self, failed: Any) -> dict[str, Any]:
        """First sibling failure tears down every worker group within 500 ms."""
        _ = failed
        return self.teardown(timeout_s=RENDER_TEARDOWN_TIMEOUT_S)
