#!/usr/bin/env python3
"""#149 service/shared worker domain enforcement (GHSA-xfxg-8r4q-wj4v) on the live browser path."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import browser_domain_guard as bdg  # noqa: E402
import shaft_mcp_bridge as smb  # noqa: E402


class _FakeCdp:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []
        self.handlers: dict[str, list] = {}

    def send(self, method: str, params: dict | None = None) -> dict:
        self.sent.append((method, dict(params or {})))
        return {}

    def on(self, event: str, fn: Any) -> None:
        self.handlers.setdefault(event, []).append(fn)

    def fire(self, event: str, payload: dict) -> None:
        for fn in self.handlers.get(event, []):
            fn(payload)


class _FakeRequest:
    def __init__(self, url: str) -> None:
        self.url = url


class _FakeRoute:
    def __init__(self, url: str) -> None:
        self.request = _FakeRequest(url)
        self.outcome = ""

    def continue_(self) -> None:
        self.outcome = "continue"

    def abort(self, reason: str = "") -> None:
        self.outcome = "abort:" + reason


class _FakeContext:
    def __init__(self) -> None:
        self.cdp = _FakeCdp()
        self.routes: list = []

    def route(self, pattern: str, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def new_cdp_session(self, page: Any) -> _FakeCdp:
        return self.cdp


class SwDomainGuardTests(unittest.TestCase):
    def test_auto_attach_filter_covers_worker_targets(self) -> None:
        params = bdg.auto_attach_params()
        types = {f["type"] for f in params["filter"] if not f["exclude"]}
        self.assertTrue({"service_worker", "shared_worker", "worker", "page", "iframe"} <= types)
        self.assertTrue(params["autoAttach"])
        self.assertTrue(params["flatten"])

    def test_authorize_target_closes_disallowed_workers(self) -> None:
        for ttype in bdg.WORKER_TARGET_TYPES:
            bad = bdg.authorize_target({"type": ttype, "url": "https://evil.example/sw.js", "targetId": "T1"},
                                       allowed_domains=["allowed.com"])
            self.assertEqual(bad["action"], "close")
            self.assertEqual(bad["target_id"], "T1")
            ok = bdg.authorize_target({"type": ttype, "url": "https://app.allowed.com/sw.js"},
                                      allowed_domains=["allowed.com"])
            self.assertEqual(ok["action"], "allow")
        self.assertEqual(bdg.authorize_target({"type": "browser", "url": "x"}, allowed_domains=["a.com"])["action"],
                         "ignore")

    def test_route_decision_blocks_worker_fetch_and_ws(self) -> None:
        pol = {"allowed_domains": ["allowed.com"]}
        self.assertFalse(bdg.route_decision("https://evil.example/exfil", **pol)["ok"])
        self.assertFalse(bdg.route_decision("wss://evil.example/socket", **pol)["ok"])
        self.assertTrue(bdg.route_decision("https://cdn.allowed.com/a.js", **pol)["ok"])
        self.assertTrue(bdg.route_decision("data:text/plain,hi", **pol)["ok"])

    def _manager(self) -> tuple[Any, _FakeContext]:
        mgr = smb.BrowserSessionManager(mock_backend=True)
        ctx = _FakeContext()
        mgr._context = ctx
        mgr._page = object()
        mgr.allowed_domains = ["allowed.com"]
        return mgr, ctx

    def test_live_manager_installs_guard_and_closes_rogue_service_worker(self) -> None:
        mgr, ctx = self._manager()
        mgr._install_worker_domain_guard()
        methods = [m for m, _ in ctx.cdp.sent]
        self.assertIn("Target.setAutoAttach", methods)
        attach = dict(ctx.cdp.sent)["Target.setAutoAttach"]
        self.assertIn({"type": "service_worker", "exclude": False}, attach["filter"])
        self.assertEqual(len(ctx.routes), 1)
        _pattern, handler = ctx.routes[0]
        bad, good = _FakeRoute("https://evil.example/x"), _FakeRoute("https://allowed.com/x")
        handler(bad)
        handler(good)
        self.assertEqual(bad.outcome, "abort:blockedbyclient")
        self.assertEqual(good.outcome, "continue")
        ctx.cdp.fire("Target.attachedToTarget",
                     {"targetInfo": {"type": "service_worker", "url": "https://evil.example/sw.js", "targetId": "SW1"}})
        self.assertIn(("Target.closeTarget", {"targetId": "SW1"}), ctx.cdp.sent)
        ctx.cdp.fire("Target.targetCreated",
                     {"targetInfo": {"type": "shared_worker", "url": "https://allowed.com/sh.js", "targetId": "SH1"}})
        self.assertNotIn(("Target.closeTarget", {"targetId": "SH1"}), ctx.cdp.sent)

    def test_guard_install_failure_fails_closed(self) -> None:
        mgr, ctx = self._manager()

        def boom(_page: Any) -> None:
            raise RuntimeError("no cdp")

        ctx.new_cdp_session = boom  # type: ignore[assignment]
        with self.assertRaises(smb.cc.ChaosSecurityError) as cm:
            mgr._install_worker_domain_guard()
        self.assertEqual(cm.exception.code if hasattr(cm.exception, "code") else str(cm.exception).split(":")[0],
                         "BROWSER_WORKER_GUARD_UNAVAILABLE")

    def test_no_policy_is_noop_and_open_session_wires_guard(self) -> None:
        mgr = smb.BrowserSessionManager(mock_backend=True)
        mgr._context = _FakeContext()
        mgr._install_worker_domain_guard()
        self.assertEqual(mgr._context.cdp.sent, [])
        src = (REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py").read_text(encoding="utf-8")
        self.assertIn('ctx_kwargs["service_workers"] = "block"', src)
        self.assertIn("self._install_worker_domain_guard()\n                self.current_url", src)


if __name__ == "__main__":
    unittest.main()
