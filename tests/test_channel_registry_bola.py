#!/usr/bin/env python3
"""Unit tests for CC-2 3-Boundary Guest DOM Isolation & BOLA Channel Registry (Onlook CVE-2026-65013)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from browser_guest_bridge import (  # noqa: E402
    SOURCE_PATH_ESCAPE,
    GuestBridgeError,
    ScopedSessionMediator,
    extract_readonly_source_location,
)
from core.channel_registry import (  # noqa: E402
    BOLA_SCOPE_MISMATCH,
    GUEST_MAIN_DIRECT_IPC_FORBIDDEN,
    ChannelRegistry,
    ChannelRegistryError,
    ChannelSpec,
    SessionScope,
)


class ChannelRegistryBolaTests(unittest.TestCase):
    def test_direct_guest_to_main_channel_registration_and_dispatch_forbidden(self) -> None:
        with self.assertRaises(ChannelRegistryError) as reg_err:
            ChannelSpec("bad.direct", "guest_probe", "daemon_main", readonly=True)
        self.assertEqual(reg_err.exception.code, GUEST_MAIN_DIRECT_IPC_FORBIDDEN)

        scope = SessionScope(target_slot="desktop", project_scope_id="proj-1", owner_hash="a" * 64)
        with tempfile.TemporaryDirectory() as td:
            med = ScopedSessionMediator(bound_scope=scope, allowed_roots=[td])
            with self.assertRaises(ChannelRegistryError) as disp_err:
                med.reject_direct_guest_to_main(channel_name="mediator.health_readonly", claimed_scope=scope)
            self.assertEqual(disp_err.exception.code, GUEST_MAIN_DIRECT_IPC_FORBIDDEN)

    def test_bola_scope_mismatch_blocks_cross_project_or_owner_access(self) -> None:
        bound = SessionScope(target_slot="desktop", project_scope_id="proj-1", owner_hash="a" * 64)
        wrong_owner = SessionScope(target_slot="desktop", project_scope_id="proj-1", owner_hash="b" * 64)
        wrong_proj = SessionScope(target_slot="desktop", project_scope_id="proj-2", owner_hash="a" * 64)
        reg = ChannelRegistry()

        for bad in (wrong_owner, wrong_proj):
            with self.assertRaises(ChannelRegistryError) as err:
                reg.authorize_dispatch(
                    channel_name="guest.dom.inspect_readonly",
                    sender_tier="guest_probe",
                    receiver_tier="session_mediator",
                    claimed_scope=bad,
                    bound_scope=bound,
                )
            self.assertEqual(err.exception.code, BOLA_SCOPE_MISMATCH)

    def test_mediator_extracts_readonly_source_location_within_allowed_roots(self) -> None:
        scope = SessionScope(target_slot="desktop", project_scope_id="proj-1", owner_hash="a" * 64)
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            src = Path(td) / "src" / "App.tsx"
            src.parent.mkdir(parents=True)
            src.write_text("export default function App() {}\n", encoding="utf-8")
            med = ScopedSessionMediator(bound_scope=scope, allowed_roots=[td])

            res = med.handle_guest_dom_inspect(
                claimed_scope=scope,
                dom_node={"data-oid": "src/App.tsx:12:4"},
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["source"]["readonly"])
            self.assertEqual(res["source"]["line"], 12)
            self.assertEqual(res["source"]["col"], 4)

            res2 = med.handle_guest_dom_inspect(
                claimed_scope=scope,
                dom_node={"_debugSource": {"fileName": str(src), "lineNumber": 7, "columnNumber": 2}},
            )
            self.assertEqual(res2["source"]["line"], 7)

            with self.assertRaises(GuestBridgeError) as esc:
                extract_readonly_source_location({"data-oid": "../../etc/passwd:1:1"}, allowed_roots=[td])
            self.assertEqual(esc.exception.code, SOURCE_PATH_ESCAPE)

            out_file = Path(outside) / "secret.ts"
            out_file.write_text("secret", encoding="utf-8")
            sym = Path(td) / "escape.ts"
            sym.symlink_to(out_file)
            with self.assertRaises(GuestBridgeError) as sym_esc:
                extract_readonly_source_location({"data-oid": "escape.ts:1:1"}, allowed_roots=[td])
            self.assertEqual(sym_esc.exception.code, SOURCE_PATH_ESCAPE)

            # P1-5: intermediate symlink directory walked BEFORE .resolve() fails closed even when target is inside root
            sub = Path(td) / "real_dir"
            sub.mkdir()
            (sub / "ok.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (Path(td) / "link_dir").symlink_to(sub)
            with self.assertRaises(GuestBridgeError) as inter_sym:
                extract_readonly_source_location({"data-oid": "link_dir/ok.ts:1:1"}, allowed_roots=[td])
            self.assertEqual(inter_sym.exception.code, SOURCE_PATH_ESCAPE)

            # P1-5: URL schemes, backslashes, and non-int/bool lineNumber rejected
            with self.assertRaises(GuestBridgeError):
                extract_readonly_source_location({"_debugSource": {"fileName": "file:///etc/passwd", "lineNumber": 1}}, allowed_roots=[td])
            with self.assertRaises(GuestBridgeError):
                extract_readonly_source_location({"_debugSource": {"fileName": "src\\App.tsx", "lineNumber": 1}}, allowed_roots=[td])
            with self.assertRaises(GuestBridgeError):
                extract_readonly_source_location({"_debugSource": {"fileName": "src/App.tsx", "lineNumber": True}}, allowed_roots=[td])
            with self.assertRaises(GuestBridgeError):
                extract_readonly_source_location({"_debugSource": {"fileName": "src/App.tsx", "lineNumber": "not-an-int"}}, allowed_roots=[td])

        # P2-2: Mutating ChannelSpec without requires_lease fails closed
        with self.assertRaises(ChannelRegistryError) as mut_err:
            ChannelSpec("mediator.unleased_mut", "session_mediator", "daemon_main", readonly=False, requires_lease=False)
        self.assertEqual(mut_err.exception.code, "UNLEASED_MUTATION_FORBIDDEN")


if __name__ == "__main__":
    unittest.main()
