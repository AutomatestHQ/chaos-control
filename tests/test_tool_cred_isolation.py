#!/usr/bin/env python3
"""#151 separate credential slots (GHSA-h696-j8vf-685g)."""
from __future__ import annotations

import base64
import copy
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.audit_log import CampaignAuditLog  # noqa: E402
from core.tool_cred_isolation import REDACTED, CredentialSlotError, CredentialSlots  # noqa: E402

VALUE = "unit/" + secrets.token_hex(8) + "+="


class ToolCredIsolationTests(unittest.TestCase):
    def test_bind_never_mutates_and_audit_view_has_no_value(self) -> None:
        slots = CredentialSlots()
        slots.put("api_token", VALUE)
        tool_input = {
            "url": f"https://x.test/?q={quote(VALUE, safe='')}",
            "nested": [{"b64": base64.b64encode(VALUE.encode()).decode()}],
        }
        before = copy.deepcopy(tool_input)
        audit = slots.bind(tool_input)
        self.assertEqual(tool_input, before)
        blob = json.dumps(audit)
        self.assertNotIn(VALUE, blob)
        self.assertNotIn(quote(VALUE, safe=""), blob)
        self.assertIn(REDACTED, blob)
        self.assertEqual(slots.exec_view()["api_token"], VALUE)
        with self.assertRaises(TypeError):
            slots.exec_view()["api_token"] = "x"  # type: ignore[index]

    def test_slot_collision_rejected(self) -> None:
        slots = CredentialSlots()
        slots.put("password", VALUE)
        with self.assertRaises(CredentialSlotError):
            slots.bind({"password": "inline"})

    def test_audit_log_record_never_contains_slot_value(self) -> None:
        slots = CredentialSlots()
        slots.put("vault_secret", VALUE)
        with tempfile.TemporaryDirectory() as td:
            log = CampaignAuditLog(Path(td) / "audit.jsonl")
            log.append("tool_call", {"tool_input": slots.bind({"selector": f"#{VALUE}"})}, ts_ms=1)
            text = (Path(td) / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(VALUE, text)

    def test_browser_act_result_uses_credential_slots(self) -> None:
        import os

        desk = REPO_ROOT / "desktop-agent"
        if str(desk) not in sys.path:
            sys.path.insert(0, str(desk))
        import shaft_mcp_bridge as smb

        secret = "vault-" + secrets.token_hex(8)
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td)
            handle = vault / "login.txt"
            handle.write_text(secret, encoding="utf-8")
            os.chmod(handle, 0o600)
            mgr = smb.BrowserSessionManager(mock_backend=True)
            mgr.active = True
            mgr.vault_dir = vault
            mgr.current_url = "https://app.example/login"
            result = mgr.act(
                "fill",
                selector="#field-" + secret,
                secret_ref="vault:login.txt",
                allowed_origin="https://app.example",
            )
        blob = json.dumps(result)
        self.assertNotIn(secret, blob)
        self.assertTrue(result.get("secret_typed"))
        self.assertIn("REDACTED", str(result.get("selector")))


if __name__ == "__main__":
    unittest.main()
