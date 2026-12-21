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
        src = (REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py").read_text(encoding="utf-8")
        self.assertIn('slots.put("vault_secret", typed_secret)', src)
        self.assertIn("result = slots.redact(result)", src)


if __name__ == "__main__":
    unittest.main()
