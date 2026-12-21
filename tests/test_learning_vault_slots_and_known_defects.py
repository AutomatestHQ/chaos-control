#!/usr/bin/env python3
"""#90 vault slots and 4-state known_defect checkpoints."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.learning_engine import (
    evaluate_checkpoint,
    playbook_sha256,
    resolve_vault_slot,
    validate_vault_slots,
)


class LearningVaultSlotTests(unittest.TestCase):
    def test_literal_secret_rejected_and_hash_deterministic(self) -> None:
        bad = {"parameter_slots": [{"vault_ref": "vault:acct"}], "password": "hunter2"}
        self.assertEqual(validate_vault_slots(bad)["error_code"], "LITERAL_SECRET_FORBIDDEN")
        good = {
            "parameter_slots": [{"vault_ref": "vault:acct"}, {"otp_supplier_ref": "vault:otp"}],
            "steps": [{"cmd": "ui.type", "vault_ref": "vault:acct"}],
        }
        ok = validate_vault_slots(good)
        self.assertTrue(ok["ok"])
        reordered = {"steps": good["steps"], "parameter_slots": good["parameter_slots"]}
        self.assertEqual(playbook_sha256(good), playbook_sha256(reordered))

    def test_vault_resolution_requires_0600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td)
            secret = vault / "acct"
            secret.write_text("token-value", encoding="utf-8")
            os.chmod(secret, 0o644)
            denied = resolve_vault_slot({"vault_ref": "vault:acct"}, vault)
            self.assertEqual(denied["error_code"], "VAULT_PERMS")
            os.chmod(secret, 0o600)
            resolved = resolve_vault_slot({"vault_ref": "vault:acct"}, vault)
            self.assertTrue(resolved["ok"])
            self.assertNotIn("token-value", str(resolved))

    def test_four_checkpoint_states(self) -> None:
        self.assertEqual(evaluate_checkpoint(known_defect_id="", observed_fail=False, defect_still_present=False), "PASS")
        self.assertEqual(evaluate_checkpoint(known_defect_id="kd-1", observed_fail=True, defect_still_present=True), "KNOWN_DEFECT")
        self.assertEqual(evaluate_checkpoint(known_defect_id="kd-1", observed_fail=False, defect_still_present=False), "DEFECT_FIXED")
        self.assertEqual(evaluate_checkpoint(known_defect_id="kd-1", observed_fail=True, defect_still_present=False), "FAIL")


if __name__ == "__main__":
    unittest.main()
