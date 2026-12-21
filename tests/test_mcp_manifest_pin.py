#!/usr/bin/env python3
"""#145 MCP tool schema pin and secret-free settings."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location(
        "mcp_manifest_pin", REPO_ROOT / "desktop-agent" / "mcp_manifest_pin.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pin = _load()


class McpManifestPinTests(unittest.TestCase):
    def test_schema_pin_and_plaintext_secret_denied(self) -> None:
        schema = {"name": "ui.tree", "input": {"type": "object"}}
        digest = pin.schema_digest(schema)
        self.assertTrue(pin.pin_tool_schema("ui.tree", schema, digest)["ok"])
        bad = pin.pin_tool_schema("ui.tree", schema, "0" * 64)
        self.assertEqual(bad["error_code"], "MCP_PIN_MISMATCH")
        denied = pin.reject_plaintext_mcp_secrets({"mcp": {"api_key": "live-secret"}})
        self.assertEqual(denied["error_code"], "MCP_SECRET_IN_SETTINGS")
        self.assertTrue(pin.reject_plaintext_mcp_secrets({"mcp": {"api_key": "[REDACTED]"}})["ok"])
