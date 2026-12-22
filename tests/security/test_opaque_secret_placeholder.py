#!/usr/bin/env python3
"""#159 opaque secret placeholders."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.opaque_secret_placeholder import (
    build_placeholder_map,
    scrub_placeholders_and_secrets,
    substitute_placeholders,
)


class OpaqueSecretPlaceholderTests(unittest.TestCase):
    def test_placeholder_roundtrip_and_scrub(self) -> None:
        name_to_ph, ph_to_secret = build_placeholder_map({"vault": "super-secret-value"})
        ph = name_to_ph["vault"]
        self.assertTrue(ph.startswith("$CC_SEC_"))
        self.assertNotIn("super-secret-value", ph)
        restored = substitute_placeholders(f"token={ph}", ph_to_secret)
        self.assertIn("super-secret-value", restored)
        scrubbed = scrub_placeholders_and_secrets(
            f"leaked super-secret-value and {ph}",
            secrets_to_scrub={"vault": "super-secret-value"},
        )
        self.assertNotIn("super-secret-value", scrubbed)
        self.assertNotIn(ph, scrubbed)


if __name__ == "__main__":
    unittest.main()
