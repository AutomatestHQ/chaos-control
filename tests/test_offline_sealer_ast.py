#!/usr/bin/env python3
"""AST zero-network-import and sealing contract tests for gemini-client/offline_drive_sealer.py (#76)."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security import chaos_crypto as cc  # noqa: E402

SEALER_PATH = REPO_ROOT / "gemini-client" / "offline_drive_sealer.py"
BANNED_NETWORK_IMPORTS = frozenset({
    "socket",
    "ssl",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "websocket",
})


def _load_sealer():
    spec = importlib.util.spec_from_file_location("chaos_offline_drive_sealer", SEALER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OfflineDriveSealerAstTests(unittest.TestCase):
    def test_zero_network_imports_via_ast(self) -> None:
        src = SEALER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(SEALER_PATH))
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertFalse(imports & BANNED_NETWORK_IMPORTS, f"Banned network imports: {imports & BANNED_NETWORK_IMPORTS}")

    def test_build_and_seal_single_wave_desktop_and_mobile(self) -> None:
        sealer = _load_sealer()
        priv_pem, spki_der = cc.generate_p256_keypair(backend="cryptography")
        owner_hash = hashlib.sha256(spki_der).hexdigest()
        vault = {
            "kid": owner_hash[:16],
            "owner_hash": owner_hash,
            "e2ee_master_key": b"\x11" * 32,
            "signing_priv_pem": priv_pem,
            "signing_pub_spki_der": spki_der,
        }
        desk_spki = "b" * 64
        batch = sealer.build_live_shaft_batch(
            [{"cmd": "shaft.find_tools", "query": "click"}],
            target_slot="desktop",
            target_nickname="desk-1",
            batch_timeout_ms=60_000,
        )
        self.assertNotIn("campaign_lease", batch)
        sealed = sealer.seal_drive_queue_task(
            batch,
            vault,
            target_nickname="desk-1",
            target_slot="desktop",
            target_device_spki_sha256=desk_spki,
            task_id="wave2-smoke-1",
            seq_ms=1_700_000_000_000,
        )
        self.assertEqual(sealed["file_name"], "task-wave2-smoke-1.json")
        self.assertEqual(sealed["envelope"]["v"], 3)

        with self.assertRaises(ValueError):
            sealer.seal_drive_queue_task(
                {"waves": [{"steps": [{"cmd": "ping"}]}]},
                vault,
                target_nickname="mob-1",
                target_slot="mobile",
                target_device_spki_sha256="c" * 64,
                task_id="bad-wave",
                seq_ms=1_700_000_000_001,
            )
        with self.assertRaises(ValueError):
            sealer.build_live_shaft_batch([{"cmd": "ping"}], batch_timeout_ms=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sealer.build_live_shaft_batch([{"cmd": "ping"}], batch_timeout_ms=500_000)


if __name__ == "__main__":
    unittest.main()
