#!/usr/bin/env python3
"""#144 out-of-band vault secret typing and encoding redaction."""
from __future__ import annotations

import importlib.util
import sys
import base64
import html
import json
import unittest
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location(
        "vault_secret_typer", REPO_ROOT / "desktop-agent" / "vault_secret_typer.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


typer = _load()


class VaultSecretTyperTests(unittest.TestCase):
    def test_types_only_on_matching_origin(self) -> None:
        typed: list[str] = []
        ok = typer.type_vault_secret(
            secret="s3cret",
            focused_origin="https://bank.example/login",
            allowed_origin="https://bank.example/",
            typer=typed.append,
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(typed, ["s3cret"])
        denied = typer.type_vault_secret(
            secret="s3cret",
            focused_origin="https://evil.example/login",
            allowed_origin="https://bank.example/",
            typer=typed.append,
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(typed, ["s3cret"])

    def test_port_mismatch_denied_default_port_allowed(self) -> None:
        typed: list[str] = []
        default_ok = typer.type_vault_secret(
            secret="s3cret",
            focused_origin="https://bank.example:443/login",
            allowed_origin="https://bank.example/",
            typer=typed.append,
        )
        self.assertTrue(default_ok["ok"])
        mismatch = typer.type_vault_secret(
            secret="s3cret",
            focused_origin="https://bank.example:9999/login",
            allowed_origin="https://bank.example/",
            typer=typed.append,
        )
        self.assertFalse(mismatch["ok"])
        local = typer.type_vault_secret(
            secret="s3cret",
            focused_origin="http://localhost:4000/app",
            allowed_origin="http://localhost:3000/",
            typer=typed.append,
        )
        self.assertFalse(local["ok"])
        self.assertEqual(typed, ["s3cret"])

    def test_six_encodings_redacted(self) -> None:
        secret = "p@ss word"
        blob = secret.encode("utf-8")
        samples = [
            secret,
            quote(secret, safe=""),
            blob.hex(),
            blob.hex().upper(),
            "".join(f"%{b:02x}" for b in blob),
            "".join(f"%{b:02X}" for b in blob),
            base64.b64encode(blob).decode("ascii"),
            json.dumps(secret)[1:-1],
            html.escape(secret, quote=True),
        ]
        for sample in samples:
            redacted = typer.redact_secret_encodings(f"leak:{sample}:end", secret)
            self.assertNotIn(sample, redacted)
            self.assertIn("[REDACTED]", redacted)
