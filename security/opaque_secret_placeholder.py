"""Opaque secret placeholders (SEC-CTL-E1 / #159)."""
from __future__ import annotations

import re
import secrets
from typing import Mapping

PLACEHOLDER_RE = re.compile(r"\$CC_SEC_[0-9a-f]{32}\b")


def mint_placeholder(prefix: str = "$CC_SEC_") -> str:
    return prefix + secrets.token_hex(16)


def build_placeholder_map(secrets_by_name: Mapping[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    name_to_ph: dict[str, str] = {}
    ph_to_secret: dict[str, str] = {}
    for name, secret in (secrets_by_name or {}).items():
        ph = mint_placeholder()
        name_to_ph[str(name)] = ph
        ph_to_secret[ph] = str(secret)
    return name_to_ph, ph_to_secret


def substitute_placeholders(text: str, placeholder_to_secret: Mapping[str, str]) -> str:
    out = str(text)
    for ph, secret in (placeholder_to_secret or {}).items():
        out = out.replace(ph, secret)
    return out


def scrub_placeholders_and_secrets(text: str, *, secrets_to_scrub: Mapping[str, str] | None = None) -> str:
    out = str(text)
    for secret in (secrets_to_scrub or {}).values():
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return PLACEHOLDER_RE.sub("[REDACTED_PLACEHOLDER]", out)
