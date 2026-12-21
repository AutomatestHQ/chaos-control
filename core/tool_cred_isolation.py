"""Separate credential slots for tool calls (GHSA-h696-j8vf-685g, #151).

Injected credentials never enter the ``tool_input`` dict that audit or telemetry serialise.
``bind`` deep-copies the caller's input for the audit view, keeps secrets in a private slot
map, and redacts every slot value (raw, URL-encoded, base64) from anything sent to audit.
The caller's dict is never mutated.
"""

from __future__ import annotations

import base64
import copy
import types
from typing import Any, Mapping
from urllib.parse import quote, quote_plus

CRED_SLOT_COLLISION = "CRED_SLOT_COLLISION"
REDACTED = "[REDACTED_CREDENTIAL]"


class CredentialSlotError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _encodings(secret: str) -> list[str]:
    raw = secret.encode("utf-8")
    forms = {
        secret,
        quote(secret, safe=""),
        quote_plus(secret, safe=""),
        base64.b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        base64.b64encode(raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
    }
    return sorted((f for f in forms if f), key=len, reverse=True)


class CredentialSlots:
    """Holds credentials apart from tool input; produces audit-safe views."""

    def __init__(self) -> None:
        self._slots: dict[str, str] = {}

    def put(self, name: str, secret: str) -> None:
        key = str(name or "").strip()
        if not key:
            raise CredentialSlotError(CRED_SLOT_COLLISION, "empty slot name")
        self._slots[key] = str(secret or "")

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._slots))

    def exec_view(self) -> Mapping[str, str]:
        """Read-only credential map for the executor only (never serialised)."""
        return types.MappingProxyType(dict(self._slots))

    def redact(self, value: Any) -> Any:
        secrets = [s for s in self._slots.values() if len(s) >= 4]
        if not secrets:
            return copy.deepcopy(value)
        forms: list[str] = []
        for s in secrets:
            forms.extend(_encodings(s))
        forms.sort(key=len, reverse=True)
        return self._redact(value, forms)

    def _redact(self, value: Any, forms: list[str]) -> Any:
        if isinstance(value, str):
            out = value
            for f in forms:
                if f in out:
                    out = out.replace(f, REDACTED)
            return out
        if isinstance(value, Mapping):
            return {self._redact(k, forms) if isinstance(k, str) else k: self._redact(v, forms) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redact(v, forms) for v in value]
        return copy.deepcopy(value)

    def bind(self, tool_input: Mapping[str, Any]) -> dict[str, Any]:
        """Return the audit-safe copy of ``tool_input``. Rejects inputs that name a slot key."""
        clash = sorted(set(tool_input) & set(self._slots))
        if clash:
            raise CredentialSlotError(CRED_SLOT_COLLISION, f"tool_input key collides with credential slot: {clash[0]}")
        return self.redact(dict(tool_input))
