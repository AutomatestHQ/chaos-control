"""Per-node derived HMAC tokens (CC-W1). A node token never authenticates a sibling."""
from __future__ import annotations

import hashlib
import hmac
import re
from urllib.parse import quote

__all__ = ["NodeTokenError", "node_token_subject", "derive_node_token", "verify_node_token"]

TOKEN_DOMAIN = "chaos-control node token v1\n"
DEFAULT_ORG = "default"
MIN_MASTER_KEY_BYTES = 32
_SLOT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")


class NodeTokenError(ValueError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def node_token_subject(slot: str, device_id: str, org_id: str = DEFAULT_ORG) -> str:
    if not isinstance(slot, str) or not _SLOT_RE.fullmatch(slot):
        raise NodeTokenError("NODE_TOKEN_INVALID_SLOT")
    if not isinstance(device_id, str) or not _DEVICE_RE.fullmatch(device_id):
        raise NodeTokenError("NODE_TOKEN_INVALID_DEVICE_ID")
    if (
        not isinstance(org_id, str)
        or not org_id
        or len(org_id) > 128
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in org_id)
    ):
        raise NodeTokenError("NODE_TOKEN_INVALID_ORG")
    base = f"{slot}:{device_id}"
    return base if org_id == DEFAULT_ORG else f"org/{quote(org_id, safe='')}/{base}"


def derive_node_token(master_key: bytes, slot: str, device_id: str, org_id: str = DEFAULT_ORG) -> str:
    """HMAC-SHA256(master, "chaos-control node token v1\\n" + subject) as lowercase hex."""
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < MIN_MASTER_KEY_BYTES:
        raise NodeTokenError("NODE_TOKEN_WEAK_MASTER_KEY", "master key must be >= 32 bytes")
    subject = node_token_subject(slot, device_id, org_id)
    return hmac.new(bytes(master_key), (TOKEN_DOMAIN + subject).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_node_token(
    master_key: bytes, token: str, slot: str, device_id: str, org_id: str = DEFAULT_ORG
) -> bool:
    """Constant-time check; any malformed input returns False (fail closed)."""
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        return False
    try:
        expected = derive_node_token(master_key, slot, device_id, org_id)
    except NodeTokenError:
        return False
    return hmac.compare_digest(expected.encode("ascii"), token.encode("ascii"))
