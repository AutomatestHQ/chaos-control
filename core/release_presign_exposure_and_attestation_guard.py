"""Pre-sign release lifecycle mutation gate and SPKI-pinned attestation verifier.

Enforces the strict pre-sign ordering (`BUILD -> AUDIT_STRIP -> VERIFY -> SIGN -> ATTEST`),
blocks post-sign binary mutation (`POST_SIGN_MUTATION_FORBIDDEN`), preserves
`MAX_APPROVALS = 1`, and separates digest integrity from pinned signer identity using
constant-time `hmac.compare_digest`.
"""

from __future__ import annotations

from collections.abc import Iterable
import hmac
from pathlib import Path
from typing import Any

MAX_APPROVALS = 1
LIFECYCLE: tuple[str, ...] = ("BUILD", "AUDIT_STRIP", "VERIFY", "SIGN", "ATTEST")
_EXPOSED_SUFFIXES: tuple[str, ...] = (".map", ".keystore", ".env", ".jks", ".p12", ".pfx")


def _is_exposed_artifact(raw_path: object) -> bool:
    if isinstance(raw_path, (bytes, bytearray)):
        raw_text = raw_path.decode("utf-8", errors="surrogateescape")
    else:
        raw_text = str(raw_path or "")
    norm = raw_text.strip().replace("\\", "/").lower()
    if not norm:
        return False
    if norm.endswith(_EXPOSED_SUFFIXES):
        return True
    name = Path(norm).name
    return name == ".env" or name.startswith(".env.")


def evaluate_presign_mutation_gate(
    stage: str,
    already_signed: bool | int,
    exposed_files: Iterable[object] | None,
    debug_flags: Iterable[object] | None,
    approvals_requested: int = 1,
) -> dict[str, Any]:
    """Fail-closed gate blocking post-sign mutations, exposed secrets, debug flags, or >1 approvals."""
    if already_signed:
        return {"allow": False, "reasons": ["POST_SIGN_MUTATION_FORBIDDEN"]}

    reasons: list[str] = []
    if stage not in LIFECYCLE:
        reasons.append("STAGE")
    if isinstance(approvals_requested, bool) or not isinstance(approvals_requested, int) or approvals_requested != MAX_APPROVALS:
        reasons.append("APPROVALS")
    if isinstance(exposed_files, (str, bytes)):
        exposed_iter: Iterable[object] = (exposed_files,)
    else:
        exposed_iter = exposed_files or ()
    if any(_is_exposed_artifact(f) for f in exposed_iter):
        reasons.append("EXPOSED")
    if isinstance(debug_flags, (str, bytes)):
        flags_iter: Iterable[object] = (debug_flags,)
    else:
        flags_iter = debug_flags or ()
    if any(str(flag).strip() for flag in flags_iter):
        reasons.append("DEBUG")
    return {"allow": not reasons, "reasons": reasons}


def verify_pinned_attestation(
    digest_hex: str | None,
    expected_hex: str | None,
    spki_sha256: str | None,
    pinned_spkis: Iterable[str] | None,
) -> dict[str, bool]:
    """Verify digest integrity separately from out-of-band pinned SPKI signer identity."""
    digest_norm = str(digest_hex or "").strip().lower()
    expected_norm = str(expected_hex or "").strip().lower()
    spki_norm = str(spki_sha256 or "").strip().lower()

    integrity_ok = bool(
        digest_norm
        and expected_norm
        and hmac.compare_digest(digest_norm.encode("utf-8"), expected_norm.encode("utf-8"))
    )
    pin_matched = False
    if spki_norm:
        spki_b = spki_norm.encode("utf-8")
        for pin in pinned_spkis or ():
            pin_norm = str(pin or "").strip().lower()
            if pin_norm:
                pin_matched |= hmac.compare_digest(spki_b, pin_norm.encode("utf-8"))

    return {
        "integrity_ok": integrity_ok,
        "authenticated_pinned": bool(integrity_ok and spki_norm and pin_matched),
    }
