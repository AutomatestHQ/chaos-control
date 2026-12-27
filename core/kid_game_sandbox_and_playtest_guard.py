#!/usr/bin/env python3
"""COPPA/GDPR-K Kid-Game Sandbox Fence & VirtualDisplay Playtest Guard (Wave KGS-CTL-E1).

Pure-stdlib guard (zero network imports) enforcing:
  1. Zero-egress payload scanner blocking http(s)://, ws(s)://, WebRTC ICE/STUN/TURN, CDN,
     analytics, ad-SDK, chat, and IAP keys/strings.
  2. 0600 O_NOFOLLOW local-only PII-free progress store rejecting child PII keys.
  3. Deterministic adult parental-gate challenge verifier.
  4. Single-approval (MAX_APPROVALS = 1) off-screen background VirtualDisplay playtest batch builder
     guaranteeing stop_bg finalization.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

_EGRESS_URL_RE = re.compile(r"(?:https?|wss?)://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]+", re.IGNORECASE)
_FORBIDDEN_SUBSTRINGS = (
    "stun:",
    "turn:",
    "rtcpeerconnection",
    "iceservers",
    "doubleclick",
    "googlesyndication",
    "mixpanel",
    "amplitude",
    "analytics",
    "ad_sdk",
    "in_app_purchase",
    "iap_checkout",
    "public_chat",
)
_CHILD_PII_KEYS = frozenset({
    "child_name",
    "full_name",
    "email",
    "dob",
    "date_of_birth",
    "gps",
    "latitude",
    "longitude",
    "photo",
    "face_photo",
    "phone",
    "home_address",
})


def scan_zero_egress_payload(text_or_json: str | dict[str, Any]) -> list[str]:
    blob = text_or_json if isinstance(text_or_json, str) else json.dumps(text_or_json, sort_keys=True)
    violations: list[str] = []
    for match in _EGRESS_URL_RE.findall(blob):
        violations.append(f"EGRESS_URL_BLOCKED: {match[:80]}")
    lower = blob.lower()
    for token in _FORBIDDEN_SUBSTRINGS:
        if token in lower:
            violations.append(f"EGRESS_CAPABILITY_BLOCKED: {token}")
    return violations


def _walk_pii_keys(obj: Any, violations: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).strip().lower() in _CHILD_PII_KEYS:
                violations.append(f"CHILD_PII_KEY_BLOCKED: {k}")
            _walk_pii_keys(v, violations)
    elif isinstance(obj, list):
        for item in obj:
            _walk_pii_keys(item, violations)


def validate_pii_free_progress(record: dict[str, Any]) -> list[str]:
    if not isinstance(record, dict):
        raise ValueError("progress record must be a dict")
    violations: list[str] = []
    _walk_pii_keys(record, violations)
    return violations


def write_pii_free_progress_0600(path: Path, record: dict[str, Any]) -> None:
    violations = validate_pii_free_progress(record)
    if violations:
        raise ValueError("; ".join(violations))
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        data = json.dumps(record, sort_keys=True).encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write to {path}")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def create_parental_gate_token(question_seed: str, expected_answer: str) -> str:
    payload = f"{question_seed.strip()}::{expected_answer.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_parental_gate(question_seed: str, provided_answer: str, expected_token: str) -> bool:
    candidate = create_parental_gate_token(question_seed, provided_answer)
    return hmac.compare_digest(candidate, expected_token)


def build_virtual_display_playtest_batch(app_id: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(app_id, str) or not app_id.strip():
        raise ValueError("app_id is required")
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be non-empty")
    for s in steps:
        if not isinstance(s, dict):
            raise ValueError("each step must be a dict")
        if str(s.get("cmd") or "").strip().lower() in ("start_bg", "stop_bg"):
            raise ValueError("caller steps must not override start_bg/stop_bg lifecycle")
        egress = scan_zero_egress_payload(s)
        if egress:
            raise ValueError("; ".join(egress))
    clean_app = app_id.strip()
    return {
        "execution_surface": "background",
        "stop_bg_on_complete": True,
        "approval_contract": {
            "MAX_APPROVALS": MAX_APPROVALS,
            "MID_RUN_APPROVALS_ALLOWED": MID_RUN_APPROVALS_ALLOWED,
            "POST_RUN_APPROVALS_ALLOWED": POST_RUN_APPROVALS_ALLOWED,
        },
        "steps": [
            {"cmd": "start_bg", "app_id": clean_app},
            *steps,
            {"cmd": "stop_bg", "app_id": clean_app},
        ],
    }
