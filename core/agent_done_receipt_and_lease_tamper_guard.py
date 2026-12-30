"""Clean-room Done-Gate receipt & lease tamper guard (Wave SKY, Slot 03/10: SKY-CTL-E1).

Pure Python stdlib; 0 copied lines from duriantaco/skylos (Apache-2.0).
Frozen baseline preserved: APP_VERSION = "4.0.3", APP_VERSION_CODE = 38.
Validates base-immutable [done_gate] policy, SHA-256-bound execution receipts
(timeout -> UNFINISHED, never PASS), CI law-script weakening resistance, and
0600 regular-file receipt metadata invariants.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import stat
from typing import Any

APP_VERSION = "4.0.3"
APP_VERSION_CODE = 38
MAX_APPROVALS = 1

PROTECTED_CI_SCRIPTS = (
    "scripts/ci/check_single_approval_law.py",
    "scripts/ci/check_zero_pii.py",
)


def validate_base_done_gate_policy(base_policy: dict[str, Any], head_policy: dict[str, Any]) -> dict[str, Any]:
    """Ensure [done_gate] policy invariants remain locked and cannot be weakened by head."""
    violations: list[str] = []
    max_app = head_policy.get("max_approvals")
    if isinstance(max_app, bool) or max_app != MAX_APPROVALS:
        violations.append(f"MAX_APPROVALS_VIOLATION:{max_app}")
    if head_policy.get("zero_pii_required") is not True:
        violations.append("ZERO_PII_REQUIRED_DISABLED")
    if head_policy.get("safe_fs_o_nofollow_required") is not True:
        violations.append("SAFE_FS_O_NOFOLLOW_REQUIRED_DISABLED")
    for key in ("max_approvals", "zero_pii_required", "safe_fs_o_nofollow_required", "test_budget_seconds"):
        if key in base_policy and head_policy.get(key) != base_policy.get(key):
            violations.append(f"BASE_POLICY_MUTATED:{key}")
    return {"passed": not violations, "violations": violations}


def compute_receipt_digest(receipt_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a receipt dict excluding 'sha256'."""
    canonical_obj = {k: v for k, v in receipt_payload.items() if k != "sha256"}
    canonical = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_done_receipt(receipt: dict[str, Any], expected_head_sha: str) -> dict[str, Any]:
    """Verify SHA-256 binding, head SHA match, and fail-closed timeout semantics."""
    violations: list[str] = []
    if not isinstance(expected_head_sha, str) or not expected_head_sha.strip() or receipt.get("head_sha") != expected_head_sha:
        violations.append("HEAD_SHA_MISMATCH")

    declared_sha = receipt.get("sha256", "")
    try:
        actual_sha = compute_receipt_digest(receipt)
    except ValueError:
        return {
            "passed": False,
            "effective_status": "UNFINISHED",
            "violations": ["RECEIPT_NON_FINITE_VALUE"],
            "computed_sha256": "",
        }
    if (
        not isinstance(declared_sha, str)
        or not declared_sha.isascii()
        or not hmac.compare_digest(declared_sha, actual_sha)
    ):
        violations.append("RECEIPT_SHA256_INVALID")

    budget = receipt.get("test_budget_seconds")
    elapsed = receipt.get("elapsed_seconds")
    non_finite_timing = False
    over_budget = False
    if (budget is None) != (elapsed is None):
        non_finite_timing = True
    elif budget is not None and elapsed is not None:
        if isinstance(budget, bool) or isinstance(elapsed, bool):
            non_finite_timing = True
        else:
            try:
                b_val = float(budget)
                e_val = float(elapsed)
            except (TypeError, ValueError):
                non_finite_timing = True
            else:
                if not (math.isfinite(b_val) and math.isfinite(e_val)) or b_val <= 0.0 or e_val < 0.0:
                    non_finite_timing = True
                elif e_val > b_val:
                    over_budget = True
    if non_finite_timing:
        violations.append("INVALID_TIMING_FIELDS")
    timed_out = bool(receipt.get("timed_out", False)) or over_budget or non_finite_timing
    raw_status = str(receipt.get("status", "")).upper()
    if timed_out:
        effective_status = "UNFINISHED"
        if raw_status == "PASS":
            violations.append("TIMEOUT_MASKED_AS_PASS")
    else:
        effective_status = raw_status or "UNFINISHED"

    passed = not violations and effective_status == "PASS"
    return {
        "passed": passed,
        "effective_status": effective_status,
        "violations": violations,
        "computed_sha256": actual_sha,
    }


def detect_ci_law_script_tampering(modified_paths: list[str], diff_text: str = "") -> dict[str, Any]:
    """Block agent edits that touch or weaken single-approval or zero-PII CI scripts."""
    touched: list[str] = []
    for raw in modified_paths:
        norm = posixpath.normpath(raw.replace("\\", "/")).lstrip("/")
        if norm in PROTECTED_CI_SCRIPTS:
            touched.append(norm)
    weakening_markers = (
        "MAX_APPROVALS = 2",
        "MAX_APPROVALS=2",
        "sys.exit(0)",
        "return True  # bypass",
    )
    marker_hits = [m for m in weakening_markers if m in diff_text]
    for m_obj in re.finditer(r"\bMAX_APPROVALS\s*(?::\s*int\s*)?=\s*(?!1\b)\d+", diff_text):
        hit = m_obj.group(0)
        if hit not in marker_hits:
            marker_hits.append(hit)
    return {
        "passed": not touched and not marker_hits,
        "touched_protected_scripts": sorted(set(touched)),
        "weakening_markers": marker_hits,
    }


def check_receipt_file_invariants(path: str) -> dict[str, Any]:
    """Enforce regular-file (no symlink) and strict 0600 permissions on receipt files."""
    violations: list[str] = []
    try:
        st = os.lstat(path)
    except OSError as exc:
        return {"passed": False, "violations": [f"STAT_FAILED:{exc.errno}"]}
    if stat.S_ISLNK(st.st_mode):
        violations.append("SYMLINK_FORBIDDEN")
    elif not stat.S_ISREG(st.st_mode):
        violations.append("NOT_REGULAR_FILE")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o600:
        violations.append(f"BAD_PERMISSIONS:{oct(mode)}!=0o600")
    return {"passed": not violations, "mode": oct(mode), "violations": violations}
