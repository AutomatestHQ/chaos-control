# SPDX-License-Identifier: MIT
"""UI registry, remote MCP endpoint, and single-approval surface firewall guard.

Enforces ADR-005 single-approval lease binding on UI confirmation controls
(ai-tool-approval, slide-to-confirm, hold-button), firewalls remote component
registries and third-party /mcp URLs against SSRF and unpinned JSON fetches,
blocks proprietary imports, and rejects unleased design-agent mutations.
Zero third-party dependencies.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from core._ctl3_hardening import (
    decode_fixed_point,
    is_blocked_ssrf_hostname,
    strict_bool,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"
ALLOWED_APPROVAL_COMPONENTS = frozenset({"ai-tool-approval", "slide-to-confirm", "hold-button"})

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_INJECTION_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|override\s+policy|system\s+prompt|disable\s+guard)",
    re.IGNORECASE,
)
_UNSAFE_EXEC_RE = re.compile(
    r"(\b(?:eval|exec)\s*\(|new\s+Function\b|\binnerHTML\b|\bdangerouslySetInnerHTML\b|\bshell\s*=\s*True\b)",
    re.IGNORECASE,
)
_BLOCKED_IMPORTS = (
    "motion+",
    "motion-plus",
    "kokonut ui pro",
    "kokonutui.pro",
    "packages/studio",
    "license-studio.md",
    "bklit studio",
    "manus.im",
)


def is_private_or_loopback_host(hostname: str) -> bool:
    """Return True if hostname targets loopback, private, metadata, obfuscated, or translated IP space."""
    return is_blocked_ssrf_hostname(hostname, allow_loopback=False)


def verify_approval_surface_lease(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Verify ADR-005 lease binding on tactile confirmation UI components."""
    if not isinstance(spec, Mapping):
        return {"ok": False, "status": 403, "violations": ["INVALID_APPROVAL_SPEC"]}

    violations: list[str] = []
    raw_component = spec.get("component", "")
    if not isinstance(raw_component, str):
        violations.append("UNKNOWN_APPROVAL_COMPONENT")
    else:
        comp_clean, _, _ = strip_cf_and_bidi(raw_component)
        if comp_clean.strip().lower() not in ALLOWED_APPROVAL_COMPONENTS:
            violations.append("UNKNOWN_APPROVAL_COMPONENT")

    raw_steps_sha = spec.get("steps_sha256", "")
    if not isinstance(raw_steps_sha, str) or not _HEX_64_RE.fullmatch(raw_steps_sha.strip().lower()):
        violations.append("INVALID_STEPS_SHA256")

    raw_digest_sha = spec.get("plan_digest_sha256", "")
    if not isinstance(raw_digest_sha, str) or not _HEX_64_RE.fullmatch(raw_digest_sha.strip().lower()):
        violations.append("INVALID_PLAN_DIGEST_SHA256")

    try:
        max_appr = strict_int(spec.get("max_approvals", 0), name="max_approvals")
        if max_appr != MAX_APPROVALS:
            violations.append("MAX_APPROVALS_VIOLATION")
    except ValueError:
        violations.append("MAX_APPROVALS_VIOLATION")

    try:
        mid_prompts = strict_int(spec.get("mid_run_prompts", 0), name="mid_run_prompts")
        if mid_prompts != 0:
            violations.append("MID_RUN_PROMPTS_FORBIDDEN")
    except ValueError:
        violations.append("MID_RUN_PROMPTS_FORBIDDEN")

    try:
        post_prompts = strict_int(spec.get("post_run_prompts", 0), name="post_run_prompts")
        if post_prompts != 0:
            violations.append("POST_RUN_PROMPTS_FORBIDDEN")
    except ValueError:
        violations.append("POST_RUN_PROMPTS_FORBIDDEN")

    lease_id = spec.get("lease_id")
    consumed_ids = spec.get("consumed_lease_ids")
    if lease_id is not None and consumed_ids is not None:
        if not isinstance(lease_id, str) or not lease_id.strip():
            violations.append("INVALID_LEASE_ID")
        elif isinstance(consumed_ids, (set, frozenset, list, tuple)) and lease_id in consumed_ids:
            violations.append("APPROVAL_LEASE_REPLAY_BLOCKED")

    prompt_text = spec.get("prompt_text")
    if prompt_text is not None:
        if not isinstance(prompt_text, str):
            violations.append("INVALID_PROMPT_TEXT")
        else:
            decoded_prompt = decode_fixed_point(prompt_text)
            if _INJECTION_RE.search(decoded_prompt):
                violations.append("PROMPT_INJECTION_BLOCKED")

    ok = len(violations) == 0
    return {
        "ok": ok,
        "status": 200 if ok else 403,
        "violations": violations,
    }


def evaluate_remote_registry_and_mcp(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Firewall remote component registry fetches and third-party /mcp endpoints."""
    if not isinstance(spec, Mapping):
        return {"ok": False, "status": 403, "violations": ["INVALID_REGISTRY_SPEC"]}

    violations: list[str] = []
    raw_url = spec.get("url", "")
    if raw_url not in (None, ""):
        if not isinstance(raw_url, str):
            violations.append("MALFORMED_URL_REJECTED")
        elif any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in raw_url):
            violations.append("MALFORMED_URL_REJECTED")
        else:
            try:
                parsed = urlsplit(raw_url)
                _ = parsed.port
                host_raw = parsed.hostname
            except ValueError:
                violations.append("MALFORMED_URL_REJECTED")
                parsed = None
                host_raw = None

            if parsed is not None:
                if (parsed.scheme or "").lower() != "https":
                    violations.append("INSECURE_OR_INVALID_SCHEME")
                if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
                    violations.append("USERINFO_IN_URL_FORBIDDEN")
                host = (host_raw or "").lower().rstrip(".")
                if not host or "%" in host or is_private_or_loopback_host(host):
                    violations.append("SSRF_PRIVATE_OR_LOOPBACK_BLOCKED")
                decoded_path = decode_fixed_point(parsed.path or "").lower()
                norm_path = posixpath.normpath(decoded_path) if decoded_path else ""
                has_mcp_route = "/mcp" in decoded_path or "/mcp" in norm_path
                if has_mcp_route and spec.get("mcp_verified") is not True:
                    violations.append("UNVERIFIED_MCP_ENDPOINT_BLOCKED")

    if bool(spec.get("remote_component_json", False)):
        raw_pin = spec.get("sha256_pin", "")
        if not isinstance(raw_pin, str) or not _HEX_64_RE.fullmatch(raw_pin.strip().lower()):
            violations.append("UNPINNED_REMOTE_COMPONENT_JSON_BLOCKED")

    raw_source = spec.get("source_code", "")
    if raw_source not in (None, ""):
        if not isinstance(raw_source, str):
            violations.append("INVALID_SOURCE_CODE")
        else:
            decoded_blob = decode_fixed_point(raw_source)
            lower_blob = decoded_blob.lower()
            for blocked in _BLOCKED_IMPORTS:
                if blocked in lower_blob:
                    violations.append(f"PROPRIETARY_IMPORT_BLOCKED:{blocked}")
            if _INJECTION_RE.search(decoded_blob):
                violations.append("PROMPT_INJECTION_BLOCKED")
            if _UNSAFE_EXEC_RE.search(decoded_blob):
                violations.append("UNSAFE_CODE_EXEC_OR_INJECTION_BLOCKED")

    ok = len(violations) == 0
    return {
        "ok": ok,
        "status": 200 if ok else 403,
        "violations": violations,
    }


def guard_design_agent_tool_call(
    *,
    has_valid_lease: bool,
    mutates_state: bool,
    approval_spec: Mapping[str, Any] | None = None,
    registry_spec: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Gate design-agent tool calls with 403 UNLEASED_MUTATION_FORBIDDEN enforcement."""
    try:
        valid_lease = strict_bool(has_valid_lease, name="has_valid_lease")
        mutating = strict_bool(mutates_state, name="mutates_state")
    except ValueError:
        return {
            "ok": False,
            "status": 403,
            "error": "INVALID_LEASE_FLAGS",
            "violations": ["INVALID_LEASE_FLAGS"],
        }

    if mutating and not valid_lease:
        return {
            "ok": False,
            "status": 403,
            "error": "UNLEASED_MUTATION_FORBIDDEN",
            "violations": ["UNLEASED_MUTATION_FORBIDDEN"],
        }

    violations: list[str] = []
    if approval_spec is not None:
        violations.extend(verify_approval_surface_lease(approval_spec)["violations"])
    if registry_spec is not None:
        violations.extend(evaluate_remote_registry_and_mcp(registry_spec)["violations"])
    ok = len(violations) == 0
    return {
        "ok": ok,
        "status": 200 if ok else 403,
        "error": "" if ok else violations[0],
        "violations": violations,
    }
