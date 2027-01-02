# SPDX-License-Identifier: MIT
"""MCP UI, watermark, source-connector, and Phase-2 deploy fence (UDB-CTL-E1)."""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Mapping
import unicodedata

from core._ctl3_hardening import (
    MAX_DECODE_CHARS,
    decode_fixed_point,
    has_cf_or_control_char,
    is_blocked_ssrf_hostname,
    safe_split_http_url,
    strict_bool,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
MAX_WATERMARK_SCAN_CHARS = 1_048_576
QUARANTINED_DOMAINS: frozenset[str] = frozenset({"uberdesigner.ai"})
QUARANTINED_REPO_MARKERS: frozenset[str] = frozenset(
    {"uberdesigner-studio", "bogdan239/uberdesigner-studio"}
)
PHASE0_DATA_SOURCES: frozenset[str] = frozenset({"bookings", "calendar", "rates", "telemetry"})
PHASE2_DEPLOY_MUTATIONS: frozenset[str] = frozenset(
    {"workers_deploy", "r2_upload", "db_migration", "dns_cutover"}
)
_EXACT_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_ALLOWED_VISIBILITY_TOKENS: frozenset[str] = frozenset({"model", "app"})
_ZWJ = 0x200D
_EXTRA_BIDI_ZW_CODEPOINTS: frozenset[int] = frozenset({0x061C, 0xFEFF})
_SPDX_SPLIT_RE = re.compile(r"[^A-Z0-9]+")
_BLOCKED_GPL_TOKEN_RE = re.compile(r"^GPL(?:V?[0-9]+)?$")


class FenceViolationError(ValueError):
    """Raised when an MCP server, UI call, source, or deploy violates policy."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class CampaignApprovalLease:
    """Single upfront approval lease authorizing Phase-2 live deploy mutations."""

    lease_id: str
    project_ref: str
    allowed_mutations: frozenset[str] = field(default_factory=frozenset)
    max_approvals: int = MAX_APPROVALS
    mid_run_approvals: int = 0
    revoked: bool = False

    def validate(self, project_ref: str, mutation: str) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip() or has_cf_or_control_char(self.lease_id):
            raise FenceViolationError("LEASE_MISSING", "empty or malformed lease_id")
        try:
            is_revoked = strict_bool(self.revoked, name="revoked")
        except ValueError as exc:
            raise FenceViolationError("LEASE_MALFORMED", str(exc)) from exc
        if is_revoked:
            raise FenceViolationError("LEASE_REVOKED", self.lease_id)

        try:
            max_app = strict_int(self.max_approvals, name="max_approvals")
        except ValueError as exc:
            raise FenceViolationError("SINGLE_APPROVAL_LAW_VIOLATION", str(exc)) from exc
        if max_app != MAX_APPROVALS:
            raise FenceViolationError(
                "SINGLE_APPROVAL_LAW_VIOLATION", f"max_approvals must be {MAX_APPROVALS}"
            )

        try:
            mid_app = strict_int(self.mid_run_approvals, name="mid_run_approvals")
        except ValueError as exc:
            raise FenceViolationError("MID_RUN_APPROVAL_FORBIDDEN", str(exc)) from exc
        if mid_app != 0:
            raise FenceViolationError(
                "MID_RUN_APPROVAL_FORBIDDEN", f"mid_run_approvals={mid_app}"
            )

        if not isinstance(self.project_ref, str) or not self.project_ref.strip() or has_cf_or_control_char(self.project_ref):
            raise FenceViolationError("LEASE_PROJECT_MISMATCH", "malformed lease project_ref")
        if self.project_ref != project_ref:
            raise FenceViolationError(
                "LEASE_PROJECT_MISMATCH", f"{self.project_ref} != {project_ref}"
            )
        if isinstance(self.allowed_mutations, (str, bytes)) or not isinstance(
            self.allowed_mutations, (frozenset, set, tuple, list)
        ):
            raise FenceViolationError("LEASE_MUTATION_NOT_SCOPED", "invalid allowed_mutations")
        if mutation not in self.allowed_mutations:
            raise FenceViolationError("LEASE_MUTATION_NOT_SCOPED", mutation)


def _is_arabic(ch: str) -> bool:
    o = ord(ch)
    if not (0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0x08A0 <= o <= 0x08FF):
        return False
    return unicodedata.category(ch).startswith("L")


def _is_emoji_base(ch: str) -> bool:
    o = ord(ch)
    return (0x1F000 <= o <= 0x1FAFF) or (0x2600 <= o <= 0x27BF)


def _is_valid_zwj(text: str, idx: int) -> bool:
    if not (0 < idx < len(text) - 1):
        return False
    a, b = text[idx - 1], text[idx + 1]
    return (_is_arabic(a) and _is_arabic(b)) or (_is_emoji_base(a) and _is_emoji_base(b))


def scan_steganographic_watermarks(text: str) -> list[dict[str, Any]]:
    """Return findings for hidden zero-width, bidi, variation-selector, or tag runes."""
    if not isinstance(text, str):
        raise FenceViolationError("WATERMARK_INPUT_INVALID", "text must be a string")
    if len(text) > MAX_WATERMARK_SCAN_CHARS:
        raise FenceViolationError("WATERMARK_INPUT_TOO_LARGE", f"length>{MAX_WATERMARK_SCAN_CHARS}")

    findings: list[dict[str, Any]] = []
    for idx, ch in enumerate(text):
        o = ord(ch)
        is_zw_bidi = (
            (0x200B <= o <= 0x200F)
            or (0x202A <= o <= 0x202E)
            or (0x2060 <= o <= 0x2069)
            or (o in _EXTRA_BIDI_ZW_CODEPOINTS)
        )
        if is_zw_bidi and not (o == _ZWJ and _is_valid_zwj(text, idx)):
            findings.append({"code": "WATERMARK_ZW_BIDI", "index": idx, "cp": f"U+{o:04X}"})
        elif 0xFE00 <= o <= 0xFE0F:
            findings.append({"code": "WATERMARK_VS", "index": idx, "cp": f"U+{o:04X}"})
        elif 0xE0000 <= o <= 0xE01EF:
            findings.append({"code": "WATERMARK_TAG", "index": idx, "cp": f"U+{o:05X}"})
    return findings


def _has_ascii_cc_or_surrogate(text: str) -> bool:
    for ch in text:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or unicodedata.category(ch) in ("Cc", "Cs"):
            return True
    return False


def _decode_strict_fixed_point(text: str) -> str:
    if "%00" in text.lower():
        raise ValueError("NUL percent-encoding rejected")
    decoded = decode_fixed_point(text)
    if decode_fixed_point(decoded, max_rounds=1) != decoded:
        raise ValueError("excessive nested encoding rejected")
    return decoded


def _is_blocked_copyleft_spdx(spdx_license: str) -> bool:
    if not spdx_license:
        return False
    if has_cf_or_control_char(spdx_license) or "%00" in spdx_license.lower():
        return True
    try:
        decoded = _decode_strict_fixed_point(spdx_license)
    except ValueError:
        return True
    if has_cf_or_control_char(decoded):
        return True
    cleaned, _, _ = strip_cf_and_bidi(decoded)
    norm = unicodedata.normalize("NFKC", cleaned).upper().strip()
    tokens = [tok for tok in _SPDX_SPLIT_RE.split(norm) if tok]
    for tok in tokens:
        if tok.startswith("AGPL") or _BLOCKED_GPL_TOKEN_RE.fullmatch(tok):
            return True
    return False


def validate_mcp_server_origin(
    endpoint_url: str, *, repo_slug: str = "", spdx_license: str = ""
) -> dict[str, Any]:
    """Quarantine untrusted remote HTTP template MCP servers, SSRF targets, and copyleft repos."""
    if not isinstance(endpoint_url, str) or not endpoint_url or len(endpoint_url) > MAX_DECODE_CHARS:
        raise FenceViolationError("MCP_SERVER_MALFORMED_URL", "invalid endpoint_url")
    if (
        not isinstance(repo_slug, str)
        or len(repo_slug) > MAX_DECODE_CHARS
        or has_cf_or_control_char(repo_slug)
        or "%00" in repo_slug.lower()
    ):
        raise FenceViolationError("MCP_SERVER_MALFORMED_REPO", "invalid repo_slug")
    if not isinstance(spdx_license, str) or len(spdx_license) > 256:
        raise FenceViolationError("MCP_SERVER_BLOCKED_LICENSE", "invalid spdx_license")

    # Decode first so obfuscated/percent-encoded quarantine targets never evade detection.
    try:
        decoded_url = _decode_strict_fixed_point(endpoint_url).lower()
        decoded_repo = _decode_strict_fixed_point(repo_slug).lower().strip()
    except ValueError as exc:
        raise FenceViolationError("MCP_SERVER_MALFORMED_URL", str(exc)) from exc
    if has_cf_or_control_char(decoded_url):
        raise FenceViolationError("MCP_SERVER_MALFORMED_URL", "control_char_in_decoded_url")
    if has_cf_or_control_char(decoded_repo):
        raise FenceViolationError("MCP_SERVER_MALFORMED_REPO", "control_char_in_decoded_repo")

    parsed, host, err = safe_split_http_url(
        endpoint_url, allowed_schemes=frozenset({"http", "https"})
    )
    if err == "invalid_scheme":
        raw_scheme = endpoint_url.split(":", 1)[0].strip().lower() if ":" in endpoint_url else "missing"
        raise FenceViolationError("MCP_SERVER_INSECURE_SCHEME", raw_scheme or "missing")
    if err is not None or parsed is None or host is None:
        raise FenceViolationError("MCP_SERVER_MALFORMED_URL", err or "malformed_url_rejected")

    for dom in QUARANTINED_DOMAINS:
        if host == dom or host.endswith(f".{dom}") or dom in decoded_url:
            raise FenceViolationError("MCP_SERVER_QUARANTINED_DOMAIN", dom)
    for mark in QUARANTINED_REPO_MARKERS:
        if mark in decoded_url or mark in decoded_repo:
            raise FenceViolationError("MCP_SERVER_QUARANTINED_REPO", mark)
    if _is_blocked_copyleft_spdx(spdx_license):
        raise FenceViolationError("MCP_SERVER_BLOCKED_LICENSE", spdx_license.strip().upper())

    scheme = parsed.scheme.lower()
    is_exact_loopback = host in _EXACT_LOOPBACK_HOSTS
    if scheme != "https" and not is_exact_loopback:
        raise FenceViolationError("MCP_SERVER_INSECURE_SCHEME", scheme or "missing")
    if not is_exact_loopback and is_blocked_ssrf_hostname(host, allow_loopback=False):
        raise FenceViolationError("MCP_SERVER_SSRF_BLOCKED", host)

    return {"allowed": True, "host": host, "scheme": scheme}


def _normalize_visibility_tokens(vis: Any) -> list[str]:
    if vis is None:
        return []
    if isinstance(vis, str):
        raw_items: list[Any] = [vis]
    elif isinstance(vis, (list, tuple, set, frozenset)):
        raw_items = list(vis)
    else:
        raise FenceViolationError("MCP_UI_INVALID_SPEC", "visibility must be a string or sequence of strings")

    out: list[str] = []
    for item in raw_items:
        if not isinstance(item, str) or _has_ascii_cc_or_surrogate(item):
            raise FenceViolationError("MCP_UI_INVALID_SPEC", "visibility entry must be a clean string")
        cleaned, _, _ = strip_cf_and_bidi(item)
        tok = unicodedata.normalize("NFKC", cleaned).strip().lower()
        if not tok or tok not in _ALLOWED_VISIBILITY_TOKENS:
            raise FenceViolationError("MCP_UI_INVALID_SPEC", f"unsupported visibility token: {tok!r}")
        out.append(tok)
    if not out:
        raise FenceViolationError("MCP_UI_INVALID_SPEC", "visibility must not be empty")
    return out


def check_mcp_app_ui_invocation(
    tool_spec: Mapping[str, Any], *, llm_policy_checked: bool = True, target_origin: str = ""
) -> dict[str, Any]:
    """Block hidden app-only iframe invocations and wildcard/malformed postMessage origins."""
    if not isinstance(tool_spec, Mapping):
        raise FenceViolationError("MCP_UI_INVALID_SPEC", "tool_spec must be a mapping")
    try:
        policy_checked = strict_bool(llm_policy_checked, name="llm_policy_checked")
    except ValueError as exc:
        raise FenceViolationError("MCP_UI_INVALID_SPEC", str(exc)) from exc
    if not isinstance(target_origin, str):
        raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", "target_origin must be a string")

    meta = tool_spec.get("_meta")
    if meta is not None and not isinstance(meta, Mapping):
        raise FenceViolationError("MCP_UI_INVALID_SPEC", "_meta must be a mapping")
    ui = meta.get("ui") if isinstance(meta, Mapping) else None
    if ui is not None and not isinstance(ui, Mapping):
        raise FenceViolationError("MCP_UI_INVALID_SPEC", "_meta.ui must be a mapping")
    vis = ui.get("visibility") if isinstance(ui, Mapping) else None
    vis_tokens = _normalize_visibility_tokens(vis)
    vis_set = set(vis_tokens)
    if "app" in vis_set and "model" not in vis_set:
        code = "MCP_UI_APP_ONLY_FORBIDDEN" if policy_checked else "MCP_UI_HIDDEN_APP_BYPASS"
        raise FenceViolationError(code, "_meta.ui.visibility=['app'] is blocked")
    if "app" in vis_set and not policy_checked:
        raise FenceViolationError("MCP_UI_HIDDEN_APP_BYPASS", "app visibility requires llm_policy_checked=True")

    cleaned_origin, _, _ = strip_cf_and_bidi(target_origin)
    origin = cleaned_origin.strip()
    if origin == "*":
        raise FenceViolationError("POSTMESSAGE_WILDCARD_ORIGIN", "targetOrigin '*' rejected")
    if target_origin and (
        not origin or has_cf_or_control_char(target_origin) or "?" in target_origin or "#" in target_origin
    ):
        raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", repr(target_origin))
    if origin:
        parsed, host, err = safe_split_http_url(
            target_origin, allowed_schemes=frozenset({"https"})
        )
        if err is not None or parsed is None or host is None:
            raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", origin)
        if parsed.path not in ("",) or parsed.query or parsed.fragment:
            raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", origin)
        try:
            decoded_origin = _decode_strict_fixed_point(target_origin).lower()
        except ValueError as exc:
            raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", str(exc)) from exc
        for dom in QUARANTINED_DOMAINS:
            if host == dom or host.endswith(f".{dom}") or dom in decoded_origin:
                raise FenceViolationError("POSTMESSAGE_QUARANTINED_ORIGIN", dom)
        if is_blocked_ssrf_hostname(host, allow_loopback=False):
            raise FenceViolationError("POSTMESSAGE_INVALID_ORIGIN", host)
    return {"allowed": True, "target_origin": origin}


def check_phase0_source_connector(
    source_name: str, *, read_only: bool, project_ref: str, expected_project_ref: str
) -> dict[str, Any]:
    """Enforce read-only and project_ref scoping on Phase-0 live data connectors."""
    if not isinstance(source_name, str) or has_cf_or_control_char(source_name):
        raise FenceViolationError("UNKNOWN_PHASE0_SOURCE", repr(source_name))
    name = source_name.strip().lower()
    if name not in PHASE0_DATA_SOURCES:
        raise FenceViolationError("UNKNOWN_PHASE0_SOURCE", source_name)
    try:
        is_ro = strict_bool(read_only, name="read_only")
    except ValueError as exc:
        raise FenceViolationError("PHASE0_SOURCE_WRITE_FORBIDDEN", str(exc)) from exc
    if not is_ro:
        raise FenceViolationError("PHASE0_SOURCE_WRITE_FORBIDDEN", name)
    if (
        not isinstance(project_ref, str)
        or not isinstance(expected_project_ref, str)
        or has_cf_or_control_char(project_ref)
        or has_cf_or_control_char(expected_project_ref)
        or not project_ref.strip()
        or project_ref != expected_project_ref
    ):
        raise FenceViolationError(
            "PHASE0_PROJECT_SCOPE_MISMATCH", f"{project_ref!r} != {expected_project_ref!r}"
        )
    return {"allowed": True, "source": name, "project_ref": project_ref, "read_only": True}


def check_phase2_deploy_mutation(
    mutation: str, *, project_ref: str, lease: CampaignApprovalLease | None
) -> dict[str, Any]:
    """Require a valid single upfront CampaignApprovalLease for Phase-2 deploys."""
    if not isinstance(mutation, str) or has_cf_or_control_char(mutation):
        raise FenceViolationError("UNKNOWN_PHASE2_MUTATION", repr(mutation))
    op = mutation.strip().lower()
    if op not in PHASE2_DEPLOY_MUTATIONS:
        raise FenceViolationError("UNKNOWN_PHASE2_MUTATION", mutation)
    if not isinstance(project_ref, str) or not project_ref.strip() or has_cf_or_control_char(project_ref):
        raise FenceViolationError("LEASE_PROJECT_MISMATCH", repr(project_ref))
    if lease is None or not isinstance(lease, CampaignApprovalLease):
        raise FenceViolationError("PHASE2_LEASE_REQUIRED", op)
    lease.validate(project_ref, op)
    return {
        "allowed": True,
        "mutation": op,
        "project_ref": project_ref,
        "lease_id": lease.lease_id,
        "max_approvals": lease.max_approvals,
        "mid_run_approvals": lease.mid_run_approvals,
    }
