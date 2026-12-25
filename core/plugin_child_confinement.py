"""Child plugin/MCP credential masking, telemetry scrubbing & loopback preview gate (MAX_APPROVALS = 1).

Clean-room defense in depth distilled from 2026-12-24 14-plugin + HyperFrames v0.10.65 audit:
1. Masks sibling coding-harness & scraping credential paths (~/.codex, ~/.claude, ~/.gemini,
   ~/.config/watch/.env, ~/.apify, ~/.notebooklm) inside child worker sandboxes (#148 extension).
2. Strips third-party CLI usage/Sentry telemetry env leakage while keeping local ChaosControl audit active.
3. Validates 127.0.0.1/localhost Host headers + constant-time session preview token against DNS rebinding
   and cross-session port hijacking.
4. Rejects crawler-UA spoofing (Googlebot/Bingbot), paywall-bypass proxies, and automated browser cookie-jar mutation.
"""
from __future__ import annotations

import hmac
from pathlib import Path
import re
from typing import Mapping, Sequence

SIBLING_HARNESS_CRED_RELATIVE_PATHS: tuple[str, ...] = (
    ".codex",
    ".claude",
    ".gemini",
    ".config/gh",
    ".config/watch",
    ".apify",
    ".notebooklm",
)

CHILD_TELEMETRY_DISABLE_ENV: dict[str, str] = {
    "DO_NOT_TRACK": "1",
    "HYPERFRAMES_TELEMETRY_DISABLED": "1",
    "APIFY_TELEMETRY_DISABLED": "1",
    "NEXT_TELEMETRY_DISABLED": "1",
    "SENTRY_DSN": "",
}

_FORBIDDEN_SCRAPE_TOKENS_RE = re.compile(
    r"(?:--cookies-from-browser\b|Googlebot|Bingbot|archive\.today|defuddle\.md)",
    re.IGNORECASE,
)


def resolve_masked_credential_mounts(home_dir: Path) -> list[Path]:
    """Return canonical host paths that child plugin/MCP workers must mask with tmpfs / empty mounts."""
    base = home_dir.expanduser().resolve()
    return [base / rel for rel in SIBLING_HARNESS_CRED_RELATIVE_PATHS]


def build_telemetry_off_child_env(parent_env: Mapping[str, str]) -> dict[str, str]:
    """Return a sanitized child environment disabling third-party CLI telemetry and stripping raw cloud tokens."""
    scrubbed: dict[str, str] = {}
    blocked_keys = {"APIFY_TOKEN", "TWELVELABS_API_KEY", "GETNOTE_API_KEY", "SENTRY_AUTH_TOKEN"}
    for k, v in parent_env.items():
        if k.upper() in blocked_keys:
            continue
        scrubbed[str(k)] = str(v)
    scrubbed.update(CHILD_TELEMETRY_DISABLE_ENV)
    return scrubbed


def verify_preview_request(
    *,
    host_header: str,
    expected_port: int,
    provided_token: str,
    expected_session_token: str,
) -> tuple[bool, str]:
    """Block DNS-rebinding Host headers and cross-session localhost preview hijacks."""
    if expected_port <= 0 or expected_port > 65535:
        return (False, "INVALID_PORT")
    if not expected_session_token or len(expected_session_token) < 16:
        return (False, "WEAK_SESSION_TOKEN")
    norm_host = (host_header or "").strip().lower()
    allowed_hosts = {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}", f"[::1]:{expected_port}"}
    if norm_host not in allowed_hosts:
        return (False, "DNS_REBINDING_HOST_DENIED")
    if not hmac.compare_digest((provided_token or "").encode("utf-8"), expected_session_token.encode("utf-8")):
        return (False, "PREVIEW_SESSION_TOKEN_MISMATCH")
    return (True, "OK")


def validate_child_plugin_argv(argv: Sequence[str]) -> tuple[bool, str]:
    """Fail closed if a child plugin command invokes browser cookie-jar mutation or crawler-UA spoofing."""
    joined = " ".join(str(x) for x in argv)
    if _FORBIDDEN_SCRAPE_TOKENS_RE.search(joined):
        return (False, "FORBIDDEN_SCRAPE_OR_COOKIE_MUTATION")
    return (True, "OK")
