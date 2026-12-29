#!/usr/bin/env python3
"""
check_relay_deployment_parity.py - Pure-stdlib live deployment-parity gate for ChaosControl Relay.

Verifies GET /health and GET /devices against commit-derived CalVer (<MAJOR>.<YYYYMMDD>.<INDEX>),
commit SHA, blind_e2ee_profile, and non-null fleet snapshot. Fails closed on any silent drift.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

MAX_RESPONSE_BYTES = 1 * 1024 * 1024
DEFAULT_TIMEOUT_S = 10.0
STATIC_LEGACY_RELAY_VERSIONS: frozenset[str] = frozenset({"1.3.0"})
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_COMMIT_VERSION_RE = re.compile(r"^(?P<major>[1-9]\d*)\.(?P<date>\d{8})\.(?P<index>0|[1-9]\d*)$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_MAX_INDEX_PER_DAY = 999
_DEFAULT_MAJOR = 4


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP redirect so Bearer tokens never leak off-origin."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise ValueError(f"HTTP redirect refused ({code}) from {req.full_url}")


def _strip_v_prefix(raw: str) -> str:
    cleaned = raw.strip()
    return cleaned[1:] if cleaned.startswith("v") else cleaned


def is_valid_commit_calver(raw: Any) -> bool:
    """Return True iff raw is a valid bijective commit-derived CalVer (<MAJOR>.<YYYYMMDD>.<INDEX>)."""
    if not isinstance(raw, str):
        return False
    cleaned = _strip_v_prefix(raw)
    if cleaned in STATIC_LEGACY_RELAY_VERSIONS:
        return False
    m = _COMMIT_VERSION_RE.fullmatch(cleaned)
    if not m:
        return False
    index = int(m.group("index"))
    if index < 0 or index > _MAX_INDEX_PER_DAY:
        return False
    try:
        datetime.strptime(m.group("date"), "%Y%m%d")
    except ValueError:
        return False
    return True


def _normalize_commit_sha(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    return cleaned if _COMMIT_SHA_RE.fullmatch(cleaned) else ""


def _commits_match(actual_sha: str, expected_sha: str) -> bool:
    if not actual_sha or not expected_sha:
        return False
    return actual_sha == expected_sha or actual_sha.startswith(expected_sha) or expected_sha.startswith(actual_sha)


def validate_relay_base_url(base_url: str, *, allow_http_loopback: bool = True) -> str:
    """Validate scheme, host, and absence of credentials/query/fragment."""
    if not isinstance(base_url, str):
        raise ValueError("relay base URL must be a string")
    cleaned = base_url.strip()
    if not cleaned:
        raise ValueError("relay base URL must not be empty")
    if any(
        ch.isspace()
        or ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or ch in "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
        for ch in cleaned
    ):
        raise ValueError("relay base URL contains forbidden whitespace, control, or bidi character")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"relay base URL must use https (or loopback http), got {scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("relay base URL must not contain userinfo")
    if parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned:
        raise ValueError("relay base URL must not contain query or fragment")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("relay base URL must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"relay base URL has invalid port: {exc}") from exc
    if port is not None and port == 0:
        raise ValueError("relay base URL port must not be 0")
    if scheme == "http" and (not allow_http_loopback or host not in _LOOPBACK_HOSTS):
        raise ValueError(f"insecure http:// relay base URL refused for host {host!r}; use https://")
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, parsed.netloc, path, "", ""))


def _http_get_json(url: str, *, bearer_token: str = "", timeout_s: float = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
    try:
        t_val = float(timeout_s)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid timeout: {timeout_s!r}") from exc
    if not (0.5 <= t_val <= 120.0):
        t_val = min(120.0, max(0.5, DEFAULT_TIMEOUT_S if (t_val != t_val or t_val == float("inf") or t_val == float("-inf")) else t_val))
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "ChaosControl-ParityGate/1.0",
    }
    handlers: list[Any] = [_NoRedirectHandler()]
    if bearer_token:
        if any(ch in bearer_token for ch in ("\r", "\n", "\x00")):
            raise ValueError("bearer token contains forbidden CR/LF/NUL character")
        headers["Authorization"] = f"Bearer {bearer_token}"
        handlers.append(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=t_val) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            if status != 200:
                raise ValueError(f"unexpected HTTP status {status} from {url}")
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"HTTP error {exc.code} from {url}") from exc
    except (urllib.error.URLError, http.client.HTTPException) as exc:
        raise ValueError(f"network error contacting {url}: {exc}") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError(f"response from {url} exceeds {MAX_RESPONSE_BYTES} bytes")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON from {url}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object from {url}, got {type(parsed).__name__}")
    return parsed


def _run_git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def derive_git_ref_version(repo_root: Path, ref: str = "HEAD", *, major: int = _DEFAULT_MAJOR) -> tuple[str, str]:
    """Derive (<MAJOR>.<YYYYMMDD>.<INDEX>, commit_sha) for an arbitrary git ref using --first-parent UTC order."""
    if not isinstance(ref, str) or not ref.strip() or ref.strip().startswith("-"):
        raise ValueError(f"invalid git ref: {ref!r}")
    clean_ref = ref.strip()
    is_shallow = _run_git(repo_root, "rev-parse", "--is-shallow-repository")
    if is_shallow.lower() == "true":
        raise RuntimeError("Shallow git clone rejected; cannot derive commit CalVer.")
    commit_sha = _run_git(repo_root, "rev-parse", "--verify", "--end-of-options", f"{clean_ref}^{{commit}}")
    head_ts = int(_run_git(repo_root, "show", "-s", "--format=%ct", commit_sha))
    head_dt = datetime.fromtimestamp(head_ts, tz=timezone.utc)
    date_str = head_dt.strftime("%Y%m%d")
    log_out = _run_git(repo_root, "log", "--first-parent", "--reverse", "--format=%H %ct", commit_sha)
    same_day: list[str] = []
    for line in log_out.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            sha_i, ts_i = parts[0], int(parts[1])
            if datetime.fromtimestamp(ts_i, tz=timezone.utc).strftime("%Y%m%d") == date_str:
                same_day.append(sha_i)
    if commit_sha not in same_day:
        raise RuntimeError(f"commit {commit_sha} missing from same-day --first-parent log for {date_str}")
    index = same_day.index(commit_sha)
    return f"{major}.{date_str}.{index}", commit_sha.lower()


def resolve_expected_target(
    *,
    repo_root: Path | None = None,
    expected_version: str | None = None,
    expected_commit: str | None = None,
    match_head: bool = False,
    match_origin_main: bool = False,
) -> tuple[str | None, str | None]:
    """Resolve optional expected CalVer and commit SHA from explicit args or git refs."""
    eff_ver = _strip_v_prefix(expected_version) if expected_version else None
    eff_sha = _normalize_commit_sha(expected_commit) if expected_commit else None
    if expected_commit and not eff_sha:
        raise ValueError(f"invalid --expected-commit SHA: {expected_commit!r}")
    if match_head and match_origin_main:
        raise ValueError("pass at most one of --match-head or --match-origin-main")
    if (match_head or match_origin_main) and repo_root is not None:
        ref = "origin/main" if match_origin_main else "HEAD"
        git_ver, git_sha = derive_git_ref_version(repo_root, ref=ref)
        if eff_ver is None:
            eff_ver = git_ver
        if eff_sha is None:
            eff_sha = git_sha
    return eff_ver, eff_sha


def _validate_endpoint_common(
    name: str,
    payload: dict[str, Any],
    *,
    expected_version: str | None,
    expected_commit: str | None,
    errors: list[str],
) -> tuple[str | None, str]:
    if payload.get("ok") is not True:
        errors.append(f"{name}: ok is not True (got {payload.get('ok')!r})")

    raw_ver = payload.get("relay_version")
    norm_ver: str | None = None
    if not isinstance(raw_ver, str) or not raw_ver.strip():
        errors.append(f"{name}: relay_version missing or empty")
    else:
        norm_ver = _strip_v_prefix(raw_ver)
        if norm_ver in STATIC_LEGACY_RELAY_VERSIONS:
            errors.append(f"{name}: relay_version is static legacy version {norm_ver!r}")
        elif not is_valid_commit_calver(norm_ver):
            errors.append(f"{name}: relay_version {norm_ver!r} is not valid commit-derived CalVer (<MAJOR>.<YYYYMMDD>.<INDEX>)")

    raw_sha = payload.get("relay_commit_sha")
    norm_sha = _normalize_commit_sha(raw_sha)
    if not norm_sha:
        errors.append(f"{name}: relay_commit_sha missing or invalid (got {raw_sha!r})")
    if expected_version is not None and norm_ver is not None and norm_ver != expected_version:
        errors.append(f"{name}: relay_version mismatch: got={norm_ver!r} expected={expected_version!r}")
    if expected_commit is not None and norm_sha and not _commits_match(norm_sha, expected_commit):
        errors.append(f"{name}: relay_commit_sha mismatch: got={norm_sha!r} expected={expected_commit!r}")

    if "fleet" not in payload or payload.get("fleet") is None:
        errors.append(f"{name}: fleet field is missing or null")
    elif not isinstance(payload.get("fleet"), dict):
        errors.append(f"{name}: fleet must be a JSON object (dict), got {type(payload.get('fleet')).__name__}")

    return norm_ver, norm_sha


def verify_live_relay_parity(
    base_url: str,
    *,
    bearer_token: str = "",
    expected_version: str | None = None,
    expected_commit: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_http_loopback: bool = True,
) -> dict[str, Any]:
    """Check GET /health and GET /devices on a live relay and fail closed on any drift."""
    errors: list[str] = []
    try:
        clean_base = validate_relay_base_url(base_url, allow_http_loopback=allow_http_loopback)
    except ValueError as exc:
        return {
            "ok": False,
            "base_url": "<invalid-url>",
            "expected_version": expected_version,
            "expected_commit": expected_commit,
            "health": None,
            "devices": None,
            "errors": [str(exc)],
        }

    eff_ver = _strip_v_prefix(expected_version) if expected_version else None
    eff_sha: str | None = None
    if expected_commit is not None:
        eff_sha = _normalize_commit_sha(expected_commit)
        if not eff_sha:
            errors.append(f"invalid expected_commit SHA: {expected_commit!r}")

    health: dict[str, Any] | None = None
    devices: dict[str, Any] | None = None
    try:
        health = _http_get_json(f"{clean_base}/health", bearer_token=bearer_token, timeout_s=timeout_s)
    except ValueError as exc:
        errors.append(f"/health: {exc}")

    try:
        devices = _http_get_json(f"{clean_base}/devices", bearer_token=bearer_token, timeout_s=timeout_s)
    except ValueError as exc:
        errors.append(f"/devices: {exc}")

    health_ver: str | None = None
    health_sha = ""
    if health is not None:
        health_ver, health_sha = _validate_endpoint_common(
            "/health",
            health,
            expected_version=eff_ver,
            expected_commit=eff_sha,
            errors=errors,
        )
        profile = health.get("blind_e2ee_profile")
        if not isinstance(profile, str) or not profile.strip():
            errors.append("/health: blind_e2ee_profile missing or empty")

    devices_ver: str | None = None
    devices_sha = ""
    if devices is not None:
        devices_ver, devices_sha = _validate_endpoint_common(
            "/devices",
            devices,
            expected_version=eff_ver,
            expected_commit=eff_sha,
            errors=errors,
        )

    if health is not None and devices is not None:
        if health_ver is not None and devices_ver is not None and health_ver != devices_ver:
            errors.append(
                f"cross-endpoint relay_version drift: /health={health_ver!r} /devices={devices_ver!r}"
            )
        if health_sha != devices_sha:
            errors.append(
                f"cross-endpoint relay_commit_sha drift: /health={health_sha!r} /devices={devices_sha!r}"
            )

    return {
        "ok": not errors,
        "base_url": clean_base,
        "expected_version": eff_ver,
        "expected_commit": eff_sha,
        "health": {
            "relay_version": health.get("relay_version") if health else None,
            "relay_commit_sha": health.get("relay_commit_sha") if health else None,
            "blind_e2ee_profile": health.get("blind_e2ee_profile") if health else None,
            "fleet_present": isinstance(health.get("fleet"), dict) if health else False,
        }
        if health is not None
        else None,
        "devices": {
            "relay_version": devices.get("relay_version") if devices else None,
            "relay_commit_sha": devices.get("relay_commit_sha") if devices else None,
            "fleet_present": isinstance(devices.get("fleet"), dict) if devices else False,
        }
        if devices is not None
        else None,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    default_repo = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(
        description="Fail-closed live deployment-parity gate for ChaosControl Relay (/health & /devices)."
    )
    ap.add_argument("--url", required=True, help="Live relay base URL (https://..., or loopback http://...)")
    ap.add_argument(
        "--bearer-env",
        default="CHAOS_RELAY_SECRET",
        help="Environment variable containing Bearer token (default: CHAOS_RELAY_SECRET)",
    )
    ap.add_argument("--expected-version", default=None, help="Expected commit-derived CalVer")
    ap.add_argument("--expected-commit", default=None, help="Expected git commit SHA (7..40 hex chars)")
    ap.add_argument("--match-head", action="store_true", help="Expect relay CalVer and commit to match local HEAD")
    ap.add_argument(
        "--match-origin-main",
        action="store_true",
        help="Expect relay CalVer and commit to match local origin/main",
    )
    ap.add_argument("--repo-root", type=Path, default=default_repo, help="Git repository root for ref lookup")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="HTTP timeout in seconds")
    ap.add_argument(
        "--disallow-http-loopback",
        action="store_true",
        help="Require https:// even for loopback hosts",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    try:
        eff_ver, eff_sha = resolve_expected_target(
            repo_root=args.repo_root.expanduser().resolve(),
            expected_version=args.expected_version,
            expected_commit=args.expected_commit,
            match_head=bool(args.match_head),
            match_origin_main=bool(args.match_origin_main),
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    bearer = os.environ.get(args.bearer_env, "").strip() if args.bearer_env else ""
    result = verify_live_relay_parity(
        args.url,
        bearer_token=bearer,
        expected_version=eff_ver,
        expected_commit=eff_sha,
        timeout_s=args.timeout,
        allow_http_loopback=not args.disallow_http_loopback,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"deployment_parity: {'ok' if result['ok'] else 'fail'} ({result['base_url']})")
        for err in result["errors"]:
            print(f"DRIFT: {err}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
