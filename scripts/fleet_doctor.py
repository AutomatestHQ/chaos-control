#!/usr/bin/env python3
"""Read-only fleet preflight doctor for ChaosControl (#436).

Reports secret-free JSON covering:
  - CalVer parity across relay and fleet peers (`app_version < relay_version` -> `VERSION_SKEW`)
  - Missing `file.*` peer capabilities (`MISSING_FILE_CAPABILITIES`)
  - Mobile Shizuku / Accessibility / Allow Main Screen readiness (`SHIZUKU_UNAVAILABLE`,
    `A11Y_UNAVAILABLE`, `MAIN_DISPLAY_LOCKED` — strictly read-only, never bypassing policies)
  - OEM freeze gap detection (`OEM_FREEZE_DETECTED` when an unexpected offline peer has a
    stale `last_seen_ms` gap despite `disconnected_by_user == False`)
  - Single-`cloudflared` process health (`DUPLICATE_CLOUDFLARED_DETECTED` when > 1 matching
    tunnel process is running)
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.safe_fs import read_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from core.version_resolver import resolve_runtime_version  # noqa: E402

SCHEMA_VERSION = "chaos-fleet-doctor/v1"
DEFAULT_FREEZE_THRESHOLD_S = 120.0
DEFAULT_HTTP_TIMEOUT_S = 5.0
MAX_HTTP_RESPONSE_BYTES = 524_288
MAX_CONFIG_FILE_BYTES = 65_536

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    re.compile(r"(?i)(secret|token|password|passwd|apikey|api_key)\s*[:=]\s*[^\s,;\"'{}]+"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)
_NUMERIC_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def scrub_secret_text(text: Any) -> str:
    """Redact tokens, Bearer headers, and long hex secrets from diagnostic text."""
    s = str(text or "")
    for pat in _SECRET_PATTERNS:
        s = pat.sub("[REDACTED]", s)
    return s[:400]


def parse_version_tuple(version: str | None) -> tuple[int, int, int] | None:
    """Parse `<MAJOR>.<YYYYMMDD>.<INDEX>` CalVer or `<MAJOR>.<MINOR>.<PATCH>` SemVer."""
    raw = str(version or "").strip()
    if not raw:
        return None
    m = _NUMERIC_VERSION_RE.fullmatch(raw)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_version_skewed(peer_version: str | None, expected_version: str | None) -> bool:
    """Return True when both versions parse and `peer_version < expected_version`."""
    p_tup = parse_version_tuple(peer_version)
    e_tup = parse_version_tuple(expected_version)
    if p_tup is None or e_tup is None:
        return False
    return p_tup < e_tup


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) refused by read-only fleet doctor",
            headers,
            fp,
        )


def _validate_relay_url(relay_url: str) -> str:
    clean = str(relay_url or "").strip().rstrip("/")
    if not clean:
        return ""
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("relay_url must use http or https scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("relay_url must not contain userinfo")
    if not parsed.hostname:
        raise ValueError("relay_url must include a hostname")
    if parsed.query or parsed.fragment:
        raise ValueError("relay_url must not include query or fragment")
    return clean


def inspect_tunnel_token_file(token_file: str | Path) -> dict[str, Any]:
    """Read-only 0600/0400 permission & non-symlink audit for Cloudflare Named Tunnel token file (#437)."""
    cand = Path(str(token_file or "").strip()).expanduser()
    try:
        st = os.lstat(cand)
    except OSError:
        return {"ok": False, "code": "TUNNEL_TOKEN_MISSING", "detail": "Named tunnel token file missing"}
    if stat.S_ISLNK(st.st_mode) or cand.is_symlink():
        return {"ok": False, "code": "TUNNEL_TOKEN_PERMS_INSECURE", "detail": "Named tunnel token file is a symlink"}
    if not stat.S_ISREG(st.st_mode):
        return {"ok": False, "code": "TUNNEL_TOKEN_PERMS_INSECURE", "detail": "Named tunnel token file is not regular"}
    if os.name == "posix":
        mode = stat.S_IMODE(st.st_mode)
        if st.st_uid != os.getuid():
            return {"ok": False, "code": "TUNNEL_TOKEN_PERMS_INSECURE", "detail": "Named tunnel token file wrong uid"}
        if mode not in (0o600, 0o400):
            return {
                "ok": False,
                "code": "TUNNEL_TOKEN_PERMS_INSECURE",
                "mode_octal": oct(mode),
                "detail": f"Named tunnel token file mode {oct(mode)} must be 0o600 or 0o400",
            }
    if st.st_size <= 0:
        return {"ok": False, "code": "TUNNEL_TOKEN_EMPTY", "detail": "Named tunnel token file is empty"}
    return {"ok": True, "code": "OK", "mode_octal": oct(stat.S_IMODE(st.st_mode)) if os.name == "posix" else "0o600"}


def _is_loopback_host(hostname: str | None) -> bool:
    host = str(hostname or "").strip().lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _default_http_get_json(url: str, secret: str, timeout_s: float = DEFAULT_HTTP_TIMEOUT_S) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "ChaosControl-FleetDoctor/1"}
    if secret:
        if parsed.scheme.lower() != "https" and not _is_loopback_host(parsed.hostname):
            raise ValueError("Refusing to send Relay Bearer secret over non-loopback plaintext HTTP")
        headers["Authorization"] = f"Bearer {secret}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if parsed.scheme.lower() == "https":
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=timeout_s) as resp:
        raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
        if len(raw) > MAX_HTTP_RESPONSE_BYTES:
            raise ValueError("Relay response exceeded maximum safe size")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Relay JSON response must be an object")
        return data


def _read_local_json_safe(path: Path) -> dict[str, Any] | None:
    try:
        raw = read_regular_file(path, limit=MAX_CONFIG_FILE_BYTES)
        if raw is None:
            return None
        doc = json.loads(raw.decode("utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _resolve_relay_connection_defaults(
    *,
    relay_url: str = "",
    relay_secret_env: str = "CHAOS_RELAY_SECRET",
    secrets_dir: str | Path | None = None,
) -> tuple[str, str]:
    sec_dir = (
        Path(secrets_dir).expanduser().resolve()
        if secrets_dir
        else (Path.home() / ".chaos-control" / "secrets").resolve()
    )
    resolved_url = str(relay_url or "").strip() or os.environ.get("CHAOS_RELAY_URL", "").strip()
    if not resolved_url:
        desk_cfg = _read_local_json_safe(sec_dir / "desktop_relay_config.json")
        if desk_cfg:
            resolved_url = str(
                desk_cfg.get("local_relay_url")
                or desk_cfg.get("relay_http_url")
                or desk_cfg.get("tunnel_http_url")
                or ""
            ).strip()
    if not resolved_url:
        mob_vault = _read_local_json_safe(sec_dir / "mobile_pairing_vault_v2.json")
        if mob_vault:
            resolved_url = str(mob_vault.get("relay_http_url") or "").strip()
    if not resolved_url:
        resolved_url = "http://127.0.0.1:10000"

    resolved_secret = os.environ.get(relay_secret_env, "").strip()
    if not resolved_secret:
        for fname in ("owner_vault.json", "mobile_pairing_vault_v2.json"):
            doc = _read_local_json_safe(sec_dir / fname)
            if doc:
                cand = str(doc.get("relay_secret_hex") or "").strip()
                if len(cand) >= 16:
                    resolved_secret = cand
                    break
    if not resolved_secret:
        try:
            env_raw = read_regular_file(sec_dir / "workstation_relay.env", limit=16_384)
        except (OSError, ValueError):
            env_raw = None
        if env_raw:
            for line in env_raw.decode("utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if stripped.startswith("CHAOS_CONTROL_SECRET="):
                    cand = stripped.split("=", 1)[1].strip().strip('"').strip("'")
                    if len(cand) >= 16:
                        resolved_secret = cand
                        break
    return resolved_url, resolved_secret


def _extract_cloudflared_target_port(argv: list[str]) -> int | None:
    """Return local loopback port from `--url http(s)://127.0.0.1:<port>` if present."""
    for idx, tok in enumerate(argv):
        raw_url = ""
        if tok == "--url" and idx + 1 < len(argv):
            raw_url = argv[idx + 1]
        elif tok.startswith("--url="):
            raw_url = tok.split("=", 1)[1]
        if raw_url:
            try:
                parsed = urllib.parse.urlsplit(raw_url.strip())
                if parsed.port is not None:
                    return int(parsed.port)
            except ValueError:
                return None
    return None


def _list_cloudflared_processes_linux(*, relay_port: int | None = None, secrets_dir: Path | None = None) -> list[dict[str, Any]]:
    """Read-only Linux `/proc` scan returning running `cloudflared` tunnel processes."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    found: list[dict[str, Any]] = []
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    sec_prefix = str(secrets_dir.resolve()) if secrets_dir is not None else ""
    try:
        entries = sorted(proc_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            if my_uid is not None and entry.stat().st_uid != my_uid:
                continue
            raw_cmd = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw_cmd:
            continue
        argv = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part]
        if not argv:
            continue
        exe_name = Path(argv[0]).name.lower()
        if exe_name not in ("cloudflared", "cloudflared.exe"):
            continue
        # Only expose non-secret summary flags (never leak --token values!)
        has_tunnel = "tunnel" in argv[1:4]
        mode = "named" if any(a in ("run", "--token", "--token-file") for a in argv[1:]) else "quick"
        target_port = _extract_cloudflared_target_port(argv[1:])
        belongs_to_chaos_control = True
        if relay_port is not None:
            if target_port is not None:
                belongs_to_chaos_control = target_port == relay_port
            elif mode == "named":
                # Match named tunnels referencing ChaosControl secrets dir or token path; avoid false-positives
                # on unrelated workstation services when a different port/app owns the process.
                belongs_to_chaos_control = any(
                    ("chaos-control" in a.lower()) or (bool(sec_prefix) and sec_prefix in a)
                    for a in argv[1:]
                )
        found.append({
            "pid": pid,
            "exe": exe_name,
            "tunnel": has_tunnel,
            "mode": mode,
            "target_port": target_port,
            "chaos_control_match": belongs_to_chaos_control,
        })
    return found


def _has_file_capabilities(capabilities: Any) -> bool:
    if not isinstance(capabilities, (list, tuple, set)):
        return False
    norm = {str(c).strip().lower() for c in capabilities if str(c).strip()}
    if "file-transfer" in norm or "file.*" in norm:
        return True
    has_list = "file.list" in norm
    has_up = any(c in norm for c in ("file.upload", "file.upload.init"))
    has_down = any(c in norm for c in ("file.download", "file.download.init"))
    return has_list and (has_up or has_down)


def _safe_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    try:
        parsed = int(val)
        return parsed if parsed > 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _evaluate_peer(
    peer: dict[str, Any],
    *,
    expected_version: str | None,
    now_ms: int,
    freeze_threshold_s: float,
    legacy_readiness: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    slot = str(peer.get("slot") or "").strip().lower() or "unknown"
    nickname = str(peer.get("nickname") or peer.get("device_id") or slot).strip()
    device_id = str(peer.get("device_id") or "").strip()
    online = bool(peer.get("online", False))
    ws_connected = bool(peer.get("ws_connected", False))
    disconnected_by_user = bool(peer.get("disconnected_by_user", False))
    app_version = str(peer.get("app_version") or "").strip() or None
    app_version_code = peer.get("app_version_code")
    last_seen_ms = _safe_nonneg_int(peer.get("last_seen_ms"))
    age_s = round(max(0.0, (now_ms - last_seen_ms) / 1000.0), 1) if last_seen_ms > 0 else None
    capabilities = peer.get("capabilities") if isinstance(peer.get("capabilities"), list) else []
    readiness = peer.get("readiness") if isinstance(peer.get("readiness"), dict) else (legacy_readiness or {})

    findings: list[dict[str, Any]] = []

    # 1. CalVer parity check
    if not app_version:
        findings.append({
            "code": "APP_VERSION_MISSING",
            "severity": "warn",
            "peer": nickname,
            "device_id": device_id,
            "detail": f"Peer '{nickname}' did not report app_version (expected >= {expected_version or 'unknown'})",
        })
    elif expected_version and is_version_skewed(app_version, expected_version):
        findings.append({
            "code": "VERSION_SKEW",
            "severity": "fail",
            "peer": nickname,
            "device_id": device_id,
            "app_version": app_version,
            "expected_version": expected_version,
            "detail": f"Peer '{nickname}' app_version {app_version} < relay_version {expected_version}",
        })

    # 2. file.* capabilities check
    if not _has_file_capabilities(capabilities):
        findings.append({
            "code": "MISSING_FILE_CAPABILITIES",
            "severity": "warn",
            "peer": nickname,
            "device_id": device_id,
            "detail": f"Peer '{nickname}' is missing file.* transfer capabilities",
        })

    # 3. Mobile Shizuku / Accessibility / Allow Main Screen readiness (read-only)
    if slot == "mobile" and isinstance(readiness, dict):
        err_codes = {
            str(c).strip().upper()
            for c in (
                [readiness.get("error_code"), peer.get("error_code")]
                + (list(readiness.get("warnings") or []) if isinstance(readiness.get("warnings"), list) else [])
            )
            if str(c or "").strip()
        }
        shizuku_down = (
            readiness.get("shizuku_ready") is False
            or readiness.get("shizuku_running") is False
            or readiness.get("shizuku_bound") is False
            or "SHIZUKU_UNAVAILABLE" in err_codes
        )
        if shizuku_down:
            findings.append({
                "code": "SHIZUKU_UNAVAILABLE",
                "severity": "fail",
                "peer": nickname,
                "device_id": device_id,
                "detail": f"Mobile peer '{nickname}' reports Shizuku unavailable/stopped",
            })
        a11y_down = (
            readiness.get("a11y_ready") is False
            or readiness.get("accessibility_enabled") is False
            or "A11Y_UNAVAILABLE" in err_codes
        )
        if a11y_down:
            findings.append({
                "code": "A11Y_UNAVAILABLE",
                "severity": "warn",
                "peer": nickname,
                "device_id": device_id,
                "detail": f"Mobile peer '{nickname}' reports Accessibility service disabled",
            })
        main_locked = (
            readiness.get("allow_main_display") is False
            or readiness.get("main_display_locked") is True
            or "MAIN_DISPLAY_LOCKED" in err_codes
        )
        if main_locked:
            findings.append({
                "code": "MAIN_DISPLAY_LOCKED",
                "severity": "warn",
                "peer": nickname,
                "device_id": device_id,
                "detail": f"Mobile peer '{nickname}' has Allow Main Screen OFF (owner policy preserved)",
            })

    # 4. OEM freeze gap detection
    explicit_freeze = (
        bool(peer.get("oem_freeze_detected"))
        or bool(readiness.get("oem_freeze_detected") if isinstance(readiness, dict) else False)
        or str(peer.get("error_code") or "").strip().upper() == "OEM_FREEZE_DETECTED"
        or str((readiness or {}).get("error_code") or "").strip().upper() == "OEM_FREEZE_DETECTED"
    )
    stale_unexpected_offline = (
        not disconnected_by_user
        and (not online or not ws_connected)
        and age_s is not None
        and age_s >= freeze_threshold_s
    )
    if explicit_freeze or stale_unexpected_offline:
        findings.append({
            "code": "OEM_FREEZE_DETECTED",
            "severity": "fail",
            "peer": nickname,
            "device_id": device_id,
            "last_seen_age_s": age_s,
            "detail": (
                f"Peer '{nickname}' dropped offline unexpectedly (disconnected_by_user=false, "
                f"last_seen_age_s={age_s}); check OEM battery freezer/background allowlist"
            ),
        })

    peer_summary: dict[str, Any] = {
        "device_id": device_id,
        "slot": slot,
        "nickname": nickname,
        "platform": str(peer.get("platform") or ""),
        "online": online,
        "ws_connected": ws_connected,
        "disconnected_by_user": disconnected_by_user,
        "app_version": app_version,
        "app_version_code": app_version_code,
        "last_seen_ms": last_seen_ms,
        "last_seen_age_s": age_s,
        "has_file_capabilities": _has_file_capabilities(capabilities),
        "finding_codes": [f["code"] for f in findings],
        "status": (
            "fail"
            if any(f["severity"] == "fail" for f in findings)
            else ("warn" if findings else "pass")
        ),
    }
    return peer_summary, findings


def run_fleet_doctor(
    *,
    relay_url: str = "",
    relay_secret_env: str = "CHAOS_RELAY_SECRET",
    secrets_dir: str | Path | None = None,
    expected_version: str | None = None,
    freeze_threshold_s: float = DEFAULT_FREEZE_THRESHOLD_S,
    skip_relay: bool = False,
    skip_process_check: bool = False,
    now_ms: int | None = None,
    http_get_fn: Callable[[str, str], dict[str, Any]] | None = None,
    process_list_fn: Callable[[], list[dict[str, Any]]] | None = None,
    devices_payload: dict[str, Any] | None = None,
    healthz_payload: dict[str, Any] | None = None,
    tunnel_token_file: str | Path | None = None,
) -> dict[str, Any]:
    """Run read-only fleet health diagnostics and return a secret-free structured report."""
    ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    local_ver_info = resolve_runtime_version(
        repo_root=REPO_ROOT,
        release_meta_path=REPO_ROOT / "RELEASE_META.json",
    )
    local_version = str(local_ver_info.get("version") or APP_VERSION).strip()

    findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    peers_report: list[dict[str, Any]] = []
    relay_version: str | None = str(expected_version or "").strip() or None
    relay_reachable = False

    resolved_url, resolved_secret = _resolve_relay_connection_defaults(
        relay_url=relay_url,
        relay_secret_env=relay_secret_env,
        secrets_dir=secrets_dir,
    )
    safe_url = ""
    if not skip_relay and devices_payload is None and resolved_url:
        try:
            safe_url = _validate_relay_url(resolved_url)
        except ValueError as exc:
            findings.append({
                "code": "INVALID_RELAY_URL",
                "severity": "fail",
                "detail": f"Invalid relay URL ({type(exc).__name__})",
            })

    dev_doc = devices_payload
    hz_doc = healthz_payload
    if not skip_relay and dev_doc is None and safe_url:
        getter = http_get_fn or (lambda u, s: _default_http_get_json(u, s, timeout_s=DEFAULT_HTTP_TIMEOUT_S))
        if hz_doc is None:
            try:
                hz_doc = getter(f"{safe_url}/healthz", "")
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, TimeoutError):
                hz_doc = None
        try:
            dev_doc = getter(f"{safe_url}/devices", resolved_secret)
            relay_reachable = True
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, TimeoutError) as exc:
            err_tag = (
                f"HTTP {int(exc.code)}"
                if isinstance(exc, urllib.error.HTTPError)
                else type(exc).__name__
            )
            detail_msg = f"Failed querying /devices ({err_tag})"
            findings.append({
                "code": "RELAY_UNREACHABLE",
                "severity": "fail",
                "detail": detail_msg,
            })
            checks.append({
                "name": "relay_devices",
                "status": "fail",
                "detail": detail_msg,
            })
    elif dev_doc is not None:
        relay_reachable = True

    if relay_version is None:
        for candidate_doc in (hz_doc, dev_doc):
            if isinstance(candidate_doc, dict):
                rv = str(candidate_doc.get("relay_version") or candidate_doc.get("version") or "").strip()
                if rv:
                    relay_version = rv
                    break
    if relay_version is None:
        relay_version = local_version

    if isinstance(dev_doc, dict):
        legacy_list = dev_doc.get("devices") if isinstance(dev_doc.get("devices"), list) else []
        legacy_readiness_by_id: dict[str, dict[str, Any]] = {}
        legacy_readiness_by_nick: dict[str, dict[str, Any]] = {}
        for item in legacy_list:
            if not isinstance(item, dict):
                continue
            rd = item.get("readiness")
            if isinstance(rd, dict):
                did = str(item.get("device_id") or "").strip()
                nick = str(item.get("nickname") or "").strip().lower()
                if did:
                    legacy_readiness_by_id[did] = rd
                if nick:
                    legacy_readiness_by_nick[nick] = rd

        fleet_obj = dev_doc.get("fleet") if isinstance(dev_doc.get("fleet"), dict) else {}
        raw_peers = fleet_obj.get("peers") if isinstance(fleet_obj.get("peers"), list) else None
        if raw_peers is None:
            raw_peers = [d for d in legacy_list if isinstance(d, dict) and d.get("paired", True)]

        for peer in raw_peers:
            if not isinstance(peer, dict):
                continue
            did = str(peer.get("device_id") or "").strip()
            nick = str(peer.get("nickname") or "").strip().lower()
            leg_rd = legacy_readiness_by_id.get(did) or legacy_readiness_by_nick.get(nick)
            p_sum, p_findings = _evaluate_peer(
                peer,
                expected_version=relay_version,
                now_ms=ts_ms,
                freeze_threshold_s=freeze_threshold_s,
                legacy_readiness=leg_rd,
            )
            peers_report.append(p_sum)
            findings.extend(p_findings)

        checks.append({
            "name": "relay_devices",
            "status": (
                "fail"
                if any(f["severity"] == "fail" for f in findings)
                else ("warn" if findings else "pass")
            ),
            "peer_count": len(peers_report),
            "relay_version": relay_version,
        })

    # 5. Single-cloudflared process health (read-only, scoped to ChaosControl relay port/app)
    cf_procs: list[dict[str, Any]] = []
    matching_tunnel_procs: list[dict[str, Any]] = []
    if not skip_process_check:
        eff_relay_port: int | None = 10000
        if safe_url:
            try:
                parsed_relay = urllib.parse.urlsplit(safe_url)
                if parsed_relay.hostname in ("127.0.0.1", "localhost", "::1") and parsed_relay.port is not None:
                    eff_relay_port = int(parsed_relay.port)
            except ValueError:
                pass
        sec_path = (
            Path(secrets_dir).expanduser().resolve()
            if secrets_dir
            else (Path.home() / ".chaos-control" / "secrets").resolve()
        )
        scanner = process_list_fn or (
            lambda: _list_cloudflared_processes_linux(relay_port=eff_relay_port, secrets_dir=sec_path)
        )
        cf_procs = list(scanner() or [])
        matching_tunnel_procs = [
            p
            for p in cf_procs
            if p.get("tunnel", True)
            and p.get("chaos_control_match", True)
            and (
                p.get("target_port") is None
                or eff_relay_port is None
                or int(p["target_port"]) == eff_relay_port
            )
        ]
        other_tunnel_count = len([p for p in cf_procs if p.get("tunnel", True)]) - len(matching_tunnel_procs)
        if len(matching_tunnel_procs) > 1:
            pids = [int(p["pid"]) for p in matching_tunnel_procs if isinstance(p.get("pid"), int)]
            findings.append({
                "code": "DUPLICATE_CLOUDFLARED_DETECTED",
                "severity": "fail",
                "count": len(matching_tunnel_procs),
                "pids": pids,
                "detail": (
                    f"Detected {len(matching_tunnel_procs)} running ChaosControl cloudflared tunnel processes "
                    f"(pids={pids}); expected <= 1"
                ),
            })
            checks.append({
                "name": "single_cloudflared",
                "status": "fail",
                "count": len(matching_tunnel_procs),
                "other_app_count": max(0, other_tunnel_count),
                "pids": pids,
            })
        else:
            checks.append({
                "name": "single_cloudflared",
                "status": "pass",
                "count": len(matching_tunnel_procs),
                "other_app_count": max(0, other_tunnel_count),
                "pids": [int(p["pid"]) for p in matching_tunnel_procs if isinstance(p.get("pid"), int)],
            })

    # 6. Named Cloudflare Tunnel 0600 token-file audit (#437 / D1-A)
    eff_token_file: str | Path | None = tunnel_token_file
    if not eff_token_file:
        env_tf = os.environ.get("CHAOS_CONTROL_TUNNEL_TOKEN_FILE", "").strip()
        if env_tf:
            eff_token_file = env_tf
        elif secrets_dir:
            state_p = Path(secrets_dir).expanduser().resolve() / "cloudflared_tunnel_state.json"
            raw_state = read_regular_file(state_p, limit=16_384)
            if raw_state is not None:
                try:
                    st_doc = json.loads(raw_state.decode("utf-8"))
                    if isinstance(st_doc, dict) and str(st_doc.get("mode") or "").lower() == "named":
                        eff_token_file = str(st_doc.get("token_file") or "").strip() or None
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    pass
    if eff_token_file:
        tf_audit = inspect_tunnel_token_file(eff_token_file)
        if tf_audit.get("ok"):
            checks.append({
                "name": "named_tunnel_token",
                "status": "pass",
                "mode_octal": tf_audit.get("mode_octal"),
            })
        else:
            findings.append({
                "code": str(tf_audit.get("code") or "TUNNEL_TOKEN_PERMS_INSECURE"),
                "severity": "fail",
                "detail": str(tf_audit.get("detail") or "Named tunnel token file audit failed"),
            })
            checks.append({
                "name": "named_tunnel_token",
                "status": "fail",
                "code": str(tf_audit.get("code") or "TUNNEL_TOKEN_PERMS_INSECURE"),
            })

    has_fail = any(f.get("severity") == "fail" for f in findings)
    has_warn = any(f.get("severity") == "warn" for f in findings)
    overall_status = "fail" if has_fail else ("warn" if has_warn else "pass")
    return {
        "schema": SCHEMA_VERSION,
        "read_only": True,
        "ok": not has_fail,
        "status": overall_status,
        "checked_at_ms": ts_ms,
        "local_version": local_version,
        "relay_version": relay_version,
        "relay_reachable": relay_reachable,
        "peers": peers_report,
        "cloudflared_process_count": len(matching_tunnel_procs),
        "checks": checks,
        "findings": findings,
        "finding_codes": sorted({str(f["code"]) for f in findings}),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only ChaosControl fleet doctor (CalVer parity, Shizuku/A11y/AllowMainScreen, OEM freeze, single-cloudflared)"
    )
    ap.add_argument("--relay-url", default="", help="Relay HTTP(S) base URL (default: local config or http://127.0.0.1:10000)")
    ap.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET", help="Env var holding Relay Bearer secret")
    ap.add_argument("--secrets-dir", default="", help="Owner secrets directory (default: ~/.chaos-control/secrets)")
    ap.add_argument("--expected-version", default="", help="Override expected CalVer version (default: relay_version or local CalVer)")
    ap.add_argument(
        "--freeze-threshold-s",
        type=float,
        default=DEFAULT_FREEZE_THRESHOLD_S,
        help=f"Seconds offline (with disconnected_by_user=false) before flagging OEM_FREEZE_DETECTED (default: {DEFAULT_FREEZE_THRESHOLD_S})",
    )
    ap.add_argument("--skip-relay", action="store_true", help="Skip live relay /devices HTTP query")
    ap.add_argument("--skip-process-check", action="store_true", help="Skip local cloudflared process scan")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON (default)")
    args = ap.parse_args(argv)

    report = run_fleet_doctor(
        relay_url=args.relay_url,
        relay_secret_env=args.relay_secret_env,
        secrets_dir=args.secrets_dir or None,
        expected_version=args.expected_version or None,
        freeze_threshold_s=max(1.0, float(args.freeze_threshold_s)),
        skip_relay=bool(args.skip_relay),
        skip_process_check=bool(args.skip_process_check),
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
