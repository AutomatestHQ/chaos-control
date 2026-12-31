"""Cloud-queue compat, relay parity, vault sync, and Linux gi probe helpers."""
from __future__ import annotations

import base64
import configparser
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from security import chaos_crypto as cc

REQUIRED_GDRIVE_ENV_KEYS = (
    "GDRIVE_CLIENT_ID",
    "GDRIVE_CLIENT_SECRET",
    "GDRIVE_REFRESH_TOKEN",
    "GDRIVE_QUEUE_FOLDER_ID",
    "GDRIVE_RESULTS_FOLDER_ID",
)
REQUIRED_CLOUD_SEALER_VAULT_FILES = (
    "owner_signing_key.pem",
    "owner_signing_pub.spki.b64",
    "owner_e2ee_master.key",
    "owner_device_ecdh_key.pem",
    "owner_device_ecdh_pub.spki.b64",
    "owner_identity_lock.json",
    "registry.json",
)
RELAY_MANAGED_MARKER = "# X-ChaosControl-Managed: v4"


def parse_env_text(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in str(text or "").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if k.strip():
            out[k.strip()] = val
    return out


def parse_env_file(path: str | Path) -> dict[str, str]:
    return parse_env_text(Path(path).read_text(encoding="utf-8"))


def validate_drive_queue_env(env_map: dict[str, str]) -> dict[str, Any]:
    missing = [
        k
        for k in REQUIRED_GDRIVE_ENV_KEYS
        if not str(env_map.get(k) or "").strip()
        or str(env_map.get(k) or "").strip().startswith("REPLACE_WITH_")
    ]
    errors = ["DRIVE_QUEUE_ENV_INCOMPLETE"] if missing else []
    exp_h = str(env_map.get("CHAOS_EXPECTED_OWNER_HASH") or "").strip()
    salt_b64 = str(env_map.get("CHAOS_OWNER_PBKDF2_SALT_B64") or "").strip()
    salt_ok = False
    if salt_b64:
        try:
            salt_ok = len(base64.b64decode(salt_b64, validate=True)) >= 16
        except ValueError:
            salt_ok = False
    if exp_h and not salt_ok:
        errors.append("DRIVE_OWNER_HASH_SALT_MISSING")
    return {
        "ok": not errors,
        "missing_keys": missing,
        "owner_hash_salt_valid": (not exp_h) or salt_ok,
        "errors": errors,
    }


def extract_rclone_drive_oauth(rclone_conf_text: str, section: str = "gdrive") -> dict[str, str]:
    cp = configparser.RawConfigParser()
    cp.read_string(rclone_conf_text or "")
    if not cp.has_section(section):
        raise ValueError(f"RCLONE_SECTION_MISSING: {section}")
    tok = json.loads(cp.get(section, "token", fallback="").strip() or "{}")
    if not isinstance(tok, dict):
        raise ValueError("RCLONE_TOKEN_INVALID")
    return {
        "GDRIVE_CLIENT_ID": cp.get(section, "client_id", fallback="").strip(),
        "GDRIVE_CLIENT_SECRET": cp.get(section, "client_secret", fallback="").strip(),
        "GDRIVE_REFRESH_TOKEN": str(tok.get("refresh_token") or "").strip(),
    }


def render_gdrive_queue_env(
    *,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    queue_folder_id: str,
    results_folder_id: str,
    expected_owner_hash: str = "",
    owner_pbkdf2_salt_b64: str = "",
    extra: dict[str, str] | None = None,
) -> str:
    data = {
        "GDRIVE_CLIENT_ID": client_id.strip(),
        "GDRIVE_CLIENT_SECRET": client_secret.strip(),
        "GDRIVE_REFRESH_TOKEN": refresh_token.strip(),
        "GDRIVE_QUEUE_FOLDER_ID": queue_folder_id.strip(),
        "GDRIVE_RESULTS_FOLDER_ID": results_folder_id.strip(),
    }
    if expected_owner_hash.strip():
        data["CHAOS_EXPECTED_OWNER_HASH"] = expected_owner_hash.strip()
    if owner_pbkdf2_salt_b64.strip():
        data["CHAOS_OWNER_PBKDF2_SALT_B64"] = owner_pbkdf2_salt_b64.strip()
    for k, v in (extra or {}).items():
        if k and v is not None:
            data[str(k).strip()] = str(v).strip()
    for k, v in data.items():
        if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
            raise ValueError("INVALID_ENV_CONTROL_CHAR")
    res = validate_drive_queue_env(data)
    if not res["ok"]:
        raise ValueError(",".join(res["errors"]))
    return "".join(f"{k}={v}\n" for k, v in data.items())


def sync_cloud_queue_vault_registry_in_place(
    vault_bundle: dict[str, Any],
    registry_payload: dict[str, Any] | str,
    *,
    verify_roundtrip: bool = True,
) -> dict[str, Any]:
    if not isinstance(vault_bundle, dict) or not isinstance(vault_bundle.get("files"), dict):
        raise ValueError("CLOUD_VAULT_SECRET_STRIP_FORBIDDEN: invalid vault bundle")
    files = dict(vault_bundle["files"])
    missing = [
        k
        for k in REQUIRED_CLOUD_SEALER_VAULT_FILES
        if k != "registry.json" and not (isinstance(files.get(k), str) and files[k].strip())
    ]
    if missing:
        raise ValueError(f"CLOUD_VAULT_SECRET_STRIP_FORBIDDEN: missing {','.join(missing)}")
    reg = json.loads(registry_payload) if isinstance(registry_payload, str) else registry_payload
    if not isinstance(reg, dict) or not isinstance(reg.get("slots"), dict):
        raise ValueError("INVALID_REGISTRY_PAYLOAD")
    files["registry.json"] = json.dumps(reg, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    updated = {**vault_bundle, "files": files}
    verified: list[str] = []
    if verify_roundtrip:
        tdir = Path(tempfile.mkdtemp(prefix="cc_vrt_"))
        try:
            os.chmod(tdir, 0o700)
            wflags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            for fn, txt in files.items():
                if isinstance(fn, str) and "/" not in fn and "\\" not in fn and fn not in (".", ".."):
                    fd = os.open(tdir / fn, wflags, 0o600)
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8") as fh:
                            fh.write(str(txt))
                    except Exception:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                        raise
            vault, cache = cc.generate_owner_vault(tdir), cc.BoundedReplayCache()
            for seq, slot in enumerate(("desktop", "mobile"), 1):
                ent = (reg.get("slots") or {}).get(slot)
                if not isinstance(ent, dict) or ent.get("status", "active") != "active":
                    continue
                nick = str(ent.get("nickname") or "").strip().lower()
                spki = str(ent.get("spki_sha256") or "").strip().lower()
                if not nick or not spki:
                    continue
                cmd = "desktop.readiness" if slot == "desktop" else "ui.observe_state"
                env = cc.seal_task_envelope_v3(
                    {"steps": [{"cmd": cmd}]},
                    vault,
                    target_nickname=nick,
                    target_slot=slot,
                    target_device_spki_sha256=spki,
                    batch_preauthorized=False,
                    phase="INVESTIGATE",
                    seq=seq,
                    ttl_ms=60_000,
                )
                cc.open_and_verify_envelope_v3_with_lease(
                    env,
                    vault["owner_pub_spki_b64"],
                    vault["e2ee_master_key"],
                    vault["owner_hash"],
                    cache,
                    expected_target_nickname=nick,
                    expected_target_slot=slot,
                    expected_device_spki_sha256=spki,
                )
                verified.append(f"{slot}:{nick}")
            if not verified:
                raise ValueError("CLOUD_VAULT_NO_ACTIVE_SLOTS_VERIFIED")
        finally:
            shutil.rmtree(tdir, ignore_errors=True)
    updated["roundtrip_verified_devices"] = verified
    return updated


def verify_sealed_transport_cloud_queue_parity(
    *,
    default_ws_url: str,
    tunnel_ws_url: str,
    ccb1_beacon: str,
    relay_health: dict[str, Any],
    relay_unit_text: str,
) -> dict[str, Any]:
    errors: list[str] = []
    d_ws, t_ws = (default_ws_url or "").strip(), (tunnel_ws_url or "").strip()
    if (d_ws and (not d_ws.startswith(("wss://", "ws://")) or (t_ws and d_ws != t_ws))) or (
        not d_ws and not t_ws.startswith(("wss://", "ws://"))
    ):
        errors.append("WS_URL_MISMATCH")
    if not (ccb1_beacon or "").strip().startswith("CCB1."):
        errors.append("BEACON_INVALID")
    if not bool((relay_health or {}).get("drive_worker_configured")):
        errors.append("DRIVE_WORKER_NOT_CONFIGURED")
    if bool((relay_health or {}).get("drive_owner_hash_salt_missing")):
        errors.append("DRIVE_OWNER_HASH_SALT_MISSING")
    if not any(ln == RELAY_MANAGED_MARKER for ln in (relay_unit_text or "").splitlines()):
        errors.append("RELAY_UNIT_UNMANAGED")
    return {"ok": not errors, "errors": errors}


def probe_linux_atspi_gi_support(
    python_executable: str | None = None,
    *,
    platform_name: str | None = None,
    runner: Any = None,
) -> dict[str, Any]:
    plat = (platform_name or sys.platform).lower()
    if not plat.startswith("linux"):
        return {"ok": True, "platform": plat, "gi_available": False, "skipped": True}
    exe = python_executable or sys.executable or "python3"
    try:
        ok = (
            (runner or subprocess.run)(
                [exe, "-c", "import gi; print('ok')"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            ).returncode
            == 0
        )
        return {"ok": ok, "platform": plat, "python": exe, "gi_available": ok}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "platform": plat, "python": exe, "gi_available": False, "error": str(exc)}
