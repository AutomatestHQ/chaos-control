#!/usr/bin/env python3
"""
chaos_desktop_daemon.py - Standalone Cross-Platform Desktop Queue Worker (`ChaosControl v3.1.0`).

Operates 100% independently of any paired Android phone, with optional live Relay v1.3.0 presence:
  - Sends periodic `POST /devices/heartbeat` (every 15s) when `--relay-url` + `CHAOS_RELAY_SECRET`
    (or pairing vault JSON) are configured.
  - Automatically adopts server-side nickname renames (`update_local_nickname`) initiated from the
    ChaosControl mobile app (`POST /devices/rename`).
  - Immediately pauses execution & closes active sessions when `disconnected_by_user == True`
    until reconnected (`--reconnect` or `./chaos-control reconnect-desktop`).
  - Polls `queue/<nickname>/` for unclaimed `task-*.json` `ChaosEnvelope v3` files, atomically
    claiming (`DONE_task-*.json`), verifying ECDSA P-256 + `BatchApprovalLease`, scrubbing PII,
    recording playbooks in `LearningEngine`, and reaping idle browser sessions after `90s`.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry, validate_nickname  # noqa: E402
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from core.safe_fs import atomic_write_regular_file, fsync_parent_dir, read_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

GOOGLE_AGENT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)


def _load_bridge_module() -> Any:
    bridge_path = Path(__file__).resolve().parent / "shaft_mcp_bridge.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_shaft_mcp_bridge", bridge_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_bridge = _load_bridge_module()
DesktopBatchExecutor = _bridge.DesktopBatchExecutor


_MAX_CONFIG_BYTES = 65_536
_MAX_SECRET_BYTES = 4_096
_MAX_TASK_BYTES = 2 * 1024 * 1024
_SAFE_TASK_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_task_id(raw: Any, fallback: str = "") -> str:
    for candidate in (raw, fallback):
        if isinstance(candidate, str):
            cleaned = _SAFE_TASK_ID_RE.sub("_", candidate.strip())[:128]
            if cleaned and cleaned not in (".", ".."):
                return cleaned
    seed = repr(raw if raw is not None else fallback).encode("utf-8", errors="replace")
    return f"invalid-{hashlib.sha256(seed).hexdigest()[:12]}"


def _result_file_path(results_dir: Path, task_id: str) -> Path:
    safe_id = _sanitize_task_id(task_id)
    results_resolved = results_dir.resolve()
    out_file = results_dir / f"result-{safe_id}.json"
    if out_file.resolve().parent != results_resolved:
        raise cc.ChaosSecurityError("TASK_ID_INVALID", "Result path escapes results directory")
    return out_file


def _read_json_safe(path: Path, limit: int) -> dict[str, Any] | None:
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        return None
    doc = json.loads(raw.decode("utf-8"))
    return doc if isinstance(doc, dict) else None


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


def _ensure_0700_bus_tree(bus_root: Path, nickname: str) -> tuple[Path, Path]:
    clean_nick = validate_nickname(nickname)
    queue_parent = bus_root / "queue"
    results_parent = bus_root / "results"
    queue_dir = queue_parent / clean_nick
    results_dir = results_parent / clean_nick
    for d in (bus_root, queue_parent, results_parent, queue_dir, results_dir):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(d, 0o700)
    return queue_dir, results_dir


def resolve_desktop_relay_credentials(
    secrets_dir: Path,
    *,
    explicit_relay_url: str = "",
    explicit_relay_secret: str = "",
    relay_secret_env: str = "CHAOS_RELAY_SECRET",
) -> tuple[str, str]:
    relay_url = (explicit_relay_url or os.environ.get("CHAOS_RELAY_URL", "")).strip()
    relay_secret = (
        explicit_relay_secret
        or os.environ.get(relay_secret_env, "").strip()
        or os.environ.get("CHAOS_RELAY_SECRET", "").strip()
        or os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    )

    desk_cfg = secrets_dir / "desktop_relay_config.json"
    desk_cfg_doc: dict[str, Any] | None = None
    if os.path.lexists(desk_cfg):
        try:
            desk_cfg_doc = _read_json_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if desk_cfg_doc is not None and not relay_url:
                relay_url = str(desk_cfg_doc.get("relay_http_url") or "").strip()
        except Exception:
            pass

    vault_cfg = secrets_dir / "mobile_pairing_vault_v2.json"
    if os.path.lexists(vault_cfg):
        try:
            doc = _read_json_safe(vault_cfg, _MAX_CONFIG_BYTES)
            if doc is not None:
                if not relay_url and explicit_relay_url != "__DISABLE__":
                    # Only auto-load vault URL if relay_secret or desktop_relay_config is present
                    if desk_cfg_doc is not None or os.environ.get("CHAOS_RELAY_URL"):
                        relay_url = str(doc.get("relay_http_url") or "").strip()
                if not relay_secret:
                    relay_secret = str(doc.get("relay_secret_hex") or "").strip()
        except Exception:
            pass

    sec_file = secrets_dir / "relay_hmac_secret.hex"
    if not relay_secret and os.path.lexists(sec_file):
        try:
            raw_sec = read_regular_file(sec_file, limit=_MAX_SECRET_BYTES)
            if raw_sec is not None:
                relay_secret = raw_sec.decode("utf-8").strip()
        except Exception:
            pass

    if relay_url.startswith("wss://"):
        relay_url = "https://" + relay_url[len("wss://") :]
    elif relay_url.startswith("ws://"):
        relay_url = "http://" + relay_url[len("ws://") :]
    relay_url = relay_url.rstrip("/")
    if relay_url.endswith("/ws"):
        relay_url = relay_url[:-3].rstrip("/")

    return relay_url, relay_secret


class StandaloneDesktopDaemon:
    """Standalone desktop task-bus worker (`queue/<nickname>/` -> `results/<nickname>/`)."""

    def __init__(
        self,
        *,
        nickname: str,
        secrets_dir: str | Path,
        bus_root: str | Path,
        workspace_roots: list[str | Path],
        platform_name: str | None = None,
        idle_timeout_s: float = 90.0,
        relay_url: str = "",
        relay_secret: str = "",
        relay_secret_env: str = "CHAOS_RELAY_SECRET",
        heartbeat_interval_s: float = 15.0,
        reconnect_on_start: bool = False,
    ) -> None:
        self.nickname = validate_nickname(nickname)
        self.secrets_dir = Path(secrets_dir).expanduser().resolve()
        self.vault = cc.generate_owner_vault(self.secrets_dir)
        self.registry = DeviceRegistry(self.vault)
        dev = self.registry.get_active_device(self.nickname) or self.registry.get_active_device("desktop")
        if dev is None or dev.get("slot") != "desktop":
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_ENROLLED",
                f"Active desktop device '{self.nickname}' is not enrolled in registry.json",
            )
        self.nickname = str(dev["nickname"])
        self.device_entry = dev
        self.bus_root = Path(bus_root).expanduser().resolve()
        self.queue_dir, self.results_dir = _ensure_0700_bus_tree(self.bus_root, self.nickname)

        self.replay_cache = cc.BoundedReplayCache(max_entries=1024)
        self.learning = LearningEngine(self.secrets_dir / "learning")
        self.idle_timeout_s = float(idle_timeout_s)
        extra_scrub = (relay_secret_env,) if relay_secret_env else ()
        self.executor = DesktopBatchExecutor(
            nickname=self.nickname,
            device_spki_sha256=str(dev["spki_sha256"]),
            allowed_workspace_roots=workspace_roots,
            platform_name=platform_name or str(dev.get("platform", "")),
            extra_scrub_env=extra_scrub,
        )

        resolved_url, resolved_sec = resolve_desktop_relay_credentials(
            self.secrets_dir,
            explicit_relay_url=relay_url,
            explicit_relay_secret=relay_secret,
            relay_secret_env=relay_secret_env,
        )
        self.relay_url = resolved_url
        self.relay_secret = resolved_sec
        self.heartbeat_interval_s = max(1.0, float(heartbeat_interval_s))
        self.disconnected_by_user: bool = False
        self._pending_reconnect: bool = bool(reconnect_on_start)
        self._last_heartbeat_mono: float = 0.0

    def update_local_nickname(self, new_nickname: str) -> str:
        clean_new = validate_nickname(new_nickname)
        if clean_new == self.nickname:
            return clean_new

        old_queue_dir = self.queue_dir
        old_results_dir = self.results_dir
        updated_entry = self.registry.rename_device("desktop", clean_new)
        self.nickname = clean_new
        self.device_entry = updated_entry
        self.executor.nickname = clean_new

        new_queue_dir, new_results_dir = _ensure_0700_bus_tree(self.bus_root, clean_new)

        if old_queue_dir.is_dir() and old_queue_dir != new_queue_dir:
            for pending in sorted(old_queue_dir.glob("task-*.json")):
                if not pending.is_symlink() and pending.is_file() and not pending.name.startswith("DONE_"):
                    dest = new_queue_dir / pending.name
                    if not dest.exists():
                        pending.rename(dest)
                        fsync_parent_dir(dest)
            if not any(old_queue_dir.iterdir()):
                old_queue_dir.rmdir()

        if old_results_dir.is_dir() and old_results_dir != new_results_dir:
            for artifact in sorted(old_results_dir.iterdir()):
                if not artifact.is_symlink() and artifact.is_file() and not artifact.name.startswith("DONE_"):
                    dest = new_results_dir / artifact.name
                    if not dest.exists():
                        artifact.rename(dest)
                        fsync_parent_dir(dest)
            if not any(old_results_dir.iterdir()):
                old_results_dir.rmdir()

        self.queue_dir = new_queue_dir
        self.results_dir = new_results_dir
        return clean_new

    def send_heartbeat_once(self, *, reconnect: bool = False) -> dict[str, Any]:
        if not self.relay_url or len(self.relay_secret) < 16:
            return {"ok": False, "skipped": True}

        payload = {
            "slot": "desktop",
            "nickname": self.nickname,
            "platform": str(self.device_entry.get("platform") or "linux"),
            "device_id": str(self.device_entry.get("device_id") or ""),
            "capabilities": list(self.device_entry.get("capabilities") or []),
            "readiness": self.executor.get_readiness(),
            "reconnect": bool(reconnect),
        }
        req = urllib.request.Request(
            f"{self.relay_url}/devices/heartbeat",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "User-Agent": GOOGLE_AGENT_UA,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.relay_secret}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", errors="replace") if he.fp is not None else ""
            return {"ok": False, "http_status": int(he.code), "error": raw[:300]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        if isinstance(data, dict):
            server_nick = str(data.get("nickname") or "").strip()
            if server_nick and server_nick != self.nickname:
                try:
                    self.update_local_nickname(server_nick)
                except Exception:
                    pass
            self.disconnected_by_user = bool(data.get("disconnected_by_user", False))
            if self.disconnected_by_user:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
            else:
                try:
                    self.registry.touch_heartbeat("desktop")
                except Exception:
                    pass
            return data
        return {"ok": False, "error": "Malformed heartbeat response"}

    def reconnect(self) -> dict[str, Any]:
        resp = self.send_heartbeat_once(reconnect=True)
        if isinstance(resp, dict) and resp.get("ok") is True and not bool(resp.get("disconnected_by_user", False)):
            self._pending_reconnect = False
            self._last_heartbeat_mono = time.monotonic()
        return resp

    def _probe_relay_heartbeat(self) -> bool:
        resp = self.send_heartbeat_once(reconnect=self._pending_reconnect)
        if isinstance(resp, dict) and resp.get("ok") is True:
            self._last_heartbeat_mono = time.monotonic()
            if not bool(resp.get("disconnected_by_user", False)):
                self._pending_reconnect = False
            return True
        return False

    def _list_pending_task_files(self) -> list[Path]:
        if not self.queue_dir.is_dir():
            return []
        return sorted(
            p
            for p in self.queue_dir.glob("task-*.json")
            if not p.is_symlink() and p.is_file() and not p.name.startswith("DONE_")
        )

    def process_queue_once(self, *, now_ms: int | None = None) -> list[dict[str, Any]]:
        has_relay = bool(self.relay_url and len(self.relay_secret) >= 16)
        probed_this_tick = False
        heartbeat_ok = True
        if has_relay:
            now_mono = time.monotonic()
            if (
                self._last_heartbeat_mono == 0.0
                or self._pending_reconnect
                or (now_mono - self._last_heartbeat_mono) >= self.heartbeat_interval_s
            ):
                probed_this_tick = True
                heartbeat_ok = self._probe_relay_heartbeat()

        if self.disconnected_by_user or self._pending_reconnect:
            self.executor.reap_if_idle(idle_timeout_s=0.0)
            return []

        self.registry.reload()
        active_dev = self.registry.get_active_device("desktop")
        if active_dev is None or self.registry.is_spki_revoked(str(self.device_entry["spki_sha256"])):
            raise cc.ChaosSecurityError(
                "DEVICE_SPKI_REVOKED",
                f"Desktop device '{self.nickname}' has been revoked by owner",
            )
        if active_dev.get("nickname") and active_dev["nickname"] != self.nickname:
            self.update_local_nickname(str(active_dev["nickname"]))

        processed_results: list[dict[str, Any]] = []
        pending_files = self._list_pending_task_files()
        if pending_files and has_relay:
            if not probed_this_tick:
                heartbeat_ok = self._probe_relay_heartbeat()
                pending_files = self._list_pending_task_files()
            if not heartbeat_ok or self.disconnected_by_user or self._pending_reconnect:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
                return []

        if not pending_files and has_relay and not heartbeat_ok:
            self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
            return []

        for task_file in pending_files:
            if task_file.is_symlink():
                continue
            claimed_path = task_file.with_name(f"DONE_{task_file.name}")
            task_file.rename(claimed_path)
            fsync_parent_dir(claimed_path)

            try:
                raw_doc = _read_json_safe(claimed_path, _MAX_TASK_BYTES)
            except Exception:
                raw_doc = None
            if raw_doc is None:
                task_id = _sanitize_task_id(task_file.stem.replace("task-", "", 1))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": "TASK_FILE_INVALID",
                    "error": "Task file is non-regular, oversized, or invalid JSON",
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                out_file = _result_file_path(self.results_dir, task_id)
                _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                processed_results.append(result_doc)
                continue
            task_id = _sanitize_task_id(raw_doc.get("task_id"), fallback=task_file.stem.replace("task-", "", 1))
            try:
                exec_res = self.executor.execute_verified_envelope_v3(
                    raw_doc,
                    owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
                    e2ee_key=self.vault["e2ee_master_key"],
                    expected_owner_hash=self.vault["owner_hash"],
                    replay_cache=self.replay_cache,
                    revoked_spkis=self.registry.revoked_spkis,
                    now_ms=now_ms,
                )
                scrubbed_out = scrub_sensitive_telemetry(exec_res)
                exec_status = str(exec_res.get("status") or "completed")
                exec_ok = bool(exec_res.get("ok", True))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": exec_status,
                    "ok": exec_ok,
                    "hitl_prompts_triggered": 0,
                    "approvals_during_execution": int(exec_res.get("approvals_during_execution", 0)),
                    "approvals_after_execution": int(exec_res.get("approvals_after_execution", 0)),
                    "teardown_stop_bg_verified": bool(exec_res.get("teardown_stop_bg_verified", True)),
                    "unexpected_findings": list(exec_res.get("unexpected_findings") or []),
                    "steps_executed": int(exec_res.get("steps_executed", 0)),
                    "output": scrubbed_out,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                self.learning.record_execution_trace(
                    nickname=self.nickname,
                    slot="desktop",
                    app_or_domain=str(raw_doc.get("app") or "desktop-session"),
                    goal_key=task_id,
                    attempts=[{"ok": exec_ok, "cmd": "desktop-batch", "steps": exec_res.get("steps_executed", 0)}],
                    verified_success=bool(exec_ok),
                    now_ms=now_ms,
                )
            except Exception as exc:
                code = getattr(exc, "code", "EXECUTION_ERROR")
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": code,
                    "error": scrub_sensitive_telemetry(str(exc)),
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }

            out_file = _result_file_path(self.results_dir, task_id)
            _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            processed_results.append(result_doc)

        self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
        return processed_results

    def serve_forever(self, poll_interval_s: float = 2.0) -> None:
        while True:
            self.process_queue_once()
            time.sleep(max(0.2, poll_interval_s))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"ChaosControl v{APP_VERSION} Standalone Desktop Daemon")
    ap.add_argument("--nickname", required=True, help="Enrolled desktop nickname")
    ap.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="0700 owner secrets directory",
    )
    ap.add_argument(
        "--bus-root",
        default=str(Path.home() / ".chaos-control" / "bus"),
        help="Local task bus root containing queue/<nickname> and results/<nickname>",
    )
    ap.add_argument(
        "--workspace-root",
        action="append",
        default=None,
        help="Allowed workspace root(s) for cli.exec_scoped",
    )
    ap.add_argument(
        "--relay-url",
        default="",
        help="Optional live ChaosControl Relay URL (e.g. https://chaos-control-relay.onrender.com) for 15s heartbeats",
    )
    ap.add_argument(
        "--relay-secret-env",
        default="CHAOS_RELAY_SECRET",
        help="Environment variable holding Relay Bearer secret (falls back to pairing vault JSON)",
    )
    ap.add_argument(
        "--heartbeat-interval",
        type=float,
        default=15.0,
        help="Heartbeat interval in seconds (default: 15.0)",
    )
    ap.add_argument(
        "--reconnect",
        action="store_true",
        help="Clear remote user-disconnect flag on the relay upon startup",
    )
    ap.add_argument("--once", action="store_true", help="Send heartbeat / process pending tasks once and exit")
    args = ap.parse_args(argv)

    roots = args.workspace_root or [str(Path.cwd())]
    explicit_sec = os.environ.get(args.relay_secret_env, "").strip()
    daemon = StandaloneDesktopDaemon(
        nickname=args.nickname,
        secrets_dir=args.secrets_dir,
        bus_root=args.bus_root,
        workspace_roots=roots,
        relay_url=args.relay_url,
        relay_secret=explicit_sec,
        relay_secret_env=args.relay_secret_env,
        heartbeat_interval_s=args.heartbeat_interval,
        reconnect_on_start=bool(args.reconnect),
    )
    if args.once:
        res = daemon.process_queue_once()
        print(
            json.dumps(
                {
                    "ok": True,
                    "nickname": daemon.nickname,
                    "disconnected_by_user": daemon.disconnected_by_user,
                    "processed": len(res),
                },
                sort_keys=True,
            )
        )
        return 0
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
