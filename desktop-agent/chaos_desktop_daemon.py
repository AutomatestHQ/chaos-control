#!/usr/bin/env python3
"""
chaos_desktop_daemon.py - Standalone Cross-Platform Desktop Queue Worker (`ChaosControl v3.0.1`).

Operates 100% independently of any paired Android phone:
  - Polls `queue/<nickname>/` for unclaimed `task-*.json` `ChaosEnvelope v3` files.
  - Atomically claims each file (`DONE_task-*.json`) before execution.
  - Verifies owner ECDSA P-256 signature, `(nickname, 'desktop', device_spki_sha256)` target isolation,
    and `BatchApprovalLease` (`steps_sha256`), executing the full batch with zero HITL popups.
  - Scrubs sensitive telemetry (`scrub_sensitive_telemetry`), records verified playbooks in
    `LearningEngine`, writes `results/<nickname>/result-<task_id>.json` (`0600`), and reaps idle
    browser sessions after `90s`.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry, validate_nickname  # noqa: E402
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_bridge_module() -> Any:
    bridge_path = Path(__file__).resolve().parent / "shaft_mcp_bridge.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_shaft_mcp_bridge", bridge_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_bridge = _load_bridge_module()
DesktopBatchExecutor = _bridge.DesktopBatchExecutor


def _write_0600(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = text.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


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
    ) -> None:
        self.nickname = validate_nickname(nickname)
        self.secrets_dir = Path(secrets_dir).expanduser().resolve()
        self.vault = cc.generate_owner_vault(self.secrets_dir)
        self.registry = DeviceRegistry(self.vault)
        dev = self.registry.get_active_device(self.nickname)
        if dev is None or dev.get("slot") != "desktop":
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_ENROLLED",
                f"Active desktop device '{self.nickname}' is not enrolled in registry.json",
            )
        self.device_entry = dev
        self.bus_root = Path(bus_root).expanduser().resolve()
        self.queue_dir = self.bus_root / "queue" / self.nickname
        self.results_dir = self.bus_root / "results" / self.nickname
        self.queue_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.results_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.replay_cache = cc.BoundedReplayCache(max_entries=1024)
        self.learning = LearningEngine(self.secrets_dir / "learning")
        self.idle_timeout_s = float(idle_timeout_s)
        self.executor = DesktopBatchExecutor(
            nickname=self.nickname,
            device_spki_sha256=str(dev["spki_sha256"]),
            allowed_workspace_roots=workspace_roots,
            platform_name=platform_name or str(dev.get("platform", "")),
        )

    def process_queue_once(self, *, now_ms: int | None = None) -> list[dict[str, Any]]:
        self.registry.reload()
        active_dev = self.registry.get_active_device(self.nickname)
        if active_dev is None or self.registry.is_spki_revoked(str(self.device_entry["spki_sha256"])):
            raise cc.ChaosSecurityError(
                "DEVICE_SPKI_REVOKED",
                f"Desktop device '{self.nickname}' has been revoked by owner",
            )

        processed_results: list[dict[str, Any]] = []
        pending_files = sorted(
            p
            for p in self.queue_dir.glob("task-*.json")
            if p.is_file() and not p.name.startswith("DONE_")
        )

        for task_file in pending_files:
            claimed_path = task_file.with_name(f"DONE_{task_file.name}")
            task_file.rename(claimed_path)

            raw_doc = json.loads(claimed_path.read_text(encoding="utf-8"))
            task_id = str(raw_doc.get("task_id") or task_file.stem.replace("task-", "", 1))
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
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "completed",
                    "ok": True,
                    "hitl_prompts_triggered": 0,
                    "steps_executed": int(exec_res.get("steps_executed", 0)),
                    "output": scrubbed_out,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                self.learning.record_execution_trace(
                    nickname=self.nickname,
                    slot="desktop",
                    app_or_domain=str(raw_doc.get("app") or "desktop-session"),
                    goal_key=task_id,
                    attempts=[{"ok": True, "cmd": "desktop-batch", "steps": exec_res.get("steps_executed", 0)}],
                    verified_success=True,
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

            out_file = self.results_dir / f"result-{task_id}.json"
            _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            processed_results.append(result_doc)

        self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
        return processed_results

    def serve_forever(self, poll_interval_s: float = 2.0) -> None:
        while True:
            self.process_queue_once()
            time.sleep(max(0.2, poll_interval_s))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl v3.0.1 Standalone Desktop Daemon")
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
    ap.add_argument("--once", action="store_true", help="Process pending tasks once and exit")
    args = ap.parse_args(argv)

    roots = args.workspace_root or [str(Path.cwd())]
    daemon = StandaloneDesktopDaemon(
        nickname=args.nickname,
        secrets_dir=args.secrets_dir,
        bus_root=args.bus_root,
        workspace_roots=roots,
    )
    if args.once:
        res = daemon.process_queue_once()
        print(json.dumps({"ok": True, "processed": len(res)}, sort_keys=True))
        return 0
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
