#!/usr/bin/env python3
"""
install_service.py - Least-Privilege User-Level Background Service Installer for ChaosControl v4.0.0.

Generates zero-root / zero-UAC user service manifests across:
  - Linux   (`systemd --user`: `~/.config/systemd/user/chaos-control-desktop.service`)
  - Windows (Task Scheduler XML: `<RunLevel>LeastPrivilege</RunLevel>`, zero UAC prompts)
  - macOS   (`LaunchAgent` `.plist`: `~/Library/LaunchAgents/org.automatest.chaoscontrol.desktop.plist`)
"""

from __future__ import annotations

import html
import os
import shutil
import subprocess
import sys
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import validate_nickname  # noqa: E402
from core.safe_fs import atomic_write_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from core.version_resolver import resolve_runtime_version  # noqa: E402

LEGACY_V1_SYSTEMD_UNITS: tuple[str, ...] = (
    "chaos-control.service",
    "chaos-control-relay.service",
    "chaos-control-tunnel.service",
)


def _validate_no_ctrl(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F) or ch in ("\u2028", "\u2029"):
            raise ValueError(f"{label} contains forbidden control character")
    return value


def _validate_systemd_token(value: str, label: str) -> str:
    checked = _validate_no_ctrl(value, label)
    for ch in ('"', "\\", "%", "$"):
        if ch in checked:
            raise ValueError(f"{label} contains forbidden systemd character {ch!r}")
    return checked


def _validate_windows_arg_token(value: str, label: str) -> str:
    checked = _validate_no_ctrl(value, label)
    if '"' in checked:
        raise ValueError(f"{label} contains forbidden quote character")
    if checked.endswith("\\"):
        raise ValueError(f"{label} must not end with a backslash")
    return checked


def _validate_relay_url(relay_url: str) -> str:
    raw = _validate_no_ctrl(relay_url, "relay_url")
    clean = raw.strip()
    if not clean:
        return ""
    for ch in clean:
        if ch.isspace() or ch in ('"', "'", "\\", "%", "$"):
            raise ValueError(f"relay_url contains forbidden character {ch!r}")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"relay_url must use http or https scheme: {clean!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("relay_url must not contain userinfo")
    if "?" in clean or "#" in clean or parsed.query or parsed.fragment:
        raise ValueError(f"relay_url must not contain query or fragment: {clean!r}")
    if not parsed.hostname:
        raise ValueError(f"relay_url must include a hostname: {clean!r}")
    if parsed.netloc.endswith(":"):
        raise ValueError(f"relay_url must not have an empty port: {clean!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"relay_url has invalid port: {clean!r}") from exc
    if port is not None and port == 0:
        raise ValueError(f"relay_url port must not be 0: {clean!r}")
    return clean


def default_service_manifest_path(platform_name: str, home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    plat = platform_name.strip().lower()
    if plat == "linux":
        return home / ".config" / "systemd" / "user" / "chaos-control-desktop.service"
    if plat == "macos":
        return home / "Library" / "LaunchAgents" / "org.automatest.chaoscontrol.desktop.plist"
    if plat == "windows":
        return home / ".chaos-control" / "service" / "ChaosControlDesktopAgent.xml"
    raise ValueError(f"Unsupported desktop platform: {platform_name!r}")


def render_service_manifest(
    platform_name: str,
    *,
    nickname: str,
    secrets_dir: str | Path,
    workspace_root: str | Path,
    relay_url: str = "",
    python_executable: str | None = None,
    daemon_script: str | Path | None = None,
) -> str:
    plat = _validate_no_ctrl(platform_name or "", "platform_name").strip().lower()
    raw_nick = _validate_no_ctrl(nickname, "nickname")
    clean_nick = validate_nickname(raw_nick)
    raw_py = python_executable if python_executable is not None else (sys.executable or "python3")
    py_exe = _validate_no_ctrl(raw_py, "python_executable")
    if not py_exe.strip():
        raise ValueError("python_executable must not be empty")
    raw_daemon = (
        _validate_no_ctrl(os.fspath(daemon_script), "daemon_script")
        if daemon_script is not None
        else str((REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py").resolve())
    )
    if isinstance(daemon_script, str) and not daemon_script.strip():
        raise ValueError("daemon_script must not be empty")
    if not raw_daemon.strip():
        raise ValueError("daemon_script must not be empty")
    daemon_py = _validate_no_ctrl(str(Path(raw_daemon).resolve()), "daemon_script")
    raw_sec = _validate_no_ctrl(os.fspath(secrets_dir), "secrets_dir")
    if isinstance(secrets_dir, str) and not secrets_dir.strip():
        raise ValueError("secrets_dir must not be empty")
    if not raw_sec.strip():
        raise ValueError("secrets_dir must not be empty")
    sec_dir = _validate_no_ctrl(str(Path(raw_sec).expanduser().resolve()), "secrets_dir")
    raw_ws = _validate_no_ctrl(os.fspath(workspace_root), "workspace_root")
    if isinstance(workspace_root, str) and not workspace_root.strip():
        raise ValueError("workspace_root must not be empty")
    if not raw_ws.strip():
        raise ValueError("workspace_root must not be empty")
    ws_root = _validate_no_ctrl(str(Path(raw_ws).expanduser().resolve()), "workspace_root")
    clean_relay = _validate_relay_url(relay_url or "")

    if plat == "linux":
        for val, lbl in (
            (py_exe, "python_executable"),
            (daemon_py, "daemon_script"),
            (sec_dir, "secrets_dir"),
            (ws_root, "workspace_root"),
            (clean_nick, "nickname"),
        ):
            _validate_systemd_token(val, lbl)
        if clean_relay:
            _validate_systemd_token(clean_relay, "relay_url")
    elif plat == "windows":
        for val, lbl in (
            (py_exe, "python_executable"),
            (daemon_py, "daemon_script"),
            (sec_dir, "secrets_dir"),
            (ws_root, "workspace_root"),
            (clean_nick, "nickname"),
        ):
            _validate_windows_arg_token(val, lbl)
        if clean_relay:
            _validate_windows_arg_token(clean_relay, "relay_url")
    elif plat == "macos":
        for val, lbl in (
            (py_exe, "python_executable"),
            (daemon_py, "daemon_script"),
            (sec_dir, "secrets_dir"),
            (ws_root, "workspace_root"),
            (clean_nick, "nickname"),
        ):
            _validate_no_ctrl(val, lbl)
        if clean_relay:
            _validate_no_ctrl(clean_relay, "relay_url")

    relay_tail = f' --relay-url "{clean_relay}"' if clean_relay else ""

    if plat == "linux":
        display_version = str(
            resolve_runtime_version(
                repo_root=REPO_ROOT,
                release_meta_path=REPO_ROOT / "RELEASE_META.json",
            ).get("version")
            or APP_VERSION
        )
        return (
            "[Unit]\n"
            f"Description=ChaosControl v{display_version} Zero-Popup Standalone Desktop Agent\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f'ExecStart="{py_exe}" "{daemon_py}" --nickname "{clean_nick}" '
            f'--secrets-dir "{sec_dir}" --workspace-root "{ws_root}"{relay_tail}\n'
            "Restart=on-failure\n"
            "RestartSec=5\n"
            "NoNewPrivileges=true\n"
            "PrivateTmp=true\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )

    if plat == "windows":
        esc_py = html.escape(py_exe, quote=True)
        args_str = html.escape(
            f'"{daemon_py}" --nickname "{clean_nick}" --secrets-dir "{sec_dir}" --workspace-root "{ws_root}"{relay_tail}',
            quote=True,
        )
        esc_ws = html.escape(ws_root, quote=True)
        return (
            '<?xml version="1.0" encoding="UTF-16"?>\n'
            '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
            "  <Triggers>\n"
            "    <LogonTrigger>\n"
            "      <Enabled>true</Enabled>\n"
            "    </LogonTrigger>\n"
            "  </Triggers>\n"
            "  <Principals>\n"
            '    <Principal id="Author">\n'
            "      <LogonType>InteractiveToken</LogonType>\n"
            "      <RunLevel>LeastPrivilege</RunLevel>\n"
            "    </Principal>\n"
            "  </Principals>\n"
            "  <Settings>\n"
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
            "    <Hidden>true</Hidden>\n"
            "  </Settings>\n"
            '  <Actions Context="Author">\n'
            "    <Exec>\n"
            f"      <Command>{esc_py}</Command>\n"
            f"      <Arguments>{args_str}</Arguments>\n"
            f"      <WorkingDirectory>{esc_ws}</WorkingDirectory>\n"
            "    </Exec>\n"
            "  </Actions>\n"
            "</Task>\n"
        )

    if plat == "macos":
        items = [
            py_exe,
            daemon_py,
            "--nickname",
            clean_nick,
            "--secrets-dir",
            sec_dir,
            "--workspace-root",
            ws_root,
        ]
        if clean_relay:
            items.extend(["--relay-url", clean_relay])
        xml_args = "\n".join(f"      <string>{html.escape(it)}</string>" for it in items)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n'
            "  <dict>\n"
            "    <key>Label</key>\n"
            "    <string>org.automatest.chaoscontrol.desktop</string>\n"
            "    <key>ProgramArguments</key>\n"
            "    <array>\n"
            f"{xml_args}\n"
            "    </array>\n"
            "    <key>RunAtLoad</key>\n"
            "    <true/>\n"
            "    <key>KeepAlive</key>\n"
            "    <true/>\n"
            "    <key>ProcessType</key>\n"
            "    <string>Background</string>\n"
            "  </dict>\n"
            "</plist>\n"
        )

    raise ValueError(f"Unsupported desktop platform: {platform_name!r}")


def write_service_manifest(
    platform_name: str,
    *,
    nickname: str,
    secrets_dir: str | Path,
    workspace_root: str | Path,
    relay_url: str = "",
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    target = (
        Path(output_path).expanduser().resolve()
        if output_path is not None
        else default_service_manifest_path(platform_name)
    )
    content = render_service_manifest(
        platform_name,
        nickname=nickname,
        secrets_dir=secrets_dir,
        workspace_root=workspace_root,
        relay_url=relay_url,
    )
    atomic_write_regular_file(target, content.encode("utf-8"), mode=0o600)
    return {
        "ok": True,
        "platform": platform_name.strip().lower(),
        "manifest_path": str(target),
        "requires_elevation": False,
    }


def detect_legacy_v1_artifacts(home_dir: Path | None = None) -> dict[str, Any]:
    """Detect legacy ChaosControl v1.0.0 systemd user units and relay data directory."""
    home = (home_dir or Path.home()).expanduser().resolve()
    unit_dir = home / ".config" / "systemd" / "user"
    found_units: list[str] = []
    found_unit_names: list[str] = []
    for unit_name in LEGACY_V1_SYSTEMD_UNITS:
        unit_path = unit_dir / unit_name
        if unit_path.exists() or unit_path.is_symlink():
            found_units.append(str(unit_path))
            found_unit_names.append(unit_name)

    legacy_relay_dir = home / ".local" / "share" / "chaos-control-relay"
    relay_dir_present = legacy_relay_dir.exists() or legacy_relay_dir.is_symlink()

    return {
        "detected": bool(found_units or relay_dir_present),
        "systemd_units": found_units,
        "unit_names": found_unit_names,
        "relay_dir": str(legacy_relay_dir) if relay_dir_present else None,
    }


def _invoke_systemctl(
    cmd: list[str],
    *,
    systemctl_runner: Callable[[list[str]], Any] | None,
) -> dict[str, Any]:
    if systemctl_runner is not None:
        res = systemctl_runner(cmd)
        rc = getattr(res, "returncode", 0) if res is not None else 0
        return {"cmd": cmd, "returncode": int(rc) if isinstance(rc, int) else 0}
    if shutil.which("systemctl") is None:
        return {"cmd": cmd, "returncode": None, "skipped": "systemctl_not_found"}
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return {
        "cmd": cmd,
        "returncode": proc.returncode,
        "stderr": (proc.stderr or "").strip(),
    }


def migrate_legacy_v1_artifacts(
    home_dir: Path | None = None,
    *,
    dry_run: bool = False,
    run_systemctl: bool = True,
    systemctl_runner: Callable[[list[str]], Any] | None = None,
) -> dict[str, Any]:
    """
    Disable/stop ONLY legacy v1.0.0 relay/tunnel units and remove their unit files plus
    ~/.local/share/chaos-control-relay/. Unconditionally preserves chaos-terminal.service,
    tmux, ~/.chaos-control/secrets, and ~/.config/chaos-control/.secrets/.
    """
    home = (home_dir or Path.home()).expanduser().resolve()
    detected = detect_legacy_v1_artifacts(home_dir=home)
    unit_dir = home / ".config" / "systemd" / "user"

    removed_units: list[str] = []
    systemctl_calls: list[dict[str, Any]] = []

    for unit_name in LEGACY_V1_SYSTEMD_UNITS:
        # Strict allowlist guard: never operate on chaos-terminal.service or any other unit.
        assert unit_name in LEGACY_V1_SYSTEMD_UNITS
        unit_path = unit_dir / unit_name
        if not (unit_path.exists() or unit_path.is_symlink()):
            continue
        if not dry_run:
            if run_systemctl:
                systemctl_calls.append(
                    _invoke_systemctl(
                        ["systemctl", "--user", "stop", unit_name],
                        systemctl_runner=systemctl_runner,
                    )
                )
                systemctl_calls.append(
                    _invoke_systemctl(
                        ["systemctl", "--user", "disable", unit_name],
                        systemctl_runner=systemctl_runner,
                    )
                )
            unit_path.unlink()
        removed_units.append(str(unit_path))

    daemon_reloaded = False
    if removed_units and run_systemctl and not dry_run:
        systemctl_calls.append(
            _invoke_systemctl(
                ["systemctl", "--user", "daemon-reload"],
                systemctl_runner=systemctl_runner,
            )
        )
        daemon_reloaded = True

    legacy_relay_dir = home / ".local" / "share" / "chaos-control-relay"
    removed_relay_dir: str | None = None
    if legacy_relay_dir.exists() or legacy_relay_dir.is_symlink():
        if legacy_relay_dir.name != "chaos-control-relay":
            raise ValueError(f"Refusing to remove unexpected directory: {legacy_relay_dir}")
        if not dry_run:
            if legacy_relay_dir.is_symlink() or not legacy_relay_dir.is_dir():
                legacy_relay_dir.unlink(missing_ok=True)
            else:
                shutil.rmtree(legacy_relay_dir)
        removed_relay_dir = str(legacy_relay_dir)

    return {
        "ok": True,
        "dry_run": bool(dry_run),
        "detected": detected["detected"],
        "removed_units": removed_units,
        "removed_relay_dir": removed_relay_dir,
        "daemon_reloaded": daemon_reloaded,
        "systemctl_calls": systemctl_calls,
    }
