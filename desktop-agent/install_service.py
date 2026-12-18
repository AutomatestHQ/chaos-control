#!/usr/bin/env python3
"""
install_service.py - Least-Privilege User-Level Background Service Installer for ChaosControl v3.1.0.

Generates zero-root / zero-UAC user service manifests across:
  - Linux   (`systemd --user`: `~/.config/systemd/user/chaos-control-desktop.service`)
  - Windows (Task Scheduler XML: `<RunLevel>LeastPrivilege</RunLevel>`, zero UAC prompts)
  - macOS   (`LaunchAgent` `.plist`: `~/Library/LaunchAgents/org.automatest.chaoscontrol.desktop.plist`)
"""

from __future__ import annotations

import html
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import validate_nickname  # noqa: E402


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
    plat = (platform_name or "").strip().lower()
    clean_nick = validate_nickname(nickname)
    py_exe = python_executable or sys.executable or "python3"
    daemon_py = str(
        Path(daemon_script).resolve()
        if daemon_script is not None
        else (REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py").resolve()
    )
    sec_dir = str(Path(secrets_dir).expanduser().resolve())
    ws_root = str(Path(workspace_root).expanduser().resolve())
    clean_relay = (relay_url or "").strip()
    relay_tail = f' --relay-url "{clean_relay}"' if clean_relay else ""

    if plat == "linux":
        return (
            "[Unit]\n"
            "Description=ChaosControl v3.1.0 Zero-Popup Standalone Desktop Agent\n"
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
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(target, 0o600)
    return {
        "ok": True,
        "platform": platform_name.strip().lower(),
        "manifest_path": str(target),
        "requires_elevation": False,
    }
