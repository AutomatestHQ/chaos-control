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
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

_X11_DISPLAY_RE = re.compile(r"^:[0-9]+(?:\.[0-9]+)?$")
_DNS_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_ALLOWED_TUNNEL_TOKEN_MODES = frozenset({0o600, 0o400})

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import validate_nickname  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from core.version_resolver import resolve_runtime_version  # noqa: E402

LEGACY_V1_SYSTEMD_UNITS: tuple[str, ...] = (
    "chaos-control.service",
    "chaos-control-relay.service",
    "chaos-control-tunnel.service",
)
V4_MANAGED_UNIT_MARKER = "# X-ChaosControl-Managed: v4"
_V4_MANAGED_RELAY_UNITS: frozenset[str] = frozenset({
    "chaos-control-relay.service",
    "chaos-control-tunnel.service",
})


def _ephemeral_temp_roots() -> tuple[Path, ...]:
    roots: list[Path] = []
    candidates: list[str] = [tempfile.gettempdir()]
    env_tmp = str(os.environ.get("TMPDIR") or "").strip()
    if env_tmp:
        candidates.append(env_tmp)
    if os.name == "posix":
        candidates.extend(["/tmp", "/var/tmp", "/private/tmp"])
    seen: set[Path] = set()
    for raw in candidates:
        try:
            resolved = Path(raw).expanduser().resolve()
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return tuple(roots)


def _is_ephemeral_temp_path(path: str | Path) -> bool:
    try:
        resolved = Path(path).expanduser().resolve()
    except OSError:
        resolved = Path(path)
    for root in _ephemeral_temp_roots():
        if resolved == root or root in resolved.parents:
            return True
    return False


def _real_live_systemd_user_dir() -> Path:
    override = str(os.environ.get("CHAOS_LIVE_SYSTEMD_USER_DIR") or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    real_home = Path.home().expanduser().resolve()
    if os.name == "posix":
        try:
            import pwd

            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
            if pw_dir:
                real_home = Path(pw_dir).resolve()
        except (ImportError, KeyError, OSError):
            pass
    return real_home / ".config" / "systemd" / "user"


def _systemd_user_unit_dir(home_dir: Path | None = None) -> Path:
    if home_dir is not None:
        return home_dir.expanduser().resolve() / ".config" / "systemd" / "user"
    if os.name == "posix":
        xdg = str(os.environ.get("XDG_CONFIG_HOME") or "").strip()
        if xdg:
            xdg_path = Path(xdg).expanduser()
            if xdg_path.is_absolute():
                return xdg_path.resolve() / "systemd" / "user"
    return Path.home().expanduser().resolve() / ".config" / "systemd" / "user"


def _is_within_dir(target: Path, parent: Path) -> bool:
    try:
        rt = target.expanduser().resolve()
        rp = parent.expanduser().resolve()
    except OSError:
        rt = target
        rp = parent
    return rt == rp or rp in rt.parents


def _assert_systemd_unit_path_safe(target_path: Path) -> None:
    """Fail closed during test runs if any systemd write resolves inside the live user unit dir (#461)."""
    forbid_live = (
        os.environ.get("CHAOS_TEST_FORBID_LIVE_SYSTEMD", "").strip() == "1"
        or bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )
    if not forbid_live:
        return
    live_dir = _real_live_systemd_user_dir()
    if _is_within_dir(target_path, live_dir):
        raise PermissionError(
            "LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST: refusing to access live systemd user "
            f"directory {live_dir} via {target_path}"
        )


def is_v4_managed_systemd_unit(unit_path: Path) -> bool:
    """Return True iff unit_path is a regular non-symlink file carrying the v4 managed marker."""
    try:
        if unit_path.is_symlink() or not unit_path.is_file():
            return False
        raw = read_regular_file(unit_path, limit=65_536)
        if raw is None:
            return False
        text = raw.decode("utf-8", errors="ignore")
        return any(line.strip() == V4_MANAGED_UNIT_MARKER for line in text.splitlines())
    except (OSError, ValueError):
        return False


def render_local_relay_service_manifest(
    *,
    env_file: str | Path,
    port: int = 10000,
    python_executable: str | None = None,
    relay_script: str | Path | None = None,
    minimal_healthz: bool = True,
) -> str:
    """Render v4-managed loopback-only chaos-control-relay.service with secret in EnvironmentFile."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("port must be between 1 and 65535")
    py_exe = _validate_systemd_token(
        python_executable if python_executable is not None else (sys.executable or "python3"),
        "python_executable",
    )
    relay_py = _validate_systemd_token(
        str(Path(relay_script).resolve())
        if relay_script is not None
        else str((REPO_ROOT / "relay-server" / "chaos_control_relay.py").resolve()),
        "relay_script",
    )
    env_path = _validate_systemd_token(str(Path(env_file).expanduser().resolve()), "env_file")
    if any(ch.isspace() for ch in env_path):
        raise ValueError("env_file path must not contain whitespace for systemd EnvironmentFile=")
    hz_flag = " --minimal-healthz" if minimal_healthz else ""
    return (
        f"{V4_MANAGED_UNIT_MARKER}\n"
        "[Unit]\n"
        "Description=Chaos Control v4 Local Loopback Relay\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"EnvironmentFile={env_path}\n"
        f'ExecStart="{py_exe}" "{relay_py}" --host 127.0.0.1 --port {port}{hz_flag}\n'
        "MemoryHigh=256M\n"
        "MemoryMax=512M\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def render_tunnel_service_manifest(
    *,
    secrets_dir: str | Path,
    port: int = 10000,
    mode: str = "quick",
    hostname: str = "",
    token_file: str | Path | None = None,
    python_executable: str | None = None,
    tunnel_script: str | Path | None = None,
    cloudflared_bin: str = "cloudflared",
    allow_quick_fallback: bool = False,
) -> str:
    """Render v4-managed chaos-control-tunnel.service (quick default or named with --token-file)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("port must be between 1 and 65535")
    norm_mode = str(mode or "quick").strip().lower()
    if norm_mode not in ("quick", "named"):
        raise ValueError(f"Unsupported tunnel mode: {mode!r}")
    py_exe = _validate_systemd_token(
        python_executable if python_executable is not None else (sys.executable or "python3"),
        "python_executable",
    )
    tun_py = _validate_systemd_token(
        str(Path(tunnel_script).resolve())
        if tunnel_script is not None
        else str((REPO_ROOT / "scripts" / "chaos_control_tunnel.py").resolve()),
        "tunnel_script",
    )
    sec_dir = _validate_systemd_token(str(Path(secrets_dir).expanduser().resolve()), "secrets_dir")
    cf_bin = _validate_systemd_token(str(cloudflared_bin or "cloudflared").strip(), "cloudflared_bin")

    extra_args = ""
    if norm_mode == "named":
        clean_host = _validate_systemd_token(str(hostname or "").strip().lower().rstrip("."), "hostname")
        if not clean_host or not _DNS_HOSTNAME_RE.fullmatch(clean_host):
            raise ValueError("hostname must be a valid bare DNS hostname when mode='named'")
        if not token_file:
            raise ValueError("token_file is required when mode='named'")
        clean_tf = _validate_systemd_token(str(Path(token_file).expanduser().resolve()), "token_file")
        extra_args = f' --hostname "{clean_host}" --token-file "{clean_tf}"'
        if allow_quick_fallback:
            extra_args += " --allow-quick-fallback"

    return (
        f"{V4_MANAGED_UNIT_MARKER}\n"
        "[Unit]\n"
        "Description=Chaos Control v4 Cloudflare Tunnel and CCB1 Beacon Publisher\n"
        "After=network-online.target chaos-control-relay.service\n"
        "Wants=chaos-control-relay.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        "KillMode=process\n"
        f'ExecStart="{py_exe}" "{tun_py}" --secrets-dir "{sec_dir}" --port {port} '
        f'--mode {norm_mode} --cloudflared-bin "{cf_bin}"{extra_args}\n'
        "MemoryHigh=128M\n"
        "MemoryMax=256M\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _verify_named_tunnel_token_file(token_file: str | Path) -> Path:
    """Fail-closed 0600/0400 regular non-symlink check for named tunnel token file (#437)."""
    cand = Path(str(token_file or "").strip()).expanduser()
    try:
        st = os.lstat(cand)
    except OSError as exc:
        raise ValueError("Named tunnel token_file does not exist or cannot be stat'd") from exc
    if stat.S_ISLNK(st.st_mode) or cand.is_symlink():
        raise PermissionError("Refusing symlink named tunnel token_file")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("Named tunnel token_file must be a regular file")
    if os.name == "posix":
        if st.st_uid != os.getuid():
            raise PermissionError("Named tunnel token_file must be owned by current uid")
        mode = stat.S_IMODE(st.st_mode)
        if mode not in _ALLOWED_TUNNEL_TOKEN_MODES:
            raise PermissionError(
                f"Named tunnel token_file permissions too permissive (got {oct(mode)}, require 0o600 or 0o400)"
            )
    if st.st_size <= 0:
        raise ValueError("Named tunnel token_file must not be empty")
    return cand.resolve()


def write_workstation_relay_services(
    *,
    secrets_dir: str | Path,
    relay_secret: str,
    port: int = 10000,
    mode: str = "quick",
    hostname: str = "",
    token_file: str | Path | None = None,
    unit_dir: str | Path | None = None,
    env_file_path: str | Path | None = None,
    python_executable: str | None = None,
    cloudflared_bin: str = "cloudflared",
    minimal_healthz: bool = True,
    enable_service: bool = False,
    run_systemctl: bool = True,
    systemctl_runner: Callable[[list[str]], Any] | None = None,
    validate_token_file: bool = True,
    allow_quick_fallback: bool = False,
) -> dict[str, Any]:
    """Write 0600 relay env file and v4-managed relay/tunnel systemd user unit files."""
    clean_secret = _validate_no_ctrl(relay_secret or "", "relay_secret")
    if len(clean_secret) < 32:
        raise ValueError("relay_secret must be at least 32 characters")
    for ch in clean_secret:
        if ch.isspace() or ch in ('"', "'", "\\", "%", "$"):
            raise ValueError(f"relay_secret contains forbidden character {ch!r}")

    norm_mode = str(mode or "quick").strip().lower()
    if norm_mode == "named" and validate_token_file:
        _verify_named_tunnel_token_file(token_file or "")

    sec_dir = Path(secrets_dir).expanduser().resolve()
    sec_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    target_env = (
        Path(env_file_path).expanduser().resolve()
        if env_file_path is not None
        else (sec_dir / "workstation_relay.env")
    )
    target_unit_dir = (
        Path(unit_dir).expanduser().resolve()
        if unit_dir is not None
        else _systemd_user_unit_dir()
    )
    _assert_systemd_unit_path_safe(target_unit_dir)
    target_unit_dir.mkdir(parents=True, exist_ok=True)

    atomic_write_regular_file(
        target_env,
        f"CHAOS_CONTROL_SECRET={clean_secret}\n".encode("utf-8"),
        mode=0o600,
    )
    relay_unit_text = render_local_relay_service_manifest(
        env_file=target_env,
        port=port,
        python_executable=python_executable,
        minimal_healthz=minimal_healthz,
    )
    tunnel_unit_text = render_tunnel_service_manifest(
        secrets_dir=sec_dir,
        port=port,
        mode=mode,
        hostname=hostname,
        token_file=token_file,
        python_executable=python_executable,
        cloudflared_bin=cloudflared_bin,
        allow_quick_fallback=allow_quick_fallback,
    )
    relay_unit_path = target_unit_dir / "chaos-control-relay.service"
    tunnel_unit_path = target_unit_dir / "chaos-control-tunnel.service"
    atomic_write_regular_file(relay_unit_path, relay_unit_text.encode("utf-8"), mode=0o600)
    atomic_write_regular_file(tunnel_unit_path, tunnel_unit_text.encode("utf-8"), mode=0o600)
    systemctl_calls: list[dict[str, Any]] = []
    relay_service_enabled = False
    skip_sc = os.environ.get("CHAOS_SKIP_SYSTEMCTL", "").strip() == "1"
    if enable_service and run_systemctl and not skip_sc:
        systemctl_calls.append(
            _invoke_systemctl(["systemctl", "--user", "daemon-reload"], systemctl_runner=systemctl_runner)
        )
        en_res = _invoke_systemctl(
            ["systemctl", "--user", "enable", "chaos-control-relay.service"],
            systemctl_runner=systemctl_runner,
        )
        systemctl_calls.append(en_res)
        relay_service_enabled = en_res.get("returncode") == 0
    return {
        "ok": True,
        "env_file": str(target_env),
        "relay_unit_path": str(relay_unit_path),
        "tunnel_unit_path": str(tunnel_unit_path),
        "local_relay_url": f"http://127.0.0.1:{port}",
        "mode": str(mode or "quick").strip().lower(),
        "relay_service_enabled": relay_service_enabled,
        "systemctl_calls": systemctl_calls,
    }


def enable_workstation_relay_service(
    *,
    home_dir: Path | None = None,
    run_systemctl: bool = True,
    systemctl_runner: Callable[[list[str]], Any] | None = None,
) -> dict[str, Any]:
    """Explicitly enable v4-managed chaos-control-relay.service under systemd --user (#451)."""
    unit_dir = _systemd_user_unit_dir(home_dir)
    _assert_systemd_unit_path_safe(unit_dir)
    relay_unit = unit_dir / "chaos-control-relay.service"
    if not is_v4_managed_systemd_unit(relay_unit):
        return {
            "ok": True,
            "skipped": True,
            "reason": "relay_unit_absent_or_unmanaged",
            "unit_path": str(relay_unit),
            "enabled": False,
            "systemctl_calls": [],
        }
    calls: list[dict[str, Any]] = []
    enabled = False
    skip_sc = os.environ.get("CHAOS_SKIP_SYSTEMCTL", "").strip() == "1"
    if run_systemctl and not skip_sc:
        calls.append(_invoke_systemctl(["systemctl", "--user", "daemon-reload"], systemctl_runner=systemctl_runner))
        en_res = _invoke_systemctl(
            ["systemctl", "--user", "enable", "chaos-control-relay.service"],
            systemctl_runner=systemctl_runner,
        )
        calls.append(en_res)
        enabled = en_res.get("returncode") == 0
    return {
        "ok": True,
        "skipped": not (run_systemctl and not skip_sc),
        "unit_path": str(relay_unit),
        "enabled": enabled,
        "systemctl_calls": calls,
    }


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


def default_daemon_venv_python(install_home: Path | None = None) -> Path:
    base = (install_home or (Path.home() / ".local" / "share" / "chaos-control")).expanduser().resolve()
    return base / "venv" / "bin" / "python3"


def _python_has_compiled_cryptography(python_exe: str) -> bool:
    try:
        proc = subprocess.run(
            [
                python_exe,
                "-c",
                "import cryptography; from cryptography.hazmat.primitives.asymmetric import ec; "
                "from cryptography.hazmat.primitives.ciphers.aead import AESGCM; print('ok')",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _python_has_gi(python_exe: str) -> bool:
    try:
        proc = subprocess.run(
            [
                python_exe,
                "-I",
                "-c",
                "import gi; gi.require_version('Atspi', '2.0'); from gi.repository import Atspi; print('ok')",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def provision_daemon_venv(
    venv_dir: Path,
    *,
    base_python: str | None = None,
    allow_pip: bool = True,
) -> dict[str, Any]:
    """Create or verify a dedicated daemon venv with compiled `cryptography`."""
    target = Path(venv_dir).expanduser().resolve()
    venv_py = target / "bin" / "python3"
    if venv_py.is_file() and _python_has_compiled_cryptography(str(venv_py)):
        return {
            "ok": True,
            "venv_dir": str(target),
            "python": str(venv_py),
            "compiled_cryptography": True,
            "gi_available": _python_has_gi(str(venv_py)) if sys.platform.startswith("linux") else False,
            "reused": True,
        }

    chosen_py = base_python
    use_system_site = False
    if chosen_py is None:
        sys_py = "/usr/bin/python3"
        if Path(sys_py).is_file() and _python_has_compiled_cryptography(sys_py):
            chosen_py = sys_py
            use_system_site = True
        else:
            chosen_py = sys.executable or shutil.which("python3") or "python3"
            if _python_has_compiled_cryptography(chosen_py):
                use_system_site = True
    else:
        if _python_has_compiled_cryptography(chosen_py):
            use_system_site = True

    sub_env = dict(os.environ)
    sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
    sub_env["PIP_NO_COMPILE"] = "1"
    cmd = [chosen_py, "-m", "venv"]
    if use_system_site:
        cmd.extend(["--system-site-packages", "--without-pip"])
    cmd.append(str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(cmd, env=sub_env, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        return {
            "ok": False,
            "venv_dir": str(target),
            "python": str(venv_py),
            "compiled_cryptography": False,
            "gi_available": False,
            "error_code": "VENV_CREATE_FAILED",
            "error": (proc.stderr or proc.stdout or "").strip()[:300],
        }

    if not _python_has_compiled_cryptography(str(venv_py)) and allow_pip:
        pip_proc = subprocess.run(
            [str(venv_py), "-m", "pip", "install", "--quiet", "--no-compile", "cryptography"],
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if pip_proc.returncode != 0:
            return {
                "ok": False,
                "venv_dir": str(target),
                "python": str(venv_py),
                "compiled_cryptography": False,
                "gi_available": False,
                "error_code": "CRYPTOGRAPHY_INSTALL_FAILED",
                "error": (pip_proc.stderr or pip_proc.stdout or "").strip()[:300],
            }

    has_crypto = _python_has_compiled_cryptography(str(venv_py))
    return {
        "ok": bool(has_crypto),
        "venv_dir": str(target),
        "python": str(venv_py),
        "compiled_cryptography": bool(has_crypto),
        "gi_available": _python_has_gi(str(venv_py)) if sys.platform.startswith("linux") else False,
        "system_site_packages": use_system_site,
        "reused": False,
        **({} if has_crypto else {"error_code": "CRYPTOGRAPHY_IMPORT_FAILED"}),
    }


def _detect_safe_x11_env(
    display: str | None = None,
    xauthority: str | None = None,
) -> tuple[str | None, str | None]:
    """Validate explicit or auto-detected X11 DISPLAY / XAUTHORITY for systemd Environment= lines."""
    resolved_display: str | None = None
    if display is not None:
        clean_d = _validate_systemd_token(display.strip(), "display")
        if clean_d:
            if not _X11_DISPLAY_RE.fullmatch(clean_d):
                raise ValueError(f"display must match :N or :N.M: {clean_d!r}")
            resolved_display = clean_d
    else:
        env_d = str(os.environ.get("DISPLAY") or "").strip()
        if env_d and _X11_DISPLAY_RE.fullmatch(env_d):
            try:
                resolved_display = _validate_systemd_token(env_d, "display")
            except ValueError:
                resolved_display = None

    resolved_xauth: str | None = None
    if xauthority is not None:
        clean_x = _validate_systemd_token(xauthority.strip(), "xauthority")
        if clean_x:
            cand_x = Path(clean_x)
            try:
                st_x = os.lstat(cand_x)
            except FileNotFoundError:
                st_x = None
            if st_x is not None:
                if stat.S_ISLNK(st_x.st_mode) or cand_x.is_symlink():
                    raise ValueError(f"xauthority must not be a symlink: {clean_x!r}")
                if not stat.S_ISREG(st_x.st_mode):
                    raise ValueError(f"xauthority must be a regular file: {clean_x!r}")
            resolved_xauth = clean_x
    elif resolved_display is not None:
        env_x = str(os.environ.get("XAUTHORITY") or "").strip()
        if env_x:
            try:
                cand = Path(env_x)
                if cand.is_file() and not cand.is_symlink():
                    resolved_xauth = _validate_systemd_token(str(cand), "xauthority")
            except (OSError, ValueError):
                resolved_xauth = None
        if resolved_xauth is None:
            default_x = Path.home() / ".Xauthority"
            try:
                if default_x.is_file() and not default_x.is_symlink():
                    resolved_xauth = _validate_systemd_token(str(default_x), "xauthority")
            except (OSError, ValueError):
                resolved_xauth = None
    return resolved_display, resolved_xauth


def default_service_manifest_path(platform_name: str, home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    plat = platform_name.strip().lower()
    if plat == "linux":
        return _systemd_user_unit_dir(home_dir) / "chaos-control-desktop.service"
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
    display: str | None = None,
    xauthority: str | None = None,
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
        safe_display, safe_xauth = _detect_safe_x11_env(display=display, xauthority=xauthority)
        env_lines: list[str] = []
        if safe_display:
            env_lines.append(f'Environment="DISPLAY={safe_display}"')
        if safe_xauth:
            env_lines.append(f'Environment="XAUTHORITY={safe_xauth}"')
        env_block = ("\n".join(env_lines) + "\n") if env_lines else ""
        return (
            "[Unit]\n"
            f"Description=ChaosControl v{display_version} Zero-Popup Standalone Desktop Agent\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"{env_block}"
            f'ExecStart="{py_exe}" "{daemon_py}" --nickname "{clean_nick}" '
            f'--secrets-dir "{sec_dir}" --workspace-root "{ws_root}"{relay_tail}\n'
            "MemoryHigh=512M\n"
            "MemoryMax=1G\n"
            "MemorySwapMax=256M\n"
            "OOMPolicy=kill\n"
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
    if platform_name.strip().lower() == "linux":
        _assert_systemd_unit_path_safe(target)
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


def _assert_live_systemctl_allowed(cmd: list[str]) -> None:
    """Fail closed if a test attempts to run real live systemctl --user without a mock or CHAOS_SKIP_SYSTEMCTL=1 (#461)."""
    forbid_live = (
        os.environ.get("CHAOS_TEST_FORBID_LIVE_SYSTEMD", "").strip() == "1"
        or bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )
    if forbid_live:
        raise PermissionError(
            "LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST: refusing to execute live "
            f"{' '.join(cmd)} during tests without mocked systemctl_runner or CHAOS_SKIP_SYSTEMCTL=1"
        )


def detect_legacy_v1_artifacts(home_dir: Path | None = None) -> dict[str, Any]:
    """Detect legacy ChaosControl v1.0.0 systemd user units and relay data directory."""
    home = (home_dir or Path.home()).expanduser().resolve()
    unit_dir = _systemd_user_unit_dir(home_dir)
    found_units: list[str] = []
    found_unit_names: list[str] = []
    for unit_name in LEGACY_V1_SYSTEMD_UNITS:
        unit_path = unit_dir / unit_name
        if unit_path.exists() or unit_path.is_symlink():
            if unit_name in _V4_MANAGED_RELAY_UNITS and is_v4_managed_systemd_unit(unit_path):
                continue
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
    if os.environ.get("CHAOS_SKIP_SYSTEMCTL", "").strip() == "1":
        return {"cmd": cmd, "returncode": 0, "skipped": "chaos_skip_systemctl"}
    _assert_live_systemctl_allowed(cmd)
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
    detected = detect_legacy_v1_artifacts(home_dir=home_dir)
    unit_dir = _systemd_user_unit_dir(home_dir)
    if not dry_run:
        _assert_systemd_unit_path_safe(unit_dir)
    skip_sc = os.environ.get("CHAOS_SKIP_SYSTEMCTL", "").strip() == "1"

    removed_units: list[str] = []
    systemctl_calls: list[dict[str, Any]] = []

    for unit_name in LEGACY_V1_SYSTEMD_UNITS:
        # Strict allowlist guard: never operate on chaos-terminal.service or any other unit.
        assert unit_name in LEGACY_V1_SYSTEMD_UNITS
        unit_path = unit_dir / unit_name
        if not (unit_path.exists() or unit_path.is_symlink()):
            continue
        if unit_name in _V4_MANAGED_RELAY_UNITS and is_v4_managed_systemd_unit(unit_path):
            continue
        if not dry_run:
            if run_systemctl and not skip_sc:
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
    if removed_units and run_systemctl and not skip_sc and not dry_run:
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


def refresh_systemd_user_unit(
    install_home: Path,
    *,
    home_dir: Path | None = None,
    run_systemctl: bool = True,
    systemctl_runner: Callable[[list[str]], Any] | None = None,
) -> dict[str, Any]:
    """Refresh an existing non-symlink chaos-control-desktop.service with CalVer, cgroup bounds, X11 env, and venv python."""
    dest = Path(install_home).expanduser().resolve()
    unit_dir = _systemd_user_unit_dir(home_dir)
    unit_path = unit_dir / "chaos-control-desktop.service"
    _assert_systemd_unit_path_safe(unit_path)
    if not unit_path.exists() or unit_path.is_symlink():
        return {"ok": True, "skipped": True, "reason": "unit_absent_or_symlink", "unit_path": str(unit_path)}

    display_version = str(
        resolve_runtime_version(
            repo_root=dest,
            release_meta_path=dest / "RELEASE_META.json",
        ).get("version")
        or APP_VERSION
    )
    venv_py = default_daemon_venv_python(dest)
    use_venv_py = str(venv_py) if (venv_py.is_file() and _python_has_compiled_cryptography(str(venv_py))) else ""
    if (
        (_is_ephemeral_temp_path(dest) or (use_venv_py and _is_ephemeral_temp_path(use_venv_py)))
        and _is_within_dir(unit_path, _real_live_systemd_user_dir())
        and os.environ.get("CHAOS_ALLOW_EPHEMERAL_UNIT_VENV", "").strip() != "1"
    ):
        raise ValueError(
            f"Refusing to refresh live systemd unit {unit_path} from ephemeral install/venv path: {use_venv_py or dest}"
        )
    safe_display, safe_xauth = _detect_safe_x11_env()

    raw_unit = read_regular_file(unit_path, limit=65_536)
    if raw_unit is None:
        return {"ok": True, "skipped": True, "reason": "unit_absent_or_symlink", "unit_path": str(unit_path)}
    lines = raw_unit.decode("utf-8").splitlines()
    out_lines: list[str] = []
    section = ""
    saw_desc = False
    saw_mem_high = False
    saw_mem_max = False
    saw_mem_swap_max = False
    saw_oom_policy = False
    saw_display = False
    saw_xauth = False

    def _flush_service_additions() -> None:
        nonlocal saw_mem_high, saw_mem_max, saw_mem_swap_max, saw_oom_policy, saw_display, saw_xauth
        if safe_display and not saw_display:
            out_lines.append(f'Environment="DISPLAY={safe_display}"')
            saw_display = True
        if safe_xauth and not saw_xauth:
            out_lines.append(f'Environment="XAUTHORITY={safe_xauth}"')
            saw_xauth = True
        if not saw_mem_high:
            out_lines.append("MemoryHigh=512M")
            saw_mem_high = True
        if not saw_mem_max:
            out_lines.append("MemoryMax=1G")
            saw_mem_max = True
        if not saw_mem_swap_max:
            out_lines.append("MemorySwapMax=256M")
            saw_mem_swap_max = True
        if not saw_oom_policy:
            out_lines.append("OOMPolicy=kill")
            saw_oom_policy = True

    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if section == "Service":
                _flush_service_additions()
            section = stripped[1:-1].strip()
            out_lines.append(raw_line)
            continue
        if section == "Unit" and stripped.startswith("Description="):
            out_lines.append(f"Description=ChaosControl v{display_version} Zero-Popup Standalone Desktop Agent")
            saw_desc = True
            continue
        if section == "Service":
            if stripped.startswith("MemoryHigh="):
                out_lines.append("MemoryHigh=512M")
                saw_mem_high = True
                continue
            if stripped.startswith("MemoryMax="):
                out_lines.append("MemoryMax=1G")
                saw_mem_max = True
                continue
            if stripped.startswith("MemorySwapMax="):
                out_lines.append("MemorySwapMax=256M")
                saw_mem_swap_max = True
                continue
            if stripped.startswith("OOMPolicy="):
                out_lines.append("OOMPolicy=kill")
                saw_oom_policy = True
                continue
            if safe_display and re.fullmatch(r'Environment="?DISPLAY=[^"]*"?', stripped):
                out_lines.append(f'Environment="DISPLAY={safe_display}"')
                saw_display = True
                continue
            if safe_xauth and re.fullmatch(r'Environment="?XAUTHORITY=[^"]*"?', stripped):
                out_lines.append(f'Environment="XAUTHORITY={safe_xauth}"')
                saw_xauth = True
                continue
            if use_venv_py and stripped.startswith("ExecStart="):
                _validate_systemd_token(use_venv_py, "python_executable")
                m_q = re.match(r'^ExecStart="[^"]+"(\s+.*)?$', stripped)
                m_u = re.match(r'^ExecStart=(?:\\.|[^\s"])+(\s+.*)?$', stripped)
                if m_q:
                    out_lines.append(f'ExecStart="{use_venv_py}"{m_q.group(1) or ""}')
                elif m_u:
                    out_lines.append(f'ExecStart="{use_venv_py}"{m_u.group(1) or ""}')
                else:
                    out_lines.append(raw_line)
                continue
        out_lines.append(raw_line)

    if section == "Service":
        _flush_service_additions()
    if not saw_desc and out_lines:
        out_lines.insert(1, f"Description=ChaosControl v{display_version} Zero-Popup Standalone Desktop Agent")

    updated_text = "\n".join(out_lines) + "\n"
    atomic_write_regular_file(unit_path, updated_text.encode("utf-8"), mode=0o600)

    calls: list[dict[str, Any]] = []
    relay_service_enabled = False
    skip_sc = os.environ.get("CHAOS_SKIP_SYSTEMCTL", "").strip() == "1"
    if run_systemctl and not skip_sc:
        calls.append(_invoke_systemctl(["systemctl", "--user", "daemon-reload"], systemctl_runner=systemctl_runner))
        relay_unit_path = unit_dir / "chaos-control-relay.service"
        if is_v4_managed_systemd_unit(relay_unit_path):
            en_relay = _invoke_systemctl(
                ["systemctl", "--user", "enable", "chaos-control-relay.service"],
                systemctl_runner=systemctl_runner,
            )
            calls.append(en_relay)
            relay_service_enabled = en_relay.get("returncode") == 0
        is_act = _invoke_systemctl(
            ["systemctl", "--user", "is-active", "--quiet", "chaos-control-desktop.service"],
            systemctl_runner=systemctl_runner,
        )
        calls.append(is_act)
        if is_act.get("returncode") == 0:
            calls.append(
                _invoke_systemctl(
                    ["systemctl", "--user", "try-restart", "chaos-control-desktop.service"],
                    systemctl_runner=systemctl_runner,
                )
            )
    return {
        "ok": True,
        "skipped": False,
        "unit_path": str(unit_path),
        "version": display_version,
        "venv_python": use_venv_py or None,
        "display": safe_display,
        "xauthority": safe_xauth,
        "relay_service_enabled": relay_service_enabled,
        "systemctl_calls": calls,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    ap = argparse.ArgumentParser(description="ChaosControl desktop service installer helpers")
    ap.add_argument("--provision-venv", action="store_true", help="Provision/verify dedicated daemon venv")
    ap.add_argument("--refresh-installed-unit", action="store_true", help="Refresh existing systemd user unit")
    ap.add_argument("--enable-relay-unit", action="store_true", help="Explicitly enable v4-managed chaos-control-relay.service")
    ap.add_argument("--install-home", default=str(Path.home() / ".local" / "share" / "chaos-control"))
    ap.add_argument("--no-pip", action="store_true", help="Skip pip install fallback during venv provisioning")
    args = ap.parse_args(argv)
    out: dict[str, Any] = {"ok": True}
    if args.provision_venv:
        dest = Path(args.install_home).expanduser().resolve()
        out["venv"] = provision_daemon_venv(dest / "venv", allow_pip=not args.no_pip)
    if args.refresh_installed_unit:
        out["unit_refresh"] = refresh_systemd_user_unit(Path(args.install_home))
    if args.enable_relay_unit:
        out["relay_enable"] = enable_workstation_relay_service()
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
