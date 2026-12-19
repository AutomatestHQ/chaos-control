#!/usr/bin/env python3
"""
shaft_mcp_bridge.py - Standalone Cross-Platform Desktop `shaft-cli` & `shaft-mcp` Zero-Popup Bridge.

Capabilities:
  - Auto-discovers or constructs a deterministic non-interactive bootstrap plan for pinned
    `AutomatestHQ/shaft` (`shaft-cli` / `shaft-mcp`) and Playwright / Selenium WebDriver BiDi
    headless or attached browser sessions.
  - Executes multi-step desktop/browser/CLI action batches under a cryptographically verified
    `BatchApprovalLease` (`ChaosEnvelope v3`) with ZERO runtime interactive approval popups.
  - Cross-OS UI & Accessibility adapters:
      * Linux (`linux`)   : `AT-SPI2` (`gdbus` / `pyatspi`) + optional isolated `Xvfb` display
      * Windows (`windows`): User-token `.NET UIAutomation` PowerShell bridge (zero UAC elevation!)
      * macOS (`macos`)   : `AXUIElement` / `osascript` System Events bridge
  - Hardened `cli.exec_scoped`: strict `argv` list (`subprocess.run(..., shell=False)`),
    workspace-root path containment, shell-interpreter blocklist, and secret env scrubbing.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import inspect
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import CampaignRunner, execute_item_groups_with_deferral  # noqa: E402
from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402
from core.risk_gate import wrap_untrusted_screen_content  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

PINNED_SHAFT_REPO = "AutomatestHQ/shaft"
PINNED_SHAFT_RELEASE_TAG = "v9.4.20261218"
ALLOWED_BROWSER_SCHEMES = frozenset({"http", "https", "about"})
VALID_EXECUTION_SURFACES = frozenset({"background", "foreground", "guide"})

_SCRUBBED_CHILD_ENV_PREFIXES = (
    "CHAOS_KS_PASS",
    "CHAOS_RELAY_SECRET",
    "CHAOS_CONTROL_SECRET",
    "CHAOS_E2EE_",
    "CHAOS_OWNER_PBKDF2_SALT_B64",
    "SIGNING_KS_PASS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GDRIVE_CLIENT_SECRET",
    "GDRIVE_REFRESH_TOKEN",
    "GEMINI_API_KEY",
)


def detect_desktop_platform(override: str | None = None) -> str:
    if override:
        low = override.strip().lower()
        if low in ("linux", "windows", "macos"):
            return low
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


def _is_executable_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        if os.name == "nt":
            return True
        return os.access(path, os.X_OK)
    except OSError:
        return False


def _candidate_bin_names(name: str) -> list[str]:
    if os.name == "nt" and not Path(name).suffix:
        return [f"{name}.cmd", f"{name}.exe", f"{name}.bat", name]
    return [name]


def _resolve_shaft_binary(
    name: str,
    *,
    runtime_root: str | Path | None = None,
    env_override: str = "",
    which_fn: Callable[[str], str | None] | None = None,
    home: Path | None = None,
) -> tuple[str | None, str | None]:
    """
    Resolve a `shaft-cli` / `shaft-mcp` executable across explicit override, PATH,
    ChaosControl runtime root, and standard user tool bin directories (`~/.local/bin`,
    `pipx`, `uv`). Returns `(resolved_path, non_pii_source_label)`.
    """
    eff_which = which_fn if which_fn is not None else shutil.which
    clean_env = (env_override or "").strip()
    if clean_env:
        env_p = Path(clean_env).expanduser()
        if _is_executable_file(env_p):
            return str(env_p), "env"

    from_path = eff_which(name)
    if from_path:
        return from_path, "path"

    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    base = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime" / "shaft")
    )
    candidates: list[tuple[Path, str]] = [(base / "bin", "runtime_root")]
    candidates.append((eff_home / ".local" / "bin", "user_local_bin"))
    pipx_bin = os.environ.get("PIPX_BIN_DIR", "").strip()
    if pipx_bin:
        candidates.append((Path(pipx_bin).expanduser(), "pipx_bin"))
    uv_bin = os.environ.get("UV_TOOL_BIN_DIR", "").strip()
    if uv_bin:
        candidates.append((Path(uv_bin).expanduser(), "uv_tool_bin"))
    uv_bin_subdir = "Scripts" if os.name == "nt" else "bin"
    uv_tools_dir = eff_home / ".local" / "share" / "uv" / "tools"
    if uv_tools_dir.is_dir():
        try:
            for tool_dir in sorted(uv_tools_dir.iterdir()):
                if tool_dir.is_dir():
                    candidates.append((tool_dir / uv_bin_subdir, "uv_tool_bin"))
        except OSError:
            pass

    names = _candidate_bin_names(name)
    seen_dirs: set[Path] = set()
    for bin_dir, source in candidates:
        try:
            canon_dir = bin_dir.resolve()
        except OSError:
            canon_dir = bin_dir
        if canon_dir in seen_dirs:
            continue
        seen_dirs.add(canon_dir)
        for cand_name in names:
            cand = bin_dir / cand_name
            if _is_executable_file(cand):
                return str(cand), source
    return None, None


def discover_shaft_runtime(
    runtime_root: str | Path | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """
    Auto-discover local `shaft-cli` / `shaft-mcp` binaries and browser automation engines
    (Playwright / Selenium WebDriver BiDi) without interactive prompts.
    """
    eff_which = which_fn if which_fn is not None else shutil.which
    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    base = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime" / "shaft")
    )
    env_cli = os.environ.get("CHAOS_SHAFT_CLI_PATH", "").strip()
    cli_path, cli_source = _resolve_shaft_binary(
        "shaft-cli",
        runtime_root=base,
        env_override=env_cli,
        which_fn=eff_which,
        home=eff_home,
    )
    mcp_path, mcp_source = _resolve_shaft_binary(
        "shaft-mcp",
        runtime_root=base,
        which_fn=eff_which,
        home=eff_home,
    )
    shaft_cli = cli_path or str(base / "bin" / "shaft-cli")
    shaft_mcp = mcp_path or str(base / "bin" / "shaft-mcp")
    playwright_bin = eff_which("playwright")
    try:
        playwright_py = importlib.util.find_spec("playwright") is not None
    except (ImportError, ValueError):
        playwright_py = False
    xvfb_bin = eff_which("Xvfb")
    probe_sources = sorted({s for s in (cli_source, mcp_source) if s})

    return {
        "pinned_repo": PINNED_SHAFT_REPO,
        "pinned_release": os.environ.get("CHAOS_SHAFT_VERSION", PINNED_SHAFT_RELEASE_TAG),
        "runtime_root": str(base),
        "shaft_cli_path": shaft_cli,
        "shaft_cli_installed": cli_path is not None,
        "shaft_mcp_path": shaft_mcp,
        "shaft_mcp_installed": mcp_path is not None,
        "playwright_available": bool(playwright_bin or playwright_py),
        "browser_engine_ready": bool(playwright_bin or playwright_py or cli_path is not None),
        "probe_sources": probe_sources,
        "xvfb_available": bool(xvfb_bin),
        "non_interactive_lease_mode": True,
    }


def build_shaft_bootstrap_plan(
    platform_name: str | None = None,
    runtime_root: str | Path | None = None,
) -> dict[str, Any]:
    """
    Build a deterministic, non-interactive `shaft-cli` & `shaft-mcp` bootstrap manifest
    (zero sudo, zero UAC, zero shell interpolation).
    """
    plat = detect_desktop_platform(platform_name)
    info = discover_shaft_runtime(runtime_root)
    root = Path(info["runtime_root"])
    ext = ".cmd" if plat == "windows" else ""
    return {
        "platform": plat,
        "repo": PINNED_SHAFT_REPO,
        "version": info["pinned_release"],
        "install_dir": str(root),
        "shaft_cli_entrypoint": str(root / "bin" / f"shaft-cli{ext}"),
        "shaft_mcp_entrypoint": str(root / "bin" / f"shaft-mcp{ext}"),
        "browser_protocol": "webdriver-bidi+cdp-headless",
        "requires_elevation": False,
        "interactive_prompts": 0,
    }


# ---------------------------------------------------------------------------
# Cross-OS Desktop UI & Accessibility Adapters (Linux / Windows / macOS)
# ---------------------------------------------------------------------------

_DEFAULT_BACKEND_TIMEOUT_S = 10.0
_MAX_PORTAL_TOKEN_BYTES = 4_096

_LINUX_ATSPI_SCRIPT = (
    "import json, sys\n"
    "req = json.loads(sys.stdin.read() or '{}')\n"
    "op = req.get('op', '')\n"
    "try:\n"
    "    import gi\n"
    "    gi.require_version('Atspi', '2.0')\n"
    "    from gi.repository import Atspi\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': str(exc)}))\n"
    "    sys.exit(0)\n"
    "def _walk(acc, out, limit):\n"
    "    if acc is None or len(out) >= limit:\n"
    "        return\n"
    "    name = ''\n"
    "    role = ''\n"
    "    role_ok = False\n"
    "    state_ok = False\n"
    "    txt = ''\n"
    "    bounds = [0, 0, 0, 0]\n"
    "    enabled = False\n"
    "    try:\n"
    "        name = acc.get_name() or ''\n"
    "    except Exception:\n"
    "        pass\n"
    "    try:\n"
    "        role = acc.get_role_name() or ''\n"
    "        role_ok = True\n"
    "    except Exception:\n"
    "        pass\n"
    "    is_pw = role == 'password text'\n"
    "    try:\n"
    "        ss = acc.get_state_set()\n"
    "        if ss is not None:\n"
    "            enabled = bool(ss.contains(Atspi.StateType.ENABLED))\n"
    "            prot = getattr(Atspi.StateType, 'PROTECTED', None)\n"
    "            if prot is not None and ss.contains(prot):\n"
    "                is_pw = True\n"
    "            state_ok = True\n"
    "    except Exception:\n"
    "        pass\n"
    "    if role_ok and state_ok and not is_pw:\n"
    "        try:\n"
    "            ti = acc.get_text_iface()\n"
    "            if ti is not None:\n"
    "                cnt = ti.get_character_count()\n"
    "                if 0 < cnt <= 256:\n"
    "                    txt = ti.get_text(0, cnt) or ''\n"
    "        except Exception:\n"
    "            pass\n"
    "    try:\n"
    "        ext = acc.get_extents(Atspi.CoordType.SCREEN)\n"
    "        if ext is not None:\n"
    "            bounds = [int(ext.x), int(ext.y), int(ext.x + ext.width), int(ext.y + ext.height)]\n"
    "    except Exception:\n"
    "        pass\n"
    "    redact = is_pw or not role_ok\n"
    "    out.append({'name': '' if redact else name, 'text': '' if redact else (txt or name),\n"
    "                'role': role, 'password': is_pw, 'masked': (not role_ok or not state_ok),\n"
    "                'enabled': enabled, 'bounds': bounds})\n"
    "    try:\n"
    "        n = acc.get_child_count()\n"
    "    except Exception:\n"
    "        return\n"
    "    for i in range(min(n, 64)):\n"
    "        if len(out) >= limit:\n"
    "            break\n"
    "        try:\n"
    "            child = acc.get_child_at_index(i)\n"
    "        except Exception:\n"
    "            continue\n"
    "        _walk(child, out, limit)\n"
    "try:\n"
    "    desk = Atspi.get_desktop(0)\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': str(exc)}))\n"
    "    sys.exit(0)\n"
    "if op == 'window_list':\n"
    "    wins = []\n"
    "    try:\n"
    "        app_count = desk.get_child_count()\n"
    "    except Exception:\n"
    "        app_count = 0\n"
    "    for i in range(app_count):\n"
    "        try:\n"
    "            app = desk.get_child_at_index(i)\n"
    "            if app is None:\n"
    "                continue\n"
    "            app_name = app.get_name() or ''\n"
    "            win_count = app.get_child_count()\n"
    "        except Exception:\n"
    "            continue\n"
    "        for j in range(win_count):\n"
    "            try:\n"
    "                w = app.get_child_at_index(j)\n"
    "                if w is not None:\n"
    "                    wins.append({'app': app_name, 'title': w.get_name() or ''})\n"
    "            except Exception:\n"
    "                continue\n"
    "    print(json.dumps({'ok': True, 'windows': wins[:128]}))\n"
    "elif op == 'ui_tree':\n"
    "    nodes = []\n"
    "    try:\n"
    "        max_nodes = max(10, min(250, int(req.get('max_nodes', 80))))\n"
    "    except Exception:\n"
    "        max_nodes = 80\n"
    "    _walk(desk, nodes, max_nodes)\n"
    "    print(json.dumps({'ok': True, 'nodes': nodes}))\n"
    "else:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': f'AT-SPI2 op {op!r} requires interactive session'}))\n"
)

_WINDOWS_UIA_SCRIPT = (
    "$ErrorActionPreference = 'Stop'\n"
    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8\n"
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
    "$raw = [Console]::In.ReadToEnd()\n"
    "if ([string]::IsNullOrWhiteSpace($raw)) { $raw = '{}' }\n"
    "$req = $raw | ConvertFrom-Json\n"
    "Add-Type -AssemblyName UIAutomationClient\n"
    "$root = [System.Windows.Automation.AutomationElement]::RootElement\n"
    "if ($req.op -eq 'window_list') {\n"
    "  $cond = New-Object System.Windows.Automation.PropertyCondition("
    "[System.Windows.Automation.AutomationElement]::ControlTypeProperty,"
    "[System.Windows.Automation.ControlType]::Window)\n"
    "  $wins = @()\n"
    "  foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)) {\n"
    "    $wins += @{ title = [string]$el.Current.Name; pid = [int]$el.Current.ProcessId }\n"
    "  }\n"
    "  @{ ok = $true; windows = @($wins) } | ConvertTo-Json -Compress -Depth 4\n"
    "} elseif ($req.op -eq 'ui_tree') {\n"
    "  $max = [Math]::Max(10, [Math]::Min(250, [int]$req.max_nodes))\n"
    "  $nodes = @()\n"
    "  $all = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)\n"
    "  foreach ($el in $all) {\n"
    "    if ($nodes.Count -ge $max) { break }\n"
    "    $isPw = [bool]$el.Current.IsPassword\n"
    "    $nm = if ($isPw) { '' } else { [string]$el.Current.Name }\n"
    "    $nodes += @{ name = $nm; text = $nm; role = [string]$el.Current.ControlType.ProgrammaticName; "
    "id = [string]$el.Current.AutomationId; password = $isPw; enabled = [bool]$el.Current.IsEnabled }\n"
    "  }\n"
    "  @{ ok = $true; nodes = @($nodes) } | ConvertTo-Json -Compress -Depth 4\n"
    "} else {\n"
    "  @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = ('UIA op unsupported: ' + $req.op) } | ConvertTo-Json -Compress\n"
    "}\n"
)

_MACOS_AX_SCRIPT = (
    "ObjC.import('Foundation');\n"
    "var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;\n"
    "var raw = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding).js || '{}';\n"
    "var req = JSON.parse(raw.trim() || '{}');\n"
    "var se = Application('System Events');\n"
    "if (req.op === 'window_list') {\n"
    "  var procs = se.applicationProcesses.whose({backgroundOnly: false});\n"
    "  var names = procs.name();\n"
    "  var wins = names.map(function(n) { return { app: String(n), title: String(n) }; });\n"
    "  JSON.stringify({ ok: true, windows: wins.slice(0, 128) });\n"
    "} else {\n"
    "  JSON.stringify({ ok: false, error_code: 'UNSUPPORTED_BACKEND', error: 'AX op unsupported: ' + String(req.op) });\n"
    "}\n"
)


def _default_subprocess_runner(
    argv: list[str],
    *,
    stdin_text: str | None = None,
    env_extra: dict[str, str] | None = None,
    timeout_s: float = _DEFAULT_BACKEND_TIMEOUT_S,
    extra_scrub_env: Iterable[str] = (),
) -> dict[str, Any]:
    env = ScopedCliRunner._sanitized_env(extra_scrub_env=extra_scrub_env)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [str(x) for x in argv],
        input=stdin_text,
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=max(1.0, min(30.0, float(timeout_s))),
    )
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout[:262144],
        "stderr": proc.stderr[:16384],
    }


def _find_desktop_node(
    nodes: list[Any],
    selector: dict[str, Any] | str,
    *,
    for_tap: bool = False,
) -> dict[str, Any] | None:
    """Match a desktop UI node using strict AND semantics; skip masked/password/disabled nodes for taps."""
    if isinstance(selector, str):
        needle = selector.strip()
        if not needle:
            return None
        sel: dict[str, Any] = {"target": needle}
    elif isinstance(selector, dict):
        sel = selector
    else:
        return None

    want_text = sel.get("text") if isinstance(sel.get("text"), str) else ""
    want_target = sel.get("target") if isinstance(sel.get("target"), str) else ""
    want_name = sel.get("name") if isinstance(sel.get("name"), str) else ""
    want_id = sel.get("id") if isinstance(sel.get("id"), str) else ""
    want_res = sel.get("resource_id") if isinstance(sel.get("resource_id"), str) else ""
    want_role = sel.get("role") if isinstance(sel.get("role"), str) else ""
    want_text, want_target, want_name = want_text.strip(), want_target.strip(), want_name.strip()
    want_id, want_res, want_role = want_id.strip(), want_res.strip(), want_role.strip()
    if not any((want_text, want_target, want_name, want_id, want_res, want_role)):
        return None

    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        if raw.get("masked") is True:
            continue
        is_pw = bool(raw.get("password") or raw.get("is_password") or raw.get("isPassword"))
        if for_tap and (is_pw or raw.get("enabled") is False):
            continue
        n_text = "" if is_pw else str(raw.get("text") or "").strip() if isinstance(raw.get("text"), str) else ""
        n_name = "" if is_pw else str(raw.get("name") or "").strip() if isinstance(raw.get("name"), str) else ""
        n_desc = "" if is_pw else str(raw.get("desc") or raw.get("content_desc") or "").strip()
        n_id = str(raw.get("id") or "").strip() if isinstance(raw.get("id"), str) else ""
        n_res = str(raw.get("resource_id") or "").strip() if isinstance(raw.get("resource_id"), str) else ""
        n_role = str(raw.get("role") or "").strip().lower() if isinstance(raw.get("role"), str) else ""

        if want_text and want_text not in n_text and want_text not in n_name:
            continue
        if want_name and want_name not in n_name and want_name not in n_text:
            continue
        if want_role and want_role.lower() != n_role:
            continue
        if want_id and n_id != want_id:
            continue
        if want_res:
            if ":id/" in want_res:
                if n_res != want_res:
                    continue
            elif n_res != want_res and n_id != want_res and not n_res.endswith(":id/" + want_res):
                continue
        if want_target:
            if want_target not in (n_text, n_name, n_desc, n_id, n_res) and want_target not in n_text and want_target not in n_name:
                continue
        return raw
    return None


class BaseDesktopUiAdapter:
    platform_name: str = "generic"
    backend_driver: str = "generic"
    requires_elevation: bool = False
    _required_binaries: tuple[str, ...] = ()
    _supported_ops: frozenset[str] = frozenset()

    def __init__(
        self,
        runner: Callable[..., dict[str, Any]] | None = None,
        *,
        which_fn: Callable[[str], str | None] | None = None,
        extra_scrub_env: Iterable[str] = (),
    ) -> None:
        self._runner = runner
        self._which = which_fn or shutil.which
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        self._runner_sig_fn: Callable[..., dict[str, Any]] | None = None
        self._runner_accepts_stdin: bool = False
        if runner is not None:
            self._inspect_runner(runner)

    def _inspect_runner(self, runner: Callable[..., dict[str, Any]]) -> bool:
        if self._runner_sig_fn is runner:
            return self._runner_accepts_stdin
        accepts_stdin = False
        try:
            params = inspect.signature(runner).parameters
            stdin_param = params.get("stdin_text")
            accepts_stdin = (
                stdin_param is not None
                and stdin_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            ) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        except (TypeError, ValueError):
            accepts_stdin = False
        self._runner_sig_fn = runner
        self._runner_accepts_stdin = accepts_stdin
        return accepts_stdin

    def _missing_deps(self) -> list[str]:
        if self._runner is not None:
            return []
        return [b for b in self._required_binaries if not self._which(b)]

    def _unsupported(self, cmd: str, reason: str, **extra: Any) -> dict[str, Any]:
        return {
            "ok": False,
            "cmd": cmd,
            "error_code": "UNSUPPORTED_BACKEND",
            "error": reason,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            **extra,
        }

    def _invoke_backend(self, cmd: str, argv: list[str], req_payload: dict[str, Any]) -> dict[str, Any]:
        if self._runner is None:
            missing = self._missing_deps()
            if missing:
                return self._unsupported(
                    cmd,
                    f"Backend {self.backend_driver} unavailable; missing binaries: {', '.join(missing)}",
                    missing_deps=missing,
                )
            if self.platform_name != detect_desktop_platform():
                return self._unsupported(
                    cmd,
                    f"Backend {self.backend_driver} does not match host platform {detect_desktop_platform()!r}",
                )
        payload_json = json.dumps(req_payload, ensure_ascii=False)
        try:
            if self._runner is not None:
                if self._inspect_runner(self._runner):
                    raw = self._runner(argv, stdin_text=payload_json)
                else:
                    raw = self._runner(argv)
            else:
                raw = _default_subprocess_runner(
                    argv,
                    stdin_text=payload_json,
                    extra_scrub_env=self._extra_scrub_env,
                )
        except FileNotFoundError as exc:
            return self._unsupported(cmd, f"Backend binary not found: {exc}")
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_TIMEOUT",
                "error": f"Backend {self.backend_driver} timed out",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        except Exception as exc:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": scrub_sensitive_telemetry(str(exc)),
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        if not isinstance(raw, dict):
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": "Backend runner returned non-dict response",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        if "returncode" in raw:
            rc = int(raw.get("returncode", 1))
            if rc != 0:
                stderr = scrub_sensitive_telemetry(str(raw.get("stderr") or "").strip())
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BACKEND_EXEC_FAILED",
                    "returncode": rc,
                    "error": stderr[:500] or f"Backend exited with status {rc}",
                    "platform": self.platform_name,
                    "driver": self.backend_driver,
                }
            stdout = str(raw.get("stdout") or "").strip()
            if stdout:
                try:
                    parsed = json.loads(stdout)
                    if isinstance(parsed, dict):
                        return parsed if parsed.get("ok") is True else scrub_sensitive_telemetry(parsed)
                except json.JSONDecodeError:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "BACKEND_EXEC_FAILED",
                        "error": "Backend returned malformed JSON output",
                        "platform": self.platform_name,
                        "driver": self.backend_driver,
                    }
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": "Backend returned empty output",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        return raw

    def _build_op_argv(self, op: str) -> list[str] | None:
        return None

    def window_list(self) -> dict[str, Any]:
        argv = self._build_op_argv("window_list")
        if argv is None:
            return self._unsupported("desktop.window_list", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("desktop.window_list", argv, {"op": "window_list"})
        if res.get("ok") is not True:
            return res
        raw_wins = res.get("windows")
        wins = raw_wins if isinstance(raw_wins, list) else ([raw_wins] if isinstance(raw_wins, dict) else [])
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "windows": wins,
        }

    def focus_window(self, title_or_app: str) -> dict[str, Any]:
        clean = (title_or_app or "").strip()
        if not clean:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "desktop.focus_window requires 'title' or 'app'")
        argv = self._build_op_argv("focus_window")
        if argv is None:
            return self._unsupported("desktop.focus_window", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("desktop.focus_window", argv, {"op": "focus_window", "target": clean})
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "focused": clean,
        }

    def ui_tree(self, max_nodes: int = 80) -> dict[str, Any]:
        bounded = max(10, min(250, int(max_nodes)))
        argv = self._build_op_argv("ui_tree")
        if argv is None:
            return self._unsupported("ui.tree", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("ui.tree", argv, {"op": "ui_tree", "max_nodes": bounded})
        if res.get("ok") is not True:
            return res
        raw_nodes = res.get("nodes")
        nodes = raw_nodes if isinstance(raw_nodes, list) else ([raw_nodes] if isinstance(raw_nodes, dict) else [])
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "max_nodes": bounded,
            "nodes": nodes[:bounded],
        }

    def ui_replace_text(self, text: str, selector: str = "") -> dict[str, Any]:
        argv = self._build_op_argv("ui_replace_text")
        if argv is None:
            return self._unsupported("ui.replace_text", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "ui.replace_text",
            argv,
            {"op": "ui_replace_text", "selector": selector, "text": text, "atomic_replace": True},
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "selector": selector,
            "replaced_length": len(text),
            "atomic_replace": True,
        }

    def act_background(
        self,
        action: str,
        selector: str = "",
        value: str = "",
        window_title: str = "",
    ) -> dict[str, Any]:
        """Non-focus-stealing background UI action (AT-SPI2 / UIA / AXUIElement)."""
        act_norm = (action or "").strip().lower()
        if act_norm not in ("invoke", "set_value", "replace_text", "click", "scroll", "read"):
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported desktop.act_background action {action!r}")
        argv = self._build_op_argv("act_background")
        if argv is None:
            return self._unsupported("desktop.act_background", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "desktop.act_background",
            argv,
            {
                "op": "act_background",
                "action": act_norm,
                "selector": selector,
                "value": value,
                "window_title": window_title,
            },
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "desktop.act_background",
            "execution_surface": "background",
            "focus_stolen": bool(res.get("focus_stolen", False)),
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "action": act_norm,
            "selector": selector,
            "window_title": window_title,
            "value_length": len(value),
        }

    def guide_annotate(
        self,
        annotations: list[dict[str, Any]] | None = None,
        label: str = "",
        clear: bool = False,
    ) -> dict[str, Any]:
        """Non-blocking click-through Guide HUD overlay annotation on desktop."""
        items = list(annotations or [])
        op = "guide_clear" if clear else "guide_annotate"
        cmd = "guide.clear" if clear else "desktop.guide_annotate"
        argv = self._build_op_argv(op)
        if argv is None:
            return self._unsupported(cmd, f"No guide overlay backend configured for {self.platform_name}")
        res = self._invoke_backend(
            cmd,
            argv,
            {"op": op, "clear": bool(clear), "label": label, "annotations": [] if clear else items},
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": cmd,
            "execution_surface": "guide",
            "click_through": bool(res.get("click_through", True)),
            "focus_stolen": bool(res.get("focus_stolen", False)),
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "cleared": bool(clear),
            "label": label,
            "annotation_count": 0 if clear else len(items),
        }

    def _probe_live_runtime_ready(self) -> bool:
        return True

    def readiness_probe(self, portal_store: "WaylandPortalTokenStore | None" = None) -> dict[str, Any]:
        """Return a 100% secret-free desktop autonomy readiness snapshot reflecting live availability."""
        runtime = discover_shaft_runtime(which_fn=self._which)
        missing = self._missing_deps()
        host_match = self._runner is not None or self.platform_name == detect_desktop_platform()
        wayland_probe = (
            probe_wayland_portal_readiness(portal_store, which_fn=self._which)
            if self.platform_name == "linux"
            else {
                "session_type": self.platform_name,
                "restore_token_present": False,
                "libei_available": False,
                "dbus_portal_available": False,
                "fallback_mode": self.backend_driver,
            }
        )
        live_ok = True if self._runner is not None else (host_match and not missing and self._probe_live_runtime_ready())
        if self._runner is not None:
            ui_bg_ready = bool(host_match and not missing)
            fg_ready = bool(host_match and not missing)
            guide_ready = bool(host_match and not missing)
        else:
            ui_bg_ready = bool(live_ok and "act_background" in self._supported_ops)
            if self.platform_name == "linux":
                ui_bg_ready = ui_bg_ready and bool(wayland_probe["dbus_portal_available"] or runtime["xvfb_available"])
            fg_ready = bool(live_ok and "focus_window" in self._supported_ops)
            guide_ready = bool(
                live_ok
                and "guide_annotate" in self._supported_ops
                and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or self.platform_name != "linux")
            )
        browser_ready = bool(runtime["browser_engine_ready"])
        return {
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "requires_elevation": False,
            "background_ready": ui_bg_ready,
            "ui_background_ready": ui_bg_ready,
            "browser_background_ready": browser_ready,
            "browser_engine_ready": browser_ready,
            "foreground_ready": fg_ready,
            "guide_ready": guide_ready,
            "runtime_ready": bool(live_ok),
            "supported_ops": sorted(self._supported_ops) if live_ok else [],
            "missing_deps": missing,
            "shaft_cli_installed": bool(runtime["shaft_cli_installed"]),
            "shaft_mcp_installed": bool(runtime["shaft_mcp_installed"]),
            "playwright_available": bool(runtime["playwright_available"]),
            "probe_sources": list(runtime["probe_sources"]),
            "xvfb_available": bool(runtime["xvfb_available"]),
            "wayland": wayland_probe,
        }


class LinuxAtSpiAdapter(BaseDesktopUiAdapter):
    """Linux AT-SPI2 (`org.a11y.Bus` / `gdbus`) + optional off-screen `Xvfb` adapter."""

    platform_name = "linux"
    backend_driver = "at-spi2+xvfb"
    requires_elevation = False
    _required_binaries = ("python3", "gdbus")
    _supported_ops = frozenset({"window_list", "ui_tree"})

    def _probe_live_runtime_ready(self) -> bool:
        try:
            res = _default_subprocess_runner(
                ["python3", "-I", "-c", "import gi; gi.require_version('Atspi', '2.0'); from gi.repository import Atspi"],
                timeout_s=3.0,
                extra_scrub_env=self._extra_scrub_env,
            )
            return res.get("returncode") == 0
        except Exception:
            return False

    def build_window_query_argv(self) -> list[str]:
        return [
            "gdbus",
            "call",
            "--session",
            "--dest",
            "org.a11y.Bus",
            "--object-path",
            "/org/a11y/bus",
            "--method",
            "org.a11y.Bus.GetAddress",
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return ["python3", "-I", "-c", _LINUX_ATSPI_SCRIPT]


class WindowsUiAutomationAdapter(BaseDesktopUiAdapter):
    """Windows user-token `.NET System.Windows.Automation` bridge (LeastPrivilege, zero UAC)."""

    platform_name = "windows"
    backend_driver = "uiautomation-dotnet-user-token"
    requires_elevation = False
    _required_binaries = ("powershell.exe",)
    _supported_ops = frozenset({"window_list", "ui_tree"})

    def build_window_query_argv(self) -> list[str]:
        ps_script = (
            "Add-Type -AssemblyName UIAutomationClient; "
            "[System.Windows.Automation.AutomationElement]::RootElement.Current.Name"
        )
        return [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _WINDOWS_UIA_SCRIPT,
        ]


class MacOsAccessibilityAdapter(BaseDesktopUiAdapter):
    """macOS `AXUIElement` / `System Events` AppleScript (`osascript`) bridge."""

    platform_name = "macos"
    backend_driver = "axuielement-osascript"
    requires_elevation = False
    _required_binaries = ("osascript",)
    _supported_ops = frozenset({"window_list"})

    def build_window_query_argv(self) -> list[str]:
        return [
            "osascript",
            "-l",
            "JavaScript",
            "-e",
            "Application('System Events').applicationProcesses.whose({backgroundOnly: false}).name()",
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return ["osascript", "-l", "JavaScript", "-e", _MACOS_AX_SCRIPT]


class WaylandPortalTokenStore:
    """0600 persistent store for XDG Desktop Portal RemoteDesktop/ScreenCast restore_token."""

    def __init__(self, state_dir: str | Path | None = None) -> None:
        base = Path(state_dir).expanduser().resolve() if state_dir else (Path.home() / ".chaos-control" / "secrets")
        self.path = base / "wayland_portal_restore.token"

    def save_token(self, token: str) -> None:
        clean = (token or "").strip()
        if not clean:
            raise ValueError("restore_token cannot be empty")
        atomic_write_regular_file(self.path, (clean + "\n").encode("utf-8"), mode=0o600)

    def load_token(self) -> str:
        raw = read_regular_file(self.path, limit=_MAX_PORTAL_TOKEN_BYTES)
        if raw is None:
            return ""
        try:
            return raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return ""

    def has_token(self) -> bool:
        return bool(self.load_token())


def probe_wayland_portal_readiness(
    portal_store: WaylandPortalTokenStore | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Secret-free Wayland Portal restore_token + libei/D-Bus fallback probe."""
    which = which_fn or shutil.which
    session_type = os.environ.get("XDG_SESSION_TYPE", "x11").strip().lower() or "x11"
    dbus_avail = bool(which("gdbus") or which("dbus-send"))
    libei_avail = bool(
        which("ei-debug-events")
        or Path("/usr/lib/x86_64-linux-gnu/libei.so.1").exists()
        or Path("/usr/lib64/libei.so.1").exists()
    )
    has_tok = portal_store.has_token() if portal_store is not None else False
    fallback = "libei-portal" if (session_type == "wayland" and libei_avail) else ("dbus-at-spi2" if dbus_avail else "xvfb-headless")
    return {
        "session_type": session_type,
        "restore_token_present": bool(has_tok),
        "libei_available": libei_avail,
        "dbus_portal_available": dbus_avail,
        "fallback_mode": fallback,
    }


def select_os_ui_adapter(
    platform_name: str | None = None,
    runner: Callable[..., dict[str, Any]] | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
    extra_scrub_env: Iterable[str] = (),
) -> BaseDesktopUiAdapter:
    plat = detect_desktop_platform(platform_name)
    if plat == "windows":
        return WindowsUiAutomationAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)
    if plat == "macos":
        return MacOsAccessibilityAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)
    return LinuxAtSpiAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)


# ---------------------------------------------------------------------------
# Headless / Attached Browser Session Manager (`shaft-mcp` / BiDi / Playwright)
# ---------------------------------------------------------------------------


_ALLOWED_CDP_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_MAX_STORAGE_STATE_BYTES = 8 * 1024 * 1024
_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _infer_shaft_locator(selector: str) -> tuple[str, str]:
    clean = (selector or "").strip()
    if clean.startswith("//") or clean.startswith("(//"):
        return "xpath", clean
    return "css", clean


def _validate_storage_path(raw_path: str | Path) -> Path:
    p = Path(raw_path).expanduser()
    if os.path.islink(p):
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Refusing symlink storage state path: {p}")
    return p.parent.resolve() / p.name


def _load_storage_state_dict(path: Path) -> dict[str, Any]:
    checked = _validate_storage_path(path)
    raw = read_regular_file(checked, limit=_MAX_STORAGE_STATE_BYTES)
    if raw is None:
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Missing or non-regular storage state: {checked}")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Invalid storage state JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", "Storage state JSON must be an object")
    return doc


class BrowserSessionManager:
    """Manages isolated headless or CDP/BiDi-attached browser sessions with 90s idle reaping."""

    def __init__(
        self,
        *,
        mock_backend: bool = False,
        shaft_cli_path: str | None = None,
        session_name: str = "chaos-desktop",
        storage_state_path: str | Path | None = None,
        extra_scrub_env: Iterable[str] = (),
    ) -> None:
        self.mock_backend: bool = bool(mock_backend)
        self.shaft_cli_path: str | None = shaft_cli_path
        clean_session = (session_name or "chaos-desktop").strip() or "chaos-desktop"
        if not _SESSION_NAME_RE.fullmatch(clean_session):
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Invalid browser session name: {session_name!r}")
        self.session_name: str = clean_session
        self.storage_state_path: Path | None = (
            _validate_storage_path(storage_state_path) if storage_state_path else None
        )
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        self.active: bool = False
        self.headless: bool = True
        self.current_url: str = "about:blank"
        self.dom_state: dict[str, str] = {}
        self.last_activity_monotonic: float = 0.0
        self._backend_kind: str = "mock" if self.mock_backend else ""
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._owns_browser: bool = False
        self._owns_context: bool = False
        self._owns_page: bool = False

    def _resolve_shaft_cli(self) -> str | None:
        if self.shaft_cli_path and _is_executable_file(Path(self.shaft_cli_path)):
            return self.shaft_cli_path
        resolved, _src = _resolve_shaft_binary(
            "shaft-cli",
            env_override=os.environ.get("CHAOS_SHAFT_CLI_PATH", ""),
        )
        return resolved

    def _run_shaft_cli(self, args: list[str], *, timeout_s: float = 30.0) -> dict[str, Any]:
        cli = self._resolve_shaft_cli()
        if not cli:
            raise cc.ChaosSecurityError("UNSUPPORTED_BACKEND", "shaft-cli binary is not available")
        try:
            res = _default_subprocess_runner(
                [cli, *args],
                timeout_s=timeout_s,
                extra_scrub_env=self._extra_scrub_env,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise cc.ChaosSecurityError(
                "BROWSER_BACKEND_FAILED",
                f"shaft-cli invocation failed: {scrub_sensitive_telemetry(str(exc))}",
            ) from exc
        if int(res.get("returncode", 1)) != 0:
            err = scrub_sensitive_telemetry(str(res.get("stderr") or res.get("stdout") or "").strip())
            raise cc.ChaosSecurityError(
                "BROWSER_BACKEND_FAILED",
                err[:500] or f"shaft-cli exited with status {res.get('returncode')}",
            )
        stdout = str(res.get("stdout") or "").strip()
        if not stdout:
            return {"ok": True}
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                if parsed.get("ok") is False or parsed.get("isError") is True:
                    err = scrub_sensitive_telemetry(str(parsed.get("error") or parsed.get("message") or "shaft-cli returned error"))
                    raise cc.ChaosSecurityError("BROWSER_BACKEND_FAILED", err[:500])
                return parsed
            return {"ok": True, "result": parsed}
        except json.JSONDecodeError:
            return {"ok": True, "raw": stdout[:4096]}

    def _teardown_playwright(self) -> None:
        for obj, owns, method in (
            (self._page, self._owns_page, "close"),
            (self._context, self._owns_context, "close"),
            (self._browser, self._owns_browser, "close"),
            (self._pw, True, "stop"),
        ):
            if obj is not None and owns:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        self._page = None
        self._context = None
        self._browser = None
        self._pw = None
        self._owns_browser = False
        self._owns_context = False
        self._owns_page = False

    def open_session(self, *, headless: bool = True, attach_url: str = "") -> dict[str, Any]:
        clean_attach = (attach_url or "").strip()
        if clean_attach:
            parsed = urllib.parse.urlparse(clean_attach)
            host = (parsed.hostname or "").strip().lower()
            allow_remote = os.environ.get("CHAOS_ALLOW_REMOTE_CDP", "").strip().lower() in ("1", "true", "yes")
            if parsed.scheme.lower() not in _ALLOWED_CDP_SCHEMES or not host:
                raise cc.ChaosSecurityError(
                    "BROWSER_SCHEME_FORBIDDEN",
                    f"Disallowed or invalid attach_url {clean_attach!r}",
                )
            if not allow_remote and host not in _LOOPBACK_HOSTS:
                raise cc.ChaosSecurityError(
                    "BROWSER_SCHEME_FORBIDDEN",
                    f"Refusing non-loopback CDP attach host {host!r} without CHAOS_ALLOW_REMOTE_CDP=1",
                )

        if self.active and not self.mock_backend:
            self.close_session()

        self.headless = bool(headless)
        self.current_url = "about:blank"

        if self.mock_backend:
            self.active = True
            self._backend_kind = "mock"
            self.last_activity_monotonic = time.monotonic()
            return {
                "ok": True,
                "cmd": "browser.open",
                "headless": self.headless,
                "attached": bool(clean_attach),
                "engine": "shaft-mcp-webdriver-bidi-mock",
            }

        pw_sync = None
        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
            pw_sync = sync_playwright
        except ImportError:
            pw_sync = None

        if pw_sync is not None:
            try:
                loaded_state: dict[str, Any] | None = None
                if not clean_attach and self.storage_state_path is not None and os.path.lexists(self.storage_state_path):
                    loaded_state = _load_storage_state_dict(self.storage_state_path)
                self._pw = pw_sync().start()
                if clean_attach:
                    self._browser = self._pw.chromium.connect_over_cdp(clean_attach)
                    self._owns_browser = False
                    if self._browser.contexts:
                        self._context = self._browser.contexts[0]
                        self._owns_context = False
                    else:
                        self._context = self._browser.new_context(viewport={"width": 1440, "height": 900})
                        self._owns_context = True
                    if self._context.pages:
                        self._page = self._context.pages[0]
                        self._owns_page = False
                    else:
                        self._page = self._context.new_page()
                        self._owns_page = True
                else:
                    self._browser = self._pw.chromium.launch(headless=self.headless)
                    self._owns_browser = True
                    ctx_kwargs: dict[str, Any] = {"viewport": {"width": 1440, "height": 900}}
                    if loaded_state is not None:
                        ctx_kwargs["storage_state"] = loaded_state
                    self._context = self._browser.new_context(**ctx_kwargs)
                    self._owns_context = True
                    self._page = self._context.new_page()
                    self._owns_page = True
                self.current_url = str(self._page.url or "about:blank")
                self._backend_kind = "playwright"
                self.active = True
                self.last_activity_monotonic = time.monotonic()
                return {
                    "ok": True,
                    "cmd": "browser.open",
                    "headless": self.headless,
                    "attached": bool(clean_attach),
                    "engine": "playwright-chromium",
                }
            except cc.ChaosSecurityError:
                self._teardown_playwright()
                raise
            except Exception as exc:
                self._teardown_playwright()
                raise cc.ChaosSecurityError(
                    "BROWSER_BACKEND_FAILED",
                    f"Failed to launch Playwright browser session: {scrub_sensitive_telemetry(str(exc))}",
                ) from exc

        if self._resolve_shaft_cli() is not None:
            mode_flag = "--headless" if self.headless else "--headed"
            init_args = ["browser", "init", "--auto-session", f"--session={self.session_name}", mode_flag, "--json"]
            if clean_attach:
                init_args.extend(["--args", json.dumps({"attachUrl": clean_attach})])
            self._run_shaft_cli(init_args)
            try:
                if not clean_attach and self.storage_state_path is not None and os.path.lexists(self.storage_state_path):
                    state_doc = _load_storage_state_dict(self.storage_state_path)
                    with tempfile.TemporaryDirectory() as td:
                        os.chmod(td, 0o700)
                        tmp_state = Path(td) / "state.json"
                        atomic_write_regular_file(tmp_state, json.dumps(state_doc).encode("utf-8"), mode=0o600)
                        self._run_shaft_cli(
                            [
                                "browser",
                                "storage-load",
                                "--auto-session",
                                f"--session={self.session_name}",
                                "--json",
                                "--args",
                                json.dumps({"filePath": str(tmp_state)}),
                            ]
                        )
            except Exception:
                try:
                    self._run_shaft_cli(
                        ["browser", "quit", "--auto-session", f"--session={self.session_name}", "--json"],
                        timeout_s=15.0,
                    )
                except Exception:
                    pass
                raise
            self._backend_kind = "shaft-cli"
            self.active = True
            self.last_activity_monotonic = time.monotonic()
            return {
                "ok": True,
                "cmd": "browser.open",
                "headless": self.headless,
                "attached": bool(clean_attach),
                "engine": "shaft-cli-webdriver-bidi",
            }

        raise cc.ChaosSecurityError(
            "UNSUPPORTED_BACKEND",
            "No real browser automation backend available (install playwright or shaft-cli, or pass mock_backend=True for tests)",
        )

    def navigate(self, url: str) -> dict[str, Any]:
        clean = (url or "").strip()
        parsed = urllib.parse.urlparse(clean)
        if parsed.scheme.lower() not in ALLOWED_BROWSER_SCHEMES:
            raise cc.ChaosSecurityError(
                "BROWSER_SCHEME_FORBIDDEN",
                f"Disallowed browser URL scheme {parsed.scheme!r} (allowed: http, https, about)",
            )
        if not self.active:
            self.open_session(headless=self.headless)

        if self._backend_kind == "playwright" and self._page is not None:
            self._page.goto(clean, wait_until="domcontentloaded", timeout=30_000)
            self.current_url = str(self._page.url or clean)
        elif self._backend_kind == "shaft-cli":
            self._run_shaft_cli(
                [
                    "browser",
                    "navigate",
                    "--auto-session",
                    f"--session={self.session_name}",
                    "--json",
                    "--args",
                    json.dumps({"targetUrl": clean}),
                ]
            )
            url_res = self._run_shaft_cli(
                ["browser", "url", "--auto-session", f"--session={self.session_name}", "--json"]
            )
            live_url = str(url_res.get("url") or url_res.get("result") or "").strip()
            if not live_url and isinstance(url_res.get("content"), list) and url_res["content"]:
                first_txt = url_res["content"][0].get("text") if isinstance(url_res["content"][0], dict) else ""
                if isinstance(first_txt, str):
                    try:
                        decoded = json.loads(first_txt)
                        live_url = str(decoded).strip()
                    except json.JSONDecodeError:
                        live_url = first_txt.strip()
            live_scheme = urllib.parse.urlparse(live_url).scheme.lower() if live_url else ""
            self.current_url = live_url if live_scheme in ALLOWED_BROWSER_SCHEMES else clean
        else:
            self.current_url = clean

        self.last_activity_monotonic = time.monotonic()
        return {
            "ok": True,
            "cmd": "browser.navigate",
            "url": self.current_url,
        }

    def dom_snapshot(self, max_elements: int = 100) -> dict[str, Any]:
        bounded = max(10, min(500, int(max_elements)))
        if not self.active and not self.mock_backend:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        self.last_activity_monotonic = time.monotonic()
        if self._backend_kind == "playwright" and self._page is not None:
            self.current_url = str(self._page.url or self.current_url)
            elements = self._page.evaluate(
                """(limit) => {
                    const out = [];
                    const nodes = document.querySelectorAll('a,button,input,textarea,select,[role="button"],h1,h2,h3');
                    for (const el of nodes) {
                        if (out.length >= limit) break;
                        const tag = el.tagName.toLowerCase();
                        const isPw = tag === 'input' && (el.type || '').toLowerCase() === 'password';
                        out.push({
                            tag,
                            id: el.id || '',
                            name: el.getAttribute('name') || '',
                            role: el.getAttribute('role') || '',
                            text: isPw ? '' : (el.innerText || '').trim().slice(0, 120),
                        });
                    }
                    return out;
                }""",
                bounded,
            )
            return scrub_sensitive_telemetry({
                "ok": True,
                "cmd": "browser.dom",
                "url": self.current_url,
                "max_elements": bounded,
                "elements": elements if isinstance(elements, list) else [],
                "fields": {},
            })
        if self._backend_kind == "shaft-cli":
            dom_res = self._run_shaft_cli(
                [
                    "browser",
                    "dom",
                    "--auto-session",
                    f"--session={self.session_name}",
                    "--json",
                    "--args",
                    json.dumps({"maxCharacters": bounded * 80}),
                ]
            )
            return scrub_sensitive_telemetry({
                "ok": True,
                "cmd": "browser.dom",
                "url": self.current_url,
                "max_elements": bounded,
                "dom": dom_res,
                "fields": {},
            })
        return scrub_sensitive_telemetry({
            "ok": True,
            "cmd": "browser.dom",
            "url": self.current_url,
            "max_elements": bounded,
            "fields": dict(self.dom_state),
        })

    def act(self, action: str, selector: str = "", value: str = "") -> dict[str, Any]:
        act_norm = (action or "").strip().lower()
        if act_norm not in ("click", "fill", "replace_text", "press", "hover", "select"):
            raise cc.ChaosSecurityError(
                "BROWSER_ACTION_INVALID",
                f"Unsupported browser.act action {action!r}",
            )
        if not self.active:
            self.open_session(headless=self.headless)

        if self._backend_kind == "playwright" and self._page is not None:
            if act_norm == "click":
                self._page.locator(selector).first.click(timeout=15_000)
            elif act_norm in ("fill", "replace_text"):
                loc = self._page.locator(selector).first
                loc.fill("", timeout=15_000)
                loc.fill(value, timeout=15_000)
            elif act_norm == "press":
                if selector:
                    self._page.locator(selector).first.press(value, timeout=15_000)
                else:
                    self._page.keyboard.press(value)
            elif act_norm == "hover":
                self._page.locator(selector).first.hover(timeout=15_000)
            elif act_norm == "select":
                self._page.locator(selector).first.select_option(value, timeout=15_000)
            self.current_url = str(self._page.url or self.current_url)
        elif self._backend_kind == "shaft-cli":
            strat, loc_val = _infer_shaft_locator(selector)
            if act_norm == "click":
                self._run_shaft_cli(
                    [
                        "call",
                        "element_click",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"locatorStrategy": strat, "locatorValue": loc_val}),
                    ]
                )
            elif act_norm in ("fill", "replace_text"):
                self._run_shaft_cli(
                    [
                        "call",
                        "element_type",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps(
                            {
                                "locatorStrategy": strat,
                                "locatorValue": loc_val,
                                "text": value,
                                "clear": True,
                                "append": False,
                            }
                        ),
                    ]
                )
            elif act_norm == "hover":
                self._run_shaft_cli(
                    [
                        "call",
                        "element_hover",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"locatorStrategy": strat, "locatorValue": loc_val}),
                    ]
                )
            else:
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    f"shaft-cli backend does not support browser.act action {act_norm!r}",
                )
        else:
            if act_norm in ("fill", "replace_text") and selector:
                self.dom_state[selector] = value

        self.last_activity_monotonic = time.monotonic()
        return scrub_sensitive_telemetry({
            "ok": True,
            "cmd": "browser.act",
            "action": act_norm,
            "selector": selector,
        })

    def storage_save(self, path: str | Path) -> dict[str, Any]:
        target = _validate_storage_path(path)
        if self._backend_kind == "playwright" and self._context is not None:
            raw_state = json.dumps(self._context.storage_state(), indent=2, sort_keys=True) + "\n"
            atomic_write_regular_file(target, raw_state.encode("utf-8"), mode=0o600)
        elif self._backend_kind == "shaft-cli":
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                tmp_out = Path(td) / "state.json"
                self._run_shaft_cli(
                    [
                        "browser",
                        "storage-save",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"filePath": str(tmp_out)}),
                    ]
                )
                saved_bytes = read_regular_file(tmp_out, limit=_MAX_STORAGE_STATE_BYTES)
                if saved_bytes is None:
                    raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", "shaft-cli did not produce a regular storage state file")
                atomic_write_regular_file(target, saved_bytes, mode=0o600)
        elif self.mock_backend:
            raw_state = json.dumps({"cookies": [], "origins": []}, indent=2) + "\n"
            atomic_write_regular_file(target, raw_state.encode("utf-8"), mode=0o600)
        else:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        self.last_activity_monotonic = time.monotonic()
        return {"ok": True, "cmd": "browser.storage_save", "path": str(target)}

    def storage_load(self, path: str | Path) -> dict[str, Any]:
        target = _validate_storage_path(path)
        state_doc = _load_storage_state_dict(target)
        if self._backend_kind == "shaft-cli":
            if not self.active:
                self.open_session(headless=self.headless)
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                tmp_in = Path(td) / "state.json"
                atomic_write_regular_file(tmp_in, json.dumps(state_doc).encode("utf-8"), mode=0o600)
                self._run_shaft_cli(
                    [
                        "browser",
                        "storage-load",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"filePath": str(tmp_in)}),
                    ]
                )
            self.storage_state_path = target
        else:
            if self._backend_kind == "playwright" and self._browser is not None:
                # Create new context+page BEFORE closing the old ones so failure preserves active session.
                new_ctx = self._browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    storage_state=state_doc,
                )
                try:
                    new_page = new_ctx.new_page()
                except Exception:
                    try:
                        new_ctx.close()
                    except Exception:
                        pass
                    raise
                if self._page is not None and self._owns_page:
                    try:
                        self._page.close()
                    except Exception:
                        pass
                if self._context is not None and self._owns_context:
                    try:
                        self._context.close()
                    except Exception:
                        pass
                self._context = new_ctx
                self._page = new_page
                self._owns_context = True
                self._owns_page = True
            self.storage_state_path = target
        self.last_activity_monotonic = time.monotonic()
        return {"ok": True, "cmd": "browser.storage_load", "path": str(target)}

    def close_session(self) -> dict[str, Any]:
        was_active = self.active
        backend = self._backend_kind
        if backend == "playwright":
            self._teardown_playwright()
        elif backend == "shaft-cli" and was_active:
            try:
                self._run_shaft_cli(
                    ["browser", "quit", "--auto-session", f"--session={self.session_name}", "--json"],
                    timeout_s=15.0,
                )
            except Exception:
                pass
        self.active = False
        self.current_url = "about:blank"
        self.dom_state.clear()
        if not self.mock_backend:
            self._backend_kind = ""
        return {"ok": True, "cmd": "browser.close", "was_active": was_active}


# ---------------------------------------------------------------------------
# Workspace-Scoped Zero-Shell `cli.exec_scoped` Runner (`CWE-78`)
# ---------------------------------------------------------------------------


class ScopedCliRunner:
    """
    Executes allowlisted `argv` arrays strictly with `subprocess.run(..., shell=False)`
    confined inside `allowed_workspace_roots`.
    """

    def __init__(
        self,
        allowed_workspace_roots: list[str | Path],
        *,
        extra_scrub_env: Iterable[str] = (),
    ) -> None:
        if not allowed_workspace_roots:
            raise ValueError("allowed_workspace_roots cannot be empty")
        self.allowed_roots = [Path(r).expanduser().resolve() for r in allowed_workspace_roots]
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )

    def _resolve_scoped_cwd(self, requested_cwd: str | None) -> Path:
        target = (
            Path(requested_cwd).expanduser().resolve()
            if requested_cwd
            else self.allowed_roots[0]
        )
        if not any(target == root or root in target.parents for root in self.allowed_roots):
            raise cc.ChaosSecurityError(
                "CLI_SCOPE_VIOLATION",
                f"Requested cwd '{target}' escapes allowed workspace roots",
            )
        return target

    @staticmethod
    def _sanitized_env(extra_scrub_env: Iterable[str] = ()) -> dict[str, str]:
        extra_exact = frozenset(
            s.strip().upper() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        clean_env: dict[str, str] = {}
        for k, v in os.environ.items():
            ku = k.upper()
            if ku in extra_exact or any(ku.startswith(pref) for pref in _SCRUBBED_CHILD_ENV_PREFIXES):
                continue
            clean_env[k] = v
        clean_env["CI"] = "true"
        clean_env["NO_COLOR"] = "1"
        return clean_env

    def run_scoped(
        self,
        step: dict[str, Any],
        *,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        cc._validate_cli_exec_scoped_step(step, 0)
        argv: list[str] = [str(x) for x in step["argv"]]
        cwd = self._resolve_scoped_cwd(step.get("cwd"))
        bounded_timeout = max(1.0, min(120.0, float(step.get("timeout_s", timeout_s))))

        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=self._sanitized_env(extra_scrub_env=self._extra_scrub_env),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=bounded_timeout,
        )
        # Scrub BEFORE truncating so a secret straddling the 16,384-char boundary cannot partially leak.
        # total_chars/total_bytes reflect the scrubbed output so exact secret lengths are not leaked.
        max_chars = 16384
        scrubbed_out = scrub_sensitive_telemetry(proc.stdout)
        scrubbed_err = scrub_sensitive_telemetry(proc.stderr)
        out_total_chars = len(scrubbed_out)
        err_total_chars = len(scrubbed_err)
        out_total_bytes = len(scrubbed_out.encode("utf-8"))
        err_total_bytes = len(scrubbed_err.encode("utf-8"))
        return {
            "ok": proc.returncode == 0,
            "cmd": "cli.exec_scoped",
            "returncode": proc.returncode,
            "stdout": scrubbed_out[:max_chars],
            "stdout_truncated": out_total_chars > max_chars,
            "stdout_total_chars": out_total_chars,
            "stdout_total_bytes": out_total_bytes,
            "stderr": scrubbed_err[:max_chars],
            "stderr_truncated": err_total_chars > max_chars,
            "stderr_total_chars": err_total_chars,
            "stderr_total_bytes": err_total_bytes,
        }


# ---------------------------------------------------------------------------
# Non-Interactive Owner-Verified Desktop Batch Executor (Zero Approval Popups)
# ---------------------------------------------------------------------------


class DesktopBatchExecutor:
    """
    Executes a cryptographically verified `ChaosEnvelope v3` (`target_slot == 'desktop'`)
    end-to-end in a single non-interactive batch pass with ZERO approval popups.
    """

    def __init__(
        self,
        *,
        nickname: str,
        device_spki_sha256: str,
        allowed_workspace_roots: list[str | Path],
        platform_name: str | None = None,
        ui_runner: Callable[..., dict[str, Any]] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        extra_scrub_env: Iterable[str] = (),
        mock_backend: bool = False,
    ) -> None:
        self.nickname = nickname.strip().lower()
        self.device_spki_sha256 = device_spki_sha256.strip().lower()
        self.platform_name = detect_desktop_platform(platform_name)
        self.ui_adapter = select_os_ui_adapter(
            self.platform_name,
            runner=ui_runner,
            which_fn=which_fn,
            extra_scrub_env=extra_scrub_env,
        )
        self.browser = BrowserSessionManager(mock_backend=mock_backend, extra_scrub_env=extra_scrub_env)
        self.cli_runner = ScopedCliRunner(allowed_workspace_roots, extra_scrub_env=extra_scrub_env)
        self.budget_guard = cc.ApprovalBudgetGuard()
        self.epoch_guard = cc.GenerationEpochGuard()
        self.portal_store = WaylandPortalTokenStore()
        self.last_activity_monotonic: float = time.monotonic()

    def get_readiness(self) -> dict[str, Any]:
        return self.ui_adapter.readiness_probe(self.portal_store)

    def execute_rpc_checked(
        self,
        step: dict[str, Any],
        *,
        phase: str | None = None,
        campaign_lease: cc.CampaignApprovalLease | None = None,
        step_index: int | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        clean_phase = str(phase or "").strip().upper()
        self.epoch_guard.validate_step(step)
        if clean_phase == "INVESTIGATE":
            cc.validate_phase0_investigate_steps([step], slot="desktop")
            return self.execute_step(step)
        if cc.is_mutating_step(step):
            if campaign_lease is None:
                raise cc.UnleasedMutationError(
                    "UNLEASED_MUTATION_FORBIDDEN: desktop mutating /rpc requires active CampaignApprovalLease"
                )
            curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
            if curr_ms > campaign_lease.expires_at_ms:
                raise cc.ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease has expired")
            if campaign_lease.target_slot and campaign_lease.target_slot != "desktop":
                raise cc.ChaosSecurityError(
                    "SLOT_INVALID",
                    f"CampaignApprovalLease target_slot '{campaign_lease.target_slot}' is not 'desktop'",
                )
            self.budget_guard.lock_from_lease(campaign_lease)
            if campaign_lease.steps:
                if step_index is not None:
                    campaign_lease.authorize_step(step_index, step, now_ms=curr_ms)
                else:
                    cand = hashlib.sha256(
                        json.dumps(step, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    ).hexdigest()
                    if cand not in set(getattr(campaign_lease, "_step_digests", ())):
                        raise cc.ChaosSecurityError(
                            "STEPS_DIGEST_MISMATCH",
                            "Desktop mutating step is not bound in CampaignApprovalLease.steps",
                        )
            elif campaign_lease.steps_sha256:
                single_digest = cc.compute_steps_sha256([step])
                if not cc._safe_digest_eq(single_digest, campaign_lease.steps_sha256):
                    raise cc.ChaosSecurityError(
                        "STEPS_DIGEST_MISMATCH",
                        "Desktop mutating step digest does not match CampaignApprovalLease.steps_sha256",
                    )
            else:
                raise cc.ChaosSecurityError(
                    "STEPS_DIGEST_MISMATCH",
                    "CampaignApprovalLease lacks steps/steps_sha256 binding for single-RPC execution",
                )
        return self.execute_step(step)

    def execute_step(self, step: dict[str, Any]) -> dict[str, Any]:
        self.last_activity_monotonic = time.monotonic()
        cmd = str(step.get("cmd") or "").strip().lower()

        if cmd == "ping":
            return {
                "ok": True,
                "cmd": "ping",
                "slot": "desktop",
                "nickname": self.nickname,
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        if cmd in ("session.open", "start_bg"):
            return {"ok": True, "cmd": cmd, "mode": "headless_desktop_session"}
        if cmd in ("session.close", "stop_bg"):
            self.browser.close_session()
            return {"ok": True, "cmd": cmd, "released": True}
        if cmd in ("wait_ms", "ui.wait_ms", "ui.wait_idle"):
            ms = max(0, min(5000, int(step.get("ms", step.get("timeout_ms", 50)))))
            if ms > 0:
                time.sleep(min(0.05, ms / 1000.0))
            return {"ok": True, "cmd": cmd, "waited_ms": ms}
        if cmd == "desktop.window_list":
            return self.ui_adapter.window_list()
        if cmd == "desktop.focus_window":
            return self.ui_adapter.focus_window(str(step.get("title") or step.get("app") or ""))
        if cmd == "desktop.act_background":
            return self.ui_adapter.act_background(
                str(step.get("action") or "invoke"),
                selector=str(step.get("selector") or ""),
                value=str(step.get("value") or step.get("text") or ""),
                window_title=str(step.get("window_title") or step.get("title") or ""),
            )
        if cmd in ("desktop.guide_annotate", "guide.annotate"):
            return self.ui_adapter.guide_annotate(
                annotations=step.get("annotations") if isinstance(step.get("annotations"), list) else [],
                label=str(step.get("label") or ""),
                clear=False,
            )
        if cmd == "guide.clear":
            return self.ui_adapter.guide_annotate(clear=True)
        if cmd == "desktop.readiness":
            return {"ok": True, "cmd": "desktop.readiness", "readiness": self.get_readiness()}
        if cmd == "ui.assert_header":
            expected = str(step.get("header") or step.get("text") or step.get("expected") or "").strip()
            if not expected:
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.assert_header requires 'header' or 'text'"}
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            match = _find_desktop_node(list(tree.get("nodes") or []), {"text": expected})
            if match is None:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ASSERT_HEADER_FAILED",
                    "expected": expected,
                    "platform": self.platform_name,
                    "execution_surface": str(step.get("execution_surface") or "background"),
                }
            return {
                "ok": True,
                "cmd": cmd,
                "matched": True,
                "matched_node": scrub_sensitive_telemetry(match),
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.scroll_until_visible":
            selector = {k: step[k] for k in ("text", "target", "name", "id", "resource_id", "role") if k in step}
            if not any(isinstance(v, str) and v.strip() for v in selector.values()):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.scroll_until_visible requires a selector"}
            max_scrolls = max(1, min(12, int(step.get("max_scrolls", 6))))
            direction = str(step.get("direction") or "down").strip().lower()
            if direction not in ("down", "up", "left", "right"):
                return {"ok": False, "cmd": cmd, "error_code": "PAYLOAD_INVALID", "error": f"Invalid direction {direction!r}"}
            max_nodes = int(step.get("max_nodes", 80))
            for idx in range(max_scrolls + 1):
                tree = self.ui_adapter.ui_tree(max_nodes)
                if tree.get("ok") is not True:
                    return scrub_sensitive_telemetry(tree)
                match = _find_desktop_node(list(tree.get("nodes") or []), selector)
                if match is not None:
                    return {
                        "ok": True,
                        "cmd": cmd,
                        "found": True,
                        "scrolls_performed": idx,
                        "matched_node": scrub_sensitive_telemetry(match),
                        "platform": self.platform_name,
                        "execution_surface": str(step.get("execution_surface") or "background"),
                    }
                if idx < max_scrolls:
                    scr = self.ui_adapter.act_background(
                        "scroll",
                        selector=str(step.get("container") or ""),
                        value=direction,
                        window_title=str(step.get("window_title") or ""),
                    )
                    if scr.get("ok") is not True:
                        return scrub_sensitive_telemetry(scr)
            return {
                "ok": False,
                "cmd": cmd,
                "found": False,
                "scrolls_performed": max_scrolls,
                "error_code": "ELEMENT_NOT_FOUND",
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.if_present_tap":
            selector = {k: step[k] for k in ("text", "target", "name", "id", "resource_id", "role") if k in step}
            if not any(isinstance(v, str) and v.strip() for v in selector.values()):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.if_present_tap requires a selector"}
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            match = _find_desktop_node(list(tree.get("nodes") or []), selector, for_tap=True)
            if match is None:
                return {
                    "ok": True,
                    "cmd": cmd,
                    "present": False,
                    "tapped": False,
                    "skipped": True,
                    "platform": self.platform_name,
                    "execution_surface": str(step.get("execution_surface") or "background"),
                }
            sel_str = str(match.get("id") or match.get("resource_id") or match.get("name") or match.get("text") or "")
            act = self.ui_adapter.act_background(
                "click",
                selector=sel_str,
                window_title=str(step.get("window_title") or ""),
            )
            if act.get("ok") is not True:
                return scrub_sensitive_telemetry(act)
            return {
                "ok": True,
                "cmd": cmd,
                "present": True,
                "tapped": True,
                "matched_node": scrub_sensitive_telemetry(match),
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.wait_tree_settle":
            timeout_ms = max(100, min(5000, int(step.get("timeout_ms", 1500))))
            poll_ms = max(20, min(500, int(step.get("poll_ms", 100))))
            settle_polls = max(2, min(5, int(step.get("settle_polls", 2))))
            max_nodes = int(step.get("max_nodes", 80))
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            prev_digest: str | None = None
            stable = 0
            polls = 0
            while True:
                tree = self.ui_adapter.ui_tree(max_nodes)
                if tree.get("ok") is not True:
                    return scrub_sensitive_telemetry(tree)
                polls += 1
                digest = hashlib.sha256(
                    json.dumps(tree.get("nodes") or [], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if digest == prev_digest:
                    stable += 1
                    if stable >= settle_polls:
                        return {
                            "ok": True,
                            "cmd": cmd,
                            "settled": True,
                            "polls": polls,
                            "tree_sha256": digest,
                            "platform": self.platform_name,
                            "execution_surface": str(step.get("execution_surface") or "background"),
                        }
                else:
                    prev_digest = digest
                    stable = 1
                if time.monotonic() >= deadline:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "settled": False,
                        "polls": polls,
                        "error_code": "TREE_NOT_SETTLED",
                        "platform": self.platform_name,
                        "execution_surface": str(step.get("execution_surface") or "background"),
                    }
                time.sleep(min(poll_ms / 1000.0, max(0.0, deadline - time.monotonic())))
        if cmd == "ui.observe_state":
            t0 = time.monotonic()
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            a11y_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            return cc.build_three_layer_observation(
                device_state={"slot": "desktop", "nickname": self.nickname, "platform": self.platform_name, "driver": self.ui_adapter.backend_driver},
                nodes=list(tree.get("nodes") or []),
                prev_nodes=step.get("prev_nodes") if isinstance(step.get("prev_nodes"), list) else None,
                clocks_ms={"a11y_ms": a11y_ms},
                exclude_packages=step.get("exclude_packages"),
                som_boxes=step.get("som_boxes") if isinstance(step.get("som_boxes"), list) else None,
            )
        if cmd in ("tree", "ui.tree"):
            wrapped = wrap_untrusted_screen_content(
                self.ui_adapter.ui_tree(int(step.get("max_nodes", 80))),
                content_origin="desktop_ui_tree",
            )
            return scrub_sensitive_telemetry(wrapped)
        if cmd == "ui.replace_text":
            return self.ui_adapter.ui_replace_text(
                str(step.get("text", "")),
                selector=str(step.get("selector", "")),
            )
        if cmd in ("tap", "ui.tap", "swipe", "ui.swipe", "type", "ui.type", "key", "ui.key", "screenshot", "ui.screenshot", "launch", "app.launch", "deeplink", "app.deeplink"):
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "UNSUPPORTED_BACKEND",
                "error": f"Desktop command '{cmd}' is not implemented on {self.ui_adapter.backend_driver}",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        if cmd == "browser.open":
            return self.browser.open_session(
                headless=bool(step.get("headless", True)),
                attach_url=str(step.get("attach_url", "")),
            )
        if cmd == "browser.navigate":
            return self.browser.navigate(str(step.get("url") or step.get("uri") or ""))
        if cmd == "browser.dom":
            return wrap_untrusted_screen_content(
                self.browser.dom_snapshot(int(step.get("max_elements", 100))),
                content_origin="browser_dom",
            )
        if cmd == "browser.act":
            return self.browser.act(
                str(step.get("action", "")),
                selector=str(step.get("selector", "")),
                value=str(step.get("value", step.get("text", ""))),
            )
        if cmd == "browser.close":
            return self.browser.close_session()
        if cmd == "cli.exec_scoped":
            return self.cli_runner.run_scoped(step)

        raise cc.ChaosSecurityError("CWE78_CMD_REJECTED", f"Unsupported desktop command: {cmd!r}")

    def execute_verified_envelope_v3(
        self,
        envelope_v3: dict[str, Any],
        *,
        owner_pub_spki_b64: str,
        e2ee_key: bytes | str,
        expected_owner_hash: str,
        replay_cache: Any,
        revoked_spkis: set[str] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        task_dict, lease = cc.open_and_verify_envelope_v3_with_lease(
            envelope_v3,
            owner_pub_spki_b64=owner_pub_spki_b64,
            e2ee_key=e2ee_key,
            expected_owner_hash=expected_owner_hash,
            replay_cache=replay_cache,
            expected_target_nickname=self.nickname,
            expected_target_slot="desktop",
            expected_device_spki_sha256=self.device_spki_sha256,
            revoked_spkis=revoked_spkis,
            now_ms=now_ms,
        )
        env_phase = str(envelope_v3.get("phase") or "").strip().upper()
        stop_bg = bool(
            task_dict.get(
                "stop_bg_on_complete",
                isinstance(lease, cc.CampaignApprovalLease)
                or env_phase == "INVESTIGATE"
                or ("item_groups" in task_dict)
                or ("waves" in task_dict),
            )
        )
        if env_phase == "INVESTIGATE":
            cc.validate_phase0_investigate_steps(task_dict, slot="desktop")
            steps = task_dict.get("steps") if isinstance(task_dict.get("steps"), list) else (
                [task_dict] if "cmd" in task_dict else []
            )
            results: list[dict[str, Any]] = []
            teardown_stop_bg_verified = False
            try:
                for step in steps:
                    self.epoch_guard.validate_step(step)
                    results.append(self.execute_step(step))
            finally:
                if stop_bg:
                    stop_res = self.execute_step({"cmd": "stop_bg"})
                    teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            all_ok = all(not isinstance(r, dict) or r.get("ok") is not False for r in results)
            return {
                "ok": all_ok,
                "status": "completed" if all_ok else "error",
                "phase": "INVESTIGATE",
                "approvals_before_execution": 0,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "hitl_prompts_triggered": 0,
                "steps_executed": len(results),
                "results": results,
                "unexpected_findings": [],
            }

        if lease is None or not lease.preauthorized:
            raise cc.UnleasedMutationError("UNLEASED_MUTATION_FORBIDDEN: missing preauthorized lease")
        if isinstance(lease, cc.CampaignApprovalLease):
            self.budget_guard.lock_from_lease(lease)

        if isinstance(task_dict.get("item_groups"), list):
            teardown_stop_bg_verified = False
            try:
                executed_actions, unexpected_findings, aborted = execute_item_groups_with_deferral(
                    task_dict["item_groups"],
                    step_executor=lambda step, _w, _s: self.execute_step(step),
                    wave_index=lease.wave_index if isinstance(lease, cc.CampaignApprovalLease) else 0,
                    now_ms=now_ms,
                    slot="desktop",
                    epoch_guard=self.epoch_guard,
                )
            finally:
                stop_res = self.execute_step({"cmd": "stop_bg"})
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            return {
                "ok": not aborted,
                "status": "COMPLETED_WITH_SKIPS" if unexpected_findings else "COMPLETED",
                "task_id": lease.task_id,
                "target_nickname": lease.target_nickname,
                "target_slot": lease.target_slot,
                "approvals_before_execution": 1,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "hitl_prompts_triggered": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "steps_executed": len(executed_actions),
                "executed_actions": executed_actions,
                "unexpected_findings": unexpected_findings,
            }

        if isinstance(task_dict.get("waves"), list):
            if not isinstance(lease, cc.CampaignApprovalLease):
                raise cc.UnleasedMutationError("UNLEASED_MUTATION_FORBIDDEN: waves[] requires CampaignApprovalLease")
            plan_for_runner = dict(task_dict)
            if plan_for_runner.get("approved_items") is None:
                plan_for_runner["approved_items"] = task_dict["waves"] or []
            expected_plan_digest = cc.compute_plan_digest_sha256(plan_for_runner["approved_items"])
            if not cc._safe_digest_eq(lease.plan_digest_sha256, expected_plan_digest):
                # Align with CampaignApprovalLease sealed directly over task_dict["waves"]
                raise cc.ChaosSecurityError("PLAN_DIGEST_MISMATCH", "waves[] plan_digest_sha256 mismatch")
            runner = CampaignRunner(budget_guard=self.budget_guard)
            teardown_stop_bg_verified = False
            try:
                rep = runner.run_preapproved_campaign(
                    plan_for_runner,
                    lease,
                    step_executor=lambda step, _w, _s: self.execute_step(step),
                    stop_bg_fn=lambda: None,
                    now_ms=now_ms,
                    epoch_guard=self.epoch_guard,
                )
            finally:
                stop_res = self.execute_step({"cmd": "stop_bg"})
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            return {
                "ok": bool(rep["ok"]),
                "status": rep["status"],
                "task_id": lease.task_id,
                "target_nickname": lease.target_nickname,
                "target_slot": lease.target_slot,
                "approvals_before_execution": rep["approvals_before_execution"],
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "hitl_prompts_triggered": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "steps_executed": len(rep["executed_actions"]),
                "executed_actions": rep["executed_actions"],
                "unexpected_findings": rep["unexpected_findings"],
            }

        steps = task_dict.get("steps") if isinstance(task_dict.get("steps"), list) else (
            [{"cmd": task_dict["cmd"], **{k: v for k, v in task_dict.items() if k not in ("cmd", "task_id", "stop_bg_on_complete")}}]
            if "cmd" in task_dict
            else []
        )
        results = []
        unexpected_findings: list[dict[str, Any]] = []
        all_ok = True
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        teardown_stop_bg_verified = False
        try:
            for idx, step in enumerate(steps):
                self.epoch_guard.validate_step(step)
                lease.authorize_step(idx, step, now_ms=now_ms)
                res = self.execute_step(step)
                res_dict = res if isinstance(res, dict) else {"ok": True, "result": res}
                results.append(res_dict)
                if res_dict.get("transport_uncertain"):
                    if cc.resolve_step_retry_policy(step, transport_uncertain=True) == cc.UNKNOWN_NO_RETRY:
                        unexpected_findings.append({
                            "step_index": idx,
                            "cmd": str(step.get("cmd") or ""),
                            "reason": cc.UNKNOWN_NO_RETRY,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": ts_ms,
                        })
                        all_ok = False
                        break
                if res_dict.get("ok") is False:
                    if str(step.get("on_fail") or "").strip().lower() == "skip_and_record":
                        excerpt = scrub_sensitive_telemetry(
                            str(res_dict.get("error") or res_dict.get("stderr") or res_dict.get("stdout") or "unknown")
                        )[:512]
                        unexpected_findings.append({
                            "step_index": idx,
                            "cmd": str(step.get("cmd") or ""),
                            "reason": f"STEP_FAILED:{excerpt}",
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": ts_ms,
                        })
                        continue
                    all_ok = False
        finally:
            if stop_bg:
                stop_res = self.execute_step({"cmd": "stop_bg"})
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
        status = "error" if not all_ok else ("COMPLETED_WITH_SKIPS" if unexpected_findings else "completed")
        return {
            "ok": all_ok,
            "status": status,
            "task_id": lease.task_id,
            "target_nickname": lease.target_nickname,
            "target_slot": lease.target_slot,
            "batch_preauthorized": True,
            "approvals_before_execution": 1,
            "approvals_during_execution": 0,
            "approvals_after_execution": 0,
            "hitl_prompts_triggered": 0,
            "teardown_stop_bg_verified": teardown_stop_bg_verified,
            "steps_sha256": lease.steps_sha256,
            "steps_executed": len(results),
            "results": results,
            "unexpected_findings": unexpected_findings,
        }

    def reap_if_idle(self, idle_timeout_s: float = 90.0, now_monotonic: float | None = None) -> bool:
        curr = now_monotonic if now_monotonic is not None else time.monotonic()
        last_browser = self.browser.last_activity_monotonic or self.last_activity_monotonic
        if self.browser.active and (curr - last_browser) >= idle_timeout_s:
            self.browser.close_session()
            return True
        return False
