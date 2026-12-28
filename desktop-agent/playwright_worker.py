#!/usr/bin/env python3
"""
playwright_worker.py - Out-of-process stdio JSON-RPC 2.0 Playwright browser worker (ADR-008).

Runs under `~/.chaos-control/runtime/browser-venv/bin/python` (so `chaos_desktop_daemon.py`
stays 100% Python stdlib on system `/usr/bin/python3` with `gi.repository.Atspi` intact).

Security invariants:
  - Pure stdlib at import time; `playwright` is imported lazily only when starting real sessions.
  - Zero remote CDP (`NON_LOOPBACK_REFUSED`), zero `input()`, `shell=False`, scrubbed env.
  - `live_attach` NEVER attaches `BrowserWatchdog` (`_owns_browser = False`), NEVER kills user PID,
    tracks `_owned_target_ids` (default `tab_policy="new_tab"` with `Target.createTarget(background=True)`),
    preserves user tabs, and hard-blocks `browser.storage_save` / `browser.storage_load` with
    `LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN`.
  - `browser.upload_file` enforces `ignore_guard.confine_realpath` + `O_NOFOLLOW` + `S_ISREG`
    and rejects symlinks/secrets/outside-workspace paths with `UPLOAD_PATH_FORBIDDEN`.
  - `browser.screenshot` forbids `Runtime.enable` and DOM mutation (`validate_cdp_som_commands`).
  - All `ws://127.0.0.1:<port>/devtools/browser/<uuid>` strings are redacted before returning/logging.
"""

from __future__ import annotations

import base64
import errno
import json
import os
import queue
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = Path(__file__).resolve().parent
for _p in (str(REPO_ROOT), str(DESKTOP_AGENT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from browser_bridge import (  # noqa: E402
    BrowserBridgeError,
    CDP_ATTACH_CONSENT_REQUIRED,
    DEVTOOLS_PORT_STALE,
    NON_LOOPBACK_REFUSED,
    check_profile_lock,
    classify_cdp_attach_error,
    discover_devtools_active_port,
    paint_som_overlay_pixels,
    redact_devtools_ws_url,
    validate_cdp_som_commands,
    _require_loopback_url,
)
from browser_domain_guard import (  # noqa: E402
    BROWSER_DOMAIN_DENIED,
    LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN,
    authorize_browser_url,
    authorize_live_attach_target,
    authorize_target,
    auto_attach_params,
    discover_targets_params,
    guard_live_profile_cookie_export,
    has_domain_policy,
    intercept_redirect,
    route_decision,
    scrub_oauth_url_params,
)
from browser_watchdog import BrowserWatchdog, sweep_unlocked_profile  # noqa: E402
from cdp_trace_collector import CdpTraceCollector  # noqa: E402
from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from ignore_guard import confine_realpath  # noqa: E402
from security.egress_url_classifier import classify_egress_url  # noqa: E402

UPLOAD_PATH_FORBIDDEN = "UPLOAD_PATH_FORBIDDEN"
VALID_BROWSER_MODES = frozenset({"isolated", "persistent_profile", "live_attach"})
VALID_TAB_POLICIES = frozenset({"new_tab", "active_tab", "foreground"})
VALID_ACT_ACTIONS = frozenset({"click", "fill", "replace_text", "press", "hover", "select", "check", "scroll"})
_ALLOWED_BROWSER_SCHEMES = frozenset({"http", "https", "about"})
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MAX_RPC_LINE_BYTES = 8 * 1024 * 1024
_MAX_DOM_INLINE_BYTES = 48 * 1024
_MAX_WAIT_FOR_MS = 30_000
_MAX_STORAGE_STATE_BYTES = 8 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_UPLOAD_FORBIDDEN_BASENAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "owner_signing_key.pem",
        "owner_e2ee_master.key",
        "relay_hmac_secret.hex",
        "cookies",
        "login data",
        "devtoolsactiveport",
    }
)
_UPLOAD_FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks")
_UPLOAD_FORBIDDEN_PARTS = frozenset({".git", ".ssh", ".gnupg", ".secrets", "secrets", ".aws"})

_WORKER_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "USER",
        "LOGNAME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "PLAYWRIGHT_BROWSERS_PATH",
        "SYSTEMROOT",
        "LOCALAPPDATA",
    }
)
_SECRET_ENV_SUBSTRINGS = ("TOKEN", "KEY", "SECRET", "PASS", "AUTH", "COOKIE")


class WorkerError(RuntimeError):
    def __init__(self, error_code: str, detail: str = "") -> None:
        safe_detail = redact_devtools_ws_url(scrub_sensitive_telemetry(str(detail or "")))
        super().__init__(f"{error_code}: {safe_detail}" if safe_detail else error_code)
        self.error_code = str(error_code or "BROWSER_BACKEND_FAILED")
        self.detail = safe_detail


def validate_safe_identifier(value: str, *, label: str) -> str:
    clean = str(value or "").strip()
    if (
        not clean
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean)
        or not _SAFE_NAME_RE.fullmatch(clean)
    ):
        raise WorkerError("PAYLOAD_INVALID", f"Invalid {label}")
    return clean


def validate_browser_mode(mode: str | None) -> str:
    clean = str(mode or "isolated").strip().lower() or "isolated"
    if clean not in VALID_BROWSER_MODES:
        raise WorkerError("PAYLOAD_INVALID", f"Unsupported browser mode {mode!r}")
    return clean


def validate_tab_policy(tab_policy: str | None, *, mode: str) -> str:
    default = "new_tab" if mode == "live_attach" else "active_tab"
    clean = str(tab_policy or default).strip().lower() or default
    if clean not in VALID_TAB_POLICIES:
        raise WorkerError("PAYLOAD_INVALID", f"Unsupported tab_policy {tab_policy!r}")
    return clean


def scrub_worker_env(
    base_env: dict[str, str] | None = None,
    *,
    extra_scrub_env: Iterable[str] = (),
) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    extra = {str(k).strip().upper() for k in extra_scrub_env if str(k).strip()}
    out: dict[str, str] = {}
    for k, v in src.items():
        ku = str(k).upper()
        if ku not in _WORKER_ENV_ALLOWLIST:
            continue
        if ku in extra or any(tok in ku for tok in _SECRET_ENV_SUBSTRINGS):
            continue
        out[str(k)] = str(v)
    out["PYTHONUNBUFFERED"] = "1"
    return out


def _strip_invisible(text: str) -> str:
    norm = unicodedata.normalize("NFKC", str(text or ""))
    return "".join(ch for ch in norm if unicodedata.category(ch) != "Cf").lower()


def _is_trusted_exec_and_dir(exec_path: Path, *, check_dir_symlink: bool = True) -> bool:
    try:
        parent = exec_path.parent
        if check_dir_symlink and (parent.is_symlink() or parent.parent.is_symlink()):
            return False
        pst = os.lstat(parent)
        if not stat.S_ISDIR(pst.st_mode):
            return False
        uid = os.geteuid() if hasattr(os, "geteuid") else None
        if os.name != "nt":
            if (stat.S_IMODE(pst.st_mode) & 0o022) != 0:
                return False
            if uid is not None and pst.st_uid not in (uid, 0):
                return False
        if not exec_path.exists() or not exec_path.is_file() or not os.access(exec_path, os.X_OK):
            return False
        est = os.stat(exec_path)
        if not stat.S_ISREG(est.st_mode):
            return False
        if os.name != "nt":
            if (stat.S_IMODE(est.st_mode) & 0o022) != 0:
                return False
            if uid is not None and est.st_uid not in (uid, 0):
                return False
        return True
    except OSError:
        return False


def resolve_browser_venv_python(
    runtime_root: str | Path | None = None,
    *,
    home: Path | None = None,
) -> Path | None:
    """Return isolated `~/.chaos-control/runtime/browser-venv` Python executable if present & owner-trusted."""
    override = os.environ.get("CHAOS_BROWSER_VENV_PYTHON", "").strip()
    if override:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in override) or ".." in Path(override).parts:
            return None
        cand = Path(override).expanduser()
        if cand.is_symlink() or any(p.is_symlink() for p in cand.parents):
            return None
        if _is_trusted_exec_and_dir(cand, check_dir_symlink=True):
            return cand
        return None
    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    base = (
        Path(runtime_root).expanduser()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime")
    )
    if base.is_symlink():
        return None
    venv_dir = base / "browser-venv"
    if venv_dir.is_symlink():
        return None
    try:
        if os.name != "nt" and venv_dir.exists():
            vst = os.lstat(venv_dir)
            uid = os.geteuid() if hasattr(os, "geteuid") else None
            if (stat.S_IMODE(vst.st_mode) & 0o022) != 0 or (uid is not None and vst.st_uid != uid):
                return None
    except OSError:
        return None
    candidates = (
        [venv_dir / "Scripts" / "python.exe", venv_dir / "bin" / "python"]
        if os.name == "nt"
        else [venv_dir / "bin" / "python", venv_dir / "bin" / "python3"]
    )
    for cand in candidates:
        if _is_trusted_exec_and_dir(cand, check_dir_symlink=True):
            return cand
    return None


def _ensure_private_profile_dir(profile_name: str, *, profiles_root: Path | None = None) -> Path:
    clean_name = validate_safe_identifier(profile_name, label="profile_name")
    root = (profiles_root or (Path.home() / ".chaos-control" / "browser-profiles")).expanduser()
    if root.is_symlink():
        raise WorkerError("PROFILE_PATH_INVALID", "browser-profiles root symlink refused")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(root, 0o700)
    target = root / clean_name
    if target.is_symlink():
        raise WorkerError("PROFILE_PATH_INVALID", "profile directory symlink refused")
    resolved_root = root.resolve()
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(target, 0o700)
    if target.resolve().parent != resolved_root:
        raise WorkerError("PROFILE_PATH_INVALID", "profile directory escapes profiles root")
    return target


def _has_symlink_component_between(root: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(root)
    except ValueError:
        return True
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _is_forbidden_secret_rel(name: str, rel_path: str) -> bool:
    low_name = str(name or "").lower()
    rel_parts_lower = {part.lower() for part in Path(rel_path).parts}
    return bool(
        low_name in _UPLOAD_FORBIDDEN_BASENAMES
        or low_name.startswith(".env.")
        or any(low_name.endswith(suf) for suf in _UPLOAD_FORBIDDEN_SUFFIXES)
        or bool(rel_parts_lower & _UPLOAD_FORBIDDEN_PARTS)
    )


def _open_confined_upload_fd(
    raw: str,
    roots: list[Path],
) -> tuple[int, Path]:
    if not isinstance(raw, str) or not raw.strip():
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "empty upload path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "control characters in upload path")
    p_raw = Path(raw)
    if ".." in p_raw.parts:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "parent traversal in upload path rejected")

    matched_path: Path | None = None
    matched_rel: str = ""
    for root in roots:
        candidate = p_raw if p_raw.is_absolute() else (root / p_raw)
        if candidate.is_symlink() or _has_symlink_component_between(root, candidate):
            continue
        decision = confine_realpath(root, candidate)
        if decision.get("ok"):
            matched_path = Path(str(decision["path"]))
            matched_rel = str(decision.get("relative") or "")
            break
    if matched_path is None:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload path escapes workspace, is symlinked, or is ignored")

    if _is_forbidden_secret_rel(matched_path.name, matched_rel):
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "sensitive or secret file forbidden for browser.upload_file")

    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        if _O_NOFOLLOW == 0 and matched_path.is_symlink():
            raise WorkerError(UPLOAD_PATH_FORBIDDEN, "symlink upload refused")
        fd = os.open(matched_path, flags)
    except WorkerError:
        raise
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", 40):
            raise WorkerError(UPLOAD_PATH_FORBIDDEN, "symlink upload refused") from exc
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, f"upload file unreadable ({exc.errno})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload target must be a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd, matched_path


_MAX_UPLOAD_STAGE_BYTES = 512 * 1024 * 1024


def stage_upload_files(
    raw_paths: list[str] | tuple[str, ...] | str,
    allowed_workspace_roots: Iterable[str | Path],
    *,
    stage_dir: Path,
) -> tuple[list[str], list[str]]:
    """Validate and copy upload file descriptors into a private 0700 stage dir to eliminate TOCTOU."""
    if isinstance(raw_paths, str):
        items = [raw_paths]
    elif isinstance(raw_paths, (list, tuple)):
        items = list(raw_paths)
    else:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload paths must be a non-empty string or list")
    if not items or len(items) > 32:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload paths must contain 1..32 regular files")
    roots = [Path(r).expanduser().resolve() for r in allowed_workspace_roots if str(r).strip()]
    if not roots:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "allowed_workspace_roots is required for browser.upload_file")

    if stage_dir.is_symlink():
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "staging dir symlink refused")
    stage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(stage_dir, 0o700)

    staged_paths: list[str] = []
    display_names: list[str] = []
    total_bytes = 0
    for idx, raw in enumerate(items):
        rfd, matched_path = _open_confined_upload_fd(raw, roots)
        safe_leaf = re.sub(r"[^A-Za-z0-9._-]+", "_", matched_path.name)[:120] or f"file_{idx}"
        dst_dir = stage_dir / f"f{idx}"
        dst_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dst = dst_dir / safe_leaf
        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        try:
            wfd = os.open(dst, wflags, 0o600)
            try:
                while True:
                    chunk = os.read(rfd, 65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > _MAX_UPLOAD_STAGE_BYTES:
                        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "staged upload exceeds size limit")
                    view = memoryview(chunk)
                    while view:
                        n = os.write(wfd, view)
                        view = view[n:]
            finally:
                os.close(wfd)
        finally:
            os.close(rfd)
        staged_paths.append(str(dst))
        display_names.append(matched_path.name)
    return staged_paths, display_names


def validate_upload_paths(
    raw_paths: list[str] | tuple[str, ...] | str,
    allowed_workspace_roots: Iterable[str | Path],
) -> list[str]:
    """Fail-closed upload file confinement: `confine_realpath` + no symlink ancestors + `O_NOFOLLOW` + `S_ISREG`."""
    if isinstance(raw_paths, str):
        items = [raw_paths]
    elif isinstance(raw_paths, (list, tuple)):
        items = list(raw_paths)
    else:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload paths must be a non-empty string or list")
    if not items or len(items) > 32:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "upload paths must contain 1..32 regular files")

    roots = [Path(r).expanduser().resolve() for r in allowed_workspace_roots if str(r).strip()]
    if not roots:
        raise WorkerError(UPLOAD_PATH_FORBIDDEN, "allowed_workspace_roots is required for browser.upload_file")

    confined_paths: list[str] = []
    for raw in items:
        fd, matched_path = _open_confined_upload_fd(raw, roots)
        os.close(fd)
        confined_paths.append(str(matched_path))

    return confined_paths


def _validate_storage_file_path(
    raw_path: str | Path,
    allowed_roots: Iterable[str | Path] | None = None,
) -> Path:
    text = str(raw_path or "").strip()
    if not text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise WorkerError("STORAGE_STATE_INVALID", "invalid storage_state path")
    roots = [Path(r).expanduser().resolve() for r in (allowed_roots or ()) if str(r).strip()]
    if not roots:
        raise WorkerError("STORAGE_STATE_INVALID", "storage_state requires configured allowed_storage_roots")
    p = Path(text).expanduser()
    if p.is_symlink() or ".." in p.parts:
        raise WorkerError("STORAGE_STATE_INVALID", "symlink or traversal storage_state path refused")

    for root in roots:
        cand = p if p.is_absolute() else (root / p)
        if cand.is_symlink() or _has_symlink_component_between(root, cand):
            continue
        resolved = cand.parent.resolve() / cand.name
        try:
            rel = resolved.relative_to(root).as_posix()
        except ValueError:
            continue
        if _is_forbidden_secret_rel(resolved.name, rel):
            raise WorkerError("STORAGE_STATE_INVALID", "sensitive or secret filename forbidden for storage_state")
        return resolved
    raise WorkerError("STORAGE_STATE_INVALID", "storage_state path escapes allowed roots or traverses symlink")


class PlaywrightWorkerRuntime:
    """In-worker browser session controller supporting real Playwright and deterministic mock mode."""

    def __init__(
        self,
        *,
        mock_mode: bool = False,
        profiles_root: Path | None = None,
    ) -> None:
        self.mock_mode = bool(mock_mode)
        self.profiles_root = profiles_root
        self.active = False
        self.mode = "isolated"
        self.tab_policy = "active_tab"
        self.headless = True
        self.current_url = "about:blank"
        self.allowed_domains: list[str] | None = None
        self.prohibited_domains: list[str] | None = None
        self.blocked_apps: tuple[str, ...] = ()
        self.allowed_workspace_roots: list[Path] = []
        self._viewport: dict[str, int] = {"width": 1440, "height": 900}
        self._root_font_scale_pct: int = 100
        self._guarded_target_ids: set[str] = set()
        self._closeable_target_ids: set[str] = set()
        self._owned_target_ids: set[str] = self._closeable_target_ids
        self._page_target_ids: dict[int, str] = {}
        self._user_target_ids: set[str] = set()
        self._upload_stage_dirs: list[Path] = []
        self._mock_tabs: list[dict[str, Any]] = []
        self._mock_dom_fields: dict[str, str] = {}
        self._mock_uploaded_files: list[str] = []
        self._dom_generation = 0
        self._dom_ref_map: dict[str, dict[str, Any]] = {}
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._browser_cdp: Any = None
        self._worker_guard_cdp: Any = None
        self._worker_guard_cdps: list[Any] = []
        self._owns_browser = False
        self._owns_context = False
        self._owns_page = False
        self._watchdog: BrowserWatchdog | None = None
        self._trace: CdpTraceCollector | None = None
        self._mock_trace_active = False
        self._mock_trace_path: Path | None = None
        self.worker_guard_events: list[dict[str, Any]] = []

    def _policy(self) -> dict[str, Any]:
        return {
            "allowed_domains": self.allowed_domains,
            "prohibited_domains": self.prohibited_domains,
        }

    def _reauthorize_live_url(self, live_url: str, requested: str) -> str:
        checked = intercept_redirect(requested, live_url or requested, **self._policy())
        if not checked.get("ok"):
            raise WorkerError(
                str(checked.get("error_code") or BROWSER_DOMAIN_DENIED),
                str(checked.get("reason") or "redirected URL denied"),
            )
        return live_url or requested

    def _tab_matches_blocked(self, url: str, title: str) -> bool:
        if not self.blocked_apps:
            return False
        hay = _strip_invisible(f"{url} {title}")
        return any(tok and _strip_invisible(tok) in hay for tok in self.blocked_apps)

    def _resolve_page_target_id(self, page: Any) -> str:
        cached = self._page_target_ids.get(id(page))
        if cached:
            return cached
        if self._context is not None:
            try:
                cdp = self._context.new_cdp_session(page)
                try:
                    info = cdp.send("Target.getTargetInfo", {})
                    tid = str(((info or {}).get("targetInfo") or {}).get("targetId") or "")
                    if tid:
                        self._page_target_ids[id(page)] = tid
                        return tid
                finally:
                    try:
                        cdp.detach()
                    except Exception:
                        pass
            except Exception:
                pass
        return f"page-{id(page)}"

    def _install_domain_guards(self) -> None:
        if not has_domain_policy(self.allowed_domains, self.prohibited_domains) or self._context is None:
            return
        policy = self._policy()

        def _route(route: Any) -> None:
            if route_decision(str(route.request.url or ""), **policy).get("ok"):
                route.continue_()
            else:
                route.abort("blockedbyclient")

        def _handle_target_event(event: Any, *, parent_owned: bool) -> None:
            info = (event or {}).get("targetInfo") if isinstance(event, dict) else None
            if self.mode == "live_attach":
                ttype = str((info or {}).get("type") or "") if isinstance(info, dict) else ""
                is_child_target = ttype in ("iframe", "worker", "service_worker", "shared_worker")
                verdict = authorize_live_attach_target(
                    info,
                    owned_target_ids=self._guarded_target_ids | self._closeable_target_ids,
                    parent_owned=bool(parent_owned and is_child_target),
                    **policy,
                )
                promoted = str(verdict.get("promote_owned_target_id") or "")
                if promoted:
                    self._guarded_target_ids.add(promoted)
                    if not is_child_target:
                        self._closeable_target_ids.add(promoted)
            else:
                verdict = authorize_target(info, **policy)
            if verdict.get("action") == "close" and verdict.get("target_id"):
                try:
                    cdp_target = self._browser_cdp or self._worker_guard_cdp
                    if cdp_target is not None:
                        cdp_target.send("Target.closeTarget", {"targetId": verdict["target_id"]})
                except Exception as exc:
                    verdict = dict(verdict, close_error=type(exc).__name__)
            self.worker_guard_events.append(verdict)

        def _attach_page_cdp_guard(pg: Any) -> Any:
            cdp = self._context.new_cdp_session(pg)
            self._worker_guard_cdps.append(cdp)
            cdp.on("Target.attachedToTarget", lambda ev: _handle_target_event(ev, parent_owned=True))
            cdp.on("Target.targetCreated", lambda ev: _handle_target_event(ev, parent_owned=False))
            cdp.on("Target.targetInfoChanged", lambda ev: _handle_target_event(ev, parent_owned=False))
            cdp.send("Target.setAutoAttach", auto_attach_params())
            cdp.send("Target.setDiscoverTargets", discover_targets_params())
            return cdp

        if self.mode == "live_attach":
            def _on_popup(popup_page: Any) -> None:
                ptid = self._resolve_page_target_id(popup_page)
                self._guarded_target_ids.add(ptid)
                self._closeable_target_ids.add(ptid)
                try:
                    popup_page.route("**/*", _route)
                    popup_page.on("popup", _on_popup)
                    _attach_page_cdp_guard(popup_page)
                except Exception:
                    pass

            if self._page is not None:
                self._page.route("**/*", _route)
                self._page.on("popup", _on_popup)
        else:
            self._context.route("**/*", _route)
        self._worker_guard_cdp = _attach_page_cdp_guard(self._page)

    def _attach_watchdog(self, profile_dir: Path | None = None) -> None:
        if self.mode == "live_attach" or not self._owns_browser:
            return
        child_pid = None
        proc_root = Path("/proc")
        if proc_root.is_dir():
            children: dict[int, list[int]] = {}
            comms: dict[int, str] = {}
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    raw_stat = (entry / "stat").read_text(encoding="utf-8")
                    lparen = raw_stat.find("(")
                    rparen = raw_stat.rfind(")")
                    if lparen == -1 or rparen == -1 or rparen <= lparen:
                        continue
                    comm = raw_stat[lparen + 1 : rparen]
                    tail = raw_stat[rparen + 2 :].split()
                    pid = int(entry.name)
                    ppid = int(tail[1])
                    comms[pid] = comm
                    children.setdefault(ppid, []).append(pid)
                except (OSError, IndexError, ValueError):
                    continue
            stack = [os.getpid()]
            seen: set[int] = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                for ch in children.get(cur, []):
                    comm = comms.get(ch, "").lower()
                    if any(tok in comm for tok in ("chrom", "headless")):
                        child_pid = ch
                        break
                    stack.append(ch)
                if child_pid is not None:
                    break
        if child_pid is None:
            return
        dog = BrowserWatchdog()
        dog.attach(child_pid, profile_dir=profile_dir)
        self._watchdog = dog

    def _cleanup_upload_staging(self) -> None:
        for d in list(self._upload_stage_dirs):
            try:
                shutil.rmtree(d, ignore_errors=True)
            except Exception:
                pass
        self._upload_stage_dirs.clear()

    def _teardown_real(self) -> None:
        self._cleanup_upload_staging()
        if self._trace is not None:
            try:
                self._trace.close()
            except Exception:
                pass
            self._trace = None
        if self.mode == "live_attach":
            if self._browser_cdp is not None:
                for tid in list(self._closeable_target_ids):
                    try:
                        self._browser_cdp.send("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
            elif self._page is not None and self._owns_page:
                try:
                    self._page.close()
                except Exception:
                    pass
            if self._pw is not None:
                try:
                    self._pw.stop()
                except Exception:
                    pass
        else:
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
            if self._watchdog is not None:
                try:
                    self._watchdog.reap()
                except Exception:
                    pass
                self._watchdog = None
        for cdp_sess in list(self._worker_guard_cdps):
            try:
                cdp_sess.detach()
            except Exception:
                pass
        self._worker_guard_cdps.clear()
        self._page = None
        self._context = None
        self._browser = None
        self._browser_cdp = None
        self._worker_guard_cdp = None
        self._pw = None
        self._owns_browser = False
        self._owns_context = False
        self._owns_page = False
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()

    def handle_request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req = params if isinstance(params, dict) else {}
        if method == "initialize":
            pw_ok = False
            try:
                import importlib.util

                pw_ok = importlib.util.find_spec("playwright") is not None
            except Exception:
                pw_ok = False
            return {
                "ok": True,
                "worker": "playwright_worker",
                "protocol": "2.0",
                "playwright_installed": pw_ok,
                "mock_mode": self.mock_mode,
            }
        if method == "shutdown":
            self.cmd_close()
            return {"ok": True, "shutdown": True}
        if method == "browser.open":
            return self.cmd_open(req)
        if method == "browser.tabs":
            return self.cmd_tabs(req)
        if method == "browser.navigate":
            return self.cmd_navigate(req)
        if method == "browser.dom":
            return self.cmd_dom(req)
        if method == "browser.act":
            return self.cmd_act(req)
        if method == "browser.upload_file":
            return self.cmd_upload_file(req)
        if method == "browser.wait_for":
            return self.cmd_wait_for(req)
        if method == "browser.screenshot":
            return self.cmd_screenshot(req)
        if method == "browser.storage_save":
            return self.cmd_storage_save(req)
        if method == "browser.storage_load":
            return self.cmd_storage_load(req)
        if method == "browser.trace_start":
            return self.cmd_trace_start(req)
        if method == "browser.trace_stop":
            return self.cmd_trace_stop(req)
        if method == "browser.close":
            return self.cmd_close()
        raise WorkerError("CWE78_CMD_REJECTED", f"Unsupported worker method {method!r}")

    def cmd_open(self, params: dict[str, Any]) -> dict[str, Any]:
        mode = validate_browser_mode(params.get("mode"))
        tab_policy = validate_tab_policy(params.get("tab_policy"), mode=mode)
        headless = bool(params.get("headless", True))
        browser_channel = str(params.get("browser_channel") or "auto").strip().lower() or "auto"
        profile_name = str(params.get("profile_name") or "").strip()
        ws_url = str(params.get("ws_url") or params.get("attach_url") or "").strip()
        allowed_domains = params.get("allowed_domains")
        prohibited_domains = params.get("prohibited_domains")
        raw_vp_w = params.get("viewport_width")
        raw_vp_h = params.get("viewport_height")
        raw_scale = params.get("root_font_scale_pct")
        try:
            for label, raw in (("viewport_width", raw_vp_w), ("viewport_height", raw_vp_h), ("root_font_scale_pct", raw_scale)):
                if raw is not None and isinstance(raw, bool):
                    raise ValueError(f"{label} must be an integer, not bool")
            vp_w = max(320, min(3840, int(1440 if raw_vp_w is None else raw_vp_w)))
            vp_h = max(320, min(2400, int(900 if raw_vp_h is None else raw_vp_h)))
            root_scale = max(50, min(200, int(100 if raw_scale is None else raw_scale)))
        except (TypeError, ValueError, OverflowError) as exc:
            raise WorkerError("PAYLOAD_INVALID", f"Invalid viewport/scale parameter: {exc}") from exc
        blocked_apps = params.get("blocked_apps") or ()
        roots = params.get("allowed_workspace_roots") or ()

        self.allowed_domains = [str(d) for d in allowed_domains] if isinstance(allowed_domains, list) else None
        self.prohibited_domains = [str(d) for d in prohibited_domains] if isinstance(prohibited_domains, list) else None
        self.blocked_apps = tuple(str(b).strip().lower() for b in blocked_apps if str(b).strip())
        self.allowed_workspace_roots = [Path(r).expanduser().resolve() for r in roots if str(r).strip()]

        if ws_url:
            if mode != "live_attach":
                raise WorkerError("PAYLOAD_INVALID", "ws_url/attach_url is only allowed when mode='live_attach'")
            try:
                _require_loopback_url(ws_url)
            except BrowserBridgeError as exc:
                raise WorkerError(exc.error_code, str(exc)) from exc

        if self.active and not self.mock_mode:
            self.cmd_close()

        self._viewport = {"width": vp_w, "height": vp_h}
        self._root_font_scale_pct = root_scale
        self.mode = mode
        self.tab_policy = tab_policy
        self.headless = headless
        self.current_url = "about:blank"
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()
        self._user_target_ids.clear()
        focus_stolen = bool(mode == "live_attach" and tab_policy == "foreground")

        if self.mock_mode:
            ws_redacted = ""
            if mode == "live_attach":
                self._owns_browser = False
                self._owns_context = False
                self._owns_page = True
                self._watchdog = None
                if ws_url:
                    ws_redacted = redact_devtools_ws_url(ws_url)
                agent_tid = "agent-tab-1"
                self._owned_target_ids.add(agent_tid)
                self._user_target_ids.add("user-tab-1")
                self._mock_tabs = [
                    {
                        "target_id": "user-tab-1",
                        "url": "https://mail.example.com/mail/u/0/#inbox",
                        "title": "Inbox",
                        "owned_by_agent": False,
                    },
                    {
                        "target_id": agent_tid,
                        "url": "about:blank",
                        "title": "about:blank",
                        "owned_by_agent": True,
                    },
                ]
            elif mode == "persistent_profile":
                if not profile_name:
                    profile_name = "default"
                pdir = _ensure_private_profile_dir(profile_name, profiles_root=self.profiles_root)
                sweep_unlocked_profile(pdir)
                lock = check_profile_lock(pdir)
                if lock.get("locked"):
                    raise WorkerError("PROFILE_LOCKED", f"Profile locked by pid {lock.get('pid')}")
                self._owns_browser = True
                self._owns_context = True
                self._owns_page = True
                self._owned_target_ids.add("persistent-tab-1")
                self._mock_tabs = [
                    {
                        "target_id": "persistent-tab-1",
                        "url": "about:blank",
                        "title": "about:blank",
                        "owned_by_agent": True,
                    }
                ]
            else:
                self._owns_browser = True
                self._owns_context = True
                self._owns_page = True
                self._owned_target_ids.add("isolated-tab-1")
                self._mock_tabs = [
                    {
                        "target_id": "isolated-tab-1",
                        "url": "about:blank",
                        "title": "about:blank",
                        "owned_by_agent": True,
                    }
                ]
            self.active = True
            return {
                "ok": True,
                "cmd": "browser.open",
                "mode": self.mode,
                "engine": "playwright",
                "tab_policy": self.tab_policy,
                "headless": self.headless if mode != "live_attach" else False,
                "attached": mode == "live_attach",
                "focus_stolen": focus_stolen,
                "watchdog_enabled": mode != "live_attach",
                "owned_target_ids": sorted(self._owned_target_ids),
                "ws_url_redacted": ws_redacted,
            }

        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError as exc:
            raise WorkerError(
                "UNSUPPORTED_BACKEND",
                "Playwright is not installed in browser-venv. Run: ./chaos-control browser-setup --install-playwright",
            ) from exc

        profile_dir: Path | None = None
        try:
            self._pw = sync_playwright().start()
            ws_redacted = ""
            if mode == "live_attach":
                if not ws_url:
                    try:
                        found = discover_devtools_active_port(
                            browser_channel,
                            user_data_dir=params.get("user_data_dir"),
                        )
                    except BrowserBridgeError as exc:
                        raise WorkerError(exc.error_code, str(exc)) from exc
                    ws_url = str(found["ws_url"])
                _require_loopback_url(ws_url)
                ws_redacted = redact_devtools_ws_url(ws_url)
                try:
                    self._browser = self._pw.chromium.connect_over_cdp(ws_url, timeout=10_000)
                except Exception as exc:
                    err_code = classify_cdp_attach_error(
                        redact_devtools_ws_url(str(exc)),
                        port_open=True,
                        timed_out="timeout" in str(exc).lower(),
                    )
                    raise WorkerError(err_code, redact_devtools_ws_url(str(exc))) from exc
                self._owns_browser = False
                self._context = (
                    self._browser.contexts[0]
                    if self._browser.contexts
                    else self._browser.new_context(viewport=dict(self._viewport))
                )
                self._owns_context = not bool(self._browser.contexts)
                try:
                    self._browser_cdp = self._browser.new_browser_cdp_session()
                except Exception:
                    self._browser_cdp = None
                if tab_policy == "new_tab" and self._browser_cdp is not None:
                    before_ids = {id(p) for p in self._context.pages}
                    created = self._browser_cdp.send(
                        "Target.createTarget",
                        {"url": "about:blank", "background": True},
                    )
                    tid = str((created or {}).get("targetId") or "")
                    if tid:
                        self._guarded_target_ids.add(tid)
                        self._closeable_target_ids.add(tid)
                    matched_page = None
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and matched_page is None:
                        for pg in list(self._context.pages):
                            if tid and self._resolve_page_target_id(pg) == tid:
                                matched_page = pg
                                break
                            if id(pg) not in before_ids and not tid:
                                matched_page = pg
                                break
                        if matched_page is None:
                            time.sleep(0.05)
                    if matched_page is not None:
                        self._page = matched_page
                        actual_tid = tid or self._resolve_page_target_id(self._page)
                    else:
                        if tid and self._browser_cdp is not None:
                            try:
                                self._browser_cdp.send("Target.closeTarget", {"targetId": tid})
                                self._guarded_target_ids.discard(tid)
                                self._closeable_target_ids.discard(tid)
                            except Exception:
                                pass
                        self._page = self._context.new_page()
                        actual_tid = self._resolve_page_target_id(self._page)
                    self._page_target_ids[id(self._page)] = actual_tid
                    self._guarded_target_ids.add(actual_tid)
                    self._closeable_target_ids.add(actual_tid)
                    self._owns_page = True
                else:
                    if tab_policy == "new_tab":
                        self._page = self._context.new_page()
                        self._owns_page = True
                        tid = self._resolve_page_target_id(self._page)
                        self._guarded_target_ids.add(tid)
                        self._closeable_target_ids.add(tid)
                    else:
                        self._page = self._context.pages[0] if self._context.pages else self._context.new_page()
                        self._owns_page = not bool(self._context.pages)
                        tid = self._resolve_page_target_id(self._page)
                        self._guarded_target_ids.add(tid)
                        if self._owns_page:
                            self._closeable_target_ids.add(tid)
            elif mode == "persistent_profile":
                if not profile_name:
                    profile_name = "default"
                profile_dir = _ensure_private_profile_dir(profile_name, profiles_root=self.profiles_root)
                sweep_unlocked_profile(profile_dir)
                lock = check_profile_lock(profile_dir)
                if lock.get("locked"):
                    raise WorkerError("PROFILE_LOCKED", f"Profile locked by pid {lock.get('pid')}")
                launch_kwargs: dict[str, Any] = {
                    "headless": self.headless,
                    "viewport": dict(self._viewport),
                }
                if has_domain_policy(self.allowed_domains, self.prohibited_domains):
                    launch_kwargs["service_workers"] = "block"
                self._context = self._pw.chromium.launch_persistent_context(str(profile_dir), **launch_kwargs)
                self._owns_browser = True
                self._owns_context = True
                self._page = self._context.pages[0] if self._context.pages else self._context.new_page()
                self._owns_page = True
                self._attach_watchdog(profile_dir=profile_dir)
            else:
                storage_state_doc = None
                raw_state_path = params.get("storage_state_path")
                if raw_state_path:
                    checked = _validate_storage_file_path(raw_state_path, self.allowed_workspace_roots or None)
                    raw_bytes = read_regular_file(checked, limit=_MAX_STORAGE_STATE_BYTES)
                    if raw_bytes is not None:
                        storage_state_doc = json.loads(raw_bytes.decode("utf-8"))
                self._browser = self._pw.chromium.launch(headless=self.headless)
                self._owns_browser = True
                ctx_kwargs: dict[str, Any] = {"viewport": dict(self._viewport)}
                if storage_state_doc is not None:
                    ctx_kwargs["storage_state"] = storage_state_doc
                if has_domain_policy(self.allowed_domains, self.prohibited_domains):
                    ctx_kwargs["service_workers"] = "block"
                self._context = self._browser.new_context(**ctx_kwargs)
                self._owns_context = True
                self._page = self._context.new_page()
                self._owns_page = True
                self._attach_watchdog()

            if self._root_font_scale_pct != 100 and self._context is not None and self.mode != "live_attach":
                self._context.add_init_script(
                    f"document.addEventListener('DOMContentLoaded', () => {{ "
                    f"if (document.documentElement) document.documentElement.style.fontSize = '{int(self._root_font_scale_pct)}%'; }});"
                )
            self._install_domain_guards()
            self.current_url = str(self._page.url or "about:blank")
            self.active = True
            return {
                "ok": True,
                "cmd": "browser.open",
                "mode": self.mode,
                "engine": "playwright",
                "tab_policy": self.tab_policy,
                "headless": self.headless if mode != "live_attach" else False,
                "attached": mode == "live_attach",
                "focus_stolen": focus_stolen,
                "watchdog_enabled": mode != "live_attach",
                "owned_target_ids": sorted(self._owned_target_ids),
                "ws_url_redacted": ws_redacted,
            }
        except WorkerError:
            self._teardown_real()
            raise
        except Exception as exc:
            self._teardown_real()
            raise WorkerError("BROWSER_BACKEND_FAILED", redact_devtools_ws_url(str(exc))) from exc

    def cmd_tabs(self, _params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        tabs: list[dict[str, Any]] = []
        if self.mock_mode:
            for item in self._mock_tabs:
                raw_url = str(item.get("url") or "")
                raw_title = str(item.get("title") or "")
                if self._tab_matches_blocked(raw_url, raw_title):
                    continue
                scrubbed_url = scrub_oauth_url_params(raw_url)
                host = (urllib.parse.urlsplit(scrubbed_url).hostname or "").lower()
                tabs.append(
                    {
                        "target_id": str(item.get("target_id") or ""),
                        "host": host,
                        "url": scrubbed_url,
                        "title": scrub_sensitive_telemetry(raw_title)[:160],
                        "owned_by_agent": bool(item.get("owned_by_agent")),
                    }
                )
        elif self._context is not None:
            for idx, pg in enumerate(self._context.pages):
                try:
                    raw_url = str(pg.url or "")
                    raw_title = str(pg.title() or "")
                except Exception:
                    continue
                if self._tab_matches_blocked(raw_url, raw_title):
                    continue
                tid = self._resolve_page_target_id(pg)
                owned = (
                    (pg is self._page and self._owns_page)
                    or (tid in self._closeable_target_ids)
                    or (tid in self._guarded_target_ids)
                )
                scrubbed_url = scrub_oauth_url_params(raw_url)
                host = (urllib.parse.urlsplit(scrubbed_url).hostname or "").lower()
                tabs.append(
                    {
                        "target_id": tid if tid else f"tab-{idx}",
                        "host": host,
                        "url": scrubbed_url,
                        "title": scrub_sensitive_telemetry(raw_title)[:160],
                        "owned_by_agent": owned,
                    }
                )
        return {"ok": True, "cmd": "browser.tabs", "mode": self.mode, "tabs": tabs}

    def cmd_navigate(self, params: dict[str, Any]) -> dict[str, Any]:
        clean = str(params.get("url") or "").strip()
        parsed = urllib.parse.urlparse(clean)
        if parsed.scheme.lower() not in _ALLOWED_BROWSER_SCHEMES:
            raise WorkerError("BROWSER_SCHEME_FORBIDDEN", f"Disallowed scheme {parsed.scheme!r}")
        guarded = authorize_browser_url(clean, **self._policy())
        if not guarded.get("ok"):
            raise WorkerError(str(guarded.get("error_code") or BROWSER_DOMAIN_DENIED), str(guarded.get("reason") or ""))
        if parsed.scheme.lower() != "about":
            egress = classify_egress_url(clean, allow_loopback=True)
            if not egress.get("ok"):
                raise WorkerError(str(egress.get("error_code") or "EGRESS_URL_BLOCKED"), str(egress.get("reason") or ""))
        if not self.active:
            self.cmd_open({"mode": self.mode, "headless": self.headless})
        if self.mock_mode:
            redirect_to = str(params.get("_mock_redirect_url") or clean)
            self.current_url = self._reauthorize_live_url(redirect_to, clean)
            for tab in self._mock_tabs:
                if tab.get("owned_by_agent"):
                    tab["url"] = self.current_url
                    break
        elif self._page is not None:
            self._page.goto(clean, wait_until="domcontentloaded", timeout=30_000)
            self.current_url = self._reauthorize_live_url(str(self._page.url or clean), clean)
        return {"ok": True, "cmd": "browser.navigate", "url": scrub_oauth_url_params(self.current_url)}

    def cmd_dom(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        max_elements = max(10, min(500, int(params.get("max_elements", params.get("max_nodes", 100)))))
        self._dom_generation += 1
        self._dom_ref_map.clear()
        elements: list[dict[str, Any]] = []
        if self.mock_mode:
            idx = 1
            for sel, val in sorted(self._mock_dom_fields.items()):
                ref = f"@e{idx}"
                self._dom_ref_map[ref] = {"selector": sel, "generation": self._dom_generation}
                elements.append({"ref": ref, "tag": "input", "selector": sel, "text": str(val)[:120]})
                idx += 1
        elif self._page is not None:
            self.current_url = str(self._page.url or self.current_url)
            raw_els = self._page.evaluate(
                """(limit) => {
                    const out = [];
                    const modalSel = '[role="dialog"] a, [role="dialog"] button, [role="dialog"] input, [role="dialog"] textarea, [role="dialog"] select';
                    const mainSel = 'a,button,input,textarea,select,[role="button"],[role="textbox"],h1,h2,h3';
                    const seen = new Set();
                    for (const sel of [modalSel, mainSel]) {
                        for (const el of document.querySelectorAll(sel)) {
                            if (seen.has(el)) continue;
                            seen.add(el);
                            if (out.length >= limit) break;
                            const tag = el.tagName.toLowerCase();
                            const isPw = tag === 'input' && (el.type || '').toLowerCase() === 'password';
                            out.push({
                                tag,
                                id: el.id || '',
                                name: el.getAttribute('name') || '',
                                role: el.getAttribute('role') || '',
                                aria_label: el.getAttribute('aria-label') || '',
                                text: isPw ? '' : (el.innerText || '').trim().slice(0, 120),
                            });
                        }
                    }
                    return out;
                }""",
                max_elements,
            )
            if isinstance(raw_els, list):
                for idx, el in enumerate(raw_els, start=1):
                    if not isinstance(el, dict):
                        continue
                    ref = f"@e{idx}"
                    el_copy = dict(el)
                    el_copy["ref"] = ref
                    if el_copy.get("id"):
                        sel = f"#{el_copy['id']}"
                    elif el_copy.get("name"):
                        sel = f"{el_copy.get('tag') or '*'}[name={json.dumps(el_copy['name'])}]"
                    else:
                        sel = str(el_copy.get("tag") or "*")
                    self._dom_ref_map[ref] = {"selector": sel, "role": el_copy.get("role", ""), "name": el_copy.get("aria_label") or el_copy.get("text", ""), "generation": self._dom_generation}
                    elements.append(el_copy)

        payload = scrub_sensitive_telemetry(
            {
                "ok": True,
                "cmd": "browser.dom",
                "url": scrub_oauth_url_params(self.current_url),
                "dom_generation": self._dom_generation,
                "max_elements": max_elements,
                "elements": elements,
                "fields": dict(self._mock_dom_fields),
            }
        )
        if params.get("include_layout_qc") and not self.mock_mode and self._page is not None:
            raw_qc = self._page.evaluate(
                """() => {
                    const og = {};
                    let ogCount = 0;
                    for (const m of document.querySelectorAll('meta[property^="og:"],meta[name^="twitter:"]')) {
                        if (ogCount >= 24) break;
                        const k = (m.getAttribute('property') || m.getAttribute('name') || '').slice(0, 128);
                        if (k && !(k in og)) {
                            og[k] = (m.getAttribute('content') || '').slice(0, 512);
                            ogCount += 1;
                        }
                    }
                    const fe = [];
                    for (const b of document.querySelectorAll('.fe-block')) {
                        if (fe.length >= 64) break;
                        const r = b.getBoundingClientRect();
                        fe.push({id: (b.id || '').slice(0, 128), w: r.width, h: r.height, ratio: window.innerWidth ? r.width / window.innerWidth : 0});
                    }
                    const docEl = document.documentElement;
                    return {document_title: (document.title || '').slice(0, 512), dir: docEl?.dir || '', og_meta: og,
                            viewport: {w: window.innerWidth, h: window.innerHeight}, scroll_width: docEl?.scrollWidth || 0, fe_blocks: fe};
                }"""
            )
            if isinstance(raw_qc, dict):
                raw_qc = dict(raw_qc)
                og_raw = raw_qc.get("og_meta")
                if isinstance(og_raw, dict):
                    cleaned_og: dict[str, str] = {}
                    for idx, (k, v) in enumerate(og_raw.items()):
                        if idx >= 24:
                            break
                        ck = str(k)[:128]
                        cv = str(v)[:512]
                        if ck.lower().endswith("url") or cv.lstrip().lower().startswith(("http://", "https://")):
                            cv = scrub_oauth_url_params(cv)
                        cleaned_og[ck] = cv
                    raw_qc["og_meta"] = cleaned_og
                fe_raw = raw_qc.get("fe_blocks")
                if isinstance(fe_raw, list):
                    cleaned_fe: list[dict[str, Any]] = []
                    for item in fe_raw[:64]:
                        if isinstance(item, dict):
                            cleaned_fe.append({
                                "id": str(item.get("id") or "")[:128],
                                "w": item.get("w", 0),
                                "h": item.get("h", 0),
                                "ratio": item.get("ratio", 0),
                            })
                    raw_qc["fe_blocks"] = cleaned_fe
                if "dir" in raw_qc:
                    raw_qc["dir"] = str(raw_qc["dir"])[:32]
                if "document_title" in raw_qc:
                    ct = str(raw_qc["document_title"])[:512]
                    raw_qc["document_title"] = scrub_oauth_url_params(ct) if "://" in ct else ct
            payload["layout_qc"] = scrub_sensitive_telemetry(raw_qc)
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > _MAX_DOM_INLINE_BYTES and isinstance(payload.get("elements"), list):
            while len(encoded) > _MAX_DOM_INLINE_BYTES and payload["elements"]:
                payload["elements"].pop()
                payload["truncated"] = True
                encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > _MAX_DOM_INLINE_BYTES and isinstance(payload.get("layout_qc"), dict):
            qc = payload["layout_qc"]
            if isinstance(qc.get("fe_blocks"), list):
                while len(encoded) > _MAX_DOM_INLINE_BYTES and qc["fe_blocks"]:
                    qc["fe_blocks"].pop()
                    payload["truncated"] = True
                    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if isinstance(qc.get("og_meta"), dict):
                while len(encoded) > _MAX_DOM_INLINE_BYTES and qc["og_meta"]:
                    last_k = next(reversed(qc["og_meta"]))
                    qc["og_meta"].pop(last_k, None)
                    payload["truncated"] = True
                    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return payload

    def _resolve_locator(self, selector: str = "", ref: str = "", role: str = "", name: str = "") -> str:
        clean_ref = str(ref or "").strip()
        if clean_ref:
            entry = self._dom_ref_map.get(clean_ref)
            if not entry:
                raise WorkerError("STALE_DOM_REF", f"Unknown or stale DOM ref {clean_ref!r}")
            return str(entry.get("selector") or "")
        if selector:
            return str(selector)
        if role:
            return f"role={role}" + (f"[name={json.dumps(name)}]" if name else "")
        return ""

    def cmd_act(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action") or "").strip().lower()
        if action not in VALID_ACT_ACTIONS:
            raise WorkerError("BROWSER_ACTION_INVALID", f"Unsupported browser.act action {action!r}")
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        ref = str(params.get("ref") or "").strip()
        role = str(params.get("role") or "").strip()
        name = str(params.get("name") or "").strip()
        selector = self._resolve_locator(str(params.get("selector") or ""), ref=ref, role=role, name=name)
        value = str(params.get("value", params.get("text", "")))

        if self.mock_mode:
            if action in ("fill", "replace_text") and selector:
                self._mock_dom_fields[selector] = value
            elif action == "check" and selector:
                self._mock_dom_fields[selector] = "checked"
        elif self._page is not None:
            loc = self._page.get_by_role(role, name=name or None).first if (role and not selector.startswith(("#", ".", "/", "["))) else (
                self._page.locator(selector).first if selector else None
            )
            if action == "click":
                if loc is None:
                    raise WorkerError("PAYLOAD_INVALID", "click requires selector, ref, or role")
                loc.click(timeout=15_000)
            elif action in ("fill", "replace_text"):
                if loc is None:
                    raise WorkerError("PAYLOAD_INVALID", f"{action} requires selector, ref, or role")
                loc.fill("", timeout=15_000)
                loc.fill(value, timeout=15_000)
            elif action == "press":
                if loc is not None:
                    loc.press(value, timeout=15_000)
                else:
                    self._page.keyboard.press(value)
            elif action == "hover":
                if loc is None:
                    raise WorkerError("PAYLOAD_INVALID", "hover requires selector, ref, or role")
                loc.hover(timeout=15_000)
            elif action == "select":
                if loc is None:
                    raise WorkerError("PAYLOAD_INVALID", "select requires selector, ref, or role")
                loc.select_option(value, timeout=15_000)
            elif action == "check":
                if loc is None:
                    raise WorkerError("PAYLOAD_INVALID", "check requires selector, ref, or role")
                loc.check(timeout=15_000)
            elif action == "scroll":
                dy = int(params.get("delta_y", 400))
                dx = int(params.get("delta_x", 0))
                self._page.mouse.wheel(dx, dy)
            self.current_url = str(self._page.url or self.current_url)

        return scrub_sensitive_telemetry(
            {
                "ok": True,
                "cmd": "browser.act",
                "action": action,
                "selector": selector,
                "ref": ref,
            }
        )

    def cmd_upload_file(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        raw_paths = params.get("paths") if params.get("paths") is not None else params.get("path")
        roots = params.get("allowed_workspace_roots") or self.allowed_workspace_roots
        selector = self._resolve_locator(
            str(params.get("selector") or ""),
            ref=str(params.get("ref") or ""),
            role=str(params.get("role") or ""),
            name=str(params.get("name") or ""),
        )
        if not selector:
            raise WorkerError("PAYLOAD_INVALID", "browser.upload_file requires selector or ref")
        stage_dir = Path(tempfile.mkdtemp(prefix="chaos-pw-upload-"))
        if os.name != "nt":
            os.chmod(stage_dir, 0o700)
        self._upload_stage_dirs.append(stage_dir)
        staged_paths, display_names = stage_upload_files(raw_paths, roots, stage_dir=stage_dir)
        if self.mock_mode:
            self._mock_uploaded_files = list(staged_paths)
        elif self._page is not None:
            self._page.locator(selector).first.set_input_files(staged_paths, timeout=15_000)
        return {
            "ok": True,
            "cmd": "browser.upload_file",
            "selector": selector,
            "file_count": len(staged_paths),
            "files": display_names,
        }

    def cmd_wait_for(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        raw_timeout = params.get("timeout_ms", 5_000)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int) or not (1 <= raw_timeout <= _MAX_WAIT_FOR_MS):
            raise WorkerError("PAYLOAD_INVALID", f"timeout_ms must be an integer in [1, {_MAX_WAIT_FOR_MS}]")
        selector = str(params.get("selector") or "").strip()
        role = str(params.get("role") or "").strip()
        name = str(params.get("name") or "").strip()
        url_pattern = str(params.get("url_pattern") or "").strip()
        network_idle = bool(params.get("network_idle", False))
        if not any((selector, role, url_pattern, network_idle)):
            raise WorkerError("PAYLOAD_INVALID", "browser.wait_for requires selector, role, url_pattern, or network_idle")

        if not self.mock_mode and self._page is not None:
            if selector:
                self._page.locator(selector).first.wait_for(timeout=raw_timeout)
            elif role:
                self._page.get_by_role(role, name=name or None).first.wait_for(timeout=raw_timeout)
            elif url_pattern:
                self._page.wait_for_url(url_pattern, timeout=raw_timeout)
            elif network_idle:
                self._page.wait_for_load_state("networkidle", timeout=raw_timeout)
        return {
            "ok": True,
            "cmd": "browser.wait_for",
            "timeout_ms": raw_timeout,
            "matched": True,
        }

    def cmd_screenshot(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        cdp_cmds = params.get("cdp_commands")
        if isinstance(cdp_cmds, list):
            try:
                validate_cdp_som_commands(cdp_cmds)
            except BrowserBridgeError as exc:
                raise WorkerError(exc.error_code, str(exc)) from exc
        som_boxes = params.get("som_boxes") if isinstance(params.get("som_boxes"), list) else []
        shown_ids: list[str] = []
        if self.mock_mode:
            width = max(1, min(64, int(params.get("width", 8))))
            height = max(1, min(64, int(params.get("height", 8))))
            pixels = bytes(width * height * 3)
            if som_boxes:
                pixels, shown_ids = paint_som_overlay_pixels(pixels, width=width, height=height, boxes=som_boxes, channels=3)
            img_b64 = base64.b64encode(pixels).decode("ascii")
            return {
                "ok": True,
                "cmd": "browser.screenshot",
                "format": "rgb24-mock",
                "runtime_enabled": False,
                "dom_mutated": False,
                "som_ids": shown_ids,
                "image_b64": img_b64,
            }
        assert self._page is not None
        # Zero Runtime.enable / zero DOM injection: pure compositor Page.captureScreenshot via Playwright.
        raw_png = self._page.screenshot(full_page=False, type="png")
        return {
            "ok": True,
            "cmd": "browser.screenshot",
            "format": "png",
            "runtime_enabled": False,
            "dom_mutated": False,
            "som_ids": shown_ids,
            "bytes": len(raw_png),
            "image_b64": base64.b64encode(raw_png).decode("ascii"),
        }

    def cmd_storage_save(self, params: dict[str, Any]) -> dict[str, Any]:
        guard = guard_live_profile_cookie_export(self.mode, "browser.storage_save")
        if not guard.get("ok"):
            raise WorkerError(
                str(guard.get("error_code") or LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN),
                "browser.storage_save is forbidden in live_attach mode",
            )
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        target = _validate_storage_file_path(
            params.get("path") or "",
            params.get("allowed_storage_roots") or self.allowed_workspace_roots,
        )
        if self.mock_mode:
            state = {"cookies": [], "origins": []}
        else:
            assert self._context is not None
            state = self._context.storage_state()
        raw = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8")
        atomic_write_regular_file(target, raw, mode=0o600)
        return {"ok": True, "cmd": "browser.storage_save", "path": str(target)}

    def cmd_storage_load(self, params: dict[str, Any]) -> dict[str, Any]:
        guard = guard_live_profile_cookie_export(self.mode, "browser.storage_load")
        if not guard.get("ok"):
            raise WorkerError(
                str(guard.get("error_code") or LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN),
                "browser.storage_load is forbidden in live_attach mode",
            )
        target = _validate_storage_file_path(
            params.get("path") or "",
            params.get("allowed_storage_roots") or self.allowed_workspace_roots,
        )
        raw = read_regular_file(target, limit=_MAX_STORAGE_STATE_BYTES)
        if raw is None:
            raise WorkerError("STORAGE_STATE_INVALID", "Missing or non-regular storage state file")
        try:
            state_doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkerError("STORAGE_STATE_INVALID", f"Invalid storage state JSON: {exc}") from exc
        if not isinstance(state_doc, dict):
            raise WorkerError("STORAGE_STATE_INVALID", "Storage state JSON must be an object")
        if not self.mock_mode and self._browser is not None and self.mode == "isolated":
            ctx_kwargs: dict[str, Any] = {
                "viewport": dict(self._viewport),
                "storage_state": state_doc,
            }
            if has_domain_policy(self.allowed_domains, self.prohibited_domains):
                ctx_kwargs["service_workers"] = "block"
            new_ctx = self._browser.new_context(**ctx_kwargs)
            old_ctx = self._context
            old_page = self._page
            old_owns_ctx = self._owns_context
            old_owns_page = self._owns_page
            old_cdp = self._worker_guard_cdp
            old_cdps = list(self._worker_guard_cdps)
            try:
                new_page = new_ctx.new_page()
                self._context = new_ctx
                self._page = new_page
                self._worker_guard_cdp = None
                self._worker_guard_cdps = []
                if self._root_font_scale_pct != 100 and self._context is not None and self.mode != "live_attach":
                    self._context.add_init_script(
                        f"document.addEventListener('DOMContentLoaded', () => {{ "
                        f"if (document.documentElement) document.documentElement.style.fontSize = '{int(self._root_font_scale_pct)}%'; }});"
                    )
                self._install_domain_guards()
            except Exception:
                for cdp_sess in list(self._worker_guard_cdps):
                    try:
                        cdp_sess.detach()
                    except Exception:
                        pass
                self._context = old_ctx
                self._page = old_page
                self._worker_guard_cdp = old_cdp
                self._worker_guard_cdps = old_cdps
                try:
                    new_ctx.close()
                except Exception:
                    pass
                raise
            for cdp_sess in old_cdps:
                try:
                    cdp_sess.detach()
                except Exception:
                    pass
            if old_page is not None and old_owns_page:
                try:
                    old_page.close()
                except Exception:
                    pass
            if old_ctx is not None and old_owns_ctx:
                try:
                    old_ctx.close()
                except Exception:
                    pass
            self._owns_context = True
            self._owns_page = True
        return {"ok": True, "cmd": "browser.storage_load", "path": str(target)}

    def cmd_trace_start(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.active:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser session")
        out_dir = str(params.get("out_dir") or "").strip()
        name = str(params.get("name") or "trace").strip() or "trace"
        if not out_dir:
            raise WorkerError("PAYLOAD_INVALID", "browser.trace_start requires out_dir")
        if self.mock_mode:
            if self._mock_trace_active:
                raise WorkerError("TRACE_ALREADY_ACTIVE", "trace already active")
            collector = CdpTraceCollector(lambda _m, _p: None, out_dir)
            path = collector.start(name)
            self._trace = collector
            self._mock_trace_active = True
            self._mock_trace_path = path
            return {"ok": True, "cmd": "browser.trace_start", "path": str(path)}
        if self._context is None or self._page is None:
            raise WorkerError("BROWSER_NOT_OPEN", "No active browser page")
        if self._trace is not None and self._trace.active:
            raise WorkerError("TRACE_ALREADY_ACTIVE", "trace already active")
        cdp = self._context.new_cdp_session(self._page)
        collector = CdpTraceCollector(lambda m, p: cdp.send(m, p), out_dir)
        cdp.on("Tracing.dataCollected", collector.on_data_collected)
        path = collector.start(name)
        self._trace = collector
        return {"ok": True, "cmd": "browser.trace_start", "path": str(path)}

    def cmd_trace_stop(self, _params: dict[str, Any]) -> dict[str, Any]:
        if self._trace is None or not self._trace.active:
            raise WorkerError("TRACE_NOT_ACTIVE", "no active trace")
        try:
            res = dict(self._trace.stop(), cmd="browser.trace_stop")
        finally:
            self._trace = None
            self._mock_trace_active = False
        return res

    def cmd_close(self) -> dict[str, Any]:
        was_active = self.active
        closed_owned = sorted(self._closeable_target_ids)
        user_preserved = sorted(self._user_target_ids) if self.mode == "live_attach" else []
        if not self.mock_mode:
            self._teardown_real()
        else:
            self._cleanup_upload_staging()
            if self._trace is not None:
                try:
                    self._trace.close()
                except Exception:
                    pass
                self._trace = None
            if self.mode == "live_attach":
                self._mock_tabs = [t for t in self._mock_tabs if not t.get("owned_by_agent")]
            else:
                self._mock_tabs.clear()
            self._guarded_target_ids.clear()
            self._closeable_target_ids.clear()
            self._page_target_ids.clear()
            self._mock_dom_fields.clear()
        self.active = False
        self.current_url = "about:blank"
        return {
            "ok": True,
            "cmd": "browser.close",
            "mode": self.mode,
            "was_active": was_active,
            "closed_owned_target_ids": closed_owned,
            "preserved_user_target_ids": user_preserved,
            "user_browser_killed": False,
        }


class PlaywrightWorkerClient:
    """Stdlib-only stdio JSON-RPC 2.0 client managing the out-of-process `playwright_worker.py`."""

    def __init__(
        self,
        *,
        python_executable: str | Path | None = None,
        worker_script: str | Path | None = None,
        mock_mode: bool = False,
        profiles_root: Path | None = None,
        extra_scrub_env: Iterable[str] = (),
        default_timeout_s: float = 30.0,
    ) -> None:
        self._python_executable = Path(python_executable) if python_executable else None
        self._worker_script = Path(worker_script) if worker_script else Path(__file__).resolve()
        self._mock_mode = bool(mock_mode)
        self._profiles_root = profiles_root
        self._extra_scrub_env = tuple(extra_scrub_env)
        self._default_timeout_s = max(1.0, min(300.0, float(default_timeout_s)))
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_queue: queue.Queue[str | Exception | None] | None = None
        self._reader_thread: threading.Thread | None = None
        self._seq = 0

    def _resolve_python(self) -> Path:
        if self._python_executable is not None:
            return self._python_executable
        if self._mock_mode:
            return Path(sys.executable)
        venv_py = resolve_browser_venv_python()
        if venv_py is not None:
            return venv_py
        raise WorkerError(
            "UNSUPPORTED_BACKEND",
            "Isolated browser-venv Python not found. Run: ./chaos-control browser-setup --install-playwright",
        )

    def _start_unlocked(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        py = self._resolve_python()
        argv = [str(py), str(self._worker_script)]
        if self._mock_mode:
            argv.append("--mock")
        if self._profiles_root is not None:
            argv.extend(["--profiles-root", str(self._profiles_root)])
        env = scrub_worker_env(extra_scrub_env=self._extra_scrub_env)
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "shell": False,
            "env": env,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **popen_kwargs)
        q: queue.Queue[str | Exception | None] = queue.Queue()

        def _pump() -> None:
            assert proc.stdout is not None
            try:
                while True:
                    line = proc.stdout.readline(_MAX_RPC_LINE_BYTES + 1)
                    if not line:
                        q.put(None)
                        return
                    if len(line.encode("utf-8", errors="replace")) > _MAX_RPC_LINE_BYTES:
                        q.put(WorkerError("WORKER_RESPONSE_TOO_LARGE", "playwright_worker response exceeded 8 MiB"))
                        return
                    q.put(line)
            except Exception as exc:
                q.put(exc)

        t = threading.Thread(target=_pump, name="chaos-pw-worker-stdout", daemon=True)
        t.start()
        self._proc = proc
        self._stdout_queue = q
        self._reader_thread = t

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> dict[str, Any]:
        eff_timeout = self._default_timeout_s if timeout_s is None else max(0.5, min(300.0, float(timeout_s)))
        with self._lock:
            self._start_unlocked()
            assert self._proc is not None and self._proc.stdin is not None and self._stdout_queue is not None
            self._seq += 1
            req_id = self._seq
            frame = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}, separators=(",", ":"))
            try:
                self._proc.stdin.write(frame + "\n")
                self._proc.stdin.flush()
            except OSError as exc:
                self.terminate_hard()
                raise WorkerError("BROWSER_BACKEND_FAILED", f"worker stdin write failed: {exc}") from exc
            try:
                item = self._stdout_queue.get(timeout=eff_timeout)
            except queue.Empty as exc:
                self.terminate_hard()
                raise WorkerError("BATCH_TIMEOUT", f"playwright_worker timed out after {int(eff_timeout * 1000)}ms") from exc
            if item is None:
                self.terminate_hard()
                raise WorkerError("BROWSER_BACKEND_FAILED", "playwright_worker exited unexpectedly")
            if isinstance(item, Exception):
                self.terminate_hard()
                raise WorkerError("BROWSER_BACKEND_FAILED", str(item)) from item
            try:
                resp = json.loads(item)
            except json.JSONDecodeError as exc:
                self.terminate_hard()
                raise WorkerError("BROWSER_BACKEND_FAILED", "playwright_worker emitted invalid JSON") from exc
            if not isinstance(resp, dict):
                raise WorkerError("BROWSER_BACKEND_FAILED", "playwright_worker emitted non-object frame")
            if resp.get("id") != req_id:
                self.terminate_hard()
                raise WorkerError(
                    "WORKER_PROTOCOL_ERROR",
                    f"playwright_worker response id mismatch (expected {req_id}, got {resp.get('id')!r})",
                )
            if "error" in resp and isinstance(resp["error"], dict):
                err = resp["error"]
                data = err.get("data") if isinstance(err.get("data"), dict) else {}
                code = str(data.get("error_code") or "BROWSER_BACKEND_FAILED")
                msg = redact_devtools_ws_url(str(err.get("message") or code))
                raise WorkerError(code, msg)
            result = resp.get("result")
            return result if isinstance(result, dict) else {"ok": True, "result": result}

    def terminate_hard(self) -> None:
        """Hard-terminate the out-of-process worker group on timeout or teardown."""
        with self._lock:
            proc = self._proc
            self._proc = None
            self._stdout_queue = None
            self._reader_thread = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            own_pgrp = os.getpgrp() if (os.name != "nt" and hasattr(os, "getpgrp")) else None
            try:
                if os.name != "nt":
                    pgid = os.getpgid(proc.pid)
                    if pgid == proc.pid and pgid != own_pgrp:
                        os.killpg(pgid, signal.SIGTERM)
                    else:
                        proc.terminate()
                else:
                    proc.terminate()
            except OSError:
                pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and proc.poll() is None:
                time.sleep(0.03)
            if proc.poll() is None:
                try:
                    if os.name != "nt":
                        pgid = os.getpgid(proc.pid)
                        if pgid == proc.pid and pgid != own_pgrp:
                            os.killpg(pgid, signal.SIGKILL)
                        else:
                            proc.kill()
                    else:
                        proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass

    def close(self) -> None:
        with self._lock:
            alive = self._proc is not None and self._proc.poll() is None
        if alive:
            try:
                self.call("shutdown", {}, timeout_s=3.0)
            except Exception:
                pass
        self.terminate_hard()


def _serve_stdio(*, mock_mode: bool = False, profiles_root: Path | None = None) -> int:
    runtime = PlaywrightWorkerRuntime(mock_mode=mock_mode, profiles_root=profiles_root)
    stdin_buf = sys.stdin.buffer
    stdout = sys.stdout
    try:
        while True:
            raw_bytes = stdin_buf.readline(_MAX_RPC_LINE_BYTES + 1)
            if not raw_bytes:
                break
            if len(raw_bytes) > _MAX_RPC_LINE_BYTES and not raw_bytes.endswith(b"\n"):
                while True:
                    drain = stdin_buf.readline(65536)
                    if not drain or drain.endswith(b"\n"):
                        break
                reply = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32000,
                        "message": "Request line exceeds 8 MiB limit",
                        "data": {"error_code": "PAYLOAD_TOO_LARGE"},
                    },
                }
                stdout.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=False) + "\n")
                stdout.flush()
                continue
            line = raw_bytes.decode("utf-8", errors="strict").strip()
            if not line:
                continue
            req_id: Any = None
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise WorkerError("PAYLOAD_INVALID", "JSON-RPC frame must be an object")
                req_id = msg.get("id")
                method = str(msg.get("method") or "").strip()
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                res = runtime.handle_request(method, params)
                reply = {"jsonrpc": "2.0", "id": req_id, "result": res}
                stdout.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=False) + "\n")
                stdout.flush()
                if method == "shutdown":
                    break
            except WorkerError as exc:
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": redact_devtools_ws_url(exc.detail or exc.error_code),
                        "data": {"error_code": exc.error_code},
                    },
                }
                stdout.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=False) + "\n")
                stdout.flush()
            except Exception as exc:
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32603,
                        "message": redact_devtools_ws_url(scrub_sensitive_telemetry(str(exc))),
                        "data": {"error_code": "BROWSER_BACKEND_FAILED"},
                    },
                }
                stdout.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=False) + "\n")
                stdout.flush()
    finally:
        try:
            runtime.cmd_close()
        except Exception:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="ChaosControl out-of-process stdio JSON-RPC Playwright worker")
    ap.add_argument("--mock", action="store_true", help="Run deterministic mock browser runtime for tests")
    ap.add_argument("--profiles-root", default="", help="Optional 0700 persistent profiles root directory")
    args = ap.parse_args(argv)
    proot = Path(args.profiles_root).expanduser() if args.profiles_root else None
    return _serve_stdio(mock_mode=bool(args.mock), profiles_root=proot)


if __name__ == "__main__":
    sys.exit(main())
