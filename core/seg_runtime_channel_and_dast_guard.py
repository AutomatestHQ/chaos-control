# SPDX-License-Identifier: Apache-2.0
"""Phase-0 channel vault, loopback DAST fence, and Goldfish batch auditor (SEG-CTL-E1).

Pure Python stdlib; preserves MAX_APPROVALS = 1, MID_RUN_APPROVALS_ALLOWED = 0,
POST_RUN_APPROVALS_ALLOWED = 0, zero interactive input(), and zero PII.

Note: `validate_readonly_channel_fetch` is a pure-stdlib syntactic guard. Callers
performing outbound HTTP requests MUST also enforce connect-time IP pinning to
defend against DNS rebinding and private DNS answers.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

READONLY_HTTP_METHODS = frozenset({"GET", "HEAD"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
VALID_SLOTS = frozenset({"mobile", "desktop"})
ALLOWED_COOKIE_LOADERS = frozenset({"isolated_profile"})
DESKTOP_ONLY_PREFIXES = ("browser.", "desktop.", "cli.exec_scoped")
FORBIDDEN_HOST_BROWSER_TOKENS = (
    "google-chrome",
    "google/chrome",
    "chromium",
    "chrome/user data",
    "microsoft-edge",
    "microsoft edge",
    "edge/user data",
    "brave-browser",
    "brave/user data",
    "mozilla/firefox",
    "firefox/profiles",
    "safari/cookies",
    "library/cookies",
    "cookies.sqlite",
    "network/cookies",
    "opera software",
    "/opera/",
    "vivaldi/user data",
    "/vivaldi/",
    "browser-cookie3",
    "browser_cookie3",
    "browser_cookie",
    "rookiepy",
    "pycookiecheat",
)
_NON_GLOBAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("::/96"),
)
_LOCAL_DNS_SUFFIXES = (".localhost", ".local", ".internal", ".localtest.me", ".nip.io", ".sslip.io", ".xip.io")
_LOCAL_DNS_EXACT = frozenset({"localtest.me"})
_MACOS_OS_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})
_JINA_404_RE = re.compile(r"\A[\s\S]{0,600}?\bWarning:\s*Target URL returned error\s*:?\s*(?:404|410)\b", re.I)
_BLOCK_MARKERS = ("whoa there, pardner!", "blocked by network security")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ELOOP = getattr(errno, "ELOOP", None)
_IS_JUNCTION = getattr(os.path, "isjunction", None)
_FILE_ATTR_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _has_control_or_backslash(raw: str) -> bool:
    return "\\" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _is_link_or_junction(path: Path) -> bool:
    raw = os.fspath(path)
    if os.path.islink(raw):
        return True
    if _IS_JUNCTION is not None:
        try:
            return bool(_IS_JUNCTION(raw))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
    if os.name == "nt":
        try:
            st = os.lstat(raw)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
        if stat.S_ISLNK(st.st_mode):
            return True
        if int(getattr(st, "st_file_attributes", 0)) & _FILE_ATTR_REPARSE_POINT:
            return True
    return False


def _has_non_os_symlink_component(vpath: Path) -> bool:
    cur = vpath if vpath.is_absolute() else (Path.cwd() / vpath)
    checked: list[Path] = []
    node = cur
    while True:
        checked.append(node)
        if node.parent == node:
            break
        node = node.parent
    for comp in reversed(checked):
        if _is_link_or_junction(comp):
            if sys.platform == "darwin" and str(comp) in _MACOS_OS_SYMLINKS:
                continue
            return True
    return False


def _is_obfuscated_ipv4(host: str) -> bool:
    labels = host.split(".")
    if host.isdigit() or host.startswith("0x"):
        return True
    if all(lbl and (lbl.isdigit() or lbl.startswith("0x")) for lbl in labels):
        if len(labels) != 4:
            return True
        if any(lbl.startswith("0x") or (len(lbl) > 1 and lbl.startswith("0")) for lbl in labels):
            return True
    return False


def _unwrap_ip_candidates(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
    return candidates


def verify_isolated_channel_vault(
    vault_dir: str | Path,
    *,
    cookie_loader: str = "isolated_profile",
) -> dict[str, Any]:
    """Verify isolated 0700 channel vault without redundant chmod in immutable sandboxes."""
    if not isinstance(cookie_loader, str) or cookie_loader.strip().lower() not in ALLOWED_COOKIE_LOADERS:
        raise PermissionError(f"HOST_BROWSER_COOKIE_HARVEST_FORBIDDEN:{cookie_loader}")

    vpath = Path(vault_dir)
    norm_str = str(vpath).replace("\\", "/").lower()
    if any(tok in norm_str for tok in FORBIDDEN_HOST_BROWSER_TOKENS):
        raise PermissionError(f"HOST_BROWSER_PROFILE_PATH_FORBIDDEN:{vpath}")
    if _has_non_os_symlink_component(vpath):
        raise PermissionError(f"SYMLINK_VAULT_FORBIDDEN:{vpath}")

    if os.name == "posix" and _O_DIRECTORY and _O_NOFOLLOW:
        try:
            dfd = os.open(vpath, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno == _ELOOP:
                raise PermissionError(f"SYMLINK_VAULT_FORBIDDEN:{vpath}") from exc
            if exc.errno == errno.ENOTDIR:
                try:
                    lst = os.lstat(vpath)
                except OSError:
                    raise PermissionError(f"NON_DIR_CHANNEL_VAULT:{vpath}") from exc
                if stat.S_ISLNK(lst.st_mode):
                    raise PermissionError(f"SYMLINK_VAULT_FORBIDDEN:{vpath}") from exc
                raise PermissionError(f"NON_DIR_CHANNEL_VAULT:{vpath}") from exc
            raise
        try:
            st = os.fstat(dfd)
        finally:
            os.close(dfd)
    else:
        st = os.lstat(vpath)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"SYMLINK_VAULT_FORBIDDEN:{vpath}")
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"NON_DIR_CHANNEL_VAULT:{vpath}")

    resolved_str = str(vpath.resolve()).replace("\\", "/").lower()
    if any(tok in resolved_str for tok in FORBIDDEN_HOST_BROWSER_TOKENS):
        raise PermissionError(f"HOST_BROWSER_PROFILE_PATH_FORBIDDEN:{vpath}")

    mode = stat.S_IMODE(st.st_mode)
    chmod_skipped = False
    if os.name == "posix":
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise PermissionError(f"UNSAFE_CHANNEL_VAULT_OWNER:{st.st_uid}")
        if mode == 0o700:
            # Agent-Reach #884: skip redundant chmod when already 0700 in bwrap/sandbox
            chmod_skipped = True
        elif mode & 0o7077:
            raise PermissionError(f"UNSAFE_CHANNEL_VAULT_MODE:{oct(mode)}")

    return {
        "ok": True,
        "isolated": True,
        "mode_oct": oct(mode),
        "redundant_chmod_skipped": chmod_skipped,
    }


def validate_readonly_channel_fetch(
    method: str,
    url: str,
    *,
    pinned_shortlink_hosts: Sequence[str] = (),
    response_preview: str = "",
) -> dict[str, Any]:
    """Enforce read-only HTTP verbs, block SSRF/local-file shortlinks, and classify poison pages."""
    if not isinstance(method, str):
        raise PermissionError(f"CHANNEL_WRITE_VERB_FORBIDDEN:{method!r}")
    verb = method.strip().upper()
    if verb not in READONLY_HTTP_METHODS:
        raise PermissionError(f"CHANNEL_WRITE_VERB_FORBIDDEN:{verb}")

    if not isinstance(url, str) or _has_control_or_backslash(url):
        raise PermissionError("NON_HTTP_CHANNEL_SCHEME_FORBIDDEN:invalid_url")
    if isinstance(pinned_shortlink_hosts, (str, bytes, bytearray, Mapping)):
        raise PermissionError("SHORTLINK_HOST_MISMATCH:invalid_shortlink_hosts")
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise PermissionError(f"NON_HTTP_CHANNEL_SCHEME_FORBIDDEN:{scheme}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PermissionError("NON_HTTP_CHANNEL_SCHEME_FORBIDDEN:userinfo_forbidden")

    raw_host = parsed.hostname or ""
    if not raw_host.isascii() or "%" in raw_host:
        raise PermissionError(f"SSRF_PRIVATE_IP_FORBIDDEN:{raw_host}")
    host = raw_host.strip().lower().rstrip(".")
    if (
        not host
        or host in LOOPBACK_HOSTS
        or host in _LOCAL_DNS_EXACT
        or host.endswith(_LOCAL_DNS_SUFFIXES)
    ):
        raise PermissionError(f"SSRF_LOCAL_CHANNEL_TARGET_FORBIDDEN:{host}")
    if _is_obfuscated_ipv4(host):
        raise PermissionError(f"SSRF_PRIVATE_IP_FORBIDDEN:{host}")
    ip_cands = _unwrap_ip_candidates(host)
    if ip_cands is not None:
        for ip in ip_cands:
            if not ip.is_global or any(ip in net for net in _NON_GLOBAL_NETS if ip.version == net.version):
                raise PermissionError(f"SSRF_PRIVATE_IP_FORBIDDEN:{host}")

    if pinned_shortlink_hosts:
        allowed_short = {
            h.strip().lower().rstrip(".")
            for h in pinned_shortlink_hosts
            if isinstance(h, str) and h.strip()
        }
        if host not in allowed_short:
            raise PermissionError(f"SHORTLINK_HOST_MISMATCH:{host}")

    if response_preview:
        is_jina = host == "r.jina.ai"
        if is_jina and _JINA_404_RE.search(response_preview):
            return {"ok": False, "classification": "NOT_FOUND"}
        is_reddit_target = (
            host == "reddit.com"
            or host.endswith(".reddit.com")
            or host == "redd.it"
            or host.endswith(".redd.it")
        )
        if not is_reddit_target and is_jina:
            raw_proxied = parsed.path.lstrip("/")
            if raw_proxied and "://" not in raw_proxied:
                raw_proxied = "https://" + raw_proxied
            proxied = urlparse(raw_proxied)
            phost = (proxied.hostname or "").strip().lower().rstrip(".")
            is_reddit_target = (
                phost == "reddit.com"
                or phost.endswith(".reddit.com")
                or phost == "redd.it"
                or phost.endswith(".redd.it")
            )
        if is_reddit_target and any(m in response_preview.lower() for m in _BLOCK_MARKERS):
            return {"ok": False, "classification": "PLATFORM_BLOCKED"}

    return {"ok": True, "classification": "CLEAN_CONTENT", "host": host}


def fence_dast_and_viewer_scope(
    dast_targets: Sequence[str],
    *,
    leased_staging_hosts: Sequence[str] = (),
    viewer_host: str = "127.0.0.1",
) -> dict[str, Any]:
    """Confine active Strix-style DAST probes to loopback/leased hosts and loopback viewer binds."""
    if not isinstance(viewer_host, str) or _has_control_or_backslash(viewer_host):
        raise PermissionError(f"VIEWER_NON_LOOPBACK_FORBIDDEN:{viewer_host}")
    clean_viewer = viewer_host.strip().lower()
    if clean_viewer not in LOOPBACK_HOSTS:
        raise PermissionError(f"VIEWER_NON_LOOPBACK_FORBIDDEN:{viewer_host}")
    if isinstance(dast_targets, (str, bytes, bytearray, Mapping)):
        raise PermissionError("DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:invalid_targets")
    if isinstance(leased_staging_hosts, (str, bytes, bytearray, Mapping)):
        raise PermissionError("DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:invalid_leased_hosts")

    leased: set[str] = set()
    for raw_h in leased_staging_hosts:
        if not isinstance(raw_h, str) or _has_control_or_backslash(raw_h):
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{raw_h}")
        nh = raw_h.strip().lower().rstrip(".")
        if not nh or not nh.isascii() or "%" in nh:
            continue
        ip_cands = _unwrap_ip_candidates(nh)
        if ip_cands is not None and any(ip.is_unspecified for ip in ip_cands):
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{raw_h}")
        leased.add(nh)

    checked: list[str] = []
    for tgt in dast_targets:
        if not isinstance(tgt, str) or _has_control_or_backslash(tgt):
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{tgt}")
        clean_tgt = tgt.strip()
        parsed = urlparse(clean_tgt)
        scheme = (parsed.scheme or "").lower()
        if (
            scheme not in ("http", "https")
            or parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{clean_tgt}")
        raw_host = parsed.hostname or ""
        if not raw_host.isascii() or "%" in raw_host:
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{clean_tgt}")
        host = raw_host.strip().lower().rstrip(".")
        if not host:
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{clean_tgt}")
        ip_cands = _unwrap_ip_candidates(host)
        is_loop = host in LOOPBACK_HOSTS or (
            ip_cands is not None and all(ip.is_loopback for ip in ip_cands)
        )
        if not (is_loop or host in leased):
            raise PermissionError(f"DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN:{clean_tgt}")
        checked.append(clean_tgt)

    return {
        "ok": True,
        "max_approvals": MAX_APPROVALS,
        "authorized_targets": checked,
        "viewer_host": clean_viewer,
    }


def _has_forbidden_cmd_char(cmd: str) -> bool:
    for ch in cmd:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf"):
            return True
    return False


def goldfish_audit_batch_plan(
    *,
    target_slot: str,
    approved_cmds: Sequence[str],
    dispatched_steps: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Stateless Goldfish check of dispatched batch steps against approved commands & slot law."""
    slot = target_slot.lower() if isinstance(target_slot, str) else ""
    if slot not in VALID_SLOTS:
        return {
            "ok": False,
            "status": 403,
            "error_code": "UNEXPLAINED_STEP_DRIFT",
            "mid_run_prompts": MID_RUN_APPROVALS_ALLOWED,
            "drift": [f"INVALID_TARGET_SLOT:{slot}"],
        }
    if isinstance(approved_cmds, (str, bytes, bytearray, Mapping)):
        raise TypeError("approved_cmds must be a sequence of command strings")
    if isinstance(dispatched_steps, (str, bytes, bytearray, Mapping)):
        raise TypeError("dispatched_steps must be a sequence of step mappings")

    approved_set = {
        c
        for c in approved_cmds
        if isinstance(c, str) and c and not _has_forbidden_cmd_char(c)
    }
    drift: list[str] = []
    for idx, step in enumerate(dispatched_steps):
        if not isinstance(step, Mapping):
            drift.append(f"step[{idx}]:INVALID_STEP")
            continue
        raw_cmd = step.get("cmd")
        if not isinstance(raw_cmd, str) or not raw_cmd:
            drift.append(f"step[{idx}]:MISSING_CMD")
            continue
        if _has_forbidden_cmd_char(raw_cmd):
            drift.append(f"step[{idx}]:INVALID_CMD:{raw_cmd!r}")
            continue
        if slot == "mobile" and raw_cmd.lower().startswith(DESKTOP_ONLY_PREFIXES):
            drift.append(f"step[{idx}]:SLOT_CMD_FORBIDDEN:{raw_cmd}")
        if raw_cmd not in approved_set:
            drift.append(f"step[{idx}]:UNAPPROVED_CMD:{raw_cmd}")

    if drift:
        return {
            "ok": False,
            "status": 403,
            "error_code": "UNEXPLAINED_STEP_DRIFT",
            "mid_run_prompts": MID_RUN_APPROVALS_ALLOWED,
            "drift": drift,
        }
    return {
        "ok": True,
        "status": 200,
        "error_code": None,
        "mid_run_prompts": MID_RUN_APPROVALS_ALLOWED,
        "steps_verified": len(dispatched_steps),
    }
