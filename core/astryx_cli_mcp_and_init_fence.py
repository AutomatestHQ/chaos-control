#!/usr/bin/env python3
"""Chaos Control workstation agent-design fence (v4.0.3 / versionCode=38 frozen, MAX_APPROVALS = 1).

Single-approval DesignSystemInitAndSwizzleLease, dot-settings & L1-budget clobber fence
(O_NOFOLLOW / symlink+junction rejection), unscoped npx / 0.0.0-bootstrap.0 / mixed-release
firewall, local-stdio-only design MCP guard, and SHA-256 swizzle receipts.

Pure stdlib + core.safe_fs / core.version. Zero interactive input(), zero network calls, zero PII.
"""
from __future__ import annotations

import json
import math
import os
import re
import shlex
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.safe_fs import UnsafeFilenameError, is_link_or_junction, read_regular_file, validate_safe_filename
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE

PROTECTED_DOT_DIRS: frozenset[str] = frozenset({".claude", ".gemini", ".codex", ".agents"})
ROOT_L1_DOC_NAMES: frozenset[str] = frozenset({"AGENTS.md", "CLAUDE.md", "GEMINI.md"})
BOOTSTRAP_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "@astryxdesign/charts",
        "@astryxdesign/vega",
        "@astryxdesign/lab",
        "@astryxdesign/theme-probe",
    }
)

_ROOT_L1_CF: frozenset[str] = frozenset(name.casefold() for name in ROOT_L1_DOC_NAMES)
_PROTECTED_DOT_CF: frozenset[str] = frozenset(name.casefold() for name in PROTECTED_DOT_DIRS)
_BIDI_CPS: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_COMPONENT_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")
_RUNNER_EXTS: tuple[str, ...] = (".cmd", ".exe", ".bat", ".ps1")
_SHELL_BINS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "pwsh", "powershell"})
_SHELL_C_SHORT_RE = re.compile(r"^-[a-bd-z]*c[a-z]*$", re.IGNORECASE)
_SHELL_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|&()\r\n`]|\$\()+")
_NODE_BINS: frozenset[str] = frozenset({"node", "bun", "deno"})
_NODE_ALLOWED_FLAGS: frozenset[str] = frozenset(
    {"--no-warnings", "--no-deprecation", "--experimental-strip-types", "--preserve-symlinks"}
)
_REMOTE_SCHEME_RE = re.compile(
    r"(?:^|[^A-Za-z])(?:(?:https?|wss?|ftp|file|tcp|grpc|socks5?)://|data:)|^//[A-Za-z0-9.-]",
    re.IGNORECASE,
)
_REMOTE_MCP_FLAGS: frozenset[str] = frozenset(
    {
        "--url",
        "--endpoint",
        "--remote",
        "--server-url",
        "--http-url",
        "--proxy",
        "--host",
        "--base-url",
        "--sse-url",
        "--transport",
        "--mcp-url",
        "--server-endpoint",
    }
)
_URL_KEY_TOKENS: tuple[str, ...] = ("url", "uri", "endpoint", "href", "host", "proxy")
_DANGEROUS_ENV_EXACT: frozenset[str] = frozenset(
    {
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_REPL_EXTERNAL_MODULE",
        "BUN_OPTIONS",
        "PATH",
        "HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
    }
)
_DANGEROUS_ENV_PREFIXES: tuple[str, ...] = ("DENO_", "LD_", "DYLD_", "NPM_CONFIG_", "BUN_CONFIG_")
_DANGEROUS_ENV_SUFFIXES: tuple[str, ...] = ("_PROXY", "_URL", "_ENDPOINT", "_HOST")
_PINNED_CLI_RE = re.compile(r"^(?:\./)?node_modules/(?:@astryxdesign/cli|@caliber/design-cli)(?:/[A-Za-z0-9._@-]+)+$")
_SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\x00]")
_FLOATING_TAGS: frozenset[str] = frozenset({"latest", "next", "canary", "beta", "alpha", "nightly", "head", "*", "x"})
_PINNED_SEMVER_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_PKG_SQUAT_RE = re.compile(r"^astryx(?:@.*)?$", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ENV_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"})
_SUDO_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "-g", "-C", "-p", "-h", "-r", "-t", "-U", "--user", "--group", "--prompt", "--host"})
_PM_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--dir",
        "-c",
        "--prefix",
        "--workspace",
        "-w",
        "--filter",
        "-f",
        "--registry",
        "--cache",
        "--userconfig",
        "--globalconfig",
        "--cwd",
        "--loglevel",
        "--store-dir",
    }
)
_NPX_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--registry", "--cache", "--prefix", "--userconfig", "--workspace", "-w", "--node-options", "--shell"}
)
_NPX_CALL_FLAGS: frozenset[str] = frozenset({"-c", "--call"})
_PLACEHOLDER_CF: frozenset[str] = frozenset(p.casefold() for p in BOOTSTRAP_PLACEHOLDERS)
_SWIZZLE_FORBIDDEN_DIRS_CF: frozenset[str] = _PROTECTED_DOT_CF - {".agents"}
_MAX_MCP_NESTING_DEPTH: int = 16


class DesignFenceError(PermissionError):
    def __init__(self, status_code: int, code: str, detail: str) -> None:
        super().__init__(f"{status_code} {code}: {detail}")
        self.status_code = status_code
        self.code = code


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or cp in _BIDI_CPS:
            return True
        if unicodedata.category(ch) == "Cf":
            return True
    return False


def _validate_rel_path(raw: str, *, code_prefix: str = "AGENT_DOCS") -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        raise DesignFenceError(403, f"ABSOLUTE_{code_prefix}_PATH_FORBIDDEN", f"Rejected {raw!r}")
    if _has_unsafe_chars(raw) or unicodedata.normalize("NFKC", raw) != raw:
        raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", f"Unsafe characters in {raw!r}")
    if raw.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(raw) or os.path.isabs(raw):
        raise DesignFenceError(403, f"ABSOLUTE_{code_prefix}_PATH_FORBIDDEN", f"Rejected {raw!r}")
    if "\\" in raw or ":" in raw:
        raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", f"Rejected {raw!r}")
    parts = [p for p in raw.split("/") if p != ""]
    if not parts or raw.endswith("/"):
        raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", f"Rejected {raw!r}")
    norm_parts: list[str] = []
    for part in parts:
        if part == ".":
            continue
        if part == ".." or part.endswith((".", " ")) or "\x00" in part:
            raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", f"Rejected {raw!r}")
        try:
            validate_safe_filename(part)
        except UnsafeFilenameError as exc:
            raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", str(exc)) from exc
        norm_parts.append(part)
    if not norm_parts:
        raise DesignFenceError(403, f"{code_prefix}_PATH_TRAVERSAL_FORBIDDEN", f"Rejected {raw!r}")
    return tuple(norm_parts)


@dataclass(frozen=True)
class DesignSystemInitAndSwizzleLease:
    campaign_id: str
    target_project_root: str
    allowed_ops: tuple[str, ...]
    allow_swizzle_components: tuple[str, ...] = ()
    approvals_consumed: int = 1
    expires_at_epoch_s: float = 0.0

    def validate(self, *, now_epoch_s: float) -> None:
        if not isinstance(self.campaign_id, str) or not self.campaign_id.strip():
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "campaign_id must be non-empty")
        if not isinstance(self.target_project_root, str) or not self.target_project_root.strip():
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "target_project_root must be non-empty")
        if not isinstance(self.allowed_ops, tuple) or any(not isinstance(op, str) or not op.strip() for op in self.allowed_ops):
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "allowed_ops must be a tuple of non-empty strings")
        if not isinstance(self.allow_swizzle_components, tuple) or any(
            not isinstance(c, str) or not c.strip() for c in self.allow_swizzle_components
        ):
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "allow_swizzle_components must be a tuple of non-empty strings")
        if type(self.approvals_consumed) is not int or self.approvals_consumed <= 0:
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "Missing upfront approval lease")
        if self.approvals_consumed > MAX_APPROVALS:
            raise DesignFenceError(409, "APPROVAL_BUDGET_EXCEEDED", "Exceeded MAX_APPROVALS == 1")
        if type(now_epoch_s) not in (int, float) or type(self.expires_at_epoch_s) not in (int, float):
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "Lease timestamps must be finite numbers")
        try:
            now_f = float(now_epoch_s)
            exp_f = float(self.expires_at_epoch_s)
        except OverflowError as exc:
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "Lease timestamps overflow") from exc
        if not math.isfinite(now_f) or not math.isfinite(exp_f):
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "Lease timestamps must be finite numbers")
        if exp_f <= 0.0 or now_f >= exp_f:
            raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", "DesignSystemInitAndSwizzleLease expired")


def _validated_dir_arg(raw: str | Path, label: str) -> Path:
    if not isinstance(raw, (str, os.PathLike)):
        raise DesignFenceError(403, "ABSOLUTE_AGENT_DOCS_PATH_FORBIDDEN", f"Invalid {label}: {raw!r}")
    text = os.fspath(raw)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise DesignFenceError(403, "ABSOLUTE_AGENT_DOCS_PATH_FORBIDDEN", f"Invalid {label}: {raw!r}")
    return Path(text)


def validate_agent_docs_write_target(
    project_root: str | Path,
    target_rel_path: str,
    home_dir: str | Path,
    *,
    protect_l1_always_loaded: bool = True,
) -> Path:
    if type(protect_l1_always_loaded) is not bool:
        raise DesignFenceError(403, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN", "protect_l1_always_loaded must be bool")
    rel_parts = _validate_rel_path(target_rel_path, code_prefix="AGENT_DOCS")
    proj_path = _validated_dir_arg(project_root, "project_root")
    home_path = _validated_dir_arg(home_dir, "home_dir")
    if is_link_or_junction(proj_path):
        raise DesignFenceError(403, "SYMLINK_TARGET_FORBIDDEN", f"O_NOFOLLOW rejected symlink root {proj_path}")

    proj_real = Path(os.path.realpath(proj_path))
    home_real = Path(os.path.realpath(home_path))
    if proj_real == home_real or proj_real in home_real.parents:
        raise DesignFenceError(403, "HOME_ROOT_INIT_FORBIDDEN", "Refusing design init at or above user home directory")
    try:
        rel_to_home = proj_real.relative_to(home_real)
    except ValueError:
        rel_to_home = None
    if rel_to_home is not None and rel_to_home.parts and rel_to_home.parts[0].casefold() in _PROTECTED_DOT_CF:
        raise DesignFenceError(
            403,
            "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN",
            f"Refusing write inside home settings folder {home_real / rel_to_home.parts[0]}",
        )

    cur = proj_real
    for part in rel_parts:
        nxt = cur / part
        if os.path.lexists(nxt) and is_link_or_junction(nxt):
            raise DesignFenceError(403, "SYMLINK_TARGET_FORBIDDEN", f"O_NOFOLLOW rejected symlink {nxt}")
        cur = nxt

    cur_resolved = Path(os.path.realpath(cur))
    try:
        cur_resolved.relative_to(proj_real)
    except ValueError as exc:
        raise DesignFenceError(403, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN", f"Target escapes project root: {cur}") from exc
    if cur_resolved == proj_real:
        raise DesignFenceError(403, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN", "Target cannot be project root")

    if len(rel_parts) == 1 and rel_parts[0].casefold() in _ROOT_L1_CF and protect_l1_always_loaded:
        raise DesignFenceError(
            403,
            "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN",
            f"Direct marker injection into root {rel_parts[0]} forbidden; route via --to skills (.agents/skills/<pack>/SKILL.md)",
        )
    first_cf = rel_parts[0].casefold()
    if first_cf in _PROTECTED_DOT_CF and first_cf != ".agents":
        pkg_json = proj_real / "package.json"
        raw_pkg = read_regular_file(pkg_json, limit=262_144)
        valid_pkg = False
        if raw_pkg is not None:
            try:
                valid_pkg = isinstance(json.loads(raw_pkg.decode("utf-8")), dict)
            except (UnicodeDecodeError, json.JSONDecodeError):
                valid_pkg = False
        if not valid_pkg:
            raise DesignFenceError(
                403,
                "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN",
                f"Refusing write under {rel_parts[0]} without valid project package.json",
            )
    return cur


def _norm_bin(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in _RUNNER_EXTS:
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _normalize_pkg_spec(pkg_spec: str) -> str:
    if not isinstance(pkg_spec, str) or _has_unsafe_chars(pkg_spec):
        raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Unsafe package spec {pkg_spec!r}")
    s = unicodedata.normalize("NFKC", pkg_spec).strip()
    for _ in range(16):
        low = s.casefold()
        if low.startswith("npm:"):
            s = s[4:].strip()
            continue
        idx = low.find("@npm:")
        if idx > 0:
            s = s[idx + 5 :].strip()
            continue
        return s
    raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Excessive npm: indirection in {pkg_spec!r}")


def _parse_pkg_name_and_ver(spec: str) -> tuple[str, bool, str]:
    if not spec or _has_unsafe_chars(spec):
        raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Invalid package spec {spec!r}")
    if spec.startswith("@"):
        slash = spec.find("/")
        if slash <= 1:
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Invalid scoped spec {spec!r}")
        rest = spec[slash + 1 :]
        name_tail, sep, ver = rest.partition("@")
        if not name_tail:
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Invalid scoped spec {spec!r}")
        return f"{spec[:slash + 1]}{name_tail}", bool(sep), ver.strip()
    name_part, sep, ver = spec.partition("@")
    return name_part.strip(), bool(sep), ver.strip()


def _validate_pkg_spec(pkg_spec: str, *, scoped_versions: set[str] | None = None) -> None:
    spec = _normalize_pkg_spec(pkg_spec)
    name, has_ver, ver_part = _parse_pkg_name_and_ver(spec)
    if _PKG_SQUAT_RE.match(name):
        raise DesignFenceError(403, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN", "Use scoped @astryxdesign/cli")
    name_cf = name.casefold()
    if name_cf.startswith("@astryxdesign/"):
        if name_cf in _PLACEHOLDER_CF or "bootstrap" in ver_part.casefold():
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", spec)
        if has_ver:
            cleaned = ver_part[1:] if ver_part[:1] in ("^", "~") else ver_part
            if not cleaned or cleaned.casefold() in _FLOATING_TAGS or not _PINNED_SEMVER_RE.fullmatch(cleaned):
                raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Unpinned spec {spec}")
            if scoped_versions is not None:
                scoped_versions.add(cleaned)


def _scan_shell_string(
    cmd_str: str,
    *,
    check_bare_head: bool = False,
    scoped_versions: set[str] | None = None,
) -> None:
    for seg in _SHELL_SPLIT_RE.split(cmd_str):
        seg = seg.strip()
        if not seg:
            continue
        try:
            sub_toks = shlex.split(seg, posix=True)
        except ValueError:
            sub_toks = seg.split()
        _check_command_tokens(sub_toks, check_bare_head=check_bare_head, scoped_versions=scoped_versions)


def _strip_leading_wrappers(
    toks: Sequence[str],
    *,
    check_bare_head: bool,
    scoped_versions: set[str] | None,
) -> Sequence[str]:
    i = 0
    while i < len(toks):
        tok = toks[i]
        head = _norm_bin(tok)
        if head == "env":
            i += 1
            while i < len(toks):
                et = toks[i]
                if et == "--":
                    i += 1
                    break
                if et in {"-i", "-0", "--ignore-environment", "--null"}:
                    i += 1
                    continue
                if et in {"-S", "--split-string"} and i + 1 < len(toks):
                    _scan_shell_string(toks[i + 1], check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                    i += 2
                    continue
                if et.startswith(("-S=", "--split-string=")):
                    _scan_shell_string(et.split("=", 1)[1], check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                    i += 1
                    continue
                if et.startswith("-") and not et.startswith("--") and len(et) >= 2 and "S" in et[1:]:
                    idx_s = et.find("S", 1)
                    rest_s = et[idx_s + 1 :]
                    if rest_s:
                        _scan_shell_string(rest_s, check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                        i += 1
                        continue
                    if i + 1 < len(toks):
                        _scan_shell_string(toks[i + 1], check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                        i += 2
                        continue
                if et in _ENV_VALUE_FLAGS and i + 1 < len(toks):
                    i += 2
                    continue
                if et.startswith(("--unset=", "--chdir=", "-u=", "-C=")):
                    i += 1
                    continue
                if _ENV_ASSIGN_RE.match(et):
                    i += 1
                    continue
                break
            continue
        if head == "exec":
            i += 1
            while i < len(toks):
                et = toks[i]
                if et == "--":
                    i += 1
                    break
                if et == "-a" and i + 1 < len(toks):
                    i += 2
                    continue
                if et.startswith("-"):
                    i += 1
                    continue
                break
            continue
        if head == "command":
            i += 1
            while i < len(toks) and toks[i] in {"-p", "-v", "-V", "--"}:
                stop = toks[i] == "--"
                i += 1
                if stop:
                    break
            continue
        if head == "sudo":
            i += 1
            while i < len(toks):
                st = toks[i]
                if st == "--":
                    i += 1
                    break
                if st in _SUDO_VALUE_FLAGS and i + 1 < len(toks):
                    i += 2
                    continue
                if st.startswith("-"):
                    i += 1
                    continue
                break
            continue
        if _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        break
    return toks[i:]


def _check_command_tokens(
    toks: Sequence[str],
    *,
    check_bare_head: bool = False,
    scoped_versions: set[str] | None = None,
) -> None:
    toks = _strip_leading_wrappers(toks, check_bare_head=check_bare_head, scoped_versions=scoped_versions)
    if not toks:
        return

    head = _norm_bin(toks[0])
    if head in _SHELL_BINS:
        for idx, tok in enumerate(toks[1:], start=1):
            low = tok.lower()
            if head == "cmd" and (low.startswith("/c") or low.startswith("/k")) and len(tok) > 2:
                attached = tok[2:].strip().strip('"').strip("'")
                tail = " ".join([attached, *toks[idx + 1 :]]) if idx + 1 < len(toks) else attached
                _scan_shell_string(tail, check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                return
            is_shell_c = (
                low in {"/c", "/k"}
                or low.startswith("-com")
                or bool(_SHELL_C_SHORT_RE.fullmatch(tok))
            )
            if is_shell_c and idx + 1 < len(toks):
                next_idx = idx + 1
                if toks[next_idx] == "--" and next_idx + 1 < len(toks):
                    next_idx += 1
                if head in {"cmd", "pwsh", "powershell"} and next_idx + 1 < len(toks):
                    _scan_shell_string(" ".join(toks[next_idx:]), check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                else:
                    _scan_shell_string(toks[next_idx], check_bare_head=check_bare_head, scoped_versions=scoped_versions)
                return
        return

    start_idx = -1
    if head in {"npx", "pnpx", "bunx"}:
        start_idx = 1
    elif head in {"pnpm", "yarn", "npm", "bun"}:
        if head == "bun":
            sub_allowed = {"x"}
        elif head == "npm":
            sub_allowed = {"exec", "x"}
        else:
            sub_allowed = {"dlx", "exec"}
        k = 1
        while k < len(toks):
            pt = toks[k]
            pl = pt.lower()
            if pt == "--":
                return
            if pl.startswith(("--package=", "-p=")):
                _validate_pkg_spec(pt.split("=", 1)[1], scoped_versions=scoped_versions)
                k += 1
                continue
            if pl in {"-p", "--package"} and k + 1 < len(toks):
                _validate_pkg_spec(toks[k + 1], scoped_versions=scoped_versions)
                k += 2
                continue
            if pl.startswith(("--call=", "-c=")):
                _scan_shell_string(pt.split("=", 1)[1], check_bare_head=True, scoped_versions=scoped_versions)
                k += 1
                continue
            if pl in _NPX_CALL_FLAGS and k + 1 < len(toks):
                _scan_shell_string(toks[k + 1], check_bare_head=True, scoped_versions=scoped_versions)
                k += 2
                continue
            if pl in _PM_VALUE_FLAGS and k + 1 < len(toks):
                k += 2
                continue
            if pt.startswith("-"):
                k += 1
                continue
            if pl in sub_allowed:
                start_idx = k + 1
            break
    if start_idx == -1:
        if check_bare_head:
            _validate_pkg_spec(toks[0], scoped_versions=scoped_versions)
        return

    j = start_idx
    while j < len(toks):
        tok = toks[j]
        low = tok.lower()
        if tok == "--":
            j += 1
            break
        if low.startswith(("--package=", "-p=")):
            _validate_pkg_spec(tok.split("=", 1)[1], scoped_versions=scoped_versions)
            j += 1
            continue
        if low in {"-p", "--package"} and j + 1 < len(toks):
            _validate_pkg_spec(toks[j + 1], scoped_versions=scoped_versions)
            j += 2
            continue
        if low.startswith(("--call=", "-c=")):
            _scan_shell_string(tok.split("=", 1)[1], check_bare_head=True, scoped_versions=scoped_versions)
            j += 1
            continue
        if low in _NPX_CALL_FLAGS and j + 1 < len(toks):
            _scan_shell_string(toks[j + 1], check_bare_head=True, scoped_versions=scoped_versions)
            j += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            flags = tok[1:]
            last = flags[-1]
            if last == "c" and j + 1 < len(toks):
                _scan_shell_string(toks[j + 1], check_bare_head=True, scoped_versions=scoped_versions)
                j += 2
                continue
            if last == "p" and j + 1 < len(toks):
                _validate_pkg_spec(toks[j + 1], scoped_versions=scoped_versions)
                j += 2
                continue
            if "c" in flags:
                rest_c = flags[flags.index("c") + 1 :]
                if rest_c:
                    _scan_shell_string(rest_c, check_bare_head=True, scoped_versions=scoped_versions)
                    j += 1
                    continue
        if low in _NPX_VALUE_FLAGS and j + 1 < len(toks):
            j += 2
            continue
        if tok.startswith("-"):
            j += 1
            continue
        break
    if j < len(toks):
        _validate_pkg_spec(toks[j], scoped_versions=scoped_versions)


def verify_cli_and_package_invocation(
    argv: Sequence[str],
    packages_map: Mapping[str, str],
) -> None:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise DesignFenceError(403, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN", "argv must be a sequence of strings")
    if not isinstance(packages_map, Mapping):
        raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", "packages_map must be a mapping")

    if any(not isinstance(a, str) for a in argv):
        raise DesignFenceError(403, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN", "argv entries must be strings")
    toks = [a.strip() for a in argv if a.strip()]
    scoped_versions: set[str] = set()
    _check_command_tokens(toks, scoped_versions=scoped_versions)

    for pkg, ver in sorted(packages_map.items(), key=lambda kv: str(kv[0])):
        if not isinstance(pkg, str) or not isinstance(ver, str):
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Invalid package entry {pkg!r}:{ver!r}")
        if _has_unsafe_chars(ver):
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Unsafe version {pkg!r}:{ver!r}")
        p_norm = _normalize_pkg_spec(pkg)
        p_name, _, p_inline_ver = _parse_pkg_name_and_ver(p_norm)
        p_cf = p_name.casefold()
        v = unicodedata.normalize("NFKC", ver).strip()
        v_low = v.casefold()
        if _PKG_SQUAT_RE.match(p_name):
            raise DesignFenceError(403, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN", f"Unscoped package {pkg}@{ver}")
        if "npm:" in v_low:
            _validate_pkg_spec(v, scoped_versions=scoped_versions)
        if p_cf in _PLACEHOLDER_CF or "0.0.0-bootstrap" in v_low or "bootstrap" in v_low or "bootstrap" in p_inline_ver.casefold():
            raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"{pkg}@{ver}")
        if p_cf.startswith("@astryxdesign/"):
            if p_inline_ver:
                _validate_pkg_spec(p_norm, scoped_versions=scoped_versions)
            cleaned = v[1:] if v[:1] in ("^", "~") else v
            if not cleaned or cleaned.casefold() in _FLOATING_TAGS or not _PINNED_SEMVER_RE.fullmatch(cleaned):
                raise DesignFenceError(403, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN", f"Unpinned @astryxdesign version {pkg}@{ver}")
            scoped_versions.add(cleaned)
    if len(scoped_versions) > 1:
        raise DesignFenceError(
            409,
            "MIXED_SCOPE_RELEASE_DRIFT",
            f"Lockstep @astryxdesign/* release required; found {sorted(scoped_versions)}",
        )


def _is_pinned_cli_path(raw: str) -> bool:
    if not isinstance(raw, str) or not raw or _has_unsafe_chars(raw) or _SHELL_META_RE.search(raw):
        return False
    if raw.startswith(("//", "\\\\")) or _WINDOWS_DRIVE_RE.match(raw):
        return False
    norm = raw.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/") or _REMOTE_SCHEME_RE.search(norm):
        return False
    return bool(_PINNED_CLI_RE.fullmatch(norm))


def _is_bare_runtime(cmd_clean: str) -> bool:
    if "/" in cmd_clean or "\\" in cmd_clean:
        return False
    base = cmd_clean.lower()
    for ext in _RUNNER_EXTS:
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base in _NODE_BINS


def _is_url_like_key(key: str) -> bool:
    norm = unicodedata.normalize("NFKC", key).strip().replace("_", "").replace("-", "").lower()
    return any(tok in norm for tok in _URL_KEY_TOKENS)


def _is_dangerous_env_key(key: str) -> bool:
    up = unicodedata.normalize("NFKC", key).strip().upper()
    return (
        up in _DANGEROUS_ENV_EXACT
        or any(up.startswith(pref) for pref in _DANGEROUS_ENV_PREFIXES)
        or any(up.endswith(suf) for suf in _DANGEROUS_ENV_SUFFIXES)
    )


def _scan_mcp_nested(obj: Any, *, depth: int) -> None:
    if depth > _MAX_MCP_NESTING_DEPTH:
        raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "MCP config nesting too deep")
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str) or _has_unsafe_chars(k):
                raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Invalid MCP key {k!r}")
            if _is_url_like_key(k) and v is not None:
                if not isinstance(v, str) or v.strip():
                    raise DesignFenceError(403, "HOSTED_DESIGN_MCP_EGRESS_FORBIDDEN", f"Remote MCP URL forbidden: {k}={v!r}")
            _scan_mcp_nested(v, depth=depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _scan_mcp_nested(item, depth=depth + 1)
    elif isinstance(obj, str):
        if _has_unsafe_chars(obj):
            raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Unsafe MCP value {obj!r}")
        if _REMOTE_SCHEME_RE.search(obj):
            raise DesignFenceError(403, "HOSTED_DESIGN_MCP_EGRESS_FORBIDDEN", f"Remote URL forbidden in MCP value: {obj!r}")


def verify_local_stdio_design_mcp(mcp_entry: Mapping[str, Any]) -> None:
    if not isinstance(mcp_entry, Mapping):
        raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "mcp_entry must be a mapping")
    for k, v in mcp_entry.items():
        if not isinstance(k, str) or _has_unsafe_chars(k):
            raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Invalid MCP key {k!r}")
        k_low = unicodedata.normalize("NFKC", k).strip().casefold()
        if _is_url_like_key(k) and v is not None:
            if not isinstance(v, str) or v.strip():
                raise DesignFenceError(403, "HOSTED_DESIGN_MCP_EGRESS_FORBIDDEN", f"Remote MCP URL forbidden: {k}={v!r}")
        if k_low in {"transport", "type"}:
            if not isinstance(v, str) or v.strip() != "stdio":
                raise DesignFenceError(403, "SILENT_ZERO_TOOL_TRANSPORT_FORBIDDEN", f"Invalid MCP {k} {v!r}")
        elif k_low == "env" and v is not None:
            if not isinstance(v, Mapping):
                raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "MCP env must be a mapping")
            for ek, ev in v.items():
                if not isinstance(ek, str) or not isinstance(ev, str) or _has_unsafe_chars(ek) or _has_unsafe_chars(ev):
                    raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Invalid MCP env entry {ek!r}")
                if _is_dangerous_env_key(ek) or _REMOTE_SCHEME_RE.search(ev):
                    raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Forbidden MCP env override {ek}")
        elif k_low == "cwd" and v is not None:
            if not isinstance(v, str) or not v.strip() or _has_unsafe_chars(v) or _SHELL_META_RE.search(v):
                raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Invalid MCP cwd {v!r}")
            norm_cwd = v.replace("\\", "/")
            if v.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(v) or ".." in norm_cwd.split("/"):
                raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Unsafe MCP cwd {v!r}")
        elif isinstance(v, (Mapping, list, tuple)) and k_low != "args":
            _scan_mcp_nested(v, depth=1)

    cmd = mcp_entry.get("command")
    raw_args = mcp_entry.get("args", ())
    if not isinstance(cmd, str) or not cmd.strip() or _has_unsafe_chars(cmd) or _SHELL_META_RE.search(cmd):
        raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "Design MCP command must be a clean local path or runtime")
    if isinstance(raw_args, (str, bytes)) or not isinstance(raw_args, Sequence) or any(
        not isinstance(a, str) for a in raw_args
    ):
        raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "Design MCP args must be a sequence of strings")

    args = list(raw_args)
    for arg in [cmd, *args]:
        if _has_unsafe_chars(arg) or _SHELL_META_RE.search(arg):
            raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Unsafe MCP argument {arg!r}")
        if _REMOTE_SCHEME_RE.search(arg):
            raise DesignFenceError(403, "HOSTED_DESIGN_MCP_EGRESS_FORBIDDEN", f"Remote URL forbidden in MCP arg: {arg!r}")
        low = arg.lower()
        if low in _REMOTE_MCP_FLAGS or any(low.startswith(f"{flag}=") for flag in _REMOTE_MCP_FLAGS):
            raise DesignFenceError(403, "HOSTED_DESIGN_MCP_EGRESS_FORBIDDEN", f"Remote MCP flag forbidden: {arg!r}")

    cmd_clean = cmd.strip()
    if _is_pinned_cli_path(cmd_clean):
        return
    if _is_bare_runtime(cmd_clean):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                i += 1
                break
            if tok.startswith("-"):
                if tok not in _NODE_ALLOWED_FLAGS:
                    raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", f"Disallowed runtime flag: {tok!r}")
                i += 1
                continue
            break
        if i < len(args) and _is_pinned_cli_path(args[i]):
            return
    raise DesignFenceError(403, "UNPINNED_MCP_BINARY_FORBIDDEN", "Design MCP must run project-pinned local binary")


def record_leased_swizzle_receipt(
    lease: DesignSystemInitAndSwizzleLease,
    *,
    component_name: str,
    dest_rel_path: str,
    source_sha256: str,
    now_epoch_s: float,
) -> dict[str, Any]:
    lease.validate(now_epoch_s=now_epoch_s)
    if (
        not isinstance(component_name, str)
        or not _COMPONENT_NAME_RE.fullmatch(component_name)
        or "swizzle" not in lease.allowed_ops
        or component_name not in lease.allow_swizzle_components
    ):
        raise DesignFenceError(403, "UNLEASED_MUTATION_FORBIDDEN", f"Component {component_name!r} not leased for swizzle")
    norm_parts = _validate_rel_path(dest_rel_path, code_prefix="AGENT_DOCS")
    if len(norm_parts) == 1 and norm_parts[0].casefold() in _ROOT_L1_CF:
        raise DesignFenceError(403, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN", f"Cannot swizzle into {norm_parts[0]}")
    if any(p.casefold() == ".git" for p in norm_parts) or norm_parts[0].casefold() in _SWIZZLE_FORBIDDEN_DIRS_CF:
        raise DesignFenceError(403, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN", f"Cannot swizzle into {dest_rel_path}")
    if not isinstance(source_sha256, str) or not _SHA256_HEX_RE.fullmatch(source_sha256):
        raise ValueError("source_sha256 must be 64 lowercase hex chars")
    return {
        "campaign_id": lease.campaign_id,
        "component": component_name,
        "dest_rel_path": "/".join(norm_parts),
        "source_sha256": source_sha256,
        "approvals_consumed": lease.approvals_consumed,
        "upgrade_path_severed": True,
        "app_version": FROZEN_APP_VERSION,
        "app_version_code": FROZEN_APP_VERSION_CODE,
    }
