# SPDX-License-Identifier: Apache-2.0
"""ChaosEngine-compatible commit-derived versioning & 5-tier resolver for ChaosControl.

Format: <MAJOR>.<YYYYMMDD>.<INDEX> (UTC committer date, --first-parent order).
Invertible Android versionCode bijection (fits signed 32-bit int <= 2,100,000,000):
    versionCode = MAJOR * 100_000_000 + utc_days_since_2026_01_01 * 1_000 + INDEX
"""

from __future__ import annotations

from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any, Mapping

from core.version import APP_VERSION, APP_VERSION_CODE

MAJOR = 4
EPOCH_DAY = date(2026, 1, 1)
MAX_INDEX_PER_DAY = 999
MAX_DAYS_SINCE_EPOCH = 99_999
MAX_ANDROID_VERSION_CODE = 2_100_000_000

ENV_DERIVED_VERSION = "CHAOS_CONTROL_DERIVED_VERSION"
ENV_RELEASE_META_PATH = "CHAOS_CONTROL_RELEASE_META_PATH"

COMMIT_VERSION_RE = re.compile(r"^(?P<major>[1-9]\d*)\.(?P<date>\d{8})\.(?P<index>0|[1-9]\d*)$")
LEGACY_SEMVER_RE = re.compile(r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _strip_optional_v_prefix(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        return cleaned[1:]
    return cleaned


def parse_commit_version(raw: str) -> tuple[int, str, int]:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid commit-derived version {raw!r}; expected str.")
    cleaned = _strip_optional_v_prefix(raw)
    m = COMMIT_VERSION_RE.fullmatch(cleaned)
    if not m:
        raise ValueError(f"Invalid commit-derived version {raw!r}; expected <MAJOR>.<YYYYMMDD>.<INDEX>.")
    major = int(m.group("major"))
    date_str = m.group("date")
    index = int(m.group("index"))
    if index < 0 or index > MAX_INDEX_PER_DAY:
        raise ValueError(f"Commit index {index} out of range 0..{MAX_INDEX_PER_DAY}.")
    datetime.strptime(date_str, "%Y%m%d")
    return major, date_str, index


def is_valid_version(raw: str | None) -> bool:
    if not raw or not isinstance(raw, str):
        return False
    cleaned = _strip_optional_v_prefix(raw)
    if COMMIT_VERSION_RE.fullmatch(cleaned):
        try:
            parse_commit_version(cleaned)
            return True
        except ValueError:
            return False
    return bool(LEGACY_SEMVER_RE.fullmatch(cleaned))


def version_to_android_code(version: str) -> int:
    major, date_str, index = parse_commit_version(version)
    d = datetime.strptime(date_str, "%Y%m%d").date()
    days = (d - EPOCH_DAY).days
    if days < 0 or days > MAX_DAYS_SINCE_EPOCH:
        raise ValueError(f"Date {date_str} outside supported epoch window ({EPOCH_DAY.isoformat()} + 0..{MAX_DAYS_SINCE_EPOCH} days).")
    code = major * 100_000_000 + days * 1_000 + index
    if code <= 0 or code > MAX_ANDROID_VERSION_CODE:
        raise ValueError(f"Derived Android versionCode {code} out of valid range.")
    return code


def android_code_to_version(code: int) -> str:
    if isinstance(code, bool) or not isinstance(code, int):
        raise ValueError(f"Invalid Android versionCode {code!r}; expected int.")
    if code <= 0 or code > MAX_ANDROID_VERSION_CODE:
        raise ValueError(f"Invalid Android versionCode {code}.")
    major = code // 100_000_000
    rem = code % 100_000_000
    days = rem // 1_000
    index = rem % 1_000
    if major < 1 or index > MAX_INDEX_PER_DAY:
        raise ValueError(f"Android versionCode {code} is not a bijective commit-derived code.")
    d = date.fromordinal(EPOCH_DAY.toordinal() + days)
    return f"{major}.{d.strftime('%Y%m%d')}.{index}"


def is_up_to_date_with_release_target(installed_commit: str | None, target_commitish: str | None) -> bool:
    if not isinstance(installed_commit, str) or not isinstance(target_commitish, str):
        return False
    if not installed_commit or not target_commitish:
        return False
    a = installed_commit.strip().lower()
    b = target_commitish.strip().lower()
    if not COMMIT_SHA_RE.fullmatch(a) or not COMMIT_SHA_RE.fullmatch(b):
        return False
    return a == b or a.startswith(b) or b.startswith(a)


def _run_git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def derive_from_git(
    repo_root: Path,
    *,
    major: int = MAJOR,
    now_utc: datetime | None = None,
    allow_future: bool = False,
) -> dict[str, Any]:
    if isinstance(major, bool) or not isinstance(major, int) or major < 1:
        raise ValueError(f"major must be a positive integer, got {major!r}.")
    if now_utc is not None and now_utc.tzinfo is None:
        raise ValueError("now_utc must be timezone-aware.")
    is_shallow = _run_git(repo_root, "rev-parse", "--is-shallow-repository")
    if is_shallow.lower() == "true":
        raise RuntimeError("Shallow git clone rejected; run 'git fetch --unshallow'.")
    commit_sha = _run_git(repo_root, "rev-parse", "HEAD")
    head_ts = int(_run_git(repo_root, "show", "-s", "--format=%ct", commit_sha))
    head_dt = datetime.fromtimestamp(head_ts, tz=timezone.utc)
    if not allow_future:
        ref_now = now_utc.astimezone(timezone.utc) if now_utc is not None else datetime.now(tz=timezone.utc)
        if head_dt > ref_now:
            raise RuntimeError(
                f"HEAD timestamp {head_dt.isoformat()} is in the future relative to {ref_now.isoformat()}."
            )
    date_str = head_dt.strftime("%Y%m%d")
    log_out = _run_git(
        repo_root,
        "log",
        "--first-parent",
        "--reverse",
        "--format=%H %ct",
        commit_sha,
    )
    same_day: list[str] = []
    for line in log_out.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            sha_i, ts_i = parts[0], int(parts[1])
            dt_i = datetime.fromtimestamp(ts_i, tz=timezone.utc)
            if dt_i.strftime("%Y%m%d") == date_str:
                same_day.append(sha_i)
    if commit_sha not in same_day:
        raise RuntimeError(f"HEAD commit {commit_sha} not found in same-day --first-parent log for {date_str}.")
    index = same_day.index(commit_sha)
    version = f"{major}.{date_str}.{index}"
    return {
        "schema_version": 1,
        "version": version,
        "release_tag": f"v{version}",
        "commit_sha": commit_sha,
        "commit_utc": head_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "android_version_code": version_to_android_code(version),
        "fallback_version": APP_VERSION,
        "fallback_version_code": APP_VERSION_CODE,
        "derived_from": "git_first_parent_utc",
    }


def _read_regular_json_nofollow(path: Path, max_bytes: int = 65_536) -> dict[str, Any] | None:
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def resolve_runtime_version(
    *,
    env: Mapping[str, str] | None = None,
    repo_root: Path | None = None,
    release_meta_path: Path | None = None,
    fallback_version: str = APP_VERSION,
    now_utc: datetime | None = None,
) -> dict[str, str]:
    """5-tier runtime version resolver:
    1) CHAOS_CONTROL_DERIVED_VERSION env
    2) Local non-shallow git history (when repo_root/.git exists)
    3) Explicit release_meta_path via O_NOFOLLOW regular-file read
    4) CHAOS_CONTROL_RELEASE_META_PATH env via O_NOFOLLOW regular-file read
    5) Tracked core/version.py offline fallback
    """
    eff_env = dict(env) if env is not None else dict(os.environ)
    env_ver = eff_env.get(ENV_DERIVED_VERSION, "")
    if isinstance(env_ver, str) and is_valid_version(env_ver):
        return {"version": _strip_optional_v_prefix(env_ver), "source": "env"}

    if repo_root is not None and (repo_root / ".git").exists():
        try:
            meta = derive_from_git(repo_root, now_utc=now_utc)
            return {
                "version": str(meta["version"]),
                "source": "git",
                "commit_sha": str(meta["commit_sha"]),
            }
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            pass

    meta_candidates: list[Path] = []
    if release_meta_path is not None:
        meta_candidates.append(release_meta_path)
    env_meta = eff_env.get(ENV_RELEASE_META_PATH, "").strip()
    if env_meta:
        meta_candidates.append(Path(env_meta))
    for cand in meta_candidates:
        data = _read_regular_json_nofollow(cand)
        if data and is_valid_version(data.get("version")):
            norm_ver = _strip_optional_v_prefix(str(data["version"]))
            if "android_version_code" in data and COMMIT_VERSION_RE.fullmatch(norm_ver):
                vc = data.get("android_version_code")
                if isinstance(vc, bool) or not isinstance(vc, int):
                    continue
                try:
                    if vc != version_to_android_code(norm_ver):
                        continue
                except ValueError:
                    continue
            commit_sha_raw = data.get("commit_sha", "")
            commit_sha = ""
            if isinstance(commit_sha_raw, str):
                cleaned_sha = commit_sha_raw.strip().lower()
                if COMMIT_SHA_RE.fullmatch(cleaned_sha):
                    commit_sha = cleaned_sha
            return {
                "version": norm_ver,
                "source": "release_meta",
                "commit_sha": commit_sha,
            }

    return {"version": fallback_version, "source": "fallback"}
