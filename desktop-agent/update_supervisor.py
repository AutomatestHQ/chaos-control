"""JWS-signed desktop auto-update supervisor with maintenance window & auto-rollback (stdlib + jws_bundle).

Clean-room [RDW7-CC-E1] implementation:
- Zero `curl | sudo sh`, zero network downloads; operates solely on locally staged zip artifacts.
- Verifies detached ES256 JWS via `security.jws_bundle.verify_bundle_manifest` against pinned SPKI,
  enforces `exp`/`nbf` and monotonic version anti-rollback, and hashes the exact artifact bytes
  copied from one `O_NOFOLLOW | O_NONBLOCK` regular-file fd before extracting into a same-fs stage dir.
- Enforces strict UTC maintenance window (supports overnight wrap such as 22..03).
- Uses unique sibling swap/backup/failed paths and guarded rollback on failed swap or health probe.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core import version_resolver  # noqa: E402
from security.jws_bundle import verify_bundle_manifest  # noqa: E402

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
_MAX_ARCHIVE_ENTRIES = 5000
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?$")


def _strict_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"INVALID_{name.upper()}")
    return value


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    m = _SEMVER_RE.fullmatch(version.strip())
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def in_maintenance_window(hour_utc: int, start_hour: int, end_hour: int) -> bool:
    """True when `hour_utc` lies inside `[start_hour, end_hour)` mod 24."""
    h = _strict_int(hour_utc, "hour_utc") % 24
    s = _strict_int(start_hour, "start_hour") % 24
    e = _strict_int(end_hour, "end_hour") % 24
    if s == e:
        return True
    if s < e:
        return s <= h < e
    return h >= s or h < e


def _copy_and_hash_artifact(src: Path, dst: Path) -> str:
    """Copy a regular non-symlink artifact once while hashing it (eliminates hash/extract TOCTOU)."""
    open_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        src_fd = os.open(src, open_flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            raise ValueError("REFUSED_SYMLINK_ARTIFACT") from exc
        raise ValueError("REFUSED_ARTIFACT_OPEN") from exc

    dst_fd = -1
    h = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("REFUSED_NON_REGULAR_ARTIFACT")
        if st.st_size > _MAX_ARTIFACT_BYTES:
            raise ValueError("ARTIFACT_TOO_LARGE")
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ARTIFACT_BYTES:
                raise ValueError("ARTIFACT_TOO_LARGE")
            h.update(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(chunk):
                n = os.write(dst_fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
        os.fsync(dst_fd)
    except BaseException:
        if dst_fd >= 0:
            os.close(dst_fd)
            dst_fd = -1
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
    return h.hexdigest().lower()


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    """Extract verified zip bytes into `dest_dir`, blocking zip-slip, symlinks, duplicates, and bombs."""
    dest_root = dest_dir.resolve()
    seen_files: set[str] = set()
    extracted_total = 0
    file_count = 0
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ARCHIVE_ENTRIES:
            raise ValueError("ARCHIVE_TOO_MANY_ENTRIES")
        for info in infos:
            raw_name = info.filename
            if "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
                raise ValueError("ARCHIVE_PATH_INVALID")
            if re.match(r"^[A-Za-z]:", raw_name):
                raise ValueError("ARCHIVE_PATH_INVALID")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError("ARCHIVE_SYMLINK_FORBIDDEN")
            parts = [p for p in raw_name.split("/") if p]
            if not parts or any(p in (".", "..") for p in parts):
                raise ValueError("ARCHIVE_PATH_INVALID")
            rel = "/".join(parts)
            target = (dest_root / rel).resolve()
            if dest_root not in target.parents:
                raise ValueError("ARCHIVE_PATH_ESCAPE")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if rel in seen_files:
                raise ValueError("ARCHIVE_DUPLICATE_ENTRY")
            seen_files.add(rel)
            file_count += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fh:
                out_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
                try:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        extracted_total += len(chunk)
                        if extracted_total > _MAX_EXTRACTED_BYTES:
                            raise ValueError("ARCHIVE_TOO_LARGE")
                        view = memoryview(chunk)
                        written = 0
                        while written < len(chunk):
                            n = os.write(out_fd, view[written:])
                            if n <= 0:
                                raise OSError(errno.EIO, "short write")
                            written += n
                finally:
                    os.close(out_fd)
            if os.name == "posix" and (info.external_attr >> 16) & 0o100:
                os.chmod(target, 0o700)
    if file_count == 0:
        raise ValueError("ARCHIVE_EMPTY")


def _cleanup_dir(path: Path) -> None:
    try:
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def apply_signed_update(
    *,
    active_dir: str | Path,
    artifact_path: str | Path,
    jws_token: str,
    pinned_spki_der: bytes,
    health_probe: Callable[[Path], bool],
    current_version: str | None = None,
    maintenance_start_hour_utc: int = 2,
    maintenance_end_hour_utc: int = 5,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify signed zip artifact, enforce maintenance window & claims, swap atomically, and rollback on failure."""
    raw_now = now_utc or datetime.now(timezone.utc)
    now = raw_now.replace(tzinfo=timezone.utc) if raw_now.tzinfo is None else raw_now.astimezone(timezone.utc)
    try:
        allowed_window = in_maintenance_window(now.hour, maintenance_start_hour_utc, maintenance_end_hour_utc)
    except ValueError as exc:
        return {"ok": False, "error_code": str(exc), "rolled_back": False}
    if not allowed_window:
        return {
            "ok": False,
            "error_code": "OUTSIDE_MAINTENANCE_WINDOW",
            "rolled_back": False,
            "hour_utc": now.hour,
        }

    try:
        manifest = verify_bundle_manifest(jws_token, spki_der=pinned_spki_der)
    except Exception as exc:
        return {
            "ok": False,
            "error_code": "UPDATE_SIGNATURE_INVALID",
            "rolled_back": False,
            "error": str(exc)[:200],
        }

    expected_sha = str(manifest.get("sha256") or "").strip().lower()
    if len(expected_sha) != 64 or not all(ch in "0123456789abcdef" for ch in expected_sha):
        return {"ok": False, "error_code": "UPDATE_MANIFEST_INVALID", "rolled_back": False}

    version_str = str(manifest.get("version") or "").strip()
    new_ver = _parse_semver(version_str)
    if new_ver is None or len(version_str) > 64:
        return {"ok": False, "error_code": "UPDATE_MANIFEST_INVALID", "rolled_back": False}

    now_epoch = int(now.timestamp())
    exp = manifest.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int):
        return {"ok": False, "error_code": "UPDATE_MANIFEST_INVALID", "rolled_back": False}
    if exp <= now_epoch:
        return {"ok": False, "error_code": "UPDATE_MANIFEST_EXPIRED", "rolled_back": False}

    nbf = manifest.get("nbf")
    if nbf is not None:
        if isinstance(nbf, bool) or not isinstance(nbf, int):
            return {"ok": False, "error_code": "UPDATE_MANIFEST_INVALID", "rolled_back": False}
        if nbf > now_epoch:
            return {"ok": False, "error_code": "UPDATE_MANIFEST_NOT_YET_VALID", "rolled_back": False}

    if current_version is not None:
        cur_ver = _parse_semver(str(current_version))
        if cur_ver is None:
            return {"ok": False, "error_code": "UPDATE_CURRENT_VERSION_INVALID", "rolled_back": False}
        if new_ver < cur_ver:
            return {
                "ok": False,
                "error_code": "UPDATE_DOWNGRADE_REJECTED",
                "rolled_back": False,
                "version": version_str,
                "current_version": str(current_version),
            }

    active = Path(active_dir)
    if active.is_symlink() or not active.is_dir() or not active.parent.is_dir():
        return {"ok": False, "error_code": "UPDATE_PATH_INVALID", "rolled_back": False}

    nonce = secrets.token_hex(8)
    staged_zip = active.with_name(f".{active.name}.pkg-{nonce}.zip")
    stage_dir = active.with_name(f".{active.name}.stage-{nonce}")
    backup = active.with_name(f".{active.name}.prev-{nonce}")
    failed = active.with_name(f".{active.name}.failed-{nonce}")

    try:
        actual_sha = _copy_and_hash_artifact(Path(artifact_path), staged_zip)
    except Exception as exc:
        staged_zip.unlink(missing_ok=True)
        return {"ok": False, "error_code": "UPDATE_ARTIFACT_INVALID", "rolled_back": False, "error": str(exc)[:200]}

    if not hmac.compare_digest(actual_sha.encode("ascii"), expected_sha.encode("ascii")):
        staged_zip.unlink(missing_ok=True)
        return {"ok": False, "error_code": "UPDATE_DIGEST_MISMATCH", "rolled_back": False}

    try:
        stage_dir.mkdir(mode=0o700, exist_ok=False)
        _safe_extract_zip(staged_zip, stage_dir)
    except Exception as exc:
        _cleanup_dir(stage_dir)
        return {"ok": False, "error_code": "UPDATE_EXTRACT_FAILED", "rolled_back": False, "error": str(exc)[:200]}
    finally:
        staged_zip.unlink(missing_ok=True)

    try:
        os.rename(active, backup)
    except Exception as exc:
        _cleanup_dir(stage_dir)
        return {"ok": False, "error_code": "UPDATE_SWAP_FAILED", "rolled_back": False, "error": str(exc)[:200]}

    try:
        os.rename(stage_dir, active)
    except BaseException as exc:
        rolled_back = False
        rollback_err = ""
        try:
            os.rename(backup, active)
            rolled_back = True
        except BaseException as rb_exc:
            rollback_err = str(rb_exc)[:200]
        _cleanup_dir(stage_dir)
        out: dict[str, Any] = {
            "ok": False,
            "error_code": "UPDATE_SWAP_FAILED",
            "rolled_back": rolled_back,
            "error": str(exc)[:200],
        }
        if rollback_err:
            out["rollback_error"] = rollback_err
        return out

    probe_ok = False
    probe_err = ""
    try:
        probe_ok = bool(health_probe(active))
    except Exception as exc:
        probe_ok = False
        probe_err = str(exc)[:200]

    if not probe_ok:
        rolled_back = False
        rollback_err = ""
        try:
            os.rename(active, failed)
            os.rename(backup, active)
            rolled_back = True
        except BaseException as rb_exc:
            rollback_err = str(rb_exc)[:200]
        result: dict[str, Any] = {
            "ok": False,
            "error_code": "UPDATE_HEALTH_PROBE_FAILED",
            "rolled_back": rolled_back,
            "version": version_str,
            "error": probe_err or "health probe returned False",
        }
        if rollback_err:
            result["rollback_error"] = rollback_err
        return result

    return {
        "ok": True,
        "rolled_back": False,
        "version": version_str,
        "sha256": actual_sha,
        "backup_dir": str(backup),
    }


_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_HEARTBEAT_MAX_AGE_MS = 45_000
_PAYLOAD_TOP_NAMES = frozenset({
    "chaos-control",
    "upgrade-desktop.sh",
    "mcp_server.py",
    "LICENSE",
    "README.md",
    "RELEASE_META.json",
    "SHA256SUMS.txt",
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
    "agent-client",
    "skills",
})
_STAGED_EXCLUDED_DIRS = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".secrets",
    "secrets",
    ".git",
    "build",
    "dist",
    "node_modules",
    "venv",
})
_STAGED_EXCLUDED_SUFFIXES = (".pyc", ".pyo")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP 3xx redirect so bearer tokens never leave the verified relay origin."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "RELAY_REDIRECT_FORBIDDEN", headers, fp)


def _read_regular_text_bounded(path: Path, *, max_bytes: int = 1_048_576, label: str = "file") -> str:
    if path.is_symlink():
        raise ValueError(f"REFUSED_SYMLINK_{label.upper()}: {path}")
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"REFUSED_NON_REGULAR_{label.upper()}: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"OVERSIZED_{label.upper()}: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"OVERSIZED_{label.upper()}: {path}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _assert_no_symlink_in_rel(root: Path, parts: tuple[str, ...]) -> Path:
    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink component rejected in staged bundle: {'/'.join(parts)}")
    return cur


def _read_bundle_version_info(bundle_dir: Path) -> dict[str, Any]:
    """Resolve version & commit_sha from RELEASE_META.json (preferred) or core/version.py fallback."""
    root = Path(bundle_dir).expanduser()
    meta_path = root / "RELEASE_META.json"
    if meta_path.is_symlink():
        raise ValueError(f"REFUSED_SYMLINK_RELEASE_META: {meta_path}")
    if meta_path.is_file():
        raw = _read_regular_text_bounded(meta_path, max_bytes=65_536, label="release_meta")
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ValueError("RELEASE_META_NOT_OBJECT")
        ver = str(doc.get("version") or "").strip().removeprefix("v")
        if not version_resolver.is_valid_version(ver):
            raise ValueError(f"INVALID_RELEASE_META_VERSION: {ver!r}")
        if version_resolver.COMMIT_VERSION_RE.fullmatch(ver):
            expected_code = version_resolver.version_to_android_code(ver)
            raw_code = doc.get("android_version_code")
            if isinstance(raw_code, bool) or not isinstance(raw_code, int) or raw_code != expected_code:
                raise ValueError(f"RELEASE_META_VERSION_CODE_MISMATCH: {raw_code!r} != {expected_code}")
            code = expected_code
        else:
            raw_code = doc.get("android_version_code", 0)
            code = raw_code if (isinstance(raw_code, int) and not isinstance(raw_code, bool)) else 0
        return {
            "version": ver,
            "version_code": code,
            "commit_sha": str(doc.get("commit_sha") or "").strip().lower(),
            "source": "release_meta",
        }
    ver_py = root / "core" / "version.py"
    if ver_py.is_file() and not ver_py.is_symlink():
        import ast

        src = _read_regular_text_bounded(ver_py, max_bytes=65_536, label="version_py")
        tree = ast.parse(src, filename=str(ver_py))
        app_ver = ""
        app_code = 0
        for node in tree.body:
            target_name: str | None = None
            val_node: ast.expr | None = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target_name = node.target.id
                val_node = node.value
            if target_name == "APP_VERSION" and isinstance(val_node, ast.Constant) and isinstance(val_node.value, str):
                app_ver = val_node.value
            elif (
                target_name == "APP_VERSION_CODE"
                and isinstance(val_node, ast.Constant)
                and isinstance(val_node.value, int)
                and not isinstance(val_node.value, bool)
            ):
                app_code = int(val_node.value)
        if app_ver:
            return {
                "version": app_ver,
                "version_code": app_code,
                "commit_sha": "",
                "source": "core_version_py",
            }
    ver_info = version_resolver.resolve_runtime_version(env={}, repo_root=None, release_meta_path=None)
    return {
        "version": str(ver_info.get("version") or ""),
        "version_code": 0,
        "commit_sha": "",
        "source": "fallback",
    }


def _version_sort_key(version_str: str) -> tuple[int, int, int, int]:
    """Produce a comparable monotonic tuple across legacy SemVer (tier 0) and CalVer (tier 1)."""
    clean = str(version_str or "").strip().removeprefix("v")
    if version_resolver.COMMIT_VERSION_RE.fullmatch(clean):
        major, date_str, idx = version_resolver.parse_commit_version(clean)
        return (1, major, int(date_str), idx)
    parsed = _parse_semver(clean)
    if parsed is not None:
        return (0, parsed[0], parsed[1], parsed[2])
    raise ValueError(f"INVALID_VERSION_FORMAT: {version_str!r}")


def verify_calver_upgrade_bump(
    previous_version: str,
    candidate_version: str,
    *,
    allow_same: bool = False,
) -> dict[str, Any]:
    """Verify candidate is valid commit-derived CalVer and strictly bumps over previous_version."""
    prev_clean = str(previous_version or "").strip().removeprefix("v")
    cand_clean = str(candidate_version or "").strip().removeprefix("v")
    if not version_resolver.COMMIT_VERSION_RE.fullmatch(cand_clean):
        return {
            "ok": False,
            "error_code": "CANDIDATE_NOT_CALVER",
            "previous_version": prev_clean,
            "candidate_version": cand_clean,
        }
    try:
        version_resolver.parse_commit_version(cand_clean)
        cand_code = version_resolver.version_to_android_code(cand_clean)
        if version_resolver.android_code_to_version(cand_code) != cand_clean:
            raise ValueError("bijection failed")
    except Exception as exc:
        return {
            "ok": False,
            "error_code": "CANDIDATE_CALVER_INVALID",
            "previous_version": prev_clean,
            "candidate_version": cand_clean,
            "error": str(exc)[:200],
        }

    try:
        prev_key = _version_sort_key(prev_clean)
        cand_key = _version_sort_key(cand_clean)
    except ValueError as exc:
        return {
            "ok": False,
            "error_code": "VERSION_PARSE_FAILED",
            "previous_version": prev_clean,
            "candidate_version": cand_clean,
            "error": str(exc)[:200],
        }

    bumped = cand_key > prev_key
    if not bumped and not (allow_same and cand_key == prev_key):
        return {
            "ok": False,
            "error_code": "CALVER_BUMP_REQUIRED" if cand_key == prev_key else "CALVER_DOWNGRADE_REJECTED",
            "previous_version": prev_clean,
            "candidate_version": cand_clean,
            "candidate_code": cand_code,
            "bumped": False,
        }
    return {
        "ok": True,
        "previous_version": prev_clean,
        "candidate_version": cand_clean,
        "candidate_code": cand_code,
        "bumped": bumped,
    }


def _verify_staged_sha256sums(staged_dir: Path) -> dict[str, Any]:
    """Fail-closed verification of SHA256SUMS.txt inside a staged desktop bundle directory."""
    if staged_dir.is_symlink() or not staged_dir.is_dir():
        raise ValueError(f"Missing or symlink staged bundle dir: {staged_dir}")
    root = staged_dir.resolve()
    sums_path = root / "SHA256SUMS.txt"
    sums_text = _read_regular_text_bounded(sums_path, max_bytes=1_048_576, label="sha256sums")

    verified_digests: dict[str, str] = {}
    for lineno, raw_line in enumerate(sums_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = _SHA256_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}")
        expected_hex = m.group(1).lower()
        rel = m.group(2)
        if rel.startswith(("/", "\\")) or "\\" in rel:
            raise ValueError(f"Unsafe path in SHA256SUMS.txt: {rel!r}")
        parts = Path(rel).parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"Path traversal in SHA256SUMS.txt: {rel!r}")
        rel_norm = "/".join(parts)
        if rel_norm in verified_digests:
            raise ValueError(f"Duplicate entry in SHA256SUMS.txt: {rel_norm}")
        target = _assert_no_symlink_in_rel(root, parts)
        resolved = target.resolve(strict=True)
        if resolved == root or root not in resolved.parents or not resolved.is_file():
            raise ValueError(f"Escaped or non-regular file in staged bundle: {rel_norm}")
        h = hashlib.sha256()
        fd = os.open(resolved, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Non-regular file in staged bundle: {rel_norm}")
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                h.update(chunk)
        finally:
            os.close(fd)
        actual_hex = h.hexdigest().lower()
        if not hmac.compare_digest(actual_hex.encode("ascii"), expected_hex.encode("ascii")):
            raise ValueError(f"SHA-256 mismatch in staged bundle for {rel_norm}")
        verified_digests[rel_norm] = actual_hex

    if not verified_digests:
        raise ValueError("SHA256SUMS.txt contains zero entries")

    # Fail closed if any non-excluded file in staged_dir is absent from SHA256SUMS.txt
    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        cur_p = Path(cur_root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = cur_p / d
            if cand.is_symlink():
                raise ValueError(f"Symlink directory rejected in staged bundle: {cand}")
            if d in _STAGED_EXCLUDED_DIRS:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            src_f = cur_p / fn
            if src_f.is_symlink():
                raise ValueError(f"Symlink file rejected in staged bundle: {src_f}")
            if fn == "SHA256SUMS.txt" or fn.endswith(_STAGED_EXCLUDED_SUFFIXES):
                continue
            if not stat.S_ISREG(src_f.lstat().st_mode):
                raise ValueError(f"Non-regular file rejected in staged bundle: {src_f}")
            rel_posix = src_f.relative_to(root).as_posix()
            if rel_posix not in verified_digests:
                raise ValueError(f"Unverified extra file in staged bundle missing from SHA256SUMS.txt: {rel_posix}")

    return {"ok": True, "verified_count": len(verified_digests), "digests": verified_digests}


def probe_relay_heartbeat_health(
    relay_url: str,
    *,
    relay_secret: str = "",
    expected_nickname: str = "",
    expected_version: str = "",
    max_age_ms: int = _DEFAULT_HEARTBEAT_MAX_AGE_MS,
    min_heartbeat_ms: int | None = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Probe live relay GET /devices (no redirects) to confirm active desktop heartbeat and CalVer version."""
    clean_url = str(relay_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(clean_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return {"ok": False, "error_code": "INVALID_RELAY_URL"}
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        return {"ok": False, "error_code": "NON_LOOPBACK_HTTP_FORBIDDEN"}
    if scheme not in ("https", "http"):
        return {"ok": False, "error_code": "INVALID_RELAY_SCHEME"}

    endpoint = f"{clean_url}/devices"
    headers = {"Accept": "application/json", "User-Agent": "ChaosControl-UpgradeSelfCheck/1"}
    if relay_secret:
        headers["Authorization"] = f"Bearer {relay_secret}"
    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=float(timeout_s)) as resp:  # noqa: S310
            status = getattr(resp, "status", 200)
            body = resp.read(262_144)
    except urllib.error.HTTPError as exc:
        code = exc.code
        reason = exc.reason
        try:
            exc.close()
        except Exception:
            pass
        if 300 <= code < 400 or reason == "RELAY_REDIRECT_FORBIDDEN":
            return {"ok": False, "error_code": "RELAY_REDIRECT_FORBIDDEN", "http_status": code}
        return {"ok": False, "error_code": "RELAY_HTTP_ERROR", "http_status": code}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "ok": False,
            "error_code": "RELAY_UNREACHABLE",
            "error": type(exc).__name__,
        }
    if status != 200:
        return {"ok": False, "error_code": "RELAY_HTTP_ERROR", "http_status": status}
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"ok": False, "error_code": "RELAY_INVALID_JSON"}
    if not isinstance(payload, dict) or not payload.get("ok"):
        return {"ok": False, "error_code": "RELAY_NOT_OK"}

    server_time_ms = payload.get("server_time_ms")
    candidates: list[dict[str, Any]] = []
    for key in ("devices", "named_devices"):
        items = payload.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    candidates.append(item)
    fleet = payload.get("fleet")
    if isinstance(fleet, dict) and isinstance(fleet.get("peers"), list):
        for item in fleet["peers"]:
            if isinstance(item, dict):
                candidates.append(item)

    want_nick = str(expected_nickname or "").strip().lower()
    matched: dict[str, Any] | None = None
    for item in candidates:
        slot = str(item.get("slot") or "").strip().lower()
        nick = str(item.get("nickname") or "").strip().lower()
        if slot != "desktop":
            continue
        if want_nick:
            if nick == want_nick:
                matched = item
                if item.get("online") is True:
                    break
        else:
            matched = item
            if item.get("online") is True:
                break

    if matched is None:
        return {"ok": False, "error_code": "DESKTOP_PEER_NOT_FOUND"}
    if matched.get("disconnected_by_user") is True:
        return {
            "ok": False,
            "error_code": "DESKTOP_DISCONNECTED_BY_USER",
            "nickname": str(matched.get("nickname") or ""),
        }
    if matched.get("online") is not True:
        return {
            "ok": False,
            "error_code": "DESKTOP_HEARTBEAT_OFFLINE",
            "nickname": str(matched.get("nickname") or ""),
        }

    last_seen_ms = matched.get("last_seen_ms")
    if (
        isinstance(server_time_ms, bool)
        or not isinstance(server_time_ms, int)
        or isinstance(last_seen_ms, bool)
        or not isinstance(last_seen_ms, int)
    ):
        return {"ok": False, "error_code": "DESKTOP_HEARTBEAT_TIMESTAMP_MISSING"}

    if min_heartbeat_ms is not None and last_seen_ms < int(min_heartbeat_ms):
        return {
            "ok": False,
            "error_code": "DESKTOP_HEARTBEAT_PRE_SWAP_STALE",
            "last_seen_ms": last_seen_ms,
            "min_heartbeat_ms": int(min_heartbeat_ms),
        }

    age_ms = max(0, server_time_ms - last_seen_ms)
    if age_ms > int(max_age_ms):
        return {
            "ok": False,
            "error_code": "DESKTOP_HEARTBEAT_STALE",
            "heartbeat_age_ms": age_ms,
            "max_age_ms": int(max_age_ms),
        }

    reported_ver = str(
        matched.get("version") or matched.get("daemon_version") or ""
    ).strip().removeprefix("v")
    want_ver = str(expected_version or "").strip().removeprefix("v")
    if want_ver:
        if not reported_ver:
            return {
                "ok": False,
                "error_code": "DAEMON_VERSION_MISSING",
                "expected_version": want_ver,
            }
        if reported_ver != want_ver:
            return {
                "ok": False,
                "error_code": "DAEMON_VERSION_MISMATCH",
                "expected_version": want_ver,
                "reported_version": reported_ver,
            }

    return {
        "ok": True,
        "nickname": str(matched.get("nickname") or ""),
        "online": True,
        "heartbeat_age_ms": age_ms,
        "last_seen_ms": last_seen_ms,
        "reported_version": reported_ver,
    }


def _copy_tree_nofollow(src: Path, dst: Path, *, expected_digests: dict[str, str] | None = None) -> None:
    """Single-fd copy + SHA-256 verification without following symlinks (eliminates verify-then-copy TOCTOU)."""
    dst.mkdir(mode=0o700, exist_ok=False)
    copied_rels: set[str] = set()
    for cur_root, dirnames, filenames in os.walk(src, followlinks=False):
        cur_p = Path(cur_root)
        rel_dir = cur_p.relative_to(src)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = cur_p / d
            if cand.is_symlink():
                raise ValueError(f"Refusing symlink directory in staged bundle: {cand}")
            if d in _STAGED_EXCLUDED_DIRS:
                continue
            kept_dirs.append(d)
            (dst / rel_dir / d).mkdir(mode=0o755, exist_ok=True)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            src_f = cur_p / fn
            if src_f.is_symlink():
                raise ValueError(f"Refusing symlink file in staged bundle: {src_f}")
            if fn.endswith(_STAGED_EXCLUDED_SUFFIXES):
                continue
            rel_posix = src_f.relative_to(src).as_posix()
            dst_f = dst / rel_dir / fn
            rfd = os.open(src_f, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
            h = hashlib.sha256()
            try:
                st = os.fstat(rfd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing non-regular file in staged bundle: {src_f}")
                mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
                wfd = os.open(dst_f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, mode)
                try:
                    while True:
                        chunk = os.read(rfd, 65536)
                        if not chunk:
                            break
                        h.update(chunk)
                        view = memoryview(chunk)
                        written = 0
                        while written < len(view):
                            n = os.write(wfd, view[written:])
                            if n <= 0:
                                raise OSError(errno.EIO, "short write")
                            written += n
                    os.fsync(wfd)
                finally:
                    os.close(wfd)
            finally:
                os.close(rfd)
            if expected_digests is not None and rel_posix != "SHA256SUMS.txt":
                expected_hex = expected_digests.get(rel_posix)
                if expected_hex is None:
                    raise ValueError(f"Unverified extra file encountered during copy: {rel_posix}")
                actual_hex = h.hexdigest().lower()
                if not hmac.compare_digest(actual_hex.encode("ascii"), expected_hex.encode("ascii")):
                    raise ValueError(f"TOCTOU SHA-256 mismatch while copying {rel_posix}")
                copied_rels.add(rel_posix)
    if expected_digests is not None:
        missing = set(expected_digests.keys()) - copied_rels
        if missing:
            raise ValueError(f"Verified staged files vanished during copy: {sorted(missing)[:5]}")
    if os.name == "posix":
        os.chmod(dst, 0o755)


def run_daemon_upgrade_with_self_check(
    *,
    active_dir: str | Path,
    staged_bundle_dir: str | Path,
    restart_callback: Callable[[Path, str], dict[str, Any] | bool] | None = None,
    rollback_restart_callback: Callable[[Path, str], Any] | None = None,
    health_probe: Callable[[Path, str], dict[str, Any] | bool] | None = None,
    relay_url: str = "",
    relay_secret: str = "",
    expected_nickname: str = "",
    require_calver_bump: bool = True,
    require_fresh_heartbeat: bool = False,
    max_heartbeat_age_ms: int = _DEFAULT_HEARTBEAT_MAX_AGE_MS,
    keep_backup_on_success: bool = False,
) -> dict[str, Any]:
    """Automated desktop daemon pre-upgrade / post-upgrade self-check with atomic rollback.

    1. Pre-upgrade self-check: verifies staged SHA256SUMS.txt (zero unverified extras, zero
       symlinks), validates candidate CalVer, and enforces monotonic CalVer bump before mutation.
    2. Atomic swap preserving local non-payload subtrees (`venv/`, `.secrets/`, `secrets/`,
       and any other local state inside `active_dir`).
    3. Post-upgrade restart (when `restart_callback` is provided) + self-check: confirms active
       CalVer, runs custom `health_probe`, and probes live relay heartbeat (requiring fresh
       post-swap heartbeat when `restart_callback` is provided, valid timestamps, and matching CalVer).
    4. Automatic rollback: moves preserved local entries back to backup, atomically restores
       backup -> `active_dir`, runs `rollback_restart_callback` if provided, and verifies 0 drift.
    """
    active = Path(active_dir).expanduser()
    staged = Path(staged_bundle_dir).expanduser()
    if active.is_symlink() or not active.is_dir() or not active.parent.is_dir():
        return {"ok": False, "error_code": "ACTIVE_DIR_INVALID", "rolled_back": False}
    if staged.is_symlink() or not staged.is_dir():
        return {"ok": False, "error_code": "STAGED_DIR_INVALID", "rolled_back": False}

    # 1. Pre-upgrade self-check (read-only; zero mutations to active_dir on failure)
    try:
        prev_info = _read_bundle_version_info(active)
        cand_info = _read_bundle_version_info(staged)
        sums_check = _verify_staged_sha256sums(staged)
    except Exception as exc:
        return {
            "ok": False,
            "error_code": "PRE_UPGRADE_CHECK_FAILED",
            "rolled_back": False,
            "error": str(exc)[:240],
        }

    bump_check = verify_calver_upgrade_bump(
        prev_info["version"],
        cand_info["version"],
        allow_same=not require_calver_bump,
    )
    if not bump_check.get("ok"):
        return {
            "ok": False,
            "error_code": str(bump_check.get("error_code") or "PRE_UPGRADE_CALVER_FAILED"),
            "rolled_back": False,
            "pre_check": {"sums": sums_check, "bump": bump_check},
        }

    # 2. Same-FS stage copy + preserve non-payload local subtrees (venv, .secrets, secrets, local state)
    nonce = secrets.token_hex(8)
    stage_copy = active.with_name(f".{active.name}.stage-{nonce}")
    backup = active.with_name(f".{active.name}.prev-{nonce}")
    failed = active.with_name(f".{active.name}.failed-{nonce}")
    try:
        _copy_tree_nofollow(staged, stage_copy, expected_digests=sums_check["digests"])
    except Exception as exc:
        _cleanup_dir(stage_copy)
        return {
            "ok": False,
            "error_code": "STAGE_COPY_FAILED",
            "rolled_back": False,
            "error": str(exc)[:240],
        }

    if active.is_symlink() or not active.is_dir():
        _cleanup_dir(stage_copy)
        return {"ok": False, "error_code": "ACTIVE_DIR_INVALID", "rolled_back": False}

    swap_started_ms = int(time.time() * 1000)
    try:
        os.rename(active, backup)
    except Exception as exc:
        _cleanup_dir(stage_copy)
        return {
            "ok": False,
            "error_code": "SWAP_BACKUP_FAILED",
            "rolled_back": False,
            "error": str(exc)[:240],
        }

    moved_preserved: list[str] = []
    try:
        for entry in sorted(backup.iterdir(), key=lambda p: p.name):
            if entry.name in _PAYLOAD_TOP_NAMES:
                continue
            dst_entry = stage_copy / entry.name
            if not os.path.lexists(dst_entry):
                os.rename(entry, dst_entry)
                moved_preserved.append(entry.name)
        os.rename(stage_copy, active)
    except BaseException as exc:
        rolled_back = False
        try:
            src_root_for_restore = active if active.is_dir() else stage_copy
            for name in reversed(moved_preserved):
                src_p = src_root_for_restore / name
                if os.path.lexists(src_p) and not os.path.lexists(backup / name):
                    os.rename(src_p, backup / name)
            if not active.exists():
                os.rename(backup, active)
                rolled_back = True
        except BaseException:
            pass
        _cleanup_dir(stage_copy)
        return {
            "ok": False,
            "error_code": "SWAP_ACTIVATE_FAILED",
            "rolled_back": rolled_back,
            "error": str(exc)[:240],
        }

    # 3. Post-upgrade restart + self-check: installed CalVer + optional health_probe + optional relay heartbeat
    post_errors: list[str] = []
    post_details: dict[str, Any] = {"preserved_entries": list(moved_preserved)}
    try:
        live_info = _read_bundle_version_info(active)
        post_details["live_version_info"] = live_info
        if live_info["version"] != cand_info["version"]:
            post_errors.append(
                f"ACTIVE_VERSION_MISMATCH({live_info['version']!r}!={cand_info['version']!r})"
            )
    except Exception as exc:
        post_errors.append(f"LIVE_VERSION_READ_FAILED:{type(exc).__name__}")

    if not post_errors and restart_callback is not None:
        try:
            raw_restart = restart_callback(active, cand_info["version"])
            if isinstance(raw_restart, dict):
                post_details["restart"] = raw_restart
                if not bool(raw_restart.get("ok")):
                    post_errors.append(str(raw_restart.get("error_code") or "DAEMON_RESTART_FAILED"))
            else:
                post_details["restart"] = {"ok": bool(raw_restart)}
                if not bool(raw_restart):
                    post_errors.append("DAEMON_RESTART_FAILED")
        except Exception as exc:
            post_details["restart"] = {"ok": False, "error": str(exc)[:200]}
            post_errors.append(f"DAEMON_RESTART_EXCEPTION:{type(exc).__name__}")

    if not post_errors and health_probe is not None:
        try:
            raw_probe = health_probe(active, cand_info["version"])
            if isinstance(raw_probe, dict):
                post_details["health_probe"] = raw_probe
                if not bool(raw_probe.get("ok")):
                    post_errors.append(str(raw_probe.get("error_code") or "HEALTH_PROBE_FAILED"))
            else:
                post_details["health_probe"] = {"ok": bool(raw_probe)}
                if not bool(raw_probe):
                    post_errors.append("HEALTH_PROBE_FAILED")
        except Exception as exc:
            post_details["health_probe"] = {"ok": False, "error": str(exc)[:200]}
            post_errors.append(f"HEALTH_PROBE_EXCEPTION:{type(exc).__name__}")

    if not post_errors and relay_url:
        hb = probe_relay_heartbeat_health(
            relay_url,
            relay_secret=relay_secret,
            expected_nickname=expected_nickname,
            expected_version=cand_info["version"],
            max_age_ms=max_heartbeat_age_ms,
            min_heartbeat_ms=swap_started_ms if (restart_callback is not None or require_fresh_heartbeat) else None,
        )
        post_details["relay_heartbeat"] = hb
        if not hb.get("ok"):
            post_errors.append(str(hb.get("error_code") or "RELAY_HEARTBEAT_FAILED"))

    # 4. Automatic rollback on any failed post-upgrade health check (preserving local subtrees!)
    if post_errors:
        rolled_back = False
        rollback_err = ""
        restored_version = ""
        try:
            for name in reversed(moved_preserved):
                src_p = active / name
                if os.path.lexists(src_p) and not os.path.lexists(backup / name):
                    os.rename(src_p, backup / name)
            os.rename(active, failed)
            os.rename(backup, active)
            rolled_back = True
            restored_version = _read_bundle_version_info(active)["version"]
            if rollback_restart_callback is not None:
                rollback_restart_callback(active, restored_version)
        except BaseException as rb_exc:
            rollback_err = str(rb_exc)[:240]
        finally:
            _cleanup_dir(failed)
        res_fail: dict[str, Any] = {
            "ok": False,
            "error_code": post_errors[0],
            "post_errors": post_errors,
            "rolled_back": rolled_back,
            "previous_version": prev_info["version"],
            "candidate_version": cand_info["version"],
            "restored_version": restored_version,
            "preserved_entries": list(moved_preserved),
            "pre_check": {"sums": sums_check, "bump": bump_check},
            "post_check": post_details,
        }
        if rollback_err:
            res_fail["rollback_error"] = rollback_err
        return res_fail

    if not keep_backup_on_success:
        _cleanup_dir(backup)

    return {
        "ok": True,
        "rolled_back": False,
        "previous_version": prev_info["version"],
        "active_version": cand_info["version"],
        "active_version_code": cand_info["version_code"],
        "preserved_entries": list(moved_preserved),
        "pre_check": {"sums": sums_check, "bump": bump_check},
        "post_check": post_details,
        "backup_dir": str(backup) if keep_backup_on_success else "",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Desktop Daemon Upgrade Self-Check Supervisor")
    ap.add_argument("--self-check-upgrade", action="store_true", required=True)
    ap.add_argument("--active-dir", required=True, help="Existing installed desktop payload directory")
    ap.add_argument("--staged-dir", required=True, help="Verified candidate bundle directory")
    ap.add_argument("--relay-url", default="", help="Optional relay HTTP(S) URL for heartbeat health check")
    ap.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET", help="Env var holding relay bearer secret")
    ap.add_argument("--expected-nickname", default="", help="Optional desktop device nickname to verify on relay")
    ap.add_argument("--allow-same-version", action="store_true", help="Allow idempotent re-install of same CalVer")
    ap.add_argument(
        "--require-fresh-heartbeat",
        action="store_true",
        help="Require relay heartbeat timestamp >= swap_started_ms (post-swap freshness)",
    )
    ap.add_argument("--max-heartbeat-age-ms", type=int, default=_DEFAULT_HEARTBEAT_MAX_AGE_MS)
    ap.add_argument("--json", action="store_true", help="Output JSON result")
    args = ap.parse_args(argv)

    relay_secret = os.environ.get(args.relay_secret_env, "").strip() if args.relay_url else ""
    res = run_daemon_upgrade_with_self_check(
        active_dir=args.active_dir,
        staged_bundle_dir=args.staged_dir,
        relay_url=args.relay_url,
        relay_secret=relay_secret,
        expected_nickname=args.expected_nickname,
        require_calver_bump=not bool(args.allow_same_version),
        require_fresh_heartbeat=bool(args.require_fresh_heartbeat),
        max_heartbeat_age_ms=int(args.max_heartbeat_age_ms),
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    elif res.get("ok"):
        print(
            f"[PASS] Upgraded ChaosControl desktop daemon {res['previous_version']} -> "
            f"{res['active_version']} (self-check passed)"
        )
    else:
        print(
            f"[FAIL] Upgrade self-check failed ({res.get('error_code')}); "
            f"rolled_back={res.get('rolled_back')} restored={res.get('restored_version', '')}",
            file=sys.stderr,
        )
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
