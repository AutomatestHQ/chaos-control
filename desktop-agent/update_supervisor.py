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

import errno
import hashlib
import hmac
import os
import re
import secrets
import shutil
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from security.jws_bundle import verify_bundle_manifest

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
