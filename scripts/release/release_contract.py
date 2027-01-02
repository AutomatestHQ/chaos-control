#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Universal Chaos Control release contract CLI (D25-A: preflight, build-sealed, verify, publish-drive, upgrade-local)."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from typing import Any
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import safe_fs, version_resolver  # noqa: E402
from core.version import APP_VERSION_CODE  # noqa: E402
from scripts.ci import verify_desktop_bundle  # noqa: E402
from scripts.release import cc_version  # noqa: E402

DEFAULT_DRIVE_REMOTE = "gdrive:chaos-control"
DEFAULT_ARCHIVE_SUBDIR = "archived-superseded"
DEFAULT_INSTALL_DIR = Path.home() / ".local" / "share" / "chaos-control"
DEFAULT_SERVICE_NAME = "chaos-control-desktop.service"
DEFAULT_MIN_VERSION_CODE = APP_VERSION_CODE

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BARE_CALVER_RE = re.compile(r"^\d+\.\d{8}\.\d+$")
_VERSION_IN_NAME_RE = re.compile(r"-v(\d+\.\d{8}\.\d+)(?:-[^.]+)?\.(?:apk|tar\.gz|zip)$", re.IGNORECASE)
_LEGACY_VERSION_DIR_RE = re.compile(r"^v\d+\.\d{8}\.\d+$")
_FLAT_REMOTE_VERSION_TAIL_RE = re.compile(r"/v\d+\.\d{8}\.\d+/?$")
_SAFE_SUBDIR_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_NAMED_DEVICE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
_MAX_DEX_TOTAL_BYTES = 64 * 1024 * 1024
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")
_MANAGED_DRIVE_ASSET_RE = re.compile(
    r"^chaos-control(?:-[a-z0-9_-]+)?-v\d+\.\d{8}\.\d+[^/\\]*\.(?:apk|tar\.gz|zip)$",
    re.IGNORECASE,
)
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$")
_SEALED_DEX_DESCRIPTORS: tuple[bytes, ...] = (
    b"Lorg/automatest/chaoscontrol/SealedConfig;",
    b"Lorg/automatest/chaoscontrol/SealedPairingDefaults;",
)
_FORBIDDEN_RELEASE_SUFFIXES: tuple[str, ...] = (
    ".idsig",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".pem",
    ".key",
    ".env",
)


def _emit(payload: dict[str, Any], *, as_json: bool, summary: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(summary)


def _read_json_nofollow(path: Path) -> dict[str, Any]:
    fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular JSON file: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            data = json.load(fh)
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _sha256_file(path: Path) -> str:
    if safe_fs.is_link_or_junction(path):
        raise ValueError(f"Refusing symlink file for SHA-256: {path}")
    fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    h = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file for SHA-256: {path}")
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest().lower()


def _is_git_shallow(repo_root: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git rev-parse failed in {repo_root}: {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout.strip().lower() == "true"


def _signing_paths() -> tuple[Path, Path]:
    conf_dir = Path.home() / ".config" / "chaos-control" / ".secrets"
    return (
        Path(os.environ.get("SIGNING_P12_PATH", str(conf_dir / "chaos-control-release-signing.p12"))),
        Path(os.environ.get("SIGNING_META_PATH", str(conf_dir / "chaos-control-release-signing.json"))),
    )


def _check_signing_files_readable() -> list[str]:
    missing: list[str] = []
    for req in _signing_paths():
        if req.is_symlink() or not req.is_file() or not os.access(req, os.R_OK):
            missing.append(str(req))
    return missing


def _find_javac() -> Path:
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        cand = Path(java_home) / "bin" / "javac"
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    which = shutil.which("javac")
    if which:
        return Path(which).resolve()
    raise FileNotFoundError("JDK javac binary not found on JAVA_HOME or PATH")


def _find_android_build_tools_dir() -> Path | None:
    override = os.environ.get("ANDROID_BUILD_TOOLS_DIR", "").strip()
    if override:
        p = Path(override).expanduser()
        if p.is_dir():
            return p.resolve()
    sdk_cands: list[Path] = []
    for env_key in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        val = os.environ.get(env_key, "").strip()
        if val:
            sdk_cands.append(Path(val).expanduser())
    sdk_cands.extend([
        Path.home() / "Android" / "Sdk",
        Path("/opt/android-sdk"),
        Path("/usr/local/lib/android/sdk"),
    ])
    for sdk in sdk_cands:
        bt_root = sdk / "build-tools"
        if not bt_root.is_dir():
            continue
        pinned = bt_root / "35.0.0"
        if pinned.is_dir():
            return pinned.resolve()
        versions: list[tuple[tuple[int, ...], Path]] = []
        for entry in bt_root.iterdir():
            if entry.is_dir() and re.fullmatch(r"\d+(?:\.\d+)*", entry.name):
                vtup = tuple(int(part) for part in entry.name.split("."))
                if vtup >= (35,):
                    versions.append((vtup, entry.resolve()))
        if versions:
            versions.sort()
            return versions[-1][1]
    return None


def _find_build_tool(name: str, bt_dir: Path | None) -> Path | None:
    if bt_dir is not None:
        cand = bt_dir / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    which = shutil.which(name)
    return Path(which).resolve() if which else None


def run_preflight(
    repo_root: Path = ROOT,
    *,
    version: str | None = None,
    baseline_version_code: int = DEFAULT_MIN_VERSION_CODE,
    skip_signing_check: bool = False,
    require_android_sdk: bool = False,
) -> dict[str, Any]:
    """Validate JDK (javac), Android build-tools, non-shallow git, CalVer, and signing readability."""
    if version is not None:
        clean_ver = version.strip().removeprefix("v")
        if not _BARE_CALVER_RE.fullmatch(clean_ver):
            raise ValueError(f"Invalid CalVer --version: {version!r}")
        version_resolver.parse_commit_version(clean_ver)
        version_code = version_resolver.version_to_android_code(clean_ver)
        commit_sha = ""
        shallow = False
    else:
        shallow = _is_git_shallow(repo_root)
        if shallow:
            raise RuntimeError("Shallow git clone rejected for CalVer derivation; fetch full history or pass --version")
        meta = version_resolver.derive_from_git(repo_root, major=version_resolver.MAJOR)
        clean_ver = str(meta["version"])
        version_code = int(meta["android_version_code"])
        commit_sha = str(meta.get("commit_sha", ""))

    if isinstance(baseline_version_code, bool) or baseline_version_code < 0:
        raise ValueError(f"Invalid baseline_version_code: {baseline_version_code!r}")
    if version_code <= baseline_version_code:
        raise RuntimeError(
            f"Derived versionCode {version_code} must be strictly greater than baseline {baseline_version_code}"
        )

    javac = _find_javac()
    bt_dir = _find_android_build_tools_dir()
    aapt2 = _find_build_tool("aapt2", bt_dir)
    zipalign = _find_build_tool("zipalign", bt_dir)
    apksigner = _find_build_tool("apksigner", bt_dir)
    if require_android_sdk and not (aapt2 and zipalign and apksigner):
        raise FileNotFoundError(
            "Android build-tools (>= 35.0.0: aapt2, zipalign, apksigner) required but not found"
        )

    missing_signing = _check_signing_files_readable()
    if missing_signing and not skip_signing_check:
        raise FileNotFoundError(f"Missing or unreadable owner signing file(s): {', '.join(missing_signing)}")

    return {
        "ok": True,
        "action": "preflight",
        "version": clean_ver,
        "version_code": version_code,
        "commit_sha": commit_sha,
        "git_shallow": shallow,
        "javac": str(javac),
        "aapt2": str(aapt2) if aapt2 else None,
        "zipalign": str(zipalign) if zipalign else None,
        "apksigner": str(apksigner) if apksigner else None,
        "signing_configured": len(missing_signing) == 0,
    }


def verify_sha256sums_file(
    sums_path: Path,
    *,
    expected_files: list[str] | None = None,
    reject_unlisted: bool = True,
) -> dict[str, Any]:
    """Verify SHA256SUMS.txt digests against regular files in sums_path.parent."""
    raw = safe_fs.read_regular_file(sums_path, limit=65_536)
    if raw is None:
        raise FileNotFoundError(f"Missing, symlink, or unreadable SHA256SUMS.txt: {sums_path}")
    entries: dict[str, str] = {}
    for lineno, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        m = _SHA256_LINE_RE.fullmatch(clean)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}")
        digest, fname = m.group(1).lower(), m.group(2)
        if ".." in fname or "/" in fname or "\\" in fname:
            raise ValueError(f"Unsafe filename in SHA256SUMS.txt: {fname!r}")
        if fname in entries:
            raise ValueError(f"Duplicate filename in SHA256SUMS.txt: {fname!r}")
        entries[fname] = digest
    if not entries:
        raise ValueError("SHA256SUMS.txt has zero entries")

    base_dir = sums_path.parent
    for fname, expected_digest in entries.items():
        actual = _sha256_file(base_dir / fname)
        if not hmac.compare_digest(actual, expected_digest):
            raise RuntimeError(f"SHA-256 mismatch for {fname}: {actual} != {expected_digest}")

    if expected_files is not None:
        missing = [f for f in expected_files if f not in entries]
        if missing:
            raise RuntimeError(f"SHA256SUMS.txt missing required entries: {missing}")
        if reject_unlisted:
            unlisted = sorted(set(entries.keys()) - set(expected_files))
            if unlisted:
                raise RuntimeError(f"SHA256SUMS.txt contains unexpected entries: {unlisted}")

    return {"ok": True, "verified_count": len(entries), "files": sorted(entries.keys())}


def verify_sealed_apk_dex(apk_path: Path) -> dict[str, Any]:
    """Verify DEX descriptors (SealedConfig;, SealedPairingDefaults;) inside an APK."""
    if safe_fs.is_link_or_junction(apk_path) or not apk_path.is_file():
        raise ValueError(f"Invalid or symlink APK: {apk_path}")
    dex_blobs: list[bytes] = []
    total_dex_bytes = 0
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"Unsafe ZIP entry in APK {apk_path.name}: {name!r}")
            if name == "classes.dex" or (name.startswith("classes") and name.endswith(".dex")):
                if info.file_size > _MAX_DEX_TOTAL_BYTES - total_dex_bytes:
                    raise RuntimeError(f"DEX payload in {apk_path.name} exceeds {_MAX_DEX_TOTAL_BYTES} byte cap")
                chunks: list[bytes] = []
                with zf.open(info, "r") as entry_fh:
                    while True:
                        chunk = entry_fh.read(65_536)
                        if not chunk:
                            break
                        total_dex_bytes += len(chunk)
                        if total_dex_bytes > _MAX_DEX_TOTAL_BYTES:
                            raise RuntimeError(f"DEX payload in {apk_path.name} exceeds {_MAX_DEX_TOTAL_BYTES} byte cap")
                        chunks.append(chunk)
                dex_blobs.append(b"".join(chunks))
    if not dex_blobs:
        raise RuntimeError(f"APK {apk_path.name} contains no classes.dex")
    merged = b"".join(dex_blobs)
    missing_desc = [d.decode("ascii") for d in _SEALED_DEX_DESCRIPTORS if d not in merged]
    if missing_desc:
        raise RuntimeError(f"APK {apk_path.name} missing required DEX descriptors: {missing_desc}")
    return {"ok": True, "dex_count": len(dex_blobs), "descriptors_verified": True}


def scan_release_dir_for_forbidden_files(dist_dir: Path) -> list[str]:
    """Return any forbidden artifacts (.idsig, private keys, keystores, .env, symlinks)."""
    findings: list[str] = []
    for entry in sorted(dist_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            findings.append(f"symlink forbidden in dist dir: {entry.name}")
            continue
        low = entry.name.lower()
        if any(low.endswith(sfx) for sfx in _FORBIDDEN_RELEASE_SUFFIXES):
            findings.append(f"forbidden release artifact: {entry.name}")
    return findings


def verify_dist_dir(
    dist_dir: Path,
    *,
    version: str | None = None,
    sealed: bool = False,
    allow_unsigned_apk: bool = False,
    apksigner_bin: Path | None = None,
) -> dict[str, Any]:
    """Verify staged release directory: RELEASE_META.json, APK, SHA256SUMS.txt, zero .idsig & leaks."""
    d = dist_dir.resolve()
    leaks = scan_release_dir_for_forbidden_files(d)
    if leaks:
        raise RuntimeError("Policy violation in release dir: " + "; ".join(leaks))

    meta = cc_version.verify_release_meta_file(d / "RELEASE_META.json")
    eff_ver = (version or str(meta["version"])).strip().removeprefix("v")
    if eff_ver != meta["version"]:
        raise RuntimeError(f"--version {eff_ver!r} != RELEASE_META.json version {meta['version']!r}")
    version_code = int(meta["android_version_code"])

    apks = sorted(p for p in d.glob(f"chaos-control*-v{eff_ver}*.apk") if p.is_file() and not p.is_symlink())
    if sealed and not apks:
        raise FileNotFoundError(
            f"Expected at least 1 sealed APK matching 'chaos-control*-v{eff_ver}*.apk' in {d}, found 0"
        )
    apk_reports: list[dict[str, Any]] = []
    eff_signer = apksigner_bin or _find_build_tool("apksigner", _find_android_build_tools_dir())
    for apk in apks:
        dex_rep = verify_sealed_apk_dex(apk)
        sig_verified = False
        if not allow_unsigned_apk:
            if eff_signer is None:
                raise FileNotFoundError("apksigner not found for APK signature verification")
            proc = subprocess.run(
                [str(eff_signer), "verify", "--min-sdk-version", "24", "--print-certs", str(apk)],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"apksigner verify failed for {apk.name}: {(proc.stderr or proc.stdout).strip()}"
                )
            sig_verified = True
        apk_reports.append({
            "artifact": apk.name,
            "sha256": _sha256_file(apk),
            "dex": dex_rep,
            "signature_verified": sig_verified,
        })

    expected_in_sums = sorted(
        p.name for p in d.iterdir()
        if p.is_file() and not p.is_symlink() and p.name != "SHA256SUMS.txt"
    )
    sums_res = verify_sha256sums_file(
        d / "SHA256SUMS.txt",
        expected_files=expected_in_sums,
        reject_unlisted=True,
    )
    return {
        "ok": True,
        "action": "verify",
        "version": eff_ver,
        "version_code": version_code,
        "sealed": sealed,
        "apks": apk_reports,
        "sha256sums": sums_res,
    }


def _infer_calver_from_filename(name: str) -> str:
    m = _VERSION_IN_NAME_RE.search(name)
    return m.group(1) if m else "unknown"


def _validate_flat_remote(remote: str, archive_subdir: str) -> tuple[str, str]:
    clean_remote = remote.strip().rstrip("/")
    if not clean_remote or clean_remote.startswith("-") or ":" not in clean_remote:
        raise ValueError(f"Invalid rclone remote: {remote!r}")
    if _FLAT_REMOTE_VERSION_TAIL_RE.search(clean_remote):
        raise ValueError(
            f"D25-A requires flat-latest remote (e.g. 'gdrive:chaos-control'), refusing versioned path: {remote!r}"
        )
    clean_sub = archive_subdir.strip().strip("/")
    if not clean_sub or clean_sub.startswith("-") or not _SAFE_SUBDIR_RE.fullmatch(clean_sub) or clean_sub in (".", ".."):
        raise ValueError(f"Invalid archive_subdir: {archive_subdir!r}")
    return clean_remote, clean_sub


def _rclone_lsjson(remote: str, *, flag: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["rclone", "lsjson", flag, "--", remote],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"rclone lsjson {flag} {remote} failed (rc={proc.returncode}): {err}")
    data = json.loads(proc.stdout or "[]")
    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected rclone lsjson output for {remote}")
    return [item for item in data if isinstance(item, dict)]


def compute_fresh_upload_name(orig_name: str, digest_hex: str) -> str:
    """Stamp an 8-hex digest suffix before the extension for fresh Drive file IDs."""
    short = digest_hex[:8].lower()
    if orig_name.lower().endswith(".tar.gz"):
        stem = orig_name[:-7]
        ext = ".tar.gz"
    else:
        stem, ext = os.path.splitext(orig_name)
    if stem.endswith(f"-{short}"):
        return orig_name
    return f"{stem}-{short}{ext}"


def publish_flat_drive(
    dist_dir: Path,
    *,
    remote: str = DEFAULT_DRIVE_REMOTE,
    archive_subdir: str = DEFAULT_ARCHIVE_SUBDIR,
    migrate_legacy: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Upload fresh digest-suffixed release to flat-latest Drive, check --one-way, then archive prior."""
    clean_remote, clean_archive = _validate_flat_remote(remote, archive_subdir)
    d = dist_dir.resolve()
    leaks = scan_release_dir_for_forbidden_files(d)
    if leaks:
        raise RuntimeError("Forbidden release artifact detected before Drive upload: " + "; ".join(leaks))

    meta = cc_version.verify_release_meta_file(d / "RELEASE_META.json")
    ver = str(meta["version"])

    upload_sources = sorted(
        p for p in d.iterdir()
        if p.is_file() and not p.is_symlink() and p.name not in ("RELEASE_META.json", "SHA256SUMS.txt")
    )
    if not upload_sources:
        raise FileNotFoundError(f"No release artifacts found in {d}")
    verify_sha256sums_file(
        d / "SHA256SUMS.txt",
        expected_files=sorted([p.name for p in upload_sources] + ["RELEASE_META.json"]),
        reject_unlisted=True,
    )

    staged_map: dict[str, Path] = {}
    for src in upload_sources:
        sha = _sha256_file(src)
        fresh_name = compute_fresh_upload_name(src.name, sha)
        staged_map[fresh_name] = src

    existing_entries = _rclone_lsjson(clean_remote, flag="--files-only")
    existing_names = [str(item.get("Name", "")).strip() for item in existing_entries if item.get("Name")]

    for fresh_name in staged_map:
        if fresh_name in existing_names:
            raise FileExistsError(f"Drive filename collision detected (refusing overwrite): {fresh_name}")

    active_names = set(staged_map.keys()) | {"RELEASE_META.json", "SHA256SUMS.txt"}
    superseded_files = sorted(
        name for name in existing_names
        if name not in active_names and ".." not in name and _MANAGED_DRIVE_ASSET_RE.fullmatch(name)
    )
    archive_moves = [
        {
            "src": f"{clean_remote}/{old_name}",
            "dst": f"{clean_remote}/{clean_archive}/v{_infer_calver_from_filename(old_name)}/{old_name}",
        }
        for old_name in superseded_files
    ]

    legacy_dir_moves: list[dict[str, str]] = []
    if migrate_legacy:
        existing_dirs = _rclone_lsjson(clean_remote, flag="--dirs-only")
        for item in sorted(existing_dirs, key=lambda x: str(x.get("Name", ""))):
            dname = str(item.get("Name", "")).strip()
            if _LEGACY_VERSION_DIR_RE.fullmatch(dname):
                legacy_dir_moves.append({
                    "src": f"{clean_remote}/{dname}",
                    "dst": f"{clean_remote}/{clean_archive}/{dname}",
                })

    if dry_run:
        return {
            "ok": True,
            "action": "publish-drive",
            "dry_run": True,
            "remote": clean_remote,
            "version": ver,
            "upload_files": sorted(active_names),
            "archive_moves": archive_moves,
            "legacy_dir_moves": legacy_dir_moves,
        }

    with tempfile.TemporaryDirectory(prefix="chaos-control-drive-stage-") as td:
        stage = Path(td)
        sums_lines: list[str] = []
        for fresh_name, src in sorted(staged_map.items()):
            dst = stage / fresh_name
            shutil.copy2(src, dst)
            sums_lines.append(f"{_sha256_file(dst)}  {fresh_name}\n")
        out_meta = dict(meta)
        out_meta["drive_layout"] = "flat-latest"
        out_meta["uploaded_assets"] = sorted(staged_map.keys())
        meta_dst = stage / "RELEASE_META.json"
        meta_dst.write_text(json.dumps(out_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sums_lines.append(f"{_sha256_file(meta_dst)}  RELEASE_META.json\n")
        (stage / "SHA256SUMS.txt").write_text("".join(sorted(sums_lines, key=lambda ln: ln.split()[-1])), encoding="utf-8")

        copy_proc = subprocess.run(
            ["rclone", "copy", "--", str(stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        if copy_proc.returncode != 0:
            raise RuntimeError(
                f"rclone copy to {clean_remote} failed (rc={copy_proc.returncode}): "
                f"{(copy_proc.stderr or copy_proc.stdout).strip()}"
            )

        check_proc = subprocess.run(
            ["rclone", "check", "--one-way", "--", str(stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        if check_proc.returncode != 0:
            raise RuntimeError(
                f"rclone check --one-way failed (rc={check_proc.returncode}); refusing to archive prior release: "
                f"{(check_proc.stderr or check_proc.stdout).strip()}"
            )

    for mv in archive_moves:
        mv_proc = subprocess.run(
            ["rclone", "moveto", "--", mv["src"], mv["dst"]],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if mv_proc.returncode != 0:
            raise RuntimeError(f"rclone moveto failed: {(mv_proc.stderr or mv_proc.stdout).strip()}")
    for mv in legacy_dir_moves:
        mv_proc = subprocess.run(
            ["rclone", "move", "--delete-empty-src-dirs", "--", mv["src"], mv["dst"]],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if mv_proc.returncode != 0:
            raise RuntimeError(f"rclone move failed: {(mv_proc.stderr or mv_proc.stdout).strip()}")

    return {
        "ok": True,
        "action": "publish-drive",
        "dry_run": False,
        "remote": clean_remote,
        "version": ver,
        "upload_files": sorted(active_names),
        "rclone_check_one_way": "0 differences found",
        "archived_files": archive_moves,
        "archived_legacy_dirs": legacy_dir_moves,
    }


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


def _is_ephemeral_temp_path(path: Path) -> bool:
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        resolved = path
    for root in _ephemeral_temp_roots():
        if resolved == root or root in resolved.parents:
            return True
    return False


def upgrade_local_desktop(
    bundle_dir: Path,
    *,
    install_dir: Path = DEFAULT_INSTALL_DIR,
    bin_dir: Path | None = None,
    restart_service: bool = False,
    service_name: str = DEFAULT_SERVICE_NAME,
    dry_run: bool = False,
    allow_ephemeral_install_dir: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Verify desktop bundle SHA256SUMS.txt and atomically upgrade local desktop install."""
    bdir = bundle_dir.expanduser().resolve()
    if bdir.is_symlink() or not bdir.is_dir():
        raise FileNotFoundError(f"Invalid desktop bundle directory: {bundle_dir}")
    if not service_name or service_name.startswith("-") or not _SERVICE_NAME_RE.fullmatch(service_name):
        raise ValueError(f"Invalid --service-name: {service_name!r}")

    verify_desktop_bundle.verify_bundle_manifest(bdir)
    meta = _read_json_nofollow(bdir / "RELEASE_META.json")
    ver = str(meta.get("version") or "").strip().removeprefix("v")
    dest = install_dir.expanduser().resolve()
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink install_dir: {dest}")
    if not allow_ephemeral_install_dir and (
        _is_ephemeral_temp_path(dest) or _is_ephemeral_temp_path(dest / "venv")
    ):
        raise ValueError(
            "Refusing ephemeral temporary install_dir / venv path without explicit "
            f"--allow-ephemeral-install-dir opt-in: {dest}"
        )

    if dry_run:
        return {
            "ok": True,
            "action": "upgrade-local",
            "dry_run": True,
            "version": ver,
            "bundle_dir": str(bdir),
            "install_dir": str(dest),
            "restart_service": restart_service,
            "service_name": service_name,
        }

    upgrader = bdir / "upgrade-desktop.sh"
    if upgrader.is_symlink() or not upgrader.is_file():
        raise FileNotFoundError(f"Missing upgrade-desktop.sh in bundle: {bdir}")
    cmd = ["bash", str(upgrader), "--source-dir", str(bdir), "--dest", str(dest)]
    if bin_dir is not None:
        cmd += ["--bin-dir", str(bin_dir.expanduser().resolve())]
    sub_env = dict(env) if env is not None else None
    proc = subprocess.run(
        cmd,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"upgrade-desktop.sh failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    service_restarted = False
    if restart_service:
        eff_env = sub_env if sub_env is not None else os.environ
        if str(eff_env.get("CHAOS_SKIP_SYSTEMCTL") or "").strip() != "1":
            if (
                str(eff_env.get("CHAOS_TEST_FORBID_LIVE_SYSTEMD") or "").strip() == "1"
                or str(os.environ.get("CHAOS_TEST_FORBID_LIVE_SYSTEMD") or "").strip() == "1"
                or bool(eff_env.get("PYTEST_CURRENT_TEST"))
                or bool(os.environ.get("PYTEST_CURRENT_TEST"))
            ):
                raise PermissionError(
                    "LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST: refusing to execute live "
                    f"systemctl --user restart {service_name} during tests without CHAOS_SKIP_SYSTEMCTL=1"
                )
            sc_proc = subprocess.run(
                ["systemctl", "--user", "restart", "--", service_name],
                env=sub_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if sc_proc.returncode != 0:
                raise RuntimeError(
                    f"systemctl --user restart {service_name} failed (rc={sc_proc.returncode}): "
                    f"{(sc_proc.stderr or sc_proc.stdout).strip()}"
                )
            service_restarted = True
    return {
        "ok": True,
        "action": "upgrade-local",
        "dry_run": False,
        "version": ver,
        "bundle_dir": str(bdir),
        "install_dir": str(dest),
        "restart_service": restart_service,
        "service_restarted": service_restarted,
        "service_name": service_name,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chaos Control universal release contract CLI (D25-A)")
    sub = ap.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Validate JDK 17, Android build-tools, git history, CalVer & signing")
    p_pre.add_argument("--version", default=None)
    p_pre.add_argument("--baseline-version-code", type=int, default=DEFAULT_MIN_VERSION_CODE)
    p_pre.add_argument("--skip-signing-check", action="store_true")
    p_pre.add_argument("--require-android-sdk", action="store_true")
    p_pre.add_argument("--json", action="store_true")

    p_build = sub.add_parser("build-sealed", help="Seal owner APK via init-and-seal + stage RELEASE_META & SHA256SUMS")
    p_build.add_argument("--dist-dir", type=Path, default=ROOT / "dist")
    p_build.add_argument("--named-device", default="")
    p_build.add_argument("--reuse-device-key", action="store_true")
    p_build.add_argument("--rotate", action="store_true")
    p_build.add_argument("--owner-email", default="")
    p_build.add_argument("--skip-apk", action="store_true")
    p_build.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify RELEASE_META.json, sealed APK DEX/sig, SHA256SUMS & zero leaks")
    p_ver.add_argument("--dist-dir", type=Path, default=ROOT / "dist")
    p_ver.add_argument("--version", default=None)
    p_ver.add_argument("--sealed", action="store_true")
    p_ver.add_argument("--allow-unsigned-apk", action="store_true")
    p_ver.add_argument("--json", action="store_true")

    p_pub = sub.add_parser("publish-drive", help="Publish flat-latest release to Drive, check --one-way, archive prior")
    p_pub.add_argument("--dist-dir", type=Path, default=ROOT / "dist")
    p_pub.add_argument("--remote", default=DEFAULT_DRIVE_REMOTE)
    p_pub.add_argument("--archive-subdir", default=DEFAULT_ARCHIVE_SUBDIR)
    p_pub.add_argument("--migrate-legacy", action="store_true")
    p_pub.add_argument("--dry-run", action="store_true")
    p_pub.add_argument("--json", action="store_true")

    p_upg = sub.add_parser("upgrade-local", help="Verify desktop bundle & atomically upgrade local install")
    p_upg.add_argument("--bundle-dir", type=Path, required=True)
    p_upg.add_argument("--install-dir", type=Path, default=DEFAULT_INSTALL_DIR)
    p_upg.add_argument("--bin-dir", type=Path, default=None)
    p_upg.add_argument("--restart-service", action="store_true")
    p_upg.add_argument("--service-name", default=DEFAULT_SERVICE_NAME)
    p_upg.add_argument("--dry-run", action="store_true")
    p_upg.add_argument(
        "--allow-ephemeral-install-dir",
        action="store_true",
        help="Explicit test opt-in allowing ephemeral /tmp/* install_dir / venv paths",
    )
    p_upg.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    try:
        if args.command == "preflight":
            res = run_preflight(
                ROOT,
                version=args.version,
                baseline_version_code=args.baseline_version_code,
                skip_signing_check=args.skip_signing_check,
                require_android_sdk=args.require_android_sdk,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: preflight v{res['version']} (vc={res['version_code']}) javac={res['javac']}",
            )
            return 0

        if args.command == "build-sealed":
            dist = args.dist_dir.expanduser().resolve()
            dist.mkdir(parents=True, exist_ok=True)
            meta = version_resolver.derive_from_git(ROOT, major=version_resolver.MAJOR)
            meta_path = dist / "RELEASE_META.json"
            safe_fs.atomic_write_regular_file(
                meta_path,
                (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )
            if not args.skip_apk:
                owner_email = args.owner_email.strip()
                if not owner_email:
                    raise ValueError("--owner-email is required for build-sealed unless --skip-apk is set")
                raw_named = args.named_device.strip().lower()
                if raw_named and not _SAFE_NAMED_DEVICE_RE.fullmatch(raw_named):
                    raise ValueError(f"Invalid --named-device {args.named_device!r}: expected ^[a-z0-9][a-z0-9_-]{{1,23}}$")
                apk_name = (
                    f"chaos-control-{raw_named}-v{meta['version']}.apk"
                    if raw_named
                    else f"chaos-control-v{meta['version']}.apk"
                )
                apk_out = (dist / apk_name).resolve()
                if apk_out.parent != dist:
                    raise ValueError(f"Refusing APK output path outside dist dir: {apk_out}")
                cmd = [
                    sys.executable,
                    str(ROOT / "scripts" / "chaos_control.py"),
                    "init-and-seal",
                    "--owner-email",
                    owner_email,
                    "--output",
                    str(apk_out),
                ]
                if raw_named:
                    cmd += ["--named-device", raw_named]
                if args.reuse_device_key:
                    cmd.append("--reuse-device-key")
                if args.rotate:
                    cmd.append("--rotate")
                proc = subprocess.run(cmd, check=False, timeout=600)
                if proc.returncode != 0:
                    raise RuntimeError(f"init-and-seal exited with code {proc.returncode}")
            leaks = scan_release_dir_for_forbidden_files(dist)
            if leaks:
                raise RuntimeError("Forbidden release artifact in dist dir: " + "; ".join(leaks))
            files_to_hash = sorted(
                p for p in dist.iterdir()
                if p.is_file() and not p.is_symlink() and p.name != "SHA256SUMS.txt"
            )
            sums_text = "".join(f"{_sha256_file(p)}  {p.name}\n" for p in files_to_hash)
            safe_fs.atomic_write_regular_file(dist / "SHA256SUMS.txt", sums_text.encode("utf-8"), mode=0o644)
            res = {"ok": True, "action": "build-sealed", "dist_dir": str(dist), "meta": meta}
            _emit(res, as_json=args.json, summary=f"PASS: build-sealed v{meta['version']}")
            return 0

        if args.command == "verify":
            res = verify_dist_dir(
                args.dist_dir,
                version=args.version,
                sealed=args.sealed,
                allow_unsigned_apk=args.allow_unsigned_apk,
            )
            _emit(res, as_json=args.json, summary=f"PASS: verify v{res['version']} (sealed={res['sealed']})")
            return 0

        if args.command == "publish-drive":
            res = publish_flat_drive(
                args.dist_dir,
                remote=args.remote,
                archive_subdir=args.archive_subdir,
                migrate_legacy=args.migrate_legacy,
                dry_run=args.dry_run,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: publish-drive v{res['version']} -> {res['remote']} (dry_run={res['dry_run']})",
            )
            return 0

        if args.command == "upgrade-local":
            res = upgrade_local_desktop(
                args.bundle_dir,
                install_dir=args.install_dir,
                bin_dir=args.bin_dir,
                restart_service=args.restart_service,
                service_name=args.service_name,
                dry_run=args.dry_run,
                allow_ephemeral_install_dir=args.allow_ephemeral_install_dir,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: upgrade-local v{res['version']} -> {res['install_dir']} (dry_run={res['dry_run']})",
            )
            return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "command": args.command, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"[RELEASE-CONTRACT-FAIL] {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
