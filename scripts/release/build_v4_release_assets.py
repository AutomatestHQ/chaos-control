#!/usr/bin/env python3
"""
build_v4_release_assets.py - Deterministic, Secret-Free Release Asset & Checksum Builder.

Generates 4 byte-reproducible release tarballs (zero network calls, zero git tags,
zero GitHub Release uploads, zero secrets, zero pre-sealed APKs):
  - chaos-control-desktop-v<APP_VERSION>.tar.gz
  - chaos-control-relay-v<APP_VERSION>.tar.gz
  - chaos-control-android-source-v<APP_VERSION>.tar.gz
  - chaos-control-tool-schemas-v<APP_VERSION>.tar.gz
plus sorted SHA256SUMS.txt covering all 4 tarballs.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import safe_fs, tool_registry  # noqa: E402
from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from scripts.ci import check_zero_pii, verify_desktop_bundle  # noqa: E402

DEFAULT_SOURCE_DATE_EPOCH = 315532800
MAX_SOURCE_DATE_EPOCH = 2**32 - 1
_EPOCH_RE = re.compile(r"[0-9]+")
_JAVA_TOKEN_RE = re.compile(
    r'"""[\s\S]*?"""|"""[\s\S]*|"(?:\\[^\r\n]|[^"\\\r\n])*"|\'(?:\\[^\r\n]|[^\'\\\r\n])*\'|//[^\r\n]*|/\*[\s\S]*?\*/|/\*[\s\S]*'
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
MAX_RELEASE_ARCHIVE_BYTES = 256 * 1024 * 1024

FORBIDDEN_SUFFIXES: tuple[str, ...] = tuple(
    dict.fromkeys((*check_zero_pii.FORBIDDEN_SUFFIXES, ".hex"))
)
FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "pairing-vault",
    "mobile_pairing_vault",
    "release-signing",
    "agent-setup-card",
    "gem" + "ini-setup-card",
    "owner_identity_lock",
    "/playbooks/",
)
FORBIDDEN_NAMES: frozenset[str] = frozenset({
    ".env",
    "registry.json",
    "routing_preferences.json",
    "desktop_relay_config.json",
    "relay_spki_pins.json",
    "chaos-control-e2ee-vault-v3.json",
})
EXCLUDED_DIR_NAMES: frozenset[str] = verify_desktop_bundle.EXCLUDED_DIRS
EXCLUDED_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")

SEALED_CONFIG_PLACEHOLDERS: tuple[str, ...] = (
    "OWNER_SUB_PBKDF2_SHA256",
    "OWNER_ECDSA_SPKI_B64",
    "RELAY_SPKI_PIN_SHA256",
    "RELAY_NEXT_SPKI_PIN_SHA256",
    "QUEUE_FOLDER_HASH",
)

SEALED_DEFAULTS_FIELDS: tuple[str, ...] = (
    "DEFAULT_WS_URL",
    "DEFAULT_SECRET_HEX",
    "DEFAULT_E2EE_KEY_HEX",
    "DEFAULT_DEVICE_NICKNAME",
    "DEFAULT_DEVICE_SPKI_SHA256",
)

SEALED_DEFAULTS_ALIASES: tuple[tuple[str, str], ...] = (
    ("DEFAULT_RELAY_WS_URL", "DEFAULT_WS_URL"),
    ("DEFAULT_RELAY_SECRET_HEX", "DEFAULT_SECRET_HEX"),
    ("DEFAULT_E2EE_MASTER_KEY_HEX", "DEFAULT_E2EE_KEY_HEX"),
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _parse_epoch(raw: str | int | None) -> int:
    if raw is None or raw == "":
        env_val = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        if not env_val:
            return DEFAULT_SOURCE_DATE_EPOCH
        raw = env_val
    if isinstance(raw, bool):
        raise ValueError("SOURCE_DATE_EPOCH must be a non-negative integer, not bool")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip()
        if not _EPOCH_RE.fullmatch(s):
            raise ValueError(f"SOURCE_DATE_EPOCH must contain only ASCII digits [0-9]+, got {raw!r}")
        stripped = s.lstrip("0") or "0"
        if len(stripped) > 10:
            raise ValueError(f"SOURCE_DATE_EPOCH must be in [0, {MAX_SOURCE_DATE_EPOCH}], got {raw!r}")
        val = int(stripped, 10)
    else:
        raise ValueError(f"SOURCE_DATE_EPOCH must be an integer or ASCII digit string, got {type(raw).__name__}")
    if val < 0 or val > MAX_SOURCE_DATE_EPOCH:
        raise ValueError(f"SOURCE_DATE_EPOCH must be in [0, {MAX_SOURCE_DATE_EPOCH}], got {val}")
    return val


def _assert_not_forbidden(rel_posix: str) -> None:
    low = rel_posix.lower()
    name = Path(rel_posix).name.lower()
    padded = f"/{low}"
    if (
        low.endswith(FORBIDDEN_SUFFIXES)
        or any(tok in padded for tok in FORBIDDEN_SUBSTRINGS)
        or name in FORBIDDEN_NAMES
        or name.startswith(".env.")
    ):
        raise ValueError(f"Refusing forbidden secret/signing/artifact file in release tarball: {rel_posix}")


def _read_regular_nofollow(path: Path) -> tuple[bytes, int]:
    """Read a regular file without following symlinks or blocking on FIFOs; return (bytes, tar_mode)."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink file in release asset tree: {path}")
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file in release asset tree: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
        return b"".join(chunks), mode
    finally:
        os.close(fd)


def _strip_java_comments(text: str) -> str:
    """Strip Java // and /* */ comments while preserving string and char literals."""
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith("//") or tok.startswith("/*"):
            return " "
        return tok

    return _JAVA_TOKEN_RE.sub(_repl, text)


def _assert_no_symlink_components(root: Path, rel_path: str, *, label: str) -> Path:
    """Verify no component under root along rel_path is a symlink and target is a regular file."""
    cur = root
    for part in Path(rel_path).parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink {label} in release asset: {cur}")
    try:
        st = cur.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Missing regular {label} for release asset: {cur}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {label} in release asset: {cur}")
    return cur


def _write_output_file(out_path: Path, data: bytes) -> Path:
    """Safely write release output file via safe_fs atomic write, rejecting pre-existing symlinks."""
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {out_path}")
    safe_fs.atomic_write_regular_file(out_path, data, mode=0o644)
    return out_path


def _collect_tree_entries(
    base_dir: Path,
    *,
    arc_prefix: str = "",
    exclude_top_dirs: frozenset[str] = frozenset(),
) -> list[tuple[str, Path]]:
    """Collect regular files under base_dir in sorted POSIX order; fail closed on symlinks."""
    entries: list[tuple[str, Path]] = []
    if base_dir.is_symlink():
        raise ValueError(f"Refusing symlink directory in release asset tree: {base_dir}")
    if not base_dir.is_dir():
        raise FileNotFoundError(f"Required directory missing: {base_dir}")

    for cur_root, dirnames, filenames in os.walk(base_dir, followlinks=False):
        cur_p = Path(cur_root)
        rel_dir = cur_p.relative_to(base_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = cur_p / d
            if cand.is_symlink():
                raise ValueError(f"Refusing symlink directory in release asset tree: {cand}")
            if d in EXCLUDED_DIR_NAMES:
                continue
            if rel_dir == Path(".") and d in exclude_top_dirs:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            src = cur_p / fn
            if src.is_symlink():
                raise ValueError(f"Refusing symlink file in release asset tree: {src}")
            if fn.endswith(EXCLUDED_SUFFIXES):
                continue
            if not stat.S_ISREG(src.lstat().st_mode):
                raise ValueError(f"Refusing non-regular file in release asset tree: {src}")
            rel = src.relative_to(base_dir).as_posix()
            _assert_not_forbidden(rel)
            arc_name = f"{arc_prefix}/{rel}" if arc_prefix else rel
            entries.append((arc_name, src))

    entries.sort(key=lambda item: item[0])
    return entries


class _BoundedFileWriter:
    """File-like wrapper capping total compressed bytes streamed to disk."""

    def __init__(self, fh: Any, *, max_bytes: int, label: str) -> None:
        self._fh = fh
        self._max_bytes = max_bytes
        self._label = label
        self.written = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        view = memoryview(data)
        self.written += len(view)
        if self.written > self._max_bytes:
            raise ValueError(
                f"Release archive exceeds maximum size ({self._max_bytes} bytes): {self._label}"
            )
        return self._fh.write(view)

    def flush(self) -> None:
        self._fh.flush()


def _stream_tar_gz_into(
    raw_fh: Any,
    *,
    parent_dirs: list[str],
    members: list[tuple[str, Path | None, bytes | None, int]],
    epoch: int,
    max_bytes: int,
    label: str,
) -> None:
    writer = _BoundedFileWriter(raw_fh, max_bytes=max_bytes, label=label)
    with gzip.GzipFile(filename="", mode="wb", fileobj=writer, mtime=0, compresslevel=9) as gz_fh:
        with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for dname in parent_dirs:
                ti = tarfile.TarInfo(name=dname)
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mtime = epoch
                ti.mode = 0o755
                tf.addfile(ti)

            for arc_name, src_path, mem_data, mem_mode in members:
                if src_path is not None:
                    if src_path.is_symlink():
                        raise ValueError(f"Refusing symlink file in release asset tree: {src_path}")
                    src_fd = os.open(src_path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
                    try:
                        st = os.fstat(src_fd)
                        if not stat.S_ISREG(st.st_mode):
                            raise ValueError(f"Refusing non-regular file in release asset tree: {src_path}")
                        ti = tarfile.TarInfo(name=arc_name)
                        ti.type = tarfile.REGTYPE
                        ti.size = st.st_size
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = epoch
                        ti.mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
                        with os.fdopen(src_fd, "rb", closefd=False) as src_fh:
                            tf.addfile(ti, src_fh)
                    finally:
                        os.close(src_fd)
                else:
                    assert mem_data is not None
                    ti = tarfile.TarInfo(name=arc_name)
                    ti.type = tarfile.REGTYPE
                    ti.size = len(mem_data)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    ti.mtime = epoch
                    ti.mode = mem_mode
                    tf.addfile(ti, io.BytesIO(mem_data))
    raw_fh.flush()


def _write_deterministic_tar_gz(
    out_path: Path,
    *,
    file_entries: list[tuple[str, Path]] | None = None,
    memory_entries: list[tuple[str, bytes, int]] | None = None,
    epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    max_bytes: int = MAX_RELEASE_ARCHIVE_BYTES,
) -> Path:
    """Stream a byte-deterministic gzip-compressed tar archive directly into an atomic temp file."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {out_path}")

    members: list[tuple[str, Path | None, bytes | None, int]] = []
    for arc_name, src_path in (file_entries or []):
        members.append((arc_name, src_path, None, 0))
    for arc_name, data, mode in (memory_entries or []):
        _assert_not_forbidden(arc_name)
        members.append((arc_name, None, data, mode))

    members.sort(key=lambda item: item[0])
    seen_names: set[str] = set()
    for arc_name, _, _, _ in members:
        if arc_name in seen_names:
            raise ValueError(f"Duplicate archive member path: {arc_name}")
        seen_names.add(arc_name)

    parent_dirs_set: set[str] = set()
    for arc_name, _, _, _ in members:
        parts = arc_name.split("/")[:-1]
        for idx in range(1, len(parts) + 1):
            parent_dirs_set.add("/".join(parts[:idx]))
    parent_dirs = sorted(parent_dirs_set)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if safe_fs._supports_posix_dirfd():
        dfd = os.open(out_path.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        tmp_name: str | None = None
        try:
            try:
                existing_st = os.stat(out_path.name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                existing_st = None
            if existing_st is not None and not stat.S_ISREG(existing_st.st_mode):
                raise ValueError(f"Refusing to overwrite non-regular output path: {out_path}")

            fd = -1
            for _ in range(16):
                cand = f".tmp-chaos-{secrets.token_hex(12)}"
                try:
                    fd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        0o644,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if fd < 0 or tmp_name is None:
                raise OSError("Failed to allocate unique temporary archive file")
            try:
                with os.fdopen(fd, "wb", closefd=False) as raw_fh:
                    _stream_tar_gz_into(
                        raw_fh,
                        parent_dirs=parent_dirs,
                        members=members,
                        epoch=epoch,
                        max_bytes=max_bytes,
                        label=out_path.name,
                    )
                os.fchmod(fd, 0o644)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_name, out_path.name, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
            safe_fs._fsync_dir_fd(dfd)
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
        return out_path

    if os.name == "posix":
        safe_fs._assert_real_dir_lstat(out_path.parent)
        try:
            existing_st = os.lstat(out_path)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None and not stat.S_ISREG(existing_st.st_mode):
            raise ValueError(f"Refusing to overwrite non-regular output path: {out_path}")
    fd, tmp_str = tempfile.mkstemp(dir=out_path.parent, prefix=".tmp-chaos-")
    tmp_path = Path(tmp_str)
    try:
        try:
            with os.fdopen(fd, "wb", closefd=False) as raw_fh:
                _stream_tar_gz_into(
                    raw_fh,
                    parent_dirs=parent_dirs,
                    members=members,
                    epoch=epoch,
                    max_bytes=max_bytes,
                    label=out_path.name,
                )
            if os.name == "posix":
                os.fchmod(fd, 0o644)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, out_path)
        safe_fs.fsync_parent_dir(out_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return out_path


def _verify_android_unsealed(android_dir: Path) -> None:
    """Fail closed if Android source tree is sealed or contains symlink/signing/secret artifacts."""
    if android_dir.is_symlink():
        raise ValueError(f"Refusing symlink directory for Android source tree: {android_dir}")
    sealed_cfg = _assert_no_symlink_components(
        android_dir,
        "src/main/java/org/automatest/chaoscontrol/SealedConfig.java",
        label="SealedConfig.java",
    )
    defaults_cfg = _assert_no_symlink_components(
        android_dir,
        "src/main/java/org/automatest/chaoscontrol/SealedPairingDefaults.java",
        label="SealedPairingDefaults.java",
    )

    s_raw, _ = _read_regular_nofollow(sealed_cfg)
    s_text = s_raw.decode("utf-8")
    if '"""' in s_text:
        raise ValueError("Refusing Java text block delimiter in SealedConfig.java")
    if "\\u" in s_text:
        raise ValueError("Refusing Unicode escape sequence in SealedConfig.java")
    s_clean = _strip_java_comments(s_text)
    if re.search(r"\bSEALED_MODE\s*=\s*true\b", s_clean):
        raise ValueError("Refusing to package Android source with SEALED_MODE = true")
    exact_sealed_false = re.findall(
        r"\bpublic\s+static\s+final\s+boolean\s+SEALED_MODE\s*=\s*false\s*;",
        s_clean,
    )
    all_sealed_assigns = re.findall(r"\bSEALED_MODE\s*=", s_clean)
    if len(exact_sealed_false) != 1 or len(all_sealed_assigns) != 1:
        raise ValueError("SealedConfig.java must contain exactly one `public static final boolean SEALED_MODE = false;` declaration")

    for field_name in SEALED_CONFIG_PLACEHOLDERS:
        placeholder = f"REPLACE_WITH_{field_name}"
        exact_ph = re.findall(
            rf'\bpublic\s+static\s+final\s+String\s+{field_name}\s*=\s*"{placeholder}"\s*;',
            s_clean,
        )
        all_ph_assigns = re.findall(rf"\b{field_name}\s*=", s_clean)
        if len(exact_ph) != 1 or len(all_ph_assigns) != 1:
            raise ValueError(
                f"SealedConfig.java must declare `{field_name} = \"{placeholder}\";` exactly once"
            )

    d_raw, _ = _read_regular_nofollow(defaults_cfg)
    d_text = d_raw.decode("utf-8")
    if '"""' in d_text:
        raise ValueError("Refusing Java text block delimiter in SealedPairingDefaults.java")
    if "\\u" in d_text:
        raise ValueError("Refusing Unicode escape sequence in SealedPairingDefaults.java")
    d_clean = _strip_java_comments(d_text)
    for field_name in SEALED_DEFAULTS_FIELDS:
        exact_empty = re.findall(
            rf'\bstatic\s+final\s+String\s+{field_name}\s*=\s*""\s*;',
            d_clean,
        )
        all_assigns = re.findall(rf"\b{field_name}\s*=", d_clean)
        if len(exact_empty) != 1 or len(all_assigns) != 1:
            raise ValueError(
                f"Refusing to package Android source unless {field_name} is declared once as empty string literal"
            )
    for alias_name, target_name in SEALED_DEFAULTS_ALIASES:
        exact_alias = re.findall(
            rf"\bstatic\s+final\s+String\s+{alias_name}\s*=\s*{target_name}\s*;",
            d_clean,
        )
        all_alias_assigns = re.findall(rf"\b{alias_name}\s*=", d_clean)
        if len(exact_alias) != 1 or len(all_alias_assigns) != 1:
            raise ValueError(
                f"Refusing to package Android source unless {alias_name} is declared once as alias to {target_name}"
            )

    for cur_root, dirnames, filenames in os.walk(android_dir, followlinks=False):
        cur_p = Path(cur_root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = cur_p / d
            if cand.is_symlink():
                raise ValueError(f"Refusing symlink directory in Android source tree: {cand}")
            if d in EXCLUDED_DIR_NAMES:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            src = cur_p / fn
            if src.is_symlink():
                raise ValueError(f"Refusing symlink file in Android source tree: {src}")
            if fn.endswith(EXCLUDED_SUFFIXES):
                continue
            if not stat.S_ISREG(src.lstat().st_mode):
                raise ValueError(f"Refusing non-regular file in Android source tree: {src}")
            rel = src.relative_to(android_dir).as_posix()
            _assert_not_forbidden(rel)


def _canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


_CDX_NAMESPACE = uuid.UUID("6f8f8c4e-9c52-5c73-9f25-3c3d8a7e0b41")
_SHIZUKU_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+([A-Za-z0-9._-]+)$")


def generate_cyclonedx_sbom(
    src_root: Path,
    *,
    version: str,
    epoch: int,
    release_meta: dict[str, Any],
    built_archives: list[Path],
) -> dict[str, Any]:
    """Generate a byte-deterministic CycloneDX 1.5 JSON SBOM (zero network calls)."""
    commit_sha = str(release_meta.get("commit_sha") or "unknown").strip().lower()
    serial = f"urn:uuid:{uuid.uuid5(_CDX_NAMESPACE, f'chaos-control:{version}:{commit_sha}:{epoch}')}"
    timestamp = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components: list[dict[str, Any]] = []

    # 1. Pinned Shizuku 13.1.5 JARs from android-app/shizuku-13.1.5.sha256
    shizuku_manifest = src_root / "android-app" / "shizuku-13.1.5.sha256"
    if shizuku_manifest.is_file() and not shizuku_manifest.is_symlink():
        raw_shizuku, _ = _read_regular_nofollow(shizuku_manifest)
        for line in raw_shizuku.decode("utf-8").splitlines():
            m = _SHIZUKU_LINE_RE.fullmatch(line.strip())
            if not m:
                continue
            digest, jar_name = m.group(1).lower(), m.group(2)
            stem = jar_name.removesuffix(".jar")
            components.append({
                "bom-ref": f"pkg:maven/dev.rikka.shizuku/{stem}@13.1.5",
                "type": "library",
                "group": "dev.rikka.shizuku",
                "name": stem,
                "version": "13.1.5",
                "purl": f"pkg:maven/dev.rikka.shizuku/{stem}@13.1.5",
                "hashes": [{"alg": "SHA-256", "content": digest}],
            })

    # 2. Relay Python requirements (if present)
    relay_dir = src_root / "relay-server"
    req_file = relay_dir / "requirements.txt"
    if not relay_dir.is_symlink() and req_file.is_file() and not req_file.is_symlink():
        raw_req, _ = _read_regular_nofollow(req_file)
        for raw_ln in raw_req.decode("utf-8").splitlines():
            ln = raw_ln.split("#", 1)[0].strip()
            if not ln or ln.startswith("-"):
                continue
            m_pin = re.match(r"^([A-Za-z0-9._-]+)\s*([=<>!~]+)\s*([^\s;]+)", ln)
            if m_pin:
                pkg_name, op, pkg_ver = m_pin.group(1).lower(), m_pin.group(2), m_pin.group(3)
                comp_entry: dict[str, Any] = {
                    "bom-ref": f"pkg:pypi/{pkg_name}@{pkg_ver}" if op == "==" else f"dep:pypi/{pkg_name}:{op}{pkg_ver}",
                    "type": "library",
                    "name": pkg_name,
                    "version": pkg_ver if op == "==" else f"{op}{pkg_ver}",
                }
                if op == "==":
                    comp_entry["purl"] = f"pkg:pypi/{pkg_name}@{pkg_ver}"
                components.append(comp_entry)

    # 3. Cloudflare Worker package manifest (if present)
    worker_dir = src_root / "cloudflare-worker"
    worker_pkg = worker_dir / "package.json"
    if not worker_dir.is_symlink() and worker_pkg.is_file() and not worker_pkg.is_symlink():
        raw_pkg, _ = _read_regular_nofollow(worker_pkg)
        pkg_doc = json.loads(raw_pkg.decode("utf-8"))
        for dep_group in ("dependencies", "devDependencies"):
            deps = pkg_doc.get(dep_group)
            if isinstance(deps, dict):
                for dep_name, dep_ver in sorted(deps.items()):
                    ver_clean = str(dep_ver).lstrip("^~")
                    components.append({
                        "bom-ref": f"pkg:npm/{dep_name}@{ver_clean}",
                        "type": "library",
                        "name": dep_name,
                        "version": ver_clean,
                        "purl": f"pkg:npm/{dep_name}@{ver_clean}",
                    })

    # 4. Generated deterministic release archives with exact SHA-256 digests
    for arc_path in sorted(built_archives, key=lambda p: p.name):
        if arc_path.name.lower().endswith((".apk", ".idsig")):
            raise ValueError(f"Refusing raw APK/idsig in CycloneDX release SBOM: {arc_path.name}")
        components.append({
            "bom-ref": f"artifact:{arc_path.name}",
            "type": "file",
            "name": arc_path.name,
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": _sha256_file(arc_path)}],
        })

    # Deduplicate and sort deterministically by bom-ref
    deduped: dict[str, dict[str, Any]] = {}
    for comp in components:
        deduped[str(comp["bom-ref"])] = comp
    sorted_components = [deduped[k] for k in sorted(deduped.keys())]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [
                {
                    "vendor": "Automatest",
                    "name": "chaos-control-release-builder",
                    "version": version,
                }
            ],
            "component": {
                "bom-ref": f"pkg:github/AutomatestHQ/chaos-control@v{version}",
                "type": "application",
                "group": "org.automatest",
                "name": "chaos-control",
                "version": version,
                "purl": f"pkg:github/AutomatestHQ/chaos-control@v{version}",
                "licenses": [{"license": {"id": "MIT"}}],
                "properties": [
                    {"name": "chaos:commit_sha", "value": commit_sha},
                    {"name": "chaos:release_tag", "value": f"v{version}"},
                    {"name": "chaos:android_sealing_policy", "value": "scripts/chaos_control.py init-and-seal"},
                ],
            },
        },
        "components": sorted_components,
    }


def _is_under_repo(path: Path, src_root: Path) -> bool:
    try:
        parent_res = path.parent.resolve()
    except OSError:
        parent_res = path.parent
    return (
        path == src_root
        or src_root in path.parents
        or parent_res == src_root
        or src_root in parent_res.parents
    )


def _validate_output_dir(src_root: Path, output_dir: Path) -> Path:
    """Reject symlink output dirs, symlink intermediates under repo/dist, and unsafe output locations."""
    out_raw = Path(output_dir).expanduser()
    if out_raw.is_symlink():
        raise ValueError(f"Refusing symlink --output-dir: {out_raw}")
    if (src_root / "dist").is_symlink():
        raise ValueError(f"Refusing symlink dist/ directory in repo: {src_root / 'dist'}")

    cur = Path(out_raw.anchor) if out_raw.is_absolute() else Path.cwd()
    parts = out_raw.parts[1:] if out_raw.is_absolute() else out_raw.parts
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if cur.is_symlink() and _is_under_repo(cur, src_root):
                raise ValueError(f"Refusing symlink component in --output-dir under repo: {cur}")
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink() and _is_under_repo(cur, src_root):
            raise ValueError(f"Refusing symlink component in --output-dir under repo: {cur}")

    out_root = out_raw.resolve()
    dist_root = (src_root / "dist").resolve()
    if out_root == src_root:
        raise ValueError(f"Refusing --output-dir equal to repo root: {out_root}")
    if src_root in out_root.parents and dist_root not in out_root.parents:
        raise ValueError(
            f"Refusing --output-dir inside repo outside dist/: {out_root} "
            f"(use a path outside {src_root} or strictly inside {dist_root})"
        )
    out_root.mkdir(parents=True, exist_ok=True)
    return out_root


def build_release_assets(
    repo_root: Path,
    output_dir: Path,
    *,
    version: str | None = None,
    epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    require_unreleased: bool = False,
    release_meta_path: Path | None = None,
) -> dict[str, Any]:
    """Build all 4 deterministic release tarballs, CycloneDX 1.5 SBOM, and sorted SHA256SUMS.txt."""
    from core import version_resolver  # noqa: PLC0415

    src_root = Path(repo_root).expanduser().resolve()
    out_root = _validate_output_dir(src_root, output_dir)

    # Resolve commit-derived RELEASE_META.json upfront so unset --version defaults to CalVer (#451)
    release_meta: dict[str, Any] | None = None
    if release_meta_path is not None:
        raw_meta_bytes, _ = _read_regular_nofollow(Path(release_meta_path).expanduser())
        loaded_meta = json.loads(raw_meta_bytes.decode("utf-8"))
        if not isinstance(loaded_meta, dict):
            raise ValueError(f"Invalid --release-meta JSON object: {release_meta_path}")
        release_meta = loaded_meta
        if version is None or not str(version).strip():
            version = str(release_meta.get("version") or "").strip() or APP_VERSION
    elif version is None or not str(version).strip():
        try:
            release_meta = version_resolver.derive_from_git(src_root)
            version = str(release_meta.get("version") or "").strip() or APP_VERSION
        except (OSError, RuntimeError, ValueError):
            version = APP_VERSION
    version = str(version).strip()

    if (
        (src_root / "core" / "version.py").is_file()
        and (src_root / "android-app" / "src" / "main" / "AndroidManifest.xml").is_file()
        and version == APP_VERSION
    ):
        _rel_dir = str(Path(__file__).resolve().parent)
        if _rel_dir not in sys.path:
            sys.path.insert(0, _rel_dir)
        import bump_version as _bump_version
        _ver_errors = _bump_version.check_version_parity(
            src_root,
            require_unreleased=require_unreleased,
            check_git_tags=require_unreleased,
        )
        if _ver_errors:
            raise ValueError("Version parity check failed: " + "; ".join(_ver_errors))

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError(f"Invalid release version string: {version!r}")
    if version_resolver.COMMIT_VERSION_RE.fullmatch(version):
        version_resolver.parse_commit_version(version)
        version_resolver.version_to_android_code(version)

    built_files: list[Path] = []

    # 1. Desktop bundle tarball (reusing verify_desktop_bundle.py)
    desktop_name = f"chaos-control-desktop-v{version}.tar.gz"
    desktop_prefix = f"chaos-control-desktop-v{version}"
    with tempfile.TemporaryDirectory(prefix="cc_rel_desktop_") as td:
        bundle_dir = Path(td) / "bundle"
        verify_desktop_bundle.build_desktop_bundle(src_root, bundle_dir)
        verify_desktop_bundle.verify_bundle_manifest(bundle_dir)
        desktop_entries = _collect_tree_entries(bundle_dir, arc_prefix=desktop_prefix)
        built_files.append(
            _write_deterministic_tar_gz(out_root / desktop_name, file_entries=desktop_entries, epoch=epoch)
        )

    # 2. Standalone blind relay runtime tarball
    relay_dir = src_root / "relay-server"
    if relay_dir.is_symlink():
        raise ValueError(f"Refusing symlink relay-server directory: {relay_dir}")
    for req in ("chaos_control_relay.py", "Dockerfile", "render.yaml"):
        _assert_no_symlink_components(relay_dir, req, label="relay asset file")
    relay_name = f"chaos-control-relay-v{version}.tar.gz"
    relay_prefix = f"chaos-control-relay-v{version}"
    relay_entries = _collect_tree_entries(
        relay_dir,
        arc_prefix=relay_prefix,
        exclude_top_dirs=frozenset({"tests"}),
    )
    built_files.append(
        _write_deterministic_tar_gz(out_root / relay_name, file_entries=relay_entries, epoch=epoch)
    )

    # 3. Unsealed Android template source tarball
    android_dir = src_root / "android-app"
    if android_dir.is_symlink():
        raise ValueError(f"Refusing symlink android-app directory: {android_dir}")
    _verify_android_unsealed(android_dir)
    android_name = f"chaos-control-android-source-v{version}.tar.gz"
    android_prefix = f"chaos-control-android-source-v{version}"
    android_entries = _collect_tree_entries(android_dir, arc_prefix=f"{android_prefix}/android-app")
    for extra_rel in ("core/version.py", "LICENSE"):
        extra_path = _assert_no_symlink_components(src_root, extra_rel, label="Android source extra file")
        android_entries.append((f"{android_prefix}/{extra_rel}", extra_path))
    built_files.append(
        _write_deterministic_tar_gz(out_root / android_name, file_entries=android_entries, epoch=epoch)
    )

    # 4. Deterministic tool schemas tarball (exported from core/tool_registry.py)
    parity_errors = tool_registry.verify_registry_parity()
    if parity_errors:
        raise RuntimeError("Tool registry parity check failed: " + "; ".join(parity_errors))
    schemas_name = f"chaos-control-tool-schemas-v{version}.tar.gz"
    schemas_prefix = f"chaos-control-tool-schemas-v{version}"
    schema_members: list[tuple[str, bytes, int]] = [
        (f"{schemas_prefix}/function-declarations.json", _canonical_json_bytes(tool_registry.export_function_declarations()), 0o644),
        (f"{schemas_prefix}/mcp.json", _canonical_json_bytes(tool_registry.export_mcp_tools()), 0o644),
        (f"{schemas_prefix}/openai.json", _canonical_json_bytes(tool_registry.export_openai_tools()), 0o644),
        (f"{schemas_prefix}/openapi-3.1.json", _canonical_json_bytes(tool_registry.export_openapi_31()), 0o644),
    ]
    built_files.append(
        _write_deterministic_tar_gz(out_root / schemas_name, memory_entries=schema_members, epoch=epoch)
    )

    # Commit-derived RELEASE_META.json (preserve pre-verified --release-meta if provided, else derive from git)
    if release_meta_path is not None:
        assert release_meta is not None
        if str(release_meta.get("version") or "").strip() != version:
            raise ValueError(
                f"--release-meta version mismatch: {release_meta.get('version')!r} != {version!r}"
            )
    elif release_meta is None:
        try:
            release_meta = version_resolver.derive_from_git(src_root)
        except (OSError, RuntimeError, ValueError):
            fallback_code = (
                version_resolver.version_to_android_code(version)
                if version_resolver.COMMIT_VERSION_RE.fullmatch(version)
                else APP_VERSION_CODE
            )
            release_meta = {
                "schema_version": 1,
                "version": version,
                "release_tag": f"v{version}",
                "android_version_code": fallback_code,
                "fallback_version": APP_VERSION,
                "fallback_version_code": APP_VERSION_CODE,
                "derived_from": "fallback",
            }
    meta_path = out_root / "RELEASE_META.json"
    _write_output_file(
        meta_path,
        (json.dumps(release_meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    # Reproducible CycloneDX 1.5 SBOM covering pinned supply-chain components & release archives
    sbom_doc = generate_cyclonedx_sbom(
        src_root,
        version=version,
        epoch=epoch,
        release_meta=release_meta,
        built_archives=built_files,
    )
    sbom_path = out_root / f"chaos-control-v{version}.cdx.json"
    _write_output_file(sbom_path, _canonical_json_bytes(sbom_doc))

    # Fail closed if any raw/unsealed APK slipped into output_dir
    for existing in out_root.iterdir():
        if existing.name.lower().endswith((".apk", ".idsig")):
            raise ValueError(
                f"Refusing raw APK/idsig in public release output directory: {existing.name}"
            )

    # Sorted SHA256SUMS.txt covering tarballs, CycloneDX SBOM, and RELEASE_META.json
    built_sorted = sorted([*built_files, sbom_path, meta_path], key=lambda p: p.name)
    checksum_lines = [f"{_sha256_file(p)}  {p.name}" for p in built_sorted]
    sums_path = out_root / "SHA256SUMS.txt"
    _write_output_file(sums_path, ("\n".join(checksum_lines) + "\n").encode("utf-8"))

    return {
        "ok": True,
        "version": version,
        "source_date_epoch": epoch,
        "output_dir": str(out_root),
        "archives": [p.name for p in built_files],
        "release_meta": str(meta_path),
        "sbom": str(sbom_path),
        "sha256sums": str(sums_path),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Build deterministic, secret-free ChaosControl release tarballs and SHA256SUMS.txt"
    )
    ap.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory")
    ap.add_argument(
        "--output-dir",
        "--out-dir",
        dest="output_dir",
        required=True,
        help="Output directory for release tarballs, RELEASE_META.json, and SHA256SUMS.txt",
    )
    ap.add_argument(
        "--version",
        default=None,
        help="Release version string (default: commit-derived CalVer matching RELEASE_META.json)",
    )
    ap.add_argument(
        "--source-date-epoch",
        default=None,
        help=f"Override SOURCE_DATE_EPOCH timestamp (default: {DEFAULT_SOURCE_DATE_EPOCH})",
    )
    ap.add_argument(
        "--require-unreleased",
        action="store_true",
        help="Fail closed if tag v<version> already exists or RELEASE_HISTORY is not bumped",
    )
    ap.add_argument(
        "--release-meta",
        default=None,
        help="Optional pre-verified RELEASE_META.json path to preserve without overwriting",
    )
    args = ap.parse_args(argv)

    epoch = _parse_epoch(args.source_date_epoch)
    result = build_release_assets(
        Path(args.repo_root),
        Path(args.output_dir),
        version=args.version,
        epoch=epoch,
        require_unreleased=bool(args.require_unreleased),
        release_meta_path=Path(args.release_meta) if args.release_meta else None,
    )
    print(
        f"[PASS] Built {len(result['archives'])} deterministic release tarballs for "
        f"v{result['version']} (epoch={result['source_date_epoch']}) at {result['output_dir']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
