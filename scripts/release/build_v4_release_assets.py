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
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import tool_registry  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from scripts.ci import verify_desktop_bundle  # noqa: E402

DEFAULT_SOURCE_DATE_EPOCH = 315532800

FORBIDDEN_SUFFIXES: tuple[str, ...] = (
    ".apk",
    ".aab",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".pem",
    ".key",
    ".spki.b64",
)
FORBIDDEN_NAMES: frozenset[str] = frozenset({
    ".env",
    "registry.json",
    "routing_preferences.json",
})
EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".secrets",
    "secrets",
    ".git",
    "build",
    "dist",
    "node_modules",
})
EXCLUDED_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")

SEALED_DEFAULTS_FIELDS: tuple[str, ...] = (
    "DEFAULT_WS_URL",
    "DEFAULT_SECRET_HEX",
    "DEFAULT_E2EE_KEY_HEX",
    "DEFAULT_DEVICE_NICKNAME",
    "DEFAULT_DEVICE_SPKI_SHA256",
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
    val = int(str(raw).strip(), 10)
    if val < 0:
        raise ValueError(f"SOURCE_DATE_EPOCH must be >= 0, got {val}")
    return val


def _assert_not_forbidden(rel_posix: str) -> None:
    low = rel_posix.lower()
    name = Path(rel_posix).name.lower()
    if low.endswith(FORBIDDEN_SUFFIXES) or name in FORBIDDEN_NAMES or name.startswith(".env."):
        raise ValueError(f"Refusing forbidden secret/signing/artifact file in release tarball: {rel_posix}")


def _normalized_mode(path: Path, is_dir: bool) -> int:
    if is_dir:
        return 0o755
    mode = path.lstat().st_mode
    return 0o755 if (mode & stat.S_IXUSR) else 0o644


def _collect_tree_entries(
    base_dir: Path,
    *,
    arc_prefix: str = "",
    exclude_top_dirs: frozenset[str] = frozenset(),
) -> list[tuple[str, Path]]:
    """Collect regular files under base_dir in sorted POSIX order; fail closed on symlinks."""
    entries: list[tuple[str, Path]] = []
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


def _write_deterministic_tar_gz(
    out_path: Path,
    *,
    file_entries: list[tuple[str, Path]] | None = None,
    memory_entries: list[tuple[str, bytes, int]] | None = None,
    epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> Path:
    """Write a byte-deterministic gzip-compressed tar archive."""
    items: list[tuple[str, bytes, int]] = []
    for arc_name, src_path in (file_entries or []):
        data = src_path.read_bytes()
        items.append((arc_name, data, _normalized_mode(src_path, is_dir=False)))
    for arc_name, data, mode in (memory_entries or []):
        _assert_not_forbidden(arc_name)
        items.append((arc_name, data, mode))

    items.sort(key=lambda item: item[0])
    seen_names: set[str] = set()
    for arc_name, _, _ in items:
        if arc_name in seen_names:
            raise ValueError(f"Duplicate archive member path: {arc_name}")
        seen_names.add(arc_name)

    parent_dirs: set[str] = set()
    for arc_name, _, _ in items:
        parts = arc_name.split("/")[:-1]
        for idx in range(1, len(parts) + 1):
            parent_dirs.add("/".join(parts[:idx]))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0, compresslevel=9) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for dname in sorted(parent_dirs):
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

                for arc_name, data, mode in items:
                    ti = tarfile.TarInfo(name=arc_name)
                    ti.type = tarfile.REGTYPE
                    ti.size = len(data)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    ti.mtime = epoch
                    ti.mode = mode
                    tf.addfile(ti, io.BytesIO(data))

    return out_path


def _verify_android_unsealed(android_dir: Path) -> None:
    """Fail closed if Android source tree is sealed or contains signing/secret artifacts."""
    sealed_cfg = android_dir / "src/main/java/org/automatest/chaoscontrol/SealedConfig.java"
    defaults_cfg = android_dir / "src/main/java/org/automatest/chaoscontrol/SealedPairingDefaults.java"
    if not sealed_cfg.is_file():
        raise FileNotFoundError(f"Missing SealedConfig.java: {sealed_cfg}")
    if not defaults_cfg.is_file():
        raise FileNotFoundError(f"Missing SealedPairingDefaults.java: {defaults_cfg}")

    s_txt = sealed_cfg.read_text(encoding="utf-8")
    if re.search(r"SEALED_MODE\s*=\s*true\b", s_txt):
        raise ValueError("Refusing to package Android source with SEALED_MODE = true")
    if not re.search(r"SEALED_MODE\s*=\s*false\b", s_txt):
        raise ValueError("SealedConfig.java must declare SEALED_MODE = false")

    d_txt = defaults_cfg.read_text(encoding="utf-8")
    for field_name in SEALED_DEFAULTS_FIELDS:
        m = re.search(rf'{field_name}\s*=\s*"([^"]*)"', d_txt)
        if m and m.group(1) != "":
            raise ValueError(f"Refusing to package Android source with non-empty {field_name}")

    for cur_root, dirnames, filenames in os.walk(android_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIR_NAMES)
        for fn in sorted(filenames):
            rel = (Path(cur_root) / fn).relative_to(android_dir).as_posix()
            _assert_not_forbidden(rel)


def _canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def build_release_assets(
    repo_root: Path,
    output_dir: Path,
    *,
    version: str = APP_VERSION,
    epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> dict[str, Any]:
    """Build all 4 deterministic release tarballs and sorted SHA256SUMS.txt."""
    src_root = Path(repo_root).expanduser().resolve()
    out_root = Path(output_dir).expanduser().resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError(f"Invalid release version string: {version!r}")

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
    for req in ("chaos_control_relay.py", "Dockerfile", "render.yaml"):
        if not (relay_dir / req).is_file():
            raise FileNotFoundError(f"Missing required relay asset file: {relay_dir / req}")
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
    _verify_android_unsealed(android_dir)
    android_name = f"chaos-control-android-source-v{version}.tar.gz"
    android_prefix = f"chaos-control-android-source-v{version}"
    android_entries = _collect_tree_entries(android_dir, arc_prefix=f"{android_prefix}/android-app")
    for extra_rel in ("core/version.py", "LICENSE"):
        extra_path = src_root / extra_rel
        if not extra_path.is_file() or extra_path.is_symlink():
            raise FileNotFoundError(f"Missing regular file for Android source archive: {extra_path}")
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
        (f"{schemas_prefix}/gemini.json", _canonical_json_bytes(tool_registry.export_gemini_declarations()), 0o644),
        (f"{schemas_prefix}/mcp.json", _canonical_json_bytes(tool_registry.export_mcp_tools()), 0o644),
        (f"{schemas_prefix}/openai.json", _canonical_json_bytes(tool_registry.export_openai_tools()), 0o644),
        (f"{schemas_prefix}/openapi-3.1.json", _canonical_json_bytes(tool_registry.export_openapi_31()), 0o644),
    ]
    built_files.append(
        _write_deterministic_tar_gz(out_root / schemas_name, memory_entries=schema_members, epoch=epoch)
    )

    # Sorted SHA256SUMS.txt covering all 4 tarballs
    built_sorted = sorted(built_files, key=lambda p: p.name)
    checksum_lines = [f"{_sha256_file(p)}  {p.name}" for p in built_sorted]
    sums_path = out_root / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "version": version,
        "source_date_epoch": epoch,
        "output_dir": str(out_root),
        "archives": [p.name for p in built_sorted],
        "sha256sums": str(sums_path),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Build deterministic, secret-free ChaosControl release tarballs and SHA256SUMS.txt"
    )
    ap.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory")
    ap.add_argument("--output-dir", required=True, help="Output directory for release tarballs and SHA256SUMS.txt")
    ap.add_argument("--version", default=APP_VERSION, help="Release version string (default: core/version.py)")
    ap.add_argument(
        "--source-date-epoch",
        default=None,
        help=f"Override SOURCE_DATE_EPOCH timestamp (default: {DEFAULT_SOURCE_DATE_EPOCH})",
    )
    args = ap.parse_args(argv)

    epoch = _parse_epoch(args.source_date_epoch)
    result = build_release_assets(
        Path(args.repo_root),
        Path(args.output_dir),
        version=args.version,
        epoch=epoch,
    )
    print(
        f"[PASS] Built {len(result['archives'])} deterministic release tarballs for "
        f"v{result['version']} (epoch={result['source_date_epoch']}) at {result['output_dir']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
