# assert-justified: pure-stdlib javac compile cache helper module (no test cases)
"""Pure-stdlib content-addressed javac compile cache for test harnesses."""

from __future__ import annotations

import errno
import functools
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_MARKER_NAME = ".compile-ok"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _source_label(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return resolved.name


def _fingerprint_classpath_entry(entry: str | os.PathLike[str]) -> list[tuple[str, str]]:
    p = Path(entry)
    if not p.exists():
        return [(str(p), "MISSING")]
    if p.is_file():
        return [(str(p), _sha256_file(p))]
    if p.is_dir():
        items: list[tuple[str, str]] = []
        base = p.resolve()
        for root, dirs, files in os.walk(base):
            dirs.sort()
            for fname in sorted(files):
                if fname == _MARKER_NAME:
                    continue
                fp = Path(root) / fname
                if fp.is_symlink():
                    items.append((fp.relative_to(base).as_posix(), f"SYMLINK:{os.readlink(fp)}"))
                elif fp.is_file():
                    items.append((fp.relative_to(base).as_posix(), _sha256_file(fp)))
        return items
    return [(str(p), "SPECIAL")]


@functools.lru_cache(maxsize=4)
def _javac_version_output(javac_bin: str) -> str:
    proc = subprocess.run(
        [javac_bin, "-version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return f"{proc.stdout}\n{proc.stderr}".strip()


def _ensure_cache_root() -> Path:
    uid = os.getuid()
    root = Path(tempfile.gettempdir()) / f"chaos-control-jdk-cache-{uid}"
    if os.path.lexists(root):
        st = os.lstat(root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Refusing non-directory or symlink JDK cache root: {root}")
        if st.st_uid != uid:
            raise RuntimeError(f"JDK cache root owned by unexpected uid {st.st_uid}: {root}")
    else:
        root.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Refusing non-directory or symlink JDK cache root: {root}")
        if st.st_uid != uid:
            raise RuntimeError(f"JDK cache root owned by unexpected uid {st.st_uid}: {root}")
    os.chmod(root, 0o700)
    if stat.S_IMODE(os.lstat(root).st_mode) != 0o700:
        raise RuntimeError(f"JDK cache root permissions must be 0700: {root}")
    return root


def _is_valid_cache_entry(entry_dir: Path) -> bool:
    if not os.path.lexists(entry_dir):
        return False
    st = os.lstat(entry_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"Refusing non-directory or symlink JDK cache entry: {entry_dir}")
    marker = entry_dir / _MARKER_NAME
    return os.path.lexists(marker) and not marker.is_symlink() and marker.is_file()


def _copy_tree_to(src_dir: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir):
        rel = Path(root).relative_to(src_dir)
        target_root = dst_dir / rel
        target_root.mkdir(parents=True, exist_ok=True)
        dirs.sort()
        for fname in sorted(files):
            if fname == _MARKER_NAME:
                continue
            src_file = Path(root) / fname
            if src_file.is_symlink():
                raise RuntimeError(f"Unexpected symlink inside JDK cache entry: {src_file}")
            shutil.copy2(src_file, target_root / fname)
    return dst_dir


def compile_cached_java(
    sources: Sequence[str | os.PathLike[str]],
    out_dir: str | os.PathLike[str] | None = None,
    release: str = "17",
    extra_args: Sequence[str] = (),
    classpath: Sequence[str | os.PathLike[str]] = (),
) -> Path:
    """Compile Java sources with javac using an atomic per-uid temp cache."""
    source_paths = [Path(s) for s in sources]
    if not source_paths:
        raise ValueError("compile_cached_java requires at least one source file")

    javac_bin = shutil.which("javac")
    if not javac_bin:
        raise FileNotFoundError("javac executable not found on PATH")

    cp_paths = [str(Path(cp)) for cp in classpath]
    payload = {
        "javac_version": _javac_version_output(javac_bin),
        "release": str(release),
        "extra_args": [str(a) for a in extra_args],
        "classpath": [
            {"path": str(Path(cp)), "files": _fingerprint_classpath_entry(cp)}
            for cp in classpath
        ],
        "sources": sorted(
            (_source_label(p), _sha256_file(p)) for p in source_paths
        ),
    }
    cache_key = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    cache_root = _ensure_cache_root()
    entry_dir = cache_root / cache_key

    if not _is_valid_cache_entry(entry_dir):
        staging_dir = Path(tempfile.mkdtemp(prefix=f".staging-{cache_key[:12]}-", dir=cache_root))
        try:
            cmd = [javac_bin, "--release", str(release), *payload["extra_args"]]
            if cp_paths:
                cmd.extend(["-cp", os.pathsep.join(cp_paths)])
            cmd.extend(["-d", str(staging_dir), *(str(p) for p in source_paths)])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"javac failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}"
                )
            (staging_dir / _MARKER_NAME).write_text(cache_key + "\n", encoding="utf-8")
            try:
                os.rename(staging_dir, entry_dir)
            except OSError as exc:
                if exc.errno in (errno.EEXIST, errno.ENOTEMPTY) and _is_valid_cache_entry(entry_dir):
                    pass
                else:
                    raise
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    if out_dir is None:
        return entry_dir
    return _copy_tree_to(entry_dir, Path(out_dir))
