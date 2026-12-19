#!/usr/bin/env python3
"""
verify_desktop_bundle.py - Desktop Release Bundle Builder & SHA-256 Manifest Verifier.

Builds a clean desktop bundle directory (excluding `__pycache__`, `*.pyc`, `.secrets`,
`secrets`), writes deterministic sorted `SHA256SUMS.txt`, verifies exact SHA-256 digests,
and validates `upgrade-desktop.sh` clean install, repeat idempotent install, 1-byte tamper
rejection, and unconditional preservation of secrets & `chaos-terminal.service`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REQUIRED_CORE_FILES: tuple[str, ...] = (
    "chaos-control",
    "scripts/chaos_control.py",
    "core/device_registry.py",
    "core/version.py",
    "security/chaos_crypto.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
)

BUNDLE_TOP_FILES: tuple[str, ...] = (
    "chaos-control",
    "upgrade-desktop.sh",
    "LICENSE",
    "README.md",
)

BUNDLE_DIRS: tuple[str, ...] = (
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
    "gemini-client",
    "skills",
)

EXCLUDED_DIRS: frozenset[str] = frozenset({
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
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _assert_regular_nofollow(path: Path, *, label: str, required: bool = False) -> bool:
    """Return True if path exists as a non-symlink regular file; fail closed on symlinks/non-regulars."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink {label} in desktop bundle: {path}")
    try:
        st = path.lstat()
    except FileNotFoundError:
        if required:
            raise FileNotFoundError(f"Missing required {label} in repo: {path}")
        return False
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {label} in desktop bundle: {path}")
    return True


def _copy_regular_nofollow(src: Path, dst: Path) -> None:
    """Copy a regular file without following symlinks or blocking on FIFOs."""
    if src.is_symlink():
        raise ValueError(f"Refusing symlink file in desktop bundle: {src}")
    rfd = os.open(src, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file in desktop bundle: {src}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        mode = stat.S_IMODE(st.st_mode)
    finally:
        os.close(rfd)

    if dst.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink destination: {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    wfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW | _O_CLOEXEC, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(wfd, view[written:])
            if n <= 0:
                raise OSError("short write copying bundle file")
            written += n
        if os.name == "posix":
            os.fchmod(wfd, mode)
    finally:
        os.close(wfd)


def _is_excluded_rel(parts: tuple[str, ...]) -> bool:
    if not parts:
        return True
    if any(part in EXCLUDED_DIRS for part in parts):
        return True
    return parts[-1].endswith(EXCLUDED_SUFFIXES)


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest for a regular file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_desktop_bundle(repo_root: Path, output_dir: Path) -> dict[str, Any]:
    """Assemble a clean desktop bundle directory and deterministic sorted SHA256SUMS.txt."""
    src_root = Path(repo_root).expanduser().resolve()
    out_root = Path(output_dir).expanduser().resolve()

    for req in REQUIRED_CORE_FILES:
        _assert_regular_nofollow(src_root / req, label="core file", required=True)
    _assert_regular_nofollow(src_root / "upgrade-desktop.sh", label="upgrade-desktop.sh", required=True)

    out_root.mkdir(parents=True, exist_ok=True)
    copied_rels: set[str] = set()

    for fname in BUNDLE_TOP_FILES:
        src_f = src_root / fname
        if _assert_regular_nofollow(src_f, label="top-level file"):
            dst_f = out_root / fname
            _copy_regular_nofollow(src_f, dst_f)
            copied_rels.add(fname)

    for dname in BUNDLE_DIRS:
        src_d = src_root / dname
        if src_d.is_symlink():
            raise ValueError(f"Refusing symlink directory in desktop bundle: {src_d}")
        if not src_d.is_dir():
            continue
        for cur_root, dirnames, filenames in os.walk(src_d, followlinks=False):
            cur_p = Path(cur_root)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                cand = cur_p / d
                if cand.is_symlink():
                    raise ValueError(f"Refusing symlink directory in desktop bundle: {cand}")
                if d in EXCLUDED_DIRS:
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                src_f = cur_p / fn
                if src_f.is_symlink():
                    raise ValueError(f"Refusing symlink file in desktop bundle: {src_f}")
                if fn.endswith(EXCLUDED_SUFFIXES):
                    continue
                st = src_f.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing non-regular file in desktop bundle: {src_f}")
                rel = src_f.relative_to(src_root).as_posix()
                dst_f = out_root / rel
                _copy_regular_nofollow(src_f, dst_f)
                copied_rels.add(rel)

    for exe_name in ("chaos-control", "upgrade-desktop.sh"):
        exe_path = out_root / exe_name
        if exe_path.is_file():
            exe_path.chmod(exe_path.stat().st_mode | 0o755)

    sorted_rels = sorted(copied_rels)
    sum_lines = [f"{sha256_file(out_root / rel)}  {rel}" for rel in sorted_rels]
    manifest_path = out_root / "SHA256SUMS.txt"
    manifest_path.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "output_dir": str(out_root),
        "manifest_path": str(manifest_path),
        "file_count": len(sorted_rels),
        "files": sorted_rels,
    }


def verify_bundle_manifest(bundle_dir: Path) -> dict[str, Any]:
    """Verify SHA256SUMS.txt digests, reject path traversal, and verify required core files."""
    root = Path(bundle_dir).expanduser().resolve()
    manifest_path = root / "SHA256SUMS.txt"
    if not manifest_path.is_file() or manifest_path.stat().st_size == 0:
        raise ValueError(f"Missing or empty SHA256SUMS.txt in {root}")

    verified: set[str] = set()
    for lineno, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m = SHA256_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}: {raw!r}")
        expected_hex = m.group(1).lower()
        rel = m.group(2)

        if rel.startswith("/") or rel.startswith("\\") or "\\" in rel:
            raise ValueError(f"Unsafe path in SHA256SUMS.txt line {lineno}: {rel!r}")
        parts = Path(rel).parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"Path traversal rejected in SHA256SUMS.txt line {lineno}: {rel!r}")

        target = root / rel
        resolved = target.resolve(strict=True)
        if resolved == root or root not in resolved.parents or not resolved.is_file():
            raise ValueError(f"Listed path escapes bundle root or is not a file: {rel!r}")

        actual_hex = sha256_file(resolved)
        if not hmac.compare_digest(actual_hex, expected_hex):
            raise ValueError(f"SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}")
        verified.add("/".join(parts))

    if not verified:
        raise ValueError(f"SHA256SUMS.txt contains zero entries: {manifest_path}")

    for req in REQUIRED_CORE_FILES:
        if not (root / req).is_file():
            raise ValueError(f"Missing required core file in bundle: {req}")
        if req not in verified:
            raise ValueError(f"Required core file missing from SHA256SUMS.txt: {req}")

    for fname in BUNDLE_TOP_FILES:
        if (root / fname).is_file() and fname not in verified:
            raise ValueError(f"Unverified payload file missing from SHA256SUMS.txt: {fname}")

    for dname in BUNDLE_DIRS:
        dir_root = root / dname
        if not dir_root.is_dir():
            continue
        for cur_root, dirnames, filenames in os.walk(dir_root):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            cur_p = Path(cur_root)
            for fn in sorted(filenames):
                src_f = cur_p / fn
                if not src_f.is_file():
                    continue
                rel = src_f.relative_to(root)
                if _is_excluded_rel(rel.parts):
                    continue
                rel_posix = rel.as_posix()
                if rel_posix not in verified:
                    raise ValueError(f"Unverified payload file missing from SHA256SUMS.txt: {rel_posix}")

    return {
        "ok": True,
        "bundle_dir": str(root),
        "verified_count": len(verified),
    }


def run_verify_temp(repo_root: Path) -> dict[str, Any]:
    """End-to-end temporary bundle, tamper rejection, and idempotent upgrade verification."""
    src_root = Path(repo_root).expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="cc_bundle_verify_") as td:
        tmp = Path(td)
        bundle_dir = tmp / "bundle"
        build_info = build_desktop_bundle(src_root, bundle_dir)
        verify_info = verify_bundle_manifest(bundle_dir)

        upgrader = bundle_dir / "upgrade-desktop.sh"
        p_verify = subprocess.run(
            ["bash", str(upgrader), "--source-dir", str(bundle_dir), "--verify-only"],
            capture_output=True,
            text=True,
        )
        if p_verify.returncode != 0:
            raise RuntimeError(
                f"upgrade-desktop.sh --verify-only failed:\n{p_verify.stdout}\n{p_verify.stderr}"
            )

        # 1-byte tamper rejection check
        tamper_dir = tmp / "tamper_bundle"
        shutil.copytree(bundle_dir, tamper_dir)
        target_file = tamper_dir / "core" / "device_registry.py"
        raw = bytearray(target_file.read_bytes())
        raw[-1] ^= 0x01
        target_file.write_bytes(bytes(raw))
        p_tamper = subprocess.run(
            ["bash", str(tamper_dir / "upgrade-desktop.sh"), "--source-dir", str(tamper_dir), "--verify-only"],
            capture_output=True,
            text=True,
        )
        if p_tamper.returncode == 0:
            raise RuntimeError("upgrade-desktop.sh failed to reject 1-byte tampered payload")

        # Clean install + idempotent repeat install + preservation checks
        fake_home = tmp / "fake_home"
        sec1 = fake_home / ".chaos-control" / "secrets"
        sec2 = fake_home / ".config" / "chaos-control" / ".secrets"
        term_unit = fake_home / ".config" / "systemd" / "user" / "chaos-terminal.service"
        sec1.mkdir(parents=True, mode=0o700)
        sec2.mkdir(parents=True, mode=0o700)
        term_unit.parent.mkdir(parents=True)
        (sec1 / "owner_signing_key.pem").write_text("SENTINEL_OWNER_KEY\n", encoding="utf-8")
        (sec2 / "legacy_secret.txt").write_text("SENTINEL_CFG_SECRET\n", encoding="utf-8")
        term_unit.write_text("[Unit]\nDescription=ChaosTerminal\n", encoding="utf-8")

        dest_dir = tmp / "install_dest"
        bin_dir = tmp / "bin"
        env = dict(os.environ)
        env["HOME"] = str(fake_home)

        for pass_num in (1, 2):
            p_inst = subprocess.run(
                [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(bundle_dir),
                    "--dest",
                    str(dest_dir),
                    "--bin-dir",
                    str(bin_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            if p_inst.returncode != 0:
                raise RuntimeError(
                    f"upgrade-desktop.sh install pass {pass_num} failed:\n{p_inst.stdout}\n{p_inst.stderr}"
                )

        symlink_path = bin_dir / "chaos-control"
        if not symlink_path.is_symlink() or symlink_path.resolve() != (dest_dir / "chaos-control").resolve():
            raise RuntimeError(f"Expected symlink {symlink_path} -> {dest_dir / 'chaos-control'}")

        if (sec1 / "owner_signing_key.pem").read_text(encoding="utf-8") != "SENTINEL_OWNER_KEY\n":
            raise RuntimeError("~/.chaos-control/secrets was modified during upgrade")
        if (sec2 / "legacy_secret.txt").read_text(encoding="utf-8") != "SENTINEL_CFG_SECRET\n":
            raise RuntimeError("~/.config/chaos-control/.secrets was modified during upgrade")
        if term_unit.read_text(encoding="utf-8") != "[Unit]\nDescription=ChaosTerminal\n":
            raise RuntimeError("chaos-terminal.service was modified during upgrade")

        for forbidden_dir in ("__pycache__", ".secrets", "secrets"):
            if any(dest_dir.rglob(forbidden_dir)):
                raise RuntimeError(f"Forbidden directory {forbidden_dir} found inside {dest_dir}")

        p_cli = subprocess.run(
            [str(symlink_path), "--help"],
            env=env,
            capture_output=True,
            text=True,
        )
        if p_cli.returncode != 0:
            raise RuntimeError(
                f"Installed symlink wrapper {symlink_path} --help failed:\n{p_cli.stdout}\n{p_cli.stderr}"
            )

        return {
            "ok": True,
            "bundled_files": build_info["file_count"],
            "verified_files": verify_info["verified_count"],
            "tamper_rejected": True,
            "idempotent_install": True,
            "preserved_secrets_and_terminal": True,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Desktop Bundle Builder & SHA-256 Verifier")
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory",
    )
    ap.add_argument("--output-dir", default="", help="Output bundle directory")
    ap.add_argument("--verify-only", action="store_true", help="Verify an existing --output-dir bundle")
    ap.add_argument(
        "--verify-temp",
        action="store_true",
        help="Build & verify bundle, tamper check, and idempotent upgrade in a temp directory",
    )
    args = ap.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    if args.verify_temp:
        info = run_verify_temp(repo_root)
        print(
            f"[PASS] Desktop bundle ({info['verified_files']} files), 1-byte tamper rejection, "
            "idempotent upgrade, and secret/terminal preservation verified."
        )
        return 0

    if not args.output_dir:
        ap.error("Specify --verify-temp or --output-dir")

    out_dir = Path(args.output_dir).expanduser().resolve()
    if args.verify_only:
        info = verify_bundle_manifest(out_dir)
        print(f"[PASS] Verified desktop bundle ({info['verified_count']} files) at {out_dir}")
        return 0

    build_desktop_bundle(repo_root, out_dir)
    info = verify_bundle_manifest(out_dir)
    print(f"[PASS] Built & verified desktop bundle ({info['verified_count']} files) at {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
