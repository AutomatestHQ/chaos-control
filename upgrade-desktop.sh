#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
DEST="${CHAOS_CONTROL_HOME:-$HOME/.local/share/chaos-control}"
BIN_DIR="${CHAOS_CONTROL_BIN_DIR:-$HOME/.local/bin}"
SOURCE_DIR="$SCRIPT_DIR"
VERIFY_ONLY=0

usage() {
  cat <<'EOF'
Usage: upgrade-desktop.sh [OPTIONS]

Verify SHA256SUMS.txt and idempotently install/upgrade ChaosControl desktop payload.

Options:
  --dest DIR         Destination install dir (default: $CHAOS_CONTROL_HOME or ~/.local/share/chaos-control)
  --bin-dir DIR      Symlink bin dir (default: $CHAOS_CONTROL_BIN_DIR or ~/.local/bin)
  --source-dir DIR   Bundle source directory containing SHA256SUMS.txt (default: script directory)
  --verify-only      Verify SHA256SUMS.txt and required core files without copying
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      [[ $# -ge 2 ]] || { echo "[ERROR] --dest requires a directory argument" >&2; exit 2; }
      DEST="$2"
      shift 2
      ;;
    --bin-dir)
      [[ $# -ge 2 ]] || { echo "[ERROR] --bin-dir requires a directory argument" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --source-dir)
      [[ $# -ge 2 ]] || { echo "[ERROR] --source-dir requires a directory argument" >&2; exit 2; }
      SOURCE_DIR="$2"
      shift 2
      ;;
    --verify-only)
      VERIFY_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || {
  echo "[ERROR] python3 is required for ChaosControl desktop upgrade verification." >&2
  exit 1
}

if [[ ! -d "$SOURCE_DIR" ]]; then
  echo "[ERROR] Source directory does not exist: $SOURCE_DIR" >&2
  exit 1
fi
SOURCE_DIR="$(cd "$SOURCE_DIR" && pwd -P)"

MANIFEST="$SOURCE_DIR/SHA256SUMS.txt"
if [[ ! -f "$MANIFEST" ]] || [[ ! -s "$MANIFEST" ]]; then
  echo "[ERROR] Missing or empty manifest: $MANIFEST" >&2
  exit 1
fi

# Fail-closed verification: SHA256SUMS.txt integrity, path traversal guard, and required core files.
python3 - "$SOURCE_DIR" "$MANIFEST" <<'PY'
import hashlib
import hmac
import re
import sys
from pathlib import Path

source_dir = Path(sys.argv[1]).resolve()
manifest_path = Path(sys.argv[2]).resolve()

REQUIRED_CORE_FILES = (
    "chaos-control",
    "scripts/chaos_control.py",
    "core/device_registry.py",
    "security/chaos_crypto.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
)

LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")

raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
verified_paths: set[str] = set()

for idx, raw_line in enumerate(raw_lines, start=1):
    line = raw_line.strip()
    if not line:
        continue
    m = LINE_RE.fullmatch(line)
    if not m:
        print(f"[ERROR] Malformed SHA256SUMS.txt line {idx}: {raw_line!r}", file=sys.stderr)
        sys.exit(1)
    expected_hex = m.group(1).lower()
    rel = m.group(2)

    # Reject absolute paths, backslashes, or any '..' traversal segment.
    if rel.startswith("/") or rel.startswith("\\") or "\\" in rel:
        print(f"[ERROR] Unsafe path in SHA256SUMS.txt line {idx}: {rel!r}", file=sys.stderr)
        sys.exit(1)
    rel_parts = Path(rel).parts
    if not rel_parts or any(part in ("", ".", "..") for part in rel_parts):
        print(f"[ERROR] Path traversal rejected in SHA256SUMS.txt line {idx}: {rel!r}", file=sys.stderr)
        sys.exit(1)

    target = source_dir / rel
    try:
        resolved = target.resolve(strict=True)
    except FileNotFoundError:
        print(f"[ERROR] Listed file missing in bundle: {rel}", file=sys.stderr)
        sys.exit(1)

    if resolved == source_dir or source_dir not in resolved.parents:
        print(f"[ERROR] Path escapes source directory: {rel}", file=sys.stderr)
        sys.exit(1)
    if not resolved.is_file():
        print(f"[ERROR] Listed entry is not a regular file: {rel}", file=sys.stderr)
        sys.exit(1)

    h = hashlib.sha256()
    with resolved.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    actual_hex = h.hexdigest().lower()
    if not hmac.compare_digest(actual_hex, expected_hex):
        print(
            f"[ERROR] SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}",
            file=sys.stderr,
        )
        sys.exit(1)
    verified_paths.add("/".join(rel_parts))

if not verified_paths:
    print(f"[ERROR] Manifest contains zero checksum entries: {manifest_path}", file=sys.stderr)
    sys.exit(1)

for req in REQUIRED_CORE_FILES:
    req_path = source_dir / req
    if not req_path.is_file():
        print(f"[ERROR] Missing required core file: {req}", file=sys.stderr)
        sys.exit(1)
    if req not in verified_paths:
        print(f"[ERROR] Required core file not covered by SHA256SUMS.txt: {req}", file=sys.stderr)
        sys.exit(1)

print(f"[OK] Verified {len(verified_paths)} bundle file(s) and all {len(REQUIRED_CORE_FILES)} core modules.")
PY

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  exit 0
fi

mkdir -p "$DEST" "$BIN_DIR"
DEST="$(cd "$DEST" && pwd -P)"
BIN_DIR="$(cd "$BIN_DIR" && pwd -P)"

# Idempotently copy payload without --delete, excluding __pycache__, *.pyc, .secrets, secrets.
# Preserves ~/.chaos-control/secrets, ~/.config/chaos-control/.secrets/, chaos-terminal.service, and tmux unconditionally.
python3 - "$SOURCE_DIR" "$DEST" <<'PY'
import os
import shutil
import sys
import tempfile
from pathlib import Path

source_dir = Path(sys.argv[1]).resolve()
dest_dir = Path(sys.argv[2]).resolve()

PAYLOAD_FILES = (
    "chaos-control",
    "upgrade-desktop.sh",
    "LICENSE",
    "README.md",
    "SHA256SUMS.txt",
)
PAYLOAD_DIRS = (
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
)
EXCLUDED_DIRS = {"__pycache__", ".secrets", "secrets", ".pytest_cache"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo")


def _copy_file_atomic(src: Path, dst: Path) -> None:
    if dst.exists() and src.resolve() == dst.resolve():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink():
        dst.unlink()
    fd, tmp_name = tempfile.mkstemp(prefix=".cc_upg_", dir=str(dst.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(src, tmp_path)
        os.replace(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


copied = 0
for fname in PAYLOAD_FILES:
    src = source_dir / fname
    if src.is_file():
        _copy_file_atomic(src, dest_dir / fname)
        copied += 1

for dname in PAYLOAD_DIRS:
    src_root = source_dir / dname
    if not src_root.is_dir():
        continue
    for cur_root, dirnames, filenames in os.walk(src_root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        cur_p = Path(cur_root)
        for fn in sorted(filenames):
            if fn.endswith(EXCLUDED_SUFFIXES):
                continue
            src_file = cur_p / fn
            if not src_file.is_file():
                continue
            rel = src_file.relative_to(source_dir)
            _copy_file_atomic(src_file, dest_dir / rel)
            copied += 1

print(f"[OK] Synced {copied} payload file(s) into {dest_dir}")
PY

chmod +x "$DEST/chaos-control" "$DEST/upgrade-desktop.sh"
ln -sfn "$DEST/chaos-control" "$BIN_DIR/chaos-control"

echo "[OK] Installed symlink: $BIN_DIR/chaos-control -> $DEST/chaos-control"
