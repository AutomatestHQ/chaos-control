#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
DEST="${CHAOS_CONTROL_HOME:-$HOME/.local/share/chaos-control}"
BIN_DIR="${CHAOS_CONTROL_BIN_DIR:-$HOME/.local/bin}"
SOURCE_DIR="$SCRIPT_DIR"
VERIFY_ONLY=0
SELF_CHECK_RELAY_URL=""
SELF_CHECK_NICKNAME=""
REQUIRE_CALVER_BUMP=0

usage() {
  cat <<'EOF'
Usage: upgrade-desktop.sh [OPTIONS]

Verify SHA256SUMS.txt and idempotently install/upgrade ChaosControl desktop payload.

Options:
  --dest DIR                    Destination install dir (default: $CHAOS_CONTROL_HOME or ~/.local/share/chaos-control)
  --bin-dir DIR                 Symlink bin dir (default: $CHAOS_CONTROL_BIN_DIR or ~/.local/bin)
  --source-dir DIR              Bundle source directory containing SHA256SUMS.txt (default: script directory)
  --verify-only                 Verify SHA256SUMS.txt and required core files without copying
                                (stale $DEST/android-app warnings run only during install/upgrade)
  --self-check-relay-url URL    Run atomic pre/post-upgrade CalVer & relay heartbeat self-check with auto-rollback
  --expected-nickname NICK      Optional desktop nickname for relay heartbeat verification
  --require-calver-bump         Fail closed before swap unless candidate CalVer strictly exceeds installed version
  -h, --help                    Show this help message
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
    --self-check-relay-url)
      [[ $# -ge 2 ]] || { echo "[ERROR] --self-check-relay-url requires a URL argument" >&2; exit 2; }
      SELF_CHECK_RELAY_URL="$2"
      shift 2
      ;;
    --expected-nickname)
      [[ $# -ge 2 ]] || { echo "[ERROR] --expected-nickname requires a nickname argument" >&2; exit 2; }
      SELF_CHECK_NICKNAME="$2"
      shift 2
      ;;
    --require-calver-bump)
      REQUIRE_CALVER_BUMP=1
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

# Fail-closed verification: SHA256SUMS.txt integrity, path traversal guard,
# required core files, and zero unverified payload files.
python3 - "$SOURCE_DIR" "$MANIFEST" <<'PY'
import ast
import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path

source_dir = Path(sys.argv[1]).resolve()
manifest_path = Path(sys.argv[2]).resolve()

REQUIRED_CORE_FILES = (
    "chaos-control",
    "scripts/chaos_control.py",
    "core/device_registry.py",
    "core/version.py",
    "security/chaos_crypto.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
    "desktop-agent/desktop_stream_backend.py",
    "desktop-agent/desktop_companion_ui.py",
)

PAYLOAD_FILES = (
    "chaos-control",
    "upgrade-desktop.sh",
    "mcp_server.py",
    "LICENSE",
    "README.md",
    "RELEASE_META.json",
)
PAYLOAD_DIRS = (
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
    "agent-client",
    "skills",
)
EXCLUDED_DIRS = {
    "__pycache__",
    ".pytest_cache",
    ".secrets",
    "secrets",
    ".git",
    "build",
    "dist",
    "node_modules",
}
EXCLUDED_SUFFIXES = (".pyc", ".pyo")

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

# Fail closed if any non-excluded payload file is missing from SHA256SUMS.txt.
for fname in PAYLOAD_FILES:
    if (source_dir / fname).is_file() and fname not in verified_paths:
        print(f"[ERROR] Unverified payload file missing from SHA256SUMS.txt: {fname}", file=sys.stderr)
        sys.exit(1)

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
            rel_posix = src_file.relative_to(source_dir).as_posix()
            if rel_posix not in verified_paths:
                print(
                    f"[ERROR] Unverified payload file missing from SHA256SUMS.txt: {rel_posix}",
                    file=sys.stderr,
                )
                sys.exit(1)

version_path = source_dir / "core" / "version.py"
o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)


def _read_regular_bytes(path: Path, limit: int = 65_536) -> bytes:
    fd = os.open(path, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        if st.st_size > limit:
            raise ValueError(f"File exceeds {limit} bytes: {path}")
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(f"File exceeds {limit} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


try:
    version_src = _read_regular_bytes(version_path, limit=65_536).decode("utf-8")
except (OSError, ValueError, UnicodeDecodeError) as exc:
    print(f"[ERROR] Cannot read core/version.py: {exc}", file=sys.stderr)
    sys.exit(1)

tree = ast.parse(version_src, filename=str(version_path))
found_versions: list[str] = []
for node in tree.body:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "APP_VERSION":
                if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                    print("[ERROR] APP_VERSION in core/version.py must be a string literal", file=sys.stderr)
                    sys.exit(1)
                found_versions.append(node.value.value)
    elif isinstance(node, ast.AnnAssign):
        if isinstance(node.target, ast.Name) and node.target.id == "APP_VERSION":
            if node.value is None or not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                print("[ERROR] APP_VERSION in core/version.py must be a string literal", file=sys.stderr)
                sys.exit(1)
            found_versions.append(node.value.value)
    elif isinstance(node, ast.AugAssign):
        if isinstance(node.target, ast.Name) and node.target.id == "APP_VERSION":
            print("[ERROR] APP_VERSION in core/version.py must not use augmented assignment", file=sys.stderr)
            sys.exit(1)
if len(found_versions) != 1 or not found_versions[0]:
    print("[ERROR] Expected exactly one non-empty APP_VERSION literal in core/version.py", file=sys.stderr)
    sys.exit(1)
app_version = found_versions[0]
if not re.fullmatch(r"[0-9A-Za-z._-]+", app_version) or app_version in (".", "..") or ".." in app_version:
    print(f"[ERROR] Invalid APP_VERSION value in core/version.py: {app_version!r}", file=sys.stderr)
    sys.exit(1)
print(f"[OK] Verified ChaosControl v{app_version}: {len(verified_paths)} bundle file(s) and all {len(REQUIRED_CORE_FILES)} core modules.")
PY

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  exit 0
fi

if [[ -L "$DEST" ]]; then
  echo "[ERROR] Refusing symlink --dest directory: $DEST" >&2
  exit 1
fi
mkdir -p "$DEST" "$BIN_DIR"
DEST="$(cd "$DEST" && pwd -P)"
BIN_DIR="$(cd "$BIN_DIR" && pwd -P)"

# Optional atomic pre/post-upgrade CalVer & relay heartbeat self-check with auto-rollback (#385).
if [[ -n "$SELF_CHECK_RELAY_URL" || "$REQUIRE_CALVER_BUMP" -eq 1 ]]; then
  SUPERVISOR_PY="$SOURCE_DIR/desktop-agent/update_supervisor.py"
  if [[ ! -f "$SUPERVISOR_PY" ]]; then
    echo "[ERROR] Missing desktop-agent/update_supervisor.py for self-check upgrade" >&2
    exit 1
  fi
  SUP_ARGS=(--self-check-upgrade --active-dir "$DEST" --staged-dir "$SOURCE_DIR")
  if [[ -n "$SELF_CHECK_RELAY_URL" ]]; then
    SUP_ARGS+=(--relay-url "$SELF_CHECK_RELAY_URL")
  fi
  if [[ -n "$SELF_CHECK_NICKNAME" ]]; then
    SUP_ARGS+=(--expected-nickname "$SELF_CHECK_NICKNAME")
  fi
  if [[ "$REQUIRE_CALVER_BUMP" -eq 0 ]]; then
    SUP_ARGS+=(--allow-same-version)
  fi
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$SUPERVISOR_PY" "${SUP_ARGS[@]}"
else
# Idempotently copy ONLY verified payload files + SHA256SUMS.txt without --delete,
# excluding __pycache__, *.pyc, .secrets, secrets.
# Preserves ~/.chaos-control/secrets, ~/.config/chaos-control/.secrets/, chaos-terminal.service, and tmux unconditionally.
python3 - "$SOURCE_DIR" "$DEST" "$MANIFEST" <<'PY'
import errno
import os
import re
import secrets
import stat
import sys
from pathlib import Path

source_dir = Path(sys.argv[1]).resolve()
dest_dir = Path(sys.argv[2]).resolve()
manifest_path = Path(sys.argv[3]).resolve()

PAYLOAD_FILES = {
    "chaos-control",
    "upgrade-desktop.sh",
    "mcp_server.py",
    "LICENSE",
    "README.md",
    "RELEASE_META.json",
}
PAYLOAD_DIRS = (
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
    "agent-client",
    "skills",
)
EXCLUDED_DIRS = {
    "__pycache__",
    ".pytest_cache",
    ".secrets",
    "secrets",
    ".git",
    "build",
    "dist",
    "node_modules",
}
EXCLUDED_SUFFIXES = (".pyc", ".pyo")
LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")


def _is_allowed_payload_rel(rel: str) -> bool:
    parts = Path(rel).parts
    if not parts:
        return False
    if any(part in EXCLUDED_DIRS for part in parts):
        return False
    if parts[-1].endswith(EXCLUDED_SUFFIXES):
        return False
    if len(parts) == 1:
        return parts[0] in PAYLOAD_FILES
    return parts[0] in PAYLOAD_DIRS


_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _supports_posix_dirfd() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
    )


def _open_parent_dir_nofollow(root_dir: Path, dst: Path) -> int:
    rel = dst.relative_to(root_dir)
    if not rel.parts:
        raise ValueError(f"Invalid destination equal to install root: {dst}")
    try:
        cur_fd = os.open(root_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Refusing symlink or non-directory install root: {root_dir}") from exc
        raise
    try:
        for part in rel.parts[:-1]:
            if part in ("", ".", ".."):
                raise ValueError(f"Refusing unsafe destination path segment: {dst}")
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                    dir_fd=cur_fd,
                )
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        f"Refusing symlink or non-directory intermediate in destination: {dst}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _copy_file_atomic(root_dir: Path, src: Path, dst: Path) -> None:
    if not _supports_posix_dirfd():
        raise RuntimeError("POSIX dir_fd support is required for safe desktop upgrade")
    rfd = os.open(src, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        src_st = os.fstat(rfd)
        if not stat.S_ISREG(src_st.st_mode):
            raise ValueError(f"Refusing non-regular source file: {src}")
        dst_mode = 0o755 if (src_st.st_mode & stat.S_IXUSR) else 0o644
        dfd = _open_parent_dir_nofollow(root_dir, dst)
        tmp_name: str | None = None
        try:
            leaf = dst.name
            try:
                dst_st = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                dst_st = None
            if dst_st is not None and not stat.S_ISLNK(dst_st.st_mode):
                if not stat.S_ISREG(dst_st.st_mode):
                    raise ValueError(f"Refusing to overwrite non-regular destination: {dst}")
                if os.path.samestat(src_st, dst_st):
                    return

            wfd = -1
            for _ in range(16):
                cand = f".cc_upg_{secrets.token_hex(12)}"
                try:
                    wfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        dst_mode,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if wfd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary upgrade file")
            try:
                if not stat.S_ISREG(os.fstat(wfd).st_mode):
                    raise ValueError(f"Refusing non-regular temporary upgrade file: {dst}")
                while True:
                    chunk = os.read(rfd, 65536)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    written = 0
                    while written < len(view):
                        n = os.write(wfd, view[written:])
                        if n <= 0:
                            raise OSError(errno.EIO, "short write copying upgrade file")
                        written += n
                os.fchmod(wfd, dst_mode)
                os.fsync(wfd)
            finally:
                os.close(wfd)
            os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
            try:
                os.fsync(dfd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                    raise
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
    finally:
        os.close(rfd)


verified_rels: list[str] = []
for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line:
        continue
    m = LINE_RE.fullmatch(line)
    if not m:
        continue
    rel = "/".join(Path(m.group(2)).parts)
    if _is_allowed_payload_rel(rel):
        verified_rels.append(rel)

copied = 0
for rel in sorted(set(verified_rels)):
    src_file = source_dir / rel
    if src_file.is_file():
        _copy_file_atomic(dest_dir, src_file, dest_dir / rel)
        copied += 1

if manifest_path.is_file():
    _copy_file_atomic(dest_dir, manifest_path, dest_dir / "SHA256SUMS.txt")
    copied += 1

print(f"[OK] Synced {copied} verified payload file(s) into {dest_dir}")
PY
fi

chmod +x "$DEST/chaos-control" "$DEST/upgrade-desktop.sh"
ln -sfn "$DEST/chaos-control" "$BIN_DIR/chaos-control"

echo "[OK] Installed symlink: $BIN_DIR/chaos-control -> $DEST/chaos-control"

if [[ -f "$DEST/desktop-agent/install_service.py" ]]; then
  if [[ "${CHAOS_SKIP_VENV:-0}" != "1" ]]; then
    VENV_ARGS=(--provision-venv --install-home "$DEST")
    if [[ "${CHAOS_SKIP_PIP:-0}" == "1" ]]; then
      VENV_ARGS+=(--no-pip)
    fi
    if ! VENV_ERR="$(PYTHONDONTWRITEBYTECODE=1 python3 -B "$DEST/desktop-agent/install_service.py" "${VENV_ARGS[@]}" 2>&1 >/dev/null)"; then
      echo "[WARN] Daemon venv provisioning skipped or incomplete at \"$DEST/venv\" (continuing with existing interpreter): ${VENV_ERR//$'\n'/ }" >&2
    fi
  fi
  if [[ "${XDG_CONFIG_HOME:-}" == /* ]]; then
    UNIT_DIR="${XDG_CONFIG_HOME}/systemd/user"
  else
    UNIT_DIR="${HOME}/.config/systemd/user"
  fi
  if [[ -f "${UNIT_DIR}/chaos-control-desktop.service" && ! -L "${UNIT_DIR}/chaos-control-desktop.service" ]]; then
    if ! UNIT_ERR="$(PYTHONDONTWRITEBYTECODE=1 python3 -B "$DEST/desktop-agent/install_service.py" --refresh-installed-unit --install-home "$DEST" 2>&1 >/dev/null)"; then
      if [[ "${CHAOS_TEST_FORBID_LIVE_SYSTEMD:-0}" == "1" || "$UNIT_ERR" == *LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST* ]]; then
        echo "[ERROR] Refused unsafe chaos-control-desktop.service unit refresh: ${UNIT_ERR//$'\n'/ }" >&2
        exit 1
      fi
      echo "[WARN] Failed to refresh existing chaos-control-desktop.service unit: ${UNIT_ERR//$'\n'/ }" >&2
    fi
  fi
  if [[ -f "${UNIT_DIR}/chaos-control-relay.service" && ! -L "${UNIT_DIR}/chaos-control-relay.service" ]] && grep -qxF "# X-ChaosControl-Managed: v4" "${UNIT_DIR}/chaos-control-relay.service" 2>/dev/null; then
    if ! RELAY_EN_ERR="$(PYTHONDONTWRITEBYTECODE=1 python3 -B "$DEST/desktop-agent/install_service.py" --enable-relay-unit --install-home "$DEST" 2>&1 >/dev/null)"; then
      if [[ "${CHAOS_TEST_FORBID_LIVE_SYSTEMD:-0}" == "1" || "$RELAY_EN_ERR" == *LIVE_SYSTEMD_MUTATION_FORBIDDEN_IN_TEST* ]]; then
        echo "[ERROR] Refused unsafe chaos-control-relay.service enable: ${RELAY_EN_ERR//$'\n'/ }" >&2
        exit 1
      fi
      echo "[WARN] Failed to enable v4-managed chaos-control-relay.service unit: ${RELAY_EN_ERR//$'\n'/ }" >&2
    fi
  fi
fi

if [[ "${XDG_CONFIG_HOME:-}" == /* ]]; then
  LEGACY_UNIT_DIR="${XDG_CONFIG_HOME}/systemd/user"
else
  LEGACY_UNIT_DIR="${HOME}/.config/systemd/user"
fi
for legacy_unit in chaos-control.service chaos-control-relay.service chaos-control-tunnel.service; do
  unit_path="${LEGACY_UNIT_DIR}/${legacy_unit}"
  if [[ -e "${unit_path}" || -L "${unit_path}" ]]; then
    if [[ ( "${legacy_unit}" == "chaos-control-relay.service" || "${legacy_unit}" == "chaos-control-tunnel.service" ) && ! -L "${unit_path}" && -f "${unit_path}" ]] && grep -qxF "# X-ChaosControl-Managed: v4" "${unit_path}" 2>/dev/null; then
      continue
    fi
    echo "[INFO] Legacy unit ${legacy_unit} detected; run 'chaos-control enroll-desktop --nickname <nick> --platform linux --install-service --migrate-legacy' to migrate to chaos-control-desktop.service."
  fi
done

# Install/upgrade only (skipped under --verify-only): warn on stale android-app/ dir or symlink.
if [[ ( -d "$DEST/android-app" || -L "$DEST/android-app" ) && ! -d "$SOURCE_DIR/android-app" ]]; then
  ESCAPED_DEST="${DEST//\\/\\\\}"
  ESCAPED_DEST="${ESCAPED_DEST//\"/\\\"}"
  ESCAPED_DEST="${ESCAPED_DEST//\$/\\\$}"
  ESCAPED_DEST="${ESCAPED_DEST//\`/\\\`}"
  SYNC_CMD="python3 \"${ESCAPED_DEST}/scripts/codegen/sync_protocol_manifest.py\" --check --desktop-only"
  if [[ -L "$DEST/android-app" ]]; then
    if [[ -e "$DEST/android-app" ]]; then
      ANDROID_APP_DESC="symlink"
    else
      ANDROID_APP_DESC="dangling symlink"
    fi
  else
    ANDROID_APP_DESC="directory"
  fi
  echo "[WARN] Stale android-app ${ANDROID_APP_DESC} detected at \"${ESCAPED_DEST}/android-app\" (not shipped in desktop-only bundles; left untouched). Run: ${SYNC_CMD} (or remove \"${ESCAPED_DEST}/android-app\" manually if unused)." >&2
fi
