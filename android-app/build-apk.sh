#!/usr/bin/env bash
# Deterministic zero-Gradle / pure-CLI Android API 35 APK builder for org.automatest.chaoscontrol.
set -euo pipefail

VERIFY_ONLY=0
usage() {
  cat <<'EOF'
Usage: build-apk.sh [OPTIONS]

Build and verify (or sign) the ChaosControl Android APK using pure CLI tools.

Options:
  --verify-only   Compile AIDL/resources/Java, dex, pack deterministically, and zipalign
                  without requiring SIGNING_P12_PATH or SIGNING_KS_PASS.
  -h, --help      Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PINNED_BUILD_TOOLS_VERSION="35.0.0"
PINNED_PLATFORM_VERSION="android-35"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$SDK_ROOT" ]]; then
  SDK_CANDS=()
  if [[ -n "${HOME:-}" ]]; then
    SDK_CANDS+=("$HOME/Android/Sdk")
  fi
  SDK_CANDS+=("/opt/android-sdk" "/usr/local/lib/android/sdk" "/tmp/android-sdk")
  for cand in "${SDK_CANDS[@]}"; do
    if [[ -d "$cand/build-tools" && -d "$cand/platforms" ]]; then
      SDK_ROOT="$cand"
      break
    fi
  done
  SDK_ROOT="${SDK_ROOT:-/tmp/android-sdk}"
fi

is_sdk_ver_ge35() {
  python3 - "$1" "$2" <<'PY'
import pathlib, re, sys

kind, raw_path = sys.argv[1], sys.argv[2]
p = pathlib.Path(raw_path)
try:
    resolved = p.resolve(strict=False)
except OSError:
    sys.exit(1)
if kind == "build-tools":
    name = resolved.name
    if resolved.parent.name != "build-tools" or not re.fullmatch(r"\d+(?:\.\d+)*", name):
        sys.exit(1)
    ver = tuple(int(part) for part in name.split("."))
    sys.exit(0 if ver >= (35,) else 1)
if resolved.name != "android.jar" or resolved.parent.parent.name != "platforms":
    sys.exit(1)
m = re.fullmatch(r"android-(\d+)(?:\.(\d+))?", resolved.parent.name)
sys.exit(0 if (m and int(m.group(1)) >= 35) else 1)
PY
}

if [[ -n "${ANDROID_BUILD_TOOLS_DIR:-}" ]]; then
  BT_DIR="$ANDROID_BUILD_TOOLS_DIR"
  if ! is_sdk_ver_ge35 "build-tools" "$BT_DIR"; then
    echo "[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=$BT_DIR (pinned default: build-tools/$PINNED_BUILD_TOOLS_VERSION)" >&2
  fi
else
  if [[ -d "$SDK_ROOT/build-tools/$PINNED_BUILD_TOOLS_VERSION" ]]; then
    BT_DIR="$SDK_ROOT/build-tools/$PINNED_BUILD_TOOLS_VERSION"
  else
    DISCOVERED_BT="$(python3 - "$SDK_ROOT/build-tools" <<'PY'
import os, pathlib, re, sys

bt_root = pathlib.Path(sys.argv[1])
if not bt_root.is_dir():
    sys.exit(1)
cands = []
for entry in bt_root.iterdir():
    if not entry.is_dir() or not re.fullmatch(r"\d+(?:\.\d+)*", entry.name):
        continue
    ver = tuple(int(p) for p in entry.name.split("."))
    if ver < (35,):
        continue
    if not all((entry / t).is_file() and os.access(entry / t, os.X_OK) for t in ("aidl", "aapt2", "d8")):
        continue
    has_all = int(all((entry / t).is_file() and os.access(entry / t, os.X_OK) for t in ("zipalign", "apksigner")))
    cands.append((has_all, ver, str(entry)))
if not cands:
    sys.exit(1)
cands.sort()
print(cands[-1][2])
PY
    )" || true
    BT_DIR="${DISCOVERED_BT:-$SDK_ROOT/build-tools/$PINNED_BUILD_TOOLS_VERSION}"
  fi
fi

if [[ -n "${ANDROID_PLATFORM_JAR:-}" ]]; then
  PLAT_JAR="$ANDROID_PLATFORM_JAR"
  if ! is_sdk_ver_ge35 "platforms" "$PLAT_JAR"; then
    echo "[WARN] Using overridden ANDROID_PLATFORM_JAR=$PLAT_JAR (pinned default: platforms/$PINNED_PLATFORM_VERSION/android.jar)" >&2
  fi
else
  if [[ -f "$SDK_ROOT/platforms/$PINNED_PLATFORM_VERSION/android.jar" ]]; then
    PLAT_JAR="$SDK_ROOT/platforms/$PINNED_PLATFORM_VERSION/android.jar"
  else
    DISCOVERED_PLAT="$(python3 - "$SDK_ROOT/platforms" <<'PY'
import pathlib, re, sys

plat_root = pathlib.Path(sys.argv[1])
if not plat_root.is_dir():
    sys.exit(1)
cands = []
for entry in plat_root.iterdir():
    jar = entry / "android.jar"
    if not entry.is_dir() or not jar.is_file():
        continue
    m = re.fullmatch(r"android-(\d+)(?:\.(\d+))?", entry.name)
    if not m:
        continue
    major, minor = int(m.group(1)), int(m.group(2) or 0)
    if major >= 35:
        cands.append(((major, minor), str(jar)))
if not cands:
    sys.exit(1)
cands.sort()
print(cands[-1][1])
PY
    )" || true
    PLAT_JAR="${DISCOVERED_PLAT:-$SDK_ROOT/platforms/$PINNED_PLATFORM_VERSION/android.jar}"
  fi
fi

SHIZUKU_LIBS="${SHIZUKU_LIBS_DIR:-/tmp/shizuku-libs}"
SHIZUKU_SHA256_MANIFEST="$SCRIPT_DIR/shizuku-13.1.5.sha256"

if [[ ( -z "${ANDROID_BUILD_TOOLS_DIR:-}" || -z "${ANDROID_PLATFORM_JAR:-}" ) && ! -d "$SDK_ROOT" ]]; then
  echo "[ERROR] Android SDK root not found: $SDK_ROOT" >&2
  echo "        Install pinned build-tools/$PINNED_BUILD_TOOLS_VERSION and platforms/$PINNED_PLATFORM_VERSION," >&2
  echo "        or set ANDROID_SDK_ROOT (or override ANDROID_BUILD_TOOLS_DIR and ANDROID_PLATFORM_JAR)." >&2
  exit 1
fi

if [[ ! -d "$BT_DIR" ]]; then
  echo "[ERROR] Android build-tools directory not found: $BT_DIR" >&2
  echo "        Expected pinned build-tools/$PINNED_BUILD_TOOLS_VERSION; override with ANDROID_BUILD_TOOLS_DIR." >&2
  exit 1
fi

for tool in aidl aapt2 d8; do
  if [[ ! -x "$BT_DIR/$tool" ]]; then
    echo "[ERROR] Required build tool missing or not executable: $BT_DIR/$tool" >&2
    echo "        Expected pinned build-tools/$PINNED_BUILD_TOOLS_VERSION; override with ANDROID_BUILD_TOOLS_DIR." >&2
    exit 1
  fi
done

if [[ ! -f "$PLAT_JAR" ]]; then
  echo "[ERROR] Android platform jar not found: $PLAT_JAR" >&2
  echo "        Expected pinned platforms/$PINNED_PLATFORM_VERSION/android.jar; override with ANDROID_PLATFORM_JAR." >&2
  exit 1
fi

if [[ ! -d "$SHIZUKU_LIBS" ]]; then
  echo "[ERROR] Shizuku 13.1.5 libs directory not found: $SHIZUKU_LIBS" >&2
  echo "        Provide the 4 pinned JARs or override with SHIZUKU_LIBS_DIR." >&2
  exit 1
fi

if [[ ! -f "$SHIZUKU_SHA256_MANIFEST" ]]; then
  echo "[ERROR] Missing Shizuku SHA-256 manifest: $SHIZUKU_SHA256_MANIFEST" >&2
  exit 1
fi

if [[ -n "${ZIPALIGN_BIN:-}" ]]; then
  echo "[WARN] Using overridden ZIPALIGN_BIN=$ZIPALIGN_BIN (pinned default: $BT_DIR/zipalign)" >&2
  if [[ ! -f "$ZIPALIGN_BIN" || ! -x "$ZIPALIGN_BIN" ]]; then
    echo "[ERROR] Overridden ZIPALIGN_BIN not found or not executable: $ZIPALIGN_BIN" >&2
    exit 1
  fi
else
  ZIPALIGN_BIN="$BT_DIR/zipalign"
  if [[ ! -x "$ZIPALIGN_BIN" ]] && command -v zipalign >/dev/null 2>&1; then
    ZIPALIGN_BIN="$(command -v zipalign)"
    echo "[WARN] Falling back to zipalign on PATH: $ZIPALIGN_BIN (pinned default: $BT_DIR/zipalign)" >&2
  fi
  if [[ ! -f "$ZIPALIGN_BIN" || ! -x "$ZIPALIGN_BIN" ]]; then
    echo "[ERROR] Required zipalign binary not found: $ZIPALIGN_BIN" >&2
    exit 1
  fi
fi

BUILD_DIR="$SCRIPT_DIR/build"
VERIFIED_SHIZUKU_DIR="$BUILD_DIR/verified-shizuku"
python3 - "$BUILD_DIR" <<'PY'
import os
import shutil
import sys

p = sys.argv[1]
if os.path.lexists(p):
    if os.path.islink(p):
        print(f"[ERROR] Refusing symlinked build directory: {p}", file=sys.stderr)
        sys.exit(1)
    if not os.path.isdir(p):
        print(f"[ERROR] Refusing non-directory build path: {p}", file=sys.stderr)
        sys.exit(1)
    try:
        shutil.rmtree(p)
    except FileNotFoundError:
        pass
PY
mkdir -m 0700 "$BUILD_DIR"
mkdir -m 0700 "$BUILD_DIR/gen" "$BUILD_DIR/aidl-gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex"

echo "[0/6] Verifying pinned Shizuku 13.1.5 JAR SHA-256 digests and version metadata..."
python3 - "$SHIZUKU_LIBS" "$SHIZUKU_SHA256_MANIFEST" "$VERIFIED_SHIZUKU_DIR" <<'PY'
import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path

libs_dir = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
verified_dir = Path(sys.argv[3])
expected_jars = {"shizuku-aidl.jar", "shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar"}
MAX_JAR_BYTES = 16 * 1024 * 1024
line_re = re.compile(r"^([0-9a-fA-F]{64})\s+([A-Za-z0-9._-]+)$")
o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)
o_directory = getattr(os, "O_DIRECTORY", 0)


def read_regular_bytes(path: Path, limit: int = 65_536) -> bytes:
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


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n


try:
    manifest_text = read_regular_bytes(manifest_path, limit=65_536).decode("utf-8")
except (OSError, ValueError, UnicodeDecodeError) as exc:
    print(f"[ERROR] Cannot read SHA-256 manifest '{manifest_path}': {exc}", file=sys.stderr)
    sys.exit(1)

os.makedirs(verified_dir, mode=0o700, exist_ok=True)
vdfd = os.open(verified_dir, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
try:
    if os.name == "posix":
        os.fchmod(vdfd, 0o700)
    seen: set[str] = set()
    for lineno, raw in enumerate(manifest_text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m = line_re.fullmatch(line)
        if not m:
            print(f"[ERROR] Malformed SHA-256 manifest line {lineno}: {raw!r}", file=sys.stderr)
            sys.exit(1)
        expected_hex, jar_name = m.group(1).lower(), m.group(2)
        if jar_name not in expected_jars:
            print(f"[ERROR] Unexpected entry in SHA-256 manifest: {jar_name}", file=sys.stderr)
            sys.exit(1)
        if jar_name in seen:
            print(f"[ERROR] Duplicate entry in SHA-256 manifest: {jar_name}", file=sys.stderr)
            sys.exit(1)
        jar_path = libs_dir / jar_name
        src_fd = -1
        dst_fd = -1
        created = False
        try:
            src_fd = os.open(jar_path, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec)
            st = os.fstat(src_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Not a regular file: {jar_path}")
            if st.st_size > MAX_JAR_BYTES:
                raise ValueError(f"Shizuku JAR exceeds {MAX_JAR_BYTES} bytes: {jar_path}")
            dst_fd = os.open(
                jar_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec,
                0o400,
                dir_fd=vdfd,
            )
            created = True
            h = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(src_fd, min(65536, MAX_JAR_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_JAR_BYTES:
                    raise ValueError(f"Shizuku JAR exceeds {MAX_JAR_BYTES} bytes: {jar_path}")
                h.update(chunk)
                _write_all(dst_fd, chunk)
            if os.name == "posix":
                os.fchmod(dst_fd, 0o400)
            actual_hex = h.hexdigest().lower()
        except (OSError, ValueError) as exc:
            if dst_fd >= 0:
                os.close(dst_fd)
                dst_fd = -1
            if created:
                try:
                    os.unlink(jar_name, dir_fd=vdfd)
                except OSError:
                    pass
            print(f"[ERROR] Cannot stage Shizuku JAR '{jar_path}': {exc}", file=sys.stderr)
            sys.exit(1)
        finally:
            if dst_fd >= 0:
                os.close(dst_fd)
            if src_fd >= 0:
                os.close(src_fd)
        if not hmac.compare_digest(actual_hex, expected_hex):
            try:
                os.unlink(jar_name, dir_fd=vdfd)
            except OSError:
                pass
            print(
                f"[ERROR] SHA-256 mismatch for {jar_name}: expected {expected_hex}, got {actual_hex}",
                file=sys.stderr,
            )
            sys.exit(1)
        seen.add(jar_name)

    if seen != expected_jars:
        print(
            f"[ERROR] Shizuku manifest entries mismatch: expected {sorted(expected_jars)}, got {sorted(seen)}",
            file=sys.stderr,
        )
        sys.exit(1)
finally:
    os.close(vdfd)
PY

VERSION_FILE="$SCRIPT_DIR/../core/version.py"
APP_VERSION="$(python3 - "$VERSION_FILE" <<'PY'
import ast
import os
import re
import stat
import sys
from pathlib import Path

version_path = Path(sys.argv[1])
o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)

def read_regular_bytes(path: Path, limit: int = 65_536) -> bytes:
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
    version_src = read_regular_bytes(version_path, limit=65_536).decode("utf-8")
except (OSError, ValueError, UnicodeDecodeError) as exc:
    print(f"[ERROR] Cannot read version file '{version_path}': {exc}", file=sys.stderr)
    sys.exit(1)

tree = ast.parse(version_src, filename=str(version_path))
found: list[str] = []
for node in tree.body:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "APP_VERSION":
                if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                    print("[ERROR] APP_VERSION must be a string literal", file=sys.stderr)
                    sys.exit(1)
                found.append(node.value.value)
    elif isinstance(node, ast.AnnAssign):
        if isinstance(node.target, ast.Name) and node.target.id == "APP_VERSION":
            if node.value is None or not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                print("[ERROR] APP_VERSION must be a string literal", file=sys.stderr)
                sys.exit(1)
            found.append(node.value.value)

if len(found) != 1 or not found[0].strip():
    print(f"[ERROR] Expected exactly one non-empty APP_VERSION string in {version_path}", file=sys.stderr)
    sys.exit(1)
ver = found[0].strip()
if not re.fullmatch(r"[0-9A-Za-z._-]+", ver) or ver in (".", "..") or ".." in ver:
    print(f"[ERROR] Invalid APP_VERSION value: {ver!r}", file=sys.stderr)
    sys.exit(1)
print(ver)
PY
)"

MANIFEST_FOR_LINK="$SCRIPT_DIR/src/main/AndroidManifest.xml"
python3 - "$SCRIPT_DIR/.." "$BUILD_DIR" "$MANIFEST_FOR_LINK" <<'PY'
import json
import os
import re
import stat
import sys
from pathlib import Path

script_parent = Path(sys.argv[1]).resolve()
build_dir = Path(sys.argv[2]).resolve()
src_manifest = Path(sys.argv[3])

o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)

resolver_py = script_parent / "core" / "version_resolver.py"
override_ver = os.environ.get("CHAOS_CONTROL_DERIVED_VERSION", "").strip().removeprefix("v")

if not resolver_py.is_file() or resolver_py.is_symlink():
    if override_ver:
        print(f"[ERROR] CHAOS_CONTROL_DERIVED_VERSION set but {resolver_py} missing", file=sys.stderr)
        sys.exit(1)
    raise SystemExit(0)

# Only load version_resolver from script_parent (never insert untrusted env paths onto sys.path).
sys.path.insert(0, str(script_parent))
from core import version_resolver

meta = None
if override_ver:
    try:
        version_resolver.parse_commit_version(override_ver)
        meta = {
            "version": override_ver,
            "android_version_code": version_resolver.version_to_android_code(override_ver),
        }
    except Exception as exc:
        print(f"[ERROR] Invalid CHAOS_CONTROL_DERIVED_VERSION={override_ver!r}: {exc}", file=sys.stderr)
        sys.exit(1)
else:
    git_roots = []
    env_root = os.environ.get("CHAOS_CONTROL_REPO_ROOT", "").strip()
    if env_root:
        cand = Path(env_root).expanduser()
        if not cand.is_symlink() and cand.is_dir():
            git_roots.append(cand.resolve())
    git_roots.append(script_parent)
    for git_root in git_roots:
        if not (git_root / ".git").exists():
            continue
        try:
            meta = version_resolver.derive_from_git(git_root)
            break
        except Exception as exc:
            print(f"[ERROR] CalVer git derivation failed in {git_root}: {exc}", file=sys.stderr)
            sys.exit(1)

if not meta:
    raise SystemExit(0)

if src_manifest.is_symlink():
    print(f"[ERROR] Refusing symlink AndroidManifest.xml: {src_manifest}", file=sys.stderr)
    sys.exit(1)
fd = os.open(src_manifest, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 262_144:
        print(f"[ERROR] Invalid or oversized AndroidManifest.xml: {src_manifest}", file=sys.stderr)
        sys.exit(1)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, 262_145 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > 262_144:
            print(f"[ERROR] Oversized AndroidManifest.xml: {src_manifest}", file=sys.stderr)
            sys.exit(1)
        chunks.append(chunk)
    xml = b"".join(chunks).decode("utf-8")
finally:
    os.close(fd)

xml, n_vc = re.subn(r'android:versionCode="[^"]+"', f'android:versionCode="{meta["android_version_code"]}"', xml, count=1)
xml, n_vn = re.subn(r'android:versionName="[^"]+"', f'android:versionName="{meta["version"]}"', xml, count=1)
if n_vc != 1 or n_vn != 1:
    print(
        f"[ERROR] Failed to stamp CalVer into AndroidManifest.xml (versionCode_subs={n_vc}, versionName_subs={n_vn})",
        file=sys.stderr,
    )
    sys.exit(1)
out = build_dir / "AndroidManifest.calver.xml"
out.write_text(xml, encoding="utf-8")
print(json.dumps({"stamped": True, "version": meta["version"], "android_version_code": meta["android_version_code"]}))
PY
if [[ -f "$BUILD_DIR/AndroidManifest.calver.xml" ]]; then
  MANIFEST_FOR_LINK="$BUILD_DIR/AndroidManifest.calver.xml"
fi

if [[ "$VERIFY_ONLY" -eq 0 ]]; then
  # Single blessed sealing path guard (#385): fail closed on raw/unsealed APK builds.
  # Minimal unit-test fixtures lacking both MainActivity.java and SealedConfig.java stay unaffected.
  PKG_JAVA_DIR="$SCRIPT_DIR/src/main/java/org/automatest/chaoscontrol"
  if [[ -e "$PKG_JAVA_DIR/SealedConfig.java" || -L "$PKG_JAVA_DIR/SealedConfig.java" || -e "$PKG_JAVA_DIR/MainActivity.java" || -L "$PKG_JAVA_DIR/MainActivity.java" ]]; then
    if [[ "${CHAOS_SEALED_BY_INIT_AND_SEAL:-0}" != "1" ]]; then
      echo "[ERROR] Refusing direct unblessed APK signing via build-apk.sh." >&2
      echo "        Use 'python3 scripts/chaos_control.py init-and-seal' as the single blessed sealing path" >&2
      echo "        (or pass --verify-only for unsigned compilation checks)." >&2
      exit 1
    fi
    python3 - "$PKG_JAVA_DIR/SealedConfig.java" "$PKG_JAVA_DIR/SealedPairingDefaults.java" <<'PY'
import os
import re
import stat
import sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
defaults_path = Path(sys.argv[2])
o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)
MAX_JAVA_BYTES = 262_144
JAVA_TOK_RE = re.compile(
    r'"""[\s\S]*?"""|"""[\s\S]*|"(?:\\[^\r\n]|[^"\\\r\n])*"|\'(?:\\[^\r\n]|[^\'\\\r\n])*\'|//[^\r\n]*|/\*[\s\S]*?\*/|/\*[\s\S]*'
)


def _read_java_strict(path: Path, label: str) -> str:
    if path.is_symlink() or not path.is_file():
        print(f"[ERROR] Missing or non-regular {label}: {path}", file=sys.stderr)
        sys.exit(1)
    fd = os.open(path, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            print(f"[ERROR] {label} is not a regular file: {path}", file=sys.stderr)
            sys.exit(1)
        if st.st_size > MAX_JAVA_BYTES:
            print(f"[ERROR] {label} exceeds {MAX_JAVA_BYTES} bytes: {path}", file=sys.stderr)
            sys.exit(1)
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_JAVA_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_JAVA_BYTES:
                print(f"[ERROR] {label} exceeds {MAX_JAVA_BYTES} bytes: {path}", file=sys.stderr)
                sys.exit(1)
            chunks.append(chunk)
        text = b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)
    if '"""' in text:
        print(f"[ERROR] Refusing Java text block in {label}", file=sys.stderr)
        sys.exit(1)
    if "\\u" in text:
        print(f"[ERROR] Refusing Unicode escape in {label}", file=sys.stderr)
        sys.exit(1)
    return text


def _strip_comments_strict(text: str, label: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith("/*") and not tok.endswith("*/"):
            print(f"[ERROR] Unclosed block comment in {label}", file=sys.stderr)
            sys.exit(1)
        if tok.startswith(("//", "/*")):
            return " "
        return tok
    return JAVA_TOK_RE.sub(_repl, text)


cfg_clean = _strip_comments_strict(_read_java_strict(cfg_path, "SealedConfig.java"), "SealedConfig.java")
sealed_true = re.findall(r"\bpublic\s+static\s+final\s+boolean\s+SEALED_MODE\s*=\s*true\s*;", cfg_clean)
all_sealed_assigns = re.findall(r"\bSEALED_MODE\s*=", cfg_clean)
if len(sealed_true) != 1 or len(all_sealed_assigns) != 1:
    print(
        "[ERROR] Refusing to sign unsealed APK: SealedConfig.java must declare SEALED_MODE = true exactly once. "
        "Use scripts/chaos_control.py init-and-seal.",
        file=sys.stderr,
    )
    sys.exit(1)
for field_name in (
    "OWNER_SUB_PBKDF2_SHA256",
    "OWNER_ECDSA_SPKI_B64",
    "RELAY_SPKI_PIN_SHA256",
    "RELAY_NEXT_SPKI_PIN_SHA256",
    "QUEUE_FOLDER_HASH",
):
    if f"REPLACE_WITH_{field_name}" in cfg_clean:
        print(f"[ERROR] Refusing to sign unsealed APK: placeholder REPLACE_WITH_{field_name} remains in SealedConfig.java.", file=sys.stderr)
        sys.exit(1)
    m_field = re.findall(rf'\bpublic\s+static\s+final\s+String\s+{field_name}\s*=\s*"([^"]*)"\s*;', cfg_clean)
    if len(m_field) != 1 or not m_field[0].strip() or "REPLACE_WITH_" in m_field[0]:
        print(f"[ERROR] Refusing to sign unsealed APK: invalid sealed field {field_name} in SealedConfig.java.", file=sys.stderr)
        sys.exit(1)

if defaults_path.exists() or defaults_path.is_symlink():
    def_clean = _strip_comments_strict(_read_java_strict(defaults_path, "SealedPairingDefaults.java"), "SealedPairingDefaults.java")
    for req_field in ("DEFAULT_SECRET_HEX", "DEFAULT_E2EE_KEY_HEX"):
        m_def = re.findall(rf'\bstatic\s+final\s+String\s+{req_field}\s*=\s*"([^"]*)"\s*;', def_clean)
        if len(m_def) != 1 or not m_def[0].strip() or "REPLACE_WITH_" in m_def[0]:
            print(
                f"[ERROR] Refusing to sign unsealed APK: {req_field} missing or empty in SealedPairingDefaults.java.",
                file=sys.stderr,
            )
            sys.exit(1)
    transport_values = []
    for t_field in ("DEFAULT_WS_URL", "DEFAULT_TUNNEL_WS_URL", "DEFAULT_LAN_WS_URL", "DEFAULT_CCB1_BEACON"):
        m_t = re.findall(rf'\bstatic\s+final\s+String\s+{t_field}\s*=\s*"([^"]*)"\s*;', def_clean)
        if len(m_t) > 1 or any("REPLACE_WITH_" in val for val in m_t):
            print(
                f"[ERROR] Refusing to sign unsealed APK: invalid transport field {t_field} in SealedPairingDefaults.java.",
                file=sys.stderr,
            )
            sys.exit(1)
        if m_t and m_t[0].strip():
            transport_values.append(m_t[0].strip())
    if not transport_values:
        print(
            "[ERROR] Refusing to sign unsealed APK: at least one sealed transport (DEFAULT_WS_URL, DEFAULT_TUNNEL_WS_URL, "
            "DEFAULT_LAN_WS_URL, or DEFAULT_CCB1_BEACON) must be non-empty in SealedPairingDefaults.java.",
            file=sys.stderr,
        )
        sys.exit(1)
PY
  fi
fi

echo "[1/6] Compiling IChaosBgService.aidl..."
"$BT_DIR/aidl" -I"$SCRIPT_DIR/src/main/aidl" -o"$BUILD_DIR/aidl-gen" \
  "$SCRIPT_DIR/src/main/aidl/org/automatest/chaoscontrol/IChaosBgService.aidl"

echo "[2/6] Compiling resources & linking base APK with aapt2..."
"$BT_DIR/aapt2" compile --dir "$SCRIPT_DIR/src/main/res" -o "$BUILD_DIR/res.zip"
"$BT_DIR/aapt2" link \
  -I "$PLAT_JAR" \
  --manifest "$MANIFEST_FOR_LINK" \
  --java "$BUILD_DIR/gen" \
  --min-sdk-version 31 \
  --target-sdk-version 35 \
  -o "$BUILD_DIR/base.apk" \
  "$BUILD_DIR/res.zip"

echo "[3/6] Compiling Java sources (--release 17) against android.jar + Shizuku 13.1.5..."
COMPILE_STUB_SRC="$BUILD_DIR/compile-stubs"
COMPILE_STUB_CLS="$BUILD_DIR/compile-stubs-classes"
mkdir -m 0700 "$COMPILE_STUB_SRC" "$COMPILE_STUB_SRC/androidx" "$COMPILE_STUB_SRC/androidx/annotation" "$COMPILE_STUB_CLS"
cat > "$COMPILE_STUB_SRC/androidx/annotation/NonNull.java" <<'JAVA'
package androidx.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Documented
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.PARAMETER, ElementType.FIELD, ElementType.LOCAL_VARIABLE, ElementType.TYPE_USE})
public @interface NonNull {}
JAVA
cat > "$COMPILE_STUB_SRC/androidx/annotation/Nullable.java" <<'JAVA'
package androidx.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Documented
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.PARAMETER, ElementType.FIELD, ElementType.LOCAL_VARIABLE, ElementType.TYPE_USE})
public @interface Nullable {}
JAVA
cat > "$COMPILE_STUB_SRC/androidx/annotation/RestrictTo.java" <<'JAVA'
package androidx.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Documented
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.ANNOTATION_TYPE, ElementType.TYPE, ElementType.METHOD, ElementType.CONSTRUCTOR, ElementType.FIELD, ElementType.PACKAGE})
public @interface RestrictTo {
    Scope[] value();

    enum Scope {
        LIBRARY,
        LIBRARY_GROUP,
        LIBRARY_GROUP_PREFIX,
        TESTS,
        SUBCLASSES
    }
}
JAVA
# Compile-only stubs resolve Shizuku 13.1.5 RestrictTo/NonNull/Nullable annotations; never passed to d8.
javac --release 17 -encoding UTF-8 -Xlint:-options \
  -cp "$PLAT_JAR" \
  -d "$COMPILE_STUB_CLS" \
  "$COMPILE_STUB_SRC/androidx/annotation/NonNull.java" \
  "$COMPILE_STUB_SRC/androidx/annotation/Nullable.java" \
  "$COMPILE_STUB_SRC/androidx/annotation/RestrictTo.java"

SHIZUKU_CP="$VERIFIED_SHIZUKU_DIR/shizuku-api.jar:$VERIFIED_SHIZUKU_DIR/shizuku-provider.jar:$VERIFIED_SHIZUKU_DIR/shizuku-shared.jar:$VERIFIED_SHIZUKU_DIR/shizuku-aidl.jar"
JAVA_SOURCES=()
while IFS= read -r -d '' jf; do
  JAVA_SOURCES+=("$jf")
done < <(find "$SCRIPT_DIR/src/main/java" "$BUILD_DIR/gen" "$BUILD_DIR/aidl-gen" -name '*.java' -print0 | sort -z)
if [[ ${#JAVA_SOURCES[@]} -eq 0 ]]; then
  echo "[ERROR] No Java source files found to compile." >&2
  exit 1
fi
javac --release 17 -encoding UTF-8 -Xlint:-options -Xlint:deprecation \
  -cp "$PLAT_JAR:$COMPILE_STUB_CLS:$SHIZUKU_CP" \
  -d "$BUILD_DIR/classes" \
  "${JAVA_SOURCES[@]}"

echo "[4/6] Dexing bytecode + Shizuku runtime with d8 (--min-api 31)..."
CLASS_FILES=()
while IFS= read -r -d '' cf; do
  CLASS_FILES+=("$cf")
done < <(find "$BUILD_DIR/classes" -name '*.class' -print0 | sort -z)
if [[ ${#CLASS_FILES[@]} -eq 0 ]]; then
  echo "[ERROR] No compiled class files found for d8." >&2
  exit 1
fi
"$BT_DIR/d8" --min-api 31 --lib "$PLAT_JAR" --output "$BUILD_DIR/dex" \
  "${CLASS_FILES[@]}" \
  "$VERIFIED_SHIZUKU_DIR/shizuku-api.jar" \
  "$VERIFIED_SHIZUKU_DIR/shizuku-provider.jar" \
  "$VERIFIED_SHIZUKU_DIR/shizuku-shared.jar" \
  "$VERIFIED_SHIZUKU_DIR/shizuku-aidl.jar"

echo "[5/6] Packing deterministic uncompressed classes*.dex (ZIP_STORED) and 4-byte zipalign..."
cp "$BUILD_DIR/base.apk" "$BUILD_DIR/unaligned.apk"
(cd "$BUILD_DIR/dex" && python3 -c '
import os, pathlib, re, sys, zipfile
from datetime import datetime, timezone

apk = pathlib.Path(sys.argv[1])
raw_epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
if not raw_epoch:
    epoch = 315532800
else:
    if not re.fullmatch(r"[0-9]+", raw_epoch):
        print(f"[ERROR] SOURCE_DATE_EPOCH must be a non-negative base-10 integer, got {raw_epoch!r}", file=sys.stderr)
        sys.exit(1)
    epoch = max(315532800, min(4354819199, int(raw_epoch)))
dt = datetime.fromtimestamp(epoch, timezone.utc)
zip_dt = (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)

with zipfile.ZipFile(apk, "a") as zf:
    for dex in sorted(pathlib.Path(".").glob("classes*.dex")):
        zi = zipfile.ZipInfo(dex.name, date_time=zip_dt)
        zi.compress_type = zipfile.ZIP_STORED
        zi.external_attr = 0o644 << 16
        zf.writestr(zi, dex.read_bytes())
' "$BUILD_DIR/unaligned.apk")
"$ZIPALIGN_BIN" -f -p 4 "$BUILD_DIR/unaligned.apk" "$BUILD_DIR/aligned.apk"
"$ZIPALIGN_BIN" -c -p 4 "$BUILD_DIR/aligned.apk"

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  echo "[OK] Verify-only build succeeded (ChaosControl v${APP_VERSION}): $BUILD_DIR/aligned.apk"
  exit 0
fi

if [[ -n "${APKSIGNER_BIN:-}" ]]; then
  echo "[WARN] Using overridden APKSIGNER_BIN=$APKSIGNER_BIN (pinned default: $BT_DIR/apksigner)" >&2
  if [[ ! -f "$APKSIGNER_BIN" || ! -x "$APKSIGNER_BIN" ]]; then
    echo "[ERROR] Overridden APKSIGNER_BIN not found or not executable: $APKSIGNER_BIN" >&2
    exit 1
  fi
else
  APKSIGNER_BIN="$BT_DIR/apksigner"
  if [[ ! -x "$APKSIGNER_BIN" ]] && command -v apksigner >/dev/null 2>&1; then
    APKSIGNER_BIN="$(command -v apksigner)"
    echo "[WARN] Falling back to apksigner on PATH: $APKSIGNER_BIN (pinned default: $BT_DIR/apksigner)" >&2
  fi
  if [[ ! -f "$APKSIGNER_BIN" || ! -x "$APKSIGNER_BIN" ]]; then
    echo "[ERROR] Required apksigner binary not found: $APKSIGNER_BIN" >&2
    exit 1
  fi
fi

echo "[6/6] Signing with RSA-4096 PKCS#12 release certificate (APK Signature Scheme v2 + v3)..."
OUT_APK="${OUTPUT_APK_PATH:-$BUILD_DIR/chaos-control-v${APP_VERSION}.apk}"
CANONICAL_SECRETS_DIR=""
if [[ "${XDG_CONFIG_HOME:-}" == /* ]]; then
  CANONICAL_SECRETS_DIR="${XDG_CONFIG_HOME%/}/chaos-control/.secrets"
elif [[ "${HOME:-}" == /* ]]; then
  CANONICAL_SECRETS_DIR="${HOME%/}/.config/chaos-control/.secrets"
fi
python3 - "$APKSIGNER_BIN" "$OUT_APK" "$BUILD_DIR/aligned.apk" "$CANONICAL_SECRETS_DIR" "$BUILD_DIR" <<'PY'
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
from pathlib import Path

apksigner_bin = sys.argv[1]
out_apk = sys.argv[2]
aligned_apk = sys.argv[3]
canonical_dir_raw = sys.argv[4]
build_dir_raw = sys.argv[5]

o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)
o_directory = getattr(os, "O_DIRECTORY", 0)


def _has_ctl_or_nul(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def detect_jdk_major() -> int:
    java_home = os.environ.get("JAVA_HOME", "")
    java_bin = "java"
    if java_home:
        cand = Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if cand.is_absolute() and cand.is_file() and os.access(cand, os.X_OK):
            java_bin = str(cand)
    try:
        proc = subprocess.run([java_bin, "-version"], capture_output=True, text=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    raw = (proc.stderr or "") + "\n" + (proc.stdout or "")
    for raw_ln in raw.splitlines():
        ln = raw_ln.strip()
        if not ln or re.match(r"^(?:NOTE:\s+)?Picked up\s+", ln, re.I):
            continue
        m = re.match(r'^(?:openjdk|java)(?:\s+version)?\s+"?(\d+)(?:\.(\d+))?', ln, re.I)
        if m:
            major = int(m.group(1))
            if major == 1 and m.group(2):
                major = int(m.group(2))
            return major
    return 0


def _strict_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite(tok: str) -> object:
    raise ValueError(f"Non-finite JSON constant disallowed: {tok}")


def _check_owner(st: os.stat_result, label: object) -> None:
    if os.name == "posix" and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise ValueError(f"Unexpected owner uid {st.st_uid} on {label} (expected {os.geteuid()})")


def _open_verified_canonical_dir(canonical_dir: Path) -> int:
    if not canonical_dir.is_absolute():
        raise ValueError(f"Canonical secrets directory must be absolute: {canonical_dir}")
    parts = [p for p in canonical_dir.parts if p not in ("", "/")]
    if len(parts) < 2 or any(p in (".", "..") for p in parts):
        raise ValueError(f"Invalid canonical secrets directory: {canonical_dir}")
    if os.name != "posix":
        return os.open(canonical_dir, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
    cur_fd = os.open("/", os.O_RDONLY | o_directory | o_cloexec)
    cur_path = Path("/")
    try:
        cst = os.fstat(cur_fd)
        cmode = stat.S_IMODE(cst.st_mode)
        if hasattr(os, "geteuid") and cst.st_uid not in (0, os.geteuid()):
            raise ValueError(f"Unexpected owner uid {cst.st_uid} on /")
        if (cmode & 0o022) and not (cst.st_uid == 0 and (cmode & stat.S_ISVTX)):
            raise ValueError(f"Insecure writable permissions {oct(cmode)} on /")
        for idx, part in enumerate(parts):
            cur_path = cur_path / part
            nxt_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow | o_cloexec, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Not a directory: {cur_path}")
            mode = stat.S_IMODE(st.st_mode)
            if idx == len(parts) - 1:
                _check_owner(st, cur_path)
                if mode & 0o077:
                    raise ValueError(
                        f"Insecure permissions {oct(mode)} on {cur_path}; run chmod 700 {cur_path}"
                    )
            elif idx == len(parts) - 2:
                _check_owner(st, cur_path)
                if mode & 0o022:
                    raise ValueError(f"Insecure writable permissions {oct(mode)} on {cur_path}")
            else:
                if hasattr(os, "geteuid") and st.st_uid not in (0, os.geteuid()):
                    raise ValueError(f"Unexpected owner uid {st.st_uid} on {cur_path}")
                if (mode & 0o022) and not (st.st_uid == 0 and (mode & stat.S_ISVTX)):
                    raise ValueError(f"Insecure writable permissions {oct(mode)} on {cur_path}")
        out_fd = cur_fd
        cur_fd = -1
        return out_fd
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def check_private_regular(
    leaf_name: str,
    *,
    dir_fd: int,
    display_path: Path,
    max_bytes: int,
) -> bytes:
    fd = os.open(leaf_name, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {display_path}")
        _check_owner(st, display_path)
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
            raise ValueError(
                f"Insecure permissions {oct(stat.S_IMODE(st.st_mode))} on {display_path}; run chmod 600 {display_path}"
            )
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds {max_bytes} bytes: {display_path}")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File exceeds {max_bytes} bytes: {display_path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _stage_verified_p12(build_dir: Path, p12_bytes: bytes) -> tuple[int, str, str]:
    if not p12_bytes:
        raise ValueError("Canonical PKCS#12 keystore is empty")
    build_dfd = os.open(build_dir, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
    staged_leaf = f".signing-p12-{secrets.token_hex(16)}.p12"
    sfd = -1
    created = False
    try:
        bst = os.fstat(build_dfd)
        _check_owner(bst, build_dir)
        if os.name == "posix" and (stat.S_IMODE(bst.st_mode) & 0o077):
            raise ValueError(f"Insecure permissions {oct(stat.S_IMODE(bst.st_mode))} on {build_dir}")
        sfd = os.open(
            staged_leaf,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec,
            0o400,
            dir_fd=build_dfd,
        )
        created = True
        view = memoryview(p12_bytes)
        written = 0
        while written < len(view):
            n = os.write(sfd, view[written:])
            if n <= 0:
                raise OSError(f"Short write staging keystore in {build_dir}")
            written += n
        if os.name == "posix":
            os.fchmod(sfd, 0o400)
        os.fsync(sfd)
        os.close(sfd)
        sfd = -1
        out_dfd = build_dfd
        build_dfd = -1
        return out_dfd, staged_leaf, str(build_dir / staged_leaf)
    finally:
        orig_term = signal.signal(signal.SIGTERM, signal.SIG_IGN) if hasattr(signal, "SIGTERM") else None
        try:
            if sfd >= 0:
                os.close(sfd)
            if created and build_dfd >= 0:
                try:
                    os.unlink(staged_leaf, dir_fd=build_dfd)
                except FileNotFoundError:
                    pass
            if build_dfd >= 0:
                os.close(build_dfd)
        finally:
            if orig_term is not None:
                signal.signal(signal.SIGTERM, orig_term)


explicit_p12 = os.environ.get("SIGNING_P12_PATH", "")
explicit_pass = os.environ.get("SIGNING_KS_PASS", "")
ks_alias = os.environ.get("SIGNING_KS_ALIAS", "")
child_env = dict(os.environ)
staged_build_dfd = -1
staged_leaf_name = ""
prev_sigterm = None
jvm_args: list[str] = []

if explicit_p12 or explicit_pass:
    if not explicit_p12:
        print("[ERROR] SIGNING_P12_PATH is required when SIGNING_KS_PASS is set", file=sys.stderr)
        sys.exit(1)
    if not explicit_pass:
        print("[ERROR] SIGNING_KS_PASS is required when SIGNING_P12_PATH is set", file=sys.stderr)
        sys.exit(1)
    if ks_alias:
        stripped_alias = ks_alias.strip()
        if not stripped_alias or stripped_alias.startswith("-") or _has_ctl_or_nul(ks_alias):
            print("[ERROR] Invalid SIGNING_KS_ALIAS", file=sys.stderr)
            sys.exit(1)
        ks_alias = stripped_alias
    ks_path = explicit_p12
    if detect_jdk_major() >= 24:
        jvm_args.append("-J-enable-native-access=ALL-UNNAMED")
else:
    if ks_alias:
        print(
            "[ERROR] SIGNING_KS_ALIAS requires explicit SIGNING_P12_PATH and SIGNING_KS_PASS",
            file=sys.stderr,
        )
        sys.exit(1)
    if not canonical_dir_raw:
        print("[ERROR] SIGNING_P12_PATH is required (no absolute XDG_CONFIG_HOME or HOME available)", file=sys.stderr)
        sys.exit(1)
    canonical_dir = Path(canonical_dir_raw)
    canonical_p12 = canonical_dir / "chaos-control-release-signing.p12"
    canonical_meta = canonical_dir / "chaos-control-release-signing.json"
    try:
        try:
            dfd = _open_verified_canonical_dir(canonical_dir)
        except FileNotFoundError:
            print(
                f"[ERROR] SIGNING_P12_PATH is required (canonical signing files not found in {canonical_dir})",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            p12_missing = False
            meta_missing = False
            p12_err: Exception | None = None
            meta_err: Exception | None = None
            p12_bytes = b""
            meta_raw = b""
            try:
                p12_bytes = check_private_regular(
                    canonical_p12.name, dir_fd=dfd, display_path=canonical_p12, max_bytes=1024 * 1024
                )
            except FileNotFoundError as exc:
                p12_missing = True
                p12_err = exc
            except (OSError, ValueError) as exc:
                p12_err = exc
            try:
                meta_raw = check_private_regular(
                    canonical_meta.name, dir_fd=dfd, display_path=canonical_meta, max_bytes=65_536
                )
            except FileNotFoundError as exc:
                meta_missing = True
                meta_err = exc
            except (OSError, ValueError) as exc:
                meta_err = exc
            if p12_missing and meta_missing:
                print(
                    f"[ERROR] SIGNING_P12_PATH is required (canonical signing files not found in {canonical_dir})",
                    file=sys.stderr,
                )
                sys.exit(1)
            if p12_err is not None and not isinstance(p12_err, FileNotFoundError):
                raise p12_err
            if meta_err is not None and not isinstance(meta_err, FileNotFoundError):
                raise meta_err
            if p12_err is not None:
                raise p12_err
            if meta_err is not None:
                raise meta_err
        finally:
            os.close(dfd)
        meta = json.loads(
            meta_raw.decode("utf-8"),
            object_pairs_hook=_strict_pairs_hook,
            parse_constant=_reject_nonfinite,
        )
        if not isinstance(meta, dict):
            raise ValueError(f"Signing metadata must be a JSON object: {canonical_meta}")
        pwd = meta.get("keystore_password")
        if not isinstance(pwd, str) or not pwd or _has_ctl_or_nul(pwd):
            raise ValueError(f"Missing or invalid keystore_password in {canonical_meta}")
        if "key_alias" in meta and "alias" in meta:
            raise ValueError(f"Conflicting key_alias and alias keys in {canonical_meta}")
        alias_key = "key_alias" if "key_alias" in meta else ("alias" if "alias" in meta else "")
        if alias_key:
            meta_alias = meta[alias_key]
            if (
                not isinstance(meta_alias, str)
                or not meta_alias.strip()
                or meta_alias.strip().startswith("-")
                or _has_ctl_or_nul(meta_alias)
            ):
                raise ValueError(f"Invalid {alias_key} in {canonical_meta}")
            ks_alias = meta_alias.strip()
        # Detect JDK major BEFORE staging the keystore so SIGTERM during `java -version` never leaves a p12 copy.
        if detect_jdk_major() >= 24:
            # Android SDK apksigner wrapper strips "-J" and prepends a single "-", so "-J-enable-native-access=..."
            # becomes "--enable-native-access=ALL-UNNAMED" for the child JVM.
            jvm_args.append("-J-enable-native-access=ALL-UNNAMED")
        if hasattr(signal, "SIGTERM"):
            def _on_sigterm(_signum: int, _frame: object) -> None:
                raise SystemExit(143)
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
        staged_build_dfd, staged_leaf_name, ks_path = _stage_verified_p12(Path(build_dir_raw), p12_bytes)
        child_env["SIGNING_KS_PASS"] = pwd
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Canonical signing auto-load failed: {exc}", file=sys.stderr)
        sys.exit(1)

sign_cmd = [
    apksigner_bin,
    *jvm_args,
    "sign",
    "--ks",
    ks_path,
    "--ks-type",
    "PKCS12",
]
if ks_alias:
    sign_cmd.extend(["--ks-key-alias", ks_alias])
sign_cmd.extend([
    "--ks-pass",
    "env:SIGNING_KS_PASS",
    "--v1-signing-enabled",
    "false",
    "--v2-signing-enabled",
    "true",
    "--v3-signing-enabled",
    "true",
    "--out",
    out_apk,
    aligned_apk,
])
try:
    try:
        subprocess.run(sign_cmd, env=child_env, check=True)
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode or 1)
finally:
    if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if staged_build_dfd >= 0:
        try:
            if staged_leaf_name:
                os.unlink(staged_leaf_name, dir_fd=staged_build_dfd)
        except FileNotFoundError:
            pass
        finally:
            os.close(staged_build_dfd)
    if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, prev_sigterm)

# Verify with --min-sdk-version 24 so apksigner validates both v2 (API 24-27) and v3 (API 28+)
# signing blocks rather than skipping v2 at minSdkVersion=31; strip password env from verify child.
verify_env = {k: v for k, v in child_env.items() if k != "SIGNING_KS_PASS"}
verify_cmd = [
    apksigner_bin,
    *jvm_args,
    "verify",
    "--verbose",
    "--min-sdk-version",
    "24",
    out_apk,
]
try:
    subprocess.run(verify_cmd, env=verify_env, check=True)
except subprocess.CalledProcessError as exc:
    sys.exit(exc.returncode or 1)
# Remove stray v4 .idsig sidecar if apksigner emitted one next to out_apk.
idsig_path = Path(out_apk + ".idsig")
try:
    ist = os.lstat(idsig_path)
    if stat.S_ISREG(ist.st_mode):
        idsig_path.unlink(missing_ok=True)
except FileNotFoundError:
    pass
except OSError:
    pass
PY
echo "Built & verified: $OUT_APK ($(wc -c < "$OUT_APK") bytes)"
