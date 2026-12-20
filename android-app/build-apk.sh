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

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/tmp/android-sdk}}"
if [[ -n "${ANDROID_BUILD_TOOLS_DIR:-}" ]]; then
  BT_DIR="$ANDROID_BUILD_TOOLS_DIR"
  echo "[WARN] Using overridden ANDROID_BUILD_TOOLS_DIR=$BT_DIR (pinned default: build-tools/$PINNED_BUILD_TOOLS_VERSION)" >&2
else
  BT_DIR="$SDK_ROOT/build-tools/$PINNED_BUILD_TOOLS_VERSION"
fi

if [[ -n "${ANDROID_PLATFORM_JAR:-}" ]]; then
  PLAT_JAR="$ANDROID_PLATFORM_JAR"
  echo "[WARN] Using overridden ANDROID_PLATFORM_JAR=$PLAT_JAR (pinned default: platforms/$PINNED_PLATFORM_VERSION/android.jar)" >&2
else
  PLAT_JAR="$SDK_ROOT/platforms/$PINNED_PLATFORM_VERSION/android.jar"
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

echo "[1/6] Compiling IChaosBgService.aidl..."
"$BT_DIR/aidl" -I"$SCRIPT_DIR/src/main/aidl" -o"$BUILD_DIR/aidl-gen" \
  "$SCRIPT_DIR/src/main/aidl/org/automatest/chaoscontrol/IChaosBgService.aidl"

echo "[2/6] Compiling resources & linking base APK with aapt2..."
"$BT_DIR/aapt2" compile --dir "$SCRIPT_DIR/src/main/res" -o "$BUILD_DIR/res.zip"
"$BT_DIR/aapt2" link \
  -I "$PLAT_JAR" \
  --manifest "$SCRIPT_DIR/src/main/AndroidManifest.xml" \
  --java "$BUILD_DIR/gen" \
  --min-sdk-version 31 \
  --target-sdk-version 35 \
  -o "$BUILD_DIR/base.apk" \
  "$BUILD_DIR/res.zip"

echo "[3/6] Compiling Java sources (--release 17) against android.jar + Shizuku 13.1.5..."
SHIZUKU_CP="$VERIFIED_SHIZUKU_DIR/shizuku-api.jar:$VERIFIED_SHIZUKU_DIR/shizuku-provider.jar:$VERIFIED_SHIZUKU_DIR/shizuku-shared.jar:$VERIFIED_SHIZUKU_DIR/shizuku-aidl.jar"
JAVA_SOURCES=()
while IFS= read -r -d '' jf; do
  JAVA_SOURCES+=("$jf")
done < <(find "$SCRIPT_DIR/src/main/java" "$BUILD_DIR/gen" "$BUILD_DIR/aidl-gen" -name '*.java' -print0 | sort -z)
if [[ ${#JAVA_SOURCES[@]} -eq 0 ]]; then
  echo "[ERROR] No Java source files found to compile." >&2
  exit 1
fi
javac --release 17 -encoding UTF-8 -Xlint:-options \
  -cp "$PLAT_JAR:$SHIZUKU_CP" \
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
: "${SIGNING_P12_PATH:?SIGNING_P12_PATH is required}"
: "${SIGNING_KS_PASS:?SIGNING_KS_PASS is required}"
OUT_APK="${OUTPUT_APK_PATH:-$BUILD_DIR/chaos-control-v${APP_VERSION}.apk}"
ALIAS_ARGS=()
if [[ -n "${SIGNING_KS_ALIAS:-}" ]]; then
  ALIAS_ARGS=(--ks-key-alias "$SIGNING_KS_ALIAS")
fi
"$APKSIGNER_BIN" sign \
  --ks "$SIGNING_P12_PATH" \
  --ks-type PKCS12 \
  "${ALIAS_ARGS[@]}" \
  --ks-pass env:SIGNING_KS_PASS \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$OUT_APK" \
  "$BUILD_DIR/aligned.apk"

"$APKSIGNER_BIN" verify --verbose "$OUT_APK"
echo "Built & verified: $OUT_APK ($(wc -c < "$OUT_APK") bytes)"
