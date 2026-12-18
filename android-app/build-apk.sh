#!/usr/bin/env bash
# Deterministic zero-Gradle / pure-CLI Android API 35 APK builder for org.automatest.chaoscontrol (ChaosControl).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/tmp/android-sdk}}"
BT_DIR="$(ls -d "$SDK_ROOT"/build-tools/* | sort -V | tail -1)"
PLAT_JAR="$(ls "$SDK_ROOT"/platforms/android-*/android.jar | sort -V | tail -1)"
SHIZUKU_LIBS="${SHIZUKU_LIBS_DIR:-/tmp/shizuku-libs}"

BUILD_DIR="$SCRIPT_DIR/build"
python3 -c 'import pathlib, shutil, sys; p = pathlib.Path(sys.argv[1]); shutil.rmtree(p, ignore_errors=True)' "$BUILD_DIR"
mkdir -p "$BUILD_DIR/gen" "$BUILD_DIR/aidl-gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex"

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
SHIZUKU_CP="$SHIZUKU_LIBS/shizuku-api.jar:$SHIZUKU_LIBS/shizuku-provider.jar:$SHIZUKU_LIBS/shizuku-shared.jar:$SHIZUKU_LIBS/shizuku-aidl.jar"
javac --release 17 -encoding UTF-8 -Xlint:-options \
  -cp "$PLAT_JAR:$SHIZUKU_CP" \
  -d "$BUILD_DIR/classes" \
  $(find "$SCRIPT_DIR/src/main/java" "$BUILD_DIR/gen" "$BUILD_DIR/aidl-gen" -name '*.java')

echo "[4/6] Dexing bytecode + Shizuku runtime with d8 (--min-api 31)..."
"$BT_DIR/d8" --min-api 31 --lib "$PLAT_JAR" --output "$BUILD_DIR/dex" \
  $(find "$BUILD_DIR/classes" -name '*.class') \
  "$SHIZUKU_LIBS/shizuku-api.jar" \
  "$SHIZUKU_LIBS/shizuku-provider.jar" \
  "$SHIZUKU_LIBS/shizuku-shared.jar" \
  "$SHIZUKU_LIBS/shizuku-aidl.jar"

echo "[5/6] Packing uncompressed classes.dex (ZIP_STORED) and 4-byte zipalign..."
cp "$BUILD_DIR/base.apk" "$BUILD_DIR/unaligned.apk"
(cd "$BUILD_DIR/dex" && zip -q -X -0 "$BUILD_DIR/unaligned.apk" classes*.dex)
"$BT_DIR/zipalign" -f -p 4 "$BUILD_DIR/unaligned.apk" "$BUILD_DIR/aligned.apk"
"$BT_DIR/zipalign" -c -p 4 "$BUILD_DIR/aligned.apk"

echo "[6/6] Signing with RSA-4096 PKCS#12 release certificate (APK Signature Scheme v2 + v3)..."
: "${SIGNING_P12_PATH:?SIGNING_P12_PATH is required}"
: "${SIGNING_KS_PASS:?SIGNING_KS_PASS is required}"
OUT_APK="${OUTPUT_APK_PATH:-$BUILD_DIR/chaos-control-v2.0.0.apk}"
"$BT_DIR/apksigner" sign \
  --ks "$SIGNING_P12_PATH" \
  --ks-type PKCS12 \
  --ks-pass env:SIGNING_KS_PASS \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$OUT_APK" \
  "$BUILD_DIR/aligned.apk"

"$BT_DIR/apksigner" verify --verbose "$OUT_APK"
echo "Built & verified: $OUT_APK ($(wc -c < "$OUT_APK") bytes)"
