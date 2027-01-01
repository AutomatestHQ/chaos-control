# Chaos Control - Standalone Signing, Multi-Device Sealing & Default Release Guide

Standalone, zero-secret operational manual for sealing, signing, verifying, and shipping **Chaos Control** (`org.automatest.chaoscontrol`) Android APKs (single-phone and multi-phone fleets), workstation/relay bundles, and zero-secret `xtool` iOS `.ipa` packages.

## 1. Non-Negotiable Release & Security Invariants

1. **Default Release-on-Change Rule:** Whenever new work merges to `main`, derive the commit-derived CalVer release (`4.<YYYYMMDD>.<INDEX>`), seal and sign updated Android APKs for **every enrolled mobile device** in the fleet plus the desktop/relay bundle, verify `apksigner` and `SHA256SUMS.txt`, hot-upgrade the workstation daemon/relay without disturbing active queue buses, and upload verified artifacts before archiving superseded builds.
2. **Commit-Derived CalVer & Invertible `versionCode`:**
   - Format: `4.<YYYYMMDD>.<INDEX>` (UTC committer date on non-shallow `--first-parent` `main`, 0-based `.0` index) resolved by `core/version_resolver.py` / `scripts/release/cc_version.py`.
   - Invertible 32-bit `versionCode = 4 * 100_000_000 + utc_days_since_2026_01_01 * 1_000 + INDEX`.
3. **Permanent External Signing Keystore (`CWE-798` / `CWE-214`):**
   - Store the `RSA-4096` PKCS#12 release keystore (`0600`) strictly outside git (for example, `~/.config/chaos-control/.secrets/chaos-control-release-signing.p12` + `0600` JSON/env config).
   - Reuse the exact same certificate across all upgrades so Android updates in place (`adb install -r`) while preserving hardware Keystore keys and `"ChaosControl-SealedDefaults-v3.1.1|"` in `ChaosConfigStore.java`.
   - Never commit sealed `SealedConfig.java`, non-empty `SealedPairingDefaults.java`, `.apk`, `.p12`, `.idsig`, or vault JSON files (`python3 scripts/ci/check_zero_pii.py`).

## 2. One-Time Release Keystore Creation (New Maintainers Only)

Skip this step when upgrading an existing fleet; always reuse your existing `0600` `.p12` keystore.

```bash
install -d -m 0700 "$HOME/.config/chaos-control/.secrets"
umask 077
KEY_PASS="$(openssl rand -base64 32)"
CH_PASS="$KEY_PASS" keytool -genkeypair -storetype PKCS12 \
  -keystore "$HOME/.config/chaos-control/.secrets/chaos-control-release-signing.p12" \
  -storepass:env CH_PASS -keypass:env CH_PASS \
  -alias chaoscontrol -keyalg RSA -keysize 4096 -validity 9125 \
  -dname "CN=Chaos Control Release, O=Automatest"
```

## 3. Sealing & Signing Per-Device Android APKs (Multi-Phone Fleet Parity)

In an isolated temporary worktree (`git worktree add --detach /tmp/wt-cc-rel origin/main`), stamp the derived CalVer version, inject each enrolled mobile device's `SealedConfig.java` (`SEALED_MODE = true`, owner ECDSA P-256 SPKI, relay SPKI pins, queue folder hash) and `SealedPairingDefaults.java` (`DEFAULT_DEVICE_NICKNAME`, `DEFAULT_DEVICE_SPKI_SHA256`, `DEFAULT_WS_URL`, `DEFAULT_SECRET_HEX`, `DEFAULT_E2EE_KEY_HEX`), build & sign one APK per enrolled mobile nickname (e.g., primary phone + secondary phone), and reset the worktree after each build:

```bash
# 1. Pre-release CI gates
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_provider_device_neutrality.py
python3 scripts/ci/check_single_approval_law.py
python3 scripts/ci/check_caliber_ui_theme.py

# 2. Stamp CalVer on the isolated release worktree
python3 scripts/release/bump_version.py --derive-from-git

# 3. Build & sign APK with permanent RSA-4096 PKCS#12 cert (zero argv passwords;
#    build-apk.sh also auto-loads ~/.config/chaos-control/.secrets/chaos-control-release-signing.json)
OUTPUT_APK_PATH="dist/chaos-control-<device>-v${CALVER}-${SHA8}.apk" \
SIGNING_P12_PATH="$HOME/.config/chaos-control/.secrets/chaos-control-release-signing.p12" \
SIGNING_KS_ALIAS="chaoscontrol" \
SIGNING_KS_PASS="$SIGNING_KS_PASS" \
  bash android-app/build-apk.sh
# Unsigned verification-only build (no keystore required):
# bash android-app/build-apk.sh --verify-only

apksigner verify --verbose --print-certs "dist/chaos-control-<device>-v${CALVER}-${SHA8}.apk"
rm -f dist/*.idsig
```

## 4. Building Deterministic Desktop/Relay Assets & Preserving Queue Transports

```bash
# Build unsealed deterministic tarballs + SHA256SUMS.txt
python3 scripts/release/build_v4_release_assets.py --out-dir dist/release

# Pre-seed enrolled multi-phone peers on the relay (optional 0600 JSON, zero secrets):
# CHAOS_NAMED_DEVICES_FILE=$HOME/.config/chaos-control/named-devices.json
```

When upgrading an active workstation relay (`chaos_control_relay.py`) and desktop daemon (`chaos_desktop_daemon.py`), preserve all existing `systemd --user` drop-ins (including any offline Drive Queue Bus drop-in and `0600` environment files), restart the user units cleanly, and verify `GET /health` and `GET /devices` report both the desktop node and all enrolled `named_devices`.
