# ChaosControl v2.0.0 (by Automatest)

Zero-Trust, owner-locked Android 12–17+ background `VirtualDisplay` automation engine and blind E2EE cloud relay (`AutomatestHQ/chaos-control`), built for Gemini and terminal agents via Shizuku (`uid 2000`) over outbound TLS 1.3 WebSockets with `ChaosEnvelope v2` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`) end-to-end encryption.

## Architecture Overview

```text
+-----------------------------------+   Signed & Encrypted ChaosEnvelope v2   +--------------------------------------+
|    Owner Workstation / Gemini     | --------------------------------------> |     ChaosControl Blind Relay         |
|  - ./chaos-control init-and-seal  |   ECDSA-P256 + HKDF + AES-256-GCM       |  - relay-server/ (v1.1.2 / E2EE 1.2) |
|  - ./chaos-control seal-task      |   POST /rpc, /batch or Drive Queue Bus  |  - Edge ECDSA Verify (Zero AES Key!) |
|  - ~/.chaos-control/secrets (0700)|                                         |  - Single-Owner Drive Firewall       |
+-----------------------------------+                                         +-------------------+------------------+
                                                                                                  |
                                                                                Outbound WSS /ws  |  TLS 1.3 + Dual-Pin
                                                                                (RFC 6455)        |  SPKI + HMAC-SHA256
                                                                                                  |
                                                                              +-------------------v------------------+
                                                                              |  Sealed Owner-Locked APK (v2.0.0)    |
                                                                              |  org.automatest.chaoscontrol         |
                                                                              |  - SealedConfig (EX_CONFIG=78 lock)  |
                                                                              |  - ChaosEnvelopeVerifier (StrongBox) |
                                                                              |  - Shizuku uid-2000 VirtualDisplay   |
                                                                              +--------------------------------------+
```

ChaosControl keeps your physical phone screen (`Display 0`) completely untouched while apps execute inside an isolated off-screen Android `VirtualDisplay`. With **ChaosControl v2.0.0**, tasks are encrypted end-to-end and signed with your local `ECDSA P-256` private key before leaving your machine—even the cloud relay host cannot decrypt tasks or forge commands to your phone.

## Quick Start — Seal & Build Your Owner-Locked APK in One Command

```bash
./chaos-control init-and-seal \
  --owner-email you@example.com \
  --relay-url https://your-relay.example.com \
  --output dist/chaos-control-sealed.apk
```

What `init-and-seal` does automatically:
1. **Provisions Your `0700` Local Cryptographic Vault (`~/.chaos-control/secrets/`)**:
   - `owner_signing_key.pem` & `owner_signing_pub.spki.b64` (`ECDSA P-256` signing keypair; private key never leaves your workstation).
   - `owner_e2ee_master.key` (256-bit CSPRNG master key for per-envelope `HKDF-SHA256` -> `AES-256-GCM` encryption) + `owner_device_ecdh_key.pem` (`P-256` ECDH keypair).
   - `owner_identity_lock.json` (`PBKDF2-HMAC-SHA256`, `210,000` iterations, 256-bit salt — **zero raw email stored**).
   - `android_release_keystore.p12` (persistent `RSA-4096` release signing certificate via `keytool -storepass:env` with zero passwords on `argv` for zero-relogin upgrades).
2. **Runs 6 Automated Pre-Packaging Security Self-Tests**: Verifies valid `ChaosEnvelope v2` round-trip, rogue `ECDSA` key rejection, 1-bit ciphertext tamper rejection, replay nonce rejection, expired TTL rejection, and `CWE-78` `shell` command rejection—aborting the build immediately if any gate fails.
3. **Materializes & Signs in an Isolated Scratch Directory**: Injects `SealedConfig.java` (`SEALED_MODE = true`, zero placeholders, zero private keys) inside a `0700` temporary build tree—leaving your git checkout 100% clean—and emits the signed APK (or verified `--bundle-sealed-source` / `--verify-only` bundle when `$ANDROID_SDK_ROOT` is absent) plus `SHA256SUMS.txt`.
4. **Writes Your `0600` Gemini Pairing Card**: Emits `~/.chaos-control/gemini-setup-card.md` and `mobile_pairing_vault_v2.json` with a 3-step Quick Connect summary.

## Repository Layout

| Directory / File | Component | Description |
| :--- | :--- | :--- |
| `chaos-control` & `scripts/chaos_control.py` | One-Command Sealer CLI | Provisions `0700`/`0600` secrets, runs 6 security self-tests, builds owner-locked signed APKs/bundles, and seals `ChaosEnvelope v2` tasks. |
| `security/chaos_crypto.py` | Zero-Trust Crypto Engine | `ChaosEnvelope v2` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`), `PBKDF2-HMAC-SHA256` (210k), bounded replay cache, 12-cmd allowlist, with 3-tier `cryptography` / `openssl` / pure-Python stdlib support. |
| `android-app/` | Android Shizuku Agent (`v2.0.0`) | Zero-Gradle Android APK (`org.automatest.chaoscontrol`, `minSdk=31`, `targetSdk=35`) with `SealedConfig`, `ChaosEnvelopeVerifier` (`StrongBox` -> `TEE`), `ChaosRelayService`, and `ChaosBgUserService`. |
| `relay-server/` | Blind E2EE Cloud Relay (`v1.1.2` / `1.2.0`) | Pure-stdlib Python 3.11+ `asyncio` relay supporting `/ws`, `/healthz`, `/health`, `/rpc`, `/batch`, `/goal`, 90s idle `VirtualDisplay` watchdog, `verify_drive_file_single_owner`, and blind `OWNER_ECDSA_SPKI_B64` edge signature verification. |
| `cloudflare-worker/` | Edge Durable Object Relay | Serverless Cloudflare Worker + SQLite Durable Object (`ChaosControlRoom`) bridging `POST /rpc` and `GET /health` to `/ws`. |
| `gemini-client/` | HTTPS RPC Client CLI | Zero-dependency Python 3 CLI (`chaos_control_client.py`) for direct relay health and action dispatch. |
| `scripts/ci/check_zero_pii.py` | CWE-798 & SHA-Pin Gate | Blocks tracked keys/keystores/APKs, non-example emails, hardcoded Drive IDs, `SEALED_MODE = true` in templates, and unpinned GitHub Actions. |
| `docs/ADR-001-zero-trust-sealed-pairing.md` | Security Architecture ADR | Threat model, cryptographic wire format, and 5-layer Zero-Trust admission specification. |

## Cryptographic Admission Layers (`ChaosEnvelope v2`)

Every `ChaosEnvelope v2` task passes five fail-closed checks before touching `ChaosBgUserService`:
1. **Constant-Time Identity & SPKI Pin Check (`CWE-208`)**: `kid == SHA-256(OWNER_ECDSA_SPKI)` and `owner_hash == OWNER_SUB_PBKDF2_SHA256` via `hmac.compare_digest` / `MessageDigest.isEqual`, plus canonical AAD verification.
2. **Strict TTL & Clock-Skew Window**: `0 < expires_at_ms - issued_at_ms <= 300_000` (5 min max) and `issued_at_ms <= now_ms + 30_000`.
3. **Encrypt-then-Sign Pre-Decryption Gate**: Detached `ECDSA P-256` signature over length-prefixed `AAD + IV + ciphertext + tag` verified **before** AES-GCM decryption.
4. **Bounded Replay & Monotonic Sequence Guard**: Bounded nonce ring buffer + per-session monotonic `seq`.
5. **Authenticated `AES-256-GCM` Decryption & 12-Command Allowlist (`CWE-78`)**: Permits only `ping`, `start_bg`, `stop_bg`, `launch`, `deeplink`, `wait_ms`, `tree`, `tap`, `swipe`, `type`, `key`, and `screenshot`—rejecting any unknown or shell command.

## Verification & Test Suite

```bash
# 1. CWE-798 Zero-PII & 40-char GitHub Action SHA supply-chain gate
python3 scripts/ci/check_zero_pii.py

# 2. Relay v1.1.2 backward-compatibility & WebSocket fragmentation/watchdog suite (11 tests)
PYTHONPATH=.:relay-server python3 -m unittest discover -s relay-server/tests -v

# 3. ChaosControl v2.0.0 Zero-Trust E2EE, Blind Relay, Drive Firewall & Sealed Builder suite
PYTHONPATH=.:relay-server python3 -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Automatest. See [LICENSE](LICENSE).
