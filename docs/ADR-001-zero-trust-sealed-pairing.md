# ADR-001: ChaosControl v2.0.0 Zero-Trust E2EE (`ChaosEnvelope v2`) & Owner-Locked Sealed APK Architecture

- **Status**: Accepted
- **Date**: 2026-12-18
- **Owners**: Automatest Security & Mobile Systems Architecture (`AutomatestHQ/chaos-control`)

## 1. Context & Threat Model

ChaosControl executes background Android automation inside an isolated off-screen `VirtualDisplay` via a privileged Shizuku `UserService` (`uid 2000`) connected outbound over `wss://` to a cloud or workstation relay, optionally fed by a private cloud Drive task queue (`queue/` -> `results/`).

In `v1.x`, transport security relied on TLS + a shared `HMAC-SHA256` bearer secret (`CHAOS_CONTROL_SECRET`). Under a strict Zero-Trust adversary model, three structural risks had to be eliminated:

1. **Compromised Relay Host ("Honest-but-Curious" or Breached Cloud PaaS)**: If the cloud relay host or edge proxy is compromised, the relay operator must **neither** be able to decrypt phone UI trees/commands **nor** forge valid execution commands to the connected phone.
2. **Shared Folder / External Link Injection on Cloud Drive**: If a queue folder or task JSON is accidentally shared (`shared=true`, `anyoneWithLink`, domain/group permissions, or external collaborator roles), injected task files must be rejected fail-closed before payload download or execution.
3. **Unsealed Binary Redistribution & Repository PII Leakage (`CWE-798`, `CWE-214`)**: Git history and CI templates must contain zero personal emails, zero cloud Drive folder IDs, zero keystores, and zero live pins—while the owner must be able to build a persistent, zero-relogin signed APK locked exclusively to their own cryptographic identity in a single terminal command.

## 2. Decision

We introduce **ChaosControl v2.0.0 Zero-Trust Sealed Pairing**, comprising five defense-in-depth layers:

### Layer 1 — Owner Identity Vault & Partitioned Secrets (`0700` / `0600`)
`./chaos-control init-and-seal --owner-email <email>` materializes a `0700` local vault (`~/.chaos-control/secrets/`) with `0600` secret files:
- **Owner Signing Key (`owner_signing_key.pem` / `owner_signing_pub.spki.b64`)**: `ECDSA NIST P-256` keypair. The private signing key **never leaves the owner's workstation/agent vault** and is **never installed on the Android handset or relay**.
- **Owner Identity Lock (`owner_identity_lock.json`)**: `PBKDF2-HMAC-SHA256` (`210,000` iterations, 256-bit CSPRNG salt) over the normalized owner OIDC account identifier; zero raw email is stored on disk or compiled into the APK.
- **E2EE Master Secret (`owner_e2ee_master.key`) & Device `ECDH P-256` Keypair**: 256-bit CSPRNG master key (plus `P-256` ECDH device sealing keypair) shared only between the owner's task sealer and the handset—never given to the cloud relay.
- **Persistent `RSA-4096` Release Keystore (`android_release_keystore.p12`)**: Provisioned via `keytool -storepass:env CHAOS_KS_PASS` (zero secrets on `argv`, mitigating `CWE-214`) and signed with APK Signature Scheme `v2 + v3` (`v1` disabled) for zero-relogin in-place upgrades.

### Layer 2 — `ChaosEnvelope v2` (`ECDSA-P256+AES-256-GCM`, Encrypt-then-Sign)
Every sealed command or multi-step batch is wrapped in `ChaosEnvelope v2`:
1. A fresh 128-bit CSPRNG `nonce` and 96-bit `iv` are generated per envelope.
2. A unique per-envelope 256-bit `AES-256-GCM` key is derived via RFC 5869 `HKDF-SHA256(ikm=master_key, salt=nonce, info="ChaosEnvelope-v2-AES256GCM|" || task_id)`.
3. Canonical sorted JSON AAD binds `(v, alg, kid, owner_hash, session_id, task_id, issued_at_ms, expires_at_ms, seq, nonce_b64)`.
4. Task JSON is encrypted with `AES-256-GCM` (128-bit authentication tag) binding the canonical AAD.
5. A detached `ECDSA P-256` (`SHA256withECDSA` ASN.1 DER) signature is computed over a domain-separated, 32-bit big-endian length-prefixed transcript:
   `ChaosEnvelope-v2-SIG\0 || len(aad)||aad || len(iv)||iv || len(ciphertext)||ciphertext || len(tag)||tag`.

### Layer 3 — Fail-Closed 5-Stage Verification (`security/chaos_crypto.py` & `ChaosEnvelopeVerifier.java`)
Both Python and Android verifiers enforce strict fail-closed admission in order:
1. **Constant-Time Pin & Identity Check (`CWE-208`)**: `hmac.compare_digest` / `MessageDigest.isEqual` on `kid == SHA-256(OWNER_ECDSA_SPKI)` and `owner_hash == OWNER_SUB_PBKDF2_SHA256`, plus canonical AAD reconstruction match.
2. **Strict TTL & Clock-Skew Window**: Enforces `0 < expires_at_ms - issued_at_ms <= 300_000` (max 5 minutes), `now_ms <= expires_at_ms`, and `issued_at_ms <= now_ms + 30_000`.
3. **Pre-Decryption Signature Gate (Encrypt-then-Sign)**: Verifies `ECDSA P-256` signature **before** invoking `AES-GCM` or mutating replay state, preventing unauthenticated chosen-ciphertext attacks and replay-cache poisoning.
4. **Bounded Replay & Monotonic Sequence Guard**: Rejects any seen `nonce_b64` in a bounded ring buffer and enforces strictly increasing `seq` per `session_id`.
5. **Authenticated Decryption & Strict 12-Command Allowlist (`CWE-78`)**: Decrypts `AES-256-GCM` binding canonical AAD and validates every command against `{ping, start_bg, stop_bg, launch, deeplink, wait_ms, tree, tap, swipe, type, key, screenshot}`, rejecting any shell or unknown command.

On Android 12–17+, `SealedConfig.assertSealedOrThrow()` halts startup (`EX_CONFIG(78)`) if `SEALED_MODE == false` or any `REPLACE_WITH_*` template token remains, and `ChaosEnvelopeVerifier.ensureDeviceHardwareKey()` provisions hardware-backed `secp256r1` keys in `AndroidKeyStore` (`StrongBox` HSM with automatic `TEE` fallback).

### Layer 4 — Zero-Knowledge Blind Relay & Single-Owner Drive Firewall (`v1.2.0` Profile)
- **Blind Edge Pre-Admission (`OWNER_ECDSA_SPKI_B64`)**: The relay can verify the owner's public `ECDSA P-256` signature, canonical AAD, and TTL at the edge and drop forged/expired envelopes (`HTTP 403`) **without holding `owner_e2ee_master.key`**.
- **Single-Owner Drive Firewall (`verify_drive_file_single_owner`)**: Before downloading any Drive queue file, the relay inspects Drive v3 file metadata (`shared`, `ownedByMe`, `sharedWithMeTime`, `owners`, `permissions`) and rejects any file with `shared=True`, `anyone`/`anyoneWithLink`/`domain`/`group` grants, or external collaborator permissions.

### Layer 5 — Supply-Chain Pinning & Automated Pre-Packaging Self-Test
- Every `init-and-seal` invocation runs 6 mandatory positive/negative cryptographic checks (plus `javac --release 17` compilation verification of the generated `SealedConfig.java` inside a `0700` scratch directory) and aborts packaging if any check fails.
- `scripts/ci/check_zero_pii.py` enforces zero tracked secrets/emails/Drive IDs, `SEALED_MODE = false` in committed templates, and 40-character immutable commit SHA pinning on all GitHub Actions workflows.

## 3. Consequences

- **Zero Relay Trust Required**: Compromising the cloud relay host exposes zero plaintext commands and grants zero ability to forge phone actions.
- **100% Backward Compatibility**: Existing `v1.1.2` Render deployments and `11/11` relay tests continue operating uninterrupted while supporting transparent `ChaosEnvelope v2` upgrades.
- **One-Command Ergonomics**: Owners seal, test, and sign their private APK + generate their `0600` agent pairing setup card in a single terminal command without ever committing personal identifiers to Git.
