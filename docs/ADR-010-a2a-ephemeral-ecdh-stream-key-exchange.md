# ADR-010: Android-to-Android (A2A) Ephemeral ECDH-P256 + HKDF-SHA256 Stream Key Exchange

- **Status:** Accepted & Implemented
- **Date:** 2026-12-31
- **Tracking:** `AutomatestHQ/chaos-control#427` (BUG-04), `Related to AutomatestHQ/chaos-engine#1491`
- **Builds on:** ADR-001 (Zero-Trust Sealed Pairing), ADR-009 (N-Device Zero-Trust Fleet Mesh)

## Context

Secondary mobile devices enrolled via `seal-secondary-mobile` hold an isolated per-device `e2ee_master_key_hex` distinct from the primary mobile's `owner_e2ee_master.key` so compromise of one mobile vault does not expose another mobile's long-term master key.

Prior to this ADR, `ChaosRelayService` encrypted `stream.frame` payloads directly with the host's `e2ee_master_key`, and `LiveScreenMirrorActivity` decrypted them with the viewer's `e2ee_master_key`. That worked for `mobile <-> desktop` streams (because the owner desktop daemon holds the vault catalog for its paired mobiles), but caused deterministic `AEADBadTagException` / `GCM_AUTH_FAILED` (`[E2EEDecryptError]`) on Android-to-Android (`mobile-a <-> mobile-b`) mirroring across isolated mobile vaults.

## Decision

Introduce a **backward-compatible, mutually authenticated ephemeral ECDH-P256 + HKDF-SHA256 stream key exchange (`suite = "ecdh-p256-hkdf-sha256"`)** piggybacked as additive JSON fields on existing `stream.start` and `stream.status` messages, keeping the Blind Relay completely unchanged and oblivious to plaintext frames and session keys.

### Protocol Flow (Zero Breaking Schema Changes)

Both peers already share the pinned Owner CA public key (`owner_signing_pub.spki.b64`), possess a hardware-backed ECDSA P-256 device identity keypair (`getOrCreateDeviceStreamKeyPair()`), and auto-provision an owner-signed `PeerStreamCapabilityCert` on relay connect.

1. **Viewer Offer (`stream.start` + additive `e2ee_kex`):**
   - Viewer generates ephemeral ECDH P-256 keypair `(eph_v_priv, eph_v_spki_der)`, 16-byte CSPRNG `viewer_nonce`, and 16-byte random `session_id` (32 lowercase hex chars).
   - Viewer signs the canonical pipe-delimited offer transcript with its certified device ECDSA P-256 identity key:
     ```
     chaos-control-a2a-kex-offer-v1|<session_id>|<canonical_host_id>|<viewer_spki_sha256>|<sha256(viewer_eph_spki_der)>|<viewer_nonce_b64>
     ```
   - Viewer attaches `e2ee_kex = { v: 1, suite: "ecdh-p256-hkdf-sha256", session_id, viewer_eph_spki_b64, viewer_nonce_b64, viewer_sig_b64 }` to `stream.start` alongside existing `peer_stream_cert` and `stream_pop`.

2. **Host Verification & Response (`stream.status` + additive `payload.e2ee_kex_response`):**
   - If `e2ee_kex` is absent, Host falls back to legacy `e2ee_master_key` encryption (100% backward-compatible with older viewers).
   - If `e2ee_kex` is present, Host requires verified `peer_stream_cert + stream_pop` (`KEX_VIEWER_AUTH_REQUIRED` fail-closed otherwise), verifies `viewer_sig_b64` with the certified `stream_pop.viewer_device_spki_b64`, and verifies Host has a valid owner-signed `host_peer_cert` (`HOST_CERT_UNAVAILABLE` + async cert fetch if not yet cached).
   - Host generates ephemeral ECDH P-256 keypair `(eph_h_priv, eph_h_spki_der)` and 16-byte CSPRNG `host_nonce`, validates that `viewer_eph_spki` is a NIST P-256 (`secp256r1`) public key, computes `Z = ECDH(eph_h_priv, eph_v_pub)`, derives a 32-byte ephemeral AES-256-GCM session key:
     ```
     salt = SHA-256(viewer_nonce || host_nonce)
     info = "chaos-control-a2a-stream-v1|" + session_id + "|" + canonical_host_id + "|" + viewer_spki_sha256 + "|" + host_spki_sha256
     session_key = HKDF-SHA256(ikm=Z, salt=salt, info=info, length=32)
     ```
     and immediately zeroes `Z`.
   - Host signs the full mutual transcript with its certified device ECDSA P-256 identity key:
     ```
     chaos-control-a2a-kex-response-v1|<session_id>|<canonical_host_id>|<viewer_spki_sha256>|<host_spki_sha256>|<sha256(viewer_eph_spki_der)>|<sha256(host_eph_spki_der)>|<viewer_nonce_b64>|<host_nonce_b64>
     ```
   - Host embeds `e2ee_kex_response = { v: 1, suite: "ecdh-p256-hkdf-sha256", session_id, host_eph_spki_b64, host_nonce_b64, host_spki_b64, host_peer_cert, host_sig_b64 }` in `stream.status` (`payload.e2ee_kex_response`).

3. **Viewer Completion & Frame Encryption (`stream.frame`):**
   - Viewer verifies `e2ee_kex_response`: exact `session_id` match, valid owner-signed `host_peer_cert` against pinned `owner_signing_pub.spki.b64` (unexpired, non-revoked for both `viewer_device_spki_sha256` and optional `enrolled_device_spki_sha256`, `cert_epoch >= minStreamCertEpoch`), `sha256(host_spki_der) == host_peer_cert.viewer_device_spki_sha256`, canonical `dev-android-<id12>` device-ID match using `host_peer_cert.enrolled_device_spki_sha256` when present (falling back to `viewer_device_spki_sha256` for single-key certs) to block cross-device substitution, and valid `host_sig_b64` over the full mutual transcript.
   - Viewer computes identical `session_key` via `ECDH + HKDF-SHA256`, immediately zeroes `Z`, and discards the ephemeral private key.
   - Host encrypts every `stream.frame` with `AES-256-GCM(session_key, iv_12B, raw_jpeg, aad)` where:
     ```
     aad = "stream.frame|" + canonical_host_id + "|" + display_label + "|" + ts_ms + "|" + session_id
     ```
     and annotates the frame with `e2ee_key_mode = "ecdh-p256-hkdf-sha256"` and `e2ee_session_id = session_id`.
   - Viewer decrypts frames carrying `e2ee_key_mode = "ecdh-p256-hkdf-sha256"` strictly with the matching `session_key` (never falling back to `e2ee_master_key`). Frames without `e2ee_key_mode` continue using `e2ee_master_key` (preserving Desktop-host and legacy compatibility).
   - Both Host and Viewer zeroize `session_key` bytes on `stream.stop`, reconnect, activity `onStop`/`onDestroy`, or session replacement.

## Security Properties

- **Isolated Vault Integrity:** Long-term `e2ee_master_key` values are never shared across mobile devices.
- **Forward Secrecy:** Ephemeral ECDH P-256 keys are freshly generated per `stream.start` session and destroyed immediately after key derivation.
- **MITM & Relay Tampering Resistance:** Both ephemeral public keys, both nonces, `session_id`, and `canonical_host_id` are bound inside ECDSA P-256 signatures backed by owner-signed `PeerStreamCapabilityCert`s verified against the pinned Owner CA SPKI.
- **Cross-Device Substitution Resistance (Dual-Key Binding):** Real sealed Android builds hold two EC P-256 keys: an enrolled pairing key (`cfg.deviceSpkiSha256()`, used to derive `dev-android-<spki12>` in `device_hello`) and a hardware TEE stream key (`AndroidKeyStore` alias `KEYSTORE_ALIAS_DEVICE_EC`, certified in `viewer_device_spki_sha256`). When issuing a `PeerStreamCapabilityCert`, the owner desktop daemon signs the optional `enrolled_device_spki_sha256` claim binding both keys together under the Owner CA signature. Targeting `dev-android-<spki12>` enforces that the responding host's owner-certified `enrolled_device_spki_sha256` (or `viewer_device_spki_sha256` on single-key legacy certs) matches the targeted canonical Android device ID, while `host_spki_b64` must still match `viewer_device_spki_sha256`. Legacy nickname-only targets remain authenticated to the Owner CA fleet via `host_peer_cert`.
- **No Silent Per-Frame Downgrade:** Once an ephemeral ECDH session is established on a viewer, frames omitting `e2ee_key_mode` are rejected fail-closed (`KEX_SESSION_MISMATCH`) rather than falling back to `e2ee_master_key`.
- **Downgrade Safety:** If a malicious relay strips `e2ee_kex` between two isolated vaults, the host encrypts with Vault B's key and the viewer's AES-256-GCM decryption under Vault A's key fails closed with `GCM_AUTH_FAILED` (zero plaintext exposure).
- **Blind Relay Compatibility:** No plaintext secrets or frame bytes ever appear in `e2ee_kex` / `e2ee_kex_response`; both Python relay and Cloudflare Worker forward stream messages unchanged.

## Consequences

- Pure-JDK 17 `StreamE2eeKeyExchange.java` (zero `android.*` imports) and `security/chaos_crypto.py` share identical wire format and cross-language test vectors (both `cryptography` and `stdlib` backends).
- Older viewers and desktop hosts continue working with zero configuration or schema migration.
