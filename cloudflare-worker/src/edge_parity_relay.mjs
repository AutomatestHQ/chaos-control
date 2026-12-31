// SPDX-License-Identifier: Apache-2.0
/**
 * edge_parity_relay.mjs - Pure WebCrypto ESM Blind-E2EE Edge Parity Relay for Cloudflare Workers.
 *
 * Zero npm dependencies. Mirrors relay-server/chaos_control_relay.py canonical schemas:
 *   - GET  /, GET/HEAD /healthz (unauthenticated liveness probes)
 *   - GET  /health, /devices (`devices` array, `fleet`, `named_devices`, `subslot_device_id`,
 *     `device_spki_sha256`, commit-derived CalVer `relay_version`)
 *   - POST /devices/heartbeat, /devices/rename, /devices/disconnect, /campaign/register-lease
 *   - POST /goal -> fail-closed HTTP 403 LEGACY_GOAL_DISABLED
 *   - POST /rpc, /batch -> blind canonical-DER ECDSA-P256 verification + ADR-003 campaign_lease
 *     validation + replay protection (nonce + monotonic seq) + HTTP 409 AMBIGUOUS_DEVICE_TARGET
 *
 * Blind relay invariant: holds ZERO AES-256-GCM decryption keys.
 */

export const PROTOCOL_VERSION = "1.3.0";
export const BLIND_E2EE_PROFILE = "1.2.0";
export const ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM";
export const ENVELOPE_V3_VERSION = "3.0";

const SIG_DOMAIN_PREFIX_V3 = new TextEncoder().encode("ChaosEnvelope-v3-SIG\x00");
const CALVER_RE = /^[1-9]\d*\.\d{8}\.(?:0|[1-9]\d*)$/;
const SHA_RE = /^[0-9a-f]{7,40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const NICKNAME_RE = /^[a-z0-9][a-z0-9_-]{1,23}$/;
const SUBSLOT_RE = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const RESERVED_NICKNAMES = new Set(["mobile", "desktop", "android", "ios", "all", "any"]);
const VALID_CAMPAIGN_PHASES = new Set(["INVESTIGATE", "PLAN", "EXECUTE_SILENTLY", "VERIFY_AND_REPORT"]);
const REQUIRED_CAMPAIGN_LEASE_KEYS = [
  "campaign_id",
  "plan_digest_sha256",
  "steps_sha256",
  "issued_at_ms",
  "expires_at_ms",
  "wave_index",
  "max_waves",
  "max_approval_budget",
  "approvals_consumed",
  "mid_run_approval_policy",
  "post_run_approval_policy",
  "unexpected_policy",
];
const DEFAULT_MOBILE_CAPABILITIES = ["mobile_ui", "android_vd", "background_exec", "stream_viewer"];
const DEFAULT_DESKTOP_CAPABILITIES = ["desktop_ui", "background_exec", "stream_host"];

const MAX_ENVELOPE_TTL_MS = 300_000;
const MAX_CAMPAIGN_LEASE_TTL_MS = 900_000; // 15 min - exact parity with security/chaos_crypto.py
const MAX_FUTURE_SKEW_MS = 30_000;
const MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024;
const MAX_CIPHERTEXT_B64_LEN = 2_097_152;
const MAX_REPLAY_NONCES = 4096;
const MAX_SEQ_SESSIONS = 1024;
const MAX_MOBILE_SESSIONS = 64;
const MAX_ACTIVE_LEASES = 256;
const MAX_CAMPAIGN_ID_LEN = 128;
const DEFAULT_HEARTBEAT_TTL_MS = 90_000;
const P256_SPKI_PREFIX = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    bin += String.fromCharCode(...sub);
  }
  return btoa(bin);
}

function decodeStrictBase64(b64, label, { exactB64Len = null, maxB64Len = null } = {}) {
  if (typeof b64 !== "string" || !b64) {
    throw new Error(`ENVELOPE_MALFORMED: ${label} must be non-empty base64`);
  }
  if (exactB64Len !== null && b64.length !== exactB64Len) {
    throw new Error(`ENVELOPE_MALFORMED: ${label} length must equal ${exactB64Len}`);
  }
  if (maxB64Len !== null && b64.length > maxB64Len) {
    throw new Error(`ENVELOPE_MALFORMED: ${label} exceeds max length ${maxB64Len}`);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error(`ENVELOPE_MALFORMED: invalid base64 syntax for ${label}`);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  if (bytesToBase64(out) !== b64) {
    throw new Error(`ENVELOPE_MALFORMED: non-canonical base64 padding for ${label}`);
  }
  return out;
}

async function sha256Bytes(data) {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

function constantTimeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function constantTimeEqualString(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    sha256Bytes(enc.encode(String(a ?? ""))),
    sha256Bytes(enc.encode(String(b ?? ""))),
  ]);
  return constantTimeEqualBytes(da, db);
}

function requireSafeInt(value, name) {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Error(`ENVELOPE_MALFORMED: ${name} must be a safe integer`);
  }
  return value;
}

export function isValidCommitCalver(raw) {
  if (typeof raw !== "string") return false;
  const cleaned = raw.trim().replace(/^v/, "");
  if (cleaned === PROTOCOL_VERSION) return false;
  if (!CALVER_RE.test(cleaned)) return false;
  const [, datePart, idxPart] = cleaned.split(".");
  const y = Number(datePart.slice(0, 4));
  const m = Number(datePart.slice(4, 6));
  const d = Number(datePart.slice(6, 8));
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    return false;
  }
  const idx = Number(idxPart);
  return Number.isInteger(idx) && idx >= 0 && idx <= 999;
}

function resolveRelayVersion(env) {
  const rawVer = String(env?.CHAOS_RELAY_VERSION || "").trim().replace(/^v/, "");
  if (!isValidCommitCalver(rawVer)) {
    throw new Error(
      "CALVER_REQUIRED: CHAOS_RELAY_VERSION must be valid commit-derived CalVer (<MAJOR>.<YYYYMMDD>.<INDEX>)"
    );
  }
  const rawSha = String(env?.CHAOS_RELAY_COMMIT_SHA || "").trim().toLowerCase();
  if (!SHA_RE.test(rawSha)) {
    throw new Error("COMMIT_SHA_REQUIRED: CHAOS_RELAY_COMMIT_SHA must be 7..40 lowercase hex chars");
  }
  return { relayVersion: rawVer, relayCommitSha: rawSha };
}

function parseRevokedSpkis(env) {
  const raw = String(env?.CHAOS_REVOKED_SPKIS || "").trim();
  const out = new Set();
  if (!raw) return out;
  for (const tok of raw.split(",")) {
    const pin = tok.trim().toLowerCase();
    if (!pin) continue;
    if (!HEX64_RE.test(pin)) {
      throw new Error("CHAOS_REVOKED_SPKIS contains invalid non-64-hex SPKI pin");
    }
    out.add(pin);
  }
  return out;
}

function canonicalJsonStringify(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("ENVELOPE_MALFORMED: non-finite number forbidden in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJsonStringify(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canonicalJsonStringify(value[k]))
      .join(",") +
    "}"
  );
}

function asn1ReadTlv(buf, offset) {
  if (offset >= buf.length) throw new Error("SIGNATURE_INVALID: truncated ASN.1");
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error("SIGNATURE_INVALID: truncated ASN.1 length");
  const first = buf[pos];
  pos += 1;
  let len = 0;
  if ((first & 0x80) === 0) {
    len = first;
  } else {
    const nbytes = first & 0x7f;
    if (nbytes === 0 || nbytes > 2 || pos + nbytes > buf.length) {
      throw new Error("SIGNATURE_INVALID: invalid ASN.1 length");
    }
    if (buf[pos] === 0) {
      throw new Error("SIGNATURE_INVALID: non-canonical ASN.1 length");
    }
    for (let i = 0; i < nbytes; i += 1) {
      len = len * 256 + buf[pos + i];
    }
    if (len < 0x80) throw new Error("SIGNATURE_INVALID: overlong ASN.1 length");
    pos += nbytes;
  }
  if (len > buf.length - pos) throw new Error("SIGNATURE_INVALID: ASN.1 value exceeds buffer");
  return { tag, value: buf.subarray(pos, pos + len), next: pos + len };
}

function decodeDerIntTo32Bytes(buf, offset) {
  const { tag, value, next } = asn1ReadTlv(buf, offset);
  if (tag !== 0x02 || value.length === 0 || (value[0] & 0x80) !== 0) {
    throw new Error("SIGNATURE_INVALID: malformed DER INTEGER");
  }
  if (value.length > 1 && value[0] === 0x00 && (value[1] & 0x80) === 0) {
    throw new Error("SIGNATURE_INVALID: non-canonical DER INTEGER");
  }
  const stripped = value[0] === 0x00 ? value.subarray(1) : value;
  if (stripped.length === 0 || stripped.length > 32) {
    throw new Error("SIGNATURE_INVALID: ECDSA scalar width out of range");
  }
  let scalar = 0n;
  for (let i = 0; i < stripped.length; i += 1) {
    scalar = (scalar << 8n) | BigInt(stripped[i]);
  }
  if (scalar < 1n || scalar >= P256_ORDER) {
    throw new Error("SIGNATURE_INVALID: ECDSA scalar out of range");
  }
  const padded = new Uint8Array(32);
  padded.set(stripped, 32 - stripped.length);
  return { bytes: padded, next };
}

export function derEcdsaSigToP1363(sigBytes) {
  // Strict canonical ASN.1 DER ONLY (zero raw 64-byte P1363 bypass - parity with Python relay).
  const seq = asn1ReadTlv(sigBytes, 0);
  if (seq.tag !== 0x30 || seq.next !== sigBytes.length) {
    throw new Error("SIGNATURE_INVALID: malformed DER SEQUENCE");
  }
  const r = decodeDerIntTo32Bytes(seq.value, 0);
  const s = decodeDerIntTo32Bytes(seq.value, r.next);
  if (s.next !== seq.value.length) {
    throw new Error("SIGNATURE_INVALID: trailing bytes in DER signature");
  }
  const raw = new Uint8Array(64);
  raw.set(r.bytes, 0);
  raw.set(s.bytes, 32);
  return raw;
}

function buildSigTranscript(prefix, aad, iv, ciphertext, tag) {
  const items = [aad, iv, ciphertext, tag];
  let total = prefix.length;
  for (const item of items) {
    total += 4 + item.length;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  out.set(prefix, pos);
  pos += prefix.length;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  for (const item of items) {
    view.setUint32(pos, item.length, false);
    pos += 4;
    out.set(item, pos);
    pos += item.length;
  }
  return out;
}

async function validateCampaignLeaseHeader(rawLease, envPhase, { envStepsSha256 = "", nowMs = Date.now() } = {}) {
  if (!rawLease || typeof rawLease !== "object" || Array.isArray(rawLease)) {
    throw new Error("CAMPAIGN_LEASE_INVALID: campaign_lease must be a JSON object");
  }
  for (const k of REQUIRED_CAMPAIGN_LEASE_KEYS) {
    if (!(k in rawLease)) {
      throw new Error(`CAMPAIGN_LEASE_INVALID: missing required campaign_lease key '${k}'`);
    }
  }
  if ("schema_version" in rawLease && typeof rawLease.schema_version !== "string") {
    throw new Error("CAMPAIGN_LEASE_INVALID: schema_version must be a string");
  }
  if (typeof rawLease.campaign_id !== "string" || !rawLease.campaign_id.trim()) {
    throw new Error("CAMPAIGN_LEASE_INVALID: campaign_id is required");
  }
  const planDigest =
    typeof rawLease.plan_digest_sha256 === "string" ? rawLease.plan_digest_sha256.trim().toLowerCase() : "";
  if (!HEX64_RE.test(planDigest)) {
    throw new Error("CAMPAIGN_LEASE_INVALID: plan_digest_sha256 must be 64-char lowercase hex");
  }
  if (typeof rawLease.steps_sha256 !== "string") {
    throw new Error("CAMPAIGN_LEASE_INVALID: steps_sha256 must be a string");
  }
  const stepsSha = rawLease.steps_sha256.trim().toLowerCase();
  if (!HEX64_RE.test(stepsSha)) {
    throw new Error("CAMPAIGN_LEASE_INVALID: steps_sha256 must be 64-char lowercase hex");
  }
  if (envStepsSha256 && !(await constantTimeEqualString(envStepsSha256.trim().toLowerCase(), stepsSha))) {
    throw new Error("STEPS_DIGEST_MISMATCH: campaign_lease.steps_sha256 does not match envelope steps_sha256");
  }
  const issuedAtMs = requireSafeInt(rawLease.issued_at_ms, "campaign_lease.issued_at_ms");
  const expiresAtMs = requireSafeInt(rawLease.expires_at_ms, "campaign_lease.expires_at_ms");
  const waveIndex = requireSafeInt(rawLease.wave_index, "campaign_lease.wave_index");
  const maxWaves = requireSafeInt(rawLease.max_waves, "campaign_lease.max_waves");
  const maxBudget = requireSafeInt(rawLease.max_approval_budget, "campaign_lease.max_approval_budget");
  const consumed = requireSafeInt(rawLease.approvals_consumed, "campaign_lease.approvals_consumed");
  if (maxBudget !== 1) {
    throw new Error(`APPROVAL_BUDGET_EXCEEDED: max_approval_budget must equal 1, got ${maxBudget}`);
  }
  if (envPhase === "INVESTIGATE") {
    throw new Error("CAMPAIGN_LEASE_INVALID: Phase 0 INVESTIGATE cannot hold a CampaignApprovalLease");
  }
  if (consumed !== 1) {
    throw new Error("UNLEASED_MUTATION_FORBIDDEN: CampaignApprovalLease requires approvals_consumed == 1");
  }
  if (rawLease.mid_run_approval_policy !== "FORBIDDEN") {
    throw new Error("APPROVAL_BUDGET_EXCEEDED: mid_run_approval_policy must be FORBIDDEN");
  }
  if (rawLease.post_run_approval_policy !== "FORBIDDEN") {
    throw new Error("APPROVAL_BUDGET_EXCEEDED: post_run_approval_policy must be FORBIDDEN");
  }
  if (rawLease.unexpected_policy !== "SKIP_AND_DEFER_TO_END_REPORT") {
    throw new Error("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT");
  }
  if (maxWaves < 1 || maxWaves > 64) {
    throw new Error(`CAMPAIGN_LEASE_INVALID: max_waves (${maxWaves}) out of [1, 64]`);
  }
  if (waveIndex < 0 || waveIndex >= maxWaves) {
    throw new Error(`CAMPAIGN_LEASE_INVALID: wave_index (${waveIndex}) out of [0, ${maxWaves})`);
  }
  if (issuedAtMs < 0) {
    throw new Error("TTL_WINDOW_INVALID: CampaignApprovalLease issued_at_ms must be >= 0");
  }
  const ttl = expiresAtMs - issuedAtMs;
  if (ttl <= 0 || ttl > MAX_CAMPAIGN_LEASE_TTL_MS) {
    throw new Error(`TTL_WINDOW_INVALID: CampaignApprovalLease TTL ${ttl}ms outside (0, ${MAX_CAMPAIGN_LEASE_TTL_MS}]ms`);
  }
  if (nowMs > expiresAtMs) {
    throw new Error("TTL_EXPIRED: CampaignApprovalLease has expired");
  }
  if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
    throw new Error("CLOCK_SKEW_EXCEEDED: CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound");
  }
  return expiresAtMs;
}

export async function verifyBlindEnvelopeAtEdge(
  envelope,
  { ownerPubSpkiB64 = "", expectedOwnerHash = "", nowMs = Date.now(), revokedSpkis = new Set() } = {}
) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("ENVELOPE_MALFORMED: envelope must be a JSON object");
  }
  const spkiStr = String(ownerPubSpkiB64 || "").trim();
  if (!spkiStr) {
    throw new Error("OWNER_SPKI_REQUIRED: edge verification requires pinned owner SPKI");
  }
  const spkiDer = decodeStrictBase64(spkiStr, "owner_pub_spki_b64", { exactB64Len: 124 });
  if (spkiDer.length !== 91 || spkiDer[26] !== 0x04) {
    throw new Error("SPKI_INVALID: expected 91-byte uncompressed NIST P-256 SPKI DER");
  }
  for (let i = 0; i < P256_SPKI_PREFIX.length; i += 1) {
    if (spkiDer[i] !== P256_SPKI_PREFIX[i]) {
      throw new Error("SPKI_INVALID: SPKI prefix mismatch");
    }
  }
  const expectedKid = await sha256Hex(spkiDer);

  const v = envelope.v;
  const rawVer = "version" in envelope ? envelope.version : ENVELOPE_V3_VERSION;
  const alg = envelope.alg;
  if (v !== 3 || rawVer !== ENVELOPE_V3_VERSION || alg !== ENVELOPE_ALG) {
    throw new Error(`ALG_UNSUPPORTED: unsupported v3 envelope v=${String(v)} alg=${String(alg)}`);
  }

  const gotKid = typeof envelope.kid === "string" ? envelope.kid.trim().toLowerCase() : "";
  if (!gotKid || !(await constantTimeEqualString(expectedKid, gotKid))) {
    throw new Error("KID_MISMATCH: envelope key ID does not match pinned owner SPKI");
  }

  let gotOwnerHash = "";
  if ("owner_hash" in envelope) {
    if (typeof envelope.owner_hash !== "string") {
      throw new Error("ENVELOPE_MALFORMED: owner_hash must be a string");
    }
    gotOwnerHash = envelope.owner_hash.trim().toLowerCase();
  }
  if (expectedOwnerHash) {
    const expOh = expectedOwnerHash.trim().toLowerCase();
    if (!gotOwnerHash || !(await constantTimeEqualString(expOh, gotOwnerHash))) {
      throw new Error("OWNER_HASH_MISMATCH: owner identity digest mismatch");
    }
  }

  const issuedAtMs = requireSafeInt(envelope.issued_at_ms, "issued_at_ms");
  const expiresAtMs = requireSafeInt(envelope.expires_at_ms, "expires_at_ms");
  const seq = requireSafeInt(envelope.seq, "seq");
  if (issuedAtMs < 0 || seq < 0) {
    throw new Error("ENVELOPE_MALFORMED: issued_at_ms and seq must be non-negative");
  }
  if (typeof envelope.task_id !== "string") {
    throw new Error("ENVELOPE_MALFORMED: task_id must be a string");
  }
  const taskId = envelope.task_id.trim();
  let sessionId = "default";
  if ("session_id" in envelope) {
    if (typeof envelope.session_id !== "string") {
      throw new Error("ENVELOPE_MALFORMED: session_id must be a string");
    }
    sessionId = envelope.session_id.trim();
  }
  if (
    typeof envelope.target_nickname !== "string" ||
    typeof envelope.target_slot !== "string" ||
    typeof envelope.target_device_spki_sha256 !== "string" ||
    typeof envelope.steps_sha256 !== "string"
  ) {
    throw new Error("ENVELOPE_MALFORMED: v3 routing and digest fields must be strings");
  }
  const targetNickname = envelope.target_nickname.trim().toLowerCase();
  const targetSlot = envelope.target_slot.trim().toLowerCase();
  const targetDeviceSpki = envelope.target_device_spki_sha256.trim().toLowerCase();
  const stepsSha256 = envelope.steps_sha256.trim().toLowerCase();
  const batchPreauthorized = envelope.batch_preauthorized;

  if (
    !taskId ||
    !sessionId ||
    !targetNickname ||
    (targetSlot !== "mobile" && targetSlot !== "desktop") ||
    !HEX64_RE.test(targetDeviceSpki) ||
    !HEX64_RE.test(stepsSha256) ||
    typeof batchPreauthorized !== "boolean"
  ) {
    throw new Error("ENVELOPE_MALFORMED: invalid v3 routing, digest, or batch_preauthorized field");
  }

  if (revokedSpkis.has(targetDeviceSpki)) {
    throw new Error("DEVICE_SPKI_REVOKED: target device SPKI has been revoked");
  }

  let envPhase = null;
  if (envelope.phase !== undefined && envelope.phase !== null) {
    if (typeof envelope.phase !== "string") {
      throw new Error("ENVELOPE_MALFORMED: envelope phase must be a string");
    }
    envPhase = envelope.phase.trim().toUpperCase();
    if (!VALID_CAMPAIGN_PHASES.has(envPhase)) {
      throw new Error(`ENVELOPE_MALFORMED: invalid envelope phase '${envelope.phase}'`);
    }
  }

  const rawCampaignLease = envelope.campaign_lease;
  let leaseExpiresAtMs = null;
  if (rawCampaignLease !== undefined && rawCampaignLease !== null) {
    leaseExpiresAtMs = await validateCampaignLeaseHeader(rawCampaignLease, envPhase || "EXECUTE_SILENTLY", {
      envStepsSha256: stepsSha256,
      nowMs,
    });
  }

  const ttl = expiresAtMs - issuedAtMs;
  const ttlBound = rawCampaignLease !== undefined && rawCampaignLease !== null ? MAX_CAMPAIGN_LEASE_TTL_MS : MAX_ENVELOPE_TTL_MS;
  if (ttl <= 0 || ttl > ttlBound) {
    throw new Error("TTL_WINDOW_INVALID: envelope TTL outside allowed window");
  }
  if (leaseExpiresAtMs !== null && expiresAtMs > leaseExpiresAtMs) {
    throw new Error("TTL_WINDOW_INVALID: envelope expires_at_ms exceeds CampaignApprovalLease expires_at_ms");
  }
  if (nowMs > expiresAtMs) {
    throw new Error("TTL_EXPIRED: envelope has expired");
  }
  if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
    throw new Error("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future skew bound");
  }

  const nonceBytes = decodeStrictBase64(envelope.nonce_b64, "nonce_b64", { maxB64Len: 256 });
  const ivBytes = decodeStrictBase64(envelope.iv_b64, "iv_b64", { exactB64Len: 16 });
  const tagBytes = decodeStrictBase64(envelope.tag_b64, "tag_b64", { exactB64Len: 24 });
  const aadBytes = decodeStrictBase64(envelope.aad_b64, "aad_b64", { maxB64Len: 16_384 });
  const ciphertextBytes = decodeStrictBase64(envelope.ciphertext_b64, "ciphertext_b64", {
    maxB64Len: MAX_CIPHERTEXT_B64_LEN,
  });
  const sigBytes = decodeStrictBase64(envelope.sig_b64, "sig_b64", { maxB64Len: 128 });

  if (nonceBytes.length < 16 || ivBytes.length !== 12 || tagBytes.length !== 16) {
    throw new Error("ENVELOPE_MALFORMED: invalid nonce, IV, or tag length");
  }

  const aadObj = {
    alg: ENVELOPE_ALG,
    batch_preauthorized: batchPreauthorized,
    expires_at_ms: expiresAtMs,
    issued_at_ms: issuedAtMs,
    kid: gotKid,
    nonce_b64: envelope.nonce_b64,
    owner_hash: gotOwnerHash,
    seq,
    session_id: sessionId,
    steps_sha256: stepsSha256,
    target_device_spki_sha256: targetDeviceSpki,
    target_nickname: targetNickname,
    target_slot: targetSlot,
    task_id: taskId,
    v: 3,
  };
  if (envPhase !== null) {
    aadObj.phase = envPhase;
  }
  if (rawCampaignLease !== undefined && rawCampaignLease !== null) {
    aadObj.campaign_lease = rawCampaignLease;
  }

  const expectedAad = new TextEncoder().encode(canonicalJsonStringify(aadObj));
  if (!constantTimeEqualBytes(expectedAad, aadBytes)) {
    throw new Error("AAD_TAMPERED: v3 envelope header fields do not match canonical AAD");
  }

  const p1363Sig = derEcdsaSigToP1363(sigBytes);
  const transcript = buildSigTranscript(SIG_DOMAIN_PREFIX_V3, aadBytes, ivBytes, ciphertextBytes, tagBytes);
  const cryptoKey = await crypto.subtle.importKey(
    "spki",
    spkiDer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    cryptoKey,
    p1363Sig,
    transcript
  );
  if (!valid) {
    throw new Error("SIGNATURE_INVALID: ECDSA P-256 signature verification failed");
  }

  const out = {
    verified: true,
    v: 3,
    kid: gotKid,
    task_id: taskId,
    session_id: sessionId,
    nonce_b64: envelope.nonce_b64,
    expires_at_ms: expiresAtMs,
    target_nickname: targetNickname,
    target_slot: targetSlot,
    target_device_spki_sha256: targetDeviceSpki,
    batch_preauthorized: batchPreauthorized,
    steps_sha256: stepsSha256,
    seq,
  };
  if (envPhase !== null) {
    out.phase = envPhase;
  }
  if (rawCampaignLease && typeof rawCampaignLease === "object") {
    out.campaign_lease = rawCampaignLease;
  }
  return out;
}

export class ChaosEdgeParityState {
  constructor() {
    this.mobileSessions = new Map();
    this.primaryMobileNickname = "phone";
    this.heartbeatTtlMs = DEFAULT_HEARTBEAT_TTL_MS;
    this.desktop = {
      slot: "desktop",
      nickname: "",
      device_id: "",
      platform: "",
      enrolled: false,
      online: false,
      disconnected_by_user: false,
      last_seen_ms: 0,
      device_spki_sha256: "",
    };
    // Keyed strictly by campaign_id to prevent cross-device campaign_id reuse.
    this.leases = new Map();
    this.consumedNonces = new Map();
    this.lastSeqBySession = new Map();
    this.routedLog = [];
  }

  toShardedRecords() {
    // Shard state across bounded keys (< 64 KiB each, well under DO's 128 KiB single-value cap).
    const records = {
      meta: {
        primaryMobileNickname: this.primaryMobileNickname,
        mobileSessions: Array.from(this.mobileSessions.entries()),
        desktop: { ...this.desktop },
        leases: Array.from(this.leases.entries()),
        lastSeqBySession: Array.from(this.lastSeqBySession.entries()),
      },
    };
    const buckets = Array.from({ length: 16 }, () => []);
    for (const [k, exp] of this.consumedNonces.entries()) {
      const idx = parseInt(k.slice(0, 1), 16) & 0x0f;
      buckets[Number.isNaN(idx) ? 0 : idx].push([k, exp]);
    }
    for (let i = 0; i < 16; i += 1) {
      records[`nonces_${i}`] = buckets[i];
    }
    return records;
  }

  hydrateFromShardedRecords(records) {
    if (!records || typeof records !== "object") return;
    const meta = records.meta;
    if (meta && typeof meta === "object") {
      if (typeof meta.primaryMobileNickname === "string" && meta.primaryMobileNickname) {
        this.primaryMobileNickname = meta.primaryMobileNickname;
      }
      if (Array.isArray(meta.mobileSessions)) {
        this.mobileSessions = new Map(meta.mobileSessions);
      }
      if (meta.desktop && typeof meta.desktop === "object") {
        this.desktop = { ...this.desktop, ...meta.desktop };
      }
      if (Array.isArray(meta.leases)) {
        this.leases = new Map(meta.leases);
      }
      if (Array.isArray(meta.lastSeqBySession)) {
        this.lastSeqBySession = new Map(meta.lastSeqBySession);
      }
    }
    const nonces = new Map();
    for (let i = 0; i < 16; i += 1) {
      const b = records[`nonces_${i}`];
      if (Array.isArray(b)) {
        for (const [k, exp] of b) {
          nonces.set(k, exp);
        }
      }
    }
    this.consumedNonces = nonces;
  }

  snapshotClone() {
    return structuredClone(this.toShardedRecords());
  }

  _pruneExpiredLeases(nowMs) {
    for (const [k, lease] of this.leases.entries()) {
      if ((lease.registered_at_ms || 0) + MAX_CAMPAIGN_LEASE_TTL_MS <= nowMs) {
        this.leases.delete(k);
      }
    }
  }

  _pruneExpiredNonces(nowMs) {
    for (const [k, exp] of this.consumedNonces.entries()) {
      if (exp <= nowMs) {
        this.consumedNonces.delete(k);
      }
    }
  }

  async checkReplay(edgeVerified, nowMs) {
    this._pruneExpiredNonces(nowMs);
    // Key by immutable target_device_spki_sha256 (never mutable target_nickname)
    // and compact SHA-256 digest so DO shard entries stay strictly bounded.
    const nonceKey = await sha256Hex(
      new TextEncoder().encode(
        `${edgeVerified.target_device_spki_sha256}\x00${edgeVerified.session_id}\x00${edgeVerified.nonce_b64}`
      )
    );
    if (this.consumedNonces.has(nonceKey)) {
      return { ok: false, error_code: "REPLAY_DETECTED", error: "Envelope nonce already consumed" };
    }
    const seqKey = await sha256Hex(
      new TextEncoder().encode(`${edgeVerified.target_device_spki_sha256}\x00${edgeVerified.session_id}`)
    );
    const prevSeq = this.lastSeqBySession.get(seqKey);
    if (prevSeq !== undefined && edgeVerified.seq <= prevSeq) {
      return {
        ok: false,
        error_code: "REPLAY_DETECTED",
        error: `Envelope seq ${edgeVerified.seq} is not greater than last accepted seq ${prevSeq}`,
      };
    }
    if (this.consumedNonces.size >= MAX_REPLAY_NONCES) {
      return {
        ok: false,
        error_code: "ERR_STREAM_REPLAY_CACHE_FULL",
        error: "Replay protection nonce cache full (fail-closed)",
      };
    }
    return { ok: true, nonceKey, seqKey };
  }

  commitReplay(nonceKey, seqKey, edgeVerified) {
    this.consumedNonces.set(nonceKey, edgeVerified.expires_at_ms);
    this.lastSeqBySession.set(seqKey, edgeVerified.seq);
    if (this.lastSeqBySession.size > MAX_SEQ_SESSIONS) {
      const oldest = this.lastSeqBySession.keys().next().value;
      if (oldest !== undefined) this.lastSeqBySession.delete(oldest);
    }
  }

  _isLiveSession(sess, nowMs = Date.now()) {
    if (!sess || !sess.online || sess.disconnected_by_user) {
      return false;
    }
    const lastSeen = Number(sess.last_seen_ms || 0);
    if (!(lastSeen > 0)) {
      return false;
    }
    const ttl = Number.isFinite(this.heartbeatTtlMs) && this.heartbeatTtlMs > 0
      ? this.heartbeatTtlMs
      : DEFAULT_HEARTBEAT_TTL_MS;
    return (nowMs - lastSeen) <= ttl;
  }

  _activeMobileSessions(nowMs = Date.now()) {
    const out = [];
    for (const sess of this.mobileSessions.values()) {
      if (this._isLiveSession(sess, nowMs)) {
        out.push(sess);
      }
    }
    out.sort((a, b) => a.nickname.localeCompare(b.nickname));
    return out;
  }

  resolveDeviceTarget(body, { useNicknameFallback = false } = {}) {
    const reqDevId = String(body?.device_id || "").trim();
    const reqTargetNick = String(
      body?.target_nickname || (useNicknameFallback ? body?.nickname : "") || ""
    ).trim().toLowerCase();
    const rawSlot = body?.slot !== undefined && body?.slot !== null
      ? String(body.slot).trim().toLowerCase()
      : "";
    if (rawSlot && rawSlot !== "mobile" && rawSlot !== "desktop") {
      return { error: "INVALID_SLOT", status: 400 };
    }

    if (reqDevId) {
      const devLower = reqDevId.toLowerCase();
      let parsedSlot = "";
      let parsedNick = "";
      for (const [prefix, sname] of [
        ["slot:mobile:", "mobile"],
        ["mobile:", "mobile"],
        ["slot:desktop:", "desktop"],
        ["desktop:", "desktop"],
      ]) {
        if (devLower.startsWith(prefix)) {
          parsedSlot = sname;
          parsedNick = devLower.slice(prefix.length).trim();
          break;
        }
      }
      if (parsedSlot && rawSlot && parsedSlot !== rawSlot) {
        return null;
      }
      if (!rawSlot || rawSlot === "mobile") {
        for (const [nick, sess] of this.mobileSessions.entries()) {
          const spki = String(sess.device_spki_sha256 || "").trim().toLowerCase();
          const plat = String(sess.platform || "android").trim().toLowerCase();
          const spkiMatch = Boolean(
            HEX64_RE.test(spki) &&
            (reqDevId === `dev-${plat}-${spki.slice(0, 12)}` || reqDevId === `dev-android-${spki.slice(0, 12)}`)
          );
          if (
            (parsedSlot === "mobile" && parsedNick && nick === parsedNick) ||
            (sess.device_id && sess.device_id === reqDevId) ||
            (sess.subslot_device_id && sess.subslot_device_id === reqDevId) ||
            spkiMatch ||
            nick === devLower
          ) {
            return { slot: "mobile", nickname: nick, session: sess };
          }
        }
      }
      if ((!rawSlot || rawSlot === "desktop") && this.desktop.enrolled) {
        const dNick = String(this.desktop.nickname || "").trim().toLowerCase();
        const dSpki = String(this.desktop.device_spki_sha256 || "").trim().toLowerCase();
        const dPlat = String(this.desktop.platform || "linux").trim().toLowerCase();
        const dSpkiMatch = Boolean(
          HEX64_RE.test(dSpki) && reqDevId === `dev-${dPlat}-${dSpki.slice(0, 12)}`
        );
        if (
          (parsedSlot === "desktop" && parsedNick && dNick === parsedNick) ||
          (this.desktop.device_id && this.desktop.device_id === reqDevId) ||
          dSpkiMatch ||
          (dNick && dNick === devLower)
        ) {
          return { slot: "desktop", nickname: dNick, session: this.desktop };
        }
      }
      return null;
    }

    if (reqTargetNick) {
      if (!rawSlot || rawSlot === "mobile") {
        const mob = this.mobileSessions.get(reqTargetNick);
        if (mob) {
          return { slot: "mobile", nickname: reqTargetNick, session: mob };
        }
      }
      if ((!rawSlot || rawSlot === "desktop") && this.desktop.enrolled) {
        const dNick = String(this.desktop.nickname || "").trim().toLowerCase();
        if (dNick === reqTargetNick) {
          return { slot: "desktop", nickname: dNick, session: this.desktop };
        }
      }
      return null;
    }

    if (rawSlot === "mobile") {
      const mob = this.mobileSessions.get(this.primaryMobileNickname);
      if (mob) {
        return { slot: "mobile", nickname: this.primaryMobileNickname, session: mob };
      }
      return null;
    }
    if (rawSlot === "desktop" && this.desktop.enrolled) {
      return {
        slot: "desktop",
        nickname: String(this.desktop.nickname || "desktop").trim().toLowerCase(),
        session: this.desktop,
      };
    }
    return null;
  }

  snapshotNamedMobileDevices(nowMs = Date.now()) {
    return Array.from(this.mobileSessions.values())
      .sort((a, b) => a.nickname.localeCompare(b.nickname))
      .map((s) => {
        const live = this._isLiveSession(s, nowMs);
        return {
          nickname: s.nickname,
          device_id: s.device_id,
          subslot_device_id: s.subslot_device_id,
          device_spki_sha256: s.device_spki_sha256,
          platform: s.platform,
          device_profile: s.device_profile,
          online: live,
          ws_connected: live,
          disconnected_by_user: Boolean(s.disconnected_by_user),
          bg_display_active: Boolean(live && s.bg_display_active),
          disconnect_epoch: s.disconnect_epoch,
          takeover_epoch: s.takeover_epoch,
          last_seen_ms: s.last_seen_ms,
        };
      });
  }

  snapshotDevices(nowMs = Date.now()) {
    const prim = this.mobileSessions.get(this.primaryMobileNickname);
    const mobOnline = this._isLiveSession(prim, nowMs);
    const mobDisc = Boolean(prim?.disconnected_by_user);
    const mobPlat = prim?.platform || "android";
    const mobEntry = {
      slot: "mobile",
      nickname: prim?.nickname || this.primaryMobileNickname,
      platform: mobPlat,
      paired: true,
      status: mobOnline ? "online" : (mobDisc ? "disconnected" : "offline"),
      online: mobOnline,
      ws_connected: mobOnline,
      last_seen_ms: prim?.last_seen_ms || 0,
      disconnected_by_user: mobDisc,
      device_id: prim?.device_id || "",
      capabilities: [...DEFAULT_MOBILE_CAPABILITIES],
      readiness: { platform: mobPlat, background_ready: mobOnline, guide_ready: true },
    };
    if (prim?.subslot_device_id) {
      mobEntry.subslot_device_id = prim.subslot_device_id;
    }
    if (prim?.device_spki_sha256) {
      mobEntry.device_spki_sha256 = prim.device_spki_sha256;
    }

    const desk = this.desktop;
    const deskOnline = desk.enrolled ? this._isLiveSession(desk, nowMs) : false;
    const deskEntry = !desk.enrolled
      ? {
          slot: "desktop",
          nickname: desk.nickname || "",
          platform: desk.platform || "",
          paired: false,
          status: "unpaired",
          online: false,
          ws_connected: false,
          last_seen_ms: 0,
          disconnected_by_user: Boolean(desk.disconnected_by_user),
          device_id: "",
          capabilities: [],
          readiness: {},
        }
      : {
          slot: "desktop",
          nickname: desk.nickname || "desktop",
          platform: desk.platform || "linux",
          paired: true,
          status: deskOnline ? "online" : (desk.disconnected_by_user ? "disconnected" : "offline"),
          online: deskOnline,
          ws_connected: deskOnline,
          last_seen_ms: desk.last_seen_ms || 0,
          disconnected_by_user: Boolean(desk.disconnected_by_user),
          device_id: desk.device_id || "",
          capabilities: [...DEFAULT_DESKTOP_CAPABILITIES],
          readiness: { platform: desk.platform || "linux", background_ready: deskOnline },
          ...(desk.device_spki_sha256 ? { device_spki_sha256: desk.device_spki_sha256 } : {}),
        };

    return [mobEntry, deskEntry];
  }

  snapshotFleet(nowMs = Date.now()) {
    const peers = [];
    for (const s of this.snapshotNamedMobileDevices(nowMs)) {
      peers.push({
        device_id: s.device_id || `slot:mobile:${s.nickname}`,
        slot: "mobile",
        nickname: s.nickname,
        subslot_device_id: s.subslot_device_id,
        device_spki_sha256: s.device_spki_sha256,
        spki_sha256: s.device_spki_sha256,
        platform: s.platform,
        form_factor: "mobile",
        paired: true,
        online: s.online,
        ws_connected: s.ws_connected,
        status: s.online ? "online" : (s.disconnected_by_user ? "disconnected" : "offline"),
        transport: s.online ? "relay_wss_e2ee" : "relay_http",
        last_seen_ms: s.last_seen_ms,
        disconnected_by_user: s.disconnected_by_user,
        capabilities: [...DEFAULT_MOBILE_CAPABILITIES],
      });
    }
    if (this.desktop.enrolled) {
      const deskUp = this._isLiveSession(this.desktop, nowMs);
      peers.push({
        device_id: this.desktop.device_id || `slot:desktop:${this.desktop.nickname}`,
        slot: "desktop",
        nickname: this.desktop.nickname,
        device_spki_sha256: this.desktop.device_spki_sha256,
        spki_sha256: this.desktop.device_spki_sha256,
        platform: this.desktop.platform || "linux",
        form_factor: "desktop",
        paired: true,
        online: deskUp,
        ws_connected: deskUp,
        status: deskUp ? "online" : (this.desktop.disconnected_by_user ? "disconnected" : "offline"),
        transport: deskUp ? "relay_wss_e2ee" : "relay_http",
        last_seen_ms: this.desktop.last_seen_ms,
        disconnected_by_user: this.desktop.disconnected_by_user,
        capabilities: [...DEFAULT_DESKTOP_CAPABILITIES],
      });
    }
    peers.sort((a, b) => a.device_id.localeCompare(b.device_id));
    return {
      schema: "chaos-fleet-registry/v4",
      peers,
      connections: [],
      slots: {
        mobile: this.mobileSessions.get(this.primaryMobileNickname)?.device_id || null,
        desktop: this.desktop.enrolled ? (this.desktop.device_id || null) : null,
      },
    };
  }
}

async function readJsonBodyBounded(request) {
  const rawBuf = new Uint8Array(await request.arrayBuffer());
  if (rawBuf.byteLength > MAX_REQUEST_BODY_BYTES) {
    return { ok: false, status: 413, error_code: "PAYLOAD_TOO_LARGE", error: "Request body exceeds 8 MiB" };
  }
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBuf));
  } catch {
    return { ok: false, status: 400, error_code: "INVALID_JSON", error: "Invalid UTF-8 JSON body" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error_code: "JSON_OBJECT_REQUIRED", error: "JSON object required" };
  }
  return { ok: true, body: parsed };
}

export async function handleEdgeParityRequest(request, env, state) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  let versionMeta;
  try {
    versionMeta = resolveRelayVersion(env);
  } catch (err) {
    return jsonResponse(500, {
      ok: false,
      error_code: "RELAY_VERSION_UNCONFIGURED",
      error: err.message,
    });
  }

  // Unauthenticated liveness probes (parity with Python relay GET / and GET/HEAD /healthz)
  if ((path === "/healthz" || path === "/") && (method === "GET" || method === "HEAD")) {
    const body = {
      ok: true,
      relay_version: versionMeta.relayVersion,
      relay_commit_sha: versionMeta.relayCommitSha,
    };
    if (method === "HEAD") {
      return new Response(null, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    return jsonResponse(200, body);
  }

  const secret = String(env?.CHAOS_RELAY_SECRET || "").trim();
  if (!secret) {
    return jsonResponse(500, {
      ok: false,
      error_code: "RELAY_SECRET_UNCONFIGURED",
      error: "CHAOS_RELAY_SECRET must be configured for edge parity mode",
    });
  }

  const ownerPubSpkiB64 = String(env?.CHAOS_OWNER_PUB_SPKI_B64 || env?.OWNER_ECDSA_SPKI_B64 || "").trim();
  const expectedOwnerHash = String(env?.CHAOS_EXPECTED_OWNER_HASH || "").trim().toLowerCase();
  if (!ownerPubSpkiB64 || !HEX64_RE.test(expectedOwnerHash)) {
    return jsonResponse(500, {
      ok: false,
      error_code: "OWNER_SPKI_UNCONFIGURED",
      error: "Edge parity mode requires CHAOS_OWNER_PUB_SPKI_B64 and 64-hex CHAOS_EXPECTED_OWNER_HASH",
    });
  }

  let revokedSpkis;
  try {
    revokedSpkis = parseRevokedSpkis(env);
  } catch (err) {
    return jsonResponse(500, { ok: false, error_code: "REVOKED_SPKIS_INVALID", error: err.message });
  }

  const authHdr = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(authHdr.trim());
  if (!match || !(await constantTimeEqualString(match[1].trim(), secret))) {
    return jsonResponse(401, { ok: false, error: "UNAUTHORIZED" });
  }

  const nowMs = Date.now();
  const envTtl = Number(env?.CHAOS_HEARTBEAT_TTL_MS);
  if (Number.isFinite(envTtl) && envTtl > 0) {
    state.heartbeatTtlMs = Math.min(Math.max(envTtl, 1000), 300_000);
  }

  if (path === "/health" && method === "GET") {
    const active = state._activeMobileSessions(nowMs);
    return jsonResponse(200, {
      ok: true,
      version: PROTOCOL_VERSION,
      relay_version: versionMeta.relayVersion,
      protocol_version: PROTOCOL_VERSION,
      relay_commit_sha: versionMeta.relayCommitSha,
      blind_e2ee_profile: BLIND_E2EE_PROFILE,
      e2ee_v2_supported: true,
      e2ee_v3_supported: true,
      blind_pre_admission_enabled: true,
      phone_connected: active.length > 0,
      mobile_count: active.length,
      mobile_nicknames: active.map((s) => s.nickname),
      desktop_online: Boolean(state.desktop.enrolled && state._isLiveSession(state.desktop, nowMs)),
      devices: state.snapshotDevices(nowMs),
      named_devices: state.snapshotNamedMobileDevices(nowMs),
      fleet: state.snapshotFleet(nowMs),
      legacy_goal_enabled: false,
      agent_configured: false,
    });
  }

  if (path === "/devices" && method === "GET") {
    const active = state._activeMobileSessions(nowMs);
    return jsonResponse(200, {
      ok: true,
      relay_version: versionMeta.relayVersion,
      protocol_version: PROTOCOL_VERSION,
      relay_commit_sha: versionMeta.relayCommitSha,
      server_time_ms: nowMs,
      mobile_count: active.length,
      mobile_nicknames: active.map((s) => s.nickname),
      devices: state.snapshotDevices(nowMs),
      named_devices: state.snapshotNamedMobileDevices(nowMs),
      fleet: state.snapshotFleet(nowMs),
    });
  }

  if (path === "/goal" && method === "POST") {
    return jsonResponse(403, {
      ok: false,
      error_code: "LEGACY_GOAL_DISABLED",
      error: "LEGACY_GOAL_DISABLED: legacy plaintext /goal execution is disabled fail-closed",
    });
  }

  let body;
  if (method === "POST") {
    const parsed = await readJsonBodyBounded(request);
    if (!parsed.ok) {
      return jsonResponse(parsed.status, { ok: false, error_code: parsed.error_code, error: parsed.error });
    }
    body = parsed.body;
  }

  if (path === "/devices/heartbeat" && method === "POST") {
    const slot = String(body.slot || "mobile").trim().toLowerCase();
    if (slot !== "mobile" && slot !== "desktop") {
      return jsonResponse(400, { ok: false, error: "INVALID_SLOT" });
    }
    const nickname = String(body.nickname || (slot === "mobile" ? state.primaryMobileNickname : "desktop"))
      .trim()
      .toLowerCase();
    if (!NICKNAME_RE.test(nickname) || RESERVED_NICKNAMES.has(nickname)) {
      return jsonResponse(400, { ok: false, error_code: "NICKNAME_INVALID", error: "Invalid or reserved nickname" });
    }
    const deviceSpki = String(body.device_spki_sha256 || "").trim().toLowerCase();
    if (!HEX64_RE.test(deviceSpki)) {
      return jsonResponse(400, {
        ok: false,
        error_code: "INVALID_SPKI_PIN",
        error: "device_spki_sha256 (64 lowercase hex chars) is required in edge parity mode",
      });
    }
    if (revokedSpkis.has(deviceSpki)) {
      return jsonResponse(403, { ok: false, error_code: "DEVICE_SPKI_REVOKED", error: "Device SPKI is revoked" });
    }
    const subslotId = String(body.subslot_device_id || "").trim().toLowerCase();
    if (subslotId && !SUBSLOT_RE.test(subslotId)) {
      return jsonResponse(400, { ok: false, error_code: "INVALID_SUBSLOT_ID", error: "Invalid subslot_device_id" });
    }

    if (slot === "mobile") {
      // Prevent cross-slot nickname collision & SPKI hijacking across mobile/desktop slots.
      if (state.desktop.enrolled && state.desktop.nickname === nickname) {
        return jsonResponse(409, {
          ok: false,
          error_code: "NICKNAME_CONFLICT",
          error: `Nickname '${nickname}' is already assigned to desktop slot`,
        });
      }
      if (state.desktop.enrolled && state.desktop.device_spki_sha256 === deviceSpki) {
        return jsonResponse(409, { ok: false, error_code: "SPKI_CONFLICT", error: "SPKI already bound to desktop slot" });
      }
      for (const [existingNick, existingSess] of state.mobileSessions.entries()) {
        if (existingNick !== nickname && existingSess.device_spki_sha256 === deviceSpki) {
          return jsonResponse(409, {
            ok: false,
            error_code: "SPKI_CONFLICT",
            error: `SPKI already bound to mobile device '${existingNick}'`,
          });
        }
      }
      const prev = state.mobileSessions.get(nickname);
      if (!prev && state.mobileSessions.size >= MAX_MOBILE_SESSIONS) {
        return jsonResponse(429, {
          ok: false,
          error_code: "MOBILE_SESSION_CAP_EXCEEDED",
          error: `Maximum enrolled mobile sessions (${MAX_MOBILE_SESSIONS}) reached`,
        });
      }
      if (prev && prev.device_spki_sha256 && prev.device_spki_sha256 !== deviceSpki) {
        return jsonResponse(409, {
          ok: false,
          error_code: "SPKI_MISMATCH",
          error: `Device '${nickname}' SPKI does not match enrolled identity`,
        });
      }
      if (state.mobileSessions.size === 0) {
        state.primaryMobileNickname = nickname;
      }
      const wasDisconnected = Boolean(prev?.disconnected_by_user);
      const sess = {
        nickname,
        device_id: String(body.device_id || prev?.device_id || `slot:mobile:${nickname}`).slice(0, 128),
        subslot_device_id: subslotId || prev?.subslot_device_id || nickname,
        device_spki_sha256: deviceSpki,
        platform: String(body.platform || prev?.platform || "android").slice(0, 32),
        device_profile: String(body.device_profile || prev?.device_profile || "mobile-android").slice(0, 64),
        online: true,
        disconnected_by_user: false,
        bg_display_active: Boolean(body.bg_display_active ?? prev?.bg_display_active ?? false),
        disconnect_epoch: prev?.disconnect_epoch ?? 0,
        takeover_epoch: wasDisconnected ? (prev.takeover_epoch || 1) + 1 : (prev?.takeover_epoch ?? 1),
        last_seen_ms: nowMs,
      };
      state.mobileSessions.set(nickname, sess);
    } else {
      if (state.mobileSessions.has(nickname)) {
        return jsonResponse(409, {
          ok: false,
          error_code: "NICKNAME_CONFLICT",
          error: `Nickname '${nickname}' is already assigned to mobile slot`,
        });
      }
      for (const [existingNick, existingSess] of state.mobileSessions.entries()) {
        if (existingSess.device_spki_sha256 === deviceSpki) {
          return jsonResponse(409, {
            ok: false,
            error_code: "SPKI_CONFLICT",
            error: `SPKI already bound to mobile device '${existingNick}'`,
          });
        }
      }
      if (state.desktop.enrolled && state.desktop.device_spki_sha256 && state.desktop.device_spki_sha256 !== deviceSpki) {
        return jsonResponse(409, {
          ok: false,
          error_code: "SPKI_MISMATCH",
          error: "Desktop SPKI does not match enrolled identity",
        });
      }
      state.desktop = {
        slot: "desktop",
        nickname,
        device_id: String(body.device_id || state.desktop.device_id || `slot:desktop:${nickname}`).slice(0, 128),
        platform: String(body.platform || state.desktop.platform || "linux").slice(0, 32),
        enrolled: true,
        online: true,
        disconnected_by_user: false,
        last_seen_ms: nowMs,
        device_spki_sha256: deviceSpki,
      };
    }

    return jsonResponse(200, {
      ok: true,
      relay_version: versionMeta.relayVersion,
      relay_commit_sha: versionMeta.relayCommitSha,
      server_time_ms: nowMs,
      devices: state.snapshotDevices(nowMs),
      named_devices: state.snapshotNamedMobileDevices(nowMs),
      fleet: state.snapshotFleet(nowMs),
    });
  }

  if (path === "/devices/rename" && method === "POST") {
    const newNick = String(body.new_nickname ?? body.nickname ?? "").trim().toLowerCase();
    if (!NICKNAME_RE.test(newNick) || RESERVED_NICKNAMES.has(newNick)) {
      return jsonResponse(400, { ok: false, error_code: "NICKNAME_INVALID", error: "Invalid or reserved new_nickname" });
    }
    const target = state.resolveDeviceTarget(body, { useNicknameFallback: false });
    if (target && target.error) {
      return jsonResponse(target.status || 400, { ok: false, error_code: target.error, error: `Invalid slot` });
    }
    if (!target) {
      const label = String(body.device_id || body.target_nickname || body.slot || "").trim();
      return jsonResponse(404, {
        ok: false,
        error_code: "UNKNOWN_DEVICE_TARGET",
        error: `Unknown device target '${label}'`,
      });
    }
    const oldNick = target.nickname;
    if (target.slot === "desktop") {
      if (newNick !== oldNick && state.mobileSessions.has(newNick)) {
        return jsonResponse(409, { ok: false, error_code: "NICKNAME_CONFLICT", error: `Nickname '${newNick}' already assigned` });
      }
      state.desktop.nickname = newNick;
      state.desktop.last_seen_ms = nowMs;
      return jsonResponse(200, {
        ok: true,
        slot: "desktop",
        device_id: state.desktop.device_id || `slot:desktop:${newNick}`,
        nickname: newNick,
        relay_version: versionMeta.relayVersion,
        server_time_ms: nowMs,
        devices: state.snapshotDevices(nowMs),
        named_devices: state.snapshotNamedMobileDevices(nowMs),
        fleet: state.snapshotFleet(nowMs),
      });
    }
    const sess = target.session;
    if (
      (newNick !== oldNick && state.mobileSessions.has(newNick)) ||
      (state.desktop.enrolled && state.desktop.nickname === newNick)
    ) {
      return jsonResponse(409, { ok: false, error_code: "NICKNAME_CONFLICT", error: `Nickname '${newNick}' already assigned` });
    }
    state.mobileSessions.delete(oldNick);
    sess.nickname = newNick;
    sess.last_seen_ms = nowMs;
    state.mobileSessions.set(newNick, sess);
    if (state.primaryMobileNickname === oldNick) {
      state.primaryMobileNickname = newNick;
    }
    for (const lease of state.leases.values()) {
      if (lease.target_nickname === oldNick) {
        lease.target_nickname = newNick;
      }
    }
    return jsonResponse(200, {
      ok: true,
      slot: "mobile",
      device_id: sess.device_id || `slot:mobile:${newNick}`,
      nickname: newNick,
      relay_version: versionMeta.relayVersion,
      server_time_ms: nowMs,
      devices: state.snapshotDevices(nowMs),
      named_devices: state.snapshotNamedMobileDevices(nowMs),
      fleet: state.snapshotFleet(nowMs),
    });
  }

  if (path === "/devices/disconnect" && method === "POST") {
    const action = String(body.action || "disconnect").trim().toLowerCase();
    if (action !== "disconnect" && action !== "reconnect") {
      return jsonResponse(400, { ok: false, error_code: "INVALID_ACTION", error: `Invalid action '${action}'` });
    }
    const target = state.resolveDeviceTarget(body, { useNicknameFallback: true });
    if (target && target.error) {
      return jsonResponse(target.status || 400, { ok: false, error_code: target.error, error: `Invalid slot` });
    }
    if (!target) {
      const label = String(body.device_id || body.target_nickname || body.nickname || body.slot || "").trim();
      return jsonResponse(404, {
        ok: false,
        error_code: "UNKNOWN_DEVICE_TARGET",
        error: `Unknown device target '${label}'`,
      });
    }
    const sess = target.session;
    if (action === "reconnect") {
      sess.disconnected_by_user = false;
      sess.last_seen_ms = nowMs;
    } else {
      sess.online = false;
      sess.disconnected_by_user = true;
      if (target.slot === "mobile") {
        sess.disconnect_epoch = (sess.disconnect_epoch || 0) + 1;
      }
      sess.last_seen_ms = nowMs;
    }
    return jsonResponse(200, {
      ok: true,
      slot: target.slot,
      device_id: sess.device_id || `slot:${target.slot}:${target.nickname}`,
      action,
      disconnected_nickname: action === "disconnect" ? target.nickname : "",
      nickname: target.nickname,
      disconnected_by_user: Boolean(sess.disconnected_by_user),
      disconnect_epoch: target.slot === "mobile" ? (sess.disconnect_epoch || 0) : 0,
      relay_version: versionMeta.relayVersion,
      devices: state.snapshotDevices(nowMs),
      named_devices: state.snapshotNamedMobileDevices(nowMs),
      fleet: state.snapshotFleet(nowMs),
    });
  }

  if (path === "/campaign/register-lease" && method === "POST") {
    state._pruneExpiredLeases(nowMs);
    const campaignId = String(body.campaign_id || "").trim();
    const targetNick = String(body.target_nickname || "").trim().toLowerCase();
    const targetSpki = String(body.target_device_spki_sha256 || "").trim().toLowerCase();
    if (!campaignId || campaignId.length > MAX_CAMPAIGN_ID_LEN || !targetNick || !HEX64_RE.test(targetSpki)) {
      return jsonResponse(400, { ok: false, error_code: "LEASE_INVALID", error: "Invalid campaign lease registration" });
    }
    const sess = state.mobileSessions.get(targetNick);
    if (!sess || !sess.device_spki_sha256 || sess.device_spki_sha256 !== targetSpki) {
      return jsonResponse(403, { ok: false, error_code: "TARGET_DEVICE_MISMATCH", error: "Lease SPKI mismatch" });
    }
    const existing = state.leases.get(campaignId);
    if (
      existing &&
      (existing.target_nickname !== targetNick || existing.target_device_spki_sha256 !== targetSpki)
    ) {
      return jsonResponse(409, {
        ok: false,
        error_code: "CAMPAIGN_LEASE_CONFLICT",
        error: `Campaign '${campaignId}' is already bound to a different device`,
      });
    }
    if (!existing && state.leases.size >= MAX_ACTIVE_LEASES) {
      return jsonResponse(429, {
        ok: false,
        error_code: "CAMPAIGN_LEASE_CAP_EXCEEDED",
        error: `Maximum active leases (${MAX_ACTIVE_LEASES}) reached`,
      });
    }
    state.leases.set(campaignId, {
      campaign_id: campaignId,
      target_nickname: targetNick,
      target_device_spki_sha256: targetSpki,
      registered_at_ms: nowMs,
    });
    return jsonResponse(200, {
      ok: true,
      campaign_id: campaignId,
      target_nickname: targetNick,
      target_device_spki_sha256: targetSpki,
    });
  }

  if ((path === "/rpc" || path === "/batch") && method === "POST") {
    const envelope = body.chaos_envelope_v3;
    if (envelope === undefined) {
      return jsonResponse(403, {
        ok: false,
        error_code: "E2EE_ENVELOPE_REQUIRED",
        error: "Signed ChaosEnvelope v3 required in edge parity mode",
      });
    }

    let edgeVerified;
    try {
      edgeVerified = await verifyBlindEnvelopeAtEdge(envelope, {
        ownerPubSpkiB64,
        expectedOwnerHash,
        nowMs,
        revokedSpkis,
      });
    } catch (err) {
      return jsonResponse(403, {
        ok: false,
        error_code: String(err.message || "SIGNATURE_INVALID").split(":", 1)[0],
        error: err.message,
      });
    }

    const replayCheck = await state.checkReplay(edgeVerified, nowMs);
    if (!replayCheck.ok) {
      return jsonResponse(403, {
        ok: false,
        error_code: replayCheck.error_code,
        error: replayCheck.error,
      });
    }

    if (edgeVerified.target_slot !== "mobile") {
      return jsonResponse(403, {
        ok: false,
        error_code: "TARGET_SLOT_MISMATCH",
        error: `Envelope target_slot '${edgeVerified.target_slot}' is not 'mobile'`,
      });
    }

    const bodyNick = String(body.target_nickname || "").trim().toLowerCase();
    if (bodyNick && bodyNick !== edgeVerified.target_nickname) {
      return jsonResponse(403, {
        ok: false,
        error_code: "TARGET_DEVICE_MISMATCH",
        error: `Request target_nickname '${bodyNick}' conflicts with signed envelope target '${edgeVerified.target_nickname}'`,
      });
    }

    const reqNick = edgeVerified.target_nickname;
    const reqDevId = String(body.target_device_id || "").trim();
    const active = state._activeMobileSessions();

    let resolved = null;
    if (reqNick && reqNick !== "mobile") {
      const sess = state.mobileSessions.get(reqNick);
      if (!sess) {
        return jsonResponse(404, {
          ok: false,
          error_code: "UNKNOWN_DEVICE_TARGET",
          error: `Unknown mobile device target '${reqNick}'`,
        });
      }
      if (!sess.online || sess.disconnected_by_user) {
        return jsonResponse(503, {
          ok: false,
          error_code: "TARGET_DEVICE_OFFLINE",
          error: `Target mobile device '${reqNick}' is offline or disconnected`,
        });
      }
      resolved = sess;
    } else if (reqDevId && reqDevId.toLowerCase() !== "mobile") {
      resolved = active.find((s) => s.device_id === reqDevId || s.subslot_device_id === reqDevId) || null;
      if (!resolved) {
        return jsonResponse(404, {
          ok: false,
          error_code: "UNKNOWN_DEVICE_TARGET",
          error: `Unknown mobile device_id '${reqDevId}'`,
        });
      }
    } else if (active.length === 1) {
      resolved = active[0];
    } else if (active.length > 1) {
      return jsonResponse(409, {
        ok: false,
        error_code: "AMBIGUOUS_DEVICE_TARGET",
        error: `Multiple mobile devices connected (${active.map((s) => s.nickname).join(", ")}); specify target_nickname`,
        candidates: active.map((s) => s.nickname),
      });
    } else {
      return jsonResponse(503, {
        ok: false,
        error_code: "TARGET_DEVICE_OFFLINE",
        error: "No mobile device connected",
      });
    }

    if (!resolved.device_spki_sha256 || edgeVerified.target_device_spki_sha256 !== resolved.device_spki_sha256) {
      return jsonResponse(403, {
        ok: false,
        error_code: "TARGET_DEVICE_MISMATCH",
        error: "Envelope target_device_spki_sha256 does not match resolved mobile session",
      });
    }

    const signedLeaseId = String(edgeVerified.campaign_lease?.campaign_id || "").trim();
    const outerLeaseId = String(body.campaign_id || "").trim();
    if (signedLeaseId && outerLeaseId && signedLeaseId !== outerLeaseId) {
      return jsonResponse(403, {
        ok: false,
        error_code: "CAMPAIGN_LEASE_DEVICE_MISMATCH",
        error: `Outer campaign_id '${outerLeaseId}' conflicts with signed lease '${signedLeaseId}'`,
      });
    }
    const leaseId = signedLeaseId || outerLeaseId;
    if (leaseId) {
      state._pruneExpiredLeases(nowMs);
      const lease = state.leases.get(leaseId);
      if (
        !lease ||
        lease.target_nickname !== resolved.nickname ||
        lease.target_device_spki_sha256 !== resolved.device_spki_sha256
      ) {
        return jsonResponse(403, {
          ok: false,
          error_code: "CAMPAIGN_LEASE_DEVICE_MISMATCH",
          error: `Campaign lease '${leaseId}' is not bound to '${resolved.nickname}'`,
        });
      }
    }

    // Commit replay state strictly AFTER all routing, SPKI, and lease checks succeed.
    state.commitReplay(replayCheck.nonceKey, replayCheck.seqKey, edgeVerified);

    const routedEntry = {
      path,
      target_nickname: resolved.nickname,
      subslot_device_id: resolved.subslot_device_id,
      device_spki_sha256: resolved.device_spki_sha256,
      task_id: edgeVerified.task_id,
      seq: edgeVerified.seq,
      edge_verified: true,
      routed_at_ms: nowMs,
    };
    state.routedLog.push(routedEntry);
    if (state.routedLog.length > 128) {
      state.routedLog.shift();
    }

    return jsonResponse(200, {
      ok: true,
      routed: routedEntry,
      relay_version: versionMeta.relayVersion,
      relay_commit_sha: versionMeta.relayCommitSha,
    });
  }

  return jsonResponse(404, { ok: false, error: "NOT_FOUND" });
}
