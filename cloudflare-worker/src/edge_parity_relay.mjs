// SPDX-License-Identifier: Apache-2.0
/**
 * edge_parity_relay.mjs - Pure WebCrypto ESM Blind-E2EE Edge Parity Relay for Cloudflare Workers.
 *
 * Zero npm dependencies. Mirrors relay-server/chaos_control_relay.py canonical schemas:
 *   - GET  /health, /devices (`fleet`, `named_devices`, `subslot_device_id`, `device_spki_sha256`,
 *     commit-derived CalVer `relay_version`)
 *   - POST /devices/heartbeat, /devices/rename, /devices/disconnect, /campaign/register-lease
 *   - POST /goal -> fail-closed HTTP 403 LEGACY_GOAL_DISABLED
 *   - POST /rpc, /batch -> blind ECDSA-P256 signature verification + HTTP 409 AMBIGUOUS_DEVICE_TARGET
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
const MAX_ENVELOPE_TTL_MS = 300_000;
const MAX_CAMPAIGN_LEASE_TTL_MS = 1_800_000;
const MAX_FUTURE_SKEW_MS = 30_000;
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

function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("ENVELOPE_MALFORMED: invalid base64 encoding");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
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
    throw new Error("CALVER_REQUIRED: CHAOS_RELAY_VERSION must be valid commit-derived CalVer (<MAJOR>.<YYYYMMDD>.<INDEX>)");
  }
  const rawSha = String(env?.CHAOS_RELAY_COMMIT_SHA || "").trim().toLowerCase();
  if (!SHA_RE.test(rawSha)) {
    throw new Error("COMMIT_SHA_REQUIRED: CHAOS_RELAY_COMMIT_SHA must be 7..40 lowercase hex chars");
  }
  return { relayVersion: rawVer, relayCommitSha: rawSha };
}

function canonicalJsonStringify(value) {
  if (value === null || typeof value !== "object") {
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
    if (nbytes === 0 || nbytes > 4 || pos + nbytes > buf.length) {
      throw new Error("SIGNATURE_INVALID: invalid ASN.1 length");
    }
    if (buf[pos] === 0) {
      throw new Error("SIGNATURE_INVALID: non-canonical ASN.1 length");
    }
    for (let i = 0; i < nbytes; i += 1) {
      len = (len << 8) | buf[pos + i];
    }
    if (len < 0x80) throw new Error("SIGNATURE_INVALID: overlong ASN.1 length");
    pos += nbytes;
  }
  if (pos + len > buf.length) throw new Error("SIGNATURE_INVALID: ASN.1 value exceeds buffer");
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
  if (sigBytes.length === 64) {
    return sigBytes;
  }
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
  const spkiDer = base64ToBytes(spkiStr);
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

  const gotOwnerHash = typeof envelope.owner_hash === "string" ? envelope.owner_hash.trim().toLowerCase() : "";
  if (expectedOwnerHash) {
    const expOh = expectedOwnerHash.trim().toLowerCase();
    if (!gotOwnerHash || !(await constantTimeEqualString(expOh, gotOwnerHash))) {
      throw new Error("OWNER_HASH_MISMATCH: owner identity digest mismatch");
    }
  }

  const issuedAtMs = envelope.issued_at_ms;
  const expiresAtMs = envelope.expires_at_ms;
  const seq = envelope.seq;
  if (
    !Number.isInteger(issuedAtMs) ||
    !Number.isInteger(expiresAtMs) ||
    !Number.isInteger(seq) ||
    seq < 0
  ) {
    throw new Error("ENVELOPE_MALFORMED: invalid integer timing or seq");
  }
  const taskId = typeof envelope.task_id === "string" ? envelope.task_id.trim() : "";
  const sessionId =
    "session_id" in envelope
      ? (typeof envelope.session_id === "string" ? envelope.session_id.trim() : "")
      : "default";
  const targetNickname =
    typeof envelope.target_nickname === "string" ? envelope.target_nickname.trim().toLowerCase() : "";
  const targetSlot =
    typeof envelope.target_slot === "string" ? envelope.target_slot.trim().toLowerCase() : "";
  const targetDeviceSpki =
    typeof envelope.target_device_spki_sha256 === "string"
      ? envelope.target_device_spki_sha256.trim().toLowerCase()
      : "";
  const stepsSha256 =
    typeof envelope.steps_sha256 === "string" ? envelope.steps_sha256.trim().toLowerCase() : "";
  const batchPreauthorized = envelope.batch_preauthorized;

  if (
    !taskId ||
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

  const ttl = expiresAtMs - issuedAtMs;
  const ttlBound = envelope.campaign_lease != null ? MAX_CAMPAIGN_LEASE_TTL_MS : MAX_ENVELOPE_TTL_MS;
  if (ttl <= 0 || ttl > ttlBound) {
    throw new Error("TTL_WINDOW_INVALID: envelope TTL outside allowed window");
  }
  if (nowMs > expiresAtMs) {
    throw new Error("TTL_EXPIRED: envelope has expired");
  }
  if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
    throw new Error("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future skew bound");
  }

  const nonceBytes = base64ToBytes(envelope.nonce_b64);
  const ivBytes = base64ToBytes(envelope.iv_b64);
  const tagBytes = base64ToBytes(envelope.tag_b64);
  const aadBytes = base64ToBytes(envelope.aad_b64);
  const ciphertextBytes = base64ToBytes(envelope.ciphertext_b64);
  const sigBytes = base64ToBytes(envelope.sig_b64);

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
  if (envelope.phase !== undefined && envelope.phase !== null) {
    if (typeof envelope.phase !== "string") {
      throw new Error("ENVELOPE_MALFORMED: phase must be string");
    }
    aadObj.phase = envelope.phase.trim().toUpperCase();
  }
  if (envelope.campaign_lease !== undefined && envelope.campaign_lease !== null) {
    aadObj.campaign_lease = envelope.campaign_lease;
  }

  const expectedAad = new TextEncoder().encode(canonicalJsonStringify(aadObj));
  if (!constantTimeEqualBytes(expectedAad, aadBytes)) {
    throw new Error("AAD_TAMPERED: v3 envelope header fields do not match canonical AAD");
  }

  const p1363Sig = derEcdsaSigToP1363(sigBytes);
  const transcript = buildSigTranscript(
    SIG_DOMAIN_PREFIX_V3,
    aadBytes,
    ivBytes,
    ciphertextBytes,
    tagBytes
  );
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

  return {
    verified: true,
    v: 3,
    kid: gotKid,
    task_id: taskId,
    target_nickname: targetNickname,
    target_slot: targetSlot,
    target_device_spki_sha256: targetDeviceSpki,
    batch_preauthorized: batchPreauthorized,
    steps_sha256: stepsSha256,
    seq,
  };
}

export class ChaosEdgeParityState {
  constructor() {
    this.mobileSessions = new Map();
    this.primaryMobileNickname = "phone";
    this.desktop = {
      slot: "desktop",
      nickname: "desktop",
      device_id: "",
      platform: "linux",
      enrolled: false,
      online: false,
      disconnected_by_user: false,
      last_seen_ms: 0,
      device_spki_sha256: "",
    };
    this.leases = new Map();
    this.routedLog = [];
  }

  _activeMobileSessions() {
    const out = [];
    for (const sess of this.mobileSessions.values()) {
      if (sess.online && !sess.disconnected_by_user) {
        out.push(sess);
      }
    }
    out.sort((a, b) => a.nickname.localeCompare(b.nickname));
    return out;
  }

  snapshotNamedMobileDevices() {
    return Array.from(this.mobileSessions.values())
      .sort((a, b) => a.nickname.localeCompare(b.nickname))
      .map((s) => ({
        nickname: s.nickname,
        device_id: s.device_id,
        subslot_device_id: s.subslot_device_id,
        device_spki_sha256: s.device_spki_sha256,
        platform: s.platform,
        device_profile: s.device_profile,
        online: Boolean(s.online && !s.disconnected_by_user),
        ws_connected: Boolean(s.online && !s.disconnected_by_user),
        disconnected_by_user: Boolean(s.disconnected_by_user),
        bg_display_active: Boolean(s.bg_display_active),
        disconnect_epoch: s.disconnect_epoch,
        takeover_epoch: s.takeover_epoch,
        last_seen_ms: s.last_seen_ms,
      }));
  }

  snapshotDevices() {
    const prim = this.mobileSessions.get(this.primaryMobileNickname);
    const mobile = prim
      ? {
          slot: "mobile",
          nickname: prim.nickname,
          device_id: prim.device_id,
          subslot_device_id: prim.subslot_device_id,
          device_spki_sha256: prim.device_spki_sha256,
          platform: prim.platform,
          online: Boolean(prim.online && !prim.disconnected_by_user),
          ws_connected: Boolean(prim.online && !prim.disconnected_by_user),
          disconnected_by_user: Boolean(prim.disconnected_by_user),
          last_seen_ms: prim.last_seen_ms,
        }
      : {
          slot: "mobile",
          nickname: this.primaryMobileNickname,
          device_id: "",
          subslot_device_id: "",
          device_spki_sha256: "",
          platform: "android",
          online: false,
          ws_connected: false,
          disconnected_by_user: false,
          last_seen_ms: 0,
        };
    return {
      mobile,
      desktop: { ...this.desktop },
    };
  }

  snapshotFleet() {
    const peers = [];
    for (const s of this.snapshotNamedMobileDevices()) {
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
      });
    }
    if (this.desktop.enrolled) {
      peers.push({
        device_id: this.desktop.device_id || `slot:desktop:${this.desktop.nickname}`,
        slot: "desktop",
        nickname: this.desktop.nickname,
        device_spki_sha256: this.desktop.device_spki_sha256,
        spki_sha256: this.desktop.device_spki_sha256,
        platform: this.desktop.platform,
        form_factor: "desktop",
        paired: true,
        online: this.desktop.online,
        ws_connected: this.desktop.online,
        status: this.desktop.online ? "online" : "offline",
        transport: this.desktop.online ? "relay_wss_e2ee" : "relay_http",
        last_seen_ms: this.desktop.last_seen_ms,
        disconnected_by_user: this.desktop.disconnected_by_user,
      });
    }
    peers.sort((a, b) => a.device_id.localeCompare(b.device_id));
    return {
      schema: "chaos-fleet-registry/v4",
      peers,
      connections: [],
      slots: {
        mobile: this.mobileSessions.get(this.primaryMobileNickname)?.device_id || "",
        desktop: this.desktop.device_id || "",
      },
    };
  }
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

  if (path === "/healthz" && method === "GET") {
    return jsonResponse(200, {
      ok: true,
      relay_version: versionMeta.relayVersion,
      relay_commit_sha: versionMeta.relayCommitSha,
    });
  }

  const secret = String(env?.CHAOS_RELAY_SECRET || "").trim();
  if (!secret) {
    return jsonResponse(500, {
      ok: false,
      error_code: "RELAY_SECRET_UNCONFIGURED",
      error: "CHAOS_RELAY_SECRET must be configured for edge parity mode",
    });
  }

  const authHdr = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(authHdr.trim());
  if (!match || !(await constantTimeEqualString(match[1].trim(), secret))) {
    return jsonResponse(401, { ok: false, error: "UNAUTHORIZED" });
  }

  const nowMs = Date.now();
  const ownerPubSpkiB64 = String(env?.CHAOS_OWNER_PUB_SPKI_B64 || env?.OWNER_ECDSA_SPKI_B64 || "").trim();
  const expectedOwnerHash = String(env?.CHAOS_EXPECTED_OWNER_HASH || "").trim();

  if (path === "/health" && method === "GET") {
    const active = state._activeMobileSessions();
    return jsonResponse(200, {
      ok: true,
      version: PROTOCOL_VERSION,
      relay_version: versionMeta.relayVersion,
      protocol_version: PROTOCOL_VERSION,
      relay_commit_sha: versionMeta.relayCommitSha,
      blind_e2ee_profile: BLIND_E2EE_PROFILE,
      e2ee_v2_supported: true,
      e2ee_v3_supported: true,
      blind_pre_admission_enabled: Boolean(ownerPubSpkiB64),
      phone_connected: active.length > 0,
      mobile_count: active.length,
      mobile_nicknames: active.map((s) => s.nickname),
      desktop_online: state.desktop.online,
      devices: state.snapshotDevices(),
      named_devices: state.snapshotNamedMobileDevices(),
      fleet: state.snapshotFleet(),
      legacy_goal_enabled: false,
      agent_configured: false,
    });
  }

  if (path === "/devices" && method === "GET") {
    const active = state._activeMobileSessions();
    return jsonResponse(200, {
      ok: true,
      relay_version: versionMeta.relayVersion,
      protocol_version: PROTOCOL_VERSION,
      relay_commit_sha: versionMeta.relayCommitSha,
      server_time_ms: nowMs,
      mobile_count: active.length,
      mobile_nicknames: active.map((s) => s.nickname),
      devices: state.snapshotDevices(),
      named_devices: state.snapshotNamedMobileDevices(),
      fleet: state.snapshotFleet(),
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
    try {
      body = await request.json();
    } catch {
      return jsonResponse(400, { ok: false, error: "INVALID_JSON" });
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse(400, { ok: false, error: "JSON_OBJECT_REQUIRED" });
    }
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
    if (deviceSpki && !HEX64_RE.test(deviceSpki)) {
      return jsonResponse(400, { ok: false, error_code: "INVALID_SPKI_PIN", error: "device_spki_sha256 must be 64 hex chars" });
    }
    const subslotId = String(body.subslot_device_id || "").trim().toLowerCase();
    if (subslotId && !SUBSLOT_RE.test(subslotId)) {
      return jsonResponse(400, { ok: false, error_code: "INVALID_SUBSLOT_ID", error: "Invalid subslot_device_id" });
    }

    if (slot === "mobile") {
      // Prevent SPKI hijacking across distinct mobile nicknames.
      if (deviceSpki) {
        for (const [existingNick, existingSess] of state.mobileSessions.entries()) {
          if (existingNick !== nickname && existingSess.device_spki_sha256 === deviceSpki) {
            return jsonResponse(409, {
              ok: false,
              error_code: "SPKI_CONFLICT",
              error: `SPKI already bound to mobile device '${existingNick}'`,
            });
          }
        }
      }
      const prev = state.mobileSessions.get(nickname);
      if (prev && prev.device_spki_sha256 && deviceSpki && prev.device_spki_sha256 !== deviceSpki) {
        return jsonResponse(409, {
          ok: false,
          error_code: "SPKI_MISMATCH",
          error: `Device '${nickname}' SPKI does not match enrolled identity`,
        });
      }
      if (state.mobileSessions.size === 0) {
        state.primaryMobileNickname = nickname;
      }
      const sess = {
        nickname,
        device_id: String(body.device_id || prev?.device_id || `slot:mobile:${nickname}`).slice(0, 128),
        subslot_device_id: subslotId || prev?.subslot_device_id || nickname,
        device_spki_sha256: deviceSpki || prev?.device_spki_sha256 || "",
        platform: String(body.platform || prev?.platform || "android").slice(0, 32),
        device_profile: String(body.device_profile || prev?.device_profile || "mobile-android").slice(0, 64),
        online: true,
        disconnected_by_user: false,
        bg_display_active: Boolean(body.bg_display_active ?? prev?.bg_display_active ?? false),
        disconnect_epoch: prev?.disconnect_epoch ?? 0,
        takeover_epoch: prev?.takeover_epoch ?? 1,
        last_seen_ms: nowMs,
      };
      state.mobileSessions.set(nickname, sess);
    } else {
      state.desktop = {
        slot: "desktop",
        nickname,
        device_id: String(body.device_id || state.desktop.device_id || `slot:desktop:${nickname}`).slice(0, 128),
        platform: String(body.platform || state.desktop.platform || "linux").slice(0, 32),
        enrolled: true,
        online: true,
        disconnected_by_user: false,
        last_seen_ms: nowMs,
        device_spki_sha256: deviceSpki || state.desktop.device_spki_sha256,
      };
    }

    return jsonResponse(200, {
      ok: true,
      relay_version: versionMeta.relayVersion,
      relay_commit_sha: versionMeta.relayCommitSha,
      server_time_ms: nowMs,
      devices: state.snapshotDevices(),
      named_devices: state.snapshotNamedMobileDevices(),
      fleet: state.snapshotFleet(),
    });
  }

  if (path === "/devices/disconnect" && method === "POST") {
    const targetNick = String(body.target_nickname || body.nickname || "").trim().toLowerCase();
    const sess = state.mobileSessions.get(targetNick);
    if (!sess) {
      return jsonResponse(404, {
        ok: false,
        error_code: "UNKNOWN_DEVICE_TARGET",
        error: `Unknown mobile device target '${targetNick}'`,
      });
    }
    sess.online = false;
    sess.disconnected_by_user = true;
    sess.disconnect_epoch += 1;
    sess.last_seen_ms = nowMs;
    return jsonResponse(200, {
      ok: true,
      disconnected_nickname: targetNick,
      disconnect_epoch: sess.disconnect_epoch,
      relay_version: versionMeta.relayVersion,
      devices: state.snapshotDevices(),
      named_devices: state.snapshotNamedMobileDevices(),
      fleet: state.snapshotFleet(),
    });
  }

  if (path === "/campaign/register-lease" && method === "POST") {
    const campaignId = String(body.campaign_id || "").trim();
    const targetNick = String(body.target_nickname || "").trim().toLowerCase();
    const targetSpki = String(body.target_device_spki_sha256 || "").trim().toLowerCase();
    if (!campaignId || !targetNick || !HEX64_RE.test(targetSpki)) {
      return jsonResponse(400, { ok: false, error_code: "LEASE_INVALID", error: "Invalid campaign lease registration" });
    }
    const sess = state.mobileSessions.get(targetNick);
    if (!sess || (sess.device_spki_sha256 && sess.device_spki_sha256 !== targetSpki)) {
      return jsonResponse(403, { ok: false, error_code: "TARGET_DEVICE_MISMATCH", error: "Lease SPKI mismatch" });
    }
    state.leases.set(`${campaignId}:${targetNick}`, {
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
    let edgeVerified = null;
    const envelope = body.chaos_envelope_v3;
    if (envelope !== undefined) {
      try {
        edgeVerified = await verifyBlindEnvelopeAtEdge(envelope, {
          ownerPubSpkiB64,
          expectedOwnerHash,
          nowMs,
        });
      } catch (err) {
        return jsonResponse(403, {
          ok: false,
          error_code: String(err.message || "SIGNATURE_INVALID").split(":", 1)[0],
          error: err.message,
        });
      }
    } else if (ownerPubSpkiB64) {
      return jsonResponse(403, {
        ok: false,
        error_code: "E2EE_ENVELOPE_REQUIRED",
        error: "Signed ChaosEnvelope v3 required when edge owner SPKI is pinned",
      });
    }

    const reqNick = String(
      body.target_nickname || edgeVerified?.target_nickname || ""
    )
      .trim()
      .toLowerCase();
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
      resolved =
        active.find((s) => s.device_id === reqDevId || s.subslot_device_id === reqDevId) || null;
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

    if (
      edgeVerified &&
      resolved.device_spki_sha256 &&
      edgeVerified.target_device_spki_sha256 !== resolved.device_spki_sha256
    ) {
      return jsonResponse(403, {
        ok: false,
        error_code: "TARGET_DEVICE_MISMATCH",
        error: "Envelope target_device_spki_sha256 does not match resolved mobile session",
      });
    }

    const leaseId = String(body.campaign_id || "").trim();
    if (leaseId) {
      const lease = state.leases.get(`${leaseId}:${resolved.nickname}`);
      if (!lease || (resolved.device_spki_sha256 && lease.target_device_spki_sha256 !== resolved.device_spki_sha256)) {
        return jsonResponse(403, {
          ok: false,
          error_code: "CAMPAIGN_LEASE_DEVICE_MISMATCH",
          error: `Campaign lease '${leaseId}' is not bound to '${resolved.nickname}'`,
        });
      }
    }

    const routedEntry = {
      path,
      target_nickname: resolved.nickname,
      subslot_device_id: resolved.subslot_device_id,
      device_spki_sha256: resolved.device_spki_sha256,
      task_id: edgeVerified?.task_id || String(body.task_id || ""),
      edge_verified: Boolean(edgeVerified?.verified),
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
