#!/usr/bin/env node
/**
 * verify_worker_smoke.mjs - Pure Node ESM smoke test for deprecated Cloudflare Worker fallback.
 *
 * Zero npm dependencies. Verifies that both the default Worker export and ChaosControlRoom
 * Durable Object enforce the identical fail-closed HTTP 410 contract and match wrangler.toml.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_ENTRY = path.join(HERE, "src", "index.mjs");
const WRANGLER_TOML = path.join(HERE, "wrangler.toml");

const TEST_PATHS = ["/", "/health", "/devices", "/ws", "/rpc", "/batch", "/goal"];
const SIG_DOMAIN_PREFIX_V3 = new TextEncoder().encode("ChaosEnvelope-v3-SIG\x00");

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return (
    "{" +
    Object.keys(value)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k]))
      .join(",") +
    "}"
  );
}

function encodeDerInt(raw32) {
  let i = 0;
  while (i < raw32.length - 1 && raw32[i] === 0) i += 1;
  let slice = raw32.subarray(i);
  if (slice[0] & 0x80) {
    const prefixed = new Uint8Array(slice.length + 1);
    prefixed[0] = 0x00;
    prefixed.set(slice, 1);
    slice = prefixed;
  }
  const out = new Uint8Array(2 + slice.length);
  out[0] = 0x02;
  out[1] = slice.length;
  out.set(slice, 2);
  return out;
}

function p1363ToDer(sig64) {
  const r = encodeDerInt(sig64.subarray(0, 32));
  const s = encodeDerInt(sig64.subarray(32, 64));
  const out = new Uint8Array(2 + r.length + s.length);
  out[0] = 0x30;
  out[1] = r.length + s.length;
  out.set(r, 2);
  out.set(s, 2 + r.length);
  return out;
}

function buildSigTranscript(prefix, aad, iv, ciphertext, tag) {
  const items = [aad, iv, ciphertext, tag];
  const total = prefix.length + items.reduce((n, b) => n + 4 + b.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  out.set(prefix, pos);
  pos += prefix.length;
  const view = new DataView(out.buffer);
  for (const item of items) {
    view.setUint32(pos, item.length, false);
    pos += 4;
    out.set(item, pos);
    pos += item.length;
  }
  return out;
}

async function generateP256Identity() {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const spkiDer = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  const spkiSha256 = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", spkiDer)));
  return {
    privateKey: kp.privateKey,
    spkiDer,
    spkiB64: bytesToBase64(spkiDer),
    spkiSha256,
    kid: spkiSha256,
  };
}

async function signTestEnvelopeV3({
  owner,
  targetNickname,
  targetDeviceSpkiSha256,
  taskId,
  seq,
  rawP1363 = false,
  campaignLease = null,
}) {
  const nowMs = Date.now();
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new TextEncoder().encode("opaque-e2ee-ciphertext");
  const tag = crypto.getRandomValues(new Uint8Array(16));
  const stepsSha256 = bytesToHex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`steps:${taskId}`)))
  );
  const aadObj = {
    alg: "ECDSA-P256+AES-256-GCM",
    batch_preauthorized: true,
    expires_at_ms: nowMs + 60_000,
    issued_at_ms: nowMs,
    kid: owner.kid,
    nonce_b64: bytesToBase64(nonce),
    owner_hash: owner.spkiSha256,
    seq,
    session_id: "smoke-e2e",
    steps_sha256: stepsSha256,
    target_device_spki_sha256: targetDeviceSpkiSha256,
    target_nickname: targetNickname,
    target_slot: "mobile",
    task_id: taskId,
    v: 3,
  };
  if (campaignLease !== null) {
    aadObj.campaign_lease = campaignLease;
  }
  const aadBytes = new TextEncoder().encode(canonicalJson(aadObj));
  const transcript = buildSigTranscript(SIG_DOMAIN_PREFIX_V3, aadBytes, iv, ciphertext, tag);
  const p1363Sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, owner.privateKey, transcript)
  );
  const finalSig = rawP1363 ? p1363Sig : p1363ToDer(p1363Sig);
  return {
    ...aadObj,
    version: "3.0",
    aad_b64: bytesToBase64(aadBytes),
    iv_b64: bytesToBase64(iv),
    ciphertext_b64: bytesToBase64(ciphertext),
    tag_b64: bytesToBase64(tag),
    sig_b64: bytesToBase64(finalSig),
  };
}

async function verifyEdgeParityMultiMobileFailover(ChaosControlRoom) {
  const owner = await generateP256Identity();
  const phoneId = await generateP256Identity();
  const op13Id = await generateP256Identity();
  const relaySecret = bytesToHex(crypto.getRandomValues(new Uint8Array(24)));
  const env = {
    CHAOS_EDGE_RELAY_ENABLED: "1",
    CHAOS_RELAY_SECRET: relaySecret,
    CHAOS_RELAY_VERSION: "4.20261230.12",
    CHAOS_RELAY_COMMIT_SHA: "229bdba1b708b8ea8e5cd8ab3f2197c25e104592",
    CHAOS_OWNER_PUB_SPKI_B64: owner.spkiB64,
    CHAOS_EXPECTED_OWNER_HASH: owner.spkiSha256,
  };
  const room = new ChaosControlRoom(null, env);
  const authHeaders = {
    Authorization: `Bearer ${relaySecret}`,
    "Content-Type": "application/json",
  };

  for (const dev of [
    {
      slot: "mobile",
      nickname: "phone",
      device_id: "dev-phone-primary",
      subslot_device_id: "sub-phone-01",
      device_spki_sha256: phoneId.spkiSha256,
      platform: "android",
    },
    {
      slot: "mobile",
      nickname: "op13",
      device_id: "dev-op13-secondary",
      subslot_device_id: "sub-op13-02",
      device_spki_sha256: op13Id.spkiSha256,
      platform: "android",
    },
  ]) {
    const hbResp = await room.fetch(
      new Request("https://relay.example.com/devices/heartbeat", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify(dev),
      })
    );
    assert.equal(hbResp.status, 200);
    assert.equal((await hbResp.json()).ok, true);
  }

  const devResp = await room.fetch(
    new Request("https://relay.example.com/devices", { method: "GET", headers: authHeaders })
  );
  assert.equal(devResp.status, 200);
  const devJson = await devResp.json();
  assert.equal(devJson.ok, true);
  assert.equal(devJson.relay_version, env.CHAOS_RELAY_VERSION);
  assert.equal(devJson.relay_commit_sha, env.CHAOS_RELAY_COMMIT_SHA);
  assert.equal(Array.isArray(devJson.devices), true, "devices must be an array matching Python snapshot_devices()");
  assert.equal(devJson.devices.length, 2);
  assert.equal(devJson.devices[0].slot, "mobile");
  assert.equal(devJson.devices[0].paired, true);
  assert.equal(devJson.fleet?.schema, "chaos-fleet-registry/v4");

  // Reject duplicate SPKI binding across distinct mobile nicknames (SPKI_CONFLICT)
  const spkiConflictResp = await room.fetch(
    new Request("https://relay.example.com/devices/heartbeat", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        slot: "mobile",
        nickname: "phone3",
        device_id: "dev-phone3",
        device_spki_sha256: phoneId.spkiSha256,
        platform: "android",
      }),
    })
  );
  assert.equal(spkiConflictResp.status, 409);
  assert.equal((await spkiConflictResp.json()).error_code, "SPKI_CONFLICT");
  assert.equal(devJson.named_devices.length, 2);
  const byNick = Object.fromEntries(devJson.named_devices.map((d) => [d.nickname, d]));
  assert.equal(byNick.phone.subslot_device_id, "sub-phone-01");
  assert.equal(byNick.phone.device_spki_sha256, phoneId.spkiSha256);
  assert.equal(byNick.op13.subslot_device_id, "sub-op13-02");
  assert.equal(byNick.op13.device_spki_sha256, op13Id.spkiSha256);

  const goalResp = await room.fetch(
    new Request("https://relay.example.com/goal", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ goal: "legacy" }),
    })
  );
  assert.equal(goalResp.status, 403);
  assert.equal((await goalResp.json()).error_code, "LEGACY_GOAL_DISABLED");

  for (const [camp, nick, spki] of [
    ["camp-phone-1", "phone", phoneId.spkiSha256],
    ["camp-op13-1", "op13", op13Id.spkiSha256],
  ]) {
    const lResp = await room.fetch(
      new Request("https://relay.example.com/campaign/register-lease", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          campaign_id: camp,
          target_nickname: nick,
          target_device_spki_sha256: spki,
        }),
      })
    );
    assert.equal(lResp.status, 200);
  }

  const ambEnv = await signTestEnvelopeV3({
    owner,
    targetNickname: "mobile",
    targetDeviceSpkiSha256: phoneId.spkiSha256,
    taskId: "t-amb",
    seq: 1,
  });
  const ambResp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ chaos_envelope_v3: ambEnv }),
    })
  );
  assert.equal(ambResp.status, 409);
  const ambJson = await ambResp.json();
  assert.equal(ambJson.error_code, "AMBIGUOUS_DEVICE_TARGET");
  assert.deepEqual(ambJson.candidates, ["op13", "phone"]);

  const phoneEnv = await signTestEnvelopeV3({
    owner,
    targetNickname: "phone",
    targetDeviceSpkiSha256: phoneId.spkiSha256,
    taskId: "t-phone-1",
    seq: 2,
  });
  const phoneRoute = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        target_nickname: "phone",
        campaign_id: "camp-phone-1",
        chaos_envelope_v3: phoneEnv,
      }),
    })
  );
  assert.equal(phoneRoute.status, 200);
  const phoneRouteJson = await phoneRoute.json();
  assert.equal(phoneRouteJson.routed.target_nickname, "phone");
  assert.equal(phoneRouteJson.routed.device_spki_sha256, phoneId.spkiSha256);
  assert.equal(phoneRouteJson.routed.edge_verified, true);

  // Replay of identical signed envelope MUST fail closed (REPLAY_DETECTED)
  const replayResp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        target_nickname: "phone",
        campaign_id: "camp-phone-1",
        chaos_envelope_v3: phoneEnv,
      }),
    })
  );
  assert.equal(replayResp.status, 403);
  assert.equal((await replayResp.json()).error_code, "REPLAY_DETECTED");

  // Raw 64-byte P1363 non-DER signature MUST fail closed (SIGNATURE_INVALID)
  const p1363Env = await signTestEnvelopeV3({
    owner,
    targetNickname: "phone",
    targetDeviceSpkiSha256: phoneId.spkiSha256,
    taskId: "t-p1363",
    seq: 99,
    rawP1363: true,
  });
  const p1363Resp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ target_nickname: "phone", chaos_envelope_v3: p1363Env }),
    })
  );
  assert.equal(p1363Resp.status, 403);
  assert.equal((await p1363Resp.json()).error_code, "SIGNATURE_INVALID");

  // Invalid campaign_lease (e.g. empty {} or max_approval_budget != 1) MUST fail closed
  const badLeaseEnv = await signTestEnvelopeV3({
    owner,
    targetNickname: "phone",
    targetDeviceSpkiSha256: phoneId.spkiSha256,
    taskId: "t-bad-lease",
    seq: 100,
    campaignLease: { max_approval_budget: 99 },
  });
  const badLeaseResp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ target_nickname: "phone", chaos_envelope_v3: badLeaseEnv }),
    })
  );
  assert.equal(badLeaseResp.status, 403);
  assert.equal((await badLeaseResp.json()).error_code, "CAMPAIGN_LEASE_INVALID");

  const tampered = { ...phoneEnv, ciphertext_b64: bytesToBase64(new TextEncoder().encode("tampered-payload")) };
  const tamperResp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ target_nickname: "phone", chaos_envelope_v3: tampered }),
    })
  );
  assert.equal(tamperResp.status, 403);
  assert.equal((await tamperResp.json()).error_code, "SIGNATURE_INVALID");

  const op13Env = await signTestEnvelopeV3({
    owner,
    targetNickname: "op13",
    targetDeviceSpkiSha256: op13Id.spkiSha256,
    taskId: "t-op13-1",
    seq: 3,
  });
  const crossLeaseResp = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        target_nickname: "op13",
        campaign_id: "camp-phone-1",
        chaos_envelope_v3: op13Env,
      }),
    })
  );
  assert.equal(crossLeaseResp.status, 403);
  assert.equal((await crossLeaseResp.json()).error_code, "CAMPAIGN_LEASE_DEVICE_MISMATCH");

  const discResp = await room.fetch(
    new Request("https://relay.example.com/devices/disconnect", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ target_nickname: "phone" }),
    })
  );
  assert.equal(discResp.status, 200);

  const op13DuringFailover = await room.fetch(
    new Request("https://relay.example.com/rpc", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        target_nickname: "op13",
        campaign_id: "camp-op13-1",
        chaos_envelope_v3: op13Env,
      }),
    })
  );
  assert.equal(op13DuringFailover.status, 200);
  assert.equal((await op13DuringFailover.json()).routed.target_nickname, "op13");

  const reconnResp = await room.fetch(
    new Request("https://relay.example.com/devices/heartbeat", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        slot: "mobile",
        nickname: "phone",
        device_id: "dev-phone-primary",
        subslot_device_id: "sub-phone-01",
        device_spki_sha256: phoneId.spkiSha256,
        platform: "android",
      }),
    })
  );
  assert.equal(reconnResp.status, 200);
  const postFailover = await (
    await room.fetch(new Request("https://relay.example.com/devices", { method: "GET", headers: authHeaders }))
  ).json();
  assert.equal(postFailover.mobile_count, 2);
  const postByNick = Object.fromEntries(postFailover.named_devices.map((d) => [d.nickname, d]));
  assert.equal(postByNick.phone.online, true);
  assert.equal(postByNick.phone.device_spki_sha256, phoneId.spkiSha256);
  assert.equal(postByNick.op13.online, true);
  assert.equal(postByNick.op13.device_spki_sha256, op13Id.spkiSha256);
}

async function verifyDeprecatedResponse(resp, label) {
  assert.equal(resp.status, 410, `${label}: expected HTTP 410, got ${resp.status}`);
  assert.equal(
    resp.headers.get("content-type"),
    "application/json; charset=utf-8",
    `${label}: unexpected content-type header`
  );
  assert.equal(
    resp.headers.get("cache-control"),
    "no-store",
    `${label}: expected Cache-Control: no-store`
  );
  assert.equal(
    resp.headers.get("x-content-type-options"),
    "nosniff",
    `${label}: expected X-Content-Type-Options: nosniff`
  );
  const body = await resp.json();
  assert.equal(body.ok, false, `${label}: expected ok === false`);
  assert.equal(body.error_code, "DEPRECATED_RELAY", `${label}: unexpected error_code`);
  assert.equal(typeof body.error, "string", `${label}: error must be a string`);
  assert.ok(
    body.error.includes("relay-server/chaos_control_relay.py"),
    `${label}: error must direct callers to relay-server/chaos_control_relay.py`
  );
  return body;
}

async function main() {
  const wranglerRaw = fs.readFileSync(WRANGLER_TOML, "utf8");
  const wranglerUncommented = wranglerRaw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ""))
    .join("\n");
  assert.match(
    wranglerUncommented,
    /^\s*main\s*=\s*"src\/index\.mjs"\s*$/m,
    'wrangler.toml must declare uncommented main = "src/index.mjs"'
  );
  assert.match(
    wranglerUncommented,
    /\bclass_name\s*=\s*"ChaosControlRoom"/,
    'wrangler.toml must declare uncommented class_name = "ChaosControlRoom"'
  );

  const workerMod = await import(pathToFileURL(WORKER_ENTRY).href);
  assert.equal(typeof workerMod.default?.fetch, "function", "default export must provide fetch()");
  assert.equal(typeof workerMod.ChaosControlRoom, "function", "ChaosControlRoom class must be exported");

  const room = new workerMod.ChaosControlRoom();
  assert.equal(typeof room.fetch, "function", "ChaosControlRoom instance must provide fetch()");

  for (const p of TEST_PATHS) {
    const reqUrl = `https://relay.example.com${p}`;
    const defaultResp = await workerMod.default.fetch(new Request(reqUrl));
    const roomResp = await room.fetch(new Request(reqUrl));
    const defaultBody = await verifyDeprecatedResponse(defaultResp, `default:GET:${p}`);
    const roomBody = await verifyDeprecatedResponse(roomResp, `ChaosControlRoom:GET:${p}`);
    assert.deepEqual(roomBody, defaultBody, `body mismatch between default and ChaosControlRoom on ${p}`);
  }

  // Also verify POST /rpc and WebSocket Upgrade /ws fail closed identically with HTTP 410.
  const postReq = new Request("https://relay.example.com/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cmd: "ping" })
  });
  await verifyDeprecatedResponse(await workerMod.default.fetch(postReq), "default:POST:/rpc");
  const wsReq = new Request("https://relay.example.com/ws", {
    method: "GET",
    headers: { Upgrade: "websocket", Connection: "Upgrade" }
  });
  await verifyDeprecatedResponse(await workerMod.default.fetch(wsReq), "default:WS:/ws");
  await verifyDeprecatedResponse(await room.fetch(wsReq), "ChaosControlRoom:WS:/ws");

  await verifyEdgeParityMultiMobileFailover(workerMod.ChaosControlRoom);

  console.log(
    JSON.stringify({
      ok: true,
      paths_checked: TEST_PATHS.length,
      status: 410,
      error_code: "DEPRECATED_RELAY",
      edge_parity_verified: true,
      multimobile_failover_verified: true,
      wrangler_main: "src/index.mjs",
      durable_object_class: "ChaosControlRoom"
    })
  );
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
