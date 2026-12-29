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

  console.log(
    JSON.stringify({
      ok: true,
      paths_checked: TEST_PATHS.length,
      status: 410,
      error_code: "DEPRECATED_RELAY",
      wrangler_main: "src/index.mjs",
      durable_object_class: "ChaosControlRoom"
    })
  );
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
