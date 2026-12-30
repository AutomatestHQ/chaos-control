/**
 * ChaosControl Cloud Relay Worker.
 *
 * Default unconfigured mode stays strictly fail-closed (HTTP 410 DEPRECATED_RELAY),
 * directing legacy single-phone deployments to relay-server/chaos_control_relay.py (v1.3.0+).
 *
 * When explicitly enabled with `CHAOS_EDGE_RELAY_ENABLED="1"` + commit-derived CalVer
 * (`CHAOS_RELAY_VERSION`, `CHAOS_RELAY_COMMIT_SHA`), `CHAOS_RELAY_SECRET`,
 * `CHAOS_OWNER_PUB_SPKI_B64`, and `CHAOS_EXPECTED_OWNER_HASH`, routes requests through
 * `ChaosControlRoom` Durable Object (or direct room instance in local smoke tests) with
 * identical `/devices`, `/goal` (403 LEGACY_GOAL_DISABLED), `/rpc` (409 AMBIGUOUS_DEVICE_TARGET),
 * replay protection, and canonical-DER ECDSA-P256 verification contracts.
 */

import { ChaosEdgeParityState, handleEdgeParityRequest } from "./edge_parity_relay.mjs";

const DEPRECATED_BODY = JSON.stringify({
  ok: false,
  error_code: "DEPRECATED_RELAY",
  error:
    "Legacy Cloudflare Worker relay is deprecated and disabled; use relay-server/chaos_control_relay.py (v1.3.0+, ADR-003 MAX_APPROVALS=1, multi-device + E2EE v2/v3)."
});

const DO_SHARD_KEYS = [
  "chaos_edge_meta_v1",
  ...Array.from({ length: 16 }, (_, i) => `chaos_edge_nonces_v1_${i}`),
];

function deprecatedResponse() {
  return new Response(DEPRECATED_BODY, {
    status: 410,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

function isEdgeParityEnabled(env) {
  return Boolean(env && String(env.CHAOS_EDGE_RELAY_ENABLED || "").trim() === "1");
}

const _defaultEdgeState = new ChaosEdgeParityState();

export default {
  async fetch(request, env) {
    if (isEdgeParityEnabled(env)) {
      if (env?.CONTROL_ROOM && typeof env.CONTROL_ROOM.idFromName === "function") {
        const stub = env.CONTROL_ROOM.get(env.CONTROL_ROOM.idFromName("global"));
        return stub.fetch(request);
      }
      return handleEdgeParityRequest(request, env, _defaultEdgeState);
    }
    return deprecatedResponse();
  }
};

export class ChaosControlRoom {
  constructor(ctx = null, env = null) {
    this._ctx = ctx;
    this._env = env;
    this._edgeState = new ChaosEdgeParityState();
    this._hydratePromise = null;
  }

  async _ensureHydrated() {
    if (!this._hydratePromise) {
      this._hydratePromise = (async () => {
        const storage = this._ctx?.storage;
        if (!storage || typeof storage.get !== "function") return;
        const loaded = await storage.get(DO_SHARD_KEYS);
        if (loaded instanceof Map && loaded.size > 0) {
          const records = { meta: loaded.get("chaos_edge_meta_v1") };
          for (let i = 0; i < 16; i += 1) {
            records[`nonces_${i}`] = loaded.get(`chaos_edge_nonces_v1_${i}`);
          }
          this._edgeState.hydrateFromShardedRecords(records);
        }
      })();
    }
    return this._hydratePromise;
  }

  async _persistShardedIfStorageAvailable() {
    const storage = this._ctx?.storage;
    if (!storage || typeof storage.put !== "function") return;
    const sharded = this._edgeState.toShardedRecords();
    const batch = { chaos_edge_meta_v1: sharded.meta };
    for (let i = 0; i < 16; i += 1) {
      batch[`chaos_edge_nonces_v1_${i}`] = sharded[`nonces_${i}`];
    }
    await storage.put(batch);
  }

  async fetch(request, envOverride = null) {
    const effEnv = envOverride || this._env;
    if (isEdgeParityEnabled(effEnv)) {
      await this._ensureHydrated();
      const isMutation = request.method.toUpperCase() === "POST";
      const rollbackSnap = isMutation && this._ctx?.storage ? this._edgeState.snapshotClone() : null;
      const resp = await handleEdgeParityRequest(request, effEnv, this._edgeState);
      if (isMutation && resp.status < 400 && this._ctx?.storage) {
        try {
          await this._persistShardedIfStorageAvailable();
        } catch (err) {
          if (rollbackSnap) {
            this._edgeState.hydrateFromShardedRecords(rollbackSnap);
          }
          return new Response(
            JSON.stringify({
              ok: false,
              error_code: "STORAGE_PERSIST_FAILED",
              error: `Failed to persist edge state: ${err?.message || "storage error"}`,
            }),
            {
              status: 500,
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
              },
            }
          );
        }
      }
      return resp;
    }
    return deprecatedResponse();
  }
}

export { ChaosEdgeParityState, handleEdgeParityRequest, verifyBlindEnvelopeAtEdge } from "./edge_parity_relay.mjs";
