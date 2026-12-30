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

const DO_STATE_KEY = "chaos_edge_parity_state_v1";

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
    this._hydrated = false;
  }

  async _ensureHydrated() {
    if (this._hydrated) return;
    this._hydrated = true;
    const storage = this._ctx?.storage;
    if (storage && typeof storage.get === "function") {
      const saved = await storage.get(DO_STATE_KEY);
      if (saved) {
        this._edgeState.hydrate(saved);
      }
    }
  }

  async _persistIfStorageAvailable() {
    const storage = this._ctx?.storage;
    if (storage && typeof storage.put === "function") {
      await storage.put(DO_STATE_KEY, this._edgeState.toJSON());
    }
  }

  async fetch(request, envOverride = null) {
    const effEnv = envOverride || this._env;
    if (isEdgeParityEnabled(effEnv)) {
      await this._ensureHydrated();
      const resp = await handleEdgeParityRequest(request, effEnv, this._edgeState);
      if (request.method.toUpperCase() === "POST" && resp.status < 400) {
        await this._persistIfStorageAvailable();
      }
      return resp;
    }
    return deprecatedResponse();
  }
}

export { ChaosEdgeParityState, handleEdgeParityRequest, verifyBlindEnvelopeAtEdge } from "./edge_parity_relay.mjs";
