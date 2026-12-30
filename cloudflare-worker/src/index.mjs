/**
 * ChaosControl Cloud Relay Worker.
 *
 * Default unconfigured mode stays strictly fail-closed (HTTP 410 DEPRECATED_RELAY),
 * directing legacy single-phone deployments to relay-server/chaos_control_relay.py (v1.3.0+).
 *
 * When explicitly enabled with `CHAOS_EDGE_RELAY_ENABLED="1"` + commit-derived CalVer
 * (`CHAOS_RELAY_VERSION`, `CHAOS_RELAY_COMMIT_SHA`) and `CHAOS_RELAY_SECRET`, routes requests
 * through the blind-E2EE Edge Parity Relay (`edge_parity_relay.mjs`) with identical `/devices`,
 * `/goal` (403 LEGACY_GOAL_DISABLED), `/rpc` (409 AMBIGUOUS_DEVICE_TARGET), and ECDSA-P256
 * signature verification contracts.
 */

import { ChaosEdgeParityState, handleEdgeParityRequest } from "./edge_parity_relay.mjs";

const DEPRECATED_BODY = JSON.stringify({
  ok: false,
  error_code: "DEPRECATED_RELAY",
  error:
    "Legacy Cloudflare Worker relay is deprecated and disabled; use relay-server/chaos_control_relay.py (v1.3.0+, ADR-003 MAX_APPROVALS=1, multi-device + E2EE v2/v3)."
});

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
      return handleEdgeParityRequest(request, env, _defaultEdgeState);
    }
    return deprecatedResponse();
  }
};

export class ChaosControlRoom {
  constructor(_ctx = null, env = null) {
    this._env = env;
    this._edgeState = new ChaosEdgeParityState();
  }

  async fetch(request, envOverride = null) {
    const effEnv = envOverride || this._env;
    if (isEdgeParityEnabled(effEnv)) {
      return handleEdgeParityRequest(request, effEnv, this._edgeState);
    }
    return deprecatedResponse();
  }
}

export { ChaosEdgeParityState, handleEdgeParityRequest, verifyBlindEnvelopeAtEdge } from "./edge_parity_relay.mjs";
