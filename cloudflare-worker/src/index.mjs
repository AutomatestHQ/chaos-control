/**
 * Deprecated ChaosControl Cloud Relay Worker (pre-ADR-003).
 * Disabled fail-closed: deploy relay-server/chaos_control_relay.py (v1.3.0+) instead.
 */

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

export default {
  async fetch() {
    return deprecatedResponse();
  }
};

export class ChaosControlRoom {
  async fetch() {
    return deprecatedResponse();
  }
}
