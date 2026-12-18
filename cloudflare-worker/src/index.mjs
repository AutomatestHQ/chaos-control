/**
 * ChaosControl Cloud Relay Worker (by Automatest)
 * Bridges Gemini HTTPS POST /rpc <-> Phone Outbound WSS /ws via a single Durable Object.
 * Set secret once via: npx wrangler secret put RELAY_SECRET
 */

export default {
  async fetch(request, env) {
    const stub = env.CONTROL_ROOM.get(env.CONTROL_ROOM.idFromName("primary-phone"));
    return stub.fetch(request);
  }
};

export class ChaosControlRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.pendingRpc = new Map();
    this.phoneSocket = null;
    this.phoneMeta = null;
    this.challengeNonces = new Map();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const secret = (this.env.RELAY_SECRET || "").trim();
    if (!secret || secret.length < 32) {
      return Response.json({ ok: false, error: "RELAY_SECRET not configured on Worker" }, { status: 500 });
    }

    // 1. Outbound Phone WebSocket (/ws)
    if (url.pathname === "/ws" && request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      server.accept();

      const nonce = crypto.randomUUID() + "-" + crypto.randomUUID();
      this.challengeNonces.set(server, nonce);
      server.send(JSON.stringify({ type: "challenge", nonce }));

      server.addEventListener("message", async (evt) => {
        try {
          const msg = JSON.parse(typeof evt.data === "string" ? evt.data : new TextDecoder().decode(evt.data));
          if (msg.type === "auth") {
            const expectedNonce = this.challengeNonces.get(server);
            this.challengeNonces.delete(server);
            if (!expectedNonce) {
              server.close(4001, "Missing challenge");
              return;
            }
            const expectedHmac = await computeHmacHex(secret, expectedNonce);
            if (!timingSafeHexEqual(expectedHmac, String(msg.hmac || ""))) {
              server.send(JSON.stringify({ type: "error", error: "HMAC mismatch" }));
              server.close(4003, "Unauthorized");
              return;
            }
            if (this.phoneSocket && this.phoneSocket !== server) {
              try { this.phoneSocket.close(1000, "Replaced by newer connection"); } catch (_) {}
            }
            this.phoneSocket = server;
            this.phoneMeta = {
              device: msg.device || "Android",
              sdk: msg.sdk || 0,
              connected_at: new Date().toISOString()
            };
            server.send(JSON.stringify({ type: "authed", protocol: 1 }));
          } else if (msg.type === "rpc_result" && server === this.phoneSocket) {
            const waiter = this.pendingRpc.get(msg.id);
            if (waiter) {
              this.pendingRpc.delete(msg.id);
              clearTimeout(waiter.timer);
              waiter.resolve(msg.result);
            }
          }
        } catch (_) {}
      });

      const cleanup = () => {
        this.challengeNonces.delete(server);
        if (this.phoneSocket === server) {
          this.phoneSocket = null;
          this.phoneMeta = null;
          for (const [id, waiter] of this.pendingRpc.entries()) {
            clearTimeout(waiter.timer);
            waiter.resolve({ ok: false, error: "Phone WebSocket disconnected mid-RPC" });
          }
          this.pendingRpc.clear();
        }
      };
      server.addEventListener("close", cleanup);
      server.addEventListener("error", cleanup);

      return new Response(null, { status: 101, webSocket: client });
    }

    // Authenticate Gemini HTTPS calls via Authorization: Bearer <RELAY_SECRET>
    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!(await timingSafeStringEqual(secret, token))) {
      return Response.json({ ok: false, error: "Unauthorized" }, { status: 401 });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return Response.json({
        ok: true,
        phone_connected: Boolean(this.phoneSocket),
        phone: this.phoneMeta
      });
    }

    if (url.pathname === "/rpc" && request.method === "POST") {
      if (!this.phoneSocket) {
        return Response.json(
          { ok: false, error: "Phone is not currently connected to ChaosControl Relay." },
          { status: 503 }
        );
      }
      const payload = await request.json();
      const id = crypto.randomUUID();
      const timeoutMs = Math.min(25000, Math.max(3000, Number(payload.timeout_ms || 15000)));

      const result = await new Promise((resolve) => {
        const timer = setTimeout(() => {
          this.pendingRpc.delete(id);
          resolve({ ok: false, error: `Phone RPC timed out after ${timeoutMs}ms` });
        }, timeoutMs);
        this.pendingRpc.set(id, { resolve, timer });
        this.phoneSocket.send(JSON.stringify({ type: "rpc", id, payload }));
      });
      return Response.json(result);
    }

    return Response.json({ ok: false, error: "Not found" }, { status: 404 });
  }
}

async function computeHmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeHexEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function timingSafeStringEqual(a, b) {
  const ha = await computeHmacHex("chaos-eq", a);
  const hb = await computeHmacHex("chaos-eq", b);
  return timingSafeHexEqual(ha, hb);
}
