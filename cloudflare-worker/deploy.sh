#!/usr/bin/env bash
# Deploy ChaosControl Durable Object Relay to Cloudflare Workers
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
VAULT_JSON="${1:-../chaos-control-pairing-vault.json}"
if [ -f "$VAULT_JSON" ]; then
  SECRET="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["relay_secret_hex"])' "$VAULT_JSON")"
  npx wrangler deploy
  printf '%s' "$SECRET" | npx wrangler secret put RELAY_SECRET
else
  echo "Usage: ./deploy.sh <path-to-chaos-control-pairing-vault.json>" >&2
  exit 1
fi
