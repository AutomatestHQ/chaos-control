#!/usr/bin/env bash
# Deprecated: pre-ADR-003 single-phone Cloudflare Worker relay is disabled.
set -euo pipefail
echo "ERROR: cloudflare-worker/ is deprecated and disabled (pre-ADR-003). Deploy relay-server/chaos_control_relay.py via relay-server/render.yaml or relay-server/install-workstation-relay.sh instead." >&2
exit 1
