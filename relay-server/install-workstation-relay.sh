#!/usr/bin/env bash
# Installs ChaosControl Relay as a user-level systemd service on a Linux desktop workstation
# (pair with `cloudflared tunnel --url http://127.0.0.1:19445` or your named Cloudflare tunnel).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HOME/.local/share/chaos-control-relay"
CONF="$HOME/.config/chaos-control"
UNIT_DIR="$HOME/.config/systemd/user"

mkdir -p "$DEST" "$CONF" "$UNIT_DIR"
chmod 700 "$CONF"
cp "$SCRIPT_DIR/chaos_control_relay.py" "$DEST/chaos_control_relay.py"
chmod +x "$DEST/chaos_control_relay.py"

if [ -f "$SCRIPT_DIR/../chaos-control-pairing-vault.json" ] && [ ! -f "$CONF/pairing-vault.json" ]; then
  cp "$SCRIPT_DIR/../chaos-control-pairing-vault.json" "$CONF/pairing-vault.json"
  chmod 600 "$CONF/pairing-vault.json"
fi

GDRIVE_ENV="$CONF/gdrive-queue.env"
if [ -L "$GDRIVE_ENV" ]; then
  echo "Refusing symlink $GDRIVE_ENV" >&2
  exit 1
fi
if [ ! -f "$GDRIVE_ENV" ]; then
  (umask 077 && cat << 'EOF' > "$GDRIVE_ENV"
GDRIVE_CLIENT_ID=REPLACE_WITH_CLIENT_ID
GDRIVE_CLIENT_SECRET=REPLACE_WITH_CLIENT_SECRET
GDRIVE_REFRESH_TOKEN=REPLACE_WITH_REFRESH_TOKEN
GDRIVE_QUEUE_FOLDER_ID=REPLACE_WITH_QUEUE_FOLDER_ID
GDRIVE_RESULTS_FOLDER_ID=REPLACE_WITH_RESULTS_FOLDER_ID
EOF
  )
fi
chmod 600 "$GDRIVE_ENV"

RELAY_UNIT="$UNIT_DIR/chaos-control-relay.service"
if [ -L "$RELAY_UNIT" ]; then
  echo "Refusing symlink $RELAY_UNIT" >&2
  exit 1
fi
cat << 'EOF' > "$RELAY_UNIT"
# X-ChaosControl-Managed: v4
[Unit]
Description=ChaosControl Phone Relay Daemon (by Automatest)
After=network-online.target

[Service]
Type=simple
EnvironmentFile=-%h/.config/chaos-control/gdrive-queue.env
ExecStart=/usr/bin/python3 %h/.local/share/chaos-control-relay/chaos_control_relay.py --host 127.0.0.1 --port 19445 --vault %h/.config/chaos-control/pairing-vault.json
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now chaos-control-relay.service
systemctl --user status chaos-control-relay.service --no-pager
