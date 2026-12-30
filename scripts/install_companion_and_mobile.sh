#!/usr/bin/env bash
# Cross-platform Linux/macOS/WSL2 wrapper for Chaos Control interactive companion + APK/IPA setup.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required. Install Python 3.10+ and re-run." >&2
  exit 1
fi
exec python3 "$SCRIPT_DIR/install_and_sign.py" "$@"
