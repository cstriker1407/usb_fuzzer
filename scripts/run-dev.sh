#!/usr/bin/env bash
# Run usbd + web locally for development (no install, no systemd).
# Works on the Pi (client-WiFi mode) or any Linux/macOS dev host.
#
#   bash scripts/run-dev.sh
#
# Then open http://localhost:10001  (or http://<pi-ip>:10001 from your laptop).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONPATH="$PWD"

python3 -m usb_fuzzer.usbd.daemon --log-level INFO &
USBD_PID=$!
trap 'kill $USBD_PID 2>/dev/null || true' EXIT

sleep 1
python3 -m uvicorn usb_fuzzer.web.app:app --host 0.0.0.0 --port 10001
