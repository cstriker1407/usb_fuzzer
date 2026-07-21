#!/usr/bin/env bash
# Switch back to Wi-Fi client mode (development): tear down the AP so the Pi
# rejoins your saved lab network. Optionally pass an SSID+password to add/join a
# new network.
#
#   sudo bash scripts/setup-client.sh                 # just drop the AP
#   sudo bash scripts/setup-client.sh MySSID MyPass   # also join MySSID
set -euo pipefail

CON=usbfuzzer-ap
IFACE="${3:-wlan0}"

nmcli con down "$CON" 2>/dev/null || true
nmcli con modify "$CON" connection.autoconnect no 2>/dev/null || true

if [ "${1:-}" != "" ]; then
  nmcli dev wifi connect "$1" password "${2:-}" ifname "$IFACE"
fi

echo "Client mode. Current connections:"
nmcli -t -f NAME,TYPE,DEVICE con show --active
