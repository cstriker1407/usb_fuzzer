#!/usr/bin/env bash
# Switch the Pi into Access Point mode: SSID USB_Fuzzer / pass 12345678 /
# 192.168.4.1. Use this at the final/field stage; during development stay in
# client mode (setup-client.sh) so you keep internet + SSH on your lab network.
#
# Raspberry Pi OS Trixie uses NetworkManager, so this uses nmcli. `ipv4.method
# shared` makes NetworkManager run DHCP for connected clients automatically.
#
#   sudo bash scripts/setup-ap.sh
set -euo pipefail

CON=usbfuzzer-ap
IFACE="${1:-wlan0}"
SSID=USB_Fuzzer
PSK=12345678
ADDR=192.168.4.1/24

if ! nmcli -t -f NAME con show | grep -qx "$CON"; then
  nmcli con add type wifi ifname "$IFACE" mode ap con-name "$CON" ssid "$SSID"
fi
nmcli con modify "$CON" 802-11-wireless.mode ap 802-11-wireless.band bg
nmcli con modify "$CON" 802-11-wireless-security.key-mgmt wpa-psk
nmcli con modify "$CON" 802-11-wireless-security.psk "$PSK"
nmcli con modify "$CON" ipv4.method shared ipv4.addresses "$ADDR"
nmcli con modify "$CON" connection.autoconnect yes
nmcli con up "$CON"

echo "AP up: SSID '$SSID' on $IFACE, web at http://${ADDR%/*}:10001"
