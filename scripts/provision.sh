#!/usr/bin/env bash
# Provision a Raspberry Pi Zero 2 W (OS Lite, 64-bit / Debian Trixie) to run the
# USB Fuzzer. Verified on kernel 6.18.34+rpt-rpi-v8, Python 3.13.
#
# Installs the Python stack (venv) + systemd services, builds the raw-gadget
# kernel module, configures dwc2 in peripheral mode, and sets up boot networking
# (auto-join a known Wi-Fi, else start a fallback AP). A REBOOT is required
# afterwards for the dwc2 overlay + module autoload to take effect.
#
# Boot networking is driven by /etc/usbfuzzer/network.conf (copied from
# config/network.conf.example) — edit it to set your known Wi-Fis / AP name /
# password. See scripts/usbfuzzer-net.sh.
#
# Run as root:  sudo bash scripts/provision.sh
set -euo pipefail

APP_DIR=/opt/usbfuzzer
STATE_DIR=/var/lib/usbfuzzer
VENV="${APP_DIR}/.venv"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOT_CONFIG=/boot/firmware/config.txt
[ -f "$BOOT_CONFIG" ] || BOOT_CONFIG=/boot/config.txt
PIP_INDEX="${PIP_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}"  # override with PIP_INDEX=... for PyPI

echo "==> Installing OS packages"
apt-get update
# Trixie kernel headers package is linux-headers-rpi-v8 (NOT raspberrypi-kernel-headers).
# network-manager + dnsmasq-base: boot networking / AP fallback (NM's shared mode
# needs dnsmasq-base for the hotspot's DHCP).
apt-get install -y python3 python3-venv git build-essential bc network-manager dnsmasq-base linux-headers-rpi-v8 || \
  apt-get install -y python3 python3-venv git build-essential bc network-manager dnsmasq-base "linux-headers-$(uname -r)"

echo "==> Installing app to ${APP_DIR}"
mkdir -p "${APP_DIR}"
cp -r "${REPO_DIR}/usb_fuzzer" "${APP_DIR}/"
cp "${REPO_DIR}/pyproject.toml" "${APP_DIR}/" 2>/dev/null || true

echo "==> Python venv + deps"
[ -d "$VENV" ] || python3 -m venv "$VENV"
# Minimal set (no uvloop/watchfiles) to avoid native builds on the 512MB board.
"$VENV/bin/pip" install -i "$PIP_INDEX" "fastapi>=0.110" "uvicorn>=0.29" "websockets>=12"

echo "==> Building raw-gadget kernel module"
# raw_gadget is not shipped by the Pi kernel; build the out-of-tree module.
# NOTE: github.com HTTPS is often blocked in CN — if the clone fails, drop the
# raw-gadget/raw_gadget/ source into $RG_SRC manually (scp from another host).
RG_SRC=/usr/local/src/raw-gadget
if [ ! -d "$RG_SRC/raw_gadget" ]; then
  git clone --depth 1 https://github.com/xairy/raw-gadget "$RG_SRC" || {
    echo "!! git clone failed (GitHub blocked?). Place the raw_gadget source at:"
    echo "   $RG_SRC/raw_gadget/  (raw_gadget.c + Makefile), then re-run."
    exit 1
  }
fi
make -C "$RG_SRC/raw_gadget"
KREL="$(uname -r)"
install -D -m644 "$RG_SRC/raw_gadget/raw_gadget.ko" "/lib/modules/${KREL}/updates/raw_gadget.ko"
depmod -a

echo "==> Module autoload (raw_gadget + libcomposite; dwc2 is built-in)"
printf 'raw_gadget\nlibcomposite\n' > /etc/modules-load.d/usbfuzzer.conf

echo "==> dwc2 peripheral overlay under [all]"
# IMPORTANT: append under the final [all] section. The stock config.txt ships a
# dwc2 line under [cm5], which does NOT apply to the Zero 2 W.
if ! grep -qE '^dtoverlay=dwc2,dr_mode=peripheral' "$BOOT_CONFIG" || \
   ! awk '/^\[all\]/{a=1} a&&/^dtoverlay=dwc2,dr_mode=peripheral/{f=1} END{exit !f}' "$BOOT_CONFIG"; then
  printf '\n# USB Fuzzer: dwc2 peripheral (applies to all boards)\ndtoverlay=dwc2,dr_mode=peripheral\n' >> "$BOOT_CONFIG"
fi

echo "==> State dirs"
mkdir -p "${STATE_DIR}/sessions"

echo "==> Scripts + boot-networking config"
cp -r "${REPO_DIR}/scripts" "${APP_DIR}/"
chmod +x "${APP_DIR}/scripts/"*.sh
mkdir -p /etc/usbfuzzer
# Prefer a repo-local real config (config/network.conf, gitignored) over the
# placeholder template; never clobber an already-edited config on the Pi.
NET_SRC="${REPO_DIR}/config/network.conf"
[ -f "$NET_SRC" ] || NET_SRC="${REPO_DIR}/config/network.conf.example"
[ -f /etc/usbfuzzer/network.conf ] || cp "$NET_SRC" /etc/usbfuzzer/network.conf

echo "==> systemd services (pointed at the venv python)"
for u in usbd usbfuzzer-web; do
  sed "s#/usr/bin/python3#${VENV}/bin/python#" "${REPO_DIR}/systemd/${u}.service" \
    > "/etc/systemd/system/${u}.service"
done
# Boot networking service runs a bash script (no python path to rewrite).
cp "${REPO_DIR}/systemd/usbfuzzer-net.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable usbd.service usbfuzzer-web.service usbfuzzer-net.service

cat <<EOF

==> Done. Edit /etc/usbfuzzer/network.conf for your Wi-Fi / AP, then REBOOT
    (needed for dwc2 peripheral mode + module autoload):

    sudo reboot

    After reboot, verify (see TECHNICAL.md "上机联调"):
      ls /dev/raw-gadget            # raw-gadget loaded
      ls /sys/class/udc             # UDC present (e.g. 3f980000.usb)
      systemctl status usbd usbfuzzer-web usbfuzzer-net
      curl -s http://localhost:10001/api/engines   # should include "raw_gadget"

    Networking: joins a known Wi-Fi if in range, else starts a hotspot
    (usb_fuzzer_<mac>, pw from network.conf). Reach the UI on :10001 either way
    (hotspot gateway is http://10.42.0.1:10001).
EOF
