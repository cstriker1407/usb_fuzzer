#!/usr/bin/env bash
#
# USB Fuzzer 开机联网 / boot networking.
#
# 开机后：若 KNOWN_WIFIS 里某个 Wi-Fi 在范围内就连它；SCAN_TIMEOUT 秒内都没找到，
# 就开一个回退热点 <AP_NAME_PREFIX>_<MAC尾字节>。所有参数来自配置文件，无硬编码。
# 幂等：已经连在某个已知网络上就原样保留（不打断正在用的连接）。
#
# 用 NetworkManager(nmcli)。热点的 DHCP 走 NM 内置 dnsmasq，需 dnsmasq-base 包。
set -u

CONF="${USBFUZZER_NET_CONF:-/etc/usbfuzzer/network.conf}"
log() { echo "[usbfuzzer-net] $*"; }

# --- 默认值（会被配置文件覆盖）------------------------------------------- #
KNOWN_WIFIS=()
SCAN_TIMEOUT=5
AP_NAME_PREFIX="usb_fuzzer"
AP_PASSWORD="12345678"
AP_MAC_BYTES=2
WIFI_IFACE="wlan0"
AP_CON_NAME="usbfuzzer-ap"

if [ -r "$CONF" ]; then
  # shellcheck disable=SC1090
  . "$CONF"
else
  log "配置 $CONF 不存在，使用内置默认值"
fi

if ! command -v nmcli >/dev/null 2>&1; then
  log "未找到 nmcli，退出（本机可能未装 NetworkManager）"
  exit 0
fi

# --- 辅助函数 ------------------------------------------------------------- #
current_ssid() {
  local con
  con=$(nmcli -t -f GENERAL.CONNECTION dev show "$WIFI_IFACE" 2>/dev/null | cut -d: -f2-)
  [ -n "$con" ] && [ "$con" != "--" ] || return 1
  nmcli -t -f 802-11-wireless.ssid con show "$con" 2>/dev/null | cut -d: -f2-
}

# 若 $1 是已知 SSID，返回 0 并输出其密码，否则返回 1。
psk_for() {
  local entry
  for entry in "${KNOWN_WIFIS[@]}"; do
    if [ "${entry%%:*}" = "$1" ]; then echo "${entry#*:}"; return 0; fi
  done
  return 1
}

# 输出当前在范围内的第一个已知 "SSID 密码"，没有则返回 1。
visible_known() {
  local list entry
  list=$(nmcli -t -f SSID dev wifi list ifname "$WIFI_IFACE" 2>/dev/null)
  for entry in "${KNOWN_WIFIS[@]}"; do
    if printf '%s\n' "$list" | grep -Fxq "${entry%%:*}"; then
      echo "${entry%%:*} ${entry#*:}"; return 0
    fi
  done
  return 1
}

mac_suffix() {
  local mac
  mac=$(tr -d ':' < "/sys/class/net/${WIFI_IFACE}/address" 2>/dev/null)
  echo "${mac: -$((AP_MAC_BYTES * 2))}"
}

start_ap() {
  local name="${AP_NAME_PREFIX}_$(mac_suffix)"
  log "启动回退热点 SSID=$name (密码 $AP_PASSWORD)"
  nmcli con delete "$AP_CON_NAME" >/dev/null 2>&1 || true
  nmcli con add type wifi ifname "$WIFI_IFACE" con-name "$AP_CON_NAME" autoconnect no \
    ssid "$name" \
    802-11-wireless.mode ap 802-11-wireless.band bg \
    ipv4.method shared \
    wifi-sec.key-mgmt wpa-psk wifi-sec.psk "$AP_PASSWORD" >/dev/null 2>&1
  if nmcli con up "$AP_CON_NAME" >/dev/null 2>&1; then
    log "热点已开：连它后访问 http://10.42.0.1:10001"
  else
    log "热点启动失败（检查 dnsmasq-base 是否已安装、网卡是否支持 AP）"
  fi
}

# --- 主流程 --------------------------------------------------------------- #
nmcli radio wifi on >/dev/null 2>&1 || true

# 1) 已经连在某个已知网络上？保持不动。
cur=$(current_ssid) || cur=""
if [ -n "$cur" ] && psk_for "$cur" >/dev/null; then
  log "已连已知网络 '$cur'，保持不变"
  exit 0
fi

# 2) 在 SCAN_TIMEOUT 秒内扫描并连接已知网络。
deadline=$(( $(date +%s) + SCAN_TIMEOUT ))
while :; do
  nmcli dev wifi rescan ifname "$WIFI_IFACE" >/dev/null 2>&1 || true
  if found=$(visible_known); then
    ssid="${found%% *}"; psk="${found#* }"
    log "发现已知网络 '$ssid'，尝试连接"
    if nmcli dev wifi connect "$ssid" password "$psk" ifname "$WIFI_IFACE" >/dev/null 2>&1; then
      log "已连接 '$ssid'"
      exit 0
    fi
    log "连接 '$ssid' 失败，继续尝试"
  fi
  [ "$(date +%s)" -ge "$deadline" ] && break
  sleep 1
done

# 3) 回退：开热点。
log "${SCAN_TIMEOUT}s 内未找到已知网络，回退到热点"
start_ap
