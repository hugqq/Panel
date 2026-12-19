#!/usr/bin/env bash
set -euo pipefail

# Panel Clean One-Click Uninstaller
# Preserves Docker containers, Nginx/OpenResty sites, and user files outside /opt/panel.
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[Panel] Please run as root (sudo bash uninstall.sh)"
  exit 1
fi

YES=0
KEEP_DATA=0
while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) YES=1; shift ;;
    --keep-data) KEEP_DATA=1; shift ;;
    -h|--help)
      echo "Usage: uninstall.sh [--yes|-y] [--keep-data]"
      exit 0
      ;;
    *) echo "[Panel] Unknown flag: $1"; exit 1 ;;
  esac
done

if [ "$YES" -ne 1 ]; then
  printf "This will stop and remove Panel from /opt/panel (Docker containers & sites are preserved).\n"
  printf "Type 'yes' to continue: "
  read -r ANS
  if [ "$ANS" != "yes" ]; then
    echo "[Panel] Cancelled."
    exit 0
  fi
fi

CUSTOM_DATA_DIR="${PANEL_DATA_DIR:-}"
if [ -z "$CUSTOM_DATA_DIR" ] && [ -f /etc/systemd/system/panel-server.service ]; then
  CUSTOM_DATA_DIR="$(grep -E '^Environment=PANEL_DATA_DIR=' /etc/systemd/system/panel-server.service 2>/dev/null | head -n1 | sed -E 's/^Environment=PANEL_DATA_DIR=//; s/^["'\'']//; s/["'\'']$//' || true)"
fi

echo "[Panel] Stopping and disabling systemd services..."
for unit in panel-server panel-agent panel-iperf3 panel-acme-renew.timer panel-acme-renew.service; do
  systemctl disable --now "$unit" 2>/dev/null || true
done
for ufile in /etc/systemd/system/panel-tunnel-*.service; do
  [ -e "$ufile" ] || continue
  uname="$(basename "$ufile")"
  systemctl disable --now "$uname" 2>/dev/null || true
  rm -f "$ufile"
done
rm -f \
  /etc/systemd/system/panel-server.service \
  /etc/systemd/system/panel-agent.service \
  /etc/systemd/system/panel-iperf3.service \
  /etc/systemd/system/panel-acme-renew.timer \
  /etc/systemd/system/panel-acme-renew.service
systemctl daemon-reload 2>/dev/null || true
systemctl reset-failed 2>/dev/null || true

if [ -f /var/lib/panel-iperf3.fwport ]; then
  FW_PORT=$(tr -cd '0-9' < /var/lib/panel-iperf3.fwport || true)
  if [ -n "$FW_PORT" ] && [ "$FW_PORT" -ge 1 ] 2>/dev/null && [ "$FW_PORT" -le 65535 ] 2>/dev/null; then
    echo "[Panel] Closing iperf3 firewall port ${FW_PORT}..."
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
      ufw delete allow "${FW_PORT}/tcp" >/dev/null 2>&1 || true
      ufw delete allow "${FW_PORT}/udp" >/dev/null 2>&1 || true
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      firewall-cmd --permanent --remove-port="${FW_PORT}/tcp" --remove-port="${FW_PORT}/udp" >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
    fi
  fi
  rm -f /var/lib/panel-iperf3.fwport
fi

echo "[Panel] Cleaning managed nftables rules..."
if command -v nft >/dev/null 2>&1; then
  nft delete table inet panel_fw 2>/dev/null || true
fi
rm -f /etc/nftables.d/panel_fw.nft

rm -f /usr/local/bin/panel

if [ "$KEEP_DATA" -eq 1 ]; then
  echo "[Panel] Removing binaries while preserving data..."
  rm -f \
    /opt/panel/panel-server \
    /opt/panel/panel-server.bak \
    /opt/panel/panel-agent \
    /opt/panel/panel-agent-linux-* \
    /opt/panel/*.sh
else
  echo "[Panel] Removing /opt/panel completely..."
  rm -rf /opt/panel
  if [ -n "$CUSTOM_DATA_DIR" ] && [ "$CUSTOM_DATA_DIR" != "/" ] && [ "$CUSTOM_DATA_DIR" != "/opt/panel/data" ]; then
    echo "[Panel] Removing custom data dir ${CUSTOM_DATA_DIR}..."
    rm -rf "$CUSTOM_DATA_DIR"
  fi
fi

echo "[Panel] Uninstalled cleanly. Docker containers and websites remain untouched."
