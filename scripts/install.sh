#!/usr/bin/env bash
set -euo pipefail

# Panel One-Click Installer (amd64 / arm64) with SHA-256 verification
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[Panel] Please run as root (sudo bash install.sh)"
  exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "[Panel] Unsupported arch: $ARCH"; exit 1 ;;
esac

INSTALL_DIR="/opt/panel"
DATA_DIR="${PANEL_DATA_DIR:-/opt/panel/data}"
WEB_PORT="${PANEL_WEB_PORT:-18888}"
API_PORT="${PANEL_API_PORT:-19999}"
BASE_URL="${PANEL_RELEASE_URL:-}"
GH_REPO="${PANEL_GITHUB_REPO:-hugqq/Panel}"
SKIP_CHECKSUM="${PANEL_SKIP_CHECKSUM:-0}"

if [ -z "$BASE_URL" ] && [ -n "$GH_REPO" ]; then
  BASE_URL="https://github.com/${GH_REPO}/releases/latest/download"
fi

mkdir -p "$INSTALL_DIR" "$DATA_DIR"
chmod 0700 "$DATA_DIR" || true

CHECKSUMS_FILE=""
INIT_PASS_FILE="${DATA_DIR}/.init_pass"
cleanup() {
  [ -n "$CHECKSUMS_FILE" ] && rm -f "$CHECKSUMS_FILE" || true
  rm -f "$INIT_PASS_FILE" || true
}
trap cleanup EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo ""
  fi
}

verify_sha256() {
  local file_path="$1"
  local asset_name="$2"
  if [ "$SKIP_CHECKSUM" = "1" ]; then
    echo "[Panel] WARNING: skipping SHA-256 check for ${asset_name} (PANEL_SKIP_CHECKSUM=1)"
    return 0
  fi
  if [ -z "$CHECKSUMS_FILE" ] || [ ! -f "$CHECKSUMS_FILE" ]; then
    echo "[Panel] ERROR: checksums.txt missing; cannot verify ${asset_name} (set PANEL_SKIP_CHECKSUM=1 to bypass)"
    return 1
  fi
  local expected
  expected=$(awk -v name="$asset_name" '{
    f=$2; sub(/^\.\//, "", f);
    if (f == name) { print $1; exit }
  }' "$CHECKSUMS_FILE")
  if [ -z "$expected" ]; then
    echo "[Panel] ERROR: no checksum entry for ${asset_name} in checksums.txt"
    return 1
  fi
  local actual
  actual=$(sha256_file "$file_path")
  if [ -z "$actual" ]; then
    echo "[Panel] ERROR: neither sha256sum nor shasum found on host"
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    echo "[Panel] ERROR: SHA-256 mismatch for ${asset_name} (expected=${expected}, got=${actual})"
    return 1
  fi
  return 0
}

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

copy_local_agents() {
  local src_dir="$1"
  for a in amd64 arm64; do
    if [ -f "${src_dir}/panel-agent-linux-${a}" ]; then
      cp -f "${src_dir}/panel-agent-linux-${a}" "${INSTALL_DIR}/panel-agent-linux-${a}.new"
      mv -f "${INSTALL_DIR}/panel-agent-linux-${a}.new" "${INSTALL_DIR}/panel-agent-linux-${a}"
      chmod 0755 "${INSTALL_DIR}/panel-agent-linux-${a}"
    fi
  done
  if [ -f "${src_dir}/panel-agent" ] && [ ! -f "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" ]; then
    cp -f "${src_dir}/panel-agent" "${INSTALL_DIR}/panel-agent-linux-${GOARCH}.new"
    mv -f "${INSTALL_DIR}/panel-agent-linux-${GOARCH}.new" "${INSTALL_DIR}/panel-agent-linux-${GOARCH}"
    chmod 0755 "${INSTALL_DIR}/panel-agent-linux-${GOARCH}"
  fi
  if [ -f "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" ]; then
    ln -sf "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" "${INSTALL_DIR}/panel-agent"
  fi
}

if [ "${PANEL_LOCAL_INSTALL:-0}" = "1" ] && [ -n "$SCRIPT_DIR" ] && [ -f "${SCRIPT_DIR}/panel-server" ]; then
  cp -f "${SCRIPT_DIR}/panel-server" "${INSTALL_DIR}/panel-server.new"
  mv -f "${INSTALL_DIR}/panel-server.new" "${INSTALL_DIR}/panel-server"
  copy_local_agents "$SCRIPT_DIR"
elif [ "${PANEL_LOCAL_INSTALL:-0}" = "1" ] && [ -f "./panel-server" ]; then
  cp -f "./panel-server" "${INSTALL_DIR}/panel-server.new"
  mv -f "${INSTALL_DIR}/panel-server.new" "${INSTALL_DIR}/panel-server"
  copy_local_agents "."
elif [ -n "$BASE_URL" ]; then
  if [ "$SKIP_CHECKSUM" != "1" ]; then
    CHECKSUMS_FILE="$(mktemp)"
    echo "[Panel] Fetching checksums from ${BASE_URL}/checksums.txt..."
    if ! curl -fsSL --connect-timeout 15 --max-time 60 "${BASE_URL}/checksums.txt" -o "$CHECKSUMS_FILE"; then
      echo "[Panel] ERROR: failed to download checksums.txt (set PANEL_SKIP_CHECKSUM=1 to bypass)"
      exit 1
    fi
  fi

  echo "[Panel] Downloading panel-server (linux/${GOARCH}) from ${BASE_URL}..."
  curl -fsSL --connect-timeout 15 --max-time 300 "${BASE_URL}/panel-server-linux-${GOARCH}" -o "${INSTALL_DIR}/panel-server.new"
  verify_sha256 "${INSTALL_DIR}/panel-server.new" "panel-server-linux-${GOARCH}"
  mv -f "${INSTALL_DIR}/panel-server.new" "${INSTALL_DIR}/panel-server"

  for a in amd64 arm64; do
    if curl -fsSL --connect-timeout 15 --max-time 300 "${BASE_URL}/panel-agent-linux-${a}" -o "${INSTALL_DIR}/panel-agent-linux-${a}.new" 2>/dev/null; then
      if verify_sha256 "${INSTALL_DIR}/panel-agent-linux-${a}.new" "panel-agent-linux-${a}"; then
        mv -f "${INSTALL_DIR}/panel-agent-linux-${a}.new" "${INSTALL_DIR}/panel-agent-linux-${a}"
        chmod 0755 "${INSTALL_DIR}/panel-agent-linux-${a}"
      else
        rm -f "${INSTALL_DIR}/panel-agent-linux-${a}.new"
        [ "$a" = "$GOARCH" ] && exit 1 || echo "[Panel] WARNING: panel-agent-linux-${a} checksum verification failed; skipped"
      fi
    else
      rm -f "${INSTALL_DIR}/panel-agent-linux-${a}.new"
      if [ "$a" != "$GOARCH" ]; then
        echo "[Panel] WARNING: failed to fetch cross-arch panel-agent-linux-${a} (optional)"
      fi
    fi
  done
  if [ -f "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" ]; then
    ln -sf "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" "${INSTALL_DIR}/panel-agent"
  fi

  for sc in update.sh uninstall.sh; do
    if curl -fsSL --connect-timeout 15 --max-time 60 "${BASE_URL}/${sc}" -o "${INSTALL_DIR}/${sc}.new" 2>/dev/null; then
      if [ "$SKIP_CHECKSUM" = "1" ] || verify_sha256 "${INSTALL_DIR}/${sc}.new" "${sc}"; then
        mv -f "${INSTALL_DIR}/${sc}.new" "${INSTALL_DIR}/${sc}"
      else
        rm -f "${INSTALL_DIR}/${sc}.new"
        exit 1
      fi
    else
      rm -f "${INSTALL_DIR}/${sc}.new"
    fi
  done
else
  echo "[Panel] Set PANEL_RELEASE_URL / PANEL_GITHUB_REPO, or place panel-server next to install.sh"
  exit 1
fi

for s in install.sh update.sh uninstall.sh; do
  if [ -n "$SCRIPT_DIR" ] && [ -f "${SCRIPT_DIR}/${s}" ] && [ "${SCRIPT_DIR}/${s}" != "${INSTALL_DIR}/${s}" ]; then
    cp -f "${SCRIPT_DIR}/${s}" "${INSTALL_DIR}/${s}"
  fi
  [ -f "${INSTALL_DIR}/${s}" ] && chmod 0755 "${INSTALL_DIR}/${s}" || true
done

chmod 0755 "${INSTALL_DIR}/panel-server"
[ -f "${INSTALL_DIR}/panel-agent" ] && chmod 0755 "${INSTALL_DIR}/panel-agent" || true
ln -sf "${INSTALL_DIR}/panel-server" /usr/local/bin/panel

if [ -n "${PANEL_INIT_PASS:-}" ]; then
  (umask 077 && printf '%s\n' "${PANEL_INIT_PASS}" > "$INIT_PASS_FILE")
fi

cat >/etc/systemd/system/panel-server.service <<EOF
[Unit]
Description=Panel Minimalist Server Ops Master
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
Environment=PANEL_DATA_DIR=${DATA_DIR}
Environment=PANEL_WEB_PORT=${WEB_PORT}
Environment=PANEL_API_PORT=${API_PORT}
ExecStart=${INSTALL_DIR}/panel-server
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable panel-server
systemctl restart panel-server

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "${WEB_PORT}/tcp" >/dev/null 2>&1 || true
  ufw allow "${API_PORT}/tcp" >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="${WEB_PORT}/tcp" --add-port="${API_PORT}/tcp" >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

for _ in $(seq 1 15); do
  if curl -fsSk "https://127.0.0.1:${WEB_PORT}/api/v1/health" >/dev/null 2>&1 || curl -fsS "http://127.0.0.1:${WEB_PORT}/api/v1/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
rm -f "$INIT_PASS_FILE" || true

systemctl is-active panel-server >/dev/null
SCHEME="http"
if curl -fsSk "https://127.0.0.1:${WEB_PORT}/api/v1/health" >/dev/null 2>&1; then
  SCHEME="https"
fi
IP=$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
ENT_PATH=$(/usr/local/bin/panel info 2>/dev/null | awk '/^Entrance/{print $3}' || true)
if [ "$ENT_PATH" = "(disabled)" ]; then
  ENT_PATH=""
elif [ -z "$ENT_PATH" ]; then
  ENT_PATH="/panel"
fi

echo "=============================================="
echo " PANEL installed successfully"
echo " Version  : $(/usr/local/bin/panel version 2>/dev/null || echo unknown)"
echo " URL      : ${SCHEME}://${IP}:${WEB_PORT}${ENT_PATH}"
echo " Hub Port : ${API_PORT}"
[ -f "${DATA_DIR}/init_admin.txt" ] && cat "${DATA_DIR}/init_admin.txt"
echo " CLI      : panel info | panel update | panel uninstall"
echo "=============================================="
