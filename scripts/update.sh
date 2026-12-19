#!/usr/bin/env bash
set -euo pipefail

# Panel One-Click Updater with SHA-256 Verification, WAL-Safe Backup & Rollback
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[Panel] Please run as root"
  exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "[Panel] Unsupported arch: $ARCH"; exit 1 ;;
esac

INSTALL_DIR="/opt/panel"
UNIT_FILE="/etc/systemd/system/panel-server.service"
read_unit_env() {
  local key="$1"
  [ -f "$UNIT_FILE" ] || return 0
  grep -E "^Environment=${key}=" "$UNIT_FILE" 2>/dev/null | head -n1 | sed -E "s/^Environment=${key}=//; s/^[\"']//; s/[\"']\$//" || true
}
UNIT_DATA_DIR="$(read_unit_env PANEL_DATA_DIR)"
UNIT_WEB_PORT="$(read_unit_env PANEL_WEB_PORT)"
DATA_DIR="${PANEL_DATA_DIR:-${UNIT_DATA_DIR:-/opt/panel/data}}"
WEB_PORT="${PANEL_WEB_PORT:-${UNIT_WEB_PORT:-18888}}"
UPDATE_URL="${PANEL_UPDATE_URL:-}"
GH_REPO="${PANEL_GITHUB_REPO:-hugqq/Panel}"
LOCAL_FILE=""
SKIP_CHECKSUM="${PANEL_SKIP_CHECKSUM:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --url) UPDATE_URL="${2:-}"; shift 2 ;;
    --repo) GH_REPO="${2:-}"; shift 2 ;;
    --file) LOCAL_FILE="${2:-}"; shift 2 ;;
    --skip-checksum) SKIP_CHECKSUM="1"; shift ;;
    -h|--help)
      echo "Usage: update.sh [--url <binary_or_gz_url>] [--repo <owner/repo>] [--file <local_path>] [--skip-checksum]"
      exit 0
      ;;
    *) echo "[Panel] Unknown flag: $1"; exit 1 ;;
  esac
done

RELEASE_BASE=""
ASSET_NAME="panel-server-linux-${GOARCH}"
REQUIRE_CHECKSUM=0
if [ -z "$LOCAL_FILE" ] && [ -z "$UPDATE_URL" ] && [ -n "$GH_REPO" ]; then
  RELEASE_BASE="https://github.com/${GH_REPO}/releases/latest/download"
  UPDATE_URL="${RELEASE_BASE}/${ASSET_NAME}"
  REQUIRE_CHECKSUM=1
elif [ -n "$UPDATE_URL" ]; then
  ASSET_NAME="${UPDATE_URL##*/}"
  ASSET_NAME="${ASSET_NAME%%\?*}"
fi

if [ -z "$LOCAL_FILE" ] && [ -z "$UPDATE_URL" ]; then
  echo "[Panel] Missing update source: pass --url, --repo, or --file"
  exit 1
fi

TMP_RAW="$(mktemp)"
TMP_BIN="$(mktemp)"
CHECKSUMS_FILE="$(mktemp)"
trap 'rm -f "$TMP_RAW" "$TMP_BIN" "$CHECKSUMS_FILE"' EXIT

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
  local asset="$2"
  local required="${3:-0}"
  if [ "$SKIP_CHECKSUM" = "1" ] || [ ! -f "$CHECKSUMS_FILE" ]; then
    [ "$required" -eq 1 ] && [ "$SKIP_CHECKSUM" != "1" ] && {
      echo "[Panel] ERROR: checksums.txt missing; aborting update"
      return 1
    }
    return 0
  fi
  local expected
  expected=$(awk -v name="$asset" '{
    f=$2; sub(/^\.\//, "", f);
    if (f == name) { print $1; exit }
  }' "$CHECKSUMS_FILE")
  if [ -z "$expected" ]; then
    if [ "$required" -eq 1 ]; then
      echo "[Panel] ERROR: no SHA-256 entry for ${asset} in checksums.txt"
      return 1
    fi
    return 0
  fi
  local actual
  actual=$(sha256_file "$file_path")
  if [ -z "$actual" ]; then
    echo "[Panel] ERROR: sha256sum/shasum unavailable"
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    echo "[Panel] ERROR: SHA-256 mismatch for ${asset} (expected=${expected}, got=${actual})"
    return 1
  fi
  return 0
}

if [ -n "$LOCAL_FILE" ]; then
  cp -f "$LOCAL_FILE" "$TMP_RAW"
else
  if [ "$SKIP_CHECKSUM" != "1" ]; then
    if [ -n "$RELEASE_BASE" ]; then
      curl -fsSL --connect-timeout 15 --max-time 60 "${RELEASE_BASE}/checksums.txt" -o "$CHECKSUMS_FILE"
    else
      URL_DIR="${UPDATE_URL%/*}"
      curl -fsSL --connect-timeout 10 --max-time 30 "${URL_DIR}/checksums.txt" -o "$CHECKSUMS_FILE" 2>/dev/null || rm -f "$CHECKSUMS_FILE"
    fi
  fi
  echo "[Panel] Downloading update from ${UPDATE_URL}..."
  curl -fsSL --connect-timeout 15 --max-time 300 "$UPDATE_URL" -o "$TMP_RAW"
  if [ -f "$CHECKSUMS_FILE" ] || [ "$REQUIRE_CHECKSUM" -eq 1 ]; then
    echo "[Panel] Verifying SHA-256 checksum..."
    verify_sha256 "$TMP_RAW" "$ASSET_NAME" "$REQUIRE_CHECKSUM"
  fi
fi

# Support transparent .gz decompression if magic bytes match 1f 8b
MAGIC_HEX=$(od -An -tx1 -N2 "$TMP_RAW" | tr -d ' \n')
if [ "$MAGIC_HEX" = "1f8b" ]; then
  gzip -dc "$TMP_RAW" > "$TMP_BIN"
else
  mv -f "$TMP_RAW" "$TMP_BIN"
fi

# Verify ELF magic (\x7fELF -> 7f454c46) and e_machine architecture
ELF_HEX=$(od -An -tx1 -N4 "$TMP_BIN" | tr -d ' \n')
if [ "$ELF_HEX" != "7f454c46" ]; then
  echo "[Panel] Downloaded file is not a valid Linux ELF binary (magic=${ELF_HEX})"
  exit 1
fi
ELF_MACH=$(od -An -tx1 -j18 -N2 "$TMP_BIN" | tr -d ' \n')
EXPECT_MACH="3e00"
[ "$GOARCH" = "arm64" ] && EXPECT_MACH="b700"
if [ "$ELF_MACH" != "$EXPECT_MACH" ]; then
  echo "[Panel] ELF architecture mismatch (e_machine=${ELF_MACH}, expected=${EXPECT_MACH} for ${GOARCH})"
  exit 1
fi
chmod 0755 "$TMP_BIN"

mkdir -p "${DATA_DIR}/backups"
echo "[Panel] Stopping panel-server & backing up database..."
systemctl stop panel-server 2>/dev/null || true

BAK_DB=""
if [ -f "${DATA_DIR}/panel.db" ]; then
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DATA_DIR}/panel.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
  fi
  BAK_DB="${DATA_DIR}/backups/pre-update-$(date +%s).db"
  cp -f "${DATA_DIR}/panel.db" "$BAK_DB"
  [ -f "${DATA_DIR}/panel.db-wal" ] && cp -f "${DATA_DIR}/panel.db-wal" "${BAK_DB}-wal" || true
  [ -f "${DATA_DIR}/panel.db-shm" ] && cp -f "${DATA_DIR}/panel.db-shm" "${BAK_DB}-shm" || true
  ls -1t "${DATA_DIR}/backups"/pre-update-*.db 2>/dev/null | tail -n +11 | xargs -r -I{} rm -f "{}" "{}-wal" "{}-shm" || true
fi

if [ -f "${INSTALL_DIR}/panel-server" ]; then
  cp -f "${INSTALL_DIR}/panel-server" "${INSTALL_DIR}/panel-server.bak"
fi

mv -f "$TMP_BIN" "${INSTALL_DIR}/panel-server"
ln -sf "${INSTALL_DIR}/panel-server" /usr/local/bin/panel
echo "[Panel] Starting updated panel-server & running health check..."
systemctl start panel-server

HEALTH_OK=0
for _ in $(seq 1 12); do
  if curl -fsSk "https://127.0.0.1:${WEB_PORT}/api/v1/health" >/dev/null 2>&1 || curl -fsS "http://127.0.0.1:${WEB_PORT}/api/v1/health" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

if [ "$HEALTH_OK" -ne 1 ]; then
  echo "[Panel] Health check failed after restart! Rolling back to previous binary & DB..."
  systemctl stop panel-server 2>/dev/null || true
  if [ -f "${INSTALL_DIR}/panel-server.bak" ]; then
    mv -f "${INSTALL_DIR}/panel-server.bak" "${INSTALL_DIR}/panel-server"
  fi
  if [ -n "$BAK_DB" ] && [ -f "$BAK_DB" ]; then
    cp -f "$BAK_DB" "${DATA_DIR}/panel.db"
    if [ -f "${BAK_DB}-wal" ]; then
      cp -f "${BAK_DB}-wal" "${DATA_DIR}/panel.db-wal"
    else
      rm -f "${DATA_DIR}/panel.db-wal"
    fi
    if [ -f "${BAK_DB}-shm" ]; then
      cp -f "${BAK_DB}-shm" "${DATA_DIR}/panel.db-shm"
    else
      rm -f "${DATA_DIR}/panel.db-shm"
    fi
  fi
  systemctl start panel-server || true
  exit 1
fi

# Sync panel-agent binaries & helper scripts when updating from GitHub Release
if [ -n "$RELEASE_BASE" ]; then
  echo "[Panel] Syncing panel-agent binaries & helper scripts..."
  for a in amd64 arm64; do
    if curl -fsSL --connect-timeout 15 --max-time 300 "${RELEASE_BASE}/panel-agent-linux-${a}" -o "${INSTALL_DIR}/panel-agent-linux-${a}.new" 2>/dev/null; then
      if verify_sha256 "${INSTALL_DIR}/panel-agent-linux-${a}.new" "panel-agent-linux-${a}" 0; then
        mv -f "${INSTALL_DIR}/panel-agent-linux-${a}.new" "${INSTALL_DIR}/panel-agent-linux-${a}"
        chmod 0755 "${INSTALL_DIR}/panel-agent-linux-${a}"
      else
        rm -f "${INSTALL_DIR}/panel-agent-linux-${a}.new"
      fi
    else
      rm -f "${INSTALL_DIR}/panel-agent-linux-${a}.new"
    fi
  done
  if [ -f "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" ]; then
    ln -sf "${INSTALL_DIR}/panel-agent-linux-${GOARCH}" "${INSTALL_DIR}/panel-agent"
  fi
  for sc in update.sh uninstall.sh; do
    if curl -fsSL --connect-timeout 15 --max-time 60 "${RELEASE_BASE}/${sc}" -o "${INSTALL_DIR}/${sc}.new" 2>/dev/null; then
      if verify_sha256 "${INSTALL_DIR}/${sc}.new" "${sc}" 0; then
        mv -f "${INSTALL_DIR}/${sc}.new" "${INSTALL_DIR}/${sc}"
        chmod 0755 "${INSTALL_DIR}/${sc}"
      else
        rm -f "${INSTALL_DIR}/${sc}.new"
      fi
    else
      rm -f "${INSTALL_DIR}/${sc}.new"
    fi
  done
fi

echo "[Panel] Updated successfully -> $(/usr/local/bin/panel version 2>/dev/null || echo ok)"
