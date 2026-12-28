#!/bin/bash
# install-client.sh — Install and register Velociraptor client agent
# Usage: sudo VELOCIRAPTOR_SERVER=192.168.50.30 ./install-client.sh
set -euo pipefail
if (( $# > 1 )); then echo "Usage: $0 [client.config.yaml]" >&2; exit 2; fi
if (( $# == 1 )) && [[ ! -f "$1" || ! -r "$1" || ! -s "$1" ]]; then
  echo "Expected a readable, nonempty client configuration" >&2
  exit 2
fi

VELO_SERVER="${VELOCIRAPTOR_SERVER:-192.168.50.30}"
VELO_PORT="${VELOCIRAPTOR_PORT:-8000}"
VELO_VERSION="${VELOCIRAPTOR_VERSION:-0.72.3}"
INSTALL_DIR="/opt/velociraptor"
CONFIG_DIR="/etc/velociraptor"
LOG_DIR="/var/log/velociraptor"
ARCH=$(uname -m)

log()  { echo "[$(date +%H:%M:%S)] $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"
[[ -n "$VELO_SERVER" ]] || die "Set VELOCIRAPTOR_SERVER env var"

# ── Detect architecture ──────────────────────────────────────────────────────
case "$ARCH" in
  x86_64)  VELO_ARCH="linux-amd64" ;;
  aarch64) VELO_ARCH="linux-arm64" ;;
  *)       die "Unsupported architecture: $ARCH" ;;
esac

log "Installing Velociraptor client → server: $VELO_SERVER:$VELO_PORT"
log "Version: $VELO_VERSION | Arch: $VELO_ARCH"

# ── Install dependencies ─────────────────────────────────────────────────────
apt-get update -qq
apt-get install -y -qq curl wget jq

# ── Download Velociraptor binary ─────────────────────────────────────────────
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$LOG_DIR"

BINARY="$INSTALL_DIR/velociraptor"
DOWNLOAD_URL="https://github.com/Velocidex/velociraptor/releases/download/v${VELO_VERSION}/velociraptor-v${VELO_VERSION}-${VELO_ARCH}"

log "Downloading from: $DOWNLOAD_URL"
wget -q --show-progress -O "$BINARY" "$DOWNLOAD_URL"
chmod +x "$BINARY"

log "Binary installed at: $BINARY"
"$BINARY" version 2>/dev/null | grep -E "Version|BuildTime" || true

# Use the server-issued config or retain the existing one on upgrades.
CONFIG_FILE="$CONFIG_DIR/client.config.yaml"

if (( $# == 1 )); then
  # The server-issued configuration carries enrollment material.
  if [[ "$1" -ef "$CONFIG_FILE" ]]; then
    chmod 600 "$CONFIG_FILE"
  else
    install -m 600 -- "$1" "$CONFIG_FILE"
  fi
elif [[ ! -s "$CONFIG_FILE" ]]; then
  die "Provide the server-issued client.config.yaml as the first argument"
fi

log "Client config written: $CONFIG_FILE"

# ── Create systemd service ────────────────────────────────────────────────────
cat > /etc/systemd/system/velociraptor-client.service << SERVICE
[Unit]
Description=Velociraptor Client Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=$BINARY --config $CONFIG_FILE client
Restart=on-failure
RestartSec=10
StandardOutput=append:$LOG_DIR/client.log
StandardError=append:$LOG_DIR/client-error.log

[Install]
WantedBy=multi-user.target
SERVICE

# ── Enable and start service ─────────────────────────────────────────────────
systemctl daemon-reload
systemctl enable --now velociraptor-client.service

sleep 3
if systemctl is-active --quiet velociraptor-client.service; then
  log "✅ Velociraptor client running"
  log "   Check server UI at: https://$VELO_SERVER:8889"
  log "   Agent should appear in 'Clients' within 30 seconds"
else
  die "Service did not start — check: journalctl -u velociraptor-client -n 50"
fi

log "Done. Logs: $LOG_DIR/client.log"
