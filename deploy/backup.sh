#!/usr/bin/env bash
# Backup MLP: stops the stack, tars data + config + secrets, restarts.
# Usage: sudo ./backup.sh
# Env:   BACKUP_DIR=/var/lib/machinery-logging/backups  RETAIN=8
set -euo pipefail
umask 077

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo ./backup.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-/var/lib/machinery-logging/backups}"
RETAIN="${RETAIN:-8}"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
TS=$(date +%Y%m%d-%H%M%S)
OUT="$BACKUP_DIR/mlp-backup-$TS.tar.gz"

USE_SYSTEMD=false
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet machinery-logging.service 2>/dev/null; then
  USE_SYSTEMD=true
fi

cd "$REPO_ROOT"
echo "Stopping stack..."
if [[ "$USE_SYSTEMD" == "true" ]]; then
  # Stop via systemd so Restart=always cannot relaunch containers mid-tar.
  systemctl stop machinery-logging.service
  restart() { systemctl start machinery-logging.service; }
else
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml stop
  restart() { docker compose --env-file deploy/.env -f deploy/docker-compose.yml start; }
fi
trap restart EXIT

echo "Writing $OUT (mode 0600) ..."
tar czf "$OUT" \
  deploy/data \
  config \
  deploy/.env \
  deploy/docker-compose.yml \
  deploy/Caddyfile \
  deploy/loki deploy/alloy deploy/prometheus deploy/mosquitto deploy/grafana
chmod 600 "$OUT"

echo "Restarting stack..."
restart
trap - EXIT

# retain only the newest $RETAIN backups
ls -1t "$BACKUP_DIR"/mlp-backup-*.tar.gz 2>/dev/null | tail -n +$((RETAIN + 1)) | xargs -r rm -f

echo "Backup complete: $OUT"
echo "Retained $RETAIN most recent backups in $BACKUP_DIR"
echo "NOTE: the archive contains the audit private key (deploy/data/audit-keys) — store it securely."
