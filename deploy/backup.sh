#!/usr/bin/env bash
# Backup MLP: stops the stack, tars data + config + secrets, restarts.
# Usage: sudo ./backup.sh
# Env:   BACKUP_DIR=/var/lib/machinery-logging/backups  RETAIN=8
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo ./backup.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-/var/lib/machinery-logging/backups}"
RETAIN="${RETAIN:-8}"
mkdir -p "$BACKUP_DIR"
TS=$(date +%Y%m%d-%H%M%S)
OUT="$BACKUP_DIR/mlp-backup-$TS.tar.gz"

cd "$REPO_ROOT"
echo "Stopping stack..."
docker compose --env-file deploy/.env -f deploy/docker-compose.yml stop
restart() { docker compose --env-file deploy/.env -f deploy/docker-compose.yml start; }
trap restart EXIT

echo "Writing $OUT ..."
tar czf "$OUT" \
  deploy/data \
  config \
  deploy/.env \
  deploy/docker-compose.yml \
  deploy/Caddyfile \
  deploy/loki deploy/alloy deploy/prometheus deploy/mosquitto deploy/grafana

echo "Restarting stack..."
restart
trap - EXIT

# retain only the newest $RETAIN backups
ls -1t "$BACKUP_DIR"/mlp-backup-*.tar.gz 2>/dev/null | tail -n +$((RETAIN + 1)) | xargs -r rm -f

echo "Backup complete: $OUT"
echo "Retained $RETAIN most recent backups in $BACKUP_DIR"
echo "NOTE: the archive contains the audit private key (deploy/data/audit-keys) — store it securely."
