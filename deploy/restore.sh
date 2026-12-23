#!/usr/bin/env bash
# Restore MLP from a backup created by backup.sh.
# Usage: sudo ./restore.sh /path/to/mlp-backup-YYYYMMDD-HHMMSS.tar.gz
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo ./restore.sh <backup.tar.gz>" >&2
  exit 1
fi

ARCHIVE="${1:?usage: sudo ./restore.sh <backup.tar.gz|.tar.gz.enc|.tar.gz.age>}"
[[ -f "$ARCHIVE" ]] || { echo "archive not found: $ARCHIVE" >&2; exit 1; }

TMP_ARCHIVE=""
cleanup_tmp() { [[ -n "$TMP_ARCHIVE" ]] && rm -f "$TMP_ARCHIVE"; }
trap cleanup_tmp EXIT

if [[ "$ARCHIVE" == *.enc ]]; then
  : "${BACKUP_PASSPHRASE:?set BACKUP_PASSPHRASE to decrypt .enc backup}"
  TMP_ARCHIVE=$(mktemp /tmp/mlp-restore.XXXXXX.tar.gz)
  chmod 600 "$TMP_ARCHIVE"
  openssl enc -d -aes-256-cbc -pbkdf2 -in "$ARCHIVE" -out "$TMP_ARCHIVE" -pass env:BACKUP_PASSPHRASE
  ARCHIVE="$TMP_ARCHIVE"
elif [[ "$ARCHIVE" == *.age ]]; then
  : "${BACKUP_AGE_IDENTITY:?set BACKUP_AGE_IDENTITY path to decrypt .age backup}"
  TMP_ARCHIVE=$(mktemp /tmp/mlp-restore.XXXXXX.tar.gz)
  chmod 600 "$TMP_ARCHIVE"
  age -d -i "$BACKUP_AGE_IDENTITY" -o "$TMP_ARCHIVE" "$ARCHIVE"
  ARCHIVE="$TMP_ARCHIVE"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# Reject archives with absolute paths or '..' path traversal before extracting.
if tar tzf "$ARCHIVE" | grep -Eq '(^/|^\.\./|/\.\./|/\.\.$)'; then
  echo "ERROR: archive contains unsafe paths (absolute or '..')" >&2
  exit 1
fi

USE_SYSTEMD=false
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files machinery-logging.service >/dev/null 2>&1; then
  if systemctl is-active --quiet machinery-logging.service 2>/dev/null || systemctl is-enabled --quiet machinery-logging.service 2>/dev/null; then
    USE_SYSTEMD=true
  fi
fi

echo "Stopping stack (if running)..."
if [[ "$USE_SYSTEMD" == "true" ]]; then
  # Stop via systemd so Restart=always cannot relaunch containers mid-extract.
  systemctl stop machinery-logging.service 2>/dev/null || true
else
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml stop 2>/dev/null || true
fi

echo "Extracting $ARCHIVE into $REPO_ROOT ..."
tar xzf "$ARCHIVE"

echo "Starting stack..."
if [[ "$USE_SYSTEMD" == "true" ]]; then
  systemctl start machinery-logging.service
else
  cd deploy
  docker compose --env-file .env up -d --build
fi

echo "Restore complete."
echo "Next: ./smoke-test.sh to verify the platform and the audit chain."
