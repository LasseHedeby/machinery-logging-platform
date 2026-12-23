#!/usr/bin/env bash
# Restore MLP from a backup created by backup.sh.
# Usage: sudo ./restore.sh /path/to/mlp-backup-YYYYMMDD-HHMMSS.tar.gz
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo ./restore.sh <backup.tar.gz>" >&2
  exit 1
fi

ARCHIVE="${1:?usage: sudo ./restore.sh <backup.tar.gz>}"
[[ -f "$ARCHIVE" ]] || { echo "archive not found: $ARCHIVE" >&2; exit 1; }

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
