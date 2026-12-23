#!/usr/bin/env bash
# MLP install — one-time host preparation (the ONLY terminal step).
# Reference OS: Debian 13 (trixie). Debian 12 (bookworm) also supported.
# After this, all day-2 operation happens in the web console (https://<host>/).
#
# Usage:  sudo ./install.sh
# Env:    INSTALL_DIR=/opt/machinery-logging  ENABLE_UFW=true
#         MACHINE_NETWORK=192.168.10.0/24   (restrict syslog :514 to this subnet)
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/machinery-logging}"
ENABLE_UFW="${ENABLE_UFW:-true}"
MACHINE_NETWORK="${MACHINE_NETWORK:-}"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo ./install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "== 1/9 OS check =="
. /etc/os-release
case "${VERSION_CODENAME:-}" in
  trixie|bookworm) echo "OS: ${PRETTY_NAME} — supported" ;;
  *) echo "WARNING: ${PRETTY_NAME:-unknown OS} is untested. Supported: Debian 13 (trixie), Debian 12 (bookworm)." ;;
esac

echo "== 2/9 base packages =="
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl gnupg openssl ufw chrony jq rsync

echo "== 3/9 Docker CE =="
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
systemctl enable --now chrony

echo "== 4/9 install repo to $INSTALL_DIR =="
mkdir -p "$INSTALL_DIR"
rsync -a --delete \
  --exclude '.git' \
  --exclude 'deploy/data' \
  --exclude 'deploy/.env' \
  "$REPO_ROOT/" "$INSTALL_DIR/"
cd "$INSTALL_DIR/deploy"

echo "== 5/9 generate .env with secrets =="
if [[ ! -f .env ]]; then
  cp .env.example .env
  gen() { openssl rand -hex 32; }
  gen_pw() { openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | cut -c1-20; }
  sed -i "s|^CONSOLE_ADMIN_PASSWORD=.*|CONSOLE_ADMIN_PASSWORD=$(gen_pw)|" .env
  sed -i "s|^CONSOLE_SECRET_KEY=.*|CONSOLE_SECRET_KEY=$(gen)|" .env
  sed -i "s|^GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=$(gen)|" .env
  sed -i "s|^AUDIT_INGEST_TOKEN=.*|AUDIT_INGEST_TOKEN=$(gen)|" .env
  sed -i "s|^MACHINE_PUSH_TOKEN=.*|MACHINE_PUSH_TOKEN=$(gen)|" .env
  chmod 600 .env
  echo "generated .env (mode 600)"
else
  echo ".env exists — keeping it"
fi

echo "== 6/9 data directories =="
mkdir -p data/logs/incoming data/logs/classified data/logs/spool data/logs/rsyslog-queue \
         data/loki data/grafana data/prometheus data/audit data/audit-keys \
         data/console data/portainer data/mosquitto data/caddy-data data/caddy-config
chmod 700 data/audit-keys
chmod 750 "$INSTALL_DIR/config"
chmod 640 "$INSTALL_DIR/config/policy.yaml"
[[ -f "$INSTALL_DIR/config/machines.yaml" ]] && chmod 640 "$INSTALL_DIR/config/machines.yaml"
if [[ -f "$INSTALL_DIR/deploy/logrotate/mlp-logs" && -d /etc/logrotate.d ]]; then
  sed "s|/opt/machinery-logging|$INSTALL_DIR|g" "$INSTALL_DIR/deploy/logrotate/mlp-logs" > /etc/logrotate.d/mlp-logs
  chmod 644 /etc/logrotate.d/mlp-logs
fi
# Container images run as non-root users; bind-mounted host dirs must be
# owned by the matching UID or the containers cannot write (crash-loop).
#   loki       -> uid 10001 (grafana/loki image)
#   grafana    -> uid 472   (grafana/grafana image)
#   prometheus -> uid 65534 (prom/prometheus image runs as "nobody")
chown -R 10001:10001 data/loki
chown -R 472:472     data/grafana
chown -R 65534:65534 data/prometheus

echo "== 7/9 systemd unit =="
cat > /etc/systemd/system/machinery-logging.service <<EOF
[Unit]
Description=Machinery Logging Platform (Docker Compose)
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/deploy
ExecStart=/usr/bin/docker compose --env-file .env up
ExecStop=/usr/bin/docker compose --env-file .env down
Restart=always
RestartSec=10
TimeoutStopSec=180

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable machinery-logging.service

echo "== 8/9 firewall (ufw) =="
if [[ "$ENABLE_UFW" == "true" ]]; then
  ufw allow OpenSSH
  ufw allow 80/tcp  comment 'MLP HTTP redirect'
  ufw allow 443/tcp comment 'MLP HTTPS console'
  ufw allow 9443/tcp comment 'MLP Portainer'
  if [[ -n "$MACHINE_NETWORK" ]]; then
    ufw allow from "$MACHINE_NETWORK" to any port 514 proto udp comment 'MLP machine syslog'
    ufw allow from "$MACHINE_NETWORK" to any port 514 proto tcp comment 'MLP machine syslog'
    # Docker publishes ports via iptables DNAT/FORWARD, bypassing UFW INPUT rules.
    # Enforce MACHINE_NETWORK on DOCKER-USER via /etc/ufw/after.rules so syslog :514
    # is genuinely restricted even for Docker-forwarded traffic.
    AFTER_RULES="/etc/ufw/after.rules"
    sed -i '/# BEGIN MLP DOCKER-USER/,/# END MLP DOCKER-USER/d' "$AFTER_RULES"
    cat >> "$AFTER_RULES" <<EOF
# BEGIN MLP DOCKER-USER
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -s 127.0.0.0/8 -j RETURN
-A DOCKER-USER -s 172.16.0.0/12 -j RETURN
-A DOCKER-USER -s ${MACHINE_NETWORK} -p udp --dport 514 -j RETURN
-A DOCKER-USER -s ${MACHINE_NETWORK} -p tcp --dport 514 -j RETURN
-A DOCKER-USER -p udp --dport 514 -j DROP
-A DOCKER-USER -p tcp --dport 514 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
# END MLP DOCKER-USER
EOF
  else
    echo "NOTE: MACHINE_NETWORK not set — allowing syslog :514 from anywhere."
    echo "      Re-run with MACHINE_NETWORK=<cidr> to restrict, or: ufw delete allow 514/udp && ufw delete allow 514/tcp"
    ufw allow 514/udp comment 'MLP machine syslog'
    ufw allow 514/tcp comment 'MLP machine syslog'
  fi
  ufw --force enable
  ufw reload || true
else
  echo "ENABLE_UFW=false — skipping firewall configuration"
fi

echo "== 9/9 start stack =="
systemctl restart machinery-logging.service
sleep 8
docker compose --env-file .env ps

HOST_IP=$(hostname -I | awk '{print $1}')
ADMIN_PW=$(grep '^CONSOLE_ADMIN_PASSWORD=' .env | cut -d= -f2-)
cat <<EOF

============================================================
MLP installed and started.

  Console:        https://${HOST_IP}/          (user: admin)
  Admin password: ${ADMIN_PW}
                  (change it in Console -> Users)
  Grafana:        https://${HOST_IP}/grafana/  (SSO via console login)
  Portainer:      https://${HOST_IP}:9443/     (admin role; first visit sets its own password)
  Machine syslog: udp/tcp ${HOST_IP}:514
  Machine push:   POST https://${HOST_IP}/api/push  (header X-Machine-Token)

PoC note: Caddy uses an internal CA certificate — expect a browser warning.
Logs:    journalctl -u machinery-logging -f
Smoke:   cd $INSTALL_DIR/deploy && ./smoke-test.sh
Backup:  cd $INSTALL_DIR/deploy && sudo ./backup.sh
============================================================
EOF
