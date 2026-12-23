# Deployment guide

Target: **Debian 13 (trixie)** VM or dedicated hardware. Debian 12 (bookworm) is also supported by the installer. The stack itself runs on any Docker host.

## 1. Prerequisites

- A fresh Debian 13 VM (any hypervisor: KVM/Proxmox/VMware/VirtualBox/Hyper-V/cloud) or bare-metal machine, 2+ vCPU, 4+ GB RAM, 40+ GB disk (log retention grows with event volume; safety-class chain data is small, Loki holds 90 days of everything).
- Internet access during install (Docker images, apt packages). Runtime internet is optional (only the console update check needs it).
- DNS name for the host recommended (e.g. `mlp.plant.example.com`); the PoC default `localhost` works with a browser certificate warning.
- Machine network reachability for syslog `:514` (UDP+TCP) from your PLCs/machines.

## 2. Install (the only terminal step)

```bash
# on the target host, as a sudo user:
git clone https://github.com/LasseHedeby/machinery-logging-platform.git
cd machinery-logging-platform/deploy
sudo ./install.sh
```

`install.sh` (idempotent):
1. checks the OS (trixie/bookworm supported, warns otherwise),
2. installs base packages (`curl`, `openssl`, `ufw`, `chrony`, `jq`, `rsync`),
3. adds Docker's official apt repo (suite from `/etc/os-release`) and installs Docker CE + Compose plugin,
4. enables `docker` and `chrony`,
5. copies the repo to `/opt/machinery-logging`,
6. generates `deploy/.env` with random secrets (console admin password, session secret, Grafana admin, audit ingest token, machine push token) — mode 600,
7. creates `deploy/data/` directories (audit keys dir mode 700),
8. installs and enables the systemd unit `machinery-logging.service`,
9. configures `ufw` (SSH, 80/443/9443, syslog 514 — restrictable via `MACHINE_NETWORK=<cidr>`),
10. starts the stack and prints the console URL + generated admin password.

Useful env vars: `INSTALL_DIR` (default `/opt/machinery-logging`), `ENABLE_UFW=false` to skip the firewall, `MACHINE_NETWORK=192.168.10.0/24` to restrict syslog to the machine subnet.

## 3. First login (web only from here on)

1. Open `https://<host>/` — accept the certificate warning (PoC internal CA; see §5 for real certs).
2. Log in as `admin` with the password printed by `install.sh` (also in `deploy/.env`).
3. **Console → Users**: change the admin password (create a new admin, then disable the default one), and create your operators/auditors.
4. **Console → Status**: verify all cards are green (chain valid, targets up, disk, clock offset).
5. **Console → Classification policy**: review `config/policy.yaml` rules for your machines (see operations.md §2).
6. Optional: `cd deploy && ./smoke-test.sh` runs the full end-to-end check (also covers RBAC and the syslog path).

Other entry points:
- Grafana dashboards: `https://<host>/grafana/` (SSO — log in at the console first; direct visits without a session return 401).
- Portainer: `https://<host>:9443/` (admin role required; Portainer sets up its own admin user on first visit — SSO is a roadmap item).
- Audit API (auditor/admin): `https://<host>/api/audit/...` (e.g. `/api/audit/verify`, `/api/audit/export/interventions?format=csv`).

## 4. Onboarding machines

**Syslog (any PLC/edge device):** point the device's syslog to `<host>:514` (UDP or TCP). Example rsyslog on a Linux-based controller: `*.* @<host>:514` (UDP) or `*.* @@<host>:514` (TCP). Messages that are JSON event envelopes (docs/event-schema.md) are validated and classified by field rules; plain-text messages are classified by program name / source IP / regex rules and, if safety-class, wrapped as raw payloads into the chain.

**HTTPS push (controllers that can POST):** 
```bash
curl -X POST https://<host>/api/push \
  -H "X-Machine-Token: <MACHINE_PUSH_TOKEN from deploy/.env>" \
  -H "Content-Type: application/json" \
  -d @event.json        # event envelope per docs/event-schema.md
```

**MQTT:** publish to `machines/<machine_id>/events` (or `.../interventions`) on the internal broker. The broker is bound to `127.0.0.1` by default; to expose it to machines, publish `1883` in `docker-compose.yml` and enable TLS + authentication in `mosquitto.conf` first (hardening notes in operations.md).

The included **machine simulator** (`machine-sim`) demonstrates all paths out of the box; inject ad-hoc events with `curl -X POST http://127.0.0.1:8090/inject -d '{"event_type":"intervention.parameter_change","via":"both"}'` (host-local debug port).

## 5. TLS certificates

PoC default: Caddy `tls internal` (own CA, browser warning). For production:
- set `CADDY_DOMAIN=mlp.plant.example.com` in `deploy/.env` and create a DNS record, then either
- replace `tls internal` in `deploy/Caddyfile` with `tls /path/to/fullchain.pem /path/to/privkey.pem` (mount the certs into the caddy service), or
- let Caddy use public ACME (remove `tls internal`; ports 80/443 must be reachable).

Restart: `cd /opt/machinery-logging/deploy && docker compose --env-file .env up -d`.

## 6. Backup / restore

```bash
cd /opt/machinery-logging/deploy
sudo ./backup.sh                                   # stops stack, tars data+config+keys, restarts
sudo ./restore.sh /var/lib/machinery-logging/backups/mlp-backup-<ts>.tar.gz
./smoke-test.sh                                    # verify after restore
```

Backups include the audit **private key** — store them encrypted/off-site. Recommended cadence: daily backup, weekly chain export (`/api/audit/export/interventions?format=json`) archived off-site, monthly restore test. Console buttons for backup/restore are a v0.2 roadmap item; the scripts are the PoC mechanism.

## 7. Upgrading

Console → **Updates** → *Check GitHub releases now* (needs internet) → *Pull & apply update* (admin, audited into the chain). Equivalent CLI: `cd /opt/machinery-logging/deploy && docker compose --env-file .env pull && docker compose --env-file .env up -d`. Always run `./smoke-test.sh` afterwards. Pin notes: image tags are pinned in `docker-compose.yml`; bump them deliberately and record the change (the update itself is chain-audited).

## 8. Uninstall

```bash
sudo systemctl disable --now machinery-logging.service
cd /opt/machinery-logging/deploy && docker compose --env-file .env down
sudo rm -rf /opt/machinery-logging /var/lib/machinery-logging
# optional: sudo apt purge docker-ce ufw chrony; remove the docker apt repo
```

## 9. Dedicated hardware notes

- Any x86_64/arm64 machine that runs Debian 13 works; the compose file is architecture-agnostic (multi-arch images; the console's compose binary ADD is x86_64 — on arm64 set `COMPOSE_VERSION` build arg to the `docker-compose-linux-aarch64` asset or install the Debian `docker-compose-v2` package instead).
- For industrial PCs: ensure the RTC/chrony has reliable time sources (operations.md §5) — timestamp trust is a compliance control.
- Put the host in the machine network segment (or route syslog through a firewall allowing only `:514` from machine IPs).
