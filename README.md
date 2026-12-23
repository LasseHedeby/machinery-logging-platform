# Machinery Logging Platform (MLP)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <a href="docs/compliance-mapping.md"><img src="https://img.shields.io/badge/EU_Machinery_Regulation-2023%2F1230-003399" alt="EU Machinery Regulation 2023/1230"></a>
  <a href="docs/compliance-mapping.md"><img src="https://img.shields.io/badge/Standard-prEN_50742_(draft)-informational" alt="prEN 50742"></a>
  <a href="deploy/docker-compose.yml"><img src="https://img.shields.io/badge/Docker_Compose-16_services-2496ED?logo=docker&logoColor=white" alt="Docker Compose"></a>
  <a href="services/"><img src="https://img.shields.io/badge/Python-3.12%2B_(stdlib--first)-3776AB?logo=python&logoColor=white" alt="Python 3.12+"></a>
  <a href="docs/deployment.md"><img src="https://img.shields.io/badge/Target_OS-Debian_13_(trixie)-A81D33?logo=debian&logoColor=white" alt="Debian 13"></a>
  <a href="https://github.com/LasseHedeby/machinery-logging-platform/commits/main"><img src="https://img.shields.io/github/last-commit/LasseHedeby/machinery-logging-platform" alt="Last commit"></a>
  <a href="https://github.com/LasseHedeby/machinery-logging-platform/issues"><img src="https://img.shields.io/github/issues/LasseHedeby/machinery-logging-platform" alt="GitHub issues"></a>
</p>

Open-source, tamper-evident logging platform for machinery — built to help machine builders and operators meet the intervention-logging requirements of the **EU Machinery Regulation (EU) 2023/1230** (Annex III, sections 1.1.9 and 1.2.1), with reference to draft standard **prEN 50742** *"Safety of machinery – Protection against corruption"*.

> **Status: proof of concept.** This repository is a demonstrator, not a certified safety product and not ready for production use. See [Compliance disclaimer](#compliance-disclaimer).

## Technology Stack

<p align="center">
  <a href="https://www.debian.org/"><img src="https://img.shields.io/badge/Debian_13-A81D33?style=for-the-badge&logo=debian&logoColor=white" alt="Debian 13"></a>
  <a href="https://docs.docker.com/compose/"><img src="https://img.shields.io/badge/Docker_Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Compose"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://caddyserver.com/"><img src="https://img.shields.io/badge/Caddy-1F88C0?style=for-the-badge&logo=caddy&logoColor=white" alt="Caddy"></a>
  <a href="https://grafana.com/"><img src="https://img.shields.io/badge/Grafana-F46800?style=for-the-badge&logo=grafana&logoColor=white" alt="Grafana"></a>
  <a href="https://grafana.com/oss/loki/"><img src="https://img.shields.io/badge/Grafana_Loki-F46800?style=for-the-badge&logo=grafana&logoColor=white" alt="Grafana Loki"></a>
  <a href="https://grafana.com/oss/alloy/"><img src="https://img.shields.io/badge/Grafana_Alloy-F46800?style=for-the-badge&logo=grafana&logoColor=white" alt="Grafana Alloy"></a>
  <a href="https://prometheus.io/"><img src="https://img.shields.io/badge/Prometheus-E6522C?style=for-the-badge&logo=prometheus&logoColor=white" alt="Prometheus"></a>
  <a href="https://mosquitto.org/"><img src="https://img.shields.io/badge/Eclipse_Mosquitto-3C5280?style=for-the-badge&logo=eclipsemosquitto&logoColor=white" alt="Eclipse Mosquitto"></a>
  <a href="https://www.portainer.io/"><img src="https://img.shields.io/badge/Portainer_CE-13BEF9?style=for-the-badge&logo=portainer&logoColor=white" alt="Portainer CE"></a>
  <a href="https://www.rsyslog.com/"><img src="https://img.shields.io/badge/rsyslog_(UDP%2FTCP%2FTLS)-222222?style=for-the-badge&logo=linux&logoColor=FCC624" alt="rsyslog"></a>
  <a href="https://www.sqlite.org/"><img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite"></a>
  <a href="https://opcfoundation.org/"><img src="https://img.shields.io/badge/OPC_UA-005A9C?style=for-the-badge" alt="OPC UA"></a>
</p>

## Why this project

The Machinery Regulation (EU) 2023/1230 applies from **20 January 2027** and makes cybersecurity a *safety* requirement:

- **Annex III, 1.1.9 – Protection against corruption:** connecting any device (local or remote) to a machine must not lead to a hazardous situation; safety-critical software must be identified and **evidence of interventions must be collected**.
- **Annex III, 1.2.1(a):** control systems must withstand reasonably foreseeable malicious attempts from third parties.
- **Annex III, 1.2.1(f):** a **tracing log of intervention data and of safety-software versions** uploaded after placing on the market must be kept **for at least five years** after each upload, protected against tampering, with a **documented read-out format**, and be available to national authorities on request.

Draft standard **prEN 50742** provides the normative method: threat analysis based on ISO 12100, a security level per safety function, and — at **every** security level — mandatory software identification and intervention logging (an IEC 62443-based path is accepted as an alternative).

Today, most manufacturers only keep records of updates performed through their own processes. The regulation expects evidence of **all** interventions — legitimate *and* unauthorized — collected by the machine/system itself throughout its life. This platform is a reference implementation of the central logging side of that obligation.

## What the PoC does

- **Single syslog point + TLS option** — `rsyslog` receives mixed machine logs on UDP/TCP `:514` (JSON-escaped to prevent tab/newline injection, durable disk-assisted queues) with optional RFC 5425 TLS/mTLS (`:6514`). MQTT (`mosquitto`), HTTPS push (`/api/push`), an optional **OPC UA collector**, and a zero-dependency **Edge store-and-forward agent** cover modern and industrial PLC connectivity.
- **Classification policy + live dry-run** — a versioned, web-editable `policy.yaml` decides what is *safety-related* (structured JSON field, syslog program name, source IP, or precompiled regex rules). Admins can **dry-run draft rules against the last 100 live messages** before saving. Every message is stamped with `classification` and `matched_rule_id`.
- **Machine registry & silent-machine alerting** — register machines in `config/machines.yaml` (via Console → *Machines*) with **per-machine push tokens** (SHA-256 hashed, shown once), expected-IP checks, and heartbeat timeouts (`mlp_machine_silent` alert if a logger stops reporting).
- **Split retention, enforced on disk** — operational logs go to **Loki with 90-day retention** (and rotated on disk via built-in rotation + `logrotate`); **safety-class logs additionally go to the tamper-evident chain store with 5+ year retention** (no auto-deletion), backed by a rebuildable SQLite index and streaming verification.
- **Tamper evidence & external witnessing** — safety-class events are appended to a thread-safe **SHA-256 hash chain**; chain heads are sealed into **Ed25519-signed anchors** with optional external witnessing (**webhook** and **RFC 3161 TSA**); `verify` recomputes everything from disk and cross-checks safety events in Loki.
- **One-click Authority Evidence Bundle** — export a self-contained `.zip` containing filtered JSON + formula-safe CSV read-outs, `chain.jsonl`, `anchors.jsonl`, `witnesses.jsonl`, `audit_ed25519_public.pem`, active `policy.yaml`, `MANIFEST.sha256`, and a standalone `verify_offline.py` script for offline verification by authorities.
- **MLP Console** — a hardened web management dashboard and **single point of entry** (HTTPS `:443`): login rate-limiting, timing-safe PBKDF2 authentication, CSRF protection, revocable sessions, RBAC (`admin` / `operator` / `auditor` / `viewer`), active Grafana alert banner, storage forecast, self-service password change & admin reset, machine registry, policy editor with dry-run, compliance read-out & snapshot backup, update center, and scoped `forward_auth` access to Grafana (SSO) and Portainer. **No SSH needed for day-2 operation.**
- **Console actions are audited** — policy changes, user/password changes, machine registrations, backup snapshots, updates, and logins are written to the audit chain (with real console source SHA-256 digests) and mirrored to Loki.
- **Deployable anywhere Docker runs** — a single Docker Compose stack targeting **Debian 13 (trixie) VM or dedicated hardware** (Debian 12 supported), with a one-time install script (including `DOCKER-USER` firewall rules), systemd unit, systemd-aware encrypted backup/restore scripts, and automated tests.

## Architecture

```mermaid
flowchart TB
    subgraph MACHINE["Machine network"]
        PLC["PLCs / machines - syslog, TLS syslog, HTTPS push"]
        OPCUA["OPC UA collector / Edge agent - store & forward"]
        SIM["machine-sim (demo profile) - MQTT and syslog"]
    end
    subgraph PLATFORM["MLP - Docker Compose on Debian 13"]
        RSYS["rsyslog :514 / :6514 - JSON-escaped, durable queue"]
        MQTT["mosquitto - MQTT broker"]
        ROUTER["event-router - validate, classify, machine auth, dry-run"]
        SOCK["socket-proxy - read-only Docker API for Alloy"]
        ALLOY["Alloy - file tail + platform logs"]
        LOKI[("Loki - 90-day retention")]
        CHAIN[("audit-anchor - hash chain, SQLite index, Ed25519 anchors, 5+ years")]
        WIT["External witness (optional) - Webhook / RFC 3161 TSA"]
        CADDY["Caddy TLS :443 - single entry point + scoped forward_auth"]
        CONSOLE["MLP Console - RBAC, machines, policy dry-run, alerts, bundle, updates"]
        GRAF["Grafana - dashboards, SSO, alerting"]
        PORT["Portainer :9443 - admin only"]
        PROM["Prometheus + node-exporter + cAdvisor"]
    end
    PLC -->|"syslog / push"| RSYS
    PLC -->|"HTTPS /api/push"| CADDY
    OPCUA -->|"HTTPS /api/push"| CADDY
    SIM -->|"syslog"| RSYS
    SIM -->|"MQTT"| MQTT
    RSYS -->|"syslog.log"| ROUTER
    MQTT --> ROUTER
    ROUTER -->|"classified JSONL (90d rotated)"| ALLOY
    ROUTER -->|"safety-class: POST /ingest"| CHAIN
    CHAIN -.->|"anchor proofs"| WIT
    SOCK --> ALLOY
    ALLOY --> LOKI
    LOKI --> GRAF
    CHAIN -->|"metrics"| PROM
    PROM --> GRAF
    GRAF -->|"alert webhooks"| CONSOLE
    CADDY --> CONSOLE
    CADDY -->|"scope=grafana"| GRAF
    CADDY -->|"scope=portainer (admin)"| PORT
    CADDY -->|"scope=audit (auditor+ RO)"| CHAIN
    CADDY -->|"rewrite /events"| ROUTER
    CONSOLE -->|"policy.yaml + machines.yaml"| ROUTER
    CONSOLE -->|"action audit events"| CHAIN
```

| Component | Role |
|---|---|
| `caddy` | HTTPS reverse proxy, single entry point `:443` (Portainer on `:9443`); scoped `forward_auth` SSO, internal endpoint blocking, security headers |
| `console` | MLP Console: web UI, IdP, RBAC, CSRF, active alerts, machine registry, policy editor + dry-run, password management, compliance read-out, snapshots, update center |
| `rsyslog` | Single syslog receiver `:514` (UDP/TCP) + optional RFC 5425 TLS `:6514`, JSON-escaped lines, durable disk-assisted queues |
| `mosquitto` | Internal MQTT broker |
| `machine-sim` | Simulated machine (`demo` profile) publishing schema events via MQTT **and** syslog; HTTP inject endpoint for demos |
| `opcua-collector` | Optional industrial OPC UA collector (`opcua` profile) with local WAL store-and-forward |
| `edge-agent` | Standalone stdlib-only edge store-and-forward agent for industrial IPCs/PLCs ([services/edge-agent](services/edge-agent/README.md)) |
| `event-router` | Validates events, enforces global & per-machine tokens, tracks silent machines, hot-reloads `policy.yaml` & `machines.yaml`, supports policy dry-run, rotates classified logs, spools safety-class events to `audit-anchor` |
| `socket-proxy` | Read-only Docker API proxy (`POST=0`) isolating Alloy from direct `docker.sock` access |
| `alloy` | Grafana Alloy: tails classified files and platform container logs (via `socket-proxy`), parses JSON, labels entries, writes to Loki |
| `loki` | Log storage, 90-day retention (query/visualization layer for daily operations) |
| `audit-anchor` | Tamper-evident tracing-log service: thread-safe SHA-256 hash chain, rebuildable SQLite index, streaming `verify`, Ed25519-signed anchors, webhook/RFC 3161 witnessing, CSV/JSON/ZIP Evidence Bundle exports, 5+ year retention |
| `grafana` | Dashboards and alerting (including chain integrity & silent-machine alerts), SSO via console |
| `portainer` | Portainer CE container management on `https://<host>:9443` (admin role enforced by Caddy `scope=portainer`) |
| `prometheus` + `node-exporter` + `cadvisor` | Platform health metrics (disk, clock offset, containers, chain status, silent machines) |

Details: [docs/architecture.md](docs/architecture.md) · Project description and requirements: [docs/project-description.md](docs/project-description.md)

## Quick start

Prerequisites: a Debian 13 (trixie) machine (VM or bare metal; Debian 12 bookworm also supported) with internet access, and Git. **The install script is the only step that needs a terminal** — everything afterwards is done in the web console.

```bash
git clone https://github.com/LasseHedeby/machinery-logging-platform.git
cd machinery-logging-platform/deploy
sudo ./install.sh      # one-time host prep: Docker CE, chrony, ufw + DOCKER-USER, logrotate, systemd unit, secrets, start stack
./smoke-test.sh        # optional end-to-end check
```

Then open **https://\<platform-host\>/** in a browser and log in as `admin` (initial password generated by `install.sh` into `deploy/.env` — change it immediately under **Console → Account**).

Or run the stack manually on any Docker host:

```bash
cd deploy
cp .env.example .env   # edit secrets (clear COMPOSE_PROFILES= to disable machine-sim in production)
docker compose --env-file .env up -d --build
```

### Roles

| Role | Capabilities |
|---|---|
| `admin` | Everything: user management & password reset, machine registry & per-machine tokens, classification policy + dry-run, updates, compliance read-out & backup snapshots, Portainer, Grafana Admin |
| `operator` | Status & alerts, machine status, dashboards (Grafana Editor), own password change — no configuration changes |
| `auditor` | Compliance read-out (Authority Evidence Bundle ZIP, CSV/JSON export, chain verify, anchors, witnesses), status, machine status, Grafana Viewer — maps to the authority persona |
| `viewer` | Status, machine status, and dashboards read-only (Grafana Viewer) |

## Documentation

| Document | Content |
|---|---|
| [docs/project-description.md](docs/project-description.md) | Vision, problem statement, goals, requirements, stack rationale, roadmap |
| [docs/architecture.md](docs/architecture.md) | Components, data flows, classification policy, management plane & RBAC, tamper-evidence design |
| [docs/compliance-mapping.md](docs/compliance-mapping.md) | Traceability matrix: regulation clauses → platform features → evidence |
| [docs/event-schema.md](docs/event-schema.md) | Documented event/read-out format (required by Annex III 1.2.1(f)) |
| [docs/threat-model.md](docs/threat-model.md) | Threat analysis per the prEN 50742 methodology |
| [docs/deployment.md](docs/deployment.md) | Installation on Debian 13 VM / dedicated hardware |
| [docs/operations.md](docs/operations.md) | Backup/restore, retention, time sync, key management, verification |

## Compliance mapping (summary)

| Requirement (source) | Platform feature | Status in PoC |
|---|---|---|
| MR Annex III 1.1.9 – collect evidence of interventions | Intervention event schema + event-router + machine registry + silent-machine alerting + audit chain | Implemented |
| MR Annex III 1.1.9 – identify safety software | Mandatory `software` block (component, version, SHA-256) on intervention events + real console source digest | Implemented |
| MR Annex III 1.2.1(a) – withstand malicious attempts | Console IdP + RBAC, scoped Caddy `forward_auth`, CSRF, login rate-limiting, revocable sessions, per-machine tokens, `DOCKER-USER` firewalling, TLS syslog option, socket proxy for Alloy | Implemented (PoC hardening; HSM/WORM/mTLS on roadmap) |
| MR Annex III 1.2.1(f) – tracing log ≥ 5 years, tamper-protected | Safety-class logs → SQLite-indexed append-only chain store (no auto-deletion, hash chain, Ed25519 anchors, optional webhook/RFC 3161 witnessing); operational logs 90 days in Loki + logrotate | Implemented (configuration) |
| MR Annex III 1.2.1(f) – documented read-out for authorities | Console compliance read-out + **Authority Evidence Bundle (`.zip`)** with `verify_offline.py` & `MANIFEST.sha256` + CSV/JSON exports + `docs/event-schema.md` | Implemented |
| Classification of safety-related logs | Versioned `policy.yaml`, per-message `classification` + `matched_rule_id` stamping, console editor with **live dry-run** | Implemented |
| prEN 50742 – tamper protection, logging at all security levels | SHA-256 hash chain + Ed25519-signed anchors + external witnessing + Loki cross-check + console action auditing | Implemented (PoC level) |

Full matrix, gaps and auditor instructions: [docs/compliance-mapping.md](docs/compliance-mapping.md).

### Compliance disclaimer

This project is an independent open-source proof of concept. It is **not** affiliated with or endorsed by the EU, CENELEC or any notified body, and **conformance of a real machine cannot be claimed from this software alone**. prEN 50742 is a draft; obligations must be verified against the final published standard and the consolidated text of Regulation (EU) 2023/1230 (EUR-Lex). Nothing here is legal advice.

## Security model (summary)

- The **console is the identity provider**: users and roles in SQLite (timing-safe PBKDF2-HMAC-SHA256 at 600k iterations, per-user salt, rate-limited `/login`, HMAC-signed revocable HttpOnly/Secure/SameSite session cookies, per-session CSRF tokens); Caddy enforces scoped `forward_auth` (`scope=grafana|portainer|audit`), blocks internal endpoints (`/metrics`, `/api/alerts`, `/auth/verify`, `/api/audit/ingest`), and sets baseline security headers.
- Safety-class events are hash-chained (SHA-256, thread-safe with SQLite index & streaming disk verification) and periodically anchored with Ed25519 signatures; anchors can be witnessed externally via **webhook** or **RFC 3161 TSA**; `verify.py --loki-url` cross-checks safety events against Loki.
- The chain store on its own volume is the **system of record** for safety-class events; Loki (90 days) is the operational query layer; disk logs rotate on a 90-day policy.
- Machines authenticate via **per-machine push tokens** (`config/machines.yaml`) or global push token (fail-closed, constant-time comparison); syslog `:514` can be restricted via `MACHINE_NETWORK` (`DOCKER-USER` iptables rules) and upgraded to RFC 5425 TLS/mTLS (`:6514`).
- Console actions (policy, machines, users, password changes, snapshots, updates, logins) are written to the audit chain with the acting user and mirrored to Loki; CLI backups support `age` and AES-256 encryption and coordinate cleanly with systemd.
- Known PoC limitations: console update center and Portainer still mount `docker.sock` (Alloy is already isolated behind `socket-proxy`); private keys live in a host directory (`0600` — HSM/TPM on roadmap); no true WORM storage yet; Grafana break-glass admin exists alongside SSO.

See [docs/threat-model.md](docs/threat-model.md) and [docs/operations.md](docs/operations.md).

## Roadmap

- **v0.1 (this PoC):** full stack — JSON-escaped rsyslog (+ RFC 5425 TLS option), classification policy + dry-run, machine registry + per-machine tokens + silent-machine alerting, MQTT simulator (`demo` profile), OPC UA collector (`opcua` profile), stdlib edge agent, Loki (90d) + logrotate + Grafana, SQLite-indexed `audit-anchor` chain store (5y+) with Ed25519 anchors, webhook/RFC 3161 witnessing & Authority Evidence Bundle ZIP, hardened MLP Console (RBAC, CSRF, rate limiting, revocable sessions, password management, active alerts, snapshots), `socket-proxy` for Alloy, Portainer, encrypted systemd-aware backup/restore, automated test suite.
- **v0.2:** Portainer SSO, 4-eyes policy approval workflow, Packer-built VM appliance (removes even the install terminal step), web-managed retention & scheduled off-site backup upload (S3/SFTP).
- **v1.0 hardening:** WORM/object-lock storage, HSM/TPM-backed keys, mTLS between internal services, remove `docker.sock` from console via host updater helper, signed container releases, multi-node/HA, k3s manifests, CIS-style host hardening guide, alignment with the final EN 50742.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
