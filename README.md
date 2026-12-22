# Machinery Logging Platform (MLP)

Open-source, tamper-evident logging platform for machinery — built to help machine builders and operators meet the intervention-logging requirements of the **EU Machinery Regulation (EU) 2023/1230** (Annex III, sections 1.1.9 and 1.2.1), with reference to draft standard **prEN 50742** *"Safety of machinery – Protection against corruption"*.

> **Status: proof of concept.** This repository is a demonstrator, not a certified safety product and not ready for production use. See [Compliance disclaimer](#compliance-disclaimer).

## Why this project

The Machinery Regulation (EU) 2023/1230 applies from **20 January 2027** and makes cybersecurity a *safety* requirement:

- **Annex III, 1.1.9 – Protection against corruption:** connecting any device (local or remote) to a machine must not lead to a hazardous situation; safety-critical software must be identified and **evidence of interventions must be collected**.
- **Annex III, 1.2.1(a):** control systems must withstand reasonably foreseeable malicious attempts from third parties.
- **Annex III, 1.2.1(f):** a **tracing log of intervention data and of safety-software versions** uploaded after placing on the market must be kept **for at least five years** after each upload, protected against tampering, with a **documented read-out format**, and be available to national authorities on request.

Draft standard **prEN 50742** provides the normative method: threat analysis based on ISO 12100, a security level per safety function, and — at **every** security level — mandatory software identification and intervention logging (an IEC 62443-based path is accepted as an alternative).

Today, most manufacturers only keep records of updates performed through their own processes. The regulation expects evidence of **all** interventions — legitimate *and* unauthorized — collected by the machine/system itself throughout its life. This platform is a reference implementation of the central logging side of that obligation.

## What the PoC does

- **Single syslog point** — `rsyslog` receives mixed machine logs (operational, network, safety-related) on UDP/TCP `:514` with durable disk-assisted queues; an MQTT path (with included machine simulator) covers MQTT-speaking devices.
- **Classification policy** — a versioned, web-editable `policy.yaml` decides what is *safety-related* (rules on structured JSON fields, syslog program name, source device, or message pattern). Every message is stamped with its `classification` and the `matched_rule_id`, so the routing itself is auditable.
- **Split retention, as required** — operational logs go to **Loki with 90-day retention** for daily operation and troubleshooting; **safety-class logs additionally go to the tamper-evident chain store with 5+ year retention** (no auto-deletion).
- **Tamper evidence** — safety-class events are appended to a **SHA-256 hash chain**; chain heads are sealed into **Ed25519-signed anchors**; `verify` recomputes the chain, checks signatures and cross-checks against Loki to detect tampering in either store.
- **Intervention tracing log** — software uploads (component, version from/to, SHA-256), parameter/configuration changes, calibration, access events and mode changes, validated against a documented JSON event schema ([docs/event-schema.md](docs/event-schema.md)).
- **MLP Console** — a web-based management dashboard and **single point of entry** (HTTPS `:443`): login with **role-based access control** (admin / operator / auditor / viewer), status overview, classification-policy editor, user management, compliance read-out (export/verify), update center, and proxied access to Grafana (SSO) and Portainer. **No SSH needed for day-2 operation.**
- **Console actions are audited** — policy changes, user changes and updates are themselves written to the audit chain as intervention events with the acting user.
- **Deployable anywhere Docker runs** — a single Docker Compose stack targeting **Debian 13 (trixie) VM or dedicated hardware** (Debian 12 supported), with a one-time install script, systemd unit, backup/restore scripts and an end-to-end smoke test.

## Architecture

```mermaid
flowchart TB
    subgraph MACHINE["Machine network"]
        PLC["PLCs / machines - mixed syslog"]
        SIM["machine-sim - MQTT and syslog"]
    end
    subgraph PLATFORM["MLP - Docker Compose on Debian 13"]
        RSYS["rsyslog :514 - receive, wrap, durable queue"]
        MQTT["mosquitto - MQTT broker"]
        ROUTER["event-router - validate, classify, route"]
        ALLOY["Alloy - file tail + platform logs"]
        LOKI[("Loki - 90-day retention")]
        CHAIN[("audit-anchor - hash chain, signed anchors, 5+ years")]
        CADDY["Caddy TLS :443 - single entry point"]
        CONSOLE["MLP Console - login, RBAC, policy editor, users, updates"]
        GRAF["Grafana - dashboards, SSO"]
        PORT["Portainer - container management"]
        PROM["Prometheus + node-exporter + cAdvisor"]
    end
    PLC -->|"syslog UDP/TCP 514"| RSYS
    SIM -->|"syslog"| RSYS
    SIM -->|"MQTT"| MQTT
    RSYS -->|"syslog.log"| ROUTER
    MQTT --> ROUTER
    ROUTER -->|"classified JSONL files"| ALLOY
    ROUTER -->|"safety-class: POST /ingest"| CHAIN
    ALLOY --> LOKI
    LOKI --> GRAF
    CHAIN -->|"metrics"| PROM
    PROM --> GRAF
    CADDY --> CONSOLE
    CADDY -->|"forward_auth SSO"| GRAF
    CADDY -->|"forward_auth admin"| PORT
    CADDY -->|"forward_auth auditor+"| CHAIN
    CONSOLE -->|"policy.yaml + action audit events"| ROUTER
    CONSOLE -->|"action audit events"| CHAIN
```

| Component | Role |
|---|---|
| `caddy` | HTTPS reverse proxy, single entry point `:443` (Portainer on `:9443`); `forward_auth` SSO to Grafana, Portainer and the audit API |
| `console` | MLP Console: web UI, login, RBAC, status, policy editor, user management, compliance read-out, update center |
| `rsyslog` | Single syslog receiver/relay `:514` (UDP/TCP), JSON-wraps messages, durable disk-assisted queues |
| `mosquitto` | Internal MQTT broker |
| `machine-sim` | Simulated machine publishing schema events via MQTT **and** syslog; HTTP inject endpoint for demos |
| `event-router` | Validates events, applies the classification policy, writes classified files, forwards safety-class events to the audit chain (spool + retry + idempotent), HTTPS push endpoint for real machines |
| `alloy` | Grafana Alloy: tails classified files and platform container logs, parses JSON, labels entries, writes to Loki |
| `loki` | Log storage, 90-day retention (query/visualization layer for daily operations) |
| `audit-anchor` | Tamper-evident tracing-log service: append-only hash chain, Ed25519-signed anchors, verify and authority export APIs, 5+ year retention |
| `grafana` | Dashboards and alerting, SSO via console (auth proxy + role sync) |
| `portainer` | Portainer CE container management on `https://<host>:9443` (admin role) |
| `prometheus` + `node-exporter` + `cadvisor` | Platform health metrics (disk, clock offset, containers, chain status) |

Details: [docs/architecture.md](docs/architecture.md) · Project description and requirements: [docs/project-description.md](docs/project-description.md)

## Quick start

Prerequisites: a Debian 13 (trixie) machine (VM or bare metal; Debian 12 bookworm also supported) with internet access, and Git. **The install script is the only step that needs a terminal** — everything afterwards is done in the web console.

```bash
git clone https://github.com/LasseHedeby/machinery-logging-platform.git
cd machinery-logging-platform/deploy
sudo ./install.sh      # one-time host prep: Docker CE, chrony, ufw, systemd unit, secrets, start stack
./smoke-test.sh        # optional end-to-end check
```

Then open **https://\<platform-host\>/** in a browser and log in as `admin` (initial password generated by `install.sh` into `deploy/.env` — change it in the console under *Users*).

Or run the stack manually on any Docker host:

```bash
cd deploy
cp .env.example .env   # edit secrets
docker compose --env-file .env up -d --build
```

### Roles

| Role | Capabilities |
|---|---|
| `admin` | Everything: user management, classification policy, updates, compliance read-out, Portainer, Grafana Admin |
| `operator` | Status, dashboards (Grafana Editor), operational logs — no configuration changes |
| `auditor` | Compliance read-out (intervention log export, chain verify, anchors), status, Grafana Viewer — maps to the authority persona |
| `viewer` | Status and dashboards read-only (Grafana Viewer) |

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
| MR Annex III 1.1.9 – collect evidence of interventions | Intervention event schema + event-router + audit chain | Implemented |
| MR Annex III 1.1.9 – identify safety software | Mandatory `software` block (component, version, SHA-256) on intervention events | Implemented |
| MR Annex III 1.2.1(a) – withstand malicious attempts | Console IdP + RBAC, Caddy `forward_auth`, machine tokens, localhost bindings, firewall, TLS | Partial (baseline; hardening on roadmap) |
| MR Annex III 1.2.1(f) – tracing log ≥ 5 years, tamper-protected | Safety-class logs → audit-anchor chain store (no auto-deletion, hash chain, signed anchors); operational logs 90 days in Loki | Implemented (configuration) |
| MR Annex III 1.2.1(f) – documented read-out for authorities | Console compliance read-out + `/export/interventions` CSV/JSON + `docs/event-schema.md` + `verify` | Implemented |
| Classification of safety-related logs | Versioned `policy.yaml`, per-message `classification` + `matched_rule_id` stamping, console editor | Implemented |
| prEN 50742 – tamper protection, logging at all security levels | SHA-256 hash chain + Ed25519-signed anchors + verification + console action auditing | Implemented (PoC level) |

Full matrix, gaps and auditor instructions: [docs/compliance-mapping.md](docs/compliance-mapping.md).

### Compliance disclaimer

This project is an independent open-source proof of concept. It is **not** affiliated with or endorsed by the EU, CENELEC or any notified body, and **conformance of a real machine cannot be claimed from this software alone**. prEN 50742 is a draft; obligations must be verified against the final published standard and the consolidated text of Regulation (EU) 2023/1230 (EUR-Lex). Nothing here is legal advice.

## Security model (summary)

- The **console is the identity provider**: users and roles in SQLite (PBKDF2 password hashes, signed session cookies); Caddy `forward_auth` enforces sessions and roles before proxying to Grafana (SSO header + role sync via Grafana API), Portainer (admin only) and the audit API (auditor+).
- Safety-class events are hash-chained (SHA-256) and periodically anchored with Ed25519 signatures; verification cross-checks the chain store against Loki; anchors can optionally be witnessed externally via webhook.
- The chain store on its own volume is the **system of record** for safety-class events; Loki (90 days) is the operational query layer.
- All services except the Caddy entry point (`:443`) and the machine-facing syslog port (`:514`) bind to localhost; machine push/ingest endpoints use tokens.
- Console actions (policy, users, updates) are written to the audit chain with the acting user.
- Known PoC limitations: console and Portainer mount `docker.sock` (privileged — socket proxy on roadmap); private keys live in a Docker volume (HSM/TPM on roadmap); no true WORM storage yet; Grafana break-glass admin exists alongside SSO.

See [docs/threat-model.md](docs/threat-model.md) and [docs/operations.md](docs/operations.md).

## Roadmap

- **v0.1 (this PoC):** full stack — rsyslog + classification policy, MQTT simulator, event-router, Loki (90d) + Grafana, audit-anchor chain store (5y+) with signed anchors, MLP Console with RBAC and single-entry SSO, Portainer, install/backup/smoke-test scripts, docs + compliance mapping.
- **v0.2:** backup/restore and retention editing in the console, Portainer SSO, policy approval workflow, OPC UA collector, edge/machine-side agent, anchor witnessing UI, Packer-built VM appliance (removes even the install terminal step).
- **v1.0 hardening:** WORM/object-lock storage, HSM-backed keys, mTLS between components, Docker socket proxy, signed releases, multi-node/HA, k3s manifests, CIS-style host hardening guide, alignment with the final EN 50742.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

Built with open-source components: Debian, Docker, Caddy, MLP Console (Python), rsyslog, Mosquitto, Grafana, Loki, Grafana Alloy, Prometheus, Portainer.
