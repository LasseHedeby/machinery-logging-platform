# Project description

## 1. Vision

An open-source reference platform that lets machine builders and operators **collect, classify, store, protect and read out evidence of interventions on machinery** — as required by the EU Machinery Regulation (EU) 2023/1230 — using only open-source components, deployable on a single virtual machine or dedicated hardware, and **operated entirely through a web console** (no SSH for day-2 tasks).

The long-term goal is a community-maintained building block for "security for safety": the logging and integrity-evidence layer that machine manufacturers can integrate into their technical documentation and conformity-assessment work under the new Machinery Regulation, with reference to prEN 50742.

## 2. Problem statement

- **Regulatory:** From 20 January 2027, Regulation (EU) 2023/1230 Annex III requires protection against corruption (1.1.9), control systems that withstand malicious attempts (1.2.1(a)), and a **tracing log of intervention data and safety-software versions kept ≥ 5 years**, tamper-protected, with a **documented read-out format**, available to national authorities (1.2.1(f)).
- **Standards:** Draft prEN 50742 *"Safety of machinery – Protection against corruption"* operationalizes this: threat analysis based on ISO 12100, security levels per safety function, and — at every level — mandatory software identification and intervention logging.
- **Industry pain:** Manufacturers typically record only updates performed through their own processes. The regulation expects evidence of **all** interventions — including unauthorized ones — collected continuously from putting into service. There is no common, open, vendor-neutral reference implementation of the central logging side.
- **Operational pain:** Machine logs arrive as an undifferentiated mix (operational, network, safety-related). Only safety-related logs need 5-year tamper-evident retention; operational logs are needed for daily troubleshooting with short retention. Classification must be explicit and auditable — and configurable **without terminal knowledge**, by the people who operate the plant.
- **Practical:** Operators and auditors need to *read out and trust* the log years later: documented format, integrity verification, accurate timestamps, long retention — on infrastructure they control (on-premise VM or dedicated hardware), managed through a web UI with role-based access.

## 3. Goals

- **G1.** Demonstrate a complete, virtualized logging platform (Docker Compose on Debian 13) that ingests mixed machine logs via a single syslog point (rsyslog) and MQTT.
- **G2.** Classify logs with an explicit, versioned, web-editable policy; route operational logs to short-retention storage and safety-class logs additionally to a 5-year tamper-evident store.
- **G3.** Implement the intervention tracing log with tamper evidence (hash chain + signed anchors) and a documented read-out/export format.
- **G4.** Provide operational visibility (Grafana dashboards, alerting) for machine events and platform health.
- **G5.** Provide a web-based management console with RBAC as the single point of entry (users, policy, updates, compliance read-out, Grafana/Portainer access) — no SSH for day-2 operation.
- **G6.** Make deployment reproducible: one-time install script, systemd unit, backup/restore, smoke test — on a VM or dedicated hardware.
- **G7.** Map every feature to the regulatory requirements (traceability matrix) so the PoC can be evaluated by machine builders and auditors.
- **G8.** Publish everything as open source on GitHub with clear governance, license and contribution rules.

## 4. Non-goals (for the PoC)

- Not a certified product; no claim of conformity for any real machine.
- No safety-related control function; the platform must never influence machine behavior.
- No machine-side firmware/agent development (a simulator stands in).
- No HA/multi-site/multi-tenancy; single node.
- No final prEN 50742 security-level implementation (draft standard; methodology documented only).
- No backup/restore or retention editing in the console yet (CLI scripts provided).

## 5. Stakeholders

| Persona | Need |
|---|---|
| Machine builder (OEM) | Evidence that interventions are logged per Annex III 1.1.9/1.2.1(f); integration reference for their machines |
| Operator / plant owner | Central, trustworthy log of their machines; dashboards and alerts; on-premise data control; web-only operation |
| Maintenance / service technician | Controlled, logged interventions (software uploads, parameter changes) |
| Authority / market-surveillance auditor | Documented read-out format, integrity verification, ≥ 5-year availability — via the auditor role |
| Platform administrator | One-time install, then web console: users, classification policy, updates, monitoring |
| Open-source contributor | Clear architecture, schema and contribution guide |

## 6. Requirements

### Functional

- **FR-1** Ingest mixed machine logs via a single syslog point (rsyslog, UDP/TCP 514) with durable queues.
- **FR-2** Ingest structured JSON events from machines via MQTT (topics `machines/<id>/events`, `machines/<id>/interventions`).
- **FR-3** Accept schema events via an HTTPS push endpoint (`POST /api/push`, machine token) for real controllers.
- **FR-4** Validate every JSON event against a versioned, documented schema; quarantine invalid events (logged as platform alarms).
- **FR-5** Classify every message with a versioned policy (rules: JSON field, syslog program name, source device, message regex; configurable default); stamp `classification` + `matched_rule_id` on every message; alert on unclassified rate.
- **FR-6** Route operational-class logs to Loki (90-day retention) and safety-class logs additionally to the tamper-evident chain store (5+ years, no auto-deletion).
- **FR-7** Record intervention events with mandatory software identification (component, version from/to, SHA-256) and actor.
- **FR-8** Append every safety-class event to a SHA-256 hash chain; seal chain heads into Ed25519-signed anchors at a configurable interval; spool + retry + idempotent ingest so outages cannot drop events.
- **FR-9** Provide verification (CLI + HTTP via console) of chain integrity and anchor signatures, with optional cross-check against the Loki store.
- **FR-10** Provide a documented read-out: CSV/JSON export of the intervention log (filter by machine/time range), accessible to the auditor role via the console.
- **FR-11** Visualize machine events and the intervention log in Grafana dashboards; alert on safety events, platform failures, disk pressure, clock offset, chain-verification failure and unclassified messages.
- **FR-12** Provide a web console (single HTTPS entry point) with login and RBAC roles `admin`, `operator`, `auditor`, `viewer`.
- **FR-13** Console pages: status overview; classification policy editor (hot-reload, no restart); user management (admin); compliance read-out (export/verify/anchors); update center (version check against GitHub releases when online; admin-confirmed apply); proxied links to Grafana (SSO) and Portainer.
- **FR-14** Audit the console's own actions (policy save, user changes, update apply, login success/failure) into the chain as intervention events with the acting user.
- **FR-15** Include a machine simulator (MQTT + syslog) so the platform is demonstrable end-to-end without real hardware.
- **FR-16** Record platform receive timestamp and per-event clock skew alongside the machine timestamp.

### Non-functional

- **NFR-1** Open-source stack only (Debian, Docker, Caddy, rsyslog, Mosquitto, Grafana, Loki, Alloy, Prometheus, Portainer, Python).
- **NFR-2** One-time command install on Debian 13 VM or bare metal (Debian 12 supported); systemd-managed; **all day-2 operation via the web console**.
- **NFR-3** Minimal default network exposure: single HTTPS entry point (`:443`) and machine syslog (`:514`) exposed; everything else localhost-only; firewall rules; machine tokens for push/ingest.
- **NFR-4** Secrets generated at install time; no hard-coded credentials; PBKDF2 password hashing; signed session cookies.
- **NFR-5** Backup/restore of all state (logs, chain, keys, console DB, dashboards) with documented procedure.
- **NFR-6** Time synchronization via chrony; UTC timestamps everywhere.
- **NFR-7** Reproducible builds: pinned image versions, versioned schemas and policy, semantic versioning of the repo.

## 7. Proposed solution (overview)

A single Docker Compose stack (project `mlp`) on Debian 13:

`PLCs/machines` → `rsyslog :514` (receive, wrap, durable queue) and `mosquitto` (MQTT) → `event-router` (validate, classify per `policy.yaml`, route) → { classified files → `alloy` → `loki` (90d) → `grafana` } and { safety-class → `audit-anchor` hash chain + signed anchors (5y+) → export/verify }. Browser → `caddy :443` → `console` (login, RBAC, policy editor, users, updates, compliance read-out) with `forward_auth` SSO to Grafana/Portainer/audit API. `prometheus` + `node-exporter` + `cadvisor` monitor platform health.

See [architecture.md](architecture.md) for the full design.

## 8. Technology stack and rationale

| Component | Choice | Rationale |
|---|---|---|
| OS | Debian 13 (trixie) — reference; Debian 12 supported | Current stable: full support to Aug 2028, LTS to Jun 2030 — fits a 5-year retention platform; well-documented for VMs and dedicated hardware |
| Virtualization | Docker + Compose | "Complete virtualized platform" in one reproducible unit; runs on VM or bare metal |
| Syslog front-end | rsyslog (image built from `debian:13-slim`) | Standard single-point syslog relay; durable disk-assisted queues; deterministic build |
| Classification/routing | `event-router` (Python) reading `policy.yaml` | Hot-reloadable, web-editable, unit-testable rules; per-message rule stamping |
| Log storage (operational) | Grafana Loki | Open-source, label-based, cheap to operate, native Grafana integration, retention support |
| Collection | Grafana Alloy | Successor of Promtail; single agent for files and docker logs |
| Visualization | Grafana | Dashboards + alerting + RBAC; SSO via auth proxy |
| Metrics | Prometheus, node-exporter, cAdvisor | Platform health, disk, clock offset, container resources |
| Machine messaging | MQTT (Mosquitto) | Standard IoT/industrial telemetry transport; easy simulator |
| Audit chain | Python (stdlib HTTP + `cryptography`) | Small, auditable, dependency-light service implementing hash chain + Ed25519 anchors |
| Management console | Python (stdlib HTTP + SQLite) server-rendered UI | Small, auditable, no JS framework; RBAC + SSO + policy editor + updates |
| TLS entry point | Caddy | Simple HTTPS with `forward_auth` SSO; internal CA for on-prem |
| Container management | Portainer CE | Standard web UI for containers, linked from the console (admin role) |
| Time sync | chrony | Standard on Debian; metrics via node-exporter `node_timex` |

Alternatives considered: ELK/OpenSearch (heavier to operate on a single node), Prometheus-only (not a log store), custom database (reinvents Loki), Promtail (EOL — replaced by Alloy), classification inside generated rsyslog config (not hot-reloadable/web-editable — moved to the router service).

## 9. Deployment models

1. **VM** (reference): Debian 13 VM on any hypervisor; one-time `install.sh` + systemd; day-2 via web console.
2. **Dedicated hardware:** same installer on bare metal (e.g. industrial PC in the machine network).
3. **Any Docker host:** manual `docker compose up` (documented; Debian 13 is the reference target).
4. **Roadmap:** Packer-built VM appliance (removes even the install terminal step); single-node k3s manifests; multi-node HA.

## 10. Security and compliance approach

- Tamper evidence via hash chain + signed anchors + verification + optional external witnessing (webhook); console actions themselves are audited into the chain.
- System of record for safety-class events = append-only chain store; Loki (90d) = operational query layer; verification cross-checks both.
- Single HTTPS entry point with console IdP + RBAC + Caddy `forward_auth` SSO; machine tokens for push/ingest; localhost bindings elsewhere; firewall.
- Hardening roadmap: WORM storage, HSM keys, mTLS, Docker socket proxy, signed releases.
- Threat analysis per prEN 50742 methodology: [threat-model.md](threat-model.md).
- Traceability: [compliance-mapping.md](compliance-mapping.md).

## 11. Open-source governance

- License: **Apache-2.0** (confirmed by the project owner) — permissive, with explicit patent grant, suited to industrial adoption.
- Contribution via GitHub issues/PRs; `CONTRIBUTING.md`, `SECURITY.md`, code of conduct to be added.
- Versioned event schema (`schema_version`) and classification policy (`version`) so machines and platform evolve compatibly.

## 12. Roadmap

| Phase | Content |
|---|---|
| v0.1 PoC (this repo) | Full stack: rsyslog + classification policy, MQTT+syslog simulator, event-router, Loki (90d) + Grafana, audit-anchor chain store (5y+) with signed anchors, MLP Console (RBAC, policy editor, users, updates, compliance read-out, SSO), Portainer, Caddy entry, install/backup/smoke-test scripts, docs + compliance mapping |
| v0.2 | Console: backup/restore + retention editing, Portainer SSO, policy approval workflow; OPC UA collector; edge/machine-side agent; anchor witnessing UI; Packer VM appliance |
| v1.0 | Hardening: WORM/object-lock storage, HSM/TPM keys, mTLS, Docker socket proxy, signed releases, k3s manifests, HA options, CIS host hardening guide, security-level enforcement per final EN 50742 |

## 13. PoC success criteria

1. `install.sh` on a fresh Debian 13 VM brings the whole stack up via systemd (only terminal step).
2. All day-2 tasks — user management, classification policy editing, compliance read-out, update check — are doable in the web console without SSH.
3. `smoke-test.sh` passes: simulator events (MQTT and syslog) visible in Grafana within minutes; an injected safety-class event appears in Loki **and** in the audit chain; `verify` reports a valid chain; export produces CSV/JSON.
4. Classification works: an operational event lands only in Loki; a safety-class event lands in Loki **and** the chain; every message carries `classification` + `matched_rule_id`.
5. RBAC is enforced: auditor can export/verify but not edit policy; operator cannot open user management; viewer is read-only.
6. Tamper simulation (modify a chain record or a Loki entry) is detected by `verify`.
7. Backup → wipe → restore returns a working platform with a verifiable chain.
8. Documentation allows an auditor to read out and verify the intervention log via the console without assistance.
