# Architecture

This document describes the architecture of the Machinery Logging Platform (MLP) proof of concept, v2. It is written to be implementable as-is: component list, data flows, classification policy, management plane, data model, tamper-evidence design and deployment view.

## 1. Objectives and constraints

Derived from Regulation (EU) 2023/1230 Annex III (1.1.9, 1.2.1) and draft prEN 50742:

- Collect evidence of **all interventions** on safety-relevant software/configuration (legitimate and unauthorized), from the moment the machine is put into service.
- **Identify safety software**: component, version, cryptographic hash.
- Keep the tracing log of **safety-related** events **≥ 5 years**, **protected against tampering**, with a **documented read-out format**, available to national authorities. Operational (non-safety) logs may have shorter retention (90 days in the PoC).
- **Classify** incoming mixed machine logs (operational / network / safety-related) with an explicit, auditable policy.
- Accurate, trustworthy **timestamps** (time synchronization is a supporting control).
- **Day-2 operation entirely web-based** (no SSH): a management console with RBAC as the single point of entry.
- Run on **open-source stack**, deployable to a single **VM or dedicated hardware** (Debian 13 + Docker).

PoC constraints: single node (no HA), one tenant, simulator instead of real PLC, baseline (not certified) security hardening.

## 2. Context view

Actors:

- **Machine / PLC** — produces mixed syslog (operational, network, safety-related) and/or MQTT events. In the PoC: `machine-sim` (both paths) and any syslog-capable device (`:514`).
- **Operator** — daily operation via the console and Grafana dashboards (role `operator`).
- **Platform administrator** — one-time host install (terminal), then everything via the console (role `admin`): users, classification policy, updates.
- **Auditor / authority** — compliance read-out via the console (role `auditor`): intervention log export, chain verification, anchors.
- **Viewer** — read-only dashboards (role `viewer`).

## 3. Component view

All components run as Docker Compose services on one bridge network (`mlp-net`), Compose project name `mlp`.

| Service | Image / build | Role | Ports (default bind) | Volumes |
|---|---|---|---|---|
| `caddy` | `caddy:2.11.9` | HTTPS reverse proxy, **single entry point**; `forward_auth` to console for Grafana / Portainer / audit API | `0.0.0.0:443`, `0.0.0.0:9443` (+`80` redirect) | `./data/caddy-data`, `./data/caddy-config` |
| `console` | built (`services/console`) | MLP Console: web UI, login, RBAC (admin/operator/auditor/viewer), status, policy editor, user management, compliance read-out, update center, `/auth/verify` for Caddy, role sync to Grafana, action auditing to chain | internal `:8080` | `./data/console` (SQLite), `../config` (rw, policy), deploy dir (ro), docker.sock (rw, updates — see §8) |
| `rsyslog` | built (`services/rsyslog`, FROM `debian:13-slim` + apt rsyslog) | Single syslog receiver/relay `:514` UDP+TCP; writes tab-separated lines with metadata; durable disk-assisted queue; writes `incoming/syslog.log` | `0.0.0.0:514/udp`, `0.0.0.0:514/tcp` | `./data/logs` (rw) |
| `mosquitto` | `eclipse-mosquitto:2.1.4-alpine` | Internal MQTT broker | `127.0.0.1:1883` | `./mosquitto/mosquitto.conf` (ro), `./data/mosquitto` |
| `machine-sim` | built (`services/machine-sim`) | Simulated machine; publishes schema events via MQTT **and** syslog; `POST /inject` HTTP trigger | `127.0.0.1:8090` | – |
| `event-router` | built (`services/event-router`) | Tails `incoming/syslog.log` + MQTT; schema validation; **classification policy** (hot-reload); writes `classified/{safety,operational,unclassified,invalid}.jsonl`; POSTs safety-class to audit-anchor (spool + retry + idempotent); HTTPS push endpoint `POST /events` (machine token); `/metrics` | internal `:8091` (via Caddy `/api/push`) | `./data/logs` (rw), `../config` (ro, policy) |
| `alloy` | `grafana/alloy:v1.23.0` | Tails `classified/*.jsonl` + platform container logs (docker.sock ro); JSON parse → labels; writes to Loki; metrics `:12345` | internal | `./data/logs` (ro), docker.sock (ro) |
| `loki` | `grafana/loki:3.7.11` | Log storage, single-binary, filesystem + TSDB, compactor retention (`LOKI_RETENTION`, default `2160h` = 90 days) | internal `:3100` | `./data/loki` |
| `audit-anchor` | built (`services/audit-anchor`) | Tamper-evident tracing log: hash chain, Ed25519-signed anchors, verify, export, metrics; **no auto-deletion** (5+ years) | `127.0.0.1:8080` (also via Caddy `/api/audit/`) | `./data/audit`, `./data/audit-keys` |
| `grafana` | `grafana/grafana:13.4.0` | Dashboards + alerting; SSO via auth proxy header + role sync from console; break-glass admin from `.env` | `127.0.0.1:3000` (via Caddy `/grafana/`) | `./data/grafana` + provisioning (ro) |
| `portainer` | `portainer/portainer-ce:lts` | Container management UI (admin role, via Caddy on `:9443`); own login, SSO on roadmap | internal `:9000` | `./data/portainer`, docker.sock (rw) |
| `prometheus` | `prom/prometheus:v3.17.0` | Metrics scraping | `127.0.0.1:9090` | `./data/prometheus` |
| `node-exporter` | `prom/node-exporter:v1.13.1` | Host metrics: disk, CPU, `node_timex` clock offset | internal `:9100` | host `/`, `/proc`, `/sys` (ro) |
| `cadvisor` | `ghcr.io/google/cadvisor:v0.61.1` | Container resource metrics | internal `:8080` | docker.sock (ro), host dirs (ro) |

## 4. Data flows

```mermaid
flowchart TB
    subgraph MACHINE["Machine network"]
        PLC["PLCs / machines - mixed syslog"]
        SIM["machine-sim"]
    end
    subgraph INGEST["Ingestion and classification"]
        RSYS["rsyslog :514"]
        MQTT["mosquitto"]
        ROUTER["event-router - validate + classify (policy.yaml)"]
    end
    subgraph STORE["Storage"]
        ALLOY["alloy"]
        LOKI[("Loki - 90 days")]
        CHAIN[("audit-anchor chain store - 5+ years, tamper-evident")]
    end
    subgraph USE["Use and management"]
        CADDY["Caddy :443 - single entry"]
        CONSOLE["MLP Console - RBAC, policy editor, users, updates"]
        GRAF["Grafana - dashboards, SSO"]
        PORT["Portainer"]
        PROM["Prometheus"]
        AUTH["Authority read-out: export + verify"]
    end
    PLC -->|"syslog UDP/TCP 514"| RSYS
    SIM -->|"syslog"| RSYS
    SIM -->|"MQTT"| MQTT
    RSYS -->|"incoming/syslog.log (durable queue)"| ROUTER
    MQTT --> ROUTER
    ROUTER -->|"classified/operational.jsonl, safety.jsonl, unclassified.jsonl"| ALLOY
    ROUTER -->|"safety-class events: POST /ingest (spool, retry, idempotent)"| CHAIN
    ALLOY --> LOKI
    LOKI --> GRAF
    CHAIN -->|"/metrics"| PROM
    PROM --> GRAF
    CADDY --> CONSOLE
    CADDY -->|"forward_auth + SSO header"| GRAF
    CADDY -->|"forward_auth (admin)"| PORT
    CADDY -->|"forward_auth (auditor+)"| CHAIN
    CONSOLE -->|"writes policy.yaml (hot-reloaded)"| ROUTER
    CONSOLE -->|"action audit events (policy/user/update/login)"| CHAIN
    CHAIN -->|"/export, /verify, /anchors"| AUTH
```

1. **Syslog path:** machine → rsyslog `:514` → tab-separated line with metadata → `incoming/syslog.log` (disk-assisted queue) → event-router (parses the line; JSON-parses `msg` into an event envelope when possible, otherwise wraps it as a raw payload).
2. **MQTT path:** machine/simulator → mosquitto → event-router (subscription `machines/+/+`).
3. **Classification:** event-router validates the event against the schema (when JSON), applies `policy.yaml` (rule types: JSON field, program name, source device, regex; default class for unmatched), stamps `classification` + `matched_rule_id` + `platform_received_at` + `clock_skew_ms`, and writes the line to `classified/<class>.jsonl`.
4. **Operational storage:** Alloy tails all classified files → JSON parse → labels (`classification`, `machine_id`, `event_type`, `category`, `severity`, `source`) → Loki (90-day retention) → Grafana dashboards/alerts.
5. **Safety path (compliance-critical):** event-router additionally POSTs every `safety`-class event to `audit-anchor /ingest` (machine token; local spool/WAL + retry with backoff; `/ingest` idempotent on `event_id`) → append-only hash chain → periodic Ed25519-signed anchors. **No auto-deletion** (5+ years).
6. **Push path (real machines):** machines can POST schema events directly to `POST /api/push` (Caddy → event-router `:8091`, machine token) — same validation/classification/chain pipeline.
7. **Metrics path:** all services → Prometheus → Grafana; alerting on safety events, platform down, disk pressure, clock offset, chain-verification failure, unclassified-message rate.
8. **Management plane:** browser → Caddy `:443` → console (login/RBAC). Caddy `forward_auth` asks console `/auth/verify` before proxying to Grafana (injects `X-MLP-User`; console syncs roles to Grafana via API), Portainer (admin only) and the audit API (auditor+). Console writes `policy.yaml` (event-router hot-reloads on mtime change) and posts its own actions (policy save, user change, update apply, login success/failure) to the audit chain as `intervention.*` events with `machine_id="platform-console"` and the acting user as `actor`.

## 5. Classification and routing policy

The policy decides what is **safety-related** (→ 5-year tamper-evident chain store **and** Loki) vs **operational** (→ Loki only, 90 days). It is a versioned YAML file (`config/policy.yaml`), editable in the console (admin role), hot-reloaded by the event-router, and **every policy change is itself audited into the chain**.

Rule types, evaluated in order (first match wins):

| # | Rule type | Match fields | Example |
|---|---|---|---|
| 1 | Structured JSON field | `field`, `equals` / `prefix` / `in` | `category == "intervention"` → safety (Annex III 1.2.1(f) tracing log, always safety-class) |
| 2 | Syslog metadata | `programname`, `severity_max` | `programname == "safetyplc"` → safety (legacy PLCs) |
| 3 | Source device | `source_ip` / `hostname` (device registry) | maintenance port of the safety PLC → safety (network logs *about* safety interfaces) |
| 4 | Message regex | `msg_regex` | `E-STOP` → safety (last resort) |

```yaml
version: "1.0"
default_classification: operational   # conservative mode: "safety"
rules:
  - id: R1
    match: { field: "category", equals: "intervention" }
    classification: safety
  - id: R2
    match: { field: "event_type", prefix: "safety." }
    classification: safety
  - id: R3
    match: { programname: "safetyplc" }
    classification: safety
  - id: R4
    match: { source_ip: "192.168.10.50", msg_regex: "session|login|config" }
    classification: safety
  - id: R5
    match: { field: "category", equals: "operational" }
    classification: operational
```

Properties:

- Every processed message is stamped with **`classification`** and **`matched_rule_id`** (or `unclassified`) — the routing itself is auditable evidence.
- **Unclassified** messages go to the default class, are written to `classified/unclassified.jsonl`, and raise a metric/alert so rules get tuned.
- The policy file is where the machine builder's prEN 50742 threat analysis lands in the platform; interventions on safety software are safety-class **by definition** (Annex III 1.2.1(f)).
- Destinations per class are fixed in the PoC: `safety` → Loki **and** chain store; `operational`/`unclassified` → Loki only. (Per-rule destination overrides are a roadmap item.)

## 6. Event data model (summary)

Full specification: [event-schema.md](event-schema.md). Envelope (JSON, UTF-8):

| Field | Required | Notes |
|---|---|---|
| `schema_version` | yes | `"1.0"` |
| `event_id` | yes | UUID v4, generated by the machine |
| `machine_id` | yes | e.g. `"press-01"` |
| `timestamp` | yes | machine clock, UTC ISO-8601 with milliseconds |
| `event_type` | yes | enum, see below |
| `category` | yes | `intervention` \| `safety` \| `alarm` \| `operational` |
| `severity` | yes | `info` \| `warning` \| `critical` |
| `actor` | yes | `{type: user\|service\|unknown, id, auth_method}` |
| `software` | for software-changing `intervention.*` (not `access`) | `{component, version_from, version_to, hash_sha256}` — safety-software identification |
| `details` | yes | object, typed per `event_type` |
| `result` | for `intervention.*` | `success` \| `failure` \| `denied` |

`event_type` enum: `intervention.software_upload`, `intervention.parameter_change`, `intervention.calibration`, `intervention.access`, `intervention.mode_change`, `safety.demand`, `safety.stop`, `alarm.raised`, `alarm.cleared`, `operational.cycle`, `operational.hours`, plus platform-emitted `intervention.access` / `intervention.parameter_change` for console actions (`machine_id="platform-console"`).

Platform-added fields (stored alongside, **outside** the hashed payload): `platform_received_at`, `clock_skew_ms`, `classification`, `matched_rule_id`, `ingest_seq`, plus syslog metadata (`source_ip`, `programname`, `syslog_severity`) for syslog-originated messages.

**Syslog line format** (rsyslog output, one line per message, TAB-separated): `<timereported RFC3339>\t<hostname>\t<source_ip>\t<programname>\t<syslog_severity>\t<msg>`. The event-router parses this line and JSON-parses `msg` when possible; non-JSON messages become *raw payloads* (deterministic UUIDv5 event_id) so they can still be hash-chained. Full specification: [event-schema.md](event-schema.md) §4.

**Canonicalization:** UTF-8 JSON, keys sorted lexicographically, no insignificant whitespace → SHA-256 = `event_sha256`.

## 7. Tamper-evidence design

**Chain record** (appended to `chain.jsonl` on the `audit-data` volume, append-only):

```
{ seq, machine_id, event_id, event_timestamp, ingested_at,
  event_sha256, prev_record_hash, record_hash }
record_hash = SHA-256( canonical( all fields except record_hash ) )
```

**Anchor** (appended to `anchors.jsonl` every `ANCHOR_INTERVAL`, default 5 min, and on demand):

```
{ anchor_seq, created_at, first_seq, last_seq, chain_head, record_count,
  key_id, signature }
signature = Ed25519( canonical( anchor without signature ), private key )
```

**Verification algorithm** (`verify`, CLI or `GET /verify` via console):
1. Recompute every `record_hash` from the stored fields; check chain continuity (`prev_record_hash` linkage, monotonic `seq`).
2. Recompute `event_sha256` from the stored event payload.
3. For each anchor: verify the Ed25519 signature against the public key (`GET /pubkey`) and check `chain_head` equals the recomputed head at `last_seq`.
4. Optional: query Loki for the same events and compare hashes → detects tampering in the Loki store.
5. Optional: compare latest anchor against an external witness (webhook receiver) → detects full-store rollback.

**Audited platform actions:** console actions (policy save, user create/disable/role change, update apply, login success/failure) are posted to the chain as intervention events — changes to the logging platform itself are tamper-evident.

**What this detects:** modification, insertion, deletion or reordering of chain records; forged anchors; tampering with Loki copies; full-store rollback (with external witnessing); unauthorized platform configuration changes.
**What it does not solve (PoC limits):** true WORM storage (roadmap), HSM/TPM key protection (roadmap), machine-side compromise before events reach the platform (machine-side chaining — roadmap), availability/HA (single node).

## 8. Management plane and RBAC

- **Single entry point:** Caddy terminates TLS on `:443` (internal CA or own certificates) and routes: `/` → console, `/grafana/` → Grafana, `/api/audit/` → audit-anchor, `/api/push` → event-router (machine token, no user session); a second Caddy site on `:9443` → Portainer. All other services bind to `127.0.0.1` only.
- **Identity:** console owns users/roles in SQLite (`console-data` volume); passwords hashed with PBKDF2-HMAC-SHA256 (high iteration count, per-user salt); sessions are HMAC-signed, HttpOnly, `Secure` cookies with expiry.
- **SSO flow:** Caddy `forward_auth` calls console `GET /auth/verify` with the session cookie; console returns `200` + `X-MLP-User` / `X-MLP-Role` headers (or `401`/`403`). Grafana runs with `[auth.proxy]` enabled (header `X-MLP-User`, auto sign-up); the console additionally syncs each user's role to Grafana via its API on login/user-change (admin→Admin, operator→Editor, auditor/viewer→Viewer). Portainer requires the `admin` role at `forward_auth` and keeps its own login (SSO roadmap). The audit API requires `auditor` or `admin`.
- **Roles:**

| Role | Console pages | Grafana role | Audit API | Portainer |
|---|---|---|---|---|
| `admin` | all (status, policy, users, updates, compliance) | Admin | yes | yes |
| `operator` | status, links | Editor | no | no |
| `auditor` | status, compliance read-out | Viewer | yes | no |
| `viewer` | status, links | Viewer | no | no |

- **Update center:** console shows installed component versions, queries the GitHub releases API when internet is available (offline → shows "offline" state), and applies updates only on explicit admin confirmation: `docker compose pull && up -d` via the Docker socket. **Security note:** console and Portainer mount `docker.sock` (root-equivalent); this is documented, bounded by RBAC + auditing, and a socket proxy + signed releases are on the hardening roadmap.
- **Break-glass:** a Grafana local admin (from `.env`) and console initial admin (from `.env`) exist for recovery; their use is itself auditable.

## 9. Network exposure and ports

| Port | Service | Default bind | Purpose |
|---|---|---|---|
| `443/tcp` | Caddy | `0.0.0.0` | HTTPS single entry point (console, Grafana, audit API, push) |
| `9443/tcp` | Caddy | `0.0.0.0` | Portainer (admin role via forward_auth) |
| `80/tcp` | Caddy | `0.0.0.0` | HTTP→HTTPS redirect |
| `514/udp`, `514/tcp` | rsyslog | `0.0.0.0` | Machine syslog ingestion (firewall-restricted to the machine network) |
| `8080/tcp` | audit-anchor | `127.0.0.1` | Direct API for smoke tests / CLI verify |
| `8090/tcp` | machine-sim | `127.0.0.1` | Demo event injection |
| `1883/tcp` | mosquitto | `127.0.0.1` | MQTT debug |
| `3000/tcp` | Grafana | `127.0.0.1` | Break-glass direct access |
| `9090/tcp` | Prometheus | `127.0.0.1` | Metrics debug |

`install.sh` configures `ufw`: allow OpenSSH (one-time install), `443/tcp` from the LAN, `514/udp+tcp` from the machine network; default deny incoming otherwise.

## 10. Deployment view

- **Host:** Debian 13 `trixie` (VM or dedicated hardware; Debian 12 `bookworm` also supported), Docker CE + Compose plugin, `chrony` for time sync, `ufw` firewall, systemd unit `machinery-logging.service` running `docker compose up`.
- **Install:** `deploy/install.sh` (idempotent, one-time terminal step): packages, Docker repo (suite from `/etc/os-release`), directories (`/opt/machinery-logging` code, `/var/lib/machinery-logging` data), `.env` with generated secrets (console admin password, Grafana break-glass admin, machine tokens, audit ingest token), systemd unit, firewall rules, start. Afterwards **all day-2 operation is via the web console**.
- **Data layout:** Docker volumes under `/var/lib/docker/volumes/mlp_*`; logical data root `/var/lib/machinery-logging` used by backup/restore scripts.
- **Backup/restore:** `deploy/backup.sh` (stop stack → tar data + config + keys → start) and `deploy/restore.sh`; regular chain exports recommended as additional evidence. Console buttons for these are roadmap (v0.2).
- **Portability:** the same Compose stack runs on any Docker host; Debian 13 is the reference target.

## 11. Time synchronization

- Host runs `chrony` (installed and enabled by `install.sh`); all containers use host time.
- All timestamps UTC ISO-8601; both machine `timestamp` and platform `platform_received_at` are stored; `clock_skew_ms` is computed per event.
- `node_exporter` `node_timex` metrics feed a Grafana panel and an alert on absolute offset > 1 s.

## 12. Retention and storage strategy

- **Loki** (operational query layer): compactor retention enabled, `retention_period` from `LOKI_RETENTION`, default `2160h` (90 days) — covers daily operation and troubleshooting for *all* classes.
- **audit-anchor chain store** (system of record for safety-class events): append-only files, **no automatic deletion**; retention ≥ 5 years per Annex III 1.2.1(f) is a process control (backups + explicit, logged administrative deletion only); included in backups; regular `/export` recommended.
- Optional (roadmap): a second Loki tenant with 5-year retention for `classification="safety"` if long-term safety history should be queryable in Grafana; otherwise 5-year history comes from chain-store export.
- Deletion of safety-class data before 5 years must be an explicit, logged administrative action.

## 13. Non-goals of the PoC

- No hard real-time or safety-related control function (the platform never influences the machine).
- No multi-tenancy, HA or multi-site replication.
- No certified security-level implementation per prEN 50742 (methodology documented in [threat-model.md](threat-model.md)).
- No machine-side firmware/agents (the simulator stands in for them).
- No backup/restore or retention editing in the console yet (CLI scripts provided; console buttons on roadmap).
