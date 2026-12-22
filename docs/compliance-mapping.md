# Compliance mapping

Traceability from regulatory requirements to platform features and evidence artifacts.

> **Method and caveats.** Clause references are based on the published text of Regulation (EU) 2023/1230 (EUR-Lex, CELEX 32023R1230) and on public technical articles about draft standard prEN 50742 (IBF Solutions, Block Harbor, GetReady Compliance, iTeh standards catalog). prEN 50742 is a **draft**; the final EN 50742 may differ. This mapping is an engineering aid, **not legal advice** and not a conformity assessment. Verify all clauses against the consolidated regulation text and the final standard before using this in technical documentation.

## 1. Source documents

| ID | Document | Relevance |
|---|---|---|
| MR-1.1.9 | Regulation (EU) 2023/1230, Annex III, section 1.1.9 "Protection against corruption" | Connection of devices must not cause hazardous situations; safety-critical software identified; evidence of interventions collected |
| MR-1.2.1(a) | Annex III, section 1.2.1(a) | Control systems withstand reasonably foreseeable malicious attempts from third parties |
| MR-1.2.1(f) | Annex III, section 1.2.1(f) | Tracing log of intervention data and safety-software versions, enabled ≥ 5 years after each upload, for requests from national authorities |
| MR-ML | Annex III (self-evolving behaviour / machine learning provisions) | Recording of data on safety-related decision-making, retained ≥ 1 year (conditional; verify exact point) |
| prEN 50742 | Draft EN 50742 "Safety of machinery – Protection against corruption" | Method: ISO 12100 + threat analysis → security level per safety function; software identification and intervention logging mandatory at every level; ≥ 5-year retention; tamper protection; documented read-out; IEC 62443 accepted as alternative path; physical seal as alternative where digital logging impractical |
| ISO 12100 | Risk assessment | Input to the threat analysis (machine builder's responsibility) |
| ISO 13849-1 | Safety-related parts of control systems | Supporting evidence: demand rates on safety functions (outside core scope) |
| IEC 62443 | Industrial cybersecurity | Alternative framework accepted by prEN 50742 |

Note: in Regulation (EU) 2023/1230 the essential health and safety requirements are in **Annex III** (they were Annex I of Directive 2006/42/EC).

## 2. Traceability matrix

| # | Requirement (source) | Platform feature | Evidence artifact | PoC status |
|---|---|---|---|---|
| 1 | Collect evidence of all interventions, from putting into service (MR-1.1.9, prEN 50742) | `intervention.*` event types; event-router routes every safety-class event to the chain store; simulator emits interventions from startup | `chain.jsonl`, Loki `{classification="safety"}`, Grafana "Intervention Tracing Log" dashboard | Implemented |
| 2 | Identify safety software (MR-1.1.9, prEN 50742 — mandatory at every security level) | Mandatory `software` block on intervention events: component, version from/to, SHA-256 hash | `docs/event-schema.md`, chain records, dashboard panel "software versions" | Implemented |
| 3 | Withstand foreseeable malicious attempts (MR-1.2.1(a)) | Console IdP + RBAC (admin/operator/auditor/viewer), Caddy `forward_auth` SSO, machine tokens for push/ingest, localhost bindings, ufw, TLS, alerting on chain-verification failure | `deploy/.env.example`, `deploy/install.sh`, console, Caddyfile, Grafana alert rules | Partial — baseline controls; hardening (mTLS, WORM, HSM, socket proxy) on roadmap |
| 4 | Tracing log of **safety-related** data retained ≥ 5 years after each upload (MR-1.2.1(f)) | Classification policy routes safety-class events to the append-only chain store (no auto-deletion); operational logs kept 90 days in Loki (`LOKI_RETENTION` default `2160h`); backup/restore | `config/policy.yaml`, `services/audit-anchor`, `deploy/loki/config.yml`, `deploy/.env.example`, `deploy/backup.sh` | Implemented (configuration); long-term retention process is the operator's responsibility |
| 5 | Documented read-out format, available to national authorities (MR-1.2.1(f), prEN 50742) | Console compliance read-out (auditor role) + `GET /export/interventions?format=csv\|json` with machine/time filters + versioned schema document + `verify` CLI | `docs/event-schema.md`, console, `services/audit-anchor` API, `deploy/smoke-test.sh` | Implemented |
| 6 | Logs protected against tampering (MR-1.2.1(f), prEN 50742) | SHA-256 hash chain over canonical events; Ed25519-signed anchors; verification recomputes chain and cross-checks Loki; optional external anchor witness (webhook); spool+retry+idempotent ingest | `services/audit-anchor/chain.py`, `GET /verify`, `GET /anchor/latest`, `GET /pubkey` | Implemented at PoC level; true WORM storage + HSM keys on roadmap |
| 7 | **Classification** of what is safety-related (supports MR-1.2.1(f) scoping; prEN 50742 threat analysis) | Versioned `policy.yaml` (JSON field / program name / source device / regex rules, configurable default); every message stamped with `classification` + `matched_rule_id`; web editor (admin); policy changes audited into the chain; unclassified-rate alerting | `config/policy.yaml`, event-router, console policy editor, chain records of policy changes | Implemented |
| 8 | Logging mandatory at every security level (prEN 50742) | Platform logs all events regardless of level; security-level concept documented for machine-side implementation | `docs/threat-model.md` | Documented; per-level enforcement is machine-side (roadmap) |
| 9 | Threat analysis based on ISO 12100 (prEN 50742) | Threat-model template and methodology for the platform itself | `docs/threat-model.md` | Documented (platform-level); machine-level analysis is the machine builder's task |
| 10 | Accurate timestamps (supporting control for 1.2.1(f) evidence) | UTC ISO-8601 timestamps; chrony on host; `platform_received_at` + `clock_skew_ms` per event; clock-offset alert | `deploy/install.sh`, event-router, Grafana "Platform Health" dashboard | Implemented |
| 11 | Access control on log read-out (supports MR-1.2.1(a) and authority read-out) | RBAC: auditor role required for export/verify; admin for configuration; sessions + SSO enforced at the single entry point | Console, Caddy `forward_auth`, role sync to Grafana | Implemented (PoC level) |
| 12 | Integrity of the logging platform's own configuration (supports MR-1.1.9/1.2.1(a)) | Console actions (policy save, user changes, update apply, logins) posted to the chain as intervention events with acting user | Chain records with `machine_id="platform-console"` | Implemented |
| 13 | Demand-rate evidence on safety functions (ISO 13849-1, supporting) | `safety.demand` / `safety.stop` events with counters, dashboard | Grafana "Machine Overview" dashboard | Implemented (supporting evidence; outside core EN 50742 scope) |
| 14 | Recording for self-evolving / ML machinery, ≥ 1 year (MR-ML, conditional) | Not implemented | – | Roadmap (only if the machine uses ML-based safety functions) |

## 3. What the platform deliberately does NOT cover

- **Machine-side obligations.** The regulation places duties on the machinery itself (identify safety software, collect evidence, protect interfaces). The platform is the central repository/verification layer; real machines need firmware/agents emitting the schema events or syslog (the simulator demonstrates the interface).
- **Per-machine threat analysis and security levels** (ISO 12100 + prEN 50742) — performed by the machine builder; `docs/threat-model.md` covers the platform only. The classification policy is where that analysis lands operationally.
- **Physical seals** (accepted alternative where digital logging is impractical) — out of scope.
- **Conformity assessment / technical documentation (Annex IV)** — this repo can be *referenced* as evidence infrastructure, but cannot confer conformity.
- **Confidentiality/IP protection** — the EC guide notes section 1.1.9 does not cover confidentiality of data; handle log access control accordingly (RBAC helps, but classify data sensitivity separately).

## 4. Auditor read-out procedure (how an authority uses the PoC)

1. **Log in** at `https://<host>/` with an `auditor` (or `admin`) account → *Compliance read-out* page.
2. **Read out the log:** export the intervention log as CSV or JSON (filters: machine, time range). Equivalent API: `GET /api/audit/export/interventions?machine_id=press-01&from=2027-01-01&to=2027-12-31&format=csv`. The format is specified in `docs/event-schema.md` (versioned).
3. **Verify integrity:** *Verify chain* in the console (or `GET /api/audit/verify`, or `verify.py` against a backup) — recomputes the hash chain and checks all anchor signatures against the public key at `GET /api/audit/pubkey`.
4. **Check anchors:** *Anchors* page lists sealed chain heads with timestamps and signatures (`GET /api/audit/anchors`, `/api/audit/anchor/latest`); optionally compare with an external witness copy.
5. **Check classification:** every exported record carries `classification` + `matched_rule_id`; the current policy is visible in the console (admin) and policy changes are themselves chain-audited — so *why* a log was retained 5 years is verifiable.
6. **Cross-check the query layer:** `verify.py --loki-url http://<host>:3100` compares chain event hashes with Loki entries to detect tampering in either store.
7. **Retention evidence:** platform configuration (`LOKI_RETENTION`, chain store no-auto-delete) and backup records demonstrate the ≥ 5-year retention setup for safety-class data; the operator's backup log demonstrates actual practice.

## 5. Open verification points (to resolve before any real compliance claim)

- Final text of EN 50742 (draft at time of writing) — re-check every prEN 50742 row.
- Exact wording/point number of the ML/self-evolving recording requirement in the consolidated Annex III.
- Whether the competent authority expects the tracing log on the machine, centrally, or both (EC guide discussion) — architecture supports both patterns (machine-side chaining is a roadmap item).
- Which log categories the authority considers "safety-related" for a given machine — encoded in `policy.yaml` per machine, derived from the machine's threat analysis.
- National implementation details and any guidance from market-surveillance authorities.
