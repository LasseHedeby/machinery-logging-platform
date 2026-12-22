# Operations guide

Day-2 operation is **web-only** via the MLP Console (`https://<host>/`). This document covers the console workflows, the CLI equivalents, and the operational processes that the compliance mapping relies on.

## 1. Users and roles (Console → Users, admin)

| Role | Console | Grafana | Audit API | Portainer |
|---|---|---|---|---|
| `admin` | all pages | Admin | yes | yes (`:9443`) |
| `operator` | status, links | Editor | no | no |
| `auditor` | status, compliance read-out | Viewer | yes | no |
| `viewer` | status, links | Viewer | no | no |

- Create users with strong passwords (min 10 chars enforced); roles sync to Grafana automatically (Admin/Editor/Viewer/Viewer).
- Every create/role-change/disable and every login (success **and** failure) is written to the audit chain as a `platform-console` intervention event.
- Break-glass: the bootstrap admin (`.env`) and the Grafana local admin (`.env`) exist for recovery; prefer named admin accounts and disable the defaults after setup.

## 2. Classification policy (Console → Classification policy, admin)

The policy decides what is **safety-related** (→ Loki 90 days **and** the 5-year tamper-evident chain) vs **operational** (→ Loki only). Rules are evaluated in order, first match wins; every message is stamped with `classification` + `matched_rule_id`.

Guidance:
- **Interventions are always safety-class** (rule R1 on `category == "intervention"`) — this is the Annex III 1.2.1(f) tracing log; never remove it.
- Prefer **structured field rules** (machines emitting the event schema) over regex rules; use `programname`/`source_ip` rules for legacy PLCs; regex only as last resort.
- Network logs **about safety interfaces** (e.g. maintenance port of the safety PLC) should be safety-class via source rules (example R4 in `config/policy.yaml`).
- `default_classification: safety` = conservative over-retention; `operational` = data-minimizing. Unmatched messages always raise the `mlp-unclassified` alert and land in `unclassified.jsonl` — review them regularly and add rules.
- The policy file is where your machine's prEN 50742 threat analysis lands operationally. **Every save is audited into the chain** (who changed what, when). Consider a 4-eyes review process for policy changes (approval workflow is a roadmap item).
- Test rule changes with the simulator: `curl -X POST http://127.0.0.1:8090/inject -d '{"event_type":"...","via":"both"}'` and watch *Console → Status* (unclassified count) and Grafana.

## 3. Retention management

- **Loki** (all classes): `LOKI_RETENTION` in `deploy/.env`, default `2160h` (90 days). Change + `docker compose --env-file .env up -d` to apply. Loki's compactor deletes older chunks automatically.
- **Audit chain store** (safety-class): **no automatic deletion** — this is the ≥ 5-year record (Annex III 1.2.1(f)). Deletion before 5 years must be an explicit, logged administrative action: stop the stack, archive `data/audit/` off-site, and record the action (it should itself be chain-audited — do it via a console-driven process once the roadmap workflow exists; in the PoC, document it in your change log).
- **Backups** are part of retention evidence: daily `sudo ./backup.sh`, off-site copy, monthly restore test. Chain exports (`/api/audit/export/interventions?format=json`) archived weekly are additional independent evidence.

## 4. Key management (audit anchors)

- Private key: `deploy/data/audit-keys/audit_ed25519_private.pem` (mode 0600, auto-generated on first start). Public key: console *Compliance read-out* or `GET /api/audit/pubkey`.
- **Backup the keys with every backup** (they are in `deploy/data/`); without the private key, new anchors cannot be created; without the public key, old anchors cannot be verified.
- **Rotation (roadmap procedure, PoC manual):** generate a new keypair in `data/audit-keys/`, restart audit-anchor; new anchors carry the new `key_id`; keep old public keys archived so historical anchors remain verifiable. Automate + HSM support is a v1.0 item.
- Compromise response: treat as a security incident — rotate keys, verify chain, export evidence, review console audit events.

## 5. Time synchronization

- `chrony` is installed/enabled by `install.sh`. Configure reliable sources in `/etc/chrony/chrony.conf` (your plant NTP servers), then `sudo systemctl restart chrony`.
- Monitoring: *Console → Status* clock-offset card and the `mlp-clock-offset` alert (|offset| > 1 s). Every event also carries `clock_skew_ms` (machine clock vs platform clock) — investigate machines with persistent skew.
- All timestamps are UTC ISO-8601; keep `TZ=UTC` in `.env`.

## 6. Monitoring and alerts

Grafana alert rules (provisioned, notifications → console webhook which logs them): target down, disk > 85 %, clock offset > 1 s, **chain verification failed**, **chain post failures** (audit-anchor unreachable — events are spooling safely in the router WAL), unclassified messages. Dashboards: *Machine Overview*, *Intervention Tracing Log*, *Platform Health* (folder `MLP`). For real notification channels (email/Slack), add a contact point in Grafana → Alerting → Contact points.

## 7. Verification routine (compliance)

- Weekly: *Console → Compliance read-out → Re-run verification* (must show VALID); export CSV/JSON and archive off-site.
- Monthly: restore test from backup + `verify.py` against the restored data.
- CLI equivalents on the host:
  ```bash
  cd /opt/machinery-logging/deploy
  docker compose exec audit-anchor python /app/verify.py --data-dir /data --keys-dir /keys
  docker compose exec audit-anchor python /app/verify.py --data-dir /data --keys-dir /keys --loki-url http://loki:3100
  curl -sk https://localhost/api/audit/export/interventions?format=csv   # needs auditor session cookie
  ```

## 8. Updates

Console → Updates → check → apply (admin, confirmation required, audited into the chain as `intervention.software_upload` on `platform-console`). CLI equivalent: `docker compose --env-file .env pull && up -d`. Always run `./smoke-test.sh` after updating. If the host is offline, updates are manual: copy a new repo release to the host and `docker compose up -d --build`.

## 9. Troubleshooting

| Symptom | Check | Fix |
|---|---|---|
| Console unreachable | `systemctl status machinery-logging`, `docker compose ps` | `docker compose --env-file .env up -d`; check ufw allows 443 |
| Browser cert warning | expected with internal CA | see deployment.md §5 for real certs |
| Events not in Grafana | router `/health` (127.0.0.1:8091), alloy logs, Loki `/ready` | `docker compose logs event-router alloy loki` |
| Safety events not in chain | console Status → chain post failures / spool depth | `docker compose logs audit-anchor event-router`; check `AUDIT_INGEST_TOKEN` matches in `.env` |
| Chain INVALID | console Compliance read-out errors list | do not delete data; preserve evidence, investigate per incident process |
| Many unclassified | console Status card | add policy rules (Console → Classification policy) |
| Disk full | console Status disk card | Loki retention governs 90-day data; chain store grows slowly — archive old chain exports and plan storage |
| Clock offset alert | `chronyc tracking` | fix chrony sources (§5) |
| Login loops / 401 on /grafana | session cookie missing/expired | log in at the console first (`https://<host>/`), then open Grafana |

## 10. Hardening checklist (roadmap → v1.0)

Real TLS certs · restrict syslog via `MACHINE_NETWORK` · MQTT TLS+auth before exposing · Docker socket proxy (remove socket from console/Portainer) · WORM/object-lock storage for the chain · HSM/TPM key storage + rotation automation · mTLS between services · encrypted backups · rate limiting/lockout on console login · signed releases · CIS host hardening · HA/multi-node · alignment with the final EN 50742 text.
