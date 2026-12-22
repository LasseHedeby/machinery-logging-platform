# Threat model (platform level)

Method: threat analysis following the prEN 50742 approach — assets first, then threat actors and attack vectors, then mitigations mapped to platform controls. This covers the **logging platform itself**; the per-machine threat analysis (ISO 12100-based, security levels per safety function) is the machine builder's responsibility and lands operationally in `config/policy.yaml`.

> PoC status: controls marked *(roadmap)* are not yet implemented. This document is an engineering aid, not a certified security assessment.

## 1. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Audit chain store (`data/audit/chain.jsonl`, `anchors.jsonl`) | the 5-year tamper-evident evidence (Annex III 1.2.1(f)) |
| A2 | Ed25519 private key (`data/audit-keys/`) | forges anchors if stolen |
| A3 | Console user database + session secret | identity/RBAC for all web access |
| A4 | Classification policy (`config/policy.yaml`) | decides what is retained 5 years |
| A5 | Loki data (`data/loki/`) | operational query layer (90 days) |
| A6 | Docker socket (mounted into console + Portainer) | root-equivalent control of the host |
| A7 | Syslog ingress `:514` | unauthenticated input channel from machines |
| A8 | Machine push token / ingest token (`.env`) | machine-to-platform authentication |
| A9 | Host clock (chrony) | timestamp trustworthiness |
| A10 | Backups (`/var/lib/machinery-logging/backups/`) | contain A1 + A2 |

## 2. Threat actors

- **T-EXT** — attacker on the machine network (or internet, if ports are exposed).
- **T-INS** — malicious or careless insider with console/host access (operator, admin).
- **T-MACH** — compromised machine/PLC emitting forged or flooded events.
- **T-HOST** — attacker with root on the host (out of scope for detection; WORM/HSM roadmap mitigates impact on A1/A2).

## 3. Threats and mitigations

| ID | Threat (actor → asset) | Mitigation in PoC | Residual / roadmap |
|---|---|---|---|
| T1 | Modify/delete chain records (T-INS, T-HOST → A1) | SHA-256 hash chain; `/verify` recomputes from disk; alert `mlp-chain-invalid` | WORM storage, `chattr +a` option *(roadmap)* |
| T2 | Forge anchors (T-INS → A1/A2) | Ed25519 signatures; public key published; signature verification in `/verify` | HSM/TPM key storage *(roadmap)* |
| T3 | Roll back the whole store to an earlier state (T-HOST → A1) | anchors bind chain heads to seq numbers; rollback detected if anchors survive | external anchor witnessing via webhook *(roadmap)*; off-site backups |
| T4 | Tamper with Loki copies (T-INS → A5) | `verify.py --loki-url` cross-checks event hashes chain ↔ Loki | — |
| T5 | Steal the private key (T-HOST/T-INS → A2) | key file mode 0600, separate directory, included in backups only | HSM/TPM, key rotation procedure *(roadmap, see operations.md)* |
| T6 | Unauthorized console access (T-EXT → A3) | PBKDF2-HMAC-SHA256 (600k iterations, per-user salt), HMAC-signed HttpOnly/Secure/SameSite session cookies, TLS via Caddy, RBAC roles | rate limiting / lockout *(roadmap)*, MFA *(roadmap)* |
| T7 | Session theft/replay (T-EXT → A3) | signed cookies with 8 h expiry, role re-read from DB per request (role changes apply immediately), `Secure` flag behind HTTPS | shorter TTL, token binding *(roadmap)* |
| T8 | Abuse Docker socket via console/Portainer (T-INS → A6) | console actions RBAC-restricted (admin) and **audited into the chain**; Portainer admin-only via `forward_auth` | Docker socket proxy, remove socket from console *(roadmap)* |
| T9 | Spoofed machine events via syslog (T-EXT/T-MACH → A7) | source-IP/programname rules in policy; push endpoint requires machine token; all events carry source metadata | TLS syslog (RFC 5425) + client certs *(roadmap)*; per-machine syslog auth |
| T10 | Flooded/garbage events (T-MACH → A5/A1) | schema validation quarantine (`invalid.jsonl`), unclassified-rate alerting, Loki retention bounds storage | per-machine rate limits, disk quotas *(roadmap)* |
| T11 | Policy manipulation to hide safety events (T-INS → A4) | admin-only editor; **every policy save is audited into the chain** with acting user; per-message `matched_rule_id` stamping makes routing auditable | policy approval workflow (4-eyes) *(roadmap)* |
| T12 | Log injection / parser confusion (T-MACH → A7) | canonical JSON lines; tab-separated syslog parsing with documented limitation; schema validation | strict RFC 5424 parsing *(roadmap)* |
| T13 | Clock manipulation (T-HOST/T-INS → A9) | chrony on host; `clock_skew_ms` per event; `node_timex` offset alert > 1 s | authenticated NTP (NTS) *(roadmap)* |
| T14 | Backup theft (T-EXT/T-INS → A10) | backups contain chain + keys; documented secure-storage requirement | encrypted backups (age/restic) *(roadmap)* |
| T15 | DoS on the platform (T-EXT → availability) | single-node PoC; disk-usage alert; rsyslog disk-assisted queues absorb bursts | HA/multi-node *(roadmap)* |

## 4. Security levels (prEN 50742 context)

prEN 50742 assigns a **security level per safety function** based on the machine's threat analysis; software identification and intervention logging are mandatory at **every** level. This platform implements the **logging and integrity-evidence** controls unconditionally (all events are logged and classified; safety-class events are chained). Higher-level controls (stronger authentication, boot integrity, message integrity on the machine side, tamper detection on the machine) are machine-side responsibilities — see the compliance mapping, row 8.

## 5. Residual risks accepted in the PoC

1. Root on the host can modify chain + keys together (detection requires off-site anchors/backups) — mitigated procedurally by backups and externally witnessed anchors *(roadmap)*.
2. Syslog UDP is unauthenticated — spoofing possible on the machine network; mitigated by network segmentation (firewall `MACHINE_NETWORK`) and source-based rules.
3. Console and Portainer hold the Docker socket — bounded by RBAC + chain auditing; socket proxy *(roadmap)*.
4. Single node — no HA; availability relies on backups/restore.
5. Internal CA certificate by default — replace with real certificates for production (deployment.md).
