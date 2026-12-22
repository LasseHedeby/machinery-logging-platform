# Security policy

## Reporting a vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

- Use GitHub's *Private vulnerability reporting* on this repository (Security → Advisories), or
- email the maintainers at: **security@<your-domain>**(replace with the project's contact before publishing).

Include: affected version/commit, steps to reproduce, impact, and any suggested fix. You will receive an acknowledgement within a few days; we aim to coordinate a fix and disclosure timeline with you.

## Supported versions

| Version | Supported |
|---|---|
| `main` / latest release | yes |
| older PoC tags | best effort |

## Scope

This repository is a **proof of concept**, not a certified safety product. The security model and its known limitations are documented in [docs/threat-model.md](docs/threat-model.md). Notable PoC limitations (by design, with roadmap items):

- Console and Portainer mount the Docker socket (root-equivalent) — bounded by RBAC + chain auditing; socket proxy planned.
- Audit private key lives in a host directory (mode 0600) — HSM/TPM planned.
- No WORM storage yet — tamper **detection** via hash chain + signed anchors is implemented; tamper **prevention** (object lock / append-only FS) is planned.
- Syslog UDP ingress is unauthenticated — restrict via firewall (`MACHINE_NETWORK`) and source-based policy rules; TLS syslog planned.
- Caddy uses an internal CA certificate by default — replace with real certificates for any real deployment.
- Single node, no HA.

## Security-relevant design notes

- Passwords: PBKDF2-HMAC-SHA256, 600 000 iterations, per-user salt.
- Sessions: HMAC-signed, HttpOnly, Secure (behind HTTPS), SameSite=Lax, 8 h expiry; roles re-read from the database per request.
- Audit chain: SHA-256 hash chain over canonical events + Ed25519-signed anchors; verification recomputes everything from disk and can cross-check Loki.
- Console actions (policy, users, updates, logins) are themselves written to the audit chain.
- Secrets are generated at install time into `deploy/.env` (mode 600); never commit them.

## Disclosure

We follow coordinated disclosure: we will credit reporters (unless anonymity is requested) and publish an advisory once a fix is available.
