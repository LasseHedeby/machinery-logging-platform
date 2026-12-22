# Contributing to Machinery Logging Platform

Thanks for considering a contribution! This project is a proof of concept under active design — please open an issue to discuss larger changes before writing code.

## Development setup

No Docker required for core development (Python 3.12+ recommended; developed on 3.14):

```bash
# unit tests (stdlib unittest; needs pyyaml + cryptography)
pip install pyyaml cryptography
python3 -m unittest discover -s tests -v

# local end-to-end test of audit-anchor + event-router + console (no Docker):
./tests/e2e-local.sh

# repository/config validation (compose, dashboards, provisioning, cross-checks):
python3 tests/validate_repo.py
```

Full-stack testing needs Docker: `cd deploy && cp .env.example .env && docker compose --env-file .env up -d --build`, then `./smoke-test.sh`.

## Repository layout

```
config/policy.yaml          classification policy (versioned, web-editable)
services/common/            shared event schema + policy engine (unit-tested)
services/audit-anchor/      hash chain + Ed25519 anchors + verify + export API
services/event-router/      validation, classification, routing, chain spool
services/machine-sim/       simulated machine (MQTT + syslog + inject API)
services/rsyslog/           syslog front-end image + config
services/console/           MLP Console (web UI, RBAC, SSO, policy editor, updates)
deploy/                     compose stack, Caddyfile, configs, install/backup/smoke scripts
docs/                       architecture, compliance mapping, event schema, threat model, ops
tests/                      unit tests, local E2E, repo validation
```

## Guidelines

- **Stdlib-first Python.** Services deliberately use the standard library (plus `cryptography`, `paho-mqtt`, `pyyaml` where needed) to keep images small and auditable. No web frameworks.
- **Security-relevant changes need tests.** The hash chain, schema validation, policy engine and auth logic have unit tests — extend them. Tamper-detection tests must keep passing.
- **Versioned formats.** Changes to the event envelope require a `schema_version` bump and a docs/event-schema.md update. Policy format changes require a `version` bump. Export format changes require an `export_format` bump. Never break read-out compatibility silently — auditors depend on it.
- **Compliance claims stay honest.** docs/compliance-mapping.md must distinguish implemented / partial / roadmap, and keep the "not legal advice / verify against final EN 50742" caveats.
- **Secrets never in git.** `.env` and `deploy/data/` are gitignored; use `.env.example` with placeholders.
- Shell scripts: `bash -n` clean, `set -euo pipefail`, idempotent where possible.

## Pull requests

1. Fork + branch from `main`.
2. Run `python3 -m unittest discover -s tests`, `./tests/e2e-local.sh` and `python3 tests/validate_repo.py` — all must pass.
3. Update docs if behavior/format changes (README, docs/*).
4. Describe the *why* in the PR, link the issue, and note any compliance-mapping impact.
5. One logical change per PR; keep commits focused.

## Reporting security issues

See [SECURITY.md](SECURITY.md) — please do not open public issues for vulnerabilities.

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
