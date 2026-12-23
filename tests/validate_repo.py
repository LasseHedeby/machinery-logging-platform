#!/usr/bin/env python3
"""Repository validation — runs WITHOUT Docker.

Checks: compose file structure + referenced files + env vars, JSON/YAML validity,
dashboard datasource uids, prometheus scrape targets vs compose services,
policy validity, python syntax, shell syntax, and local markdown links.

Usage: python3 tests/validate_repo.py     (exit 0 = all checks passed)
"""
import json
import os
import re
import subprocess
import sys

import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEPLOY = os.path.join(REPO, "deploy")
sys.path.insert(0, os.path.join(REPO, "services"))

PASS = 0
FAIL = 0
FAILURES = []


def ok(msg):
    global PASS
    PASS += 1
    print(f"PASS: {msg}")


def bad(msg):
    global FAIL
    FAIL += 1
    FAILURES.append(msg)
    print(f"FAIL: {msg}")


def check(cond, msg):
    ok(msg) if cond else bad(msg)


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


# ---------------------------------------------------------------- compose
compose_path = os.path.join(DEPLOY, "docker-compose.yml")
compose_raw = open(compose_path, encoding="utf-8").read()
compose = yaml.safe_load(compose_raw)
check(compose.get("name") == "mlp", "compose project name is 'mlp'")
services = compose.get("services", {})
check(len(services) >= 14, f"compose defines {len(services)} services (>=14)")

for name, svc in services.items():
    has_image = bool(svc.get("image"))
    has_build = bool(svc.get("build"))
    check(has_image or has_build, f"service '{name}' has image or build")
    if has_build:
        build = svc["build"] if isinstance(svc["build"], dict) else {"context": svc["build"]}
        ctx = os.path.normpath(os.path.join(DEPLOY, build.get("context", ".")))
        df = build.get("dockerfile", "Dockerfile")
        check(os.path.isfile(os.path.join(ctx, df)), f"service '{name}': dockerfile exists ({df})")
        check(os.path.isdir(ctx), f"service '{name}': build context exists ({build.get('context')})")

# bind-mount sources that must exist in the repo (skip ./data, host paths, sockets)
missing_mounts = []
for name, svc in services.items():
    for vol in svc.get("volumes", []) or []:
        if not isinstance(vol, str):
            continue
        src = vol.split(":")[0]
        if src.startswith("/") or src.startswith("./data"):
            continue  # host paths / runtime data dirs created by install.sh
        path = os.path.normpath(os.path.join(DEPLOY, src))
        if not os.path.exists(path):
            missing_mounts.append(f"{name}: {src}")
check(not missing_mounts, f"all compose bind-mount sources exist (missing: {missing_mounts})")

# env vars referenced in compose + loki config must exist in .env.example
env_example = {}
for line in open(os.path.join(DEPLOY, ".env.example"), encoding="utf-8"):
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, _, v = line.partition("=")
        env_example[k.strip()] = v.strip()
check(len(env_example) >= 15, f".env.example defines {len(env_example)} keys")

referenced = set(re.findall(r"\$\{([A-Z_]+)(?::-[^}]*)?\}", compose_raw))
loki_raw = open(os.path.join(DEPLOY, "loki", "config.yml"), encoding="utf-8").read()
referenced |= set(re.findall(r"\$\{([A-Z_]+)\}", loki_raw))
missing_env = sorted(v for v in referenced if v not in env_example)
check(not missing_env, f"all referenced env vars exist in .env.example (missing: {missing_env})")

# ---------------------------------------------------------------- JSON dashboards
dash_dir = os.path.join(DEPLOY, "grafana", "dashboards")
datasources = load_yaml(os.path.join(DEPLOY, "grafana", "provisioning", "datasources", "datasources.yml"))
uids = {d.get("uid") for d in datasources.get("datasources", [])}
check(uids == {"loki", "prometheus"}, f"datasource uids are loki+prometheus ({uids})")

dash_files = [f for f in os.listdir(dash_dir) if f.endswith(".json")]
check(len(dash_files) == 3, f"3 dashboards present ({dash_files})")
for f in dash_files:
    path = os.path.join(dash_dir, f)
    try:
        dash = json.load(open(path, encoding="utf-8"))
        check(bool(dash.get("uid")) and bool(dash.get("panels")), f"dashboard {f}: valid JSON with uid+panels")
        used = set()
        for panel in dash.get("panels", []):
            ds = panel.get("datasource") or {}
            if ds.get("uid"):
                used.add(ds["uid"])
            for t in panel.get("targets", []):
                if isinstance(t.get("datasource"), dict) and t["datasource"].get("uid"):
                    used.add(t["datasource"]["uid"])
        check(used <= uids, f"dashboard {f}: datasource uids {used} subset of {uids}")
    except json.JSONDecodeError as e:
        bad(f"dashboard {f}: invalid JSON: {e}")

# ---------------------------------------------------------------- YAML configs
for rel in ["loki/config.yml", "prometheus/prometheus.yml",
            "grafana/provisioning/datasources/datasources.yml",
            "grafana/provisioning/dashboards/dashboards.yml",
            "grafana/provisioning/alerting/alerting.yml"]:
    try:
        load_yaml(os.path.join(DEPLOY, rel))
        ok(f"{rel}: valid YAML")
    except Exception as e:
        bad(f"{rel}: YAML error: {e}")

alerting = load_yaml(os.path.join(DEPLOY, "grafana", "provisioning", "alerting", "alerting.yml"))
rules = [r for g in alerting.get("groups", []) for r in g.get("rules", [])]
check(len(rules) >= 5, f"alerting provisioning defines {len(rules)} rules (>=5)")
check(any("console-webhook" in json.dumps(cp) for cp in alerting.get("contactPoints", [])),
      "alerting contact point points at the console webhook")
bad_alerts = []
for r in rules:
    exprs = [d.get("model", {}).get("expr", "") for d in r.get("data", []) if d.get("refId") == "A"]
    conds = [c.get("evaluator", {}) for d in r.get("data", []) if d.get("refId") == "C"
             for c in d.get("model", {}).get("conditions", [])]
    if any("== 0" in e for e in exprs) and any(c.get("type") == "gt" and c.get("params") == [0] for c in conds):
        bad_alerts.append(r.get("uid"))
check(not bad_alerts, f"no alerting rule pairs '== 0' with 'gt 0' evaluator (broken: {bad_alerts})")

# policy
from common import policy as pol
try:
    policy = pol.load_policy(os.path.join(REPO, "config", "policy.yaml"))
    ok(f"config/policy.yaml valid (version {policy.get('version')}, {len(policy.get('rules', []))} rules)")
    ids = [r["id"] for r in policy["rules"]]
    check("R1" in ids, "policy contains R1 (interventions always safety-class)")
except Exception as e:
    bad(f"config/policy.yaml invalid: {e}")

# ---------------------------------------------------------------- prometheus targets vs services
prom = load_yaml(os.path.join(DEPLOY, "prometheus", "prometheus.yml"))
targets = set()
for job in prom.get("scrape_configs", []):
    for sc in job.get("static_configs", []):
        for t in sc.get("targets", []):
            targets.add(t.split(":")[0])
unknown = sorted(t for t in targets if t not in services and t != "localhost")
check(not unknown, f"all prometheus scrape targets map to compose services (unknown: {unknown})")

# ---------------------------------------------------------------- alloy + caddy
alloy = open(os.path.join(DEPLOY, "alloy", "config.alloy"), encoding="utf-8").read()
file_sources = len(re.findall(r"loki\.source\.file\s+\"", alloy))
check(file_sources == 4, f"alloy tails 4 classified files (found {file_sources})")
check("loki.write" in alloy and "loki:3100" in alloy, "alloy writes to loki:3100")
check("loki.source.docker" in alloy and "discovery.docker" in alloy, "alloy collects platform container logs")
check(alloy.count("{") == alloy.count("}"), "alloy config braces balanced")

caddy = open(os.path.join(DEPLOY, "Caddyfile"), encoding="utf-8").read()
check(caddy.count("forward_auth") >= 3, "Caddyfile uses forward_auth on grafana/audit/portainer routes")
check("scope=portainer" in caddy and "scope=audit" in caddy and "scope=grafana" in caddy,
      "Caddyfile passes explicit scope query params to forward_auth")
check("/metrics" in caddy and "/api/alerts" in caddy and "/auth/verify" in caddy,
      "Caddyfile blocks internal console endpoints from public access")
check(":9443" in caddy, "Caddyfile exposes Portainer on :9443")
check("/api/push" in caddy, "Caddyfile routes the machine push endpoint")
check(caddy.count("{") == caddy.count("}"), "Caddyfile braces balanced")

# ---------------------------------------------------------------- python + shell syntax
py_files = []
for root, _dirs, files in os.walk(os.path.join(REPO, "services")):
    py_files += [os.path.join(root, f) for f in files if f.endswith(".py")]
py_files += [os.path.join(REPO, "tests", f) for f in os.listdir(os.path.join(REPO, "tests")) if f.endswith(".py")]
bad_py = []
for f in py_files:
    r = subprocess.run([sys.executable, "-m", "py_compile", f], capture_output=True)
    if r.returncode != 0:
        bad_py.append(f)
check(not bad_py, f"all {len(py_files)} python files compile (bad: {bad_py})")

sh_files = [os.path.join(DEPLOY, f) for f in os.listdir(DEPLOY) if f.endswith(".sh")]
sh_files.append(os.path.join(REPO, "tests", "e2e-local.sh"))
bad_sh = []
for f in sh_files:
    r = subprocess.run(["bash", "-n", f], capture_output=True)
    if r.returncode != 0:
        bad_sh.append(f)
check(not bad_sh, f"all {len(sh_files)} shell scripts pass bash -n (bad: {bad_sh})")

# ---------------------------------------------------------------- markdown links
LINK_RE = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
broken = []
for root, _dirs, files in os.walk(REPO):
    if "data" in root or ".git" in root:
        continue
    for f in files:
        if not f.endswith(".md"):
            continue
        path = os.path.join(root, f)
        for target in LINK_RE.findall(open(path, encoding="utf-8").read()):
            if target.startswith(("http://", "https://", "mailto:", "file:")) or "<" in target:
                continue
            resolved = os.path.normpath(os.path.join(root, target))
            if not os.path.exists(resolved):
                broken.append(f"{os.path.relpath(path, REPO)} -> {target}")
check(not broken, f"all local markdown links resolve (broken: {broken})")

# ---------------------------------------------------------------- gitignore
gitignore = open(os.path.join(REPO, ".gitignore"), encoding="utf-8").read()
check("deploy/.env" in gitignore and "deploy/data/" in gitignore, ".gitignore covers .env and data/")

# ---------------------------------------------------------------- required files
for rel in ["README.md", "LICENSE", "CONTRIBUTING.md", "SECURITY.md", ".gitignore",
            "docs/architecture.md", "docs/project-description.md", "docs/compliance-mapping.md",
            "docs/event-schema.md", "docs/threat-model.md", "docs/deployment.md", "docs/operations.md",
            "deploy/install.sh", "deploy/backup.sh", "deploy/restore.sh", "deploy/smoke-test.sh",
            "deploy/systemd/machinery-logging.service", "config/policy.yaml"]:
    check(os.path.isfile(os.path.join(REPO, rel)), f"required file exists: {rel}")

license_text = open(os.path.join(REPO, "LICENSE"), encoding="utf-8").read()
check("Apache License" in license_text and "Version 2.0" in license_text, "LICENSE is Apache-2.0")

print()
print("=" * 50)
print(f"VALIDATION RESULT: {PASS} passed, {FAIL} failed")
if FAILURES:
    print("failures:")
    for f in FAILURES:
        print(f"  - {f}")
print("=" * 50)
sys.exit(0 if FAIL == 0 else 1)
