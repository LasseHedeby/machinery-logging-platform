"""Console integrations: HTTP clients for platform services + update helpers."""
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request

import yaml

AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit-anchor:8080").rstrip("/")
AUDIT_TOKEN = os.environ.get("AUDIT_INGEST_TOKEN", "")
MACHINE_PUSH_TOKEN = os.environ.get("MACHINE_PUSH_TOKEN", "")
PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
ROUTER_URL = os.environ.get("ROUTER_URL", "http://event-router:8091").rstrip("/")
GRAFANA_URL = os.environ.get("GRAFANA_URL", "http://grafana:3000").rstrip("/")
GRAFANA_ADMIN_USER = os.environ.get("GRAFANA_ADMIN_USER", "admin")
GRAFANA_ADMIN_PASSWORD = os.environ.get("GRAFANA_ADMIN_PASSWORD", "")
GITHUB_REPO = os.environ.get("GITHUB_REPO", "")
LOKI_RETENTION = os.environ.get("LOKI_RETENTION", "2160h")
DEPLOY_DIR = os.environ.get("DEPLOY_DIR", "/app/deploy")
COMPOSE_FILE = os.environ.get("COMPOSE_FILE", os.path.join(DEPLOY_DIR, "docker-compose.yml"))
ENV_FILE = os.environ.get("ENV_FILE", os.path.join(DEPLOY_DIR, ".env"))

GRAFANA_ROLE_MAP = {"admin": "Admin", "operator": "Editor", "auditor": "Viewer", "viewer": "Viewer"}


def http_json(url, method="GET", payload=None, headers=None, timeout=6, basic_auth=None):
    """Returns (status, parsed_json_or_text). Raises on network errors."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if basic_auth:
        import base64
        token = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, raw


# ------------------------------------------------------------- audit-anchor
def audit_health():
    return http_json(AUDIT_URL + "/health")


def audit_verify():
    return http_json(AUDIT_URL + "/verify", timeout=30)


def audit_anchors():
    return http_json(AUDIT_URL + "/anchors")


def audit_witnesses():
    return http_json(AUDIT_URL + "/witnesses")


def audit_storage():
    return http_json(AUDIT_URL + "/storage")


def audit_post_event(event):
    """Post a console action to the audit chain (and mirror to event-router/Loki). Returns (ok, info)."""
    if not AUDIT_TOKEN:
        return False, "no AUDIT_INGEST_TOKEN configured"
    ok, info = False, ""
    try:
        status, _body = http_json(AUDIT_URL + "/ingest", method="POST",
                                  payload={"event": event, "platform": {
                                      "classification": "safety", "matched_rule_id": "R1",
                                      "source": "console"}},
                                  headers={"X-Ingest-Token": AUDIT_TOKEN})
        ok, info = status in (200, 201), f"status={status}"
    except Exception as e:
        ok, info = False, str(e)
    # Best-effort mirror to event-router so platform-console actions also appear
    # in Loki / Grafana's "Platform console actions" panel (chain deduplicates on event_id).
    if MACHINE_PUSH_TOKEN:
        try:
            http_json(ROUTER_URL + "/events", method="POST", payload=event,
                      headers={"X-Machine-Token": MACHINE_PUSH_TOKEN}, timeout=3)
        except Exception:
            pass
    return ok, info


# ------------------------------------------------------------- prometheus
def prom_query(promql):
    """Instant query; returns (value_float_or_None, error_or_None)."""
    try:
        url = PROMETHEUS_URL + "/api/v1/query?" + urllib.parse.urlencode({"query": promql})
        status, data = http_json(url)
        if status != 200 or data.get("status") != "success":
            return None, f"status={status}"
        result = data.get("data", {}).get("result", [])
        if not result:
            return None, "no data"
        return float(result[0]["value"][1]), None
    except Exception as e:
        return None, str(e)


def prom_query_all(promql):
    """Instant query returning all series: list of {labels, value}."""
    try:
        url = PROMETHEUS_URL + "/api/v1/query?" + urllib.parse.urlencode({"query": promql})
        status, data = http_json(url)
        if status != 200 or data.get("status") != "success":
            return [], f"status={status}"
        out = []
        for r in data.get("data", {}).get("result", []):
            out.append({"labels": r.get("metric", {}), "value": float(r["value"][1])})
        return out, None
    except Exception as e:
        return [], str(e)


# ------------------------------------------------------------- event-router
def router_health():
    return http_json(ROUTER_URL + "/health")


def router_machines_status():
    return http_json(ROUTER_URL + "/machines/status")


def router_policy_dry_run(policy):
    return http_json(
        ROUTER_URL + "/policy/dry-run",
        method="POST",
        payload={"policy": policy},
        headers={"X-Ingest-Token": AUDIT_TOKEN},
        timeout=10,
    )


def router_metrics():
    try:
        with urllib.request.urlopen(ROUTER_URL + "/metrics", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        return None, str(e)


def metric_value(text, name):
    """Extract a simple (unlabeled) metric value from prometheus text."""
    for line in (text or "").splitlines():
        if line.startswith(name + " "):
            try:
                return float(line.rsplit(" ", 1)[1])
            except ValueError:
                return None
    return None


# ------------------------------------------------------------- grafana SSO sync
def grafana_sync_user(username, role):
    """Create/update the Grafana user and set its org role. Returns (ok, info)."""
    grafana_role = GRAFANA_ROLE_MAP.get(role, "Viewer")
    auth = (GRAFANA_ADMIN_USER, GRAFANA_ADMIN_PASSWORD)
    try:
        status, data = http_json(
            GRAFANA_URL + "/api/users/lookup?" + urllib.parse.urlencode({"loginOrEmail": username}),
            basic_auth=auth)
        if status == 200 and isinstance(data, dict) and data.get("id"):
            user_id = data["id"]
        elif status == 404:
            status, data = http_json(GRAFANA_URL + "/api/admin/users", method="POST", payload={
                "name": username, "login": username,
                "password": os.urandom(18).hex(), "email": "",
            }, basic_auth=auth)
            if status not in (200, 201) or not isinstance(data, dict) or not data.get("id"):
                return False, f"create failed status={status}"
            user_id = data["id"]
        else:
            return False, f"lookup status={status}"
        status, data = http_json(GRAFANA_URL + f"/api/org/users/{user_id}", method="PUT",
                                 payload={"loginOrEmail": username, "role": grafana_role},
                                 basic_auth=auth)
        if status != 200:
            return False, f"role update status={status}"
        return True, f"grafana role={grafana_role}"
    except Exception as e:
        return False, str(e)


# ------------------------------------------------------------- updates
def parse_compose_services(path=COMPOSE_FILE):
    """Returns list of {service, image} from the compose file."""
    try:
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
    except Exception as e:
        return [], str(e)
    services = []
    for name, svc in (doc.get("services") or {}).items():
        image = svc.get("image") or ("build:" + str(svc.get("build", {}).get("dockerfile", "Dockerfile"))
                                     if isinstance(svc.get("build"), dict) else
                                     ("build" if svc.get("build") else ""))
        services.append({"service": name, "image": image})
    return services, None


def github_latest_release(repo=GITHUB_REPO):
    if not repo:
        return None, "GITHUB_REPO not configured"
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "mlp-console"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {"tag": data.get("tag_name"), "name": data.get("name"),
                "published_at": data.get("published_at"), "url": data.get("html_url")}, None
    except Exception as e:
        return None, f"offline or error: {e}"


def compose_apply():
    """docker compose pull && up -d in DEPLOY_DIR. Returns (rc, output_tail)."""
    base = ["docker", "compose", "--env-file", ENV_FILE, "-f", COMPOSE_FILE]
    outputs = []
    for cmd in (base + ["pull"], base + ["up", "-d"]):
        try:
            proc = subprocess.run(cmd, cwd=DEPLOY_DIR, capture_output=True, text=True, timeout=600)
            outputs.append(f"$ {' '.join(cmd)}\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")
            if proc.returncode != 0:
                return proc.returncode, "\n".join(outputs)
        except Exception as e:
            return 1, f"failed to run {cmd}: {e}"
    return 0, "\n".join(outputs)
