"""MLP Console — web management UI, identity provider and single entry point.

Routes:
  GET  /login, POST /login, GET /logout
  GET  /                     status overview            (all roles)
  GET|POST /policy           classification policy editor (admin)
  GET  /users                user management            (admin)
  POST /users/create, POST /users/action
  GET  /compliance           compliance read-out        (admin, auditor)
  POST /compliance/verify
  GET  /updates              update center              (admin)
  POST /updates/check, POST /updates/apply
  GET  /auth/verify          Caddy forward_auth endpoint (session + role check)
  GET  /api/health           liveness (open)
  POST /api/alerts           Grafana alert webhook (internal)
  GET  /metrics              Prometheus metrics
"""
import hashlib
import json
import os
import posixpath
import re
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

import integrations as ig
import views
from common import event_schema as es
from common import policy as pol
from store import COOKIE_NAME, ROLES, SESSION_TTL_SECONDS, UserStore

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("CONSOLE_DB", "/data/console.db")
POLICY_FILE = os.environ.get("POLICY_FILE", "/app/config/policy.yaml")
SECRET_KEY = os.environ.get("CONSOLE_SECRET_KEY") or os.urandom(32).hex()
COOKIE_SECURE = os.environ.get("CONSOLE_COOKIE_SECURE", "true").lower() == "true"
CONSOLE_VERSION = os.environ.get("CONSOLE_VERSION", "0.1.0")
ADMIN_PASSWORD = os.environ.get("CONSOLE_ADMIN_PASSWORD", "")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

store = UserStore(DB_PATH, SECRET_KEY)
state_lock = threading.Lock()
policy_lock = threading.Lock()
metrics = {"logins_success": 0, "logins_fail": 0, "audit_posts": 0, "audit_post_failures": 0}
LAST_RELEASE = {"data": None, "error": None}
LAST_APPLY = {"rc": None, "output": ""}


def log(msg):
    print(f"[console] {es.utc_now_iso()} {msg}", flush=True)


def bootstrap_admin():
    if store.count_users() == 0:
        password = ADMIN_PASSWORD or os.urandom(9).hex()
        store.create_user("admin", password, "admin")
        log(f"bootstrap admin created (username 'admin', password from CONSOLE_ADMIN_PASSWORD)"
            + ("" if ADMIN_PASSWORD else f" — generated: {password}"))


bootstrap_admin()


def console_event(username, action, event_type="intervention.parameter_change",
                  details=None, result="success"):
    """Build + post an audit event for a console action."""
    version_hash = hashlib.sha256(f"mlp-console-{CONSOLE_VERSION}".encode()).hexdigest()
    event = es.new_event(
        machine_id="platform-console",
        event_type=event_type,
        severity="info" if result == "success" else "warning",
        actor={"type": "user", "id": username or "unknown", "auth_method": "console-session"},
        software={"component": "mlp-console", "version_from": CONSOLE_VERSION,
                  "version_to": CONSOLE_VERSION, "hash_sha256": version_hash},
        details={"action": action, **(details or {})},
        result=result,
    )
    ok, info = ig.audit_post_event(event)
    with state_lock:
        if ok:
            metrics["audit_posts"] += 1
        else:
            metrics["audit_post_failures"] += 1
    if not ok:
        log(f"audit post failed for {action}: {info}")
    return ok


class Handler(BaseHTTPRequestHandler):
    server_version = "mlp-console/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # ------------------------------------------------------------- helpers
    def _send_html(self, code, html_text, extra_headers=None, cache_no_store=True):
        body = html_text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if cache_no_store:
            self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location, extra_headers=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _cookie(self, name):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return part[len(name) + 1:]
        return None

    def _user(self):
        return store.read_session(self._cookie(COOKIE_NAME))

    def _csrf_token(self):
        return store.csrf_token(self._cookie(COOKIE_NAME) or "")

    def _csrf_input(self):
        return f'<input type="hidden" name="csrf_token" value="{views.esc(self._csrf_token())}">'

    def _layout(self, title, body, user=None, active="/", message=None):
        return views.layout(
            title, body, user=user, active=active, message=message,
            csrf_token=self._csrf_token() if user else "",
            host=self.headers.get("Host"),
        )

    def _form(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            return {}
        if length <= 0 or length > 256 * 1024:
            if length > 256 * 1024:
                self.close_connection = True
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return urllib.parse.parse_qs(raw, keep_blank_values=True)

    def _require_csrf(self, form, user, active="/"):
        token = (form.get("csrf_token") or [""])[0]
        if not store.verify_csrf(self._cookie(COOKIE_NAME) or "", token):
            self._send_html(403, self._layout(
                "Forbidden",
                "<h1>403 — invalid or missing CSRF token</h1>"
                "<p>Please reload the page and submit the form again.</p>",
                user, active))
            return False
        return True

    def _require(self, roles, active):
        """Returns user dict or None (response already sent)."""
        user = self._user()
        if not user:
            self._redirect("/login")
            return None
        if user["r"] not in roles:
            self._send_html(403, self._layout("Forbidden",
                                              "<h1>403 — insufficient role</h1>"
                                              f"<p>Your role <b>{views.esc(user['r'])}</b> cannot open this page.</p>",
                                              user, active))
            return None
        return user

    def _msg_from_query(self, query):
        qs = urllib.parse.parse_qs(query)
        if qs.get("saved"):
            return ("ok", "Saved.")
        if qs.get("error"):
            return ("err", qs["error"][0])
        return None

    # ------------------------------------------------------------- auth pages
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, query = parsed.path, parsed.query
        if path == "/login":
            if self._user():
                self._redirect("/")
            else:
                self._send_html(200, views.login_page())
        elif path == "/logout":
            self._send_html(405, self._layout("Method Not Allowed",
                                              "<h1>405 — use POST to log out</h1>",
                                              self._user()),
                            extra_headers={"Allow": "POST"})
        elif path == "/auth/verify":
            self._auth_verify(query)
        elif path == "/api/health":
            self._send_json(200, {"status": "ok", "version": CONSOLE_VERSION})
        elif path == "/metrics":
            self._metrics()
        elif path == "/":
            self._page_status(query)
        elif path == "/policy":
            self._page_policy_get(query)
        elif path == "/users":
            self._page_users_get(query)
        elif path == "/compliance":
            self._page_compliance_get(query)
        elif path == "/updates":
            self._page_updates_get(query)
        else:
            self._send_html(404, self._layout("Not found", "<h1>404</h1>", self._user()))

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/login":
            self._login()
        elif path == "/logout":
            self._logout()
        elif path == "/policy":
            self._page_policy_post()
        elif path == "/users/create":
            self._users_create()
        elif path == "/users/action":
            self._users_action()
        elif path == "/compliance/verify":
            self._compliance_verify()
        elif path == "/updates/check":
            self._updates_check()
        elif path == "/updates/apply":
            self._updates_apply()
        elif path == "/api/alerts":
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if length > 65536:
                self.close_connection = True
                self._send_json(413, {"error": "payload too large"})
                return
            body = self.rfile.read(max(length, 0)).decode("utf-8", errors="replace")
            log(f"alert webhook: {body[:500]}")
            self._send_json(200, {"status": "logged"})
        else:
            self._send_json(404, {"error": "not found"})

    def _logout(self):
        user = self._user()
        form = self._form()
        if user and not self._require_csrf(form, user, "/"):
            return
        cookie = (f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                  + ("; Secure" if COOKIE_SECURE else ""))
        self._redirect("/login", {"Set-Cookie": cookie})

    # ------------------------------------------------------------- login
    def _login(self):
        form = self._form()
        username = (form.get("username") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        user = store.authenticate(username, password)
        if user:
            with state_lock:
                metrics["logins_success"] += 1
            console_event(username, "login", event_type="intervention.access",
                          details={"success": True}, result="success")
            ok, info = ig.grafana_sync_user(username, user["role"])
            if ok:
                store.set_synced_role(username, user["role"])
            token = store.create_session(username, user["role"])
            cookie = (f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; "
                      f"Max-Age={SESSION_TTL_SECONDS}" + ("; Secure" if COOKIE_SECURE else ""))
            log(f"login success: {username} (grafana sync: {info})")
            self._redirect("/", {"Set-Cookie": cookie})
        else:
            with state_lock:
                metrics["logins_fail"] += 1
            console_event(username or "unknown", "login", event_type="intervention.access",
                          details={"success": False}, result="denied")
            log(f"login failed: {username}")
            self._send_html(401, views.login_page("Invalid username or password"))

    # ------------------------------------------------------------- forward_auth
    def _auth_verify(self, query=""):
        user = self._user()
        if not user:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        qs = urllib.parse.parse_qs(query)
        scope = (qs.get("scope") or [""])[0].strip().lower()
        original = self.headers.get("X-Original-URL", "/")
        raw_path = urllib.parse.urlparse(original).path or "/"
        path = posixpath.normpath(raw_path)
        method = (self.headers.get("X-Original-Method") or "GET").upper()
        role = user["r"]
        # Explicit upstream scope from Caddy (?scope=portainer|audit|grafana),
        # with fallback matching only on well-known prefixes; default-deny otherwise.
        audit_ro_paths = {"/verify", "/export/interventions", "/anchors",
                          "/anchor/latest", "/pubkey", "/health"}
        if scope == "portainer" or path == "/portainer" or path.startswith("/portainer/") or ":9443" in original:
            resolved_scope = "portainer"
            allowed = {"admin"}
        elif scope == "audit" or path == "/api/audit" or path.startswith("/api/audit/") or path in audit_ro_paths:
            resolved_scope = "audit"
            subpath = path[len("/api/audit"):] if path.startswith("/api/audit") else path
            subpath = posixpath.normpath(subpath or "/")
            if method not in ("GET", "HEAD") or subpath not in audit_ro_paths:
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            allowed = {"admin", "auditor"}
        elif scope == "grafana" or path == "/grafana" or path.startswith("/grafana/"):
            resolved_scope = "grafana"
            allowed = {"admin", "operator", "auditor", "viewer"}
        else:
            # Default-deny unrecognized or unscoped forward_auth requests
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if role not in allowed:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if resolved_scope == "grafana":
            db_user = store.get_user(user["u"])
            if db_user and db_user.get("synced_role") != role:
                ok, info = ig.grafana_sync_user(user["u"], role)
                if ok:
                    store.set_synced_role(user["u"], role)
                log(f"lazy grafana sync {user['u']}: {info}")
        self.send_response(200)
        self.send_header("X-MLP-User", user["u"])
        self.send_header("X-MLP-Role", role)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ------------------------------------------------------------- status page
    def _page_status(self, query):
        user = self._require({"admin", "operator", "auditor", "viewer"}, "/")
        if not user:
            return
        cards = []
        # audit chain
        try:
            status, health = ig.audit_health()
            valid = health.get("chain_valid")
            cls = "ok" if valid else ("err" if valid is False else "warn")
            cards.append(views.card(
                "Audit chain (5-year tamper-evident store)",
                f"{health.get('records', 0)} records",
                f"anchors: {health.get('anchors', 0)} · chain valid: "
                f"<span class='{cls}'>{valid}</span> · key {views.esc(health.get('key_id'))}",
                cls))
        except Exception as e:
            cards.append(views.card("Audit chain", "unavailable", views.esc(e), "err"))
        # router
        try:
            status, health = ig.router_health()
            cards.append(views.card(
                "Event router / classification",
                f"policy v{views.esc(health.get('policy_version'))}",
                f"rules: {health.get('policy_rules')} · chain spool depth: {health.get('spool_depth')}"))
            mstatus, mtext = ig.router_metrics()
            if mstatus == 200:
                unclass = ig.metric_value(mtext, "mlp_unclassified_total")
                invalid = ig.metric_value(mtext, "mlp_invalid_total")
                fails = ig.metric_value(mtext, "mlp_chain_post_failures_total")
                cards.append(views.card(
                    "Classification quality",
                    f"{int(unclass or 0)} unclassified",
                    f"invalid events: {int(invalid or 0)} · chain post failures: {int(fails or 0)}",
                    "warn" if (unclass or 0) > 0 or (fails or 0) > 0 else "ok"))
        except Exception as e:
            cards.append(views.card("Event router", "unavailable", views.esc(e), "err"))
        # prometheus platform metrics
        try:
            up_total, _ = ig.prom_query("count(up)")
            up_down, _ = ig.prom_query("count(up == 0)")
            cards.append(views.card(
                "Platform targets",
                f"{int(up_total or 0) - int(up_down or 0)}/{int(up_total or 0)} up",
                f"down: {int(up_down or 0)}",
                "ok" if not up_down else "err"))
            disk, _ = ig.prom_query(
                '100 * (1 - sum(node_filesystem_avail_bytes{fstype=~"ext4|xfs|btrfs"}) '
                '/ sum(node_filesystem_size_bytes{fstype=~"ext4|xfs|btrfs"}))')
            if disk is not None:
                cards.append(views.card("Disk usage (host)", f"{disk:.1f} %",
                                        "alert above 85 %", "warn" if disk > 85 else "ok"))
            offset, _ = ig.prom_query("node_timex_offset_seconds")
            if offset is not None:
                cards.append(views.card("Clock offset (chrony/timex)",
                                        f"{offset * 1000:.1f} ms",
                                        "alert above 1000 ms abs",
                                        "ok" if abs(offset) <= 1 else "err"))
            down, _ = ig.prom_query_all("up == 0")
            if down:
                rows = [[views.esc(d["labels"].get("job", "")), views.esc(d["labels"].get("instance", ""))]
                        for d in down]
                down_html = "<h2>Targets down</h2>" + views.table(["job", "instance"], rows)
            else:
                down_html = ""
        except Exception as e:
            down_html = f"<p class='err'>prometheus unavailable: {views.esc(e)}</p>"
        body = ("<h1>Platform status</h1><div class='cards'>" + "".join(cards) + "</div>"
                + down_html
                + "<h2>Quick links</h2><p>"
                  "<a href='/grafana/' target='_blank' rel='noopener'>Grafana dashboards &#8599;</a> · "
                  "<a href='/compliance'>Compliance read-out</a> · "
                  "<a href='/policy'>Classification policy</a></p>")
        self._send_html(200, self._layout("Status", body, user, "/", self._msg_from_query(query)))

    # ------------------------------------------------------------- policy page
    def _load_policy_for_edit(self):
        try:
            with open(POLICY_FILE, encoding="utf-8") as f:
                return yaml.safe_load(f), None
        except Exception as e:
            return None, str(e)

    def _page_policy_get(self, query):
        user = self._require({"admin"}, "/policy")
        if not user:
            return
        policy, err = self._load_policy_for_edit()
        if err:
            body = f"<h1>Classification policy</h1><p class='err'>Cannot load policy: {views.esc(err)}</p>"
            self._send_html(200, self._layout("Policy", body, user, "/policy"))
            return
        rows_html = ""
        for rule in policy.get("rules", []):
            rows_html += self._rule_row_html(rule.get("id", ""), rule.get("classification", "operational"),
                                             json.dumps(rule.get("match", {})))
        body = f"""
<h1>Classification policy</h1>
<p class="muted">Decides which logs are <b>safety-related</b> (→ Loki 90 days <b>and</b> the 5-year
tamper-evident chain store) vs <b>operational</b> (→ Loki only). First matching rule wins.
Every message is stamped with its classification and matched rule. Saving is audited into the chain.
Match is a JSON object, e.g. <code>{{"field":"category","equals":"intervention"}}</code>,
<code>{{"programname":"safetyplc"}}</code>, <code>{{"source_ip":"192.168.10.50","msg_regex":"login"}}</code>.</p>
<form method="post" action="/policy">
  {self._csrf_input()}
  <p>Policy version: <input name="version" value="{views.esc(policy.get('version', '1.0'))}" size="8">
     &nbsp; Default classification for unmatched messages:
     <select name="default_classification">
       <option value="operational"{' selected' if policy.get('default_classification') != 'safety' else ''}>operational</option>
       <option value="safety"{' selected' if policy.get('default_classification') == 'safety' else ''}>safety (conservative)</option>
     </select></p>
  <div id="rules">
    {rows_html}
  </div>
  <p><button type="button" class="secondary" onclick="addRule()">+ Add rule</button>
     <button type="submit">Save policy (audited)</button></p>
</form>
<template id="rule-template">{self._rule_row_html('', 'operational', '{"field":"category","equals":"operational"}')}</template>
<script>
function addRule() {{
  var t = document.getElementById('rule-template');
  document.getElementById('rules').appendChild(t.content.cloneNode(true));
}}
function removeRule(btn) {{ btn.closest('.rule-row').remove(); }}
</script>
"""
        self._send_html(200, self._layout("Classification policy", body, user, "/policy",
                                          self._msg_from_query(query)))

    def _rule_row_html(self, rid, classification, match_json):
        return f"""
<div class="rule-row">
  <input name="rule_id" value="{views.esc(rid)}" placeholder="R6" title="rule id">
  <select name="rule_class" title="classification">
    <option value="safety"{' selected' if classification == 'safety' else ''}>safety</option>
    <option value="operational"{' selected' if classification != 'safety' else ''}>operational</option>
  </select>
  <textarea name="rule_match" title='match JSON'>{views.esc(match_json)}</textarea>
  <span></span>
  <button type="button" class="secondary small" onclick="removeRule(this)">remove</button>
</div>"""

    def _page_policy_post(self):
        user = self._require({"admin"}, "/policy")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/policy"):
            return
        version = (form.get("version") or ["1.0"])[0].strip() or "1.0"
        default = (form.get("default_classification") or ["operational"])[0]
        ids = form.get("rule_id") or []
        classes = form.get("rule_class") or []
        matches = form.get("rule_match") or []
        rules = []
        parse_error = None
        for i, rid in enumerate(ids):
            rid = rid.strip()
            if not rid:
                continue
            try:
                match = json.loads(matches[i]) if i < len(matches) else {}
            except json.JSONDecodeError as e:
                parse_error = f"rule {rid}: match is not valid JSON: {e}"
                break
            rules.append({"id": rid,
                          "classification": classes[i] if i < len(classes) else "operational",
                          "match": match})
        policy = {"version": version, "default_classification": default, "rules": rules}
        errors = pol.validate_policy(policy)
        if parse_error:
            errors = [parse_error] + errors
        if errors:
            body = ("<h1>Classification policy</h1><div class='msg err'><b>Policy not saved:</b><ul>"
                    + "".join(f"<li>{views.esc(e)}</li>" for e in errors) + "</ul></div>"
                    "<p><a href='/policy'>Back to editor</a></p>")
            self._send_html(400, self._layout("Policy error", body, user, "/policy"))
            return
        with policy_lock:
            pdir = os.path.dirname(os.path.abspath(POLICY_FILE))
            fd, tmp = tempfile.mkstemp(prefix=".policy.", suffix=".tmp", dir=pdir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    yaml.safe_dump(policy, f, sort_keys=False, allow_unicode=True)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, POLICY_FILE)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        console_event(user["u"], "policy_save",
                      details={"version": version, "rules": len(rules), "default": default})
        log(f"policy saved by {user['u']}: version={version} rules={len(rules)}")
        self._redirect("/policy?saved=1")

    # ------------------------------------------------------------- users page
    def _page_users_get(self, query):
        user = self._require({"admin"}, "/users")
        if not user:
            return
        csrf_hidden = self._csrf_input()
        rows = []
        for u in store.list_users():
            enabled = "yes" if u["enabled"] else "<span class='err'>no</span>"
            role_form = (f"<form class='inline' method='post' action='/users/action'>"
                         f"{csrf_hidden}"
                         f"<input type='hidden' name='target' value='{views.esc(u['username'])}'>"
                         f"<input type='hidden' name='action' value='set_role'>"
                         f"<select name='role'>" + "".join(
                             f"<option value='{r}'{' selected' if u['role'] == r else ''}>{r}</option>"
                             for r in ("admin", "operator", "auditor", "viewer")) +
                         f"</select> <button class='small' type='submit'>set</button></form>")
            toggle = ("disable" if u["enabled"] else "enable")
            toggle_form = (f"<form class='inline' method='post' action='/users/action'>"
                           f"{csrf_hidden}"
                           f"<input type='hidden' name='target' value='{views.esc(u['username'])}'>"
                           f"<input type='hidden' name='action' value='{toggle}'>"
                           f"<button class='small {'danger' if toggle == 'disable' else ''}' "
                           f"type='submit'>{toggle}</button></form>")
            rows.append([views.esc(u["username"]), views.esc(u["role"]), enabled,
                         views.esc(u["created_at"]), role_form, toggle_form])
        body = f"""
<h1>User management</h1>
{views.table(["username", "role", "enabled", "created", "change role", ""], rows)}
<h2>Create user</h2>
<form method="post" action="/users/create" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
  {csrf_hidden}
  <input name="username" placeholder="username" required>
  <input name="password" type="password" placeholder="password (min 10 chars)" required>
  <select name="role">
    <option value="viewer">viewer</option>
    <option value="operator">operator</option>
    <option value="auditor">auditor</option>
    <option value="admin">admin</option>
  </select>
  <button type="submit">Create (audited)</button>
</form>
<p class="muted">Roles: admin = everything · operator = dashboards/ops · auditor = compliance read-out ·
viewer = read-only. Roles sync to Grafana (Admin/Editor/Viewer/Viewer). All changes are audited into the chain.</p>
"""
        self._send_html(200, self._layout("Users", body, user, "/users", self._msg_from_query(query)))

    def _users_create(self):
        user = self._require({"admin"}, "/users")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/users"):
            return
        username = (form.get("username") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        role = (form.get("role") or ["viewer"])[0]
        error = None
        if not USERNAME_RE.match(username):
            error = "username must be 3-32 chars of letters, digits, dot, dash, underscore"
        elif len(password) < 10:
            error = "password must be at least 10 characters"
        elif role not in ROLES:
            error = "invalid role"
        elif store.get_user(username):
            error = "username already exists"
        if error:
            self._redirect("/users?error=" + urllib.parse.quote(error))
            return
        store.create_user(username, password, role)
        console_event(user["u"], "user_create", details={"target": username, "role": role})
        ok, info = ig.grafana_sync_user(username, role)
        if ok:
            store.set_synced_role(username, role)
        log(f"user created by {user['u']}: {username} role={role} (grafana: {info})")
        self._redirect("/users?saved=1")

    def _users_action(self):
        user = self._require({"admin"}, "/users")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/users"):
            return
        target = (form.get("target") or [""])[0]
        action = (form.get("action") or [""])[0]
        if target == user["u"] and action in ("disable", "set_role"):
            self._redirect("/users?error=" + urllib.parse.quote("cannot disable or demote yourself"))
            return
        if not store.get_user(target):
            self._redirect("/users?error=" + urllib.parse.quote("unknown user"))
            return
        if action == "enable":
            store.set_enabled(target, True)
        elif action == "disable":
            store.set_enabled(target, False)
        elif action == "set_role":
            role = (form.get("role") or ["viewer"])[0]
            if role not in ROLES:
                self._redirect("/users?error=" + urllib.parse.quote("invalid role"))
                return
            store.set_role(target, role)
            ok, info = ig.grafana_sync_user(target, role)
            if ok:
                store.set_synced_role(target, role)
            action = f"set_role:{role}"
        else:
            self._redirect("/users?error=" + urllib.parse.quote("unknown action"))
            return
        console_event(user["u"], "user_" + action.replace(":", "_"), details={"target": target})
        log(f"user action by {user['u']}: {action} on {target}")
        self._redirect("/users?saved=1")

    # ------------------------------------------------------------- compliance
    def _page_compliance_get(self, query):
        user = self._require({"admin", "auditor"}, "/compliance")
        if not user:
            return
        self._render_compliance(user, query)

    def _compliance_verify(self):
        user = self._require({"admin", "auditor"}, "/compliance")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/compliance"):
            return
        self._render_compliance(user, "", fresh=True)

    def _render_compliance(self, user, query, fresh=False):
        verify_html = ""
        try:
            status, report = ig.audit_verify()
            valid = report.get("valid")
            cls = "ok" if valid else "err"
            errors = report.get("errors") or []
            verify_html = f"""
<div class="card"><h3>Chain verification (recomputed from disk)</h3>
<div class="big {cls}">{'VALID' if valid else 'INVALID'}</div>
<p class="muted">records: {report.get('records')} · anchors: {report.get('anchors')} ·
last seq: {report.get('last_seq')} · key: {views.esc(report.get('key_id'))}</p>
{('<ul>' + ''.join(f'<li class="err">{views.esc(e)}</li>' for e in errors[:20]) + '</ul>') if errors else ''}
</div>"""
        except Exception as e:
            verify_html = f"<div class='msg err'>verify unavailable: {views.esc(e)}</div>"
        anchors_html = ""
        try:
            status, data = ig.audit_anchors()
            rows = [[a.get("anchor_seq"), views.esc(a.get("created_at")),
                     a.get("first_seq"), a.get("last_seq"),
                     f"<code>{views.esc(str(a.get('chain_head'))[:16])}…</code>",
                     views.esc(a.get("key_id"))] for a in data.get("anchors", [])]
            anchors_html = ("<h2>Signed anchors</h2>" +
                            (views.table(["seq", "created_at", "first_seq", "last_seq",
                                          "chain_head", "key_id"], rows) if rows else
                             "<p class='muted'>no anchors yet</p>"))
        except Exception as e:
            anchors_html = f"<p class='err'>anchors unavailable: {views.esc(e)}</p>"
        body = f"""
<h1>Compliance read-out</h1>
<p class="muted">Intervention tracing log per Machinery Regulation (EU) 2023/1230 Annex III 1.2.1(f).
Format specification: <code>docs/event-schema.md</code> (versioned). All read-outs are read-only.</p>
{verify_html}
<form method="post" action="/compliance/verify" style="margin:12px 0">
  {self._csrf_input()}
  <button type="submit" class="secondary">Re-run verification now</button>
</form>
<h2>Export intervention log</h2>
<p>
  <a class="btn" href="/api/audit/export/interventions?format=csv">Download CSV</a>
  <a class="btn secondary" href="/api/audit/export/interventions?format=json">Download JSON</a>
  <a class="btn secondary" href="/api/audit/pubkey" target="_blank" rel="noopener">Public key (PEM)</a>
</p>
<p class="muted">Optional filters: append <code>&amp;machine_id=press-01&amp;from=2027-01-01T00:00:00Z&amp;to=2027-12-31T23:59:59Z</code>.
CLI equivalent on the host: <code>docker compose exec audit-anchor python /app/verify.py --data-dir /data --keys-dir /keys</code></p>
{anchors_html}
"""
        self._send_html(200, self._layout("Compliance read-out", body, user, "/compliance",
                                          self._msg_from_query(query)))

    # ------------------------------------------------------------- updates
    def _page_updates_get(self, query):
        user = self._require({"admin"}, "/updates")
        if not user:
            return
        services, err = ig.parse_compose_services()
        rows = [[views.esc(s["service"]), f"<code>{views.esc(s['image'])}</code>"] for s in services]
        with state_lock:
            rel_data = LAST_RELEASE["data"]
            rel_err = LAST_RELEASE["error"]
            apply_rc = LAST_APPLY["rc"]
            apply_out = LAST_APPLY["output"]
        release_html = ""
        if rel_data:
            r = rel_data
            release_html = (f"<div class='msg ok'>Latest GitHub release: <b>{views.esc(r['tag'])}</b> "
                            f"({views.esc(r['published_at'])}) — <a href='{views.esc(r['url'])}' "
                            f"target='_blank' rel='noopener'>release notes &#8599;</a></div>")
        elif rel_err:
            release_html = f"<div class='msg err'>Update check: {views.esc(rel_err)}</div>"
        apply_html = ""
        if apply_rc is not None:
            cls = "ok" if apply_rc == 0 else "err"
            apply_html = (f"<h2>Last apply result (rc={apply_rc})</h2>"
                          f"<pre class='{cls}'>{views.esc(apply_out[-3000:])}</pre>")
        csrf_hidden = self._csrf_input()
        body = f"""
<h1>Update center</h1>
<p class="muted">Installed components (from <code>docker-compose.yml</code>):</p>
{views.table(["service", "image"], rows) if not err else f"<p class='err'>{views.esc(err)}</p>"}
<h2>Check for platform updates</h2>
<form method="post" action="/updates/check" style="display:inline">
  {csrf_hidden}
  <button type="submit" class="secondary">Check GitHub releases now</button>
</form>
<p class="muted">Requires internet access. Repository: <code>{views.esc(ig.GITHUB_REPO) or '(not configured)'}</code></p>
{release_html}
<h2>Apply update</h2>
<p class="muted">Pulls new images and recreates the stack (<code>docker compose pull &amp;&amp; up -d</code>).
Requires the Docker socket mounted into the console — see security notes in the docs.
<strong>All apply actions are audited into the chain.</strong></p>
<form method="post" action="/updates/apply">
  {csrf_hidden}
  <label><input type="checkbox" name="confirm" value="yes" required> I understand the stack will be restarted</label><br><br>
  <button type="submit" class="danger">Pull &amp; apply update (audited)</button>
</form>
{apply_html}
"""
        self._send_html(200, self._layout("Updates", body, user, "/updates", self._msg_from_query(query)))

    def _updates_check(self):
        user = self._require({"admin"}, "/updates")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/updates"):
            return
        data, error = ig.github_latest_release()
        with state_lock:
            LAST_RELEASE["data"] = data
            LAST_RELEASE["error"] = error
        log(f"update check by {user['u']}: {data or error}")
        self._redirect("/updates")

    def _updates_apply(self):
        user = self._require({"admin"}, "/updates")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/updates"):
            return
        if (form.get("confirm") or [""])[0] != "yes":
            self._redirect("/updates?error=" + urllib.parse.quote("confirmation required"))
            return
        with state_lock:
            tag = (LAST_RELEASE["data"] or {}).get("tag") or "unknown"
        version_hash = hashlib.sha256(f"mlp-platform-{tag}".encode()).hexdigest()
        # Audit BEFORE running compose up -d so self-recreation of the console
        # container cannot drop the intervention record from the chain.
        start_event = es.new_event(
            machine_id="platform-console", event_type="intervention.software_upload",
            severity="warning",
            actor={"type": "user", "id": user["u"], "auth_method": "console-session"},
            software={"component": "mlp-platform", "version_from": CONSOLE_VERSION,
                      "version_to": tag, "hash_sha256": version_hash},
            details={"action": "platform_update_started"},
            result="success")
        ig.audit_post_event(start_event)
        rc, output = ig.compose_apply()
        with state_lock:
            LAST_APPLY["rc"] = rc
            LAST_APPLY["output"] = output
        done_event = es.new_event(
            machine_id="platform-console", event_type="intervention.software_upload",
            severity="warning",
            actor={"type": "user", "id": user["u"], "auth_method": "console-session"},
            software={"component": "mlp-platform", "version_from": CONSOLE_VERSION,
                      "version_to": tag, "hash_sha256": version_hash},
            details={"action": "platform_update_completed", "rc": rc, "output_tail": output[-500:]},
            result="success" if rc == 0 else "failure")
        ig.audit_post_event(done_event)
        log(f"update apply by {user['u']}: rc={rc} tag={tag}")
        self._redirect("/updates")

    # ------------------------------------------------------------- metrics
    def _metrics(self):
        with state_lock:
            body = (
                "# TYPE console_up gauge\nconsole_up 1\n"
                "# TYPE console_logins_total counter\n"
                f'console_logins_total{{result="success"}} {metrics["logins_success"]}\n'
                f'console_logins_total{{result="fail"}} {metrics["logins_fail"]}\n'
                "# TYPE console_audit_posts_total counter\n"
                f"console_audit_posts_total {metrics['audit_posts']}\n"
                "# TYPE console_audit_post_failures_total counter\n"
                f"console_audit_post_failures_total {metrics['audit_post_failures']}\n"
            ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log(f"listening on :{PORT} db={DB_PATH} policy={POLICY_FILE}")
    server.serve_forever()


if __name__ == "__main__":
    main()
