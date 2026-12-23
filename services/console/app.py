"""MLP Console — web management UI, identity provider and single entry point.

Routes:
  GET  /login, POST /login, POST /logout
  GET  /                     status overview + active alerts  (all roles)
  GET  /machines             machine registry & live status   (all roles; admin edits)
  POST /machines/save, POST /machines/action
  GET|POST /policy           classification policy + dry-run  (admin)
  GET  /users                user management + pw reset       (admin)
  POST /users/create, POST /users/action
  GET|POST /account          change own password              (all roles)
  GET  /compliance           compliance read-out + bundle     (admin, auditor)
  POST /compliance/verify, POST /compliance/backup
  GET  /updates              update center                    (admin)
  POST /updates/check, POST /updates/apply
  GET  /auth/verify          Caddy forward_auth endpoint      (session + role check)
  GET  /api/health           liveness                         (open)
  POST /api/alerts           Grafana alert webhook            (internal)
  GET  /metrics              Prometheus metrics               (internal)
"""
from collections import deque
import hashlib
import io
import json
import os
import posixpath
import re
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

import integrations as ig
import views
from common import event_schema as es
from common import machines as mach
from common import policy as pol
from store import COOKIE_NAME, ROLES, SESSION_TTL_SECONDS, UserStore

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("CONSOLE_DB", "/data/console.db")
POLICY_FILE = os.environ.get("POLICY_FILE", "/app/config/policy.yaml")
MACHINES_FILE = os.environ.get("MACHINES_FILE", "/app/config/machines.yaml")
SECRET_KEY = os.environ.get("CONSOLE_SECRET_KEY") or os.urandom(32).hex()
COOKIE_SECURE = os.environ.get("CONSOLE_COOKIE_SECURE", "true").lower() == "true"
CONSOLE_VERSION = os.environ.get("CONSOLE_VERSION", "0.1.0")
ADMIN_PASSWORD = os.environ.get("CONSOLE_ADMIN_PASSWORD", "")
LOGIN_RATE_LIMIT = int(os.environ.get("LOGIN_RATE_LIMIT", "10"))
LOGIN_RATE_WINDOW = int(os.environ.get("LOGIN_RATE_WINDOW_SECONDS", "300"))
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

store = UserStore(DB_PATH, SECRET_KEY)
state_lock = threading.Lock()
policy_lock = threading.Lock()
machines_lock = threading.Lock()
login_attempts = {}  # key -> deque[timestamps]
metrics = {"logins_success": 0, "logins_fail": 0, "audit_posts": 0, "audit_post_failures": 0}
LAST_RELEASE = {"data": None, "error": None}
LAST_APPLY = {"rc": None, "output": ""}


def _compute_console_digest() -> str:
    """Compute a real SHA-256 over the console's own source files (or CONSOLE_IMAGE_DIGEST)."""
    env_digest = os.environ.get("CONSOLE_IMAGE_DIGEST", "").strip()
    if len(env_digest) == 64 and all(c in "0123456789abcdefABCDEF" for c in env_digest):
        return env_digest.lower()
    h = hashlib.sha256()
    base = os.path.dirname(os.path.abspath(__file__))
    candidates = sorted(
        os.path.join(base, fn) for fn in os.listdir(base) if fn.endswith(".py")
    )
    common_dir = os.path.join(base, "common")
    if os.path.isdir(common_dir):
        candidates += sorted(
            os.path.join(common_dir, fn) for fn in os.listdir(common_dir) if fn.endswith(".py")
        )
    for path in candidates:
        try:
            h.update(os.path.basename(path).encode("utf-8") + b"\0")
            with open(path, "rb") as f:
                h.update(f.read())
        except OSError:
            pass
    return h.hexdigest()


CONSOLE_SOURCE_SHA256 = _compute_console_digest()


def _check_login_rate_limit(key: str) -> bool:
    """Return True if allowed, False if rate-limited."""
    if LOGIN_RATE_LIMIT <= 0:
        return True
    now = time.time()
    cutoff = now - LOGIN_RATE_WINDOW
    with state_lock:
        q = login_attempts.setdefault(key, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= LOGIN_RATE_LIMIT:
            return False
        q.append(now)
        return True


def log(msg):
    print(f"[console] {es.utc_now_iso()} {msg}", flush=True)


def bootstrap_admin():
    if store.count_users() == 0:
        password = ADMIN_PASSWORD or os.urandom(12).hex()
        store.create_user("admin", password, "admin")
        if ADMIN_PASSWORD:
            log("bootstrap admin created (username 'admin', password from CONSOLE_ADMIN_PASSWORD)")
        else:
            pw_file = os.path.join(os.path.dirname(DB_PATH) or ".", ".bootstrap_password")
            fd = os.open(pw_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(password + "\n")
            log(f"bootstrap admin created (username 'admin', generated password written to {pw_file} mode 0600)")


bootstrap_admin()


def console_event(username, action, event_type="intervention.parameter_change",
                  details=None, result="success"):
    """Build + post an audit event for a console action."""
    event = es.new_event(
        machine_id="platform-console",
        event_type=event_type,
        severity="info" if result == "success" else "warning",
        actor={"type": "user", "id": username or "unknown", "auth_method": "console-session"},
        software={"component": "mlp-console", "version_from": CONSOLE_VERSION,
                  "version_to": CONSOLE_VERSION, "hash_sha256": CONSOLE_SOURCE_SHA256},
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
        elif path == "/machines":
            self._page_machines_get(query)
        elif path == "/policy":
            self._page_policy_get(query)
        elif path == "/users":
            self._page_users_get(query)
        elif path == "/account":
            self._page_account_get(query)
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
        elif path == "/machines/save":
            self._machines_save()
        elif path == "/machines/action":
            self._machines_action()
        elif path == "/policy":
            self._page_policy_post()
        elif path == "/users/create":
            self._users_create()
        elif path == "/users/action":
            self._users_action()
        elif path == "/account":
            self._page_account_post()
        elif path == "/compliance/verify":
            self._compliance_verify()
        elif path == "/compliance/backup":
            self._compliance_backup()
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
            recorded = store.record_grafana_webhook(body)
            log(f"alert webhook ({recorded} alert(s)): {body[:300]}")
            self._send_json(200, {"status": "logged", "recorded": recorded})
        else:
            self._send_json(404, {"error": "not found"})

    def _logout(self):
        user = self._user()
        form = self._form()
        if user and not self._require_csrf(form, user, "/"):
            return
        if user:
            store.revoke_sessions(user["u"])
        cookie = (f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                  + ("; Secure" if COOKIE_SECURE else ""))
        self._redirect("/login", {"Set-Cookie": cookie})

    # ------------------------------------------------------------- login
    def _login(self):
        client_ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        form = self._form()
        username = (form.get("username") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        if not _check_login_rate_limit(f"ip:{client_ip}") or (
                username and not _check_login_rate_limit(f"user:{username}")):
            log(f"login rate-limited: user={username} ip={client_ip}")
            self._send_html(
                429,
                views.login_page("Too many login attempts. Please wait a few minutes and try again."),
                extra_headers={"Retry-After": str(LOGIN_RATE_WINDOW)},
            )
            return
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
        qs = urllib.parse.parse_qs(query)
        scope = (qs.get("scope") or [""])[0].strip().lower()
        user = self._user()
        if not user:
            accept = self.headers.get("Accept") or ""
            if "text/html" in accept and scope in ("grafana", "portainer"):
                host_only = urllib.parse.urlsplit("//" + (self.headers.get("Host") or "localhost")).hostname or "localhost"
                host_fmt = f"[{host_only}]" if ":" in host_only else host_only
                self._redirect(f"https://{host_fmt}/login")
                return
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        original = self.headers.get("X-Original-URL", "/")
        raw_path = urllib.parse.urlparse(original).path or "/"
        path = posixpath.normpath(raw_path)
        method = (self.headers.get("X-Original-Method") or "GET").upper()
        role = user["r"]
        # Explicit upstream scope from Caddy (?scope=portainer|audit|grafana),
        # with fallback matching only on well-known prefixes; default-deny otherwise.
        audit_ro_paths = {"/verify", "/export/interventions", "/export/bundle",
                          "/anchors", "/anchor/latest", "/pubkey", "/witnesses",
                          "/storage", "/health"}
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
        # storage & retention forecast
        try:
            s_status, s_data = ig.audit_storage()
            if s_status == 200 and isinstance(s_data, dict):
                kb = s_data.get("chain_bytes", 0) / 1024.0
                avg = s_data.get("avg_bytes_per_record", 0)
                cards.append(views.card(
                    "Storage & retention",
                    f"{kb:.1f} KB chain",
                    f"avg {avg} B/rec · Loki retention: {views.esc(ig.LOKI_RETENTION)} · chain: 5+ years (no auto-delete)",
                    "ok"))
        except Exception:
            pass
        # active alerts banner & history
        firing = store.active_alerts()
        alerts_banner = ""
        if firing:
            items = "".join(
                f"<li><b>{views.esc(a['alertname'])}</b> ({views.esc(a['severity'])}) — "
                f"{views.esc(a['summary'])} <span class='muted'>[{views.esc(a['received_at'])}]</span></li>"
                for a in firing[:10]
            )
            alerts_banner = f"<div class='msg err'><b>Active alerts ({len(firing)} firing):</b><ul>{items}</ul></div>"
        recent = store.recent_alerts(limit=10)
        alerts_html = ""
        if recent:
            arows = [[views.esc(a["received_at"]),
                      f"<span class='badge {'err' if a['status'] == 'firing' else 'ok'}'>{views.esc(a['status'])}</span>",
                      views.esc(a["alertname"]), views.esc(a["severity"]), views.esc(a["summary"])]
                     for a in recent]
            alerts_html = "<h2>Recent alerts</h2>" + views.table(["time", "status", "alert", "severity", "summary"], arows)
        body = (alerts_banner + "<h1>Platform status</h1><div class='cards'>" + "".join(cards) + "</div>"
                + down_html + alerts_html
                + "<h2>Quick links</h2><p>"
                  "<a href='/grafana/' target='_blank' rel='noopener'>Grafana dashboards &#8599;</a> · "
                  "<a href='/machines'>Machines</a> · "
                  "<a href='/compliance'>Compliance read-out</a> · "
                  "<a href='/policy'>Classification policy</a></p>")
        self._send_html(200, self._layout("Status", body, user, "/", self._msg_from_query(query)))

    # ------------------------------------------------------------- machines page
    def _page_machines_get(self, query, new_token_banner=None):
        user = self._require({"admin", "operator", "auditor", "viewer"}, "/machines")
        if not user:
            return
        is_admin = user["r"] == "admin"
        csrf_hidden = self._csrf_input()
        status_data = {"registered": [], "discovered": []}
        status_err = None
        try:
            code, data = ig.router_machines_status()
            if code == 200 and isinstance(data, dict):
                status_data = data
            else:
                status_err = f"router status {code}"
        except Exception as e:
            status_err = str(e)
        reg_rows = []
        for m in status_data.get("registered", []):
            if not m.get("enabled", True):
                badge = "<span class='badge warn'>disabled</span>"
            elif m.get("silent"):
                badge = "<span class='badge err'>SILENT</span>"
            elif m.get("last_seen_at"):
                badge = "<span class='badge ok'>online</span>"
            else:
                badge = "<span class='badge warn'>awaiting</span>"
            ip_note = views.esc(m.get("last_ip") or "—")
            if m.get("expected_ip"):
                ip_note += f" <span class='muted'>(exp {views.esc(m['expected_ip'])})</span>"
            if m.get("unexpected_ip_count"):
                ip_note += f" <span class='err'>[{m['unexpected_ip_count']} mismatch]</span>"
            tok_badge = "<span class='ok'>per-machine</span>" if m.get("has_token") else "<span class='muted'>global</span>"
            actions = ""
            if is_admin:
                toggle = "disable" if m.get("enabled", True) else "enable"
                actions = (
                    f"<form class='inline' method='post' action='/machines/action'>{csrf_hidden}"
                    f"<input type='hidden' name='machine_id' value='{views.esc(m['id'])}'>"
                    f"<input type='hidden' name='action' value='rotate_token'>"
                    f"<button class='small secondary' type='submit'>new token</button></form> "
                    f"<form class='inline' method='post' action='/machines/action'>{csrf_hidden}"
                    f"<input type='hidden' name='machine_id' value='{views.esc(m['id'])}'>"
                    f"<input type='hidden' name='action' value='{toggle}'>"
                    f"<button class='small {'danger' if toggle == 'disable' else ''}' type='submit'>{toggle}</button></form>"
                )
            row = [f"<b>{views.esc(m['id'])}</b>", views.esc(m.get("description", "")), badge,
                   views.esc(m.get("last_seen_at") or "never"), f"{m.get('heartbeat_timeout_seconds', 0)} s",
                   ip_note, tok_badge, str(m.get("event_count", 0))]
            if is_admin:
                row.append(actions)
            reg_rows.append(row)
        headers = ["machine_id", "description", "status", "last seen", "heartbeat", "IP", "token", "events"]
        if is_admin:
            headers.append("actions")
        disc_rows = [[views.esc(d["id"]), views.esc(d.get("last_seen_at") or "—"),
                      views.esc(d.get("last_ip") or "—"), str(d.get("event_count", 0))]
                     for d in status_data.get("discovered", [])]
        banner_html = ""
        if new_token_banner:
            mid, tok = new_token_banner
            banner_html = (
                f"<div class='msg warn'><b>Per-machine push token generated for <code>{views.esc(mid)}</code></b> "
                f"(shown ONCE — store it on the machine as <code>X-Machine-Token</code>):<br>"
                f"<code>{views.esc(tok)}</code></div>"
            )
        err_html = f"<div class='msg err'>event-router unavailable: {views.esc(status_err)}</div>" if status_err else ""
        add_form = ""
        if is_admin:
            add_form = f"""
<h2>Register / update machine</h2>
<form method="post" action="/machines/save" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
  {csrf_hidden}
  <input name="machine_id" placeholder="machine_id (e.g. press-02)" required>
  <input name="description" placeholder="description">
  <input name="expected_ip" placeholder="expected IP (optional)" size="16">
  <input name="heartbeat_timeout_seconds" type="number" min="0" value="300" style="width:110px" title="heartbeat timeout (seconds, 0=off)">
  <label><input type="checkbox" name="generate_token" value="yes"> Generate per-machine token</label>
  <button type="submit">Save machine (audited)</button>
</form>"""
        body = (
            banner_html + err_html + "<h1>Machine registry &amp; heartbeat status</h1>"
            "<p class='muted'>Registered machines support per-machine push tokens, expected-IP verification, "
            "and silent-machine alerting (<code>mlp_machine_silent</code>) when a logger stops reporting.</p>"
            + (views.table(headers, reg_rows) if reg_rows else "<p class='muted'>No machines registered yet.</p>")
            + ("<h2>Unregistered machines seen</h2>" + views.table(["machine_id", "last seen", "last IP", "events"], disc_rows)
               if disc_rows else "")
            + add_form
        )
        self._send_html(200, self._layout("Machines", body, user, "/machines", self._msg_from_query(query)))

    def _machines_save(self):
        user = self._require({"admin"}, "/machines")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/machines"):
            return
        mid = (form.get("machine_id") or [""])[0].strip()
        desc = (form.get("description") or [""])[0].strip()
        exp_ip = (form.get("expected_ip") or [""])[0].strip()
        try:
            hb = int((form.get("heartbeat_timeout_seconds") or ["300"])[0])
        except ValueError:
            hb = -1
        if not mach.MACHINE_ID_RE.match(mid) or hb < 0:
            self._redirect("/machines?error=" + urllib.parse.quote("invalid machine_id or heartbeat timeout"))
            return
        gen_tok = (form.get("generate_token") or [""])[0] == "yes"
        plain_tok = None
        with machines_lock:
            reg = mach.load_registry(MACHINES_FILE)
            existing = next((m for m in reg["machines"] if m.get("id") == mid), None)
            if existing is None:
                existing = {"id": mid, "description": desc, "expected_ip": exp_ip,
                            "heartbeat_timeout_seconds": hb, "token_sha256": "", "enabled": True}
                reg["machines"].append(existing)
            else:
                existing["description"] = desc
                existing["expected_ip"] = exp_ip
                existing["heartbeat_timeout_seconds"] = hb
            if gen_tok:
                plain_tok = mach.generate_token()
                existing["token_sha256"] = mach.hash_token(plain_tok)
            mach.save_registry(MACHINES_FILE, reg)
        console_event(user["u"], "machine_register",
                      details={"machine_id": mid, "heartbeat_timeout_seconds": hb, "token_rotated": gen_tok})
        if plain_tok:
            self._page_machines_get("", new_token_banner=(mid, plain_tok))
            return
        self._redirect("/machines?saved=1")

    def _machines_action(self):
        user = self._require({"admin"}, "/machines")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/machines"):
            return
        mid = (form.get("machine_id") or [""])[0].strip()
        action = (form.get("action") or [""])[0].strip()
        plain_tok = None
        with machines_lock:
            reg = mach.load_registry(MACHINES_FILE)
            entry = next((m for m in reg["machines"] if m.get("id") == mid), None)
            if not entry:
                self._redirect("/machines?error=" + urllib.parse.quote("unknown machine"))
                return
            if action == "enable":
                entry["enabled"] = True
            elif action == "disable":
                entry["enabled"] = False
            elif action == "rotate_token":
                plain_tok = mach.generate_token()
                entry["token_sha256"] = mach.hash_token(plain_tok)
            else:
                self._redirect("/machines?error=" + urllib.parse.quote("unknown action"))
                return
            mach.save_registry(MACHINES_FILE, reg)
        console_event(user["u"], f"machine_{action}", details={"machine_id": mid})
        if plain_tok:
            self._page_machines_get("", new_token_banner=(mid, plain_tok))
            return
        self._redirect("/machines?saved=1")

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
     <button type="submit" name="submit_action" value="dry_run" class="secondary">Test / Dry-Run on recent logs</button>
     <button type="submit" name="submit_action" value="save">Save policy (audited)</button></p>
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
        submit_action = (form.get("submit_action") or ["save"])[0]
        if submit_action == "dry_run":
            try:
                code, res = ig.router_policy_dry_run(policy)
            except Exception as e:
                code, res = 502, {"error": str(e)}
            if code != 200 or not isinstance(res, dict):
                body = (f"<h1>Policy dry-run</h1><div class='msg err'>Dry-run failed ({code}): "
                        f"{views.esc(res)}</div><p><a href='/policy'>Back to editor</a></p>")
                self._send_html(200, self._layout("Policy dry-run", body, user, "/policy"))
                return
            rows = [[
                views.esc(s.get("received_at")),
                views.esc(s.get("machine_id")),
                views.esc(s.get("event_type")),
                f"{views.esc(s.get('old_classification'))} ({views.esc(s.get('old_rule_id'))})",
                f"<b>{views.esc(s.get('new_classification'))}</b> ({views.esc(s.get('new_rule_id'))})",
                "<span class='badge warn'>CHANGED</span>" if s.get("changed") else "<span class='muted'>same</span>",
            ] for s in res.get("samples", [])]
            summary = (f"<div class='msg ok'>Dry-run evaluated <b>{res.get('total', 0)}</b> recent messages: "
                       f"<b>{res.get('changed', 0)}</b> would change · safety: {res.get('by_class', {}).get('safety', 0)} · "
                       f"operational: {res.get('by_class', {}).get('operational', 0)}. <i>Policy was NOT saved.</i></div>")
            body = ("<h1>Policy dry-run preview</h1>" + summary
                    + (views.table(["received", "machine", "event_type", "current", "draft", "diff"], rows)
                       if rows else "<p class='muted'>No recent messages buffered in event-router yet.</p>")
                    + "<p><a class='btn secondary' href='/policy'>Back to policy editor</a></p>")
            self._send_html(200, self._layout("Policy dry-run", body, user, "/policy"))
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
            reset_form = (f"<form class='inline' method='post' action='/users/action'>"
                          f"{csrf_hidden}"
                          f"<input type='hidden' name='target' value='{views.esc(u['username'])}'>"
                          f"<input type='hidden' name='action' value='reset_password'>"
                          f"<input name='new_password' type='password' placeholder='new pw (min 10)' size='14' required> "
                          f"<button class='small secondary' type='submit'>reset</button></form>")
            rows.append([views.esc(u["username"]), views.esc(u["role"]), enabled,
                         views.esc(u["created_at"]), role_form, reset_form, toggle_form])
        body = f"""
<h1>User management</h1>
{views.table(["username", "role", "enabled", "created", "change role", "reset password", ""], rows)}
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
        elif action == "reset_password":
            new_pw = (form.get("new_password") or [""])[0]
            if len(new_pw) < 10:
                self._redirect("/users?error=" + urllib.parse.quote("password must be at least 10 characters"))
                return
            store.set_password(target, new_pw)
        else:
            self._redirect("/users?error=" + urllib.parse.quote("unknown action"))
            return
        console_event(user["u"], "user_" + action.replace(":", "_"), details={"target": target})
        log(f"user action by {user['u']}: {action} on {target}")
        self._redirect("/users?saved=1")

    # ------------------------------------------------------------- account (self-service password change)
    def _page_account_get(self, query):
        user = self._require({"admin", "operator", "auditor", "viewer"}, "/account")
        if not user:
            return
        body = f"""
<h1>Account — {views.esc(user['u'])}</h1>
<p class="muted">Role: <b>{views.esc(user['r'])}</b>. Changing your password revokes all other active sessions
and is audited into the chain.</p>
<form method="post" action="/account" style="max-width:400px;display:flex;flex-direction:column;gap:10px">
  {self._csrf_input()}
  <label>Current password<br><input name="current_password" type="password" required style="width:100%"></label>
  <label>New password (min 10 characters)<br><input name="new_password" type="password" minlength="10" required style="width:100%"></label>
  <label>Confirm new password<br><input name="confirm_password" type="password" minlength="10" required style="width:100%"></label>
  <div><button type="submit">Change password (audited)</button></div>
</form>
"""
        self._send_html(200, self._layout("Account", body, user, "/account", self._msg_from_query(query)))

    def _page_account_post(self):
        user = self._require({"admin", "operator", "auditor", "viewer"}, "/account")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/account"):
            return
        cur_pw = (form.get("current_password") or [""])[0]
        new_pw = (form.get("new_password") or [""])[0]
        cfm_pw = (form.get("confirm_password") or [""])[0]
        if not store.authenticate(user["u"], cur_pw):
            self._redirect("/account?error=" + urllib.parse.quote("current password is incorrect"))
            return
        if len(new_pw) < 10:
            self._redirect("/account?error=" + urllib.parse.quote("new password must be at least 10 characters"))
            return
        if new_pw != cfm_pw:
            self._redirect("/account?error=" + urllib.parse.quote("passwords do not match"))
            return
        store.set_password(user["u"], new_pw)
        console_event(user["u"], "password_change", details={"target": user["u"]})
        token = store.create_session(user["u"], user["r"])
        cookie = (f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; "
                  f"Max-Age={SESSION_TTL_SECONDS}" + ("; Secure" if COOKIE_SECURE else ""))
        log(f"password changed by {user['u']}")
        self._redirect("/account?saved=1", {"Set-Cookie": cookie})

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
        witness_html = ""
        try:
            w_status, w_data = ig.audit_witnesses()
            if w_status == 200 and isinstance(w_data, dict):
                wh = "configured" if w_data.get("webhook_configured") else "off"
                tsa = "configured" if w_data.get("tsa_configured") else "off"
                w_rows = [[w.get("anchor_seq"), views.esc(w.get("witness_type")),
                           views.esc(w.get("witnessed_at")), views.esc(w.get("status")),
                           views.esc(w.get("target"))]
                          for w in w_data.get("witnesses", [])[-10:]]
                witness_html = (
                    f"<h2>External anchor witnessing</h2>"
                    f"<p class='muted'>Webhook: <b>{wh}</b> · RFC 3161 TSA: <b>{tsa}</b></p>"
                    + (views.table(["anchor_seq", "type", "witnessed_at", "status", "target"], w_rows)
                       if w_rows else "<p class='muted'>No external witness proofs recorded yet.</p>")
                )
        except Exception:
            pass
        backup_html = ""
        if user["r"] == "admin":
            backup_html = f"""
<h2>On-demand configuration &amp; evidence snapshot</h2>
<p class="muted">Downloads a <code>.tar.gz</code> archive containing the evidence bundle, classification policy,
machine registry, and console user database (audited into the chain).</p>
<form method="post" action="/compliance/backup">
  {self._csrf_input()}
  <button type="submit" class="secondary">Download backup snapshot (.tar.gz)</button>
</form>"""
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
  <a class="btn" href="/api/audit/export/bundle">Download Authority Evidence Bundle (.zip)</a>
  <a class="btn secondary" href="/api/audit/export/interventions?format=csv">Download CSV</a>
  <a class="btn secondary" href="/api/audit/export/interventions?format=json">Download JSON</a>
  <a class="btn secondary" href="/api/audit/pubkey" target="_blank" rel="noopener">Public key (PEM)</a>
</p>
<p class="muted">The Evidence Bundle includes JSON + CSV read-outs, the full hash chain, signed anchors, public key,
active policy, <code>MANIFEST.sha256</code>, and a standalone <code>verify_offline.py</code> script.
Optional filters: append <code>?machine_id=press-01&amp;from=2027-01-01T00:00:00Z&amp;to=2027-12-31T23:59:59Z</code>.
CLI equivalent on the host: <code>docker compose exec audit-anchor python /app/verify.py --data-dir /data --keys-dir /keys</code></p>
{anchors_html}
{witness_html}
{backup_html}
"""
        self._send_html(200, self._layout("Compliance read-out", body, user, "/compliance",
                                          self._msg_from_query(query)))

    def _compliance_backup(self):
        user = self._require({"admin"}, "/compliance")
        if not user:
            return
        form = self._form()
        if not self._require_csrf(form, user, "/compliance"):
            return
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            # Fetch evidence bundle from audit-anchor
            try:
                with urllib.request.urlopen(ig.AUDIT_URL + "/export/bundle", timeout=30) as resp:
                    bundle_bytes = resp.read()
                info = tarfile.TarInfo(name="mlp-evidence-bundle.zip")
                info.size = len(bundle_bytes)
                tf.addfile(info, io.BytesIO(bundle_bytes))
            except Exception as e:
                log(f"backup snapshot could not fetch evidence bundle: {e}")
            for name, path in (("config/policy.yaml", POLICY_FILE),
                               ("config/machines.yaml", MACHINES_FILE),
                               ("console/console.db", DB_PATH)):
                if path and os.path.exists(path):
                    tf.add(path, arcname=name)
        data = buf.getvalue()
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        console_event(user["u"], "backup_snapshot_download", details={"bytes": len(data)})
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", f'attachment; filename="mlp-snapshot-{ts}.tar.gz"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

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
