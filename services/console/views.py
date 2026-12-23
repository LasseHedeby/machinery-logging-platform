"""HTML layout and helpers for the MLP Console (server-rendered, no JS framework)."""
import html
import urllib.parse

CSS = """
:root { --bg:#0f1419; --panel:#1a2230; --border:#2c3a4d; --text:#e6edf3; --muted:#8b98a9;
        --accent:#4da3ff; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
* { box-sizing:border-box; }
body { margin:0; font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
       background:var(--bg); color:var(--text); }
a { color:var(--accent); text-decoration:none; }
a:hover { text-decoration:underline; }
header { display:flex; align-items:center; gap:18px; padding:12px 22px; background:var(--panel);
         border-bottom:1px solid var(--border); flex-wrap:wrap; }
header .brand { font-weight:700; font-size:18px; }
header .brand span { color:var(--accent); }
nav { display:flex; gap:14px; flex-wrap:wrap; }
nav a { color:var(--muted); font-size:14px; }
nav a.active, nav a:hover { color:var(--text); }
header .user { margin-left:auto; font-size:13px; color:var(--muted); }
main { padding:22px; max-width:1200px; margin:0 auto; }
h1 { font-size:22px; margin:0 0 16px; }
h2 { font-size:17px; margin:22px 0 10px; }
.cards { display:grid; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); gap:14px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px 16px; }
.card h3 { margin:0 0 8px; font-size:14px; color:var(--muted); font-weight:600; }
.card .big { font-size:24px; font-weight:700; }
.ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); } .muted { color:var(--muted); }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border);
        border-radius:8px; overflow:hidden; font-size:14px; }
th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); font-weight:600; background:#151d29; }
tr:last-child td { border-bottom:none; }
form.inline { display:inline; }
input, select, textarea { background:#0b1118; color:var(--text); border:1px solid var(--border);
        border-radius:6px; padding:7px 9px; font-size:14px; font-family:inherit; }
textarea { width:100%; min-height:70px; font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }
button, .btn { background:var(--accent); color:#06121f; border:none; border-radius:6px;
        padding:8px 14px; font-size:14px; font-weight:600; cursor:pointer; display:inline-block; }
button.secondary, .btn.secondary { background:var(--border); color:var(--text); }
button.danger { background:var(--err); color:#fff; }
.btn.small, button.small { padding:4px 9px; font-size:12px; }
button.link-btn { background:none; color:var(--accent); padding:0; font-size:13px; font-weight:400; }
button.link-btn:hover { text-decoration:underline; }
.msg { padding:10px 14px; border-radius:6px; margin:0 0 14px; font-size:14px; }
.msg.ok { background:#12261a; border:1px solid var(--ok); }
.msg.err { background:#2a1214; border:1px solid var(--err); }
.msg.warn { background:#2b2210; border:1px solid var(--warn); }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; }
.badge.ok { background:#12261a; color:var(--ok); border:1px solid var(--ok); }
.badge.err { background:#2a1214; color:var(--err); border:1px solid var(--err); }
.badge.warn { background:#2b2210; color:var(--warn); border:1px solid var(--warn); }
pre { background:#0b1118; border:1px solid var(--border); border-radius:6px; padding:12px;
      overflow-x:auto; font-size:12px; }
.login-box { max-width:360px; margin:8vh auto; background:var(--panel); border:1px solid var(--border);
      border-radius:10px; padding:26px; }
.login-box input { width:100%; margin:6px 0 14px; }
.rule-row { display:grid; grid-template-columns:70px 130px 1fr 110px 90px; gap:8px; margin-bottom:8px;
      align-items:start; }
footer { padding:16px 22px; color:var(--muted); font-size:12px; border-top:1px solid var(--border); }
"""

NAV = [
    ("/", "Status", {"admin", "operator", "auditor", "viewer"}),
    ("/machines", "Machines", {"admin", "operator", "auditor", "viewer"}),
    ("/policy", "Classification policy", {"admin"}),
    ("/users", "Users", {"admin"}),
    ("/compliance", "Compliance read-out", {"admin", "auditor"}),
    ("/updates", "Updates", {"admin"}),
    ("/account", "Account", {"admin", "operator", "auditor", "viewer"}),
]

EXTERNAL_LINKS = [
    ("/grafana/", "Grafana dashboards", {"admin", "operator", "auditor", "viewer"}),
    (":9443", "Portainer", {"admin"}),
]


def esc(v):
    return html.escape(str(v if v is not None else ""))


def layout(title, body, user=None, active="/", message=None, csrf_token="", host=None):
    nav_html = ""
    if user:
        role = user["r"]
        items = [f'<a href="{href}"{" class=\"active\"" if href == active else ""}>{esc(label)}</a>'
                 for href, label, roles in NAV if role in roles]
        parsed_host = urllib.parse.urlsplit("//" + (host or "localhost")).hostname or "localhost"
        host_fmt = f"[{parsed_host}]" if ":" in parsed_host else parsed_host
        for href, label, roles in EXTERNAL_LINKS:
            if role not in roles:
                continue
            resolved = f"https://{host_fmt}{href}/" if href.startswith(":") else href
            items.append(f'<a href="{esc(resolved)}" target="_blank" rel="noopener">{esc(label)} &#8599;</a>')
        nav_html = f'<nav>{"".join(items)}</nav>'
        user_html = (f'<span class="user">{esc(user["u"])} '
                     f'(<span class="muted">{esc(role)}</span>) &nbsp; '
                     f'<form class="inline" method="post" action="/logout">'
                     f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
                     f'<button type="submit" class="link-btn">log out</button></form></span>')
    else:
        user_html = ""
    msg_html = ""
    if message:
        kind, text = message
        msg_html = f'<div class="msg {kind}">{esc(text)}</div>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} — MLP Console</title>
<style>{CSS}</style></head>
<body>
<header><span class="brand">MLP <span>Console</span></span>{nav_html}{user_html}</header>
<main>{msg_html}{body}</main>
<footer>Machinery Logging Platform — proof of concept. Not a certified safety product.</footer>
</body></html>"""


def login_page(error=None):
    err = f'<div class="msg err">{esc(error)}</div>' if error else ""
    body = f"""
<div class="login-box">
  <h1>MLP Console</h1>
  <p class="muted">Machinery Logging Platform — sign in</p>
  {err}
  <form method="post" action="/login">
    <label>Username</label><input name="username" autocomplete="username" required>
    <label>Password</label><input name="password" type="password" autocomplete="current-password" required>
    <button type="submit" style="width:100%">Sign in</button>
  </form>
</div>"""
    return layout("Sign in", body, user=None)


def card(title, big, sub="", cls=""):
    return (f'<div class="card"><h3>{esc(title)}</h3>'
            f'<div class="big {cls}">{big}</div>'
            f'<div class="muted" style="font-size:12px;margin-top:6px">{sub}</div></div>')


def table(headers, rows):
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
