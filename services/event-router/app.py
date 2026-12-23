"""event-router — validation, classification and routing of machine events.

Inputs:
  - syslog file written by rsyslog (tab-separated lines, tailed with offset)
  - MQTT subscription machines/+/+ (mosquitto)
  - HTTPS push endpoint POST /events (machine token)

Processing per message:
  1. parse JSON payload into an event envelope (if possible)
  2. validate against the event schema (JSON events)
  3. classify with the hot-reloaded policy.yaml -> (classification, rule_id)
  4. write a flat JSON line to classified/<classification>.jsonl
     (default-classified messages are additionally written to unclassified.jsonl)
  5. if classification == "safety": enqueue to the audit-anchor chain
     (WAL spool + retry + idempotent ingest)

HTTP :8091 -> GET /health, GET /metrics, POST /events
"""
import hmac
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from common import event_schema as es
from common import policy as pol

MQTT_HOST = os.environ.get("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
SYSLOG_FILE = os.environ.get("SYSLOG_FILE", "/var/log/mlp/incoming/syslog.log")
CLASSIFIED_DIR = os.environ.get("CLASSIFIED_DIR", "/var/log/mlp/classified")
SPOOL_DIR = os.environ.get("SPOOL_DIR", "/var/log/mlp/spool")
POLICY_FILE = os.environ.get("POLICY_FILE", "/app/config/policy.yaml")
AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit-anchor:8080").rstrip("/")
AUDIT_TOKEN = os.environ.get("AUDIT_INGEST_TOKEN", "")
PUSH_TOKEN = os.environ.get("MACHINE_PUSH_TOKEN", "")
PORT = int(os.environ.get("PORT", "8091"))

os.makedirs(CLASSIFIED_DIR, exist_ok=True)
os.makedirs(SPOOL_DIR, exist_ok=True)

write_lock = threading.Lock()
state_lock = threading.Lock()
metrics = {
    "events_total": {},        # classification -> count
    "unclassified_total": 0,
    "invalid_total": 0,
    "chain_posts_total": 0,
    "chain_post_failures_total": 0,
    "policy_reloads_total": 0,
    "raw_safety_total": 0,
}


def log(msg):
    print(f"[event-router] {es.utc_now_iso()} {msg}", flush=True)


def bump(name, label=None, n=1):
    with state_lock:
        if label is None:
            metrics[name] = metrics.get(name, 0) + n
        else:
            metrics[name][label] = metrics.get(name, {}).get(label, 0) + n


# --------------------------------------------------------------- policy hot reload
class PolicyHolder:
    def __init__(self, path):
        self.path = path
        self._mtime = 0
        self.policy = {"version": "0", "default_classification": "operational", "rules": []}
        self.reload(force=True)

    def reload(self, force=False):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            return
        if force or mtime != self._mtime:
            try:
                self.policy = pol.load_policy(self.path)
                self._mtime = mtime
                bump("policy_reloads_total")
                log(f"policy loaded: version={self.policy.get('version')} rules={len(self.policy.get('rules', []))}")
            except Exception as e:
                log(f"policy reload failed (keeping previous): {e}")

    def maybe_reload(self):
        self.reload()


policy_holder = PolicyHolder(POLICY_FILE)


# --------------------------------------------------------------- spool (WAL) + sender
SPOOL_FILE = os.path.join(SPOOL_DIR, "pending.jsonl")
spool_lock = threading.Lock()
spool = []  # list of {"id": str, "body": dict}


def spool_load():
    global spool
    if os.path.exists(SPOOL_FILE):
        with open(SPOOL_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        spool.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    if spool:
        log(f"spool recovered: {len(spool)} pending chain posts")


def spool_enqueue(body):
    item = {"id": uuid.uuid4().hex, "body": body}
    with spool_lock:
        spool.append(item)
        with open(SPOOL_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(item) + "\n")
            f.flush()
            os.fsync(f.fileno())


def spool_ack(item_id):
    with spool_lock:
        global spool
        spool = [it for it in spool if it["id"] != item_id]
        tmp = SPOOL_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in spool:
                f.write(json.dumps(it) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, SPOOL_FILE)


def spool_deadletter(item, reason):
    dl_path = os.path.join(SPOOL_DIR, "deadletter.jsonl")
    with spool_lock:
        with open(dl_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"failed_at": es.utc_now_iso(), "reason": reason, "item": item}) + "\n")
            f.flush()
            os.fsync(f.fileno())


def spool_depth():
    with spool_lock:
        return len(spool)


def post_to_chain(body):
    req = urllib.request.Request(
        AUDIT_URL + "/ingest",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Ingest-Token": AUDIT_TOKEN},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status


def sender_loop():
    while True:
        with spool_lock:
            pending = list(spool)
        for item in pending:
            try:
                post_to_chain(item["body"])
                spool_ack(item["id"])
                bump("chain_posts_total")
            except urllib.error.HTTPError as e:
                bump("chain_post_failures_total")
                if e.code in (400, 422):
                    log(f"chain post permanently rejected ({e.code}); quarantining to deadletter.jsonl")
                    spool_deadletter(item, f"HTTP {e.code}")
                    spool_ack(item["id"])
                else:
                    log(f"chain post failed ({e.code}, will retry): {e}")
                    time.sleep(2)
                    break  # retry from the top after backoff
            except Exception as e:
                bump("chain_post_failures_total")
                log(f"chain post failed (will retry): {e}")
                time.sleep(2)
                break  # retry from the top after backoff
        time.sleep(1)


spool_load()
threading.Thread(target=sender_loop, daemon=True).start()


# --------------------------------------------------------------- core processing
def clock_skew_ms(event):
    ts = es.parse_timestamp(event.get("timestamp")) if isinstance(event, dict) else None
    if ts is None:
        return None
    now = es.parse_timestamp(es.utc_now_iso())
    return int((now - ts).total_seconds() * 1000)


def write_line(filename, obj):
    path = os.path.join(CLASSIFIED_DIR, filename)
    with write_lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(es.canonicalize(obj).decode("utf-8") + "\n")


def handle_record(record):
    """record: {event|None, raw_msg, programname, hostname, source_ip,
    syslog_severity, source}"""
    policy_holder.maybe_reload()
    event = record.get("event")
    received_at = es.utc_now_iso()
    platform = {
        "platform_received_at": received_at,
        "source": record.get("source", "unknown"),
        "source_ip": record.get("source_ip"),
        "hostname": record.get("hostname"),
        "programname": record.get("programname"),
        "syslog_severity": record.get("syslog_severity"),
    }

    if event is not None:
        errors = es.validate_event(event)
        if errors:
            bump("invalid_total")
            platform["validation_errors"] = errors
            classification, rule_id = "invalid", "schema"
        else:
            platform["clock_skew_ms"] = clock_skew_ms(event)
            classification, rule_id = pol.classify(
                policy_holder.policy,
                {"event": event, "programname": record.get("programname"),
                 "hostname": record.get("hostname"),
                 "source_ip": record.get("source_ip"),
                 "msg": record.get("raw_msg", "")},
            )
        platform["classification"] = classification
        platform["matched_rule_id"] = rule_id
        flat = dict(event)
        flat.update(platform)
        flat["event_sha256"] = es.event_hash(event) if classification != "invalid" else None
        write_line(f"{classification}.jsonl", flat)
        if rule_id == "default":
            bump("unclassified_total")
            write_line("unclassified.jsonl", flat)
        bump("events_total", classification)
        if classification == "safety":
            spool_enqueue({"event": event, "platform": platform})
    else:
        # non-JSON syslog message: classify on metadata/text only
        classification, rule_id = pol.classify(
            policy_holder.policy,
            {"event": None, "programname": record.get("programname"),
             "hostname": record.get("hostname"),
             "source_ip": record.get("source_ip"),
             "msg": record.get("raw_msg", "")},
        )
        platform["classification"] = classification
        platform["matched_rule_id"] = rule_id
        raw_payload = es.make_raw_payload(
            msg=record.get("raw_msg", ""),
            hostname=record.get("hostname"),
            programname=record.get("programname"),
            source_ip=record.get("source_ip"),
            syslog_severity=record.get("syslog_severity"),
            timereported=record.get("timereported"),
            received_at=received_at,
            occurrence_id=record.get("occurrence_id"),
        )
        flat = dict(raw_payload)
        flat.update(platform)
        flat["event_sha256"] = es.event_hash(raw_payload)
        write_line(f"{classification}.jsonl", flat)
        if rule_id == "default":
            bump("unclassified_total")
            write_line("unclassified.jsonl", flat)
        bump("events_total", classification)
        if classification == "safety":
            bump("raw_safety_total")
            spool_enqueue({"raw": raw_payload, "platform": platform})


# --------------------------------------------------------------- syslog file tailer
OFFSET_FILE = os.path.join(SPOOL_DIR, "syslog.offset")


def parse_syslog_line(line):
    """Parse an rsyslog line: JSON object (preferred) or legacy tab-separated."""
    stripped = line.rstrip("\r\n")
    if not stripped:
        return None
    timereported = hostname = source_ip = programname = severity = msg = None
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and "msg" in obj and "timereported" in obj:
                timereported = obj.get("timereported")
                hostname = obj.get("hostname")
                source_ip = obj.get("source_ip")
                programname = obj.get("programname")
                severity = str(obj.get("syslog_severity")) if obj.get("syslog_severity") is not None else None
                msg = obj.get("msg") or ""
        except json.JSONDecodeError:
            pass
    if msg is None:
        parts = stripped.split("\t", 5)
        if len(parts) < 6:
            return None
        timereported, hostname, source_ip, programname, severity, msg = parts
    event = None
    try:
        candidate = json.loads(msg)
        if isinstance(candidate, dict):
            event = candidate
    except json.JSONDecodeError:
        pass
    return {
        "event": event,
        "raw_msg": msg,
        "hostname": hostname,
        "source_ip": source_ip,
        "programname": programname,
        "syslog_severity": severity,
        "timereported": timereported,
        "source": "syslog",
    }


def _read_offset():
    if not os.path.exists(OFFSET_FILE):
        return None, 0
    try:
        raw = open(OFFSET_FILE, encoding="utf-8").read().strip()
        if not raw:
            return None, 0
        if raw.startswith("{"):
            data = json.loads(raw)
            return data.get("inode"), int(data.get("offset", 0))
        return None, int(raw)
    except (ValueError, OSError, json.JSONDecodeError):
        return None, 0


def _write_offset(inode, offset):
    tmp = OFFSET_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as off:
        off.write(json.dumps({"inode": inode, "offset": offset}))
        off.flush()
        os.fsync(off.fileno())
    os.replace(tmp, OFFSET_FILE)


def syslog_tailer_loop():
    inode, offset = _read_offset()
    while True:
        try:
            if not os.path.exists(SYSLOG_FILE):
                time.sleep(1)
                continue
            st = os.stat(SYSLOG_FILE)
            if (inode is not None and st.st_ino != inode) or st.st_size < offset:
                offset = 0
            inode = st.st_ino
            if st.st_size == offset:
                time.sleep(1)
                continue
            with open(SYSLOG_FILE, "rb") as f:
                f.seek(offset)
                while True:
                    line_start = f.tell()
                    raw_line = f.readline()
                    if not raw_line:
                        offset = line_start
                        break
                    if not raw_line.endswith(b"\n"):
                        # incomplete line still being written by rsyslog; retry next poll
                        offset = line_start
                        break
                    offset = f.tell()
                    rec = parse_syslog_line(raw_line.decode("utf-8", errors="replace"))
                    if rec:
                        rec["occurrence_id"] = f"{inode}:{line_start}"
                        handle_record(rec)
                _write_offset(inode, offset)
        except Exception as e:
            log(f"syslog tailer error: {e}")
            time.sleep(2)
        time.sleep(0.5)


threading.Thread(target=syslog_tailer_loop, daemon=True).start()


# --------------------------------------------------------------- MQTT input
def mqtt_loop():
    try:
        import paho.mqtt.client as mqtt
    except ImportError:
        log("paho-mqtt not installed; MQTT input disabled")
        return
    while True:
        try:
            try:
                client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
            except AttributeError:
                client = mqtt.Client()

            def on_connect(client, userdata, flags, reason_code, properties=None):
                client.subscribe("machines/+/+")
                log("MQTT connected, subscribed machines/+/+")

            def on_message(client, userdata, msg):
                try:
                    payload = json.loads(msg.payload.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    payload = None
                parts = msg.topic.split("/")
                machine_id = parts[1] if len(parts) > 1 else "unknown"
                if isinstance(payload, dict) and "machine_id" not in payload:
                    payload["machine_id"] = machine_id
                handle_record({
                    "event": payload if isinstance(payload, dict) else None,
                    "raw_msg": msg.payload.decode("utf-8", errors="replace"),
                    "hostname": machine_id,
                    "source_ip": None,
                    "programname": "mqtt",
                    "syslog_severity": None,
                    "source": "mqtt",
                })

            client.on_connect = on_connect
            client.on_message = on_message
            client.connect(MQTT_HOST, MQTT_PORT, keepalive=30)
            client.loop_forever(retry_first_connection=True)
        except Exception as e:
            log(f"MQTT error, reconnecting in 5s: {e}")
            time.sleep(5)


threading.Thread(target=mqtt_loop, daemon=True).start()


# --------------------------------------------------------------- HTTP API
class Handler(BaseHTTPRequestHandler):
    server_version = "mlp-event-router/0.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode("utf-8") if not isinstance(obj, (bytes, str)) else (
            obj.encode() if isinstance(obj, str) else obj)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {
                "status": "ok",
                "policy_version": policy_holder.policy.get("version"),
                "policy_rules": len(policy_holder.policy.get("rules", [])),
                "spool_depth": spool_depth(),
                "audit_url": AUDIT_URL,
            })
        elif self.path == "/metrics":
            self._metrics()
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/events":
            self._send(404, {"error": "not found"})
            return
        provided = self.headers.get("X-Machine-Token") or ""
        if not PUSH_TOKEN or not hmac.compare_digest(provided, PUSH_TOKEN):
            self._send(401, {"error": "missing or invalid X-Machine-Token"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send(400, {"error": "invalid Content-Length"})
            return
        if length <= 0 or length > 1024 * 1024:
            self._send(400, {"error": "invalid body"})
            return
        try:
            event = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"error": "invalid JSON"})
            return
        if not isinstance(event, dict):
            self._send(400, {"error": "event must be a JSON object"})
            return
        handle_record({
            "event": event,
            "raw_msg": json.dumps(event),
            "hostname": event.get("machine_id", "push"),
            "source_ip": self.client_address[0],
            "programname": "https-push",
            "syslog_severity": None,
            "source": "push",
        })
        self._send(202, {"status": "accepted", "event_id": event.get("event_id")})

    def _metrics(self):
        with state_lock:
            lines = [
                "# HELP mlp_events_total Events processed by classification.",
                "# TYPE mlp_events_total counter",
            ]
            for classification, count in sorted(metrics["events_total"].items()):
                lines.append(f'mlp_events_total{{classification="{classification}"}} {count}')
            lines += [
                "# HELP mlp_unclassified_total Messages that matched no rule (default).",
                "# TYPE mlp_unclassified_total counter",
                f"mlp_unclassified_total {metrics['unclassified_total']}",
                "# HELP mlp_invalid_total Events failing schema validation.",
                "# TYPE mlp_invalid_total counter",
                f"mlp_invalid_total {metrics['invalid_total']}",
                "# HELP mlp_chain_posts_total Successful posts to the audit chain.",
                "# TYPE mlp_chain_posts_total counter",
                f"mlp_chain_posts_total {metrics['chain_posts_total']}",
                "# HELP mlp_chain_post_failures_total Failed posts to the audit chain.",
                "# TYPE mlp_chain_post_failures_total counter",
                f"mlp_chain_post_failures_total {metrics['chain_post_failures_total']}",
                "# HELP mlp_raw_safety_total Non-JSON safety-class syslog messages chained.",
                "# TYPE mlp_raw_safety_total counter",
                f"mlp_raw_safety_total {metrics['raw_safety_total']}",
                "# HELP mlp_policy_reloads_total Policy hot-reloads.",
                "# TYPE mlp_policy_reloads_total counter",
                f"mlp_policy_reloads_total {metrics['policy_reloads_total']}",
                "# HELP mlp_spool_depth Pending chain posts in the WAL spool.",
                "# TYPE mlp_spool_depth gauge",
                f"mlp_spool_depth {spool_depth()}",
            ]
            body = "\n".join(lines) + "\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())


def main():
    # pre-create classified files so Alloy's file targets exist from the start
    for name in ("safety", "operational", "unclassified", "invalid"):
        path = os.path.join(CLASSIFIED_DIR, f"{name}.jsonl")
        if not os.path.exists(path):
            open(path, "a").close()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log(f"listening on :{PORT}; syslog={SYSLOG_FILE} classified={CLASSIFIED_DIR} audit={AUDIT_URL}")
    server.serve_forever()


if __name__ == "__main__":
    main()
