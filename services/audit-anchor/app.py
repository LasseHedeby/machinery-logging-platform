"""audit-anchor HTTP API — tamper-evident tracing log service.

Endpoints:
  GET  /health                      service + chain status
  POST /ingest                      append event (header X-Ingest-Token)
  POST /anchor                      seal an anchor on demand (token)
  GET  /anchor/latest               newest signed anchor
  GET  /anchors                     all anchors
  GET  /pubkey                      Ed25519 public key (PEM)
  GET  /verify                      full verification report (reads from disk)
  GET  /export/interventions        CSV/JSON read-out (?format=&machine_id=&from=&to=)
  GET  /metrics                     Prometheus metrics
"""
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import chain as ch
from common import event_schema as es

DATA_DIR = os.environ.get("AUDIT_DATA_DIR", "/data")
KEYS_DIR = os.environ.get("AUDIT_KEYS_DIR", "/keys")
TOKEN = os.environ.get("AUDIT_INGEST_TOKEN", "")
ANCHOR_INTERVAL = int(os.environ.get("ANCHOR_INTERVAL_SECONDS", "300"))
VERIFY_INTERVAL = int(os.environ.get("VERIFY_INTERVAL_SECONDS", "60"))
MAX_BODY = 1024 * 1024

store = ch.ChainStore(DATA_DIR, KEYS_DIR, create_keys=True)
state_lock = threading.Lock()
state = {
    "verify": None,
    "ingest_total": 0,
    "ingest_duplicates_total": 0,
    "ingest_rejected_total": 0,
    "anchors_created_total": 0,
}
stop_event = threading.Event()


def log(msg):
    print(f"[audit-anchor] {es.utc_now_iso()} {msg}", flush=True)


def background_loop():
    last_anchor = 0.0
    last_verify = 0.0
    while not stop_event.is_set():
        now = time.time()
        try:
            if now - last_anchor >= ANCHOR_INTERVAL:
                anchor = store.create_anchor()
                last_anchor = now
                if anchor:
                    with state_lock:
                        state["anchors_created_total"] += 1
                    log(f"anchor seq={anchor['anchor_seq']} last_seq={anchor['last_seq']}")
            if now - last_verify >= VERIFY_INTERVAL:
                report = store.verify()
                with state_lock:
                    state["verify"] = report
                last_verify = now
                if not report["valid"]:
                    log(f"VERIFY FAILED: {report['errors'][:3]}")
        except Exception as e:  # keep the loop alive
            log(f"background error: {e}")
        stop_event.wait(5)


threading.Thread(target=background_loop, daemon=True).start()
log(f"started: data={DATA_DIR} keys={KEYS_DIR} records={len(store.records)} key_id={store.key_id}")


class Handler(BaseHTTPRequestHandler):
    server_version = "mlp-audit-anchor/0.1"

    # ------------------------------------------------------------- helpers
    def _send(self, code, body=b"", content_type="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def _authorized(self):
        provided = self.headers.get("X-Ingest-Token") or ""
        return bool(TOKEN) and hmac.compare_digest(provided, TOKEN)

    def log_message(self, fmt, *args):  # quieter logging
        pass

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/health":
                with state_lock:
                    cached = state["verify"]
                st = store.stats()
                self._send(200, {
                    "status": "ok",
                    "records": st["records"],
                    "anchors": st["anchors"],
                    "key_id": st["key_id"],
                    "chain_valid": (cached or {}).get("valid"),
                    "last_anchor": st["last_anchor"],
                })
            elif path == "/anchor/latest":
                ancs = store.anchors_snapshot()
                if ancs:
                    self._send(200, ancs[-1])
                else:
                    self._send(404, {"error": "no anchors yet"})
            elif path == "/anchors":
                ancs = store.anchors_snapshot()
                self._send(200, {"anchors": ancs, "count": len(ancs)})
            elif path == "/pubkey":
                pem = store.public_key_pem()
                if pem:
                    self._send(200, pem, "text/plain; charset=utf-8")
                else:
                    self._send(404, {"error": "no public key"})
            elif path == "/verify":
                self._send(200, store.verify())
            elif path == "/export/interventions":
                fmt = (qs.get("format") or ["json"])[0]
                if fmt not in ("json", "csv"):
                    self._send(400, {"error": "format must be json|csv"})
                    return
                data, ctype = store.export(
                    machine_id=(qs.get("machine_id") or [None])[0],
                    frm=(qs.get("from") or [None])[0],
                    to=(qs.get("to") or [None])[0],
                    fmt=fmt,
                )
                ext = "csv" if fmt == "csv" else "json"
                self._send(200, data, ctype, {
                    "Content-Disposition": f'attachment; filename="intervention-log.{ext}"'
                })
            elif path == "/metrics":
                self._send(200, self._metrics(), "text/plain; version=0.0.4")
            else:
                self._send(404, {"error": "not found"})
        except Exception as e:
            log(f"GET {path} error: {e}")
            self._send(500, {"error": "internal server error"})

    # ----------------------------------------------------------------- POST
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/ingest":
                if not self._authorized():
                    with state_lock:
                        state["ingest_rejected_total"] += 1
                    self._send(401, {"error": "missing or invalid X-Ingest-Token"})
                    return
                body = self._json_body()
                if not isinstance(body, dict):
                    self._send(400, {"error": "invalid JSON body"})
                    return
                platform = body.get("platform") or {}
                if "raw" in body:
                    # non-JSON syslog message wrapped as a raw payload
                    payload = body["raw"]
                    if not isinstance(payload, dict) or payload.get("_raw") is not True \
                            or not payload.get("event_id"):
                        self._send(422, {"error": "invalid raw payload"})
                        return
                else:
                    payload = body.get("event", body)  # {"event":..} or plain event
                    errors = es.validate_event(payload)
                    if errors:
                        with state_lock:
                            state["ingest_rejected_total"] += 1
                        self._send(422, {"error": "schema validation failed", "details": errors})
                        return
                record, created = store.append_event(payload, platform)
                with state_lock:
                    state["ingest_total"] += 1
                    if not created:
                        state["ingest_duplicates_total"] += 1
                self._send(201 if created else 200, {
                    "seq": record["seq"],
                    "record_hash": record["record_hash"],
                    "duplicate": not created,
                })
            elif path == "/anchor":
                if not self._authorized():
                    self._send(401, {"error": "missing or invalid X-Ingest-Token"})
                    return
                anchor = store.create_anchor()
                if anchor:
                    with state_lock:
                        state["anchors_created_total"] += 1
                    self._send(201, anchor)
                else:
                    self._send(200, {"message": "no new records since last anchor"})
            else:
                self._send(404, {"error": "not found"})
        except Exception as e:
            log(f"POST {path} error: {e}")
            self._send(500, {"error": "internal server error"})

    # -------------------------------------------------------------- metrics
    def _metrics(self):
        st = store.stats()
        with state_lock:
            cached = state["verify"] or {}
            lines = [
                "# HELP audit_chain_valid Result of the last chain verification (1=valid).",
                "# TYPE audit_chain_valid gauge",
                f"audit_chain_valid {1 if cached.get('valid') else 0}",
                "# HELP audit_records_total Number of records in the chain.",
                "# TYPE audit_records_total gauge",
                f"audit_records_total {st['records']}",
                "# HELP audit_anchors_total Number of signed anchors.",
                "# TYPE audit_anchors_total gauge",
                f"audit_anchors_total {st['anchors']}",
                "# HELP audit_ingest_total Ingest requests processed.",
                "# TYPE audit_ingest_total counter",
                f"audit_ingest_total {state['ingest_total']}",
                "# HELP audit_ingest_duplicates_total Idempotent duplicate ingests.",
                "# TYPE audit_ingest_duplicates_total counter",
                f"audit_ingest_duplicates_total {state['ingest_duplicates_total']}",
                "# HELP audit_ingest_rejected_total Rejected ingests (auth/schema).",
                "# TYPE audit_ingest_rejected_total counter",
                f"audit_ingest_rejected_total {state['ingest_rejected_total']}",
                "# HELP audit_anchors_created_total Anchors created by this process.",
                "# TYPE audit_anchors_created_total counter",
                f"audit_anchors_created_total {state['anchors_created_total']}",
            ]
            last_anchor = st["last_anchor"]
            if last_anchor:
                ts = es.parse_timestamp(last_anchor.get("created_at"))
                if ts:
                    lines += [
                        "# HELP audit_last_anchor_timestamp_seconds Unix time of the latest anchor.",
                        "# TYPE audit_last_anchor_timestamp_seconds gauge",
                        f"audit_last_anchor_timestamp_seconds {ts.timestamp():.0f}",
                    ]
            return "\n".join(lines) + "\n"


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    log(f"listening on :{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
