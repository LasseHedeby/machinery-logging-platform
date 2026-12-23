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
  GET  /export/bundle               Self-contained Authority Evidence Bundle (.zip)
  GET  /witnesses                   External anchor witness log
  GET  /storage                     Chain storage & growth stats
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
import witness as wit
from common import event_schema as es

DATA_DIR = os.environ.get("AUDIT_DATA_DIR", "/data")
KEYS_DIR = os.environ.get("AUDIT_KEYS_DIR", "/keys")
POLICY_FILE = os.environ.get("POLICY_FILE", "/app/config/policy.yaml")
TOKEN = os.environ.get("AUDIT_INGEST_TOKEN", "")
ANCHOR_INTERVAL = int(os.environ.get("ANCHOR_INTERVAL_SECONDS", "300"))
VERIFY_INTERVAL = int(os.environ.get("VERIFY_INTERVAL_SECONDS", "60"))
WITNESS_WEBHOOK_URL = os.environ.get("WITNESS_WEBHOOK_URL", "").strip()
WITNESS_WEBHOOK_TOKEN = os.environ.get("WITNESS_WEBHOOK_TOKEN", "").strip()
WITNESS_TSA_URL = os.environ.get("WITNESS_TSA_URL", "").strip()
MAX_BODY = 1024 * 1024

store = ch.ChainStore(DATA_DIR, KEYS_DIR, create_keys=True)
state_lock = threading.Lock()
state = {
    "verify": None,
    "ingest_total": 0,
    "ingest_duplicates_total": 0,
    "ingest_rejected_total": 0,
    "anchors_created_total": 0,
    "witness_success_total": 0,
    "witness_failures_total": 0,
}
stop_event = threading.Event()


def log(msg):
    print(f"[audit-anchor] {es.utc_now_iso()} {msg}", flush=True)


def dispatch_witness(anchor):
    """Send a newly sealed anchor to any configured external witness(es)."""
    if not anchor:
        return
    if WITNESS_WEBHOOK_URL:
        try:
            rec = wit.witness_webhook(anchor, WITNESS_WEBHOOK_URL, WITNESS_WEBHOOK_TOKEN)
            wit.append_witness_record(DATA_DIR, rec)
            with state_lock:
                state["witness_success_total"] += 1
            log(f"witnessed anchor seq={anchor['anchor_seq']} via webhook")
        except Exception as e:
            with state_lock:
                state["witness_failures_total"] += 1
            log(f"webhook witness failed for anchor seq={anchor['anchor_seq']}: {e}")
    if WITNESS_TSA_URL:
        try:
            rec = wit.witness_rfc3161(anchor, WITNESS_TSA_URL)
            wit.append_witness_record(DATA_DIR, rec)
            with state_lock:
                state["witness_success_total"] += 1
            log(f"witnessed anchor seq={anchor['anchor_seq']} via RFC3161 TSA")
        except Exception as e:
            with state_lock:
                state["witness_failures_total"] += 1
            log(f"RFC3161 witness failed for anchor seq={anchor['anchor_seq']}: {e}")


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
                    dispatch_witness(anchor)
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
            elif path == "/export/bundle":
                policy_text = None
                if POLICY_FILE and os.path.exists(POLICY_FILE):
                    try:
                        policy_text = open(POLICY_FILE, "r", encoding="utf-8").read()
                    except OSError:
                        policy_text = None
                bundle = store.export_evidence_bundle(
                    machine_id=(qs.get("machine_id") or [None])[0],
                    frm=(qs.get("from") or [None])[0],
                    to=(qs.get("to") or [None])[0],
                    policy_text=policy_text,
                )
                self._send(200, bundle, "application/zip", {
                    "Content-Disposition": 'attachment; filename="mlp-evidence-bundle.zip"'
                })
            elif path == "/witnesses":
                recs = wit.read_witness_records(DATA_DIR, limit=100)
                self._send(200, {
                    "witnesses": recs,
                    "count": len(recs),
                    "webhook_configured": bool(WITNESS_WEBHOOK_URL),
                    "tsa_configured": bool(WITNESS_TSA_URL),
                })
            elif path == "/storage":
                self._send(200, store.storage_stats())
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
                    dispatch_witness(anchor)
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
        sstats = store.storage_stats()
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
                "# HELP audit_chain_bytes Size of chain.jsonl on disk in bytes.",
                "# TYPE audit_chain_bytes gauge",
                f"audit_chain_bytes {sstats['chain_bytes']}",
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
                "# HELP audit_witness_success_total Successful external anchor witness posts.",
                "# TYPE audit_witness_success_total counter",
                f"audit_witness_success_total {state['witness_success_total']}",
                "# HELP audit_witness_failures_total Failed external anchor witness posts.",
                "# TYPE audit_witness_failures_total counter",
                f"audit_witness_failures_total {state['witness_failures_total']}",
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
