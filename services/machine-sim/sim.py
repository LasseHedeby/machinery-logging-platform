"""machine-sim — simulated machine for demos and smoke tests.

Emits schema events via BOTH paths so the whole pipeline is demonstrable:
  - MQTT  -> mosquitto, topics machines/<id>/events and machines/<id>/interventions
  - syslog-> rsyslog :514 (UDP), RFC3164-style lines with JSON payloads;
             safety events use program name "safetyplc" to demonstrate the
             legacy-PLC classification rule

HTTP :8090 -> GET /health, GET /metrics, POST /inject
  POST /inject body: {"event_type": "...", "via": "mqtt|syslog|both",
                      "severity": "...", "details": {...}}
"""
import hashlib
import json
import os
import random
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from common import event_schema as es

MACHINE_ID = os.environ.get("MACHINE_ID", "press-01")
INTERVAL = float(os.environ.get("SIM_INTERVAL_SECONDS", "10"))
MQTT_HOST = os.environ.get("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "rsyslog")
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "514"))
PORT = int(os.environ.get("PORT", "8090"))
FIRMWARE_FROM = os.environ.get("SIM_FIRMWARE_FROM", "1.2.3")
FIRMWARE_TO = os.environ.get("SIM_FIRMWARE_TO", "1.2.4")

SEV_MAP = {"info": 6, "warning": 4, "critical": 2}  # syslog severity numbers

state_lock = threading.Lock()
emitted_total = 0
cycle_count = 0


def log(msg):
    print(f"[machine-sim:{MACHINE_ID}] {es.utc_now_iso()} {msg}", flush=True)


def firmware_hash(version):
    return hashlib.sha256(f"mlp-sim-firmware-{version}".encode()).hexdigest()


# ------------------------------------------------------------------ MQTT
_mqtt_client = None
_mqtt_lock = threading.Lock()


def mqtt_loop():
    global _mqtt_client
    try:
        import paho.mqtt.client as mqtt
    except ImportError:
        log("paho-mqtt not installed; MQTT disabled")
        return
    while True:
        try:
            try:
                client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
            except AttributeError:
                client = mqtt.Client()

            def on_connect(client, userdata, flags, reason_code, properties=None):
                log("MQTT connected")

            client.on_connect = on_connect
            client.connect(MQTT_HOST, MQTT_PORT, keepalive=30)
            with _mqtt_lock:
                _mqtt_client = client
            client.loop_forever(retry_first_connection=True)
        except Exception as e:
            log(f"MQTT error, retrying in 5s: {e}")
            time.sleep(5)


threading.Thread(target=mqtt_loop, daemon=True).start()


def emit_mqtt(event):
    topic = (f"machines/{MACHINE_ID}/interventions"
             if event["event_type"].startswith("intervention.")
             else f"machines/{MACHINE_ID}/events")
    with _mqtt_lock:
        client = _mqtt_client
    if client is None:
        log("MQTT not connected yet; dropping event")
        return False
    client.publish(topic, json.dumps(event), qos=1)
    return True


# ------------------------------------------------------------------ syslog
_syslog_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def emit_syslog(event, programname="machine-sim"):
    sev = SEV_MAP.get(event.get("severity", "info"), 6)
    pri = 16 * 8 + sev  # local0 facility
    timestamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
    line = f"<{pri}>{timestamp} {MACHINE_ID} {programname}: {json.dumps(event)}"
    _syslog_sock.sendto(line.encode("utf-8"), (SYSLOG_HOST, SYSLOG_PORT))


def emit(event, via="both", programname="machine-sim"):
    global emitted_total
    ok = True
    if via in ("mqtt", "both"):
        ok = emit_mqtt(event) and ok
    if via in ("syslog", "both"):
        emit_syslog(event, programname=programname)
    with state_lock:
        emitted_total += 1
    return ok


# ------------------------------------------------------------------ scenario
def software_block():
    return {
        "component": "safety-plc",
        "version_from": FIRMWARE_FROM,
        "version_to": FIRMWARE_TO,
        "hash_sha256": firmware_hash(FIRMWARE_TO),
    }


def scenario_loop():
    global cycle_count
    # startup interventions (demo of the tracing log)
    time.sleep(3)
    emit(es.new_event(MACHINE_ID, "intervention.access", severity="info",
                      actor={"type": "user", "id": "tech-7", "auth_method": "hmi-pin"},
                      details={"action": "login", "interface": "hmi"},
                      result="success"), via="mqtt")
    emit(es.new_event(MACHINE_ID, "intervention.software_upload", severity="warning",
                      actor={"type": "user", "id": "tech-7", "auth_method": "service-port"},
                      software=software_block(),
                      details={"upload_method": "service-port", "signed": True},
                      result="success"), via="mqtt")
    log("startup interventions emitted")
    while True:
        time.sleep(INTERVAL)
        cycle_count += 1
        # operational cycle via syslog (ordinary machine chatter)
        emit(es.new_event(MACHINE_ID, "operational.cycle", severity="info",
                          details={"cycle": cycle_count, "part": "widget-42",
                                   "duration_ms": random.randint(800, 1500)}),
             via="syslog")
        # occasional alarm via syslog
        if random.random() < 0.2:
            emit(es.new_event(MACHINE_ID, "alarm.raised", severity="warning",
                              details={"alarm": "temperature-high",
                                       "value": round(random.uniform(70, 95), 1)}),
                 via="syslog")
        # safety demand via syslog with legacy program name (rule R3 demo)
        if cycle_count % 6 == 0:
            emit(es.new_event(MACHINE_ID, "safety.demand", severity="critical",
                              actor={"type": "unknown", "id": "operator", "auth_method": "physical"},
                              details={"function": "e-stop", "duration_ms": random.randint(200, 900)}),
                 via="syslog", programname="safetyplc")
        # operating hours via MQTT
        if cycle_count % 30 == 0:
            emit(es.new_event(MACHINE_ID, "operational.hours", severity="info",
                              details={"hours": round(cycle_count * INTERVAL / 3600, 2)}),
                 via="mqtt")


threading.Thread(target=scenario_loop, daemon=True).start()


# ------------------------------------------------------------------ HTTP API
class Handler(BaseHTTPRequestHandler):
    server_version = "mlp-machine-sim/0.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            with state_lock:
                self._send(200, {"status": "ok", "machine_id": MACHINE_ID,
                                 "emitted_total": emitted_total, "cycle_count": cycle_count})
        elif self.path == "/metrics":
            with state_lock:
                body = (f"# TYPE mlp_sim_emitted_total counter\n"
                        f"mlp_sim_emitted_total {emitted_total}\n"
                        f"# TYPE mlp_sim_cycle_count gauge\n"
                        f"mlp_sim_cycle_count {cycle_count}\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/inject":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            spec = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON"})
            return
        event_type = spec.get("event_type", "intervention.parameter_change")
        via = spec.get("via", "both")
        try:
            event = es.new_event(
                MACHINE_ID, event_type,
                severity=spec.get("severity", "warning"),
                actor=spec.get("actor") or {"type": "user", "id": "smoke-test", "auth_method": "api"},
                software=spec.get("software") or (software_block() if event_type.startswith("intervention.") else None),
                details=spec.get("details") or {"injected": True},
                result=spec.get("result", "success") if event_type.startswith("intervention.") else None,
            )
        except ValueError as e:
            self._send(400, {"error": str(e)})
            return
        emit(event, via=via, programname=spec.get("programname", "machine-sim"))
        log(f"injected {event_type} via {via} event_id={event['event_id']}")
        self._send(200, {"status": "emitted", "event_id": event["event_id"],
                         "event_type": event_type, "via": via})


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log(f"listening on :{PORT}; interval={INTERVAL}s mqtt={MQTT_HOST}:{MQTT_PORT} syslog={SYSLOG_HOST}:{SYSLOG_PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
