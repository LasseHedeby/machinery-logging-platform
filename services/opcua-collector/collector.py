"""OPC UA industrial collector with durable store-and-forward spool.

Subscribes to configured OPC UA nodes on a PLC/controller, translates value
changes into MLP schema v1.0 events, persists them to a local WAL spool, and
pushes them over HTTPS to POST /api/push with a per-machine X-Machine-Token.

Config via environment:
  OPCUA_ENDPOINT       e.g. opc.tcp://192.168.10.20:4840
  OPCUA_MACHINE_ID     machine_id stamped on emitted events (default: plc-opcua-01)
  OPCUA_NODES          JSON array of node specs, e.g.:
                       [{"node_id":"ns=2;s=Safety.Mode","event_type":"intervention.mode_change","component":"safety-plc"}]
  MLP_PUSH_URL         e.g. http://event-router:8091/events or https://<host>/api/push
  MLP_MACHINE_TOKEN    per-machine or global X-Machine-Token
  SPOOL_DIR            local WAL directory (default: /var/lib/mlp-opcua)
"""
import asyncio
import hashlib
import json
import os
import ssl
import time
import urllib.request
import uuid

from common import event_schema as es

OPCUA_ENDPOINT = os.environ.get("OPCUA_ENDPOINT", "")
MACHINE_ID = os.environ.get("OPCUA_MACHINE_ID", "plc-opcua-01")
PUSH_URL = os.environ.get("MLP_PUSH_URL", "http://event-router:8091/events")
MACHINE_TOKEN = os.environ.get("MLP_MACHINE_TOKEN", "")
SPOOL_DIR = os.environ.get("SPOOL_DIR", "/var/lib/mlp-opcua")
INSECURE_TLS = os.environ.get("MLP_INSECURE_TLS", "false").lower() == "true"
NODES_JSON = os.environ.get("OPCUA_NODES", "[]")


def log(msg):
    print(f"[opcua-collector:{MACHINE_ID}] {es.utc_now_iso()} {msg}", flush=True)


def map_data_change(machine_id: str, node_spec: dict, old_val, new_val) -> dict:
    """Translate an OPC UA node data change into a schema-valid MLP v1.0 event."""
    event_type = node_spec.get("event_type", "operational.cycle")
    severity = node_spec.get("severity", "warning" if event_type.startswith("intervention.") else "info")
    component = node_spec.get("component", "opcua-plc")
    software = None
    result = None
    if event_type.startswith("intervention."):
        result = "success"
        if event_type in es.SOFTWARE_EVENT_TYPES:
            ver_to = str(new_val)
            software = {
                "component": component,
                "version_from": str(old_val) if old_val is not None else "unknown",
                "version_to": ver_to,
                "hash_sha256": hashlib.sha256(f"{machine_id}:{component}:{ver_to}".encode()).hexdigest(),
            }
    return es.new_event(
        machine_id=machine_id,
        event_type=event_type,
        severity=severity,
        actor={"type": "service", "id": "opcua-collector", "auth_method": "opcua"},
        software=software,
        details={
            "node_id": node_spec.get("node_id"),
            "old_value": old_val,
            "new_value": new_val,
        },
        result=result,
    )


class SpoolForwarder:
    """Durable disk-backed WAL spool + HTTPS push forwarder."""

    def __init__(self, spool_dir: str, push_url: str, token: str, insecure_tls: bool = False):
        self.spool_dir = spool_dir
        os.makedirs(spool_dir, exist_ok=True)
        self.spool_file = os.path.join(spool_dir, "pending.jsonl")
        self.push_url = push_url
        self.token = token
        self.ssl_ctx = ssl._create_unverified_context() if insecure_tls else None
        self.items = self._load()

    def _load(self) -> list:
        out = []
        if os.path.exists(self.spool_file):
            with open(self.spool_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            out.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        return out

    def enqueue(self, event: dict):
        item = {"id": uuid.uuid4().hex, "event": event}
        self.items.append(item)
        with open(self.spool_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(item) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def _rewrite(self):
        tmp = self.spool_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in self.items:
                f.write(json.dumps(it) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.spool_file)

    def flush_once(self) -> int:
        sent = 0
        while self.items:
            item = self.items[0]
            req = urllib.request.Request(
                self.push_url,
                data=json.dumps(item["event"]).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Machine-Token": self.token},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10, context=self.ssl_ctx) as resp:
                if resp.status not in (200, 201, 202):
                    raise RuntimeError(f"unexpected push status {resp.status}")
            self.items.pop(0)
            self._rewrite()
            sent += 1
        return sent


async def run_collector():
    if not OPCUA_ENDPOINT:
        log("OPCUA_ENDPOINT not configured; idling.")
        while True:
            await asyncio.sleep(60)
    from asyncua import Client
    specs = json.loads(NODES_JSON)
    spec_by_node = {s["node_id"]: s for s in specs if isinstance(s, dict) and s.get("node_id")}
    forwarder = SpoolForwarder(SPOOL_DIR, PUSH_URL, MACHINE_TOKEN, insecure_tls=INSECURE_TLS)
    last_values = {}

    class SubHandler:
        def datachange_notification(self, node, val, _data):
            nid = node.nodeid.to_string()
            spec = spec_by_node.get(nid, {"node_id": nid, "event_type": "operational.cycle"})
            old_val = last_values.get(nid)
            last_values[nid] = val
            ev = map_data_change(MACHINE_ID, spec, old_val, val)
            forwarder.enqueue(ev)

    while True:
        try:
            async with Client(url=OPCUA_ENDPOINT) as client:
                log(f"connected to {OPCUA_ENDPOINT}; subscribing to {len(spec_by_node)} nodes")
                sub = await client.create_subscription(1000, SubHandler())
                for nid in spec_by_node:
                    await sub.subscribe_data_change(client.get_node(nid))
                while True:
                    try:
                        forwarder.flush_once()
                    except Exception as e:
                        log(f"push flush failed (will retry, spool={len(forwarder.items)}): {e}")
                    await asyncio.sleep(2)
        except Exception as e:
            log(f"OPC UA connection error (reconnecting in 5s): {e}")
            await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(run_collector())
