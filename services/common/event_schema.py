"""Event schema v1.0 — validation, canonicalization and hashing.

Shared by machine-sim, event-router, audit-anchor, console and the tests.
Stdlib only. The canonical form is UTF-8 JSON with sorted keys and no
insignificant whitespace; event_hash() is SHA-256 over that form.
"""
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

EVENT_TYPES = {
    "intervention.software_upload": "intervention",
    "intervention.parameter_change": "intervention",
    "intervention.calibration": "intervention",
    "intervention.access": "intervention",
    "intervention.mode_change": "intervention",
    "safety.demand": "safety",
    "safety.stop": "safety",
    "alarm.raised": "alarm",
    "alarm.cleared": "alarm",
    "operational.cycle": "operational",
    "operational.hours": "operational",
}
SEVERITIES = {"info", "warning", "critical"}
ACTOR_TYPES = {"user", "service", "unknown"}
RESULTS = {"success", "failure", "denied"}

# Intervention types that change software/configuration and therefore require
# safety-software identification (component, versions, hash). Access events
# (logins etc.) are intervention data but do not involve a software artifact.
SOFTWARE_EVENT_TYPES = {
    "intervention.software_upload",
    "intervention.parameter_change",
    "intervention.calibration",
    "intervention.mode_change",
}

# Fields that belong to the event envelope (everything else in a stored
# flat line is platform-added metadata, outside the hashed payload).
ENVELOPE_FIELDS = [
    "schema_version", "event_id", "machine_id", "timestamp", "event_type",
    "category", "severity", "actor", "software", "details", "result",
]

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp; returns aware datetime or None."""
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def new_event(machine_id, event_type, severity="info", actor=None, software=None,
              details=None, result=None, timestamp=None, event_id=None) -> dict:
    """Build a schema-valid event envelope (used by simulator and console)."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown event_type {event_type!r}")
    ev = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id or str(uuid.uuid4()),
        "machine_id": machine_id,
        "timestamp": timestamp or utc_now_iso(),
        "event_type": event_type,
        "category": EVENT_TYPES[event_type],
        "severity": severity,
        "actor": actor or {"type": "service", "id": "machine-sim", "auth_method": "none"},
        "details": details or {},
    }
    if software is not None:
        ev["software"] = software
    if result is not None:
        ev["result"] = result
    return ev


def validate_event(ev) -> list:
    """Return a list of validation errors (empty list == valid)."""
    errors = []
    if not isinstance(ev, dict):
        return ["event is not a JSON object"]
    if ev.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION!r}")
    eid = ev.get("event_id")
    if not isinstance(eid, str) or not _UUID_RE.match(eid):
        errors.append("event_id must be a UUID string")
    if not isinstance(ev.get("machine_id"), str) or not ev.get("machine_id"):
        errors.append("machine_id must be a non-empty string")
    if parse_timestamp(ev.get("timestamp")) is None:
        errors.append("timestamp must be an ISO-8601 timestamp")
    et = ev.get("event_type")
    if et not in EVENT_TYPES:
        errors.append(f"unknown event_type {et!r}")
    elif ev.get("category") != EVENT_TYPES[et]:
        errors.append(f"category must be {EVENT_TYPES[et]!r} for event_type {et!r}")
    if ev.get("severity") not in SEVERITIES:
        errors.append("severity must be one of info|warning|critical")
    actor = ev.get("actor")
    if (not isinstance(actor, dict) or actor.get("type") not in ACTOR_TYPES
            or not isinstance(actor.get("id"), str) or not actor.get("id")):
        errors.append("actor must be {type: user|service|unknown, id: non-empty string}")
    if not isinstance(ev.get("details"), dict):
        errors.append("details must be an object")
    if isinstance(et, str) and et.startswith("intervention."):
        if ev.get("result") not in RESULTS:
            errors.append("intervention events require result success|failure|denied")
        if et in SOFTWARE_EVENT_TYPES:
            sw = ev.get("software")
            if not isinstance(sw, dict):
                errors.append(f"{et} requires a software object")
            else:
                for key in ("component", "version_to", "hash_sha256"):
                    if not isinstance(sw.get(key), str) or not sw.get(key):
                        errors.append(f"software.{key} must be a non-empty string")
                h = sw.get("hash_sha256")
                if isinstance(h, str) and not _HEX64_RE.match(h):
                    errors.append("software.hash_sha256 must be 64 hex characters")
    return errors


def canonicalize(obj) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def event_hash(ev) -> str:
    """SHA-256 over the canonical form of the event envelope."""
    return sha256_hex(canonicalize(ev))


def envelope_of(flat_line: dict) -> dict:
    """Reconstruct the event envelope from a flat stored line.

    Stored lines (written by event-router into classified/*.jsonl and thus
    into Loki) contain the envelope fields plus platform metadata and
    event_sha256. This helper selects exactly the envelope fields so the
    hash can be recomputed for cross-checks.
    """
    return {k: flat_line[k] for k in ENVELOPE_FIELDS if k in flat_line}


# Fields of a "raw" payload (non-JSON syslog message wrapped for the chain).
RAW_PAYLOAD_FIELDS = [
    "_raw", "msg", "hostname", "programname", "source_ip", "syslog_severity",
    "event_id", "timestamp", "machine_id",
]


def raw_envelope_of(flat_line: dict) -> dict:
    """Reconstruct a raw payload from a flat stored line (for hash checks)."""
    return {k: flat_line[k] for k in RAW_PAYLOAD_FIELDS if k in flat_line}


def make_raw_payload(msg, hostname=None, programname=None, source_ip=None,
                     syslog_severity=None, timereported=None, received_at=None,
                     occurrence_id=None) -> dict:
    """Wrap a non-JSON syslog message as a chain-able raw payload.

    event_id is deterministic (UUIDv5 over the payload fields including
    timestamp and optional occurrence_id) so retries after a lost response
    remain idempotent while repeated occurrences of the same message at
    different times or file offsets get distinct IDs.
    """
    ts = timereported or received_at or utc_now_iso()
    core = {
        "_raw": True,
        "msg": msg or "",
        "hostname": hostname,
        "programname": programname,
        "source_ip": source_ip,
        "syslog_severity": syslog_severity,
        "timestamp": ts,
    }
    id_input = dict(core)
    if occurrence_id is not None:
        id_input["_occurrence_id"] = str(occurrence_id)
    digest = event_hash(id_input)
    payload = dict(core)
    payload["event_id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, "mlp-raw-" + digest))
    payload["machine_id"] = hostname or "unknown"
    return payload
