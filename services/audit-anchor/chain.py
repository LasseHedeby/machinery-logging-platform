"""Tamper-evident hash chain store with Ed25519-signed anchors.

Storage layout (all append-only JSONL):
  <data_dir>/chain.jsonl    one record per ingested event
  <data_dir>/anchors.jsonl  one signed anchor per sealing interval
  <keys_dir>/audit_ed25519_private.pem  (0600, auto-generated on first start)
  <keys_dir>/audit_ed25519_public.pem

Record:  {seq, machine_id, event_id, event_timestamp, ingested_at,
          event_sha256, prev_record_hash, record_hash, event, platform}
Anchor:  {anchor_seq, created_at, first_seq, last_seq, chain_head,
          record_count, key_id, signature}
"""
import base64
import csv
import io
import json
import os
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common import event_schema as es

GENESIS_HASH = "0" * 64
CHAIN_FILE = "chain.jsonl"
ANCHORS_FILE = "anchors.jsonl"
PRIV_FILE = "audit_ed25519_private.pem"
PUB_FILE = "audit_ed25519_public.pem"

CORE_FIELDS = ("seq", "machine_id", "event_id", "event_timestamp",
               "ingested_at", "event_sha256", "prev_record_hash")
ANCHOR_FIELDS = ("anchor_seq", "created_at", "first_seq", "last_seq",
                 "chain_head", "record_count", "key_id")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


class ChainStore:
    def __init__(self, data_dir, keys_dir, create_keys=True):
        self._lock = threading.RLock()
        self.data_dir = data_dir
        self.keys_dir = keys_dir
        os.makedirs(data_dir, exist_ok=True)
        os.makedirs(keys_dir, exist_ok=True)
        self.chain_path = os.path.join(data_dir, CHAIN_FILE)
        self.anchors_path = os.path.join(data_dir, ANCHORS_FILE)
        self._priv, self._pub, self.key_id = self._load_or_create_keys(create_keys)
        self.records = self._read_jsonl(self.chain_path)
        self.anchors = self._read_jsonl(self.anchors_path)
        self._event_index = {r.get("event_id"): r for r in self.records
                             if isinstance(r, dict) and r.get("event_id")}

    # ------------------------------------------------------------------ keys
    def _load_or_create_keys(self, create):
        priv_path = os.path.join(self.keys_dir, PRIV_FILE)
        pub_path = os.path.join(self.keys_dir, PUB_FILE)
        priv = pub = None
        if os.path.exists(priv_path) and os.path.exists(pub_path):
            with open(priv_path, "rb") as f:
                priv = serialization.load_pem_private_key(f.read(), password=None)
            with open(pub_path, "rb") as f:
                pub = serialization.load_pem_public_key(f.read())
        elif create:
            priv = Ed25519PrivateKey.generate()
            pub = priv.public_key()
            priv_bytes = priv.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
            fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(priv_bytes)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(priv_path, 0o600)
            with open(pub_path, "wb") as f:
                f.write(pub.public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo))
        key_id = None
        if pub is not None:
            der = pub.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)
            key_id = es.sha256_hex(der)[:16]
        return priv, pub, key_id

    def public_key_pem(self):
        if self._pub is None:
            return None
        return self._pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")

    # -------------------------------------------------------------------- io
    @staticmethod
    def _read_jsonl(path):
        out = []
        if not os.path.exists(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    out.append({"_parse_error": line[:200]})
        return out

    @staticmethod
    def _append_jsonl(path, obj):
        with open(path, "ab") as f:
            f.write(es.canonicalize(obj) + b"\n")
            f.flush()
            os.fsync(f.fileno())

    # ----------------------------------------------------------------- chain
    def append_event(self, event, platform=None):
        """Append an event to the chain; idempotent on event_id.

        Returns (record, created)."""
        if not isinstance(event, dict) or not event.get("event_id"):
            raise ValueError("event must be an object with event_id")
        eid = event["event_id"]
        with self._lock:
            if eid in self._event_index:
                return self._event_index[eid], False
            prev = self.records[-1]["record_hash"] if self.records else GENESIS_HASH
            core = {
                "seq": (self.records[-1]["seq"] + 1) if self.records else 1,
                "machine_id": event.get("machine_id", ""),
                "event_id": eid,
                "event_timestamp": event.get("timestamp", ""),
                "ingested_at": es.utc_now_iso(),
                "event_sha256": es.event_hash(event),
                "prev_record_hash": prev,
            }
            record = dict(core)
            record["record_hash"] = es.sha256_hex(es.canonicalize(core))
            record["event"] = event
            record["platform"] = platform or {}
            self._append_jsonl(self.chain_path, record)
            self.records.append(record)
            self._event_index[eid] = record
            return record, True

    def create_anchor(self):
        """Seal the current chain head into a signed anchor. None if nothing new."""
        with self._lock:
            if not self.records:
                return None
            last_seq = self.records[-1]["seq"]
            if self.anchors and self.anchors[-1].get("last_seq", 0) >= last_seq:
                return None
            if self._priv is None:
                raise RuntimeError("no private key available for anchoring")
            first_seq = (self.anchors[-1]["last_seq"] + 1) if self.anchors else self.records[0]["seq"]
            core = {
                "anchor_seq": (self.anchors[-1]["anchor_seq"] + 1) if self.anchors else 1,
                "created_at": es.utc_now_iso(),
                "first_seq": first_seq,
                "last_seq": last_seq,
                "chain_head": self.records[-1]["record_hash"],
                "record_count": len(self.records),
                "key_id": self.key_id,
            }
            anchor = dict(core)
            anchor["signature"] = _b64(self._priv.sign(es.canonicalize(core)))
            self._append_jsonl(self.anchors_path, anchor)
            self.anchors.append(anchor)
            return anchor

    # ----------------------------------------------------------- verification
    def verify(self) -> dict:
        """Recompute everything from DISK (detects external tampering)."""
        with self._lock:
            records = self._read_jsonl(self.chain_path)
            anchors = self._read_jsonl(self.anchors_path)
        errors = []
        recomputed = {}
        prev = GENESIS_HASH
        expected_seq = 1
        for i, rec in enumerate(records):
            if not isinstance(rec, dict) or "_parse_error" in rec:
                errors.append(f"chain line {i + 1}: unparseable")
                continue
            core = {k: rec.get(k) for k in CORE_FIELDS}
            if rec.get("seq") != expected_seq:
                errors.append(f"record line {i + 1}: seq {rec.get('seq')} != expected {expected_seq}")
            if rec.get("prev_record_hash") != prev:
                errors.append(f"record seq={rec.get('seq')}: prev_record_hash mismatch (chain break)")
            rh = es.sha256_hex(es.canonicalize(core))
            if rh != rec.get("record_hash"):
                errors.append(f"record seq={rec.get('seq')}: record_hash mismatch (tampered fields)")
            ev = rec.get("event")
            if isinstance(ev, dict):
                if es.event_hash(ev) != rec.get("event_sha256"):
                    errors.append(f"record seq={rec.get('seq')}: event_sha256 mismatch (tampered event payload)")
            else:
                errors.append(f"record seq={rec.get('seq')}: missing event payload")
            recomputed[rec.get("seq")] = rh
            prev = rh
            expected_seq += 1
        last_anchor_seq = 0
        prev_last_seq = 0
        for j, anc in enumerate(anchors):
            if not isinstance(anc, dict) or "_parse_error" in anc:
                errors.append(f"anchor line {j + 1}: unparseable")
                continue
            core = {k: anc.get(k) for k in ANCHOR_FIELDS}
            sig = anc.get("signature")
            if self._pub is None:
                errors.append(f"anchor line {j + 1}: no public key available")
            elif not sig:
                errors.append(f"anchor seq={anc.get('anchor_seq')}: missing signature")
            else:
                try:
                    self._pub.verify(_unb64(sig), es.canonicalize(core))
                except Exception:
                    errors.append(f"anchor seq={anc.get('anchor_seq')}: INVALID signature")
            aseq = anc.get("anchor_seq")
            if not isinstance(aseq, int) or aseq != last_anchor_seq + 1:
                errors.append(f"anchor line {j + 1}: anchor_seq not monotonic")
            else:
                last_anchor_seq = aseq
            if self.key_id and anc.get("key_id") != self.key_id:
                errors.append(f"anchor seq={aseq}: key_id mismatch")
            anc_last_seq = anc.get("last_seq")
            if not isinstance(anc_last_seq, int) or anc_last_seq <= prev_last_seq:
                errors.append(f"anchor seq={aseq}: last_seq not strictly increasing")
            else:
                prev_last_seq = anc_last_seq
            head_at = recomputed.get(anc_last_seq)
            if head_at is None:
                errors.append(f"anchor seq={aseq}: last_seq {anc_last_seq} beyond chain (rollback?)")
            elif head_at != anc.get("chain_head"):
                errors.append(f"anchor seq={aseq}: chain_head mismatch (tampering or rollback)")
        last_seq = max(recomputed) if recomputed else 0
        return {
            "valid": not errors,
            "records": len(records),
            "anchors": len(anchors),
            "errors": errors,
            "chain_head": recomputed.get(last_seq),
            "last_seq": last_seq,
            "key_id": self.key_id,
            "verified_at": es.utc_now_iso(),
        }

    # ----------------------------------------------------------------- export
    def export(self, machine_id=None, frm=None, to=None, fmt="json"):
        frm_dt = es.parse_timestamp(frm) if frm else None
        to_dt = es.parse_timestamp(to) if to else None
        with self._lock:
            snapshot = list(self.records)
        rows = []
        for rec in snapshot:
            if not isinstance(rec, dict) or "_parse_error" in rec:
                continue
            if machine_id and rec.get("machine_id") != machine_id:
                continue
            ts = es.parse_timestamp(rec.get("event_timestamp"))
            if frm_dt and (ts is None or ts < frm_dt):
                continue
            if to_dt and (ts is None or ts > to_dt):
                continue
            rows.append(rec)
        if fmt == "csv":
            buf = io.StringIO()
            cols = ["seq", "machine_id", "event_id", "event_timestamp", "ingested_at",
                    "event_type", "category", "severity", "actor_type", "actor_id",
                    "software_component", "software_version_from", "software_version_to",
                    "software_hash_sha256", "result", "classification", "matched_rule_id",
                    "event_sha256", "record_hash", "details_json"]
            writer = csv.DictWriter(buf, fieldnames=cols)
            writer.writeheader()
            for rec in rows:
                ev = rec.get("event") or {}
                plat = rec.get("platform") or {}
                sw = ev.get("software") or {}
                actor = ev.get("actor") or {}
                is_raw = ev.get("_raw") is True
                writer.writerow({
                    "seq": rec.get("seq"), "machine_id": rec.get("machine_id"),
                    "event_id": rec.get("event_id"),
                    "event_timestamp": rec.get("event_timestamp"),
                    "ingested_at": rec.get("ingested_at"),
                    "event_type": ev.get("event_type") or ("(raw syslog)" if is_raw else None),
                    "category": ev.get("category") or ("raw" if is_raw else None),
                    "severity": ev.get("severity"), "actor_type": actor.get("type"),
                    "actor_id": actor.get("id"), "software_component": sw.get("component"),
                    "software_version_from": sw.get("version_from"),
                    "software_version_to": sw.get("version_to"),
                    "software_hash_sha256": sw.get("hash_sha256"),
                    "result": ev.get("result"),
                    "classification": plat.get("classification"),
                    "matched_rule_id": plat.get("matched_rule_id"),
                    "event_sha256": rec.get("event_sha256"),
                    "record_hash": rec.get("record_hash"),
                    "details_json": json.dumps(ev.get("details") or {}, sort_keys=True),
                })
            return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8"
        payload = {
            "export_format": "mlp-intervention-log/1.0",
            "exported_at": es.utc_now_iso(),
            "filters": {"machine_id": machine_id, "from": frm, "to": to},
            "record_count": len(rows),
            "records": rows,
        }
        return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"), "application/json"

    # ------------------------------------------------------------------ stats
    def anchors_snapshot(self) -> list:
        with self._lock:
            return list(self.anchors)

    def stats(self) -> dict:
        with self._lock:
            return {
                "records": len(self.records),
                "anchors": len(self.anchors),
                "chain_head": self.records[-1]["record_hash"] if self.records else None,
                "last_seq": self.records[-1]["seq"] if self.records else 0,
                "last_anchor": self.anchors[-1] if self.anchors else None,
                "key_id": self.key_id,
            }
