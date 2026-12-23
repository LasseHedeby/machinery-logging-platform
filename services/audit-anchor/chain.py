"""Tamper-evident hash chain store with Ed25519-signed anchors.

Storage layout (all append-only JSONL + rebuildable SQLite index):
  <data_dir>/chain.jsonl       one record per ingested event (source of truth)
  <data_dir>/chain_index.db    rebuildable SQLite index for O(1) dedup & export
  <data_dir>/anchors.jsonl     one signed anchor per sealing interval
  <data_dir>/witnesses.jsonl   optional external witness proofs (webhook / RFC3161)
  <keys_dir>/audit_ed25519_private.pem  (0600, auto-generated on first start)
  <keys_dir>/audit_ed25519_public.pem

Record:  {seq, machine_id, event_id, event_timestamp, ingested_at,
          event_sha256, prev_record_hash, record_hash, event, platform}
Anchor:  {anchor_seq, created_at, first_seq, last_seq, chain_head,
          record_count, key_id, signature}
"""
import base64
import csv
import hashlib
import io
import json
import os
import sqlite3
import threading
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common import event_schema as es

GENESIS_HASH = "0" * 64
CHAIN_FILE = "chain.jsonl"
INDEX_FILE = "chain_index.db"
ANCHORS_FILE = "anchors.jsonl"
WITNESSES_FILE = "witnesses.jsonl"
PRIV_FILE = "audit_ed25519_private.pem"
PUB_FILE = "audit_ed25519_public.pem"

CORE_FIELDS = ("seq", "machine_id", "event_id", "event_timestamp",
               "ingested_at", "event_sha256", "prev_record_hash")
ANCHOR_FIELDS = ("anchor_seq", "created_at", "first_seq", "last_seq",
                 "chain_head", "record_count", "key_id")

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _csv_safe(val):
    """Neutralize spreadsheet formula injection in CSV exports."""
    if val is None:
        return ""
    s = str(val)
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


OFFLINE_VERIFIER_SCRIPT = '''#!/usr/bin/env python3
"""Standalone offline verifier for an MLP Authority Evidence Bundle.

Requires only Python 3 and `cryptography` (`pip install cryptography`).
Run from the extracted bundle directory:
    python3 verify_offline.py
"""
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization

GENESIS_HASH = "0" * 64
CORE_FIELDS = ("seq", "machine_id", "event_id", "event_timestamp",
               "ingested_at", "event_sha256", "prev_record_hash")
ANCHOR_FIELDS = ("anchor_seq", "created_at", "first_seq", "last_seq",
                 "chain_head", "record_count", "key_id")


def canonicalize(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def verify_manifest(base_dir: str) -> list:
    errors = []
    mpath = os.path.join(base_dir, "MANIFEST.sha256")
    if not os.path.exists(mpath):
        return ["MANIFEST.sha256 missing"]
    with open(mpath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            expected, _, fname = line.partition("  ")
            fpath = os.path.join(base_dir, fname)
            if not os.path.exists(fpath):
                errors.append(f"manifest file missing: {fname}")
                continue
            h = hashlib.sha256()
            with open(fpath, "rb") as bf:
                for chunk in iter(lambda: bf.read(65536), b""):
                    h.update(chunk)
            if h.hexdigest() != expected:
                errors.append(f"manifest checksum mismatch: {fname}")
    return errors


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    errors = verify_manifest(base)
    pub_path = os.path.join(base, "audit_ed25519_public.pem")
    pub = None
    key_id = None
    if os.path.exists(pub_path):
        with open(pub_path, "rb") as f:
            pub = serialization.load_pem_public_key(f.read())
        der = pub.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo)
        key_id = sha256_hex(der)[:16]
    else:
        errors.append("audit_ed25519_public.pem missing")

    recomputed = {}
    prev = GENESIS_HASH
    expected_seq = 1
    chain_path = os.path.join(base, "chain.jsonl")
    records_count = 0
    if os.path.exists(chain_path):
        with open(chain_path, "r", encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                records_count += 1
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    errors.append(f"chain line {i}: unparseable")
                    continue
                if rec.get("seq") != expected_seq:
                    errors.append(f"record line {i}: seq {rec.get('seq')} != expected {expected_seq}")
                if rec.get("prev_record_hash") != prev:
                    errors.append(f"record seq={rec.get('seq')}: prev_record_hash mismatch")
                core = {k: rec.get(k) for k in CORE_FIELDS}
                rh = sha256_hex(canonicalize(core))
                if rh != rec.get("record_hash"):
                    errors.append(f"record seq={rec.get('seq')}: record_hash mismatch")
                ev = rec.get("event")
                if not isinstance(ev, dict) or sha256_hex(canonicalize(ev)) != rec.get("event_sha256"):
                    errors.append(f"record seq={rec.get('seq')}: event_sha256 mismatch")
                recomputed[rec.get("seq")] = rh
                prev = rh
                expected_seq += 1

    anchors_count = 0
    anchors_path = os.path.join(base, "anchors.jsonl")
    if os.path.exists(anchors_path):
        last_aseq = 0
        with open(anchors_path, "r", encoding="utf-8") as f:
            for j, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                anchors_count += 1
                anc = json.loads(line)
                core = {k: anc.get(k) for k in ANCHOR_FIELDS}
                if pub is None or not anc.get("signature"):
                    errors.append(f"anchor line {j}: missing key or signature")
                else:
                    try:
                        pub.verify(base64.b64decode(anc["signature"]), canonicalize(core))
                    except Exception:
                        errors.append(f"anchor seq={anc.get('anchor_seq')}: INVALID signature")
                if anc.get("anchor_seq") != last_aseq + 1:
                    errors.append(f"anchor line {j}: anchor_seq not monotonic")
                else:
                    last_aseq = anc["anchor_seq"]
                if key_id and anc.get("key_id") != key_id:
                    errors.append(f"anchor seq={anc.get('anchor_seq')}: key_id mismatch")
                if recomputed.get(anc.get("last_seq")) != anc.get("chain_head"):
                    errors.append(f"anchor seq={anc.get('anchor_seq')}: chain_head mismatch")

    print(f"Records verified : {records_count}")
    print(f"Anchors verified : {anchors_count}")
    print(f"Key ID           : {key_id}")
    if not errors:
        print("RESULT           : VALID")
        sys.exit(0)
    print("RESULT           : INVALID")
    for e in errors[:50]:
        print(f"  - {e}")
    sys.exit(1)


if __name__ == "__main__":
    main()
'''


class ChainStore:
    def __init__(self, data_dir, keys_dir, create_keys=True):
        self._lock = threading.RLock()
        self.data_dir = data_dir
        self.keys_dir = keys_dir
        os.makedirs(data_dir, exist_ok=True)
        os.makedirs(keys_dir, exist_ok=True)
        self.chain_path = os.path.join(data_dir, CHAIN_FILE)
        self.index_path = os.path.join(data_dir, INDEX_FILE)
        self.anchors_path = os.path.join(data_dir, ANCHORS_FILE)
        self._priv, self._pub, self.key_id = self._load_or_create_keys(create_keys)
        self.anchors = self._read_jsonl(self.anchors_path)
        self._record_count = 0
        self._first_seq = 0
        self._last_seq = 0
        self._chain_head = None
        self._init_index()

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

    # ----------------------------------------------------------------- index
    def _index_conn(self):
        conn = sqlite3.connect(self.index_path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_index(self):
        with self._index_conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS chain_index (
                    seq INTEGER PRIMARY KEY,
                    event_id TEXT UNIQUE NOT NULL,
                    machine_id TEXT NOT NULL,
                    event_timestamp TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    file_offset INTEGER NOT NULL,
                    file_length INTEGER NOT NULL
                )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_machine ON chain_index(machine_id)")
            conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
            chain_size = os.path.getsize(self.chain_path) if os.path.exists(self.chain_path) else 0
            row = conn.execute("SELECT v FROM meta WHERE k='indexed_bytes'").fetchone()
            indexed_bytes = int(row["v"]) if row else -1
            if indexed_bytes != chain_size:
                self._rebuild_index_locked(conn)
            self._refresh_head_from_index(conn)

    def _rebuild_index_locked(self, conn):
        conn.execute("DELETE FROM chain_index")
        size = 0
        if os.path.exists(self.chain_path):
            with open(self.chain_path, "rb") as f:
                while True:
                    offset = f.tell()
                    raw = f.readline()
                    if not raw:
                        break
                    size = f.tell()
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if isinstance(rec, dict) and rec.get("seq") and rec.get("event_id"):
                        conn.execute(
                            "INSERT OR REPLACE INTO chain_index "
                            "(seq, event_id, machine_id, event_timestamp, record_hash, file_offset, file_length) "
                            "VALUES (?,?,?,?,?,?,?)",
                            (rec["seq"], rec["event_id"], rec.get("machine_id", ""),
                             rec.get("event_timestamp", ""), rec.get("record_hash", ""),
                             offset, len(raw)),
                        )
        conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('indexed_bytes', ?)", (str(size),))

    def _refresh_head_from_index(self, conn):
        cnt = conn.execute("SELECT COUNT(*) c, MIN(seq) mn, MAX(seq) mx FROM chain_index").fetchone()
        self._record_count = cnt["c"] or 0
        self._first_seq = cnt["mn"] or 0
        self._last_seq = cnt["mx"] or 0
        if self._last_seq:
            row = conn.execute("SELECT record_hash FROM chain_index WHERE seq=?", (self._last_seq,)).fetchone()
            self._chain_head = row["record_hash"] if row else None
        else:
            self._chain_head = None

    def _read_record_at(self, offset: int, length: int):
        with open(self.chain_path, "rb") as f:
            f.seek(offset)
            raw = f.read(length)
        return json.loads(raw.decode("utf-8"))

    @property
    def records(self) -> list:
        """On-demand list of all chain records (kept for compatibility/tests)."""
        with self._lock:
            return self._read_jsonl(self.chain_path)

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
    def _append_jsonl(path, obj) -> tuple:
        line = es.canonicalize(obj) + b"\n"
        with open(path, "ab") as f:
            offset = f.tell()
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
            end_size = f.tell()
        return offset, len(line), end_size

    # ----------------------------------------------------------------- chain
    def append_event(self, event, platform=None):
        """Append an event to the chain; idempotent on event_id.

        Returns (record, created)."""
        if not isinstance(event, dict) or not event.get("event_id"):
            raise ValueError("event must be an object with event_id")
        eid = event["event_id"]
        with self._lock:
            with self._index_conn() as conn:
                existing = conn.execute(
                    "SELECT file_offset, file_length FROM chain_index WHERE event_id=?", (eid,)
                ).fetchone()
                if existing:
                    return self._read_record_at(existing["file_offset"], existing["file_length"]), False
                prev = self._chain_head if self._record_count else GENESIS_HASH
                seq = (self._last_seq + 1) if self._record_count else 1
                core = {
                    "seq": seq,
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
                offset, length, end_size = self._append_jsonl(self.chain_path, record)
                conn.execute(
                    "INSERT INTO chain_index "
                    "(seq, event_id, machine_id, event_timestamp, record_hash, file_offset, file_length) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (seq, eid, core["machine_id"], core["event_timestamp"],
                     record["record_hash"], offset, length),
                )
                conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('indexed_bytes', ?)", (str(end_size),))
                self._record_count += 1
                if self._first_seq == 0:
                    self._first_seq = seq
                self._last_seq = seq
                self._chain_head = record["record_hash"]
                return record, True

    def create_anchor(self):
        """Seal the current chain head into a signed anchor. None if nothing new."""
        with self._lock:
            if not self._record_count:
                return None
            last_seq = self._last_seq
            if self.anchors and self.anchors[-1].get("last_seq", 0) >= last_seq:
                return None
            if self._priv is None:
                raise RuntimeError("no private key available for anchoring")
            first_seq = (self.anchors[-1]["last_seq"] + 1) if self.anchors else self._first_seq
            core = {
                "anchor_seq": (self.anchors[-1]["anchor_seq"] + 1) if self.anchors else 1,
                "created_at": es.utc_now_iso(),
                "first_seq": first_seq,
                "last_seq": last_seq,
                "chain_head": self._chain_head,
                "record_count": self._record_count,
                "key_id": self.key_id,
            }
            anchor = dict(core)
            anchor["signature"] = _b64(self._priv.sign(es.canonicalize(core)))
            self._append_jsonl(self.anchors_path, anchor)
            self.anchors.append(anchor)
            return anchor

    # ----------------------------------------------------------- verification
    def verify(self) -> dict:
        """Stream and recompute everything from DISK (O(1) RAM for payloads)."""
        errors = []
        recomputed = {}
        prev = GENESIS_HASH
        expected_seq = 1
        record_count = 0
        with self._lock:
            if os.path.exists(self.chain_path):
                with open(self.chain_path, "r", encoding="utf-8") as f:
                    for line_no, raw in enumerate(f, 1):
                        raw = raw.strip()
                        if not raw:
                            continue
                        record_count += 1
                        try:
                            rec = json.loads(raw)
                        except json.JSONDecodeError:
                            errors.append(f"chain line {line_no}: unparseable")
                            continue
                        if not isinstance(rec, dict):
                            errors.append(f"chain line {line_no}: unparseable")
                            continue
                        core = {k: rec.get(k) for k in CORE_FIELDS}
                        if rec.get("seq") != expected_seq:
                            errors.append(f"record line {line_no}: seq {rec.get('seq')} != expected {expected_seq}")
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
            anchors = self._read_jsonl(self.anchors_path)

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
            "records": record_count,
            "anchors": len(anchors),
            "errors": errors,
            "chain_head": recomputed.get(last_seq),
            "last_seq": last_seq,
            "key_id": self.key_id,
            "verified_at": es.utc_now_iso(),
        }

    # ----------------------------------------------------------------- export
    def _select_records(self, machine_id=None, frm=None, to=None) -> list:
        frm_dt = es.parse_timestamp(frm) if frm else None
        to_dt = es.parse_timestamp(to) if to else None
        rows = []
        with self._lock:
            if not os.path.exists(self.chain_path):
                return rows
            with self._index_conn() as conn:
                if machine_id:
                    cur = conn.execute(
                        "SELECT event_timestamp, file_offset, file_length FROM chain_index "
                        "WHERE machine_id=? ORDER BY seq", (machine_id,)
                    )
                else:
                    cur = conn.execute(
                        "SELECT event_timestamp, file_offset, file_length FROM chain_index ORDER BY seq"
                    )
                candidates = cur.fetchall()
            with open(self.chain_path, "rb") as f:
                for row in candidates:
                    if frm_dt or to_dt:
                        ts = es.parse_timestamp(row["event_timestamp"])
                        if frm_dt and (ts is None or ts < frm_dt):
                            continue
                        if to_dt and (ts is None or ts > to_dt):
                            continue
                    f.seek(row["file_offset"])
                    raw = f.read(row["file_length"])
                    try:
                        rows.append(json.loads(raw.decode("utf-8")))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
        return rows

    def export(self, machine_id=None, frm=None, to=None, fmt="json"):
        rows = self._select_records(machine_id=machine_id, frm=frm, to=to)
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
                    "seq": rec.get("seq"),
                    "machine_id": _csv_safe(rec.get("machine_id")),
                    "event_id": _csv_safe(rec.get("event_id")),
                    "event_timestamp": _csv_safe(rec.get("event_timestamp")),
                    "ingested_at": _csv_safe(rec.get("ingested_at")),
                    "event_type": _csv_safe(ev.get("event_type") or ("(raw syslog)" if is_raw else None)),
                    "category": _csv_safe(ev.get("category") or ("raw" if is_raw else None)),
                    "severity": _csv_safe(ev.get("severity")),
                    "actor_type": _csv_safe(actor.get("type")),
                    "actor_id": _csv_safe(actor.get("id")),
                    "software_component": _csv_safe(sw.get("component")),
                    "software_version_from": _csv_safe(sw.get("version_from")),
                    "software_version_to": _csv_safe(sw.get("version_to")),
                    "software_hash_sha256": _csv_safe(sw.get("hash_sha256")),
                    "result": _csv_safe(ev.get("result")),
                    "classification": _csv_safe(plat.get("classification")),
                    "matched_rule_id": _csv_safe(plat.get("matched_rule_id")),
                    "event_sha256": _csv_safe(rec.get("event_sha256")),
                    "record_hash": _csv_safe(rec.get("record_hash")),
                    "details_json": _csv_safe(json.dumps(ev.get("details") or {}, sort_keys=True)),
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

    def export_evidence_bundle(self, machine_id=None, frm=None, to=None, policy_text=None) -> bytes:
        """Build a self-contained Authority Evidence Bundle (.zip) for offline verification."""
        json_bytes, _ = self.export(machine_id=machine_id, frm=frm, to=to, fmt="json")
        csv_bytes, _ = self.export(machine_id=machine_id, frm=frm, to=to, fmt="csv")
        files = {
            "intervention-log.json": json_bytes,
            "intervention-log.csv": csv_bytes,
            "verify_offline.py": OFFLINE_VERIFIER_SCRIPT.encode("utf-8"),
        }
        with self._lock:
            files["chain.jsonl"] = open(self.chain_path, "rb").read() if os.path.exists(self.chain_path) else b""
            files["anchors.jsonl"] = open(self.anchors_path, "rb").read() if os.path.exists(self.anchors_path) else b""
            witness_path = os.path.join(self.data_dir, WITNESSES_FILE)
            if os.path.exists(witness_path):
                files["witnesses.jsonl"] = open(witness_path, "rb").read()
            pem = self.public_key_pem()
            if pem:
                files["audit_ed25519_public.pem"] = pem.encode("ascii")
        if policy_text:
            files["policy.yaml"] = policy_text.encode("utf-8") if isinstance(policy_text, str) else policy_text
        readme = (
            "Machinery Logging Platform — Authority Evidence Bundle\n"
            "======================================================\n\n"
            f"Exported at : {es.utc_now_iso()}\n"
            f"Key ID      : {self.key_id}\n"
            f"Filters     : machine_id={machine_id or '*'}, from={frm or '*'}, to={to or '*'}\n\n"
            "Contents:\n"
            "  - intervention-log.json     Filtered intervention log (mlp-intervention-log/1.0)\n"
            "  - intervention-log.csv      Spreadsheet-safe CSV read-out\n"
            "  - chain.jsonl               Full append-only SHA-256 hash chain\n"
            "  - anchors.jsonl             Ed25519-signed chain head anchors\n"
            "  - audit_ed25519_public.pem  Public key for anchor signature verification\n"
            "  - policy.yaml               Active classification policy (if included)\n"
            "  - witnesses.jsonl           External anchor witness proofs (if configured)\n"
            "  - verify_offline.py         Standalone verifier script\n"
            "  - MANIFEST.sha256           SHA-256 checksums for all files in this bundle\n\n"
            "Offline verification (requires Python 3 + cryptography):\n"
            "  unzip evidence-bundle.zip -d bundle && cd bundle && python3 verify_offline.py\n"
        ).encode("utf-8")
        files["README.txt"] = readme
        manifest_lines = [
            f"{hashlib.sha256(content).hexdigest()}  {name}"
            for name, content in sorted(files.items())
        ]
        files["MANIFEST.sha256"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, content in sorted(files.items()):
                zf.writestr(name, content)
        return buf.getvalue()

    # ------------------------------------------------------------------ stats
    def anchors_snapshot(self) -> list:
        with self._lock:
            return list(self.anchors)

    def storage_stats(self) -> dict:
        with self._lock:
            chain_bytes = os.path.getsize(self.chain_path) if os.path.exists(self.chain_path) else 0
            anchors_bytes = os.path.getsize(self.anchors_path) if os.path.exists(self.anchors_path) else 0
            with self._index_conn() as conn:
                row = conn.execute(
                    "SELECT MIN(event_timestamp) first_ts, MAX(event_timestamp) last_ts FROM chain_index"
                ).fetchone()
            avg_bytes = round(chain_bytes / self._record_count, 1) if self._record_count else 0.0
            return {
                "records": self._record_count,
                "anchors": len(self.anchors),
                "chain_bytes": chain_bytes,
                "anchors_bytes": anchors_bytes,
                "avg_bytes_per_record": avg_bytes,
                "first_event_timestamp": row["first_ts"] if row else None,
                "last_event_timestamp": row["last_ts"] if row else None,
            }

    def stats(self) -> dict:
        with self._lock:
            return {
                "records": self._record_count,
                "anchors": len(self.anchors),
                "chain_head": self._chain_head,
                "last_seq": self._last_seq,
                "last_anchor": self.anchors[-1] if self.anchors else None,
                "key_id": self.key_id,
            }
