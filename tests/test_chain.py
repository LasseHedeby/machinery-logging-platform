"""Unit tests for services/audit-anchor/chain.py (hash chain + anchors)."""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

SERVICES = os.path.join(os.path.dirname(__file__), "..", "services")
sys.path.insert(0, os.path.abspath(SERVICES))                      # for `common` package
sys.path.insert(0, os.path.abspath(os.path.join(SERVICES, "audit-anchor")))  # for `chain`

import chain as ch  # noqa: E402
import verify as ver  # noqa: E402
import witness as wit  # noqa: E402
from common import event_schema as es  # noqa: E402


def make_event(i, machine="press-01"):
    return es.new_event(
        machine_id=machine,
        event_type="intervention.parameter_change",
        actor={"type": "user", "id": f"tech-{i}", "auth_method": "hmi-pin"},
        software={"component": "safety-plc", "version_from": "1.2.3",
                  "version_to": "1.2.4", "hash_sha256": "a" * 64},
        details={"parameter": "max_speed", "old": 100, "new": 120, "i": i},
        result="success",
    )


PLATFORM = {"classification": "safety", "matched_rule_id": "R1",
            "platform_received_at": "2027-01-20T10:00:00.000Z"}


class ChainTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = os.path.join(self.tmp.name, "data")
        self.keys = os.path.join(self.tmp.name, "keys")
        self.store = ch.ChainStore(self.data, self.keys)

    def tearDown(self):
        self.tmp.cleanup()

    def append_n(self, n):
        for i in range(n):
            self.store.append_event(make_event(i), PLATFORM)

    def rewrite_chain(self, mutate):
        """Read chain.jsonl, mutate records, write back (simulates tampering)."""
        path = self.store.chain_path
        with open(path, encoding="utf-8") as f:
            records = [json.loads(l) for l in f if l.strip()]
        mutate(records)
        with open(path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")


class TestAppendAndVerify(ChainTestBase):
    def test_empty_chain_is_valid(self):
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 0)

    def test_append_and_verify_valid(self):
        self.append_n(5)
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 5)
        self.assertEqual(report["last_seq"], 5)

    def test_idempotent_on_event_id(self):
        ev = make_event(1)
        _, created1 = self.store.append_event(ev, PLATFORM)
        _, created2 = self.store.append_event(ev, PLATFORM)
        self.assertTrue(created1)
        self.assertFalse(created2)
        self.assertEqual(len(self.store.records), 1)

    def test_seq_and_prev_linkage(self):
        self.append_n(3)
        recs = self.store.records
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3])
        self.assertEqual(recs[0]["prev_record_hash"], ch.GENESIS_HASH)
        self.assertEqual(recs[1]["prev_record_hash"], recs[0]["record_hash"])
        self.assertEqual(recs[2]["prev_record_hash"], recs[1]["record_hash"])

    def test_keys_persisted_and_private_mode(self):
        key_id = self.store.key_id
        priv_path = os.path.join(self.keys, ch.PRIV_FILE)
        mode = stat.S_IMODE(os.stat(priv_path).st_mode)
        self.assertEqual(mode, 0o600)
        store2 = ch.ChainStore(self.data, self.keys)
        self.assertEqual(store2.key_id, key_id)
        self.assertIsNotNone(store2.public_key_pem())


class TestTamperDetection(ChainTestBase):
    def test_tampered_event_payload_detected(self):
        self.append_n(3)
        self.store.create_anchor()

        def mutate(records):
            records[1]["event"]["details"]["new"] = 999  # change payload only
        self.rewrite_chain(mutate)
        report = self.store.verify()
        self.assertFalse(report["valid"])
        self.assertTrue(any("event_sha256 mismatch" in e for e in report["errors"]), report["errors"])

    def test_tampered_record_field_detected(self):
        self.append_n(3)

        def mutate(records):
            records[0]["machine_id"] = "evil-machine"
        self.rewrite_chain(mutate)
        report = self.store.verify()
        self.assertFalse(report["valid"])
        self.assertTrue(any("record_hash mismatch" in e for e in report["errors"]), report["errors"])

    def test_deleted_record_breaks_chain(self):
        self.append_n(4)

        def mutate(records):
            del records[1]  # delete seq=2
        self.rewrite_chain(mutate)
        report = self.store.verify()
        self.assertFalse(report["valid"])
        self.assertTrue(any("prev_record_hash mismatch" in e or "seq" in e for e in report["errors"]),
                        report["errors"])

    def test_forged_anchor_detected(self):
        self.append_n(2)
        self.store.create_anchor()
        # append a forged anchor with an invalid signature
        forged = {"anchor_seq": 2, "created_at": es.utc_now_iso(), "first_seq": 3,
                  "last_seq": 2, "chain_head": self.store.records[-1]["record_hash"],
                  "record_count": 2, "key_id": self.store.key_id,
                  "signature": "AAAA"}
        with open(self.store.anchors_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(forged) + "\n")
        report = self.store.verify()
        self.assertFalse(report["valid"])
        self.assertTrue(any("INVALID signature" in e for e in report["errors"]), report["errors"])

    def test_rollback_detectedVia_anchor(self):
        self.append_n(4)
        self.store.create_anchor()  # anchors last_seq=4
        # attacker truncates the chain to 2 records (rollback)
        def mutate(records):
            del records[2:]
        self.rewrite_chain(mutate)
        report = self.store.verify()
        self.assertFalse(report["valid"])
        self.assertTrue(any("beyond chain" in e or "chain_head mismatch" in e for e in report["errors"]),
                        report["errors"])

    def test_verify_reads_from_disk_not_memory(self):
        self.append_n(2)
        # external modification after the store loaded its memory copy
        def mutate(records):
            records[0]["event"]["severity"] = "critical"
        self.rewrite_chain(mutate)
        report = self.store.verify()  # must see the on-disk change
        self.assertFalse(report["valid"])


class TestAnchors(ChainTestBase):
    def test_anchor_created_and_verified(self):
        self.append_n(3)
        anchor = self.store.create_anchor()
        self.assertIsNotNone(anchor)
        self.assertEqual(anchor["last_seq"], 3)
        self.assertEqual(anchor["chain_head"], self.store.records[-1]["record_hash"])
        self.assertEqual(anchor["key_id"], self.store.key_id)
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["anchors"], 1)

    def test_no_anchor_without_new_records(self):
        self.append_n(2)
        self.store.create_anchor()
        self.assertIsNone(self.store.create_anchor())
        self.append_n(1)
        anchor = self.store.create_anchor()
        self.assertEqual(anchor["anchor_seq"], 2)
        self.assertEqual(anchor["first_seq"], 3)

    def test_multiple_anchors_chain(self):
        self.append_n(2)
        self.store.create_anchor()
        self.append_n(2)
        self.store.create_anchor()
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["anchors"], 2)


class TestRawPayloads(ChainTestBase):
    def test_raw_payload_append_and_verify(self):
        raw = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                  programname="safetyplc", source_ip="192.168.10.50",
                                  timereported="2027-01-20T10:00:00Z")
        self.store.append_event(raw, PLATFORM)
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], 1)

    def test_raw_payload_idempotent(self):
        raw = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                  programname="safetyplc")
        _, c1 = self.store.append_event(raw, PLATFORM)
        _, c2 = self.store.append_event(dict(raw), PLATFORM)  # same deterministic id
        self.assertTrue(c1)
        self.assertFalse(c2)
        self.assertEqual(len(self.store.records), 1)

    def test_raw_payload_tamper_detected(self):
        raw = es.make_raw_payload("E-STOP pressed", hostname="press-01")
        self.store.append_event(raw, PLATFORM)

        def mutate(records):
            records[0]["event"]["msg"] = "E-STOP never happened"
        self.rewrite_chain(mutate)
        report = self.store.verify()
        self.assertFalse(report["valid"])

    def test_raw_export_csv_marks_raw(self):
        raw = es.make_raw_payload("E-STOP pressed", hostname="press-01")
        self.store.append_event(raw, PLATFORM)
        data, _ = self.store.export(fmt="csv")
        self.assertIn("(raw syslog)", data.decode("utf-8"))


class TestExport(ChainTestBase):
    def test_export_json(self):
        self.append_n(3)
        data, ctype = self.store.export(fmt="json")
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(ctype, "application/json")
        self.assertEqual(payload["export_format"], "mlp-intervention-log/1.0")
        self.assertEqual(payload["record_count"], 3)
        self.assertEqual(payload["records"][0]["event"]["machine_id"], "press-01")

    def test_export_csv(self):
        self.append_n(2)
        data, ctype = self.store.export(fmt="csv")
        text = data.decode("utf-8")
        self.assertIn("text/csv", ctype)
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 3)  # header + 2 rows
        self.assertIn("software_hash_sha256", lines[0])
        self.assertIn("record_hash", lines[0])
        self.assertIn("safety", lines[1])  # classification column

    def test_export_filters(self):
        self.store.append_event(make_event(1, machine="press-01"), PLATFORM)
        self.store.append_event(make_event(2, machine="press-02"), PLATFORM)
        data, _ = self.store.export(machine_id="press-02", fmt="json")
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(payload["record_count"], 1)
        self.assertEqual(payload["records"][0]["machine_id"], "press-02")
        data, _ = self.store.export(frm="2999-01-01T00:00:00Z", fmt="json")
        self.assertEqual(json.loads(data.decode())["record_count"], 0)


class TestConcurrencyAndLokiVerify(ChainTestBase):
    def test_concurrent_append_anchor_and_verify(self):
        errors = []
        n_threads = 8
        per_thread = 25

        def worker(tid):
            try:
                for i in range(per_thread):
                    self.store.append_event(make_event(tid * 1000 + i), PLATFORM)
            except Exception as e:
                errors.append(e)

        def anchor_worker():
            try:
                for _ in range(10):
                    self.store.create_anchor()
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
        threads += [threading.Thread(target=anchor_worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        report = self.store.verify()
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["records"], n_threads * per_thread)

    def test_loki_crosscheck_filters_safety_and_validates_timestamps(self):
        ev = make_event(1)
        self.store.append_event(ev, PLATFORM)
        flat = dict(ev)
        flat["event_sha256"] = es.event_hash(ev)
        loki_resp = json.dumps({
            "status": "success",
            "data": {"result": [{"values": [["1700000000000000000", json.dumps(flat)]]}]},
        }).encode("utf-8")

        captured = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return loki_resp

        def fake_urlopen(url, timeout=15):
            captured["url"] = url
            return FakeResp()

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            errs, checked = ver.loki_crosscheck(self.store, "http://loki:3100", 100)
        self.assertEqual(errs, [])
        self.assertEqual(checked, 1)
        self.assertIn("classification%3D%22safety%22", captured["url"])

        # Invalid --from timestamp must return clean error, not AttributeError
        errs, checked = ver.loki_crosscheck(self.store, "http://loki:3100", 100, frm="not-a-date")
        self.assertTrue(any("invalid --from" in e for e in errs), errs)
        self.assertEqual(checked, 0)


class TestEvidenceBundleAndScalableIndex(ChainTestBase):
    def test_csv_formula_injection_neutralized(self):
        ev = es.new_event(
            machine_id="=CMD|' /C calc'!A0",
            event_type="intervention.access",
            actor={"type": "user", "id": "+evil", "auth_method": "hmi"},
            details={"note": "@sum(1,2)"},
            result="denied",
        )
        self.store.append_event(ev, PLATFORM)
        csv_bytes, _ = self.store.export(fmt="csv")
        text = csv_bytes.decode("utf-8")
        self.assertIn("'=CMD|", text)
        self.assertIn("'+evil", text)

    def test_evidence_bundle_zip_and_offline_verifier(self):
        import subprocess
        import zipfile
        self.append_n(3)
        self.store.create_anchor()
        bundle_bytes = self.store.export_evidence_bundle(policy_text="version: '1.0'\n")
        with tempfile.TemporaryDirectory() as out_dir:
            zip_path = os.path.join(out_dir, "bundle.zip")
            with open(zip_path, "wb") as f:
                f.write(bundle_bytes)
            extract_dir = os.path.join(out_dir, "extracted")
            with zipfile.ZipFile(zip_path) as zf:
                names = set(zf.namelist())
                self.assertTrue({"intervention-log.json", "intervention-log.csv", "chain.jsonl",
                                 "anchors.jsonl", "audit_ed25519_public.pem", "policy.yaml",
                                 "verify_offline.py", "MANIFEST.sha256", "README.txt"} <= names)
                zf.extractall(extract_dir)
            r = subprocess.run([sys.executable, os.path.join(extract_dir, "verify_offline.py")],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("VALID", r.stdout)

            # Tamper with intervention-log.csv -> MANIFEST.sha256 must catch it
            with open(os.path.join(extract_dir, "intervention-log.csv"), "a", encoding="utf-8") as f:
                f.write("tampered\n")
            r2 = subprocess.run([sys.executable, os.path.join(extract_dir, "verify_offline.py")],
                                capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("manifest checksum mismatch", r2.stdout)

    def test_sqlite_index_rebuilt_when_missing(self):
        self.append_n(4)
        self.assertTrue(os.path.exists(self.store.index_path))
        os.unlink(self.store.index_path)
        reopened = ch.ChainStore(self.data, self.keys)
        self.assertEqual(reopened.stats()["records"], 4)
        self.assertEqual(len(reopened.records), 4)
        self.assertTrue(reopened.verify()["valid"])

    def test_rfc3161_request_der_structure(self):
        digest = b"\xab" * 32
        der = wit.build_rfc3161_request(digest, nonce=42)
        self.assertEqual(der[0], 0x30)  # ASN.1 SEQUENCE
        self.assertIn(digest, der)
        # SHA-256 OID bytes: 2.16.840.1.101.3.4.2.1
        self.assertIn(bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]), der)


if __name__ == "__main__":
    unittest.main()
