"""Unit tests for services/common/event_schema.py (stdlib unittest)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services", "common"))

import event_schema as es  # noqa: E402


def valid_intervention():
    return es.new_event(
        machine_id="press-01",
        event_type="intervention.software_upload",
        severity="warning",
        actor={"type": "user", "id": "tech-7", "auth_method": "hmi-pin"},
        software={
            "component": "safety-plc",
            "version_from": "1.2.3",
            "version_to": "1.2.4",
            "hash_sha256": "a" * 64,
        },
        details={"upload_method": "service-port"},
        result="success",
    )


class TestValidation(unittest.TestCase):
    def test_valid_intervention_passes(self):
        self.assertEqual(es.validate_event(valid_intervention()), [])

    def test_valid_operational_passes(self):
        ev = es.new_event("press-01", "operational.cycle", details={"count": 42})
        self.assertEqual(es.validate_event(ev), [])

    def test_intervention_requires_software(self):
        ev = es.new_event("press-01", "intervention.parameter_change", result="success")
        errors = es.validate_event(ev)
        self.assertTrue(any("software" in e for e in errors), errors)

    def test_access_event_without_software_is_valid(self):
        # logins are intervention data but do not change software
        ev = es.new_event("press-01", "intervention.access", result="success",
                          details={"action": "login"})
        self.assertEqual(es.validate_event(ev), [])

    def test_access_event_still_requires_result(self):
        ev = es.new_event("press-01", "intervention.access")
        errors = es.validate_event(ev)
        self.assertTrue(any("result" in e for e in errors), errors)

    def test_intervention_requires_result(self):
        ev = valid_intervention()
        del ev["result"]
        errors = es.validate_event(ev)
        self.assertTrue(any("result" in e for e in errors), errors)

    def test_bad_hash_rejected(self):
        ev = valid_intervention()
        ev["software"]["hash_sha256"] = "xyz"
        errors = es.validate_event(ev)
        self.assertTrue(any("hash_sha256" in e for e in errors), errors)

    def test_category_must_match_event_type(self):
        ev = es.new_event("press-01", "safety.demand")
        ev["category"] = "operational"
        errors = es.validate_event(ev)
        self.assertTrue(any("category" in e for e in errors), errors)

    def test_unknown_event_type_rejected(self):
        ev = es.new_event("press-01", "operational.cycle")
        ev["event_type"] = "operational.explode"
        self.assertTrue(es.validate_event(ev))

    def test_bad_severity_rejected(self):
        ev = es.new_event("press-01", "operational.cycle")
        ev["severity"] = "meh"
        self.assertTrue(es.validate_event(ev))

    def test_bad_timestamp_rejected(self):
        ev = es.new_event("press-01", "operational.cycle")
        ev["timestamp"] = "yesterday-ish"
        self.assertTrue(es.validate_event(ev))

    def test_bad_event_id_rejected(self):
        ev = es.new_event("press-01", "operational.cycle")
        ev["event_id"] = "not-a-uuid"
        self.assertTrue(es.validate_event(ev))

    def test_non_dict_rejected(self):
        self.assertEqual(es.validate_event([1, 2, 3]), ["event is not a JSON object"])


class TestCanonicalization(unittest.TestCase):
    def test_canonical_form_sorted_no_whitespace(self):
        self.assertEqual(es.canonicalize({"b": 1, "a": 2}), b'{"a":2,"b":1}')

    def test_hash_is_order_independent(self):
        a = {"x": 1, "y": [1, 2], "z": {"k": "v"}}
        b = {"z": {"k": "v"}, "y": [1, 2], "x": 1}
        self.assertEqual(es.event_hash(a), es.event_hash(b))

    def test_hash_known_answer(self):
        # Regression vector: sha256 of the canonical form b'{"a":2,"b":1}'
        import hashlib
        expected = hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
        self.assertEqual(es.event_hash({"b": 1, "a": 2}), expected)
        self.assertEqual(len(expected), 64)

    def test_hash_changes_with_content(self):
        a = es.new_event("press-01", "operational.cycle")
        b = es.new_event("press-01", "operational.cycle")
        b["details"]["count"] = 1
        self.assertNotEqual(es.event_hash(a), es.event_hash(b))

    def test_envelope_of_selects_only_envelope_fields(self):
        ev = valid_intervention()
        flat = dict(ev)
        flat.update({"platform_received_at": "2027-01-20T10:00:00.000Z",
                     "classification": "safety", "event_sha256": "f" * 64})
        env = es.envelope_of(flat)
        self.assertEqual(env, ev)
        self.assertEqual(es.event_hash(env), es.event_hash(ev))


class TestHelpers(unittest.TestCase):
    def test_utc_now_iso_format(self):
        ts = es.utc_now_iso()
        self.assertTrue(ts.endswith("Z"))
        self.assertIsNotNone(es.parse_timestamp(ts))

    def test_parse_timestamp_accepts_z_and_offset(self):
        self.assertIsNotNone(es.parse_timestamp("2027-01-20T10:15:30.123Z"))
        self.assertIsNotNone(es.parse_timestamp("2027-01-20T10:15:30+01:00"))
        self.assertIsNone(es.parse_timestamp("not a date"))
        self.assertIsNone(es.parse_timestamp(None))

    def test_new_event_rejects_unknown_type(self):
        with self.assertRaises(ValueError):
            es.new_event("m", "nope")


class TestRawPayload(unittest.TestCase):
    def test_raw_payload_deterministic_id(self):
        a = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", source_ip="192.168.10.50",
                                syslog_severity="4", timereported="2027-01-20T10:00:00Z")
        b = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", source_ip="192.168.10.50",
                                syslog_severity="4", timereported="2027-01-20T10:00:00Z")
        self.assertEqual(a["event_id"], b["event_id"])  # idempotent retries
        self.assertTrue(a["_raw"])
        self.assertEqual(a["machine_id"], "press-01")

    def test_raw_payload_different_msg_different_id(self):
        a = es.make_raw_payload("E-STOP pressed", hostname="press-01")
        b = es.make_raw_payload("E-STOP released", hostname="press-01")
        self.assertNotEqual(a["event_id"], b["event_id"])

    def test_raw_payload_different_timestamp_different_id(self):
        a = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", timereported="2027-01-20T10:00:00Z")
        b = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", timereported="2027-01-20T14:00:00Z")
        self.assertNotEqual(a["event_id"], b["event_id"])

    def test_raw_payload_occurrence_id_disambiguates_same_timestamp(self):
        a = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", timereported="2027-01-20T10:00:00Z",
                                occurrence_id="100:0")
        b = es.make_raw_payload("E-STOP pressed", hostname="press-01",
                                programname="safetyplc", timereported="2027-01-20T10:00:00Z",
                                occurrence_id="100:128")
        self.assertNotEqual(a["event_id"], b["event_id"])
        self.assertEqual(es.raw_envelope_of(a), a)

    def test_raw_envelope_roundtrip(self):
        payload = es.make_raw_payload("hello", hostname="h", programname="p")
        flat = dict(payload)
        flat.update({"platform_received_at": "2027-01-20T10:00:00.000Z",
                     "classification": "safety", "event_sha256": es.event_hash(payload)})
        reconstructed = es.raw_envelope_of(flat)
        self.assertEqual(reconstructed, payload)
        self.assertEqual(es.event_hash(reconstructed), flat["event_sha256"])


if __name__ == "__main__":
    unittest.main()
