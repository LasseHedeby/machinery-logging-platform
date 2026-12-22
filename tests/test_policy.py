"""Unit tests for services/common/policy.py using config/policy.yaml."""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services", "common"))

import policy as pol  # noqa: E402
import event_schema as es  # noqa: E402

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")
POLICY_PATH = os.path.join(REPO_ROOT, "config", "policy.yaml")


def rec(event=None, programname=None, hostname=None, source_ip=None, msg=""):
    return {"event": event, "programname": programname, "hostname": hostname,
            "source_ip": source_ip, "msg": msg}


class TestPolicyFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = pol.load_policy(POLICY_PATH)

    def test_example_policy_is_valid(self):
        self.assertEqual(pol.validate_policy(self.policy), [])

    def test_intervention_is_safety_via_R1(self):
        ev = es.new_event("press-01", "intervention.software_upload",
                          software={"component": "safety-plc", "version_to": "1.2.4",
                                    "hash_sha256": "a" * 64}, result="success")
        cls, rid = pol.classify(self.policy, rec(event=ev))
        self.assertEqual((cls, rid), ("safety", "R1"))

    def test_safety_event_type_is_safety_via_R2(self):
        ev = es.new_event("press-01", "safety.demand", severity="critical",
                          details={"function": "e-stop"})
        cls, rid = pol.classify(self.policy, rec(event=ev))
        self.assertEqual((cls, rid), ("safety", "R2"))

    def test_legacy_programname_is_safety_via_R3(self):
        cls, rid = pol.classify(self.policy, rec(programname="safetyplc", msg="E-STOP pressed"))
        self.assertEqual((cls, rid), ("safety", "R3"))

    def test_source_ip_plus_regex_via_R4(self):
        cls, rid = pol.classify(self.policy, rec(source_ip="192.168.10.50", msg="session opened"))
        self.assertEqual((cls, rid), ("safety", "R4"))
        # same IP but non-matching message -> falls through to default
        cls, rid = pol.classify(self.policy, rec(source_ip="192.168.10.50", msg="temperature ok"))
        self.assertEqual((cls, rid), ("operational", "default"))

    def test_operational_category_via_R5(self):
        ev = es.new_event("press-01", "operational.cycle")
        cls, rid = pol.classify(self.policy, rec(event=ev))
        self.assertEqual((cls, rid), ("operational", "R5"))

    def test_unmatched_uses_default(self):
        cls, rid = pol.classify(self.policy, rec(msg="random network noise"))
        self.assertEqual((cls, rid), ("operational", "default"))

    def test_conservative_default(self):
        p = copy.deepcopy(self.policy)
        p["default_classification"] = "safety"
        p["rules"] = []
        cls, rid = pol.classify(p, rec(msg="anything"))
        self.assertEqual((cls, rid), ("safety", "default"))

    def test_first_match_wins(self):
        p = copy.deepcopy(self.policy)
        # R1 (intervention) comes before R5 (operational); an event cannot be
        # both, but a programname rule placed first must win over field rules.
        p["rules"].insert(0, {"id": "R0", "match": {"programname": "safetyplc"},
                              "classification": "safety"})
        ev = es.new_event("press-01", "operational.cycle")
        cls, rid = pol.classify(p, rec(event=ev, programname="safetyplc"))
        self.assertEqual((cls, rid), ("safety", "R0"))

    def test_non_json_syslog_msg_no_field_match(self):
        # field rules must not crash on non-JSON messages
        cls, rid = pol.classify(self.policy, rec(programname="otherplc", msg="plain text"))
        self.assertEqual(cls, "operational")


class TestValidation(unittest.TestCase):
    def test_invalid_default_rejected(self):
        p = {"version": "1.0", "default_classification": "everything", "rules": []}
        self.assertTrue(pol.validate_policy(p))

    def test_duplicate_rule_id_rejected(self):
        p = {"version": "1.0", "rules": [
            {"id": "R1", "match": {"programname": "a"}, "classification": "safety"},
            {"id": "R1", "match": {"programname": "b"}, "classification": "safety"},
        ]}
        self.assertTrue(any("duplicate" in e for e in pol.validate_policy(p)))

    def test_bad_regex_rejected(self):
        p = {"version": "1.0", "rules": [
            {"id": "R1", "match": {"msg_regex": "([unclosed"}, "classification": "safety"}]}
        self.assertTrue(any("msg_regex" in e for e in pol.validate_policy(p)))

    def test_rule_without_match_rejected(self):
        p = {"version": "1.0", "rules": [{"id": "R1", "classification": "safety"}]}
        self.assertTrue(pol.validate_policy(p))

    def test_field_rule_without_operator_rejected(self):
        p = {"version": "1.0", "rules": [
            {"id": "R1", "match": {"field": "category"}, "classification": "safety"}]}
        self.assertTrue(any("operator" in e or "equals" in e for e in pol.validate_policy(p)))

    def test_non_mapping_rejected(self):
        self.assertEqual(pol.validate_policy([1, 2]), ["policy must be a mapping"])


if __name__ == "__main__":
    unittest.main()
