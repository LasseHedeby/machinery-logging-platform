"""Security and reliability regression tests for console store and event-router."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVICES = os.path.join(REPO, "services")
sys.path.insert(0, SERVICES)
sys.path.insert(0, os.path.join(SERVICES, "console"))

import store as console_store  # noqa: E402


class TestConsoleStoreAndCsrf(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "console.db")
        self.store = console_store.UserStore(self.db, "super-secret-test-key")
        self.store.create_user("alice", "LongPassword123!", "admin")
        self.store.create_user("bob", "LongPassword456!", "viewer")

    def tearDown(self):
        self.tmp.cleanup()

    def test_csrf_bound_to_session(self):
        sess_a = self.store.create_session("alice", "admin")
        sess_b = self.store.create_session("bob", "viewer")
        tok_a = self.store.csrf_token(sess_a)
        self.assertTrue(self.store.verify_csrf(sess_a, tok_a))
        self.assertFalse(self.store.verify_csrf(sess_b, tok_a))
        self.assertFalse(self.store.verify_csrf(sess_a, ""))
        self.assertFalse(self.store.verify_csrf("", tok_a))
        self.assertFalse(self.store.verify_csrf(sess_a, "0" * 64))

    def test_disabled_user_session_rejected_immediately(self):
        sess = self.store.create_session("bob", "viewer")
        self.assertIsNotNone(self.store.read_session(sess))
        self.store.set_enabled("bob", False)
        self.assertIsNone(self.store.read_session(sess))

    def test_role_change_applies_immediately(self):
        sess = self.store.create_session("bob", "viewer")
        self.store.set_role("bob", "auditor")
        self.assertEqual(self.store.read_session(sess)["r"], "auditor")


class TestEventRouterParsingAndFailClosedAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load parse_syslog_line without starting background threads by importing helpers cleanly
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["CLASSIFIED_DIR"] = os.path.join(cls.tmp.name, "classified")
        os.environ["SPOOL_DIR"] = os.path.join(cls.tmp.name, "spool")
        os.environ["POLICY_FILE"] = os.path.join(REPO, "config", "policy.yaml")
        os.environ["SYSLOG_FILE"] = os.path.join(cls.tmp.name, "syslog.log")
        os.environ["MACHINE_PUSH_TOKEN"] = ""  # explicitly test fail-closed behavior!
        os.environ["MQTT_PORT"] = "1"
        spec = importlib.util.spec_from_file_location(
            "mlp_event_router_app",
            os.path.join(SERVICES, "event-router", "app.py"),
        )
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_json_syslog_line_prevents_tab_injection(self):
        line = json.dumps({
            "timereported": "2027-01-20T10:00:00Z",
            "hostname": "evil\thost",
            "source_ip": "10.0.0.99",
            "programname": "other",
            "syslog_severity": "6",
            "msg": "fake\tsafetyplc\tE-STOP",
        }) + "\n"
        rec = self.mod.parse_syslog_line(line)
        self.assertIsNotNone(rec)
        # Tab inside hostname/msg MUST NOT forge source_ip or programname
        self.assertEqual(rec["source_ip"], "10.0.0.99")
        self.assertEqual(rec["programname"], "other")
        self.assertEqual(rec["raw_msg"], "fake\tsafetyplc\tE-STOP")

    def test_legacy_tab_syslog_line_still_parsed(self):
        line = "2027-01-20T10:00:00Z\tpress-01\t192.168.10.50\tsafetyplc\t2\tE-STOP pressed\n"
        rec = self.mod.parse_syslog_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["hostname"], "press-01")
        self.assertEqual(rec["programname"], "safetyplc")
        self.assertEqual(rec["raw_msg"], "E-STOP pressed")

    def test_push_endpoint_fails_closed_when_token_empty(self):
        self.assertEqual(self.mod.PUSH_TOKEN, "")
        sent = {}

        class FakeHandler(self.mod.Handler):
            def __init__(self):
                self.path = "/events"
                self.headers = {"X-Machine-Token": "", "Content-Length": "2"}

            def _send(self, code, obj):
                sent["code"] = code
                sent["obj"] = obj

        h = FakeHandler()
        h.do_POST()
        self.assertEqual(sent["code"], 401)


if __name__ == "__main__":
    unittest.main()
