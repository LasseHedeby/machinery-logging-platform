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
from common import event_schema as es  # noqa: E402
from common import machines as mach  # noqa: E402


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

    def test_logout_and_password_change_revoke_old_sessions(self):
        sess = self.store.create_session("bob", "viewer")
        self.assertIsNotNone(self.store.read_session(sess))
        self.store.revoke_sessions("bob")
        self.assertIsNone(self.store.read_session(sess))
        sess2 = self.store.create_session("bob", "viewer")
        self.assertIsNotNone(self.store.read_session(sess2))
        self.store.set_password("bob", "NewStrongPassword999!")
        self.assertIsNone(self.store.read_session(sess2))
        self.assertIsNone(self.store.authenticate("bob", "LongPassword456!"))
        self.assertIsNotNone(self.store.authenticate("bob", "NewStrongPassword999!"))

    def test_grafana_alert_webhook_firing_and_resolved(self):
        firing = json.dumps({"alerts": [
            {"status": "firing", "labels": {"alertname": "mlp-chain-invalid", "severity": "critical"},
             "annotations": {"summary": "chain failed"}}
        ]})
        self.assertEqual(self.store.record_grafana_webhook(firing), 1)
        self.assertEqual(len(self.store.active_alerts()), 1)
        resolved = json.dumps({"alerts": [
            {"status": "resolved", "labels": {"alertname": "mlp-chain-invalid", "severity": "critical"},
             "annotations": {"summary": "chain ok"}}
        ]})
        self.store.record_grafana_webhook(resolved)
        self.assertEqual(len(self.store.active_alerts()), 0)
        self.assertEqual(len(self.store.recent_alerts()), 2)


class TestMachineRegistryAndCollectors(unittest.TestCase):
    def test_machine_registry_per_machine_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "machines.yaml")
            tok = mach.generate_token()
            reg = {
                "version": "1.0",
                "machines": [
                    {"id": "press-02", "description": "Hydraulic press",
                     "expected_ip": "192.168.10.22", "heartbeat_timeout_seconds": 120,
                     "token_sha256": mach.hash_token(tok), "enabled": True},
                    {"id": "press-off", "description": "Disabled",
                     "heartbeat_timeout_seconds": 0,
                     "token_sha256": mach.hash_token(tok), "enabled": False},
                ],
            }
            mach.save_registry(path, reg)
            loaded = mach.load_registry(path)
            self.assertTrue(mach.verify_machine_token(loaded, "press-02", tok))
            self.assertFalse(mach.verify_machine_token(loaded, "press-01", tok))
            self.assertFalse(mach.verify_machine_token(loaded, "press-02", "wrong"))
            self.assertFalse(mach.verify_machine_token(loaded, "press-off", tok))

    def test_opcua_collector_mapping_and_spool(self):
        spec = importlib.util.spec_from_file_location(
            "mlp_opcua_collector", os.path.join(SERVICES, "opcua-collector", "collector.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        ev = mod.map_data_change(
            "plc-01",
            {"node_id": "ns=2;s=Safety.Mode", "event_type": "intervention.mode_change", "component": "safety-plc"},
            "AUTO", "MAINTENANCE",
        )
        self.assertEqual(es.validate_event(ev), [])
        self.assertEqual(ev["software"]["component"], "safety-plc")
        with tempfile.TemporaryDirectory() as tmp:
            fw = mod.SpoolForwarder(tmp, "http://127.0.0.1:1/events", "tok")
            fw.enqueue(ev)
            fw2 = mod.SpoolForwarder(tmp, "http://127.0.0.1:1/events", "tok")
            self.assertEqual(len(fw2.items), 1)

    def test_edge_agent_spool_persistence(self):
        spec = importlib.util.spec_from_file_location(
            "mlp_edge_agent", os.path.join(SERVICES, "edge-agent", "agent.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            sp = mod.EdgeSpool(tmp)
            sp.enqueue({"event_id": "abc", "machine_id": "press-09"})
            self.assertEqual(sp.depth(), 1)
            sp2 = mod.EdgeSpool(tmp)
            self.assertEqual(sp2.depth(), 1)
            sp2.ack(sp2.peek()["id"])
            self.assertEqual(sp2.depth(), 0)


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
