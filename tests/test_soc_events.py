import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from aegissec_agent.behaviour_monitor import Observation, SecurityEvent
from aegissec_agent.soc_events import EventStore
from aegissec_agent.transport_security import AuthenticatedConnection


class SocEventTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "events.db"
        self.now = 1000
        self.key = b"r" * 32
        self.connection = AuthenticatedConnection("mcp", "gateway-private", "demo", "agent-private", "other")
        self.event = SecurityEvent("mcp", "gateway-private", "demo", "agent-private",
                                   "REPLAY_RATE", 2, 2, 60)
        self.options = dict(tenant="demo", redaction_key=self.key, clock=lambda: self.now,
                            capacity=2, retention_seconds=60)
        self.store = EventStore.provision(self.path, **self.options)

    def record(self, event=None):
        return self.store.record(self.connection, Observation((event or self.event,)))

    def test_persistence_and_redaction(self):
        self.assertEqual(self.record(), "STORED")
        report = EventStore(self.path, **self.options).report()
        self.assertEqual(report["events"][0]["code"], "REPLAY_RATE")
        text = json.dumps(report)
        for private in ("gateway-private", "agent-private", "demo", "other"):
            self.assertNotIn(private, text)
        self.assertEqual(report["events"][0]["recorded_at"], 1000)

    def test_stable_aliases(self):
        self.record()
        self.record()
        rows = self.store.report()["events"]
        self.assertEqual(rows[0]["agent"], rows[1]["agent"])
        self.assertNotEqual(rows[0]["id"], rows[1]["id"])

    def test_boundary_and_key_mismatch(self):
        for changes in ({"tenant": "other"}, {"redaction_key": b"z" * 32}):
            with self.assertRaises(ValueError):
                EventStore(self.path, **(self.options | changes))
        self.assertEqual(self.store.record(replace(self.connection, tenant="other"),
                         Observation((self.event,))), "INVALID_OBSERVATION")

    def test_unsupported_event_and_scope(self):
        for changes in ({"code": "SECRET"}, {"principal": "different"},
                        {"threshold": 1}, {"window_seconds": 0}):
            self.assertEqual(self.record(replace(self.event, **changes)), "INVALID_OBSERVATION")
        self.assertEqual(self.store.report()["events"], [])

    def test_capacity_and_retention(self):
        self.record()
        self.record()
        self.assertEqual(self.record(), "EVENT_STORE_FULL")
        self.now += 61
        self.assertEqual(self.record(), "STORED")
        self.assertEqual(len(self.store.report()["events"]), 1)

    def test_report_truncation(self):
        self.record()
        self.record()
        report = self.store.report(limit=1)
        self.assertTrue(report["truncated"])
        self.assertEqual(len(report["events"]), 1)

    def test_gap_and_no_events(self):
        self.assertEqual(self.store.record(self.connection, Observation()), "NO_EVENTS")
        self.assertEqual(self.store.record(self.connection,
                         Observation(available=False, reason="CLOCK_UNAVAILABLE")), "STORED")
        row = self.store.report()["events"][0]
        self.assertEqual(row["code"], "TELEMETRY_GAP")
        self.assertEqual(row["gap_reason"], "CLOCK_UNAVAILABLE")

    def test_missing_database_not_recreated(self):
        self.path.unlink()
        self.assertEqual(self.record(), "EVENT_STORE_UNAVAILABLE")
        self.assertFalse(self.path.exists())

    def test_atomic_batch(self):
        self.record()
        other = replace(self.event, code="REFUSAL_RATE")
        self.assertEqual(self.store.record(self.connection, Observation((self.event, other))),
                         "EVENT_STORE_FULL")
        self.assertEqual(len(self.store.report()["events"]), 1)

    def test_duplicate_rules_in_batch_rejected(self):
        self.assertEqual(self.store.record(self.connection, Observation((self.event, self.event))),
                         "INVALID_OBSERVATION")


if __name__ == "__main__":
    unittest.main()
