import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from aegissec_agent.communication import CommunicationDecision
from aegissec_agent.incident_containment import (
    ContainmentStore, ContainmentTransport, ResponsePlan, sign_response_plan,
)
from aegissec_agent.transport_security import AuthenticatedConnection


class FakeTransport:
    def __init__(self):
        self.calls = 0

    def evaluate(self, *args, **kwargs):
        self.calls += 1
        return CommunicationDecision("BLOCK", "EXISTING_POLICY", 1)


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "holds.db"
        self.now = 1000
        self.key = b"k" * 32
        self.options = dict(tenant="demo", scopes={("mcp", "gateway", "planner")},
                            approver_keys={"reviewer": self.key}, clock=lambda: self.now,
                            audit_capacity=2)
        self.store = ContainmentStore.provision(self.path, **self.options)
        self.conn = AuthenticatedConnection("mcp", "gateway", "demo", "planner", "worker")
        self.plan = ResponsePlan("demo", "mcp", "gateway", "planner", "INC-1",
                                 "operator", "reviewer", "HOLD", 0, "0" * 32,
                                 1000, 1100, 1200)

    def signed(self, **changes):
        return sign_response_plan(replace(self.plan, **changes), self.key)

    def test_hold_and_persistence(self):
        self.assertTrue(self.store.status(self.conn).allowed)
        self.assertEqual(self.store.apply(self.signed()), "APPLIED")
        reopened = ContainmentStore(self.path, **self.options)
        status = reopened.status(self.conn)
        self.assertFalse(status.allowed)
        self.assertEqual((status.reason, status.revision, status.hold_until),
                         ("AGENT_HELD", 1, 1200))

    def test_approval_binding(self):
        signed = self.signed()
        self.assertEqual(self.store.apply(replace(signed, hold_until=1300)), "INVALID_SIGNATURE")
        self.assertEqual(self.store.apply(self.plan), "INVALID_SIGNATURE")
        self.assertTrue(self.store.status(self.conn).allowed)

    def test_no_self_approval(self):
        with self.assertRaises(ValueError):
            self.signed(requester="reviewer")

    def test_release_requires_exact_new_approval(self):
        self.store.apply(self.signed())
        release = dict(action="RELEASE", hold_until=0, approval_id="1" * 32)
        self.assertEqual(self.store.apply(self.signed(**release)), "STALE_REVISION")
        self.assertEqual(self.store.apply(self.signed(expected_revision=1, **release)), "APPLIED")
        self.assertTrue(self.store.status(self.conn).allowed)

    def test_replay_and_expired_approval(self):
        approval = self.signed()
        self.assertEqual(self.store.apply(approval), "APPLIED")
        self.assertEqual(self.store.apply(approval), "APPROVAL_REPLAY")
        self.now = 1100
        self.assertEqual(self.store.apply(self.signed(approval_id="1" * 32)), "APPROVAL_NOT_CURRENT")

    def test_preapproved_expiry(self):
        self.store.apply(self.signed())
        self.now = 1200
        self.assertTrue(self.store.status(self.conn).allowed)
        self.assertEqual(self.store.status(self.conn).revision, 1)

    def test_scope_and_tenant(self):
        self.assertEqual(self.store.apply(self.signed(principal="other")), "OUT_OF_SCOPE")
        self.assertEqual(self.store.apply(self.signed(tenant="other")), "INVALID_APPROVAL")
        self.assertFalse(self.store.status(replace(self.conn, tenant="other")).allowed)

    def test_audit_atomic_and_no_signature(self):
        self.store.apply(self.signed())
        self.store.apply(self.signed(expected_revision=1, approval_id="1" * 32, hold_until=1300))
        self.assertEqual(self.store.apply(self.signed(expected_revision=2, approval_id="2" * 32)),
                         "AUDIT_CAPACITY_REACHED")
        self.assertEqual(self.store.status(self.conn).revision, 2)
        report = self.store.audit(limit=1)
        self.assertTrue(report["truncated"])
        self.assertNotIn("signature", report["records"][0]["plan"])

    def test_concurrent_approval(self):
        plan = self.signed()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(self.store.apply, [plan] * 8))
        self.assertEqual(results.count("APPLIED"), 1)
        self.assertEqual(len(self.store.audit()["records"]), 1)

    def test_clock_rollback(self):
        self.store.apply(self.signed())
        self.now = 999
        self.assertFalse(self.store.status(self.conn).allowed)
        self.assertEqual(self.store.status(self.conn).reason, "CONTAINMENT_STATE_UNAVAILABLE")

    def test_missing_database(self):
        self.path.unlink()
        self.assertFalse(self.store.status(self.conn).allowed)
        self.assertEqual(self.store.apply(self.signed()), "CONTAINMENT_STATE_UNAVAILABLE")
        self.assertFalse(self.path.exists())

    def test_transport_never_upgrades_existing_block(self):
        transport = FakeTransport()
        gateway = ContainmentTransport(transport, self.store)
        options = dict(body=b"x", content_type="text/plain", sensitive_action=False)
        self.assertEqual(gateway.evaluate(self.conn, None, **options).reason, "EXISTING_POLICY")
        self.store.apply(self.signed())
        self.assertEqual(gateway.evaluate(self.conn, None, **options).reason, "AGENT_HELD")
        self.assertEqual(transport.calls, 1)


if __name__ == "__main__":
    unittest.main()
