import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.control_plane import PolicyControlPlane, PolicyRule
from aegissec_agent.transport_security import AuthenticatedConnection


class ControlPlaneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.db"
        self.now = 1000
        self.roles = {"operator": {"proposer"}, "reviewer": {"reviewer"}, "audit": {"auditor"}}
        self.options = dict(tenant="demo", roles=self.roles, clock=lambda: self.now)
        self.store = PolicyControlPlane.provision(self.path, **self.options)
        self.conn = AuthenticatedConnection("mcp", "gateway", "demo", "planner", "worker")
        self.rule = PolicyRule("mcp", "gateway", "planner", "worker", "tools/call", "scan")
        self.message = AgentEnvelope("demo", "mcp:gateway", "planner", "worker", "0"*32,
            1000, "application/json",
            b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan"}}')

    def proposal(self, proposal_id="change-1", rules=None, revision=0):
        return self.store.propose("operator", proposal_id,
            {self.rule} if rules is None else rules, expected_revision=revision)

    def publish(self, proposal):
        return self.store.publish("reviewer", proposal.proposal_id, approved_digest=proposal.digest)

    def test_default_deny_and_publish(self):
        self.assertFalse(self.store.evaluate(self.conn, self.message).allowed)
        proposal = self.proposal()
        self.assertFalse(self.store.evaluate(self.conn, self.message).allowed)
        self.assertEqual(self.store.inspect("reviewer", proposal.proposal_id)["digest"], proposal.digest)
        self.assertEqual(self.publish(proposal), 1)
        reopened = PolicyControlPlane(self.path, **self.options)
        self.assertTrue(reopened.evaluate(self.conn, self.message).allowed)
        self.assertEqual(reopened.evaluate(self.conn, self.message).revision, 1)

    def test_roles_and_separation(self):
        proposal = self.proposal()
        with self.assertRaises(PermissionError):
            self.store.publish("operator", proposal.proposal_id, approved_digest=proposal.digest)
        with self.assertRaises(PermissionError):
            self.store.propose("reviewer", "x", {self.rule}, expected_revision=0)
        with self.assertRaises(PermissionError):
            self.store.audit("operator")
        with self.assertRaises(ValueError):
            PolicyControlPlane(self.path, **(self.options | {"roles":{"x":{"proposer","reviewer"}}}))

    def test_digest_and_replay(self):
        proposal = self.proposal()
        with self.assertRaises(ValueError):
            self.store.publish("reviewer", proposal.proposal_id, approved_digest="0"*64)
        self.publish(proposal)
        with self.assertRaises(ValueError):
            self.publish(proposal)

    def test_stale_revision_and_rollback_as_new_revision(self):
        a = self.proposal("a")
        b = self.proposal("b")
        self.publish(a)
        with self.assertRaises(ValueError):
            self.publish(b)
        self.assertEqual(self.publish(self.proposal("remove", set(), 1)), 2)
        self.assertFalse(self.store.evaluate(self.conn, self.message).allowed)

    def test_expiry(self):
        proposal = self.proposal()
        self.now = proposal.expires_at
        with self.assertRaises(ValueError):
            self.publish(proposal)

    def test_exact_target_and_tenant(self):
        self.publish(self.proposal())
        for msg in (replace(self.message, payload=self.message.payload.replace(b"scan", b"other")),
                    replace(self.message, tenant="other"),
                    replace(self.message, content_type="text/plain")):
            self.assertFalse(self.store.evaluate(self.conn, msg).allowed)
        self.assertFalse(self.store.evaluate(replace(self.conn, endpoint="other"), self.message).allowed)

    def test_invalid_and_unsupported_rules(self):
        for rule in (replace(self.rule, target="*"), replace(self.rule, method="resources/read"),
                     replace(self.rule, protocol="a2a", method="SendMessage", target="")):
            with self.assertRaises(ValueError):
                self.proposal(rules={rule})

    def test_native_authorisation_not_bypassed(self):
        self.publish(self.proposal())
        self.assertFalse(self.store.restrict(lambda c,e: False)(self.conn,self.message))
        self.assertTrue(self.store.restrict(lambda c,e: True)(self.conn,self.message))
        self.assertFalse(self.store.restrict(lambda c,e: 1)(self.conn,self.message))

    def test_audit_and_concurrent_publish(self):
        proposal = self.proposal()
        def attempt(_):
            try:
                return self.publish(proposal)
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(attempt, range(8)))
        self.assertEqual(results.count(1), 1)
        record = self.store.audit("audit")["records"][0]
        self.assertEqual(record["reviewer"], "reviewer")
        self.assertEqual(record["published_revision"], 1)
        self.assertNotIn("rules", record)

    def test_tampered_active_snapshot_and_missing_database(self):
        self.publish(self.proposal())
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE revisions SET rules='[]' WHERE revision=1")
        self.assertEqual(self.store.evaluate(self.conn,self.message).reason,"POLICY_UNAVAILABLE")
        self.path.unlink()
        self.assertFalse(self.store.evaluate(self.conn,self.message).allowed)
        self.assertFalse(self.path.exists())

    def test_proposer_role_removed_before_publish(self):
        proposal = self.proposal()
        changed = PolicyControlPlane(self.path, **(self.options | {"roles":{"reviewer":{"reviewer"}}}))
        with self.assertRaises(PermissionError):
            changed.publish("reviewer",proposal.proposal_id,approved_digest=proposal.digest)

    def test_capacity(self):
        store = PolicyControlPlane(self.path, **self.options, capacity=1)
        store.propose("operator","one",{self.rule},expected_revision=0)
        with self.assertRaises(ValueError):
            store.propose("operator","two",{self.rule},expected_revision=0)


if __name__ == "__main__":
    unittest.main()
