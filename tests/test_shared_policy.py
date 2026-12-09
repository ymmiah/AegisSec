import unittest
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.control_plane import PolicyRule
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.transport_security import AuthenticatedConnection


class NeverGateway:
    def dispatch(self, *args):
        raise AssertionError("Unavailable policy must not forward")


class SharedPolicyTests(unittest.TestCase):
    def setUp(self):
        def unavailable():
            raise OSError("Synthetic database unavailable")
        self.coordination = SharedContainment(unavailable, tenant="demo",
            scopes={("mcp","gateway","planner")}, approver_keys={"reviewer":b"a"*32})
        self.roles = {"operator":{"proposer"},"reviewer":{"reviewer"},"audit":{"auditor"}}
        self.policy = SharedPolicy(self.coordination, roles=self.roles)
        self.conn = AuthenticatedConnection("mcp","gateway","demo","planner","worker")
        self.msg = AgentEnvelope("demo","mcp:gateway","planner","worker","0"*32,1000,
            "application/json",b'{"jsonrpc":"2.0","id":1,"method":"ping"}')

    def test_fail_closed(self):
        self.assertEqual(self.policy.evaluate(self.conn,self.msg).reason,"POLICY_UNAVAILABLE")
        self.assertEqual(self.policy.dispatch(NeverGateway(),self.conn,self.msg).reason,
                         "SHARED_POLICY_UNAVAILABLE")

    def test_tenant_scope_before_dispatch(self):
        result=self.policy.dispatch(NeverGateway(),replace(self.conn,tenant="other"),self.msg)
        self.assertEqual(result.reason,"SHARED_SCOPE_MISMATCH")

    def test_roles_checked_before_database(self):
        with self.assertRaises(PermissionError):
            self.policy.propose("reviewer","x",set(),expected_revision=0)
        with self.assertRaises(PermissionError):
            self.policy.publish("operator","x",approved_digest="0"*64)
        with self.assertRaises(PermissionError):
            self.policy.audit("operator")

    def test_invalid_policy_and_role(self):
        with self.assertRaises(ValueError):
            SharedPolicy(self.coordination,roles={"one":{"proposer","reviewer"}})
        with self.assertRaises(ValueError):
            self.policy.propose("operator","x",{PolicyRule("mcp","gateway","planner",
                "worker","tools/call","*")},expected_revision=0)


if __name__=="__main__":
    unittest.main()
