import unittest
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.incident_containment import ResponsePlan, sign_response_plan
from aegissec_agent.transport_security import AuthenticatedConnection


class NoDelivery:
    def dispatch(self, *args):
        raise AssertionError("Gateway must not be called")


class DistributedContainmentTests(unittest.TestCase):
    def setUp(self):
        self.key = b"a" * 32
        self.options = dict(tenant="demo", scopes={("mcp","gateway","planner")},
                            approver_keys={"reviewer":self.key})
        def unavailable():
            raise OSError("synthetic database unavailable")
        self.store = SharedContainment(unavailable, **self.options)
        self.connection = AuthenticatedConnection("mcp","gateway","demo","planner","worker")
        self.envelope = AgentEnvelope("demo","mcp:gateway","planner","worker","0"*32,
                                      1000,"text/plain",b"synthetic")
        self.plan = ResponsePlan("demo","mcp","gateway","planner","INC-1","operator",
                                 "reviewer","HOLD",0,"1"*32,1000,1100,1200)

    def test_unavailable_database_blocks(self):
        result = self.store.dispatch(NoDelivery(),self.connection,self.envelope)
        self.assertFalse(result.delivered)
        self.assertEqual(result.reason,"SHARED_STATE_UNAVAILABLE")
        self.assertEqual(self.store.apply(sign_response_plan(self.plan,self.key)),
                         "SHARED_STATE_UNAVAILABLE")

    def test_unsigned_and_tampered_approval(self):
        self.assertEqual(self.store.apply(self.plan),"INVALID_SIGNATURE")
        signed = sign_response_plan(self.plan,self.key)
        self.assertEqual(self.store.apply(replace(signed,hold_until=1300)),"INVALID_SIGNATURE")

    def test_cross_tenant_and_scope(self):
        result = self.store.dispatch(NoDelivery(),replace(self.connection,tenant="other"),self.envelope)
        self.assertEqual(result.reason,"SHARED_SCOPE_MISMATCH")
        self.assertEqual(self.store.apply(sign_response_plan(replace(self.plan,principal="other"),self.key)),
                         "OUT_OF_SCOPE")

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            SharedContainment(lambda: None, **(self.options | {"scopes":set()}))
        with self.assertRaises(ValueError):
            SharedContainment(lambda: None, **(self.options | {"approver_keys":{"a":b"x"}}))


if __name__=="__main__":
    unittest.main()
