import unittest
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.receiver_enforcement import TransactionalReceiver
from aegissec_agent.shared_identity import SharedIdentityRegistry
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.transport_security import AuthenticatedConnection


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        def unavailable():
            raise OSError("synthetic unavailable")
        self.coord=SharedContainment(unavailable,tenant="demo",
            scopes={("mcp","gateway","planner")},approver_keys={"reviewer":b"a"*32})
        self.policy=SharedPolicy(self.coord,roles={"operator":{"proposer"}})
        self.identity=SharedIdentityRegistry(self.coord,audience="mcp:gateway",
            resolve_secret=lambda ref:None,requesters={"operator"},approver_keys={"reviewer":b"b"*32})
        self.calls=[]
        self.options=dict(native_authorise=lambda c,e:True,classify_sensitive=lambda c,e:False,
            operation_identity=lambda c,e:"operation-1",
            execute=lambda *args:self.calls.append(args) is None)
        self.receiver=TransactionalReceiver(self.policy,self.identity,**self.options)
        self.conn=AuthenticatedConnection("mcp","gateway","demo","planner","worker")
        self.msg=AgentEnvelope("demo","mcp:gateway","planner","worker","0"*32,1000,
            "application/json",b'{"jsonrpc":"2.0","id":1,"method":"ping"}',key_id="key")

    def receive(self, conn=None, body=None):
        return self.receiver.receive(conn or self.conn,self.msg,
            actual_body=self.msg.payload if body is None else body,actual_content_type="application/json")

    def test_unavailable_never_executes(self):
        self.assertEqual(self.receive().reason,"RECEIVER_STATE_UNAVAILABLE")
        self.assertEqual(self.calls,[])

    def test_exact_wire_and_tenant(self):
        self.assertEqual(self.receive(body=b"different").reason,"RECEIVER_BOUNDARY_MISMATCH")
        self.assertEqual(self.receive(conn=replace(self.conn,tenant="other")).reason,
                         "RECEIVER_BOUNDARY_MISMATCH")
        self.assertEqual(self.calls,[])

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            TransactionalReceiver(self.policy,self.identity,**self.options,capacity=0)
        with self.assertRaises(ValueError):
            TransactionalReceiver(self.policy,self.identity,**self.options,max_age_seconds=3601)

if __name__=="__main__":
    unittest.main()
