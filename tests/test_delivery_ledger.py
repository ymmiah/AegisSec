import unittest
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.delivery_ledger import DeliveryLedger
from aegissec_agent.transport_security import AuthenticatedConnection


class DeliveryLedgerTests(unittest.TestCase):
    def setUp(self):
        def unavailable():
            raise OSError("synthetic unavailable")
        self.ledger = DeliveryLedger(unavailable, tenant="demo", audit_key=b"l"*32)
        self.conn = AuthenticatedConnection("mcp","gateway","demo","planner","worker")
        self.msg = AgentEnvelope("demo","mcp:gateway","planner","worker","0"*32,
                                 1000,"text/plain",b"synthetic")
        self.calls = []

    def callback(self,*args):
        self.calls.append(args)
        return True

    def test_database_unavailable_never_delivers(self):
        self.assertEqual(self.ledger.deliver(self.conn,self.msg,self.callback),"UNAVAILABLE")
        self.assertEqual(self.calls,[])
        self.assertFalse(self.ledger.verify()["valid"])

    def test_invalid_scope_never_delivers(self):
        self.assertEqual(self.ledger.deliver(replace(self.conn,tenant="other"),self.msg,
                                             self.callback),"UNAVAILABLE")
        self.assertEqual(self.calls,[])

    def test_operation_id_stable_across_key_rotation(self):
        a=self.ledger._operation(self.conn,self.msg)
        b=self.ledger._operation(self.conn,replace(self.msg,key_id="new"))
        self.assertEqual(a,b)
        self.assertNotEqual(a,self.ledger._operation(self.conn,replace(self.msg,nonce="1"*32)))

    def test_invalid_key_and_capacity(self):
        with self.assertRaises(ValueError):
            DeliveryLedger(lambda:None,tenant="demo",audit_key=b"weak")
        with self.assertRaises(ValueError):
            DeliveryLedger(lambda:None,tenant="demo",audit_key=b"l"*32,capacity=0)


if __name__=="__main__":
    unittest.main()
