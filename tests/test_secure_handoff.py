import unittest
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope, sign_envelope
from aegissec_agent.secure_handoff import SecureHandoff
from aegissec_agent.transport_security import AuthenticatedConnection


class HandoffTests(unittest.TestCase):
    def setUp(self):
        def unavailable():
            raise OSError("synthetic unavailable")
        self.queue=SecureHandoff(unavailable,tenant="demo",queue_key=b"q"*32)
        self.conn=AuthenticatedConnection("mcp","gateway","demo","planner","worker")
        self.msg=sign_envelope(AgentEnvelope("demo","mcp:gateway","planner","worker",
            "0"*32,1000,"application/json",b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            key_id="key"),b"m"*32)

    def test_missing_database_not_success(self):
        self.assertEqual(self.queue.enqueue(self.conn,self.msg).state,"ENQUEUE_UNCONFIRMED")

    def test_invalid_scope_and_format(self):
        self.assertEqual(self.queue.enqueue(replace(self.conn,tenant="other"),self.msg).state,"INVALID")
        self.assertEqual(self.queue.enqueue(self.conn,replace(self.msg,key_id="")).state,"INVALID")
        self.assertEqual(self.queue.enqueue(self.conn,replace(self.msg,payload=b"x"*65537)).state,"INVALID")

    def test_key_rotation_does_not_reset_operation_id(self):
        self.assertEqual(self.queue._operation(self.msg),self.queue._operation(replace(self.msg,key_id="new")))
        self.assertNotEqual(self.queue._operation(self.msg),self.queue._operation(replace(self.msg,nonce="1"*32)))

    def test_invalid_configuration(self):
        with self.assertRaises(ValueError):
            SecureHandoff(lambda:None,tenant="demo",queue_key=b"weak")
        with self.assertRaises(ValueError):
            SecureHandoff(lambda:None,tenant="demo",queue_key=b"q"*32,capacity=0)

if __name__=="__main__":
    unittest.main()
