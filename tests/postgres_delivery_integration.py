"""Disposable PostgreSQL CI only. No external deliveries."""
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.behaviour_monitor import BehaviourMonitor
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.delivery_ledger import DeliveryLedger
from aegissec_agent.incident_containment import ContainmentStore
from aegissec_agent.secure_dispatch import SecureDispatch
from aegissec_agent.soc_events import EventStore
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard
from tempfile import TemporaryDirectory


class LedgerIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            db.execute(Path("examples/agent-security/postgres-delivery.sql").read_text())

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_concurrency_unknown_outcome_and_tamper(self):
        tenant="ledgerfixture"
        a=DeliveryLedger(self.connect,tenant=tenant,audit_key=b"l"*32,capacity=3)
        b=DeliveryLedger(self.connect,tenant=tenant,audit_key=b"l"*32,capacity=3)
        a.initialise()
        conn=AuthenticatedConnection("mcp","gateway",tenant,"planner","worker")
        msg=AgentEnvelope(tenant,"mcp:gateway","planner","worker","0"*32,int(time.time()),
                          "text/plain",b"synthetic")
        calls=[]
        def callback(*args):
            calls.append(args)
            return True
        # Call ledger directly with a synthetic already-authorised context.
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes=list(pool.map(lambda i:(a if i%2 else b).deliver(conn,msg,callback),range(8)))
        self.assertEqual(outcomes.count("CONFIRMED"),1)
        self.assertEqual(outcomes.count("DUPLICATE"),7)
        self.assertEqual(len(calls),1)
        checkpoint=a.verify()
        self.assertTrue(checkpoint["valid"])
        anchor=(checkpoint["seq"],checkpoint["head"])
        second=replace(msg,nonce="1"*32)
        self.assertEqual(b.deliver(conn,second,lambda *args:False),"UNCONFIRMED")
        self.assertEqual(a.deliver(conn,second,callback),"DUPLICATE")
        # Simulate crash after reservation, before completing delivery.
        third=replace(msg,nonce="2"*32)
        self.assertEqual(a._reserve(a._operation(conn,third)),"RESERVED")
        self.assertEqual(b.deliver(conn,third,callback),"DUPLICATE")
        self.assertEqual(a.deliver(conn,replace(msg,nonce="3"*32),callback),"CAPACITY")
        report=b.verify(checkpoint=anchor)
        self.assertTrue(report["valid"])
        self.assertEqual(report["counts"],{"PENDING":1,"CONFIRMED":1,"UNCONFIRMED":1})
        self.assertFalse(b.verify(checkpoint=(999,"0"*64))["valid"])
        with self.connect() as db:
            db.execute("UPDATE aegissec_delivery.events SET recorded_at=recorded_at+1 "
                       "WHERE tenant=%s AND seq=1",(tenant,))
        self.assertFalse(a.verify()["valid"])

    def test_secure_dispatch_after_authentication(self):
        tenant="dispatchledgerfixture"
        ledger=DeliveryLedger(self.connect,tenant=tenant,audit_key=b"m"*32)
        ledger.initialise()
        now=int(time.time())
        conn=AuthenticatedConnection("mcp","gateway",tenant,"planner","worker")
        msg=AgentEnvelope(tenant,"mcp:gateway","planner","worker","0"*32,now,
                          "text/plain",b"synthetic")
        key=b"s"*32
        with TemporaryDirectory() as tmp:
            path=Path(tmp)
            containment=ContainmentStore.provision(path/"holds.db",tenant=tenant,
                scopes={("mcp","gateway","planner")},approver_keys={"reviewer":b"a"*32},
                clock=lambda:now)
            events=EventStore.provision(path/"events.db",tenant=tenant,redaction_key=b"r"*32,
                                         clock=lambda:now)
            monitor=BehaviourMonitor({("mcp","gateway",tenant,"planner")})
            verifier=EnvelopeVerifier(CommunicationGuard({("planner","worker")}),
                tenant=tenant,audience="mcp:gateway",sender_keys={"planner":key},clock=lambda:now)
            transport=TransportGuard(verifier,protocol="mcp",endpoint="gateway")
            calls=[]
            gateway=SecureDispatch(transport,containment,monitor,events,
                authorise=lambda c,e:True,classify_sensitive=lambda c,e:False,
                deliver=lambda *args:calls.append(args) is None,delivery_ledger=ledger)
            self.assertFalse(gateway.dispatch(conn,sign_envelope(msg,b"x"*32)).delivered)
            self.assertEqual(ledger.verify()["seq"],0)
            self.assertTrue(gateway.dispatch(conn,sign_envelope(msg,key)).delivered)
            self.assertEqual(ledger.verify()["counts"]["CONFIRMED"],1)
            self.assertEqual(len(calls),1)


if __name__=="__main__":
    unittest.main()
