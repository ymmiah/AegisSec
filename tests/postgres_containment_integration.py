"""Only run on the disposable, explicitly provisioned CI PostgreSQL database."""
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.incident_containment import ResponsePlan, sign_response_plan
from aegissec_agent.secure_dispatch import DispatchResult
from aegissec_agent.transport_security import AuthenticatedConnection


class FakeGateway:
    def __init__(self, callback=lambda: None):
        self.callback=callback
        self.calls=0

    def dispatch(self, connection, envelope):
        self.calls+=1
        self.callback()
        return DispatchResult(True,"ALLOW","DELIVERED","NO_EVENTS")


class SharedIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            db.execute(Path("examples/agent-security/postgres-containment.sql").read_text())
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('fixture')")

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_shared_hold_release_and_dispatch_coordination(self):
        key=b"a"*32
        options=dict(tenant="fixture",scopes={("mcp","gateway","planner")},
                     approver_keys={"reviewer":key})
        a=SharedContainment(self.connect,**options)
        b=SharedContainment(self.connect,**options)
        now=int(time.time())
        conn=AuthenticatedConnection("mcp","gateway","fixture","planner","worker")
        envelope=AgentEnvelope("fixture","mcp:gateway","planner","worker","0"*32,
                               now,"text/plain",b"synthetic")
        plan=ResponsePlan("fixture","mcp","gateway","planner","INC-1","operator","reviewer",
                          "HOLD",0,"1"*32,now-5,now+120,now+180)
        signed=sign_response_plan(plan,key)
        started=Event()
        release=Event()
        def pause_delivery():
            started.set()
            if not release.wait(5):
                raise RuntimeError("test dispatch timed out")
        gateway=FakeGateway(pause_delivery)
        with ThreadPoolExecutor(max_workers=2) as pool:
            dispatch=pool.submit(a.dispatch,gateway,conn,envelope)
            try:
                self.assertTrue(started.wait(5))
                # Hold cannot commit while the healthy dispatch holds the row.
                approval=pool.submit(b.apply,signed)
                time.sleep(0.1)
                self.assertFalse(approval.done())
            finally:
                release.set()
            self.assertTrue(dispatch.result(timeout=5).delivered)
            self.assertEqual(approval.result(timeout=5),"APPLIED")
        blocked=FakeGateway()
        self.assertEqual(a.dispatch(blocked,conn,envelope).reason,"SHARED_AGENT_HELD")
        self.assertEqual(b.dispatch(blocked,conn,envelope).reason,"SHARED_AGENT_HELD")
        self.assertEqual(blocked.calls,0)
        self.assertEqual(a.apply(signed),"APPROVAL_REPLAY")
        recovery=sign_response_plan(replace(plan,action="RELEASE",hold_until=0,
                                            expected_revision=1,approval_id="2"*32),key)
        self.assertEqual(b.apply(recovery),"APPLIED")
        self.assertTrue(a.dispatch(blocked,conn,envelope).delivered)
        records=a.audit()["records"]
        self.assertEqual(len(records),2)
        self.assertTrue(all("signature" not in row["plan"] for row in records))


if __name__=="__main__":
    unittest.main()
