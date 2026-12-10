"""Disposable PostgreSQL CI integration; never run against production."""
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope
from aegissec_agent.control_plane import PolicyRule
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.secure_dispatch import DispatchResult
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.transport_security import AuthenticatedConnection


class FixtureGateway:
    def __init__(self, callback=lambda: None):
        self.callback=callback
        self.calls=0
    def dispatch(self, connection, envelope):
        self.calls+=1
        self.callback()
        return DispatchResult(True,"ALLOW","DELIVERED","NO_EVENTS")


class SharedPolicyIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            # Containment integration ran first in this disposable CI database.
            db.execute(Path("examples/agent-security/postgres-policy.sql").read_text())
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('policyfixture')")

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_shared_publication_and_dispatch(self):
        options=dict(tenant="policyfixture",scopes={("mcp","gateway","planner")},
                     approver_keys={"reviewer":b"a"*32})
        roles={"operator":{"proposer"},"reviewer":{"reviewer"},"audit":{"auditor"}}
        a=SharedPolicy(SharedContainment(self.connect,**options),roles=roles)
        b=SharedPolicy(SharedContainment(self.connect,**options),roles=roles)
        a.initialise()
        with self.assertRaises(ValueError):
            b.initialise()
        conn=AuthenticatedConnection("mcp","gateway","policyfixture","planner","worker")
        msg=AgentEnvelope("policyfixture","mcp:gateway","planner","worker","0"*32,
                          int(time.time()),"application/json",
                          b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        gateway=FixtureGateway()
        self.assertEqual(b.dispatch(gateway,conn,msg).reason,"POLICY_DENIED")
        rule=PolicyRule("mcp","gateway","planner","worker","ping")
        proposal=a.propose("operator","allow",{rule},expected_revision=0)
        self.assertEqual(b.inspect("reviewer","allow")["digest"],proposal.digest)
        self.assertEqual(b.publish("reviewer","allow",approved_digest=proposal.digest),1)
        self.assertTrue(a.dispatch(gateway,conn,msg).delivered)
        remove=a.propose("operator","remove",set(),expected_revision=1)
        competing=b.propose("operator","stale",{rule},expected_revision=1)
        started,release=Event(),Event()
        def pause():
            started.set()
            if not release.wait(5):
                raise RuntimeError("Synthetic dispatch timed out")
        with ThreadPoolExecutor(max_workers=2) as pool:
            sending=pool.submit(a.dispatch,FixtureGateway(pause),conn,msg)
            try:
                self.assertTrue(started.wait(5))
                publication=pool.submit(b.publish,"reviewer","remove",approved_digest=remove.digest)
                time.sleep(.1)
                self.assertFalse(publication.done())
            finally:
                release.set()
            self.assertTrue(sending.result(timeout=5).delivered)
            self.assertEqual(publication.result(timeout=5),2)
        self.assertEqual(a.dispatch(gateway,conn,msg).reason,"POLICY_DENIED")
        self.assertEqual(b.dispatch(gateway,conn,msg).reason,"POLICY_DENIED")
        with self.assertRaises(ValueError):
            b.publish("reviewer","stale",approved_digest=competing.digest)
        self.assertEqual(len(a.audit("audit")["records"]),3)
        self.assertEqual(gateway.calls,1)


if __name__=="__main__":
    unittest.main()
