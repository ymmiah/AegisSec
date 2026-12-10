"""Disposable PostgreSQL CI only. No network delivery or external effects."""
import hashlib
import json
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.behaviour_monitor import BehaviourMonitor
from aegissec_agent.control_plane import PolicyRule
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.incident_containment import ContainmentStore
from aegissec_agent.postgres_replay import PostgresReplayStore
from aegissec_agent.receiver_enforcement import TransactionalReceiver
from aegissec_agent.secure_dispatch import SecureDispatch
from aegissec_agent.secure_handoff import SecureHandoff
from aegissec_agent.shared_identity import CredentialChange, SharedIdentityRegistry, sign_credential_change
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.soc_events import EventStore
from aegissec_agent.structured_protocol import RoutePermission, StructuredCommunicationGuard
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard


class HandoffIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            db.execute(Path("examples/agent-security/postgres-handoff.sql").read_text())
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('handofffixture')")
            db.execute("INSERT INTO aegissec_replay.boundaries (tenant,audience) VALUES "
                       "('handofffixture','mcp:gateway')")
            db.execute("CREATE TABLE aegissec_receiver.handoff_effects (operation_id text PRIMARY KEY)")

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_end_to_end_handoff_and_revocation(self):
        tenant,audience="handofffixture","mcp:gateway"
        key,approval_key=b"m"*32,b"a"*32
        now=int(time.time())
        scope=("mcp","gateway","planner")
        coord=SharedContainment(self.connect,tenant=tenant,scopes={scope},
                                approver_keys={"hold-reviewer":b"h"*32})
        policy=SharedPolicy(coord,roles={"operator":{"proposer"},"reviewer":{"reviewer"}})
        policy.initialise()
        rule=PolicyRule("mcp","gateway","planner","worker","tools/call","fixture")
        proposal=policy.propose("operator","allow",{rule},expected_revision=0)
        policy.publish("reviewer","allow",approved_digest=proposal.digest)
        identity=SharedIdentityRegistry(coord,audience=audience,resolve_secret=lambda ref:key,
                    requesters={"operator"},approver_keys={"reviewer":approval_key})
        identity.initialise()
        plan=CredentialChange(tenant,audience,"planner","REGISTER","operator","reviewer",
                              "0"*32,now-5,now+120)
        self.assertEqual(identity.apply(sign_credential_change(plan,approval_key)),"APPLIED")
        add=replace(plan,action="ADD",approval_id="1"*32,key_id="key",secret_ref="ref",
                    fingerprint=hashlib.sha256(key).hexdigest(),valid_from=now-60,valid_until=now+600)
        self.assertEqual(identity.apply(sign_credential_change(add,approval_key)),"APPLIED")
        queue=SecureHandoff(self.connect,tenant=tenant,queue_key=b"q"*32)
        queue.initialise()
        second=SecureHandoff(self.connect,tenant=tenant,queue_key=b"q"*32)
        conn=AuthenticatedConnection("mcp","gateway",tenant,"planner","worker")
        def message(op,nonce):
            body=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"fixture","arguments":{"operation":op}}}).encode()
            return sign_envelope(AgentEnvelope(tenant,audience,"planner","worker",nonce*32,now,
                "application/json",body,key_id="key"),key)
        def operation(c,e):
            return json.loads(e.payload)["params"]["arguments"]["operation"]
        def execute(cur,c,e):
            cur.execute("INSERT INTO aegissec_receiver.handoff_effects VALUES (%s)",(operation(c,e),))
            return True
        receiver=TransactionalReceiver(policy,identity,native_authorise=lambda c,e:True,
            classify_sensitive=lambda c,e:False,operation_identity=operation,execute=execute)
        receiver.initialise()
        with TemporaryDirectory() as tmp:
            path=Path(tmp)
            local=ContainmentStore.provision(path/"holds.db",tenant=tenant,scopes={scope},
                approver_keys={"reviewer":b"h"*32})
            events=EventStore.provision(path/"events.db",tenant=tenant,redaction_key=b"r"*32)
            guard=StructuredCommunicationGuard({("planner","worker")},protocol="mcp",
                permissions={RoutePermission("planner","worker","tools/call","fixture")})
            verifier=EnvelopeVerifier(guard,tenant=tenant,audience=audience,sender_keys={},
                identity_registry=identity,replay_store=PostgresReplayStore(self.connect,
                    tenant=tenant,audience=audience))
            gateway=SecureDispatch(TransportGuard(verifier,protocol="mcp",endpoint="gateway"),
                local,BehaviourMonitor({("mcp","gateway",tenant,"planner")}),events,
                authorise=lambda c,e:True,classify_sensitive=lambda c,e:False,
                deliver=lambda *args:False,handoff=queue)
            first=message("one","0")
            self.assertFalse(policy.dispatch(gateway,conn,replace(first,signature="0"*64)).delivered)
            self.assertEqual(queue.report()["records"],[])
            queued=policy.dispatch(gateway,conn,first)
            self.assertEqual(queued.reason,"HANDOFF_QUEUED")
            self.assertFalse(queued.delivered)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(lambda q:q.process_one(receiver,authenticate=lambda e:conn).state,
                                      [queue,second]))
            self.assertEqual(sorted(results),["COMMITTED","EMPTY"])
            later=message("two","1")
            self.assertEqual(policy.dispatch(gateway,conn,later).reason,"HANDOFF_QUEUED")
            # Revocation committed after enqueue, before receiver processing.
            revoke=replace(plan,action="REVOKE_KEY",approval_id="2"*32,key_id="key")
            self.assertEqual(identity.apply(sign_credential_change(revoke,approval_key)),"APPLIED")
            self.assertEqual(second.process_one(receiver,authenticate=lambda e:conn).state,"BLOCKED")
            with self.connect() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM aegissec_receiver.handoff_effects").fetchone()[0],1)
            self.assertEqual({r["state"] for r in queue.report()["records"]},{"COMMITTED","BLOCKED"})

    def test_abandoned_claim_not_retried(self):
        queue=SecureHandoff(self.connect,tenant="crashfixture",queue_key=b"c"*32)
        queue.initialise()
        conn=AuthenticatedConnection("mcp","gateway","crashfixture","planner","worker")
        msg=sign_envelope(AgentEnvelope("crashfixture","mcp:gateway","planner","worker","0"*32,
            int(time.time()),"application/json",b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            key_id="key"),b"m"*32)
        # Synthetic post-authorisation fixture, no real receiver call.
        self.assertEqual(queue.enqueue(conn,msg).state,"QUEUED")
        self.assertIsNotNone(queue._claim())
        self.assertIsNone(queue._claim())
        self.assertEqual(queue.enqueue(conn,msg).state,"DUPLICATE")
        self.assertEqual(queue.report()["records"][0]["state"],"CLAIMED")

if __name__=="__main__":
    unittest.main()
