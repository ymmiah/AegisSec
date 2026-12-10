"""Disposable PostgreSQL CI only. Effects are synthetic rows in same transaction."""
import hashlib
import json
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope, sign_envelope
from aegissec_agent.control_plane import PolicyRule
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.incident_containment import ResponsePlan, sign_response_plan
from aegissec_agent.receiver_enforcement import TransactionalReceiver
from aegissec_agent.shared_identity import CredentialChange, SharedIdentityRegistry, sign_credential_change
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.transport_security import AuthenticatedConnection


class ReceiverIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            db.execute(Path("examples/agent-security/postgres-receiver.sql").read_text())
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('receiverfixture')")
            db.execute("CREATE TABLE aegissec_receiver.fixture_effects (operation_id text PRIMARY KEY)")

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_transactional_receiver_authority_and_idempotency(self):
        tenant="receiverfixture"
        audience="mcp:gateway"
        message_key=b"m"*32
        approval_key=b"a"*32
        hold_key=b"h"*32
        now=int(time.time())
        coord=SharedContainment(self.connect,tenant=tenant,scopes={("mcp","gateway","planner")},
                                approver_keys={"hold-reviewer":hold_key})
        policy=SharedPolicy(coord,roles={"operator":{"proposer"},"reviewer":{"reviewer"}})
        policy.initialise()
        rule=PolicyRule("mcp","gateway","planner","worker","tools/call","fixture")
        proposal=policy.propose("operator","allow",{rule},expected_revision=0)
        policy.publish("reviewer","allow",approved_digest=proposal.digest)
        identity=SharedIdentityRegistry(coord,audience=audience,resolve_secret=lambda ref:message_key,
            requesters={"operator"},approver_keys={"reviewer":approval_key})
        identity.initialise()
        plan=CredentialChange(tenant,audience,"planner","REGISTER","operator","reviewer",
                              "0"*32,now-5,now+120)
        self.assertEqual(identity.apply(sign_credential_change(plan,approval_key)),"APPLIED")
        add=replace(plan,action="ADD",approval_id="1"*32,key_id="key",secret_ref="ref",
                    valid_from=now-60,valid_until=now+600,
                    fingerprint=hashlib.sha256(message_key).hexdigest())
        self.assertEqual(identity.apply(sign_credential_change(add,approval_key)),"APPLIED")
        conn=AuthenticatedConnection("mcp","gateway",tenant,"planner","worker")
        def operation(c,e):
            return json.loads(e.payload)["params"]["arguments"]["operation"]
        def execute(cur,c,e):
            op=operation(c,e)
            cur.execute("INSERT INTO aegissec_receiver.fixture_effects VALUES (%s)",(op,))
            if op=="fail":
                raise RuntimeError("synthetic failure")
            return True
        options=dict(native_authorise=lambda c,e:True,classify_sensitive=lambda c,e:False,
                     operation_identity=operation,execute=execute)
        a,b=TransactionalReceiver(policy,identity,**options),TransactionalReceiver(policy,identity,**options)
        a.initialise()
        def message(op,nonce,extra=""):
            data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"fixture","arguments":{"operation":op,"extra":extra}}}).encode()
            return sign_envelope(AgentEnvelope(tenant,audience,"planner","worker",nonce*32,now,
                "application/json",data,key_id="key"),message_key)
        def receive(r,msg):
            return r.receive(conn,msg,actual_body=msg.payload,actual_content_type=msg.content_type)
        msg=message("once","0")
        bad=replace(msg,signature="0"*64)
        self.assertEqual(receive(a,bad).reason,"INVALID_SIGNATURE")
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes=list(pool.map(lambda i:receive(a if i%2 else b,msg).status,range(8)))
        self.assertEqual(outcomes.count("COMMITTED"),1)
        self.assertEqual(outcomes.count("DUPLICATE"),7)
        self.assertEqual(receive(b,message("once","1")).status,"DUPLICATE")
        self.assertEqual(receive(b,message("once","2","changed")).reason,"BUSINESS_OPERATION_CONFLICT")
        self.assertEqual(receive(b,message("different","0")).reason,"RECEIVER_NONCE_REPLAY")
        self.assertEqual(receive(a,message("fail","3")).status,"UNCONFIRMED")
        with self.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM aegissec_receiver.fixture_effects").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT count(*) FROM aegissec_receiver.operations WHERE tenant=%s",
                                       (tenant,)).fetchone()[0],1)
        hold=ResponsePlan(tenant,"mcp","gateway","planner","INC-1","operator","hold-reviewer",
                          "HOLD",0,"4"*32,now-5,now+120,now+180)
        self.assertEqual(coord.apply(sign_response_plan(hold,hold_key)),"APPLIED")
        self.assertEqual(receive(a,message("held","4")).reason,"SHARED_AGENT_HELD")
        release=replace(hold,action="RELEASE",expected_revision=1,approval_id="5"*32,hold_until=0)
        self.assertEqual(coord.apply(sign_response_plan(release,hold_key)),"APPLIED")
        remove=policy.propose("operator","remove",set(),expected_revision=1)
        policy.publish("reviewer","remove",approved_digest=remove.digest)
        self.assertEqual(receive(b,message("denied","5")).reason,"POLICY_DENIED")
        restore=policy.propose("operator","restore",{rule},expected_revision=2)
        policy.publish("reviewer","restore",approved_digest=restore.digest)
        revoke=replace(plan,action="REVOKE_KEY",approval_id="6"*32,key_id="key")
        self.assertEqual(identity.apply(sign_credential_change(revoke,approval_key)),"APPLIED")
        self.assertEqual(receive(a,message("revoked","6")).reason,"CREDENTIAL_REVOKED")

if __name__=="__main__":
    unittest.main()
