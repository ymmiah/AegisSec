"""Disposable CI PostgreSQL only. Requires containment migration first."""
import hashlib
import os
import time
import unittest
from dataclasses import replace
from pathlib import Path

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.postgres_replay import PostgresReplayStore
from aegissec_agent.shared_identity import CredentialChange, SharedIdentityRegistry, sign_credential_change


class SharedIdentityIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with cls.connect() as db:
            db.execute(Path("examples/agent-security/postgres-identity.sql").read_text())
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('identityfixture')")
            db.execute("INSERT INTO aegissec_replay.boundaries (tenant,audience) VALUES "
                       "('identityfixture','mcp:gateway')")

    @classmethod
    def connect(cls):
        return psycopg.connect(cls.dsn,connect_timeout=3)

    def test_shared_rotation_revocation_and_audit(self):
        tenant="identityfixture"
        audience="mcp:gateway"
        secrets={"old-ref":b"o"*32,"new-ref":b"n"*32}
        approval_key=b"a"*32
        def registry():
            coord=SharedContainment(self.connect,tenant=tenant,scopes={("mcp","gateway","planner")},
                                   approver_keys={"hold-reviewer":b"h"*32})
            return SharedIdentityRegistry(coord,audience=audience,resolve_secret=secrets.get,
                requesters={"operator"},approver_keys={"reviewer":approval_key})
        a,b=registry(),registry()
        a.initialise()
        now=int(time.time())
        plan=CredentialChange(tenant,audience,"planner","REGISTER","operator","reviewer",
                              "0"*32,now-5,now+120)
        def apply(store, change):
            return store.apply(sign_credential_change(change,approval_key))
        self.assertEqual(apply(a,plan),"APPLIED")
        self.assertEqual(apply(b,plan),"APPROVAL_REPLAY")
        old=replace(plan,action="ADD",approval_id="1"*32,key_id="old",secret_ref="old-ref",
                    valid_from=now-60,valid_until=now+600,
                    fingerprint=hashlib.sha256(secrets["old-ref"]).hexdigest())
        new=replace(old,approval_id="2"*32,key_id="new",secret_ref="new-ref",
                    valid_until=now+1200,fingerprint=hashlib.sha256(secrets["new-ref"]).hexdigest())
        self.assertEqual(apply(a,old),"APPLIED")
        self.assertEqual(apply(b,new),"APPLIED")
        def verifier(store):
            return EnvelopeVerifier(CommunicationGuard({("planner","worker")}),
                tenant=tenant,audience=audience,sender_keys={},identity_registry=store,
                replay_store=PostgresReplayStore(self.connect,tenant=tenant,audience=audience))
        va,vb=verifier(a),verifier(b)
        msg=AgentEnvelope(tenant,audience,"planner","worker","0"*32,now,
                          "text/plain",b"synthetic",key_id="old")
        self.assertTrue(va.evaluate(sign_envelope(msg,secrets["old-ref"]),sensitive_action=False).allowed)
        switched=replace(msg,key_id="new")
        self.assertEqual(vb.evaluate(sign_envelope(switched,secrets["new-ref"]),
                         sensitive_action=False).reason,"REPLAY_DETECTED")
        revoke=replace(plan,action="REVOKE_KEY",approval_id="3"*32,key_id="old")
        self.assertEqual(apply(b,revoke),"APPLIED")
        self.assertEqual(va.evaluate(sign_envelope(replace(msg,nonce="1"*32),secrets["old-ref"]),
                         sensitive_action=False).reason,"CREDENTIAL_REVOKED")
        self.assertTrue(vb.evaluate(sign_envelope(replace(switched,nonce="2"*32),secrets["new-ref"]),
                         sensitive_action=False).allowed)
        self.assertEqual([r["key_id"] for r in a.rotation_due(within_seconds=1800)["records"]],["new"])
        self.assertEqual(apply(a,replace(plan,action="REVOKE_SENDER",approval_id="4"*32)),"APPLIED")
        self.assertEqual(vb.evaluate(sign_envelope(replace(switched,nonce="3"*32),secrets["new-ref"]),
                         sensitive_action=False).reason,"CREDENTIAL_REVOKED")
        report=b.audit()
        self.assertEqual(len(report["records"]),5)
        self.assertNotIn("secret_ref",str(report))


if __name__=="__main__":
    unittest.main()
