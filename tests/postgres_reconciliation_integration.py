"""Disposable PostgreSQL CI only. Reconciliation must never write or execute."""
import hashlib
import os
import time
import unittest

import psycopg

from aegissec_agent.agent_envelopes import AgentEnvelope, sign_envelope
from aegissec_agent.handoff_reconciliation import HandoffReconciler
from aegissec_agent.secure_handoff import SecureHandoff
from aegissec_agent.transport_security import AuthenticatedConnection


class ReconciliationIntegration(unittest.TestCase):
    @classmethod
    def connect(cls):
        return psycopg.connect(os.environ["AEGISSEC_TEST_POSTGRES_DSN"], connect_timeout=3)

    def test_snapshot_correlations_and_integrity(self):
        # All schemas are provisioned by preceding disposable CI tests.
        tenant = "reconcilefixture"
        with self.connect() as db:
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES (%s)", (tenant,))
            db.execute("INSERT INTO aegissec_receiver.boundaries VALUES (%s)", (tenant,))
        queue = SecureHandoff(self.connect, tenant=tenant, queue_key=b"q"*32, capacity=5)
        queue.initialise()
        conn = AuthenticatedConnection("mcp","gateway",tenant,"planner","worker")
        now = int(time.time())
        def message(nonce):
            return sign_envelope(AgentEnvelope(tenant,"mcp:gateway","planner","worker",nonce*32,
                now,"application/json",b'{"jsonrpc":"2.0","id":1,"method":"ping"}',key_id="key"),b"m"*32)
        messages = [message(str(i)) for i in range(5)]
        ids = [queue.enqueue(conn,msg).operation for msg in messages]
        # Synthetic receiver commit evidence and crash after execution.
        for i in (0,1):
            self.assertEqual(queue._claim()[0], ids[i])
        queue._finish(ids[0], "COMMITTED")
        with self.connect() as db:
            for i in (0,1):
                msg = messages[i]
                db.execute("INSERT INTO aegissec_receiver.operations VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (tenant,msg.audience,msg.sender,msg.recipient,"op-"+str(i),msg.nonce,
                     hashlib.sha256(msg.payload).hexdigest(),1,now))
            db.execute("UPDATE aegissec_handoff.requests SET state='DUPLICATE' "
                       "WHERE tenant=%s AND operation=%s", (tenant,ids[2]))
            db.execute("UPDATE aegissec_handoff.requests SET state='COMMITTED' "
                       "WHERE tenant=%s AND operation=%s", (tenant,ids[3]))
            db.execute("UPDATE aegissec_handoff.requests SET payload=%s "
                       "WHERE tenant=%s AND operation=%s", (b"tampered",tenant,ids[4]))
        reconciler = HandoffReconciler(queue, connect=self.connect)
        report = reconciler.report()
        self.assertTrue(report["available"])
        self.assertTrue(report["capacity_reached"])
        self.assertEqual(report["total"],5)
        self.assertEqual([r["finding"] for r in report["records"]],[
            "EXACT_RECEIPT_PRESENT","COMMIT_EVIDENCE_REVIEW",
            "DUPLICATE_REQUIRES_BUSINESS_CORRELATION","MISSING_EXACT_RECEIPT",
            "QUEUE_INTEGRITY_FAILURE"])
        self.assertTrue(reconciler.report(limit=2)["truncated"])
        self.assertNotIn("payload",str(report))
        self.assertEqual(queue.report()["records"][-2]["state"],"CLAIMED")
        # Closed connection simulates a broken connection before a snapshot.
        def closed():
            db=self.connect()
            db.close()
            return db
        self.assertFalse(HandoffReconciler(queue,connect=closed).report()["available"])


if __name__ == "__main__":
    unittest.main()
