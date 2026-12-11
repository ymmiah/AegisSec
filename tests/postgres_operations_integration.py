"""Disposable PostgreSQL CI only; creates a separate fresh fixture database."""
import os
import unittest

import psycopg
from psycopg.conninfo import make_conninfo

from aegissec_agent.control_plane import _digest
from aegissec_agent.operations import install_fresh, readiness


class OperationsIntegration(unittest.TestCase):
    def test_atomic_install_and_readiness(self):
        dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        with psycopg.connect(dsn,autocommit=True,connect_timeout=3) as admin:
            admin.execute("CREATE DATABASE aegissec_readiness_fixture")
        fresh=make_conninfo(dsn,dbname="aegissec_readiness_fixture")
        def connect():
            return psycopg.connect(fresh,connect_timeout=3)
        result=install_fresh(connect,approved=True)
        self.assertEqual(len(result["installed"]),7)
        with self.assertRaises(ValueError):
            install_fresh(connect,approved=True)
        before=readiness(connect,tenant="fixture",audience="mcp:gateway")
        self.assertTrue(before["available"])
        self.assertFalse(before["ready"])
        with connect() as db:
            db.execute("INSERT INTO aegissec_control.boundaries (tenant) VALUES ('fixture')")
            db.execute("INSERT INTO aegissec_replay.boundaries (tenant,audience) VALUES ('fixture','mcp:gateway')")
            db.execute("INSERT INTO aegissec_control.identity_boundaries VALUES ('fixture','mcp:gateway')")
            db.execute("INSERT INTO aegissec_receiver.boundaries VALUES ('fixture')")
            db.execute("INSERT INTO aegissec_handoff.boundaries VALUES ('fixture',%s)",("0"*64,))
            db.execute("INSERT INTO aegissec_control.policy_revisions VALUES ('fixture',0,'[]',%s)",
                       (_digest("fixture",0,"[]"),))
        after=readiness(connect,tenant="fixture",audience="mcp:gateway")
        self.assertTrue(after["ready"])
        self.assertTrue(after["review_required"])
        self.assertEqual(after["active_credential_count"],0)
        self.assertFalse(readiness(connect,tenant="fixture",audience="mcp:gateway",
                                   require_direct_ledger=True)["ready"])
        self.assertFalse(readiness(connect,tenant="other",audience="mcp:gateway")["ready"])

if __name__=="__main__":
    unittest.main()
