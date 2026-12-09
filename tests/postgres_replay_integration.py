"""Run only against an explicitly provisioned disposable PostgreSQL test DB."""
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import unittest

import psycopg

from aegissec_agent.postgres_replay import PostgresReplayStore


class PostgresIntegration(unittest.TestCase):
    def test_atomic_shared_nonce_and_boundaries(self):
        dsn=os.environ["AEGISSEC_TEST_POSTGRES_DSN"]
        def connect():
            return psycopg.connect(dsn,connect_timeout=3)
        with connect() as db:
            # Fresh CI database only. No DROP or reset operation.
            db.execute(Path("examples/agent-security/postgres-replay.sql").read_text())
            db.execute("INSERT INTO aegissec_replay.boundaries (tenant,audience) VALUES (%s,%s)",
                       ("fixture","mcp:gateway"))
        def reserve(_):
            store=PostgresReplayStore(connect,tenant="fixture",audience="mcp:gateway")
            return store.reserve(tenant="fixture",audience="mcp:gateway",sender="planner",
                                 nonce="0"*32,issued_at=1000,now=1000,capacity=10)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(reserve,range(8)))
        self.assertEqual(results.count(None),1)
        self.assertEqual(results.count("REPLAY_DETECTED"),7)
        self.assertEqual(reserve(0),"REPLAY_DETECTED")


if __name__=="__main__":
    unittest.main()
