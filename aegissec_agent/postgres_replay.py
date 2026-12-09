"""Optional shared PostgreSQL nonce store using a trusted Psycopg 3 factory.

No driver is imported by the default toolkit. Provision schema/rows separately
with an administrator. Each reserve call needs its own fresh connection.
"""
from __future__ import annotations


class PostgresReplayStore:
    def __init__(self, connect, *, tenant, audience):
        if not callable(connect) or not isinstance(tenant,str) or not tenant or not isinstance(audience,str) or not audience:
            raise ValueError("Invalid replay configuration")
        self._connect = connect
        self.tenant = tenant
        self.audience = audience

    def reserve(self, *, tenant, audience, sender, nonce, issued_at, now, capacity):
        if (tenant,audience)!=(self.tenant,self.audience):
            return "REPLAY_BOUNDARY_MISMATCH"
        scope = (tenant,audience)
        try:
            # Psycopg 3 connection context commits on success, rolls back on
            # exceptions and closes. Require transactional READ COMMITTED.
            with self._connect() as db:
                if db.autocommit:
                    return "REPLAY_STORE_UNAVAILABLE"
                with db.cursor() as cur:
                    cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    cur.execute("SET LOCAL lock_timeout = '2s'")
                    cur.execute("SET LOCAL statement_timeout = '3s'")
                    cur.execute("SET LOCAL synchronous_commit = on")
                    cur.execute("SELECT last_now FROM aegissec_replay.boundaries "
                                "WHERE tenant=%s AND audience=%s FOR UPDATE",scope)
                    row=cur.fetchone()
                    if row is None:
                        return "REPLAY_BOUNDARY_MISMATCH"
                    if now<row[0]:
                        return "CLOCK_ROLLBACK"
                    cur.execute("UPDATE aegissec_replay.boundaries SET last_now=%s "
                                "WHERE tenant=%s AND audience=%s",(now,*scope))
                    cur.execute("DELETE FROM aegissec_replay.nonces WHERE tenant=%s "
                                "AND audience=%s AND expires<%s",(*scope,now))
                    cur.execute("SELECT 1 FROM aegissec_replay.nonces WHERE tenant=%s "
                                "AND audience=%s AND sender=%s AND nonce=%s",(*scope,sender,nonce))
                    if cur.fetchone():
                        return "REPLAY_DETECTED"
                    cur.execute("SELECT count(*) FROM aegissec_replay.nonces "
                                "WHERE tenant=%s AND audience=%s",scope)
                    if cur.fetchone()[0]>=capacity:
                        return "REPLAY_CACHE_FULL"
                    cur.execute("INSERT INTO aegissec_replay.nonces VALUES (%s,%s,%s,%s,%s)",
                                (*scope,sender,nonce,issued_at+3600))
            return None  # only after successful commit
        except Exception:
            return "REPLAY_STORE_UNAVAILABLE"
