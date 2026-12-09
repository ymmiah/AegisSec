"""Shared PostgreSQL communication holds and cooperative dispatch coordination.

The trusted host supplies a fresh Psycopg 3 connection factory. All participating
dispatchers and administrative writers must use the same authoritative primary
and tenant lock. This is not an atomic network delivery or fencing protocol.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import contextmanager
from dataclasses import asdict

from .agent_envelopes import AgentEnvelope
from .incident_containment import ResponsePlan, _id, _valid, _signed_bytes, _SIG
from .secure_dispatch import DispatchResult
from .transport_security import AuthenticatedConnection


class SharedContainment:
    def __init__(self, connect, *, tenant, scopes, approver_keys, audit_capacity=50000):
        if not callable(connect) or not _id(tenant):
            raise ValueError("Invalid database factory or tenant")
        if not isinstance(scopes, (set, frozenset)) or not 1 <= len(scopes) <= 4096:
            raise ValueError("Invalid scopes")
        for scope in scopes:
            if (not isinstance(scope, tuple) or len(scope) != 3
                    or scope[0] not in ("mcp", "a2a")
                    or not all(_id(v) for v in scope[1:])):
                raise ValueError("Invalid scope")
        if (not isinstance(approver_keys, dict) or not 1 <= len(approver_keys) <= 128
                or any(not _id(name) or not isinstance(key, bytes) or len(key) < 32
                       for name, key in approver_keys.items())
                or len(set(approver_keys.values())) != len(approver_keys)):
            raise ValueError("Invalid approver keys")
        if type(audit_capacity) is not int or not 1 <= audit_capacity <= 100000:
            raise ValueError("Invalid audit capacity")
        self._connect = connect
        self.tenant = tenant
        self._scopes = frozenset(scopes)
        self._keys = dict(approver_keys)
        self._capacity = audit_capacity

    @contextmanager
    def _transaction(self):
        # Fresh non-autocommit connection. All holds and sends for this tenant
        # acquire this row first. Replay uses its own schema and connection.
        with self._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cur.execute("SET LOCAL lock_timeout = '2s'")
                cur.execute("SET LOCAL statement_timeout = '3s'")
                cur.execute("SET LOCAL synchronous_commit = on")
                cur.execute("SELECT last_now FROM aegissec_control.boundaries "
                            "WHERE tenant=%s FOR UPDATE", (self.tenant,))
                row = cur.fetchone()
                if row is None:
                    raise ValueError("Missing tenant boundary")
                cur.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                now = cur.fetchone()[0]
                if not 0 <= now <= 253402300799 or now < row[0]:
                    raise ValueError("Database clock rollback")
                cur.execute("UPDATE aegissec_control.boundaries SET last_now=%s WHERE tenant=%s",
                            (now, self.tenant))
                yield cur, now

    def _state(self, cur, scope):
        cur.execute("SELECT revision,hold_until FROM aegissec_control.holds "
                    "WHERE tenant=%s AND protocol=%s AND endpoint=%s AND principal=%s",
                    (self.tenant, *scope))
        return cur.fetchone() or (0, 0)

    def apply(self, plan: ResponsePlan):
        """Commit an exact, independently approved hold/release and its audit."""
        if not _valid(plan) or plan.tenant != self.tenant:
            return "INVALID_APPROVAL"
        scope = (plan.protocol, plan.endpoint, plan.principal)
        if scope not in self._scopes:
            return "OUT_OF_SCOPE"
        key = self._keys.get(plan.approver)
        if (key is None or not isinstance(plan.signature, str)
                or _SIG.fullmatch(plan.signature) is None
                or not hmac.compare_digest(plan.signature,
                    hmac.new(key, _signed_bytes(plan), hashlib.sha256).hexdigest())):
            return "INVALID_SIGNATURE"
        try:
            with self._transaction() as (cur, now):
                if not plan.issued_at <= now < plan.expires_at:
                    return "APPROVAL_NOT_CURRENT"
                cur.execute("SELECT 1 FROM aegissec_control.approvals WHERE tenant=%s AND approval_id=%s",
                            (self.tenant, plan.approval_id))
                if cur.fetchone():
                    return "APPROVAL_REPLAY"
                revision, until = self._state(cur, scope)
                if revision != plan.expected_revision:
                    return "STALE_REVISION"
                if plan.action == "HOLD" and plan.hold_until <= now:
                    return "HOLD_EXPIRED"
                if plan.action == "RELEASE" and until <= now:
                    return "NO_ACTIVE_HOLD"
                cur.execute("SELECT count(*) FROM aegissec_control.approvals WHERE tenant=%s",
                            (self.tenant,))
                if cur.fetchone()[0] >= self._capacity:
                    return "AUDIT_CAPACITY_REACHED"
                fields = asdict(plan)
                del fields["signature"]
                cur.execute("INSERT INTO aegissec_control.approvals "
                            "(tenant,approval_id,accepted_at,plan_json) VALUES (%s,%s,%s,%s)",
                            (self.tenant, plan.approval_id, now, json.dumps(fields, sort_keys=True)))
                cur.execute("INSERT INTO aegissec_control.holds VALUES (%s,%s,%s,%s,%s,%s) "
                            "ON CONFLICT(tenant,protocol,endpoint,principal) DO UPDATE SET "
                            "revision=excluded.revision,hold_until=excluded.hold_until",
                            (self.tenant, *scope, revision + 1, plan.hold_until))
            return "APPLIED"
        except Exception:
            # A failed commit can have an unknown outcome. Inspect authoritative
            # state and audit before retrying; do not claim a hold was applied.
            return "SHARED_STATE_UNAVAILABLE"

    def dispatch(self, gateway, connection, envelope):
        """Apply shared holds before the existing local SecureDispatch chain.

        Holding the database row coordinates healthy cooperating sessions.
        Loss of the DB session can release the lock during an external send.
        Therefore this is not fencing and must not be used to guarantee
        immediate revocation under network partitions.
        """
        def refused(reason):
            return DispatchResult(False, "BLOCK", reason, "NOT_ATTEMPTED")
        if (not isinstance(connection, AuthenticatedConnection)
                or not isinstance(envelope, AgentEnvelope)
                or connection.tenant != self.tenant or envelope.tenant != self.tenant
                or connection.principal != envelope.sender
                or connection.recipient != envelope.recipient
                or envelope.audience != f"{connection.protocol}:{connection.endpoint}"):
            return refused("SHARED_SCOPE_MISMATCH")
        scope = (connection.protocol, connection.endpoint, connection.principal)
        if not all(isinstance(v, str) for v in scope) or scope not in self._scopes:
            return refused("SHARED_SCOPE_MISMATCH")
        attempted = False
        try:
            with self._transaction() as (cur, now):
                _, until = self._state(cur, scope)
                if until > now:
                    return refused("SHARED_AGENT_HELD")
                attempted = True
                result = gateway.dispatch(connection, envelope)
                if not isinstance(result, DispatchResult):
                    raise ValueError("Invalid gateway outcome")
            return result
        except Exception:
            if attempted:
                # Never retry automatically: external delivery may have occurred.
                return DispatchResult(False, "REVIEW", "SHARED_DELIVERY_UNCONFIRMED",
                                      "UNKNOWN")
            return refused("SHARED_STATE_UNAVAILABLE")

    def audit(self, *, limit=1000):
        """Trusted administrator only; host must authorise the caller."""
        if type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError("Invalid audit limit")
        with self._transaction() as (cur, _):
            cur.execute("SELECT accepted_at,plan_json FROM aegissec_control.approvals "
                        "WHERE tenant=%s ORDER BY accepted_at DESC,approval_id DESC LIMIT %s",
                        (self.tenant, limit + 1))
            rows = cur.fetchall()
        return {"truncated": len(rows) > limit,
                "records": [{"accepted_at": stamp, "plan": json.loads(plan)}
                            for stamp, plan in rows[:limit]]}
