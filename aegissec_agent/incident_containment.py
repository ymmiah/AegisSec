"""Approval-bound local communication holds, not infrastructure quarantine.

Only a trusted host may sign approvals or call the state-changing methods.
The host authenticates human approvers, confirms incident authority and scope,
and serialises enforcement with dispatch. Models never receive signing keys.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from .communication import CommunicationDecision
from .transport_security import AuthenticatedConnection

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SIG = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_TIME = 253402300799


def _id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


@dataclass(frozen=True)
class ResponsePlan:
    tenant: str
    protocol: str
    endpoint: str
    principal: str
    incident: str
    requester: str
    approver: str
    action: str
    expected_revision: int
    approval_id: str
    issued_at: int
    expires_at: int
    hold_until: int
    signature: str = ""


def _valid(plan):
    return (
        isinstance(plan, ResponsePlan)
        and all(_id(v) for v in (plan.tenant, plan.endpoint, plan.principal,
                                plan.incident, plan.requester, plan.approver))
        and plan.requester != plan.approver
        and plan.protocol in ("mcp", "a2a")
        and plan.action in ("HOLD", "RELEASE")
        and isinstance(plan.approval_id, str) and _NONCE.fullmatch(plan.approval_id) is not None
        and all(type(v) is int and 0 <= v <= _MAX_TIME for v in
                (plan.expected_revision, plan.issued_at, plan.expires_at, plan.hold_until))
        and 0 < plan.expires_at - plan.issued_at <= 300
        and (plan.hold_until == 0 if plan.action == "RELEASE"
             else 0 < plan.hold_until - plan.issued_at <= 3600)
    )


def _signed_bytes(plan):
    fields = asdict(plan)
    del fields["signature"]
    return json.dumps(["aegissec-response-approval-v1", fields], sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign_response_plan(plan: ResponsePlan, key: bytes) -> ResponsePlan:
    """Use only after a separate human has explicitly approved this exact plan."""
    if not _valid(plan) or not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("Invalid plan or approval key")
    return replace(plan, signature=hmac.new(key, _signed_bytes(plan), hashlib.sha256).hexdigest())


@dataclass(frozen=True)
class ContainmentStatus:
    allowed: bool
    reason: str
    revision: int = 0
    hold_until: int = 0


class ContainmentStore:
    """Single-host durable holds and accepted-approval audit records.

    Approved actions are bound to a revision and one-time approval ID.
    Rejected attempts must be recorded by the trusted host's audit system.
    """

    def __init__(self, path, *, tenant, scopes, approver_keys,
                 clock=time.time, audit_capacity=50000):
        if not _id(tenant) or not isinstance(scopes, (set, frozenset)) or not 1 <= len(scopes) <= 4096:
            raise ValueError("Invalid tenant or scope")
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
        self.path = Path(path).resolve()
        self.tenant = tenant
        self._scopes = frozenset(scopes)
        self._keys = dict(approver_keys)
        self._clock = clock
        self._capacity = audit_capacity
        with closing(self._connect()) as db:
            self._boundary(db)

    @classmethod
    def provision(cls, path, *, tenant, **kwargs):
        if not _id(tenant):
            raise ValueError("Invalid tenant")
        path = Path(path).resolve()
        # Provision once in an administrator-owned, private directory.
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("CREATE TABLE boundary (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "tenant TEXT NOT NULL, last_now INTEGER NOT NULL)")
            db.execute("INSERT INTO boundary VALUES (1, ?, -1)", (tenant,))
            db.execute("CREATE TABLE holds (protocol TEXT, endpoint TEXT, principal TEXT, "
                       "revision INTEGER NOT NULL, hold_until INTEGER NOT NULL, "
                       "PRIMARY KEY(protocol, endpoint, principal))")
            db.execute("CREATE TABLE approvals (approval_id TEXT PRIMARY KEY, "
                       "accepted_at INTEGER NOT NULL, plan_json TEXT NOT NULL)")
        return cls(path, tenant=tenant, **kwargs)

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
        try:
            db.execute("PRAGMA synchronous = FULL")
        except Exception:
            db.close()
            raise
        return db

    def _boundary(self, db):
        row = db.execute("SELECT tenant, last_now FROM boundary WHERE id=1").fetchone()
        if row is None or row[0] != self.tenant:
            raise ValueError("Containment boundary mismatch")
        return row[1]

    def _now(self, db):
        now = int(self._clock())
        if not 0 <= now <= _MAX_TIME or now < self._boundary(db):
            raise ValueError("Clock rollback or unavailable")
        db.execute("UPDATE boundary SET last_now=? WHERE id=1", (now,))
        return now

    @staticmethod
    def _state(db, scope):
        row = db.execute("SELECT revision, hold_until FROM holds "
                         "WHERE protocol=? AND endpoint=? AND principal=?", scope).fetchone()
        return row or (0, 0)

    def status(self, connection):
        """Check a trusted connection before dispatch; unavailable means deny."""
        if not isinstance(connection, AuthenticatedConnection) or connection.tenant != self.tenant:
            return ContainmentStatus(False, "CONTAINMENT_SCOPE_MISMATCH")
        scope = (connection.protocol, connection.endpoint, connection.principal)
        if not all(isinstance(v, str) for v in scope) or scope not in self._scopes:
            return ContainmentStatus(False, "CONTAINMENT_SCOPE_MISMATCH")
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                now = self._now(db)
                revision, until = self._state(db, scope)
            active = until > now
            return ContainmentStatus(not active, "AGENT_HELD" if active else "NO_ACTIVE_HOLD",
                                     revision, until)
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            return ContainmentStatus(False, "CONTAINMENT_STATE_UNAVAILABLE")

    def apply(self, plan: ResponsePlan) -> str:
        """Apply only an authenticated, scoped, fresh, exact human approval."""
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
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                now = self._now(db)
                if not plan.issued_at <= now < plan.expires_at:
                    return "APPROVAL_NOT_CURRENT"
                if db.execute("SELECT 1 FROM approvals WHERE approval_id=?",
                              (plan.approval_id,)).fetchone():
                    return "APPROVAL_REPLAY"
                revision, until = self._state(db, scope)
                if revision != plan.expected_revision:
                    return "STALE_REVISION"
                if plan.action == "HOLD" and plan.hold_until <= now:
                    return "HOLD_EXPIRED"
                if plan.action == "RELEASE" and until <= now:
                    return "NO_ACTIVE_HOLD"
                if db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] >= self._capacity:
                    return "AUDIT_CAPACITY_REACHED"
                # Keep the entire approved plan except the signature; no messages
                # or keys. The state update and audit insert commit together.
                fields = asdict(plan)
                del fields["signature"]
                db.execute("INSERT INTO approvals VALUES (?, ?, ?)",
                           (plan.approval_id, now, json.dumps(fields, sort_keys=True)))
                db.execute("INSERT INTO holds VALUES (?, ?, ?, ?, ?) "
                           "ON CONFLICT(protocol,endpoint,principal) DO UPDATE SET "
                           "revision=excluded.revision, hold_until=excluded.hold_until",
                           (*scope, revision + 1, plan.hold_until))
            return "APPLIED"
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            return "CONTAINMENT_STATE_UNAVAILABLE"

    def audit(self, *, limit=1000):
        if type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError("Invalid audit limit")
        with closing(self._connect()) as db:
            self._boundary(db)
            rows = db.execute("SELECT accepted_at, plan_json FROM approvals "
                              "ORDER BY accepted_at DESC, rowid DESC LIMIT ?", (limit + 1,)).fetchall()
        return {"truncated": len(rows) > limit,
                "records": [{"accepted_at": stamp, "plan": json.loads(plan)}
                            for stamp, plan in rows[:limit]]}


class ContainmentTransport:
    """Enforce holds at the application boundary before the normal guard.

    Host must apply native authentication first and recheck/serialise dispatch
    with response changes. Already-running actions are not cancelled here.
    """

    def __init__(self, transport, store: ContainmentStore):
        self._transport = transport
        self._store = store

    def evaluate(self, connection, envelope, *, body, content_type, sensitive_action):
        status = self._store.status(connection)
        if not status.allowed:
            return CommunicationDecision("BLOCK", status.reason,
                                         len(body) if isinstance(body, bytes) else 0)
        return self._transport.evaluate(connection, envelope, body=body,
                                        content_type=content_type,
                                        sensitive_action=sensitive_action)
