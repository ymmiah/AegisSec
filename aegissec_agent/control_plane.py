"""Versioned, tenant-bound structured request policy and administrative approvals.

Trusted host library, not an authentication service. Actor IDs must come from
authenticated administrative sessions. Never expose administrative methods or
database paths to an agent. Native transport authorisation remains mandatory.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

from .agent_envelopes import AgentEnvelope
from .structured_protocol import request_shape
from .transport_security import AuthenticatedConnection

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ROLES = frozenset({"proposer", "reviewer", "auditor"})
_METHODS = {"mcp": {"ping", "tools/call"}, "a2a": {"GetTask"}}


def _id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


@dataclass(frozen=True, order=True)
class PolicyRule:
    protocol: str
    endpoint: str
    sender: str
    recipient: str
    method: str
    target: str = ""


def _valid_rule(rule):
    return (
        isinstance(rule, PolicyRule)
        and isinstance(rule.protocol, str) and rule.protocol in _METHODS
        and all(_id(v) for v in (rule.endpoint, rule.sender, rule.recipient))
        and isinstance(rule.method, str) and rule.method in _METHODS[rule.protocol]
        and (rule.target == "" if rule.method == "ping" else _id(rule.target))
    )


def _encode(rules):
    if not isinstance(rules, (set, frozenset)) or len(rules) > 1024:
        raise ValueError("Use at most 1024 exact rules")
    if not all(_valid_rule(rule) for rule in rules):
        raise ValueError("Invalid policy rule")
    return json.dumps([asdict(rule) for rule in sorted(rules)], sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True)


def _digest(tenant, revision, encoded):
    data = json.dumps(["aegissec-policy-v1", tenant, revision, encoded],
                      separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    expected_revision: int
    digest: str
    expires_at: int


@dataclass(frozen=True)
class PolicyVerdict:
    allowed: bool
    reason: str
    revision: int | None = None


class PolicyControlPlane:
    """Durable, default-deny policy publishing with distinct human approvers.

    RBAC is an immutable snapshot of host-provisioned roles. All workers must
    use the same trusted role configuration. This store records successful
    proposals/publications atomically; host must audit rejected attempts.
    """

    def __init__(self, path, *, tenant, roles, clock=time.time, capacity=10000):
        if not _id(tenant) or not isinstance(roles, dict) or not 1 <= len(roles) <= 256:
            raise ValueError("Invalid tenant or roles")
        for actor, grants in roles.items():
            if not _id(actor) or not isinstance(grants, (set, frozenset)) or not grants or not grants <= _ROLES:
                raise ValueError("Invalid role assignment")
            if {"proposer", "reviewer"} <= grants:
                raise ValueError("Proposer and reviewer roles must be separate")
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid proposal capacity")
        self.path = Path(path).resolve()
        self.tenant = tenant
        self._roles = {actor: frozenset(grants) for actor, grants in roles.items()}
        self._clock = clock
        self._capacity = capacity
        with closing(self._connect()) as db:
            self._boundary(db)

    @classmethod
    def provision(cls, path, *, tenant, roles, **kwargs):
        if not _id(tenant):
            raise ValueError("Invalid tenant")
        path = Path(path).resolve()
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE boundary (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "tenant TEXT NOT NULL, last_now INTEGER NOT NULL)")
            db.execute("INSERT INTO boundary VALUES (1,?,-1)", (tenant,))
            db.execute("CREATE TABLE revisions (revision INTEGER PRIMARY KEY, "
                       "rules TEXT NOT NULL, digest TEXT NOT NULL)")
            db.execute("INSERT INTO revisions VALUES (0,?,?)",
                       ("[]", _digest(tenant, 0, "[]")))
            db.execute("CREATE TABLE proposals (id TEXT PRIMARY KEY, "
                       "expected_revision INTEGER NOT NULL, rules TEXT NOT NULL, "
                       "digest TEXT NOT NULL, proposer TEXT NOT NULL, "
                       "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
                       "reviewer TEXT, published_at INTEGER, published_revision INTEGER)")
        return cls(path, tenant=tenant, roles=roles, **kwargs)

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
        try:
            db.execute("PRAGMA synchronous=FULL")
        except Exception:
            db.close()
            raise
        return db

    def _boundary(self, db):
        row = db.execute("SELECT tenant,last_now FROM boundary WHERE id=1").fetchone()
        if row is None or row[0] != self.tenant:
            raise ValueError("Control-plane boundary mismatch")
        return row[1]

    def _now(self, db):
        now = int(self._clock())
        if not 0 <= now < 2**53 or now < self._boundary(db):
            raise ValueError("Control-plane clock unavailable")
        db.execute("UPDATE boundary SET last_now=? WHERE id=1", (now,))
        return now

    def _require_role(self, actor, role):
        if not _id(actor) or role not in self._roles.get(actor, ()):
            raise PermissionError("Administrative role required")

    def _active(self, db):
        self._boundary(db)
        row = db.execute("SELECT revision,rules,digest FROM revisions "
                         "ORDER BY revision DESC LIMIT 1").fetchone()
        if row is None:
            raise ValueError("Missing active policy")
        revision, encoded, digest = row
        if digest != _digest(self.tenant, revision, encoded):
            raise ValueError("Policy digest mismatch")
        rules = frozenset(PolicyRule(**item) for item in json.loads(encoded))
        if _encode(rules) != encoded:
            raise ValueError("Invalid policy snapshot")
        return revision, rules

    def propose(self, actor, proposal_id, rules, *, expected_revision, ttl_seconds=300):
        """Create a reviewable immutable proposal; does not activate it."""
        self._require_role(actor, "proposer")
        if (not _id(proposal_id) or type(expected_revision) is not int
                or not 0 <= expected_revision < 2**53
                or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900):
            raise ValueError("Invalid proposal metadata")
        encoded = _encode(rules)
        digest = _digest(self.tenant, expected_revision + 1, encoded)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self._now(db)
            revision, _ = self._active(db)
            if revision != expected_revision:
                raise ValueError("Stale policy revision")
            if db.execute("SELECT count(*) FROM proposals").fetchone()[0] >= self._capacity:
                raise ValueError("Proposal capacity reached")
            expires = now + ttl_seconds
            db.execute("INSERT INTO proposals VALUES (?,?,?,?,?,?,?,NULL,NULL,NULL)",
                       (proposal_id, revision, encoded, digest, actor, now, expires))
        return Proposal(proposal_id, expected_revision, digest, expires)

    def inspect(self, actor, proposal_id):
        """Reviewer/auditor reads exact rules and digest before human approval."""
        if not _id(actor) or not (self._roles.get(actor, frozenset()) & {"reviewer", "auditor"}):
            raise PermissionError("Review or audit role required")
        with closing(self._connect()) as db:
            self._boundary(db)
            row = db.execute("SELECT expected_revision,rules,digest,proposer,expires_at,"
                             "published_revision FROM proposals WHERE id=?", (proposal_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown proposal")
        revision, encoded, digest, proposer, expires, published = row
        if digest != _digest(self.tenant, revision + 1, encoded):
            raise ValueError("Proposal digest mismatch")
        return {"proposal_id": proposal_id, "expected_revision": revision,
                "rules": json.loads(encoded), "digest": digest, "proposer": proposer,
                "expires_at": expires, "published_revision": published}

    def publish(self, actor, proposal_id, *, approved_digest):
        """Publish only after an authenticated reviewer approves exact content."""
        self._require_role(actor, "reviewer")
        if not _id(proposal_id) or not isinstance(approved_digest, str) or _DIGEST.fullmatch(approved_digest) is None:
            raise ValueError("Invalid approval metadata")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self._now(db)
            row = db.execute("SELECT expected_revision,rules,digest,proposer,expires_at,"
                             "published_revision FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if row is None:
                raise ValueError("Unknown proposal")
            revision, encoded, digest, proposer, expires, published = row
            if proposer == actor or "proposer" not in self._roles.get(proposer, ()):
                raise PermissionError("Distinct currently authorised proposer required")
            if published is not None:
                raise ValueError("Proposal already published")
            if now >= expires:
                raise ValueError("Proposal expired")
            if approved_digest != digest or digest != _digest(self.tenant, revision + 1, encoded):
                raise ValueError("Approval digest mismatch")
            rules = frozenset(PolicyRule(**item) for item in json.loads(encoded))
            if _encode(rules) != encoded:
                raise ValueError("Invalid proposal snapshot")
            active, _ = self._active(db)
            if active != revision:
                raise ValueError("Stale policy revision")
            db.execute("INSERT INTO revisions VALUES (?,?,?)", (revision + 1, encoded, digest))
            db.execute("UPDATE proposals SET reviewer=?,published_at=?,published_revision=? "
                       "WHERE id=?", (actor, now, revision + 1, proposal_id))
        return revision + 1

    def evaluate(self, connection, envelope):
        """Additional restriction on an exact authenticated structured request."""
        if (not isinstance(connection, AuthenticatedConnection)
                or not isinstance(envelope, AgentEnvelope)
                or connection.tenant != self.tenant or envelope.tenant != self.tenant
                or connection.principal != envelope.sender
                or connection.recipient != envelope.recipient
                or envelope.audience != f"{connection.protocol}:{connection.endpoint}"
                or envelope.content_type != "application/json"):
            return PolicyVerdict(False, "POLICY_BOUNDARY_MISMATCH")
        try:
            shape = request_shape(envelope.payload, connection.protocol)
            rule = PolicyRule(connection.protocol, connection.endpoint, connection.principal,
                              connection.recipient, shape.method, shape.target)
            if not _valid_rule(rule):
                return PolicyVerdict(False, "POLICY_METHOD_DENIED")
        except (ValueError, PermissionError):
            return PolicyVerdict(False, "POLICY_REQUEST_DENIED")
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN")
                revision, rules = self._active(db)
            allowed = rule in rules
            return PolicyVerdict(allowed, "POLICY_MATCH" if allowed else "POLICY_DENIED", revision)
        except Exception:
            return PolicyVerdict(False, "POLICY_UNAVAILABLE")

    def audit(self, actor, *, limit=100):
        self._require_role(actor, "auditor")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid audit limit")
        with closing(self._connect()) as db:
            self._boundary(db)
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT id,expected_revision,digest,proposer,created_at,"
                              "expires_at,reviewer,published_at,published_revision "
                              "FROM proposals ORDER BY rowid DESC LIMIT ?", (limit + 1,)).fetchall()
        return {"truncated": len(rows) > limit, "records": [dict(row) for row in rows[:limit]]}

    def restrict(self, native_authorise):
        """Compose with, never replace, the trusted native authorisation check."""
        if not callable(native_authorise):
            raise ValueError("Native authorisation callback required")

        def authorise(connection, envelope):
            return (native_authorise(connection, envelope) is True
                    and self.evaluate(connection, envelope).allowed)

        return authorise
