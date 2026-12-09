"""Shared PostgreSQL policy revisions coordinated with V12 dispatch.

Trusted host only. All cooperating writers and dispatchers use the same
primary and tenant row lock. Actor IDs are authenticated by the host.
No network admin API, identity provider or partition-safe fencing.
"""
from __future__ import annotations

import json

from .agent_envelopes import AgentEnvelope
from .control_plane import (
    PolicyRule, PolicyVerdict, Proposal, _DIGEST, _ROLES, _digest,
    _encode, _id, _valid_rule,
)
from .distributed_containment import SharedContainment
from .secure_dispatch import DispatchResult
from .structured_protocol import request_shape
from .transport_security import AuthenticatedConnection


class SharedPolicy:
    def __init__(self, coordination: SharedContainment, *, roles, capacity=10000):
        if not isinstance(coordination, SharedContainment):
            raise ValueError("Shared tenant coordination required")
        if not isinstance(roles, dict) or not 1 <= len(roles) <= 256:
            raise ValueError("Invalid role configuration")
        for actor, grants in roles.items():
            if (not _id(actor) or not isinstance(grants, (set, frozenset))
                    or not grants or not grants <= _ROLES
                    or {"proposer", "reviewer"} <= grants):
                raise ValueError("Invalid administrative roles")
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid capacity")
        self._coordination = coordination
        self.tenant = coordination.tenant
        self._roles = {actor: frozenset(grants) for actor, grants in roles.items()}
        self._capacity = capacity

    def _require(self, actor, role):
        if not _id(actor) or role not in self._roles.get(actor, ()):
            raise PermissionError("Administrative role required")

    def _active(self, cur):
        cur.execute("SELECT revision,rules,digest FROM aegissec_control.policy_revisions "
                    "WHERE tenant=%s ORDER BY revision DESC LIMIT 1", (self.tenant,))
        row = cur.fetchone()
        # No policy row means deny all. Never auto-create policy on lookup.
        if row is None:
            raise ValueError("Missing initial policy")
        revision, encoded, digest = row
        if digest != _digest(self.tenant, revision, encoded):
            raise ValueError("Policy digest mismatch")
        rules = frozenset(PolicyRule(**item) for item in json.loads(encoded))
        if _encode(rules) != encoded:
            raise ValueError("Invalid policy snapshot")
        return revision, rules

    def initialise(self):
        """Explicit DBA/administrator provisioning only; never resets state."""
        encoded = _encode(set())
        with self._coordination._transaction() as (cur, _):
            cur.execute("SELECT 1 FROM aegissec_control.policy_revisions WHERE tenant=%s",
                        (self.tenant,))
            if cur.fetchone():
                raise ValueError("Policy already initialised")
            cur.execute("INSERT INTO aegissec_control.policy_revisions VALUES (%s,0,%s,%s)",
                        (self.tenant, encoded, _digest(self.tenant, 0, encoded)))

    def propose(self, actor, proposal_id, rules, *, expected_revision, ttl_seconds=300):
        self._require(actor, "proposer")
        if (not _id(proposal_id) or type(expected_revision) is not int
                or not 0 <= expected_revision < 2**53
                or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900):
            raise ValueError("Invalid proposal metadata")
        encoded = _encode(rules)
        digest = _digest(self.tenant, expected_revision + 1, encoded)
        with self._coordination._transaction() as (cur, now):
            revision, _ = self._active(cur)
            if revision != expected_revision:
                raise ValueError("Stale policy revision")
            cur.execute("SELECT count(*) FROM aegissec_control.policy_proposals WHERE tenant=%s",
                        (self.tenant,))
            if cur.fetchone()[0] >= self._capacity:
                raise ValueError("Proposal capacity reached")
            expires = now + ttl_seconds
            cur.execute("INSERT INTO aegissec_control.policy_proposals "
                        "(tenant,id,expected_revision,rules,digest,proposer,created_at,expires_at) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                        (self.tenant, proposal_id, revision, encoded, digest, actor, now, expires))
        return Proposal(proposal_id, revision, digest, expires)

    def _proposal(self, cur, proposal_id):
        if not _id(proposal_id):
            raise ValueError("Invalid proposal ID")
        cur.execute("SELECT expected_revision,rules,digest,proposer,expires_at,published_revision "
                    "FROM aegissec_control.policy_proposals WHERE tenant=%s AND id=%s",
                    (self.tenant, proposal_id))
        row = cur.fetchone()
        if row is None:
            raise ValueError("Unknown proposal")
        revision, encoded, digest, proposer, expires, published = row
        if digest != _digest(self.tenant, revision + 1, encoded):
            raise ValueError("Proposal digest mismatch")
        if _encode(frozenset(PolicyRule(**item) for item in json.loads(encoded))) != encoded:
            raise ValueError("Invalid proposal snapshot")
        return row

    def inspect(self, actor, proposal_id):
        if not _id(actor) or not self._roles.get(actor, frozenset()) & {"reviewer", "auditor"}:
            raise PermissionError("Review or audit role required")
        with self._coordination._transaction() as (cur, _):
            revision, encoded, digest, proposer, expires, published = self._proposal(cur, proposal_id)
        return {"proposal_id": proposal_id, "expected_revision": revision,
                "rules": json.loads(encoded), "digest": digest, "proposer": proposer,
                "expires_at": expires, "published_revision": published}

    def publish(self, actor, proposal_id, *, approved_digest):
        self._require(actor, "reviewer")
        if not isinstance(approved_digest, str) or _DIGEST.fullmatch(approved_digest) is None:
            raise ValueError("Invalid approval digest")
        with self._coordination._transaction() as (cur, now):
            revision, encoded, digest, proposer, expires, published = self._proposal(cur, proposal_id)
            if actor == proposer or "proposer" not in self._roles.get(proposer, ()):
                raise PermissionError("Distinct authorised proposer required")
            if published is not None or now >= expires or approved_digest != digest:
                raise ValueError("Approval not current or digest mismatch")
            active, _ = self._active(cur)
            if active != revision:
                raise ValueError("Stale policy revision")
            cur.execute("INSERT INTO aegissec_control.policy_revisions VALUES (%s,%s,%s,%s)",
                        (self.tenant, revision + 1, encoded, digest))
            cur.execute("UPDATE aegissec_control.policy_proposals SET reviewer=%s,published_at=%s,"
                        "published_revision=%s WHERE tenant=%s AND id=%s",
                        (actor, now, revision + 1, self.tenant, proposal_id))
        return revision + 1

    def _evaluate(self, cur, connection, envelope):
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
        revision, rules = self._active(cur)
        allowed = rule in rules
        return PolicyVerdict(allowed, "POLICY_MATCH" if allowed else "POLICY_DENIED", revision)

    def evaluate(self, connection, envelope):
        """Snapshot check only; not a safe substitute for coordinated dispatch."""
        try:
            with self._coordination._transaction() as (cur, _):
                return self._evaluate(cur, connection, envelope)
        except Exception:
            return PolicyVerdict(False, "POLICY_UNAVAILABLE")

    def dispatch(self, gateway, connection, envelope):
        """Use one tenant transaction for hold, current policy and dispatch.

        The inner gateway must be SecureDispatch with native policy and the
        signed-envelope controls. Do not call SharedContainment.dispatch or
        another shared-policy transaction inside it: that would re-lock the row.
        """
        def refused(reason):
            return DispatchResult(False, "BLOCK", reason, "NOT_ATTEMPTED")

        if not isinstance(connection, AuthenticatedConnection):
            return refused("SHARED_SCOPE_MISMATCH")
        scope = (connection.protocol, connection.endpoint, connection.principal)
        if (connection.tenant != self.tenant or not all(isinstance(v, str) for v in scope)
                or scope not in self._coordination._scopes):
            return refused("SHARED_SCOPE_MISMATCH")
        attempted = False
        try:
            with self._coordination._transaction() as (cur, now):
                verdict = self._evaluate(cur, connection, envelope)
                if not verdict.allowed:
                    return refused(verdict.reason)
                _, until = self._coordination._state(cur, scope)
                if until > now:
                    return refused("SHARED_AGENT_HELD")
                attempted = True
                result = gateway.dispatch(connection, envelope)
                if not isinstance(result, DispatchResult):
                    raise ValueError("Invalid gateway result")
            return result
        except Exception:
            if attempted:
                return DispatchResult(False, "REVIEW", "SHARED_DELIVERY_UNCONFIRMED", "UNKNOWN")
            return refused("SHARED_POLICY_UNAVAILABLE")

    def audit(self, actor, *, limit=100):
        self._require(actor, "auditor")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid audit limit")
        columns = ("id", "expected_revision", "digest", "proposer", "created_at",
                   "expires_at", "reviewer", "published_at", "published_revision")
        with self._coordination._transaction() as (cur, _):
            cur.execute("SELECT id,expected_revision,digest,proposer,created_at,expires_at,"
                        "reviewer,published_at,published_revision FROM aegissec_control.policy_proposals "
                        "WHERE tenant=%s ORDER BY created_at DESC,id DESC LIMIT %s",
                        (self.tenant, limit + 1))
            rows = cur.fetchall()
        return {"truncated": len(rows) > limit,
                "records": [dict(zip(columns, row)) for row in rows[:limit]]}
