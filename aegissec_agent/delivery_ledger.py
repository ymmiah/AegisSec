"""Durable delivery-attempt tracking and keyed audit chain.

Trusted host component. Invoke only AFTER all native and message controls
have permitted delivery. No payloads, raw nonces or signing keys stored.
A database reservation is not proof that an external operation occurred.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import contextmanager

from .agent_envelopes import AgentEnvelope, _valid_envelope
from .identity_registry import _id
from .transport_security import AuthenticatedConnection

_ZERO = "0" * 64


class DeliveryLedger:
    def __init__(self, connect, *, tenant, audit_key, capacity=10000):
        if not callable(connect) or not _id(tenant):
            raise ValueError("Invalid ledger boundary")
        if not isinstance(audit_key, bytes) or len(audit_key) < 32:
            raise ValueError("Use an independent high-entropy audit key")
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid operation capacity")
        self._connect = connect
        self.tenant = tenant
        self._key = audit_key
        self._capacity = capacity

    def _mac(self, fields):
        data = json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def initialise(self):
        """Explicit authorised provisioning only. Never reset an existing chain."""
        with self._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("INSERT INTO aegissec_delivery.boundaries VALUES (%s,%s,0,%s)",
                            (self.tenant, self._mac(["ledger-key-v1", self.tenant]), _ZERO))

    @contextmanager
    def _transaction(self):
        with self._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cur.execute("SET LOCAL lock_timeout = '2s'")
                cur.execute("SET LOCAL statement_timeout = '5s'")
                cur.execute("SET LOCAL synchronous_commit = on")
                cur.execute("SELECT key_check,seq,head FROM aegissec_delivery.boundaries "
                            "WHERE tenant=%s FOR UPDATE", (self.tenant,))
                row = cur.fetchone()
                if row is None or not hmac.compare_digest(
                        row[0], self._mac(["ledger-key-v1", self.tenant])):
                    raise ValueError("Missing ledger or incorrect audit key")
                seq, head = row[1:]
                cur.execute("SELECT tag FROM aegissec_delivery.events WHERE tenant=%s "
                            "ORDER BY seq DESC LIMIT 1", (self.tenant,))
                tail = cur.fetchone()
                if (seq == 0 and (head != _ZERO or tail is not None)
                        or seq > 0 and (tail is None or tail[0] != head)):
                    raise ValueError("Ledger head mismatch")
                yield cur, seq, head

    def _operation(self, connection, envelope):
        if (not isinstance(connection, AuthenticatedConnection)
                or not _valid_envelope(envelope)
                or connection.tenant != self.tenant or envelope.tenant != self.tenant
                or connection.principal != envelope.sender
                or connection.recipient != envelope.recipient
                or envelope.audience != f"{connection.protocol}:{connection.endpoint}"):
            raise ValueError("Invalid delivery scope")
        # Independent of key version: rotating a signing key does not reset
        # delivery tracking. Do not store a raw nonce or payload.
        return self._mac(["operation-v1", self.tenant, envelope.audience,
                          envelope.sender, envelope.nonce])

    def _append(self, cur, seq, head, operation, event):
        cur.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        now = cur.fetchone()[0]
        seq += 1
        tag = self._mac(["audit-v1", self.tenant, seq, head, operation, event, now])
        cur.execute("INSERT INTO aegissec_delivery.events VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (self.tenant, seq, operation, event, now, head, tag))
        cur.execute("UPDATE aegissec_delivery.boundaries SET seq=%s,head=%s WHERE tenant=%s",
                    (seq, tag, self.tenant))

    def _reserve(self, operation):
        with self._transaction() as (cur, seq, head):
            cur.execute("SELECT state FROM aegissec_delivery.operations "
                        "WHERE tenant=%s AND operation=%s", (self.tenant, operation))
            if cur.fetchone() is not None:
                return "DUPLICATE"
            cur.execute("SELECT count(*) FROM aegissec_delivery.operations WHERE tenant=%s",
                        (self.tenant,))
            if cur.fetchone()[0] >= self._capacity:
                return "CAPACITY"
            cur.execute("INSERT INTO aegissec_delivery.operations VALUES (%s,%s,'PENDING')",
                        (self.tenant, operation))
            self._append(cur, seq, head, operation, "PENDING")
        return "RESERVED"

    def _finish(self, operation, state):
        with self._transaction() as (cur, seq, head):
            cur.execute("UPDATE aegissec_delivery.operations SET state=%s "
                        "WHERE tenant=%s AND operation=%s AND state='PENDING' RETURNING operation",
                        (state, self.tenant, operation))
            if cur.fetchone() is None:
                raise ValueError("Missing pending operation")
            self._append(cur, seq, head, operation, state)

    def deliver(self, connection, envelope, callback):
        """Return CONFIRMED, UNCONFIRMED, DUPLICATE, CAPACITY or UNAVAILABLE.

        Reservation commits before the callback runs. A crash leaves PENDING;
        it must never be automatically retried. A callback confirms only the
        delivery, not the receiving application's business side effects.
        """
        try:
            if not callable(callback):
                raise ValueError("Trusted callback required")
            operation = self._operation(connection, envelope)
            status = self._reserve(operation)
            if status != "RESERVED":
                return status
        except Exception:
            return "UNAVAILABLE"
        try:
            confirmed = callback(connection, envelope.payload, envelope.content_type) is True
        except Exception:
            confirmed = False
        state = "CONFIRMED" if confirmed else "UNCONFIRMED"
        try:
            self._finish(operation, state)
        except Exception:
            # A send may already have happened. Never retry on this outcome.
            return "UNCONFIRMED"
        return state

    def verify(self, *, checkpoint=None):
        """Verify chain and operation projection against an optional trusted anchor.

        Store returned (seq, head) independently of this database. Without an
        external checkpoint, valid-prefix truncation cannot be detected.
        No automatic repair. The full chain is bounded by the configured
        deployment capacity (at most 20,000 records for a single epoch).
        """
        if checkpoint is not None and (
                not isinstance(checkpoint, tuple) or len(checkpoint) != 2
                or type(checkpoint[0]) is not int or checkpoint[0] < 0
                or not isinstance(checkpoint[1], str) or len(checkpoint[1]) != 64):
            raise ValueError("Invalid checkpoint")
        try:
            with self._transaction() as (cur, seq, head):
                if not 0 <= seq <= 20000:
                    raise ValueError("Chain size outside limit")
                cur.execute("SELECT seq,operation,event,recorded_at,previous,tag "
                            "FROM aegissec_delivery.events WHERE tenant=%s ORDER BY seq LIMIT 20001",
                            (self.tenant,))
                rows = cur.fetchall()
                if len(rows) != seq:
                    raise ValueError("Missing audit records")
                projection = {}
                previous = _ZERO
                anchor = checkpoint is None or checkpoint == (0, _ZERO)
                for index, row in enumerate(rows, 1):
                    number, operation, event, stamp, prev, tag = row
                    expected = self._mac(["audit-v1", self.tenant, index, previous,
                                          operation, event, stamp])
                    if number != index or prev != previous or not hmac.compare_digest(tag, expected):
                        raise ValueError("Invalid audit chain")
                    if event == "PENDING" and operation not in projection:
                        projection[operation] = event
                    elif event in ("CONFIRMED", "UNCONFIRMED") and projection.get(operation) == "PENDING":
                        projection[operation] = event
                    else:
                        raise ValueError("Invalid event transition")
                    if checkpoint == (index, tag):
                        anchor = True
                    previous = tag
                if previous != head or not anchor:
                    raise ValueError("Checkpoint or head mismatch")
                cur.execute("SELECT operation,state FROM aegissec_delivery.operations "
                            "WHERE tenant=%s LIMIT 10001", (self.tenant,))
                if dict(cur.fetchall()) != projection:
                    raise ValueError("Operation projection mismatch")
            return {"valid": True, "seq": seq, "head": head,
                    "counts": {state: sum(v == state for v in projection.values())
                               for state in ("PENDING", "CONFIRMED", "UNCONFIRMED")}}
        except Exception:
            return {"valid": False, "reason": "LEDGER_VERIFICATION_FAILED"}
