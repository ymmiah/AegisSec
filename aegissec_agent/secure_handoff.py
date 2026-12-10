"""Opt-in private PostgreSQL handoff, not a native network service.

The sender enqueues only after existing authorisation, signature, replay and
telemetry checks. A separate trusted worker invokes the transactional receiver
after the sender's shared tenant lock has been released. No automatic retries.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import contextmanager
from dataclasses import asdict, dataclass

from .agent_envelopes import AgentEnvelope, _valid_envelope, _SIGNATURE
from .identity_registry import _id
from .transport_security import AuthenticatedConnection


@dataclass(frozen=True)
class HandoffResult:
    state: str
    operation: str = ""


class SecureHandoff:
    def __init__(self, connect, *, tenant, queue_key, capacity=1000):
        if not callable(connect) or not _id(tenant):
            raise ValueError("Invalid queue boundary")
        if not isinstance(queue_key, bytes) or len(queue_key) < 32:
            raise ValueError("Independent high-entropy queue key required")
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid capacity")
        self._connect = connect
        self.tenant = tenant
        self._key = queue_key
        self._capacity = capacity

    def _mac(self, fields):
        return hmac.new(self._key, json.dumps(fields, sort_keys=True,
                        separators=(",", ":"), ensure_ascii=True).encode("ascii"),
                        hashlib.sha256).hexdigest()

    def initialise(self):
        """Explicit trusted provisioning. Never reset an existing queue."""
        with self._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("INSERT INTO aegissec_handoff.boundaries VALUES (%s,%s)",
                            (self.tenant, self._mac(["queue-key-v1", self.tenant])))

    @contextmanager
    def _transaction(self):
        # Separate queue lock: never acquire the control-plane tenant lock
        # while holding this lock. No receiver callback inside this context.
        with self._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cur.execute("SET LOCAL lock_timeout = '2s'")
                cur.execute("SET LOCAL statement_timeout = '5s'")
                cur.execute("SET LOCAL synchronous_commit = on")
                cur.execute("SELECT key_check FROM aegissec_handoff.boundaries "
                            "WHERE tenant=%s FOR UPDATE", (self.tenant,))
                row = cur.fetchone()
                if row is None or not hmac.compare_digest(
                        row[0], self._mac(["queue-key-v1", self.tenant])):
                    raise ValueError("Queue unavailable or wrong key")
                yield cur

    def _operation(self, envelope):
        return self._mac(["handoff-id-v1", self.tenant, envelope.audience,
                          envelope.sender, envelope.nonce])

    def _encoded(self, envelope):
        fields = asdict(envelope)
        del fields["payload"]
        return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def _tag(self, operation, metadata, payload):
        return self._mac(["handoff-record-v1", self.tenant, operation,
                          metadata, hashlib.sha256(payload).hexdigest()])

    def enqueue(self, connection, envelope):
        """Trusted internal call AFTER SecureDispatch checks; no delivery claim."""
        if (not isinstance(connection, AuthenticatedConnection)
                or not _valid_envelope(envelope)
                or not isinstance(envelope.signature, str)
                or not _SIGNATURE.fullmatch(envelope.signature)
                or not envelope.key_id
                or envelope.tenant != self.tenant or connection.tenant != self.tenant
                or envelope.sender != connection.principal
                or envelope.recipient != connection.recipient
                or envelope.audience != f"{connection.protocol}:{connection.endpoint}"
                or envelope.content_type != "application/json"
                or len(envelope.payload) > 65536):
            return HandoffResult("INVALID")
        operation = self._operation(envelope)
        metadata = self._encoded(envelope)
        tag = self._tag(operation, metadata, envelope.payload)
        try:
            with self._transaction() as cur:
                cur.execute("SELECT 1 FROM aegissec_handoff.requests WHERE tenant=%s AND operation=%s",
                            (self.tenant, operation))
                if cur.fetchone():
                    return HandoffResult("DUPLICATE", operation)
                cur.execute("SELECT count(*) FROM aegissec_handoff.requests WHERE tenant=%s",
                            (self.tenant,))
                if cur.fetchone()[0] >= self._capacity:
                    return HandoffResult("CAPACITY", operation)
                cur.execute("INSERT INTO aegissec_handoff.requests "
                            "(tenant,operation,metadata,payload,tag,state) VALUES (%s,%s,%s,%s,%s,'QUEUED')",
                            (self.tenant, operation, metadata, envelope.payload, tag))
            return HandoffResult("QUEUED", operation)
        except Exception:
            # Commit could have succeeded. Inspect queue; do not retry blindly.
            return HandoffResult("ENQUEUE_UNCONFIRMED", operation)

    def _claim(self):
        with self._transaction() as cur:
            cur.execute("SELECT operation,metadata,payload,tag FROM aegissec_handoff.requests "
                        "WHERE tenant=%s AND state='QUEUED' ORDER BY ordinal LIMIT 1",
                        (self.tenant,))
            row = cur.fetchone()
            if row is None:
                return None
            operation, metadata, payload, tag = row
            payload = bytes(payload)
            if (not 0 < len(payload) <= 65536 or len(metadata) > 4096
                    or not hmac.compare_digest(tag, self._tag(operation, metadata, payload))):
                raise ValueError("Queue integrity failure")
            envelope = AgentEnvelope(**json.loads(metadata), payload=payload)
            if (not _valid_envelope(envelope) or envelope.tenant != self.tenant
                    or not hmac.compare_digest(operation, self._operation(envelope))):
                raise ValueError("Invalid queued envelope")
            cur.execute("UPDATE aegissec_handoff.requests SET state='CLAIMED' "
                        "WHERE tenant=%s AND operation=%s AND state='QUEUED' RETURNING operation",
                        (self.tenant, operation))
            if cur.fetchone() is None:
                raise ValueError("Claim conflict")
        # Return only after the claim commits and queue lock is released.
        return operation, envelope

    def _finish(self, operation, state):
        with self._transaction() as cur:
            cur.execute("UPDATE aegissec_handoff.requests SET state=%s "
                        "WHERE tenant=%s AND operation=%s AND state='CLAIMED' RETURNING operation",
                        (state, self.tenant, operation))
            if cur.fetchone() is None:
                raise ValueError("Missing claim")

    def process_one(self, receiver, *, authenticate):
        """Trusted worker. Authenticate the queue service and map the signed
        request to a current authorised connection using host policy. Never
        treat stored sender strings alone as proof of native identity.
        """
        from .receiver_enforcement import TransactionalReceiver, ReceiverResult
        if not isinstance(receiver, TransactionalReceiver) or receiver.tenant != self.tenant or not callable(authenticate):
            raise ValueError("Trusted receiver and authentication callback required")
        try:
            claimed = self._claim()
        except Exception:
            return HandoffResult("CLAIM_UNCONFIRMED")
        if claimed is None:
            return HandoffResult("EMPTY")
        operation, envelope = claimed
        state = "UNCONFIRMED"
        try:
            connection = authenticate(envelope)
            if not isinstance(connection, AuthenticatedConnection):
                state = "BLOCKED"
            else:
                outcome = receiver.receive(connection, envelope, actual_body=envelope.payload,
                                           actual_content_type=envelope.content_type)
                if isinstance(outcome, ReceiverResult) and outcome.status in (
                        "COMMITTED", "DUPLICATE", "BLOCKED", "UNCONFIRMED"):
                    state = outcome.status
        except Exception:
            pass
        try:
            self._finish(operation, state)
        except Exception:
            return HandoffResult("UNCONFIRMED", operation)
        return HandoffResult(state, operation)

    def report(self, *, limit=100):
        """Metadata-only trusted operator report, not a public endpoint."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Invalid report limit")
        with self._transaction() as cur:
            cur.execute("SELECT operation,state FROM aegissec_handoff.requests "
                        "WHERE tenant=%s ORDER BY ordinal DESC LIMIT %s",
                        (self.tenant, limit + 1))
            rows = cur.fetchall()
        return {"truncated": len(rows) > limit, "records": [
            {"operation": operation, "state": state} for operation, state in rows[:limit]]}
