"""Receiver-side authorisation and transactional business idempotency.

Only for trusted receiver handlers whose entire effect is in the SAME
PostgreSQL transaction. Never call external services or commit in a handler.
No model-controlled SQL, callbacks, connection factory or operation identity.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from .agent_envelopes import AgentEnvelope, _valid_envelope, _signed_bytes, _SIGNATURE
from .identity_registry import _id
from .shared_identity import SharedIdentityRegistry
from .shared_policy import SharedPolicy
from .transport_security import AuthenticatedConnection


@dataclass(frozen=True)
class ReceiverResult:
    status: str
    reason: str
    revision: int | None = None


class TransactionalReceiver:
    """Recheck live authority and atomically commit a receiver-local effect.

    The native authorisation callback must validate the exact request,
    recipient, tool arguments and object ownership, and reject sensitive
    operations without independently valid approval. The operation identity
    callback derives a stable business ID from that verified request.
    """

    def __init__(self, policy: SharedPolicy, identity: SharedIdentityRegistry, *,
                 native_authorise, classify_sensitive, operation_identity,
                 execute, capacity=10000, max_age_seconds=120):
        if (not isinstance(policy, SharedPolicy)
                or not isinstance(identity, SharedIdentityRegistry)
                or identity._coordination is not policy._coordination):
            raise ValueError("One shared tenant coordination instance required")
        if not all(callable(f) for f in (native_authorise, classify_sensitive,
                                         operation_identity, execute)):
            raise ValueError("Trusted receiver callbacks required")
        if type(capacity) is not int or not 1 <= capacity <= 100000:
            raise ValueError("Invalid receiver capacity")
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 3600:
            raise ValueError("Invalid freshness policy")
        self._policy = policy
        self._identity = identity
        self._coordination = policy._coordination
        self.tenant = policy.tenant
        self._authorise = native_authorise
        self._classify = classify_sensitive
        self._operation = operation_identity
        self._execute = execute
        self._capacity = capacity
        self._age = max_age_seconds

    def initialise(self):
        """Explicit authorised provisioning; never resets existing history."""
        with self._coordination._transaction() as (cur, _):
            cur.execute("INSERT INTO aegissec_receiver.boundaries VALUES (%s)",
                        (self.tenant,))

    def receive(self, connection, envelope, *, actual_body, actual_content_type):
        def refuse(reason, revision=None):
            return ReceiverResult("BLOCKED", reason, revision)

        if (not isinstance(connection, AuthenticatedConnection)
                or not _valid_envelope(envelope)
                or connection.tenant != self.tenant or envelope.tenant != self.tenant
                or envelope.audience != self._identity.audience
                or envelope.audience != f"{connection.protocol}:{connection.endpoint}"
                or connection.principal != envelope.sender
                or connection.recipient != envelope.recipient
                or not isinstance(actual_body, bytes) or actual_body != envelope.payload
                or actual_content_type != envelope.content_type
                or envelope.content_type != "application/json"):
            return refuse("RECEIVER_BOUNDARY_MISMATCH")
        scope = (connection.protocol, connection.endpoint, connection.principal)
        if not all(isinstance(v, str) for v in scope) or scope not in self._coordination._scopes:
            return refuse("RECEIVER_SCOPE_MISMATCH")
        attempted = False
        revision = None
        try:
            # Policy, holds, identity changes and the business effect share
            # this transaction lock. No external work may escape the transaction.
            with self._coordination._transaction() as (cur, now):
                cur.execute("SELECT 1 FROM aegissec_receiver.boundaries WHERE tenant=%s",
                            (self.tenant,))
                if cur.fetchone() is None:
                    return refuse("RECEIVER_NOT_PROVISIONED")
                if envelope.issued_at > now + 5 or envelope.issued_at + self._age < now:
                    return refuse("RECEIVER_MESSAGE_NOT_CURRENT")
                key, error = self._identity.lookup(
                    tenant=envelope.tenant, audience=envelope.audience,
                    sender=envelope.sender, key_id=envelope.key_id,
                    issued_at=envelope.issued_at, now=now)
                if error is not None:
                    return refuse(error)
                if (not isinstance(envelope.signature, str)
                        or not _SIGNATURE.fullmatch(envelope.signature)
                        or not hmac.compare_digest(envelope.signature,
                            hmac.new(key, _signed_bytes(envelope), hashlib.sha256).hexdigest())):
                    return refuse("INVALID_SIGNATURE")
                verdict = self._policy._evaluate(cur, connection, envelope)
                revision = verdict.revision
                if not verdict.allowed:
                    return refuse(verdict.reason, revision)
                _, until = self._coordination._state(cur, scope)
                if until > now:
                    return refuse("SHARED_AGENT_HELD", revision)
                if self._authorise(connection, envelope) is not True:
                    return refuse("NATIVE_AUTHORISATION_DENIED", revision)
                sensitive = self._classify(connection, envelope)
                if type(sensitive) is not bool or sensitive:
                    return refuse("RECEIVER_REVIEW_REQUIRED", revision)
                operation = self._operation(connection, envelope)
                if not _id(operation):
                    return refuse("INVALID_BUSINESS_OPERATION_ID", revision)
                # Scope idempotency to recipient, sender and audience. The
                # stable business ID comes from host-validated signed content.
                # A changed exact request with the same ID is a conflict.
                digest = hashlib.sha256(envelope.payload).hexdigest()
                args = (self.tenant, envelope.audience, envelope.sender,
                        envelope.recipient, operation)
                cur.execute("SELECT request_digest FROM aegissec_receiver.operations "
                            "WHERE tenant=%s AND audience=%s AND sender=%s AND recipient=%s "
                            "AND operation_id=%s", args)
                existing = cur.fetchone()
                if existing is not None:
                    if existing[0] != digest:
                        return refuse("BUSINESS_OPERATION_CONFLICT", revision)
                    return ReceiverResult("DUPLICATE", "ALREADY_COMMITTED", revision)
                cur.execute("SELECT 1 FROM aegissec_receiver.operations WHERE tenant=%s "
                            "AND audience=%s AND sender=%s AND nonce=%s",
                            (self.tenant, envelope.audience, envelope.sender, envelope.nonce))
                if cur.fetchone() is not None:
                    return refuse("RECEIVER_NONCE_REPLAY", revision)
                cur.execute("SELECT count(*) FROM aegissec_receiver.operations WHERE tenant=%s",
                            (self.tenant,))
                if cur.fetchone()[0] >= self._capacity:
                    return refuse("RECEIVER_CAPACITY", revision)
                # Commit the effect and the durable deduplication record
                # together. Handler MUST use this cursor, no external effect.
                cur.execute("INSERT INTO aegissec_receiver.operations VALUES "
                            "(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (*args, envelope.nonce, digest, revision, now))
                attempted = True
                if self._execute(cur, connection, envelope) is not True:
                    raise RuntimeError("Receiver handler refused")
            return ReceiverResult("COMMITTED", "TRANSACTION_COMMITTED", revision)
        except Exception:
            # A commit acknowledgement can be lost. Do not report success,
            # automatically retry, or claim a rollback was confirmed.
            if attempted:
                return ReceiverResult("UNCONFIRMED", "RECEIVER_TRANSACTION_UNCONFIRMED", revision)
            return refuse("RECEIVER_STATE_UNAVAILABLE", revision)
